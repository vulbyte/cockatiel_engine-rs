use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tokio::sync::Mutex;
use turso::Value;
use uuid::Uuid;

pub const SCHEMA_VERSION: i32 = 1;

/// `error_message` marker written when a moderator rejects a held message.
///
/// A rejection is a deliberate operator decision, not a pipeline failure, so it
/// is stored as `failed` (the row is terminal and must leave the audit queue)
/// but tagged with this exact message. Stats/cleanup can then tell it apart
/// from a genuine failure whose `error_message` carries the real reason.
pub const AUDIT_REJECTED_ERROR: &str = "audit rejected";

const CREATE_TIMELINE_EVENTS: &str = "
CREATE TABLE IF NOT EXISTS timeline_events (
    uuid7 BLOB PRIMARY KEY,
    schema_version INTEGER NOT NULL DEFAULT 1,
    event_type INTEGER NOT NULL DEFAULT 1,
    platform TEXT,
    raw_data BLOB,
    raw_message TEXT NOT NULL,
    command TEXT,
    flags TEXT,
    data_blob BLOB,
    user_uuid7 TEXT,
    processed_message TEXT,
    error_message TEXT,
    pre_process_completed_at INTEGER,
    in_process_completed_at INTEGER,
    post_process_completed_at INTEGER,
    persisted_at INTEGER,
    pipeline_status TEXT NOT NULL DEFAULT 'queued',
    synced_at INTEGER
)";

const CREATE_SYNCED_INDEX: &str = "
CREATE INDEX IF NOT EXISTS idx_timeline_synced ON timeline_events(synced_at)
";

const CREATE_STATUS_INDEX: &str = "
CREATE INDEX IF NOT EXISTS idx_timeline_status ON timeline_events(pipeline_status)
";

const CREATE_PERSISTED_INDEX: &str = "
CREATE INDEX IF NOT EXISTS idx_timeline_persisted ON timeline_events(persisted_at)
";

const CREATE_PLATFORM_STATUS_INDEX: &str = "
CREATE INDEX IF NOT EXISTS idx_timeline_platform_status ON timeline_events(platform, pipeline_status)
";

const CREATE_STATUS_USER_COMMAND_INDEX: &str = "
CREATE INDEX IF NOT EXISTS idx_timeline_status_user_command ON timeline_events(pipeline_status, user_uuid7, command)
";

const CREATE_USER_PERSISTED_INDEX: &str = "
CREATE INDEX IF NOT EXISTS idx_timeline_user_persisted ON timeline_events(user_uuid7, persisted_at)
";

/// Delete-audit rows are immutable. A `BEFORE DELETE` trigger aborts any direct
/// deletion of a `delete_audit` row even for a caller with raw DB access, so a
/// bad actor (or a buggy cleanup) can never erase the audit trail. turso 0.1.5
/// may not support triggers — it is applied best-effort at startup and the
/// engine query gate remains the guaranteed layer.
const CREATE_DELETE_AUDIT_TRIGGER: &str = "
CREATE TRIGGER IF NOT EXISTS trg_no_delete_audit
BEFORE DELETE ON timeline_events
FOR EACH ROW
WHEN OLD.command = 'delete_audit'
BEGIN
  SELECT RAISE(ABORT, 'delete_audit events are immutable');
END;
";

/// Persisted per-user stream streaks. The engine owns this schema (it is not
/// part of any external proto): one row per user, updated when a stream closes.
const CREATE_STREAM_STREAKS: &str = "
CREATE TABLE IF NOT EXISTS stream_streaks (
    uuid7 TEXT PRIMARY KEY,
    last_stream_uuid TEXT,
    streak_count INTEGER NOT NULL DEFAULT 0
)";

/// Every `timeline_events` column in schema order, for a generic row copy
/// (rotation moves terminal rows to the archive and surviving rows to a fresh
/// scratch). Keep in sync with `CREATE_TIMELINE_EVENTS`.
const TIMELINE_COLS: [&str; 18] = [
    "uuid7",
    "schema_version",
    "event_type",
    "platform",
    "raw_data",
    "raw_message",
    "command",
    "flags",
    "data_blob",
    "user_uuid7",
    "processed_message",
    "error_message",
    "pre_process_completed_at",
    "in_process_completed_at",
    "post_process_completed_at",
    "persisted_at",
    "pipeline_status",
    "synced_at",
];

/// The comma-joined column list for SELECT/INSERT built at startup.
const TIMELINE_COLUMNS: &str =
    "uuid7, schema_version, event_type, platform, raw_data, raw_message, command, \
     flags, data_blob, user_uuid7, processed_message, error_message, \
     pre_process_completed_at, in_process_completed_at, post_process_completed_at, \
     persisted_at, pipeline_status, synced_at";

/// Rows with a terminal status are never updated again and are safe to archive.
/// Everything else — in-flight (`queued`/`processing`) and held-for-review
/// (`audit`) — must survive a rotation.
const ROTATE_ARCHIVE_PREDICATE: &str = "pipeline_status IN ('complete','failed','dropped')";
const ROTATE_SURVIVING_PREDICATE: &str = "pipeline_status IN ('queued','processing','audit')";

#[derive(Debug, Clone)]
pub struct DatabaseConfig {
    pub local_path: PathBuf,
    pub remote_url: Option<String>,
    pub sync_interval_secs: u32,
    pub local_target_mb: u32,
    /// Hard cap (MB) for the scratch DB. At 80% of this (or the archive
    /// interval) the scratch rotates into the archive.
    pub local_max_mb: u32,
    /// Where rotated data is archived (a single merged, read-mostly DB).
    pub archive_path: Option<PathBuf>,
    /// Rotate the scratch into the archive at least this often (hours).
    pub archive_interval_hours: u32,
    /// Minimum log severity (0.0–1.0) persisted to the timeline. Events below
    /// this never reach the timeline DB (they still stream to the TUI/log file).
    pub log_min_severity: f32,
    /// Run a full integrity check on the local DB at startup (before opening it)
    /// and recover when it is corrupt. Defaults to true.
    pub integrity_check_on_open: bool,
    /// Verify a snapshot before promoting it over the last-known-good backup.
    /// Defaults to true.
    pub integrity_check_on_backup: bool,
    /// Minimum local DB size (MB) before the startup integrity check runs.
    /// Defaults to 5 (the DB-size warning floor); 0 always checks.
    pub integrity_check_min_mb: u32,
}

/// How long a single integrity check may take before it is abandoned. A
/// 1.8 GB timeline DB takes ~2 s on a laptop; the ceiling only exists so a
/// wedged `sqlite3`/turso call cannot block startup or the backup loop forever.
const INTEGRITY_CHECK_TIMEOUT: Duration = Duration::from_secs(120);

/// The verdict of an integrity check on a database file.
///
/// `Skipped` is deliberately distinct from `Corrupt`: "could not verify" must
/// never be treated as "verified corrupt" (that would rename a healthy DB), and
/// must never be treated as "clean" for a backup promotion.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum IntegrityVerdict {
    Clean,
    Corrupt(String),
    Skipped(String),
}

/// Run one `sqlite3` invocation. Returns the raw output so the caller can
/// distinguish "sqlite3 not installed" (NotFound) from "check failed".
async fn run_sqlite3(
    path: &Path,
    readonly: bool,
    sql: &str,
) -> Result<std::process::Output, std::io::Error> {
    let mut cmd = tokio::process::Command::new("sqlite3");
    // Never leave an orphaned checker behind if the timeout drops the future.
    cmd.kill_on_drop(true);
    cmd.arg("-batch");
    if readonly {
        cmd.arg("-readonly");
    }
    cmd.arg(path).arg(sql);
    cmd.stdin(std::process::Stdio::null());
    cmd.output().await
}

/// Turn a `sqlite3` run into a verdict. Only a successful `ok` is clean; a
/// non-`ok` row (the corruption report) is corrupt. A command that never got to
/// run the pragma (bad option, permission error) is `Skipped`, not corrupt.
fn classify_sqlite_output(output: &std::process::Output) -> IntegrityVerdict {
    let stdout = String::from_utf8_lossy(&output.stdout).trim().to_string();
    let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
    if output.status.success() {
        return if stdout == "ok" {
            IntegrityVerdict::Clean
        } else if stdout.is_empty() {
            IntegrityVerdict::Skipped("sqlite3 quick_check returned no output".to_string())
        } else {
            IntegrityVerdict::Corrupt(stdout)
        };
    }
    if !stdout.is_empty() {
        let detail = [stdout, stderr]
            .into_iter()
            .filter(|s| !s.is_empty())
            .collect::<Vec<_>>()
            .join("\n");
        return IntegrityVerdict::Corrupt(detail);
    }
    let lower = stderr.to_ascii_lowercase();
    if lower.contains("malformed")
        || lower.contains("corrupt")
        || lower.contains("not a database")
        || lower.contains("file is encrypted")
    {
        return IntegrityVerdict::Corrupt(stderr);
    }
    IntegrityVerdict::Skipped(if stderr.is_empty() {
        "sqlite3 quick_check failed".to_string()
    } else {
        stderr
    })
}

/// The reliable integrity oracle: the `sqlite3` CLI's `PRAGMA quick_check`.
///
/// turso 0.1.5 cannot do this in-process: `PRAGMA quick_check` is not a valid
/// pragma name there, and its `PRAGMA integrity_check` only walks the b-tree in
/// a way that can miss torn writes (verified against the real corrupt DB — it
/// returned `ok`). `sqlite3` is the same oracle the offline repair script uses,
/// and it detects the known `2nd reference to page` corruption.
///
/// Returns `None` when `sqlite3` is not installed, so the caller can fall back
/// to the weaker in-process turso check.
async fn sqlite3_quick_check(path: &Path) -> Option<IntegrityVerdict> {
    let output = match tokio::time::timeout(
        INTEGRITY_CHECK_TIMEOUT,
        run_sqlite3(path, true, "PRAGMA quick_check;"),
    )
    .await
    {
        Err(_) => {
            return Some(IntegrityVerdict::Skipped(
                "sqlite3 quick_check timed out".to_string(),
            ));
        }
        Ok(Err(e)) if e.kind() == std::io::ErrorKind::NotFound => return None,
        Ok(Err(e)) => {
            return Some(IntegrityVerdict::Skipped(format!(
                "sqlite3 failed to start: {e}"
            )));
        }
        Ok(Ok(o)) => o,
    };

    let stderr = String::from_utf8_lossy(&output.stderr);
    if !output.status.success() && stderr.contains("unable to open") {
        // A read-only open can fail when a hot WAL has no -shm to map (e.g.
        // right after a hard kill). Retry read-write with query_only so SQLite
        // may recover the WAL, while still refusing user-data writes.
        let retry = match tokio::time::timeout(
            INTEGRITY_CHECK_TIMEOUT,
            run_sqlite3(path, false, "PRAGMA query_only=ON; PRAGMA quick_check;"),
        )
        .await
        {
            Err(_) => {
                return Some(IntegrityVerdict::Skipped(
                    "sqlite3 quick_check timed out".to_string(),
                ));
            }
            Ok(Err(e)) => {
                return Some(IntegrityVerdict::Skipped(format!(
                    "sqlite3 failed to start: {e}"
                )));
            }
            Ok(Ok(o)) => o,
        };
        return Some(classify_sqlite_output(&retry));
    }

    Some(classify_sqlite_output(&output))
}

async fn turso_integrity_check_inner(path: &Path) -> IntegrityVerdict {
    let db = match turso::Builder::new_local(path.to_string_lossy().as_ref())
        .build()
        .await
    {
        Ok(db) => db,
        Err(e) => {
            return IntegrityVerdict::Skipped(format!("turso could not open the DB: {e}"));
        }
    };
    let conn = match db.connect() {
        Ok(c) => c,
        Err(e) => {
            return IntegrityVerdict::Skipped(format!("turso could not connect: {e}"));
        }
    };
    let mut stmt = match conn.query("PRAGMA integrity_check", ()).await {
        Ok(s) => s,
        Err(e) => {
            return IntegrityVerdict::Corrupt(format!("turso integrity_check failed: {e}"));
        }
    };
    let mut lines = Vec::new();
    loop {
        match stmt.next().await {
            Ok(Some(row)) => match row.get_value(0) {
                Ok(Value::Text(t)) => lines.push(t),
                Ok(v) => lines.push(format!("{v:?}")),
                Err(e) => {
                    return IntegrityVerdict::Skipped(format!("turso row error: {e}"));
                }
            },
            Ok(None) => break,
            Err(e) => {
                return IntegrityVerdict::Corrupt(format!("turso integrity_check failed: {e}"));
            }
        }
    }
    if lines.len() == 1 && lines[0] == "ok" {
        IntegrityVerdict::Clean
    } else {
        IntegrityVerdict::Corrupt(lines.join("\n"))
    }
}

/// Best-effort in-process fallback when `sqlite3` is not installed. A panic in
/// turso (it can slice out of bounds on a malformed cell) is contained here so
/// an integrity probe can never take the engine down.
async fn turso_integrity_check(path: &Path) -> IntegrityVerdict {
    use futures_util::FutureExt;
    let checked = std::panic::AssertUnwindSafe(turso_integrity_check_inner(path)).catch_unwind();
    match tokio::time::timeout(INTEGRITY_CHECK_TIMEOUT, checked).await {
        Ok(Ok(v)) => v,
        Ok(Err(_)) => IntegrityVerdict::Skipped("turso integrity_check panicked".to_string()),
        Err(_) => IntegrityVerdict::Skipped("turso integrity_check timed out".to_string()),
    }
}

/// Check a database file for corruption. Prefers the reliable `sqlite3`
/// `PRAGMA quick_check`; falls back to turso's weaker in-process check (and says
/// so in the log) when `sqlite3` is unavailable.
pub(crate) async fn check_file_integrity(path: &Path) -> IntegrityVerdict {
    match sqlite3_quick_check(path).await {
        Some(v) => v,
        None => {
            eprintln!(
                "[Database] sqlite3 not found — falling back to turso integrity_check \
                 (best-effort; it can miss corruption)"
            );
            turso_integrity_check(path).await
        }
    }
}

/// Record a score delta in the timeline so a user's "score earned" can be
/// charted over time. Best-effort and non-fatal: a failed write is logged and
/// dropped, never surfaced to the caller (score already applied to the user-db).
pub async fn archive_score(
    db: &DatabaseManager,
    platform: &str,
    user_uuid7: &str,
    kind: &str,
    delta: i32,
    reason: &str,
) {
    if user_uuid7.is_empty() || delta == 0 {
        return;
    }
    if let Err(e) = db
        .insert_score_event(platform, user_uuid7, kind, delta, reason)
        .await
    {
        eprintln!("[Score] failed to archive {kind} delta for {user_uuid7}: {e}");
    }
}

/// Check the configured timeline DB path is usable WITHOUT opening the DB.
///
/// Returns a human-readable reason when it is not: an empty path, a path that is
/// itself a directory, or a parent directory that cannot be created. A missing
/// parent is created best-effort so a fresh install just works. Pure apart from
/// that one `create_dir_all`, so the startup block decision is unit-testable.
pub fn timeline_db_path_problem(location: &str) -> Option<String> {
    let trimmed = location.trim();
    if trimmed.is_empty() {
        return Some("timeline database location is empty".to_string());
    }
    let path = std::path::Path::new(trimmed);
    if path.is_dir() {
        return Some(format!(
            "timeline database path {} is a directory",
            path.display()
        ));
    }
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() && !parent.exists() {
            if let Err(e) = std::fs::create_dir_all(parent) {
                return Some(format!(
                    "cannot create timeline database directory {}: {}",
                    parent.display(),
                    e
                ));
            }
        }
    }
    None
}

/// The content of a queued (never-started) timeline row, enough to rebuild a
/// pipeline message after a crash. NOTE: `channel_id`, `user_data` and the
/// parsed `Command` are NOT persisted on the timeline row — a recovered message
/// runs without them.
#[derive(Debug, Clone)]
pub struct QueuedMessage {
    pub event_type: i32,
    pub platform: String,
    pub raw_message: String,
    pub command: String,
    pub flags: String,
    pub user_uuid7: String,
}

/// The terminal state a timeline row ends in.
///
/// A message's `pipeline_status` is written exactly ONCE, at the end of its
/// chain, by [`DatabaseManager::write_terminal_outcome`]. Between the ingest
/// INSERT ('queued') and that write the row is never touched again: while a
/// message is in flight the in-memory pipeline state and [`crate::pipeline::AckTracker`]
/// are the source of truth, and the database learns the outcome in one
/// round-trip instead of a dozen per-stage UPDATEs against the same row.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PipelineOutcome {
    /// The whole chain ran: `pipeline_status = 'complete'`.
    Complete,
    /// The message failed: `pipeline_status = 'failed'` + the reason in
    /// `error_message`. (A module erroring is not this — that is logged and
    /// recorded against the module, and the message is left to finish.)
    Failed(String),
    /// The chain was abandoned before it finished: `pipeline_status = 'dropped'`
    /// + the reason in `error_message`.
    Dropped(String),
    /// Take the hold: `pipeline_status = 'audit'` with the reason in `flags`
    /// (the column the audit prompt and `list_audit` read the reason back from).
    Audit(String),
    /// The row is ALREADY held: land the run's accumulated result on it and
    /// leave the hold alone — `pipeline_status` is not written at all and the
    /// reason already in `flags` is untouched. The pipeline reaches this when a
    /// message an operator is holding finishes its chain: the data the
    /// per-stage writes used to leave behind still lands, the hold does not get
    /// released.
    AuditHeld,
}

impl PipelineOutcome {
    /// The `pipeline_status` this outcome lands the row on, or `None` when the
    /// outcome deliberately leaves the status column alone.
    pub fn status(&self) -> Option<&'static str> {
        match self {
            Self::Complete => Some("complete"),
            Self::Failed(_) => Some("failed"),
            Self::Dropped(_) => Some("dropped"),
            Self::Audit(_) => Some("audit"),
            Self::AuditHeld => None,
        }
    }

    /// The `error_message` this outcome carries, or `None` to leave the column
    /// exactly as it is — a completed or held message has no error.
    fn error(&self) -> Option<&str> {
        match self {
            Self::Failed(e) | Self::Dropped(e) => Some(e),
            Self::Complete | Self::Audit(_) | Self::AuditHeld => None,
        }
    }
}

/// Everything a message's run accumulated, gathered in memory while the message
/// is in flight and handed to [`DatabaseManager::write_terminal_outcome`] once at
/// the end. This is what the per-stage writes used to mirror into the row one
/// column at a time.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PipelineResult {
    /// The final processed text. `None` leaves `processed_message` alone.
    pub processed_message: Option<String>,
    /// When `pre_process` finished (its last module acked), ms since the epoch.
    pub pre_process_completed_at: Option<i64>,
    /// When `in_process` finished, ms since the epoch.
    pub in_process_completed_at: Option<i64>,
    /// Rendered audio: `(content type, bytes)`. `None` — or empty bytes —
    /// means the message carries no audio, and the row's existing `data_blob`
    /// and audio marker in `flags` are left untouched rather than clobbered.
    pub audio: Option<(String, Vec<u8>)>,
    /// Every `audio_type=<mime>` marker the run produced, in the order the
    /// stage writes used to append them. A message that rendered audio at two
    /// stages carries both markers, exactly as the per-stage `set_audio` calls
    /// left them in `flags`.
    pub audio_type_markers: Vec<String>,
}

/// Append `clause = ?N` to a SET list, binding `value` as the Nth parameter.
fn push_set(sets: &mut Vec<String>, args: &mut Vec<Value>, clause: &str, value: Value) {
    sets.push(format!("{} = ?{}", clause, args.len() + 1));
    args.push(value);
}

/// The lock guarding `DatabaseManager::local` is SERIALIZATION ONLY. It
/// guarantees the single turso connection is never driven by two operations at
/// once (turso 0.1.5's WAL panics if two read transactions overlap), but it does
/// NOT repair connection state: a turso panic leaves the connection internally
/// inconsistent, and a tokio Mutex is not poisoned by a panic, so the same
/// broken connection would be handed to every later operation. Repairing that
/// requires discarding the connection and opening a fresh one — see
/// [`DatabaseManager::locked`] and [`DatabaseManager::reopen_local`].
struct LocalGuard<'a> {
    inner: tokio::sync::MutexGuard<'a, Option<turso::Connection>>,
    needs_reopen: &'a AtomicBool,
}

impl std::ops::Deref for LocalGuard<'_> {
    type Target = Option<turso::Connection>;
    fn deref(&self) -> &Self::Target {
        &self.inner
    }
}

impl std::ops::DerefMut for LocalGuard<'_> {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.inner
    }
}

impl Drop for LocalGuard<'_> {
    fn drop(&mut self) {
        // A turso call panics while this guard is alive; the unwind runs this
        // Drop. Mark the connection as poisoned so the next `locked()` throws
        // it away and opens a fresh one instead of reusing a wedged connection.
        if std::thread::panicking() {
            self.needs_reopen.store(true, Ordering::SeqCst);
        }
    }
}

#[derive(Debug, Clone)]
pub struct DatabaseManager {
    config: DatabaseConfig,
    local: Arc<Mutex<Option<turso::Connection>>>,
    /// The merged, read-mostly archive connection (lazily opened). Rows that the
    /// scratch has rotated out live here. `None` when no archive is configured
    /// or it has not been opened yet.
    archive: Arc<Mutex<Option<turso::Connection>>>,
    /// Serializes use of the shared archive connection. Cloning the connection
    /// does not clone turso's read-transaction state: two archive queries
    /// running at once hit the same "cannot start a new read tx" WAL panic as
    /// the scratch, so every cached-archive operation holds this for its whole
    /// query (the `archive` Mutex above only guards lazy-open).
    archive_op: Arc<tokio::sync::Mutex<()>>,
    /// Serializes rotations so two ticks can never rotate concurrently, and so a
    /// rotation's scratch swap is atomic with respect to other rotations.
    rotate_lock: Arc<tokio::sync::Mutex<()>>,
    /// Set (during unwinding) when an operation panicked while holding `local`.
    /// The next [`Self::locked`] replaces the connection before handing it out.
    needs_reopen: Arc<AtomicBool>,
    /// Counts the calls this manager makes into the database layer. Test-only:
    /// the whole point of the consolidated write is how much a message costs, and
    /// the turso driver exposes no statement hook to count them from the outside
    /// — so every method takes its connection through [`Self::locked`] and the
    /// tests read the delta. (One call == one `locked()`; `set_audio` is two SQL
    /// statements under one call.) Compiled out of non-test builds entirely.
    #[cfg(test)]
    round_trips: Arc<std::sync::atomic::AtomicUsize>,
}

/// Build the timeline list SQL + bound args shared by the scratch and archive
/// variants of [`DatabaseManager::query_timeline`]. LIMIT/OFFSET are inlined as
/// literals (turso 0.1.5 fails on bound LIMIT/OFFSET); both are clamped i32, so
/// formatting them cannot inject.
fn build_timeline_query(
    timeline_id_uuid7: Option<&[u8]>,
    event_type: Option<i32>,
    platform: Option<&str>,
    user_uuid7: Option<&str>,
    kind: Option<&str>,
    command: Option<&str>,
    raw_prefix: Option<&str>,
    since_ms: Option<i64>,
    pipeline_status: Option<&str>,
    limit: i32,
    offset: i32,
) -> (String, Vec<Value>) {
    let mut limit = if limit <= 0 { 100 } else { limit.min(500) };
    let mut offset = offset.max(0);

    let mut sql = String::from(
        "SELECT uuid7, event_type, platform, raw_message, command, flags, data_blob, \
         user_uuid7, processed_message, error_message, persisted_at, pipeline_status \
         FROM timeline_events WHERE 1=1",
    );
    let mut args: Vec<Value> = Vec::new();

    if let Some(id) = timeline_id_uuid7 {
        sql.push_str(" AND uuid7 = ?");
        args.push(Value::Blob(id.to_vec()));
        // A single-event fetch ignores pagination.
        limit = 1;
        offset = 0;
    }
    if let Some(et) = event_type {
        sql.push_str(" AND event_type = ?");
        args.push(Value::Integer(et as i64));
    }
    if let Some(p) = platform {
        sql.push_str(" AND platform = ?");
        args.push(Value::Text(p.to_string()));
    }
    if let Some(u) = user_uuid7 {
        sql.push_str(" AND user_uuid7 = ?");
        args.push(Value::Text(u.to_string()));
    }
    if let Some(k) = kind {
        sql.push_str(" AND flags LIKE ?");
        args.push(Value::Text(format!("%{}%", k)));
    }
    if let Some(cmd) = command {
        sql.push_str(" AND command = ?");
        args.push(Value::Text(cmd.to_string()));
    }
    if let Some(prefix) = raw_prefix {
        sql.push_str(" AND raw_message LIKE ?");
        args.push(Value::Text(format!("{}%", prefix)));
    }
    if let Some(ts) = since_ms {
        sql.push_str(" AND persisted_at >= ?");
        args.push(Value::Integer(ts));
    }
    if let Some(ps) = pipeline_status {
        sql.push_str(" AND pipeline_status = ?");
        args.push(Value::Text(ps.to_string()));
    }
    sql.push_str(&format!(
        " ORDER BY persisted_at DESC LIMIT {} OFFSET {}",
        limit, offset
    ));

    (sql, args)
}

impl DatabaseManager {
    pub fn new(config: DatabaseConfig) -> Self {
        Self {
            config,
            local: Arc::new(Mutex::new(None)),
            archive: Arc::new(Mutex::new(None)),
            archive_op: Arc::new(tokio::sync::Mutex::new(())),
            rotate_lock: Arc::new(tokio::sync::Mutex::new(())),
            needs_reopen: Arc::new(AtomicBool::new(false)),
            #[cfg(test)]
            round_trips: Arc::new(std::sync::atomic::AtomicUsize::new(0)),
        }
    }

    /// The one door every call into the database goes through, so the tests can
    /// count them.
    ///
    /// If a previous operation panicked while holding the connection, the
    /// connection is discarded and a fresh one opened before the guard is
    /// handed out. This is what stops a single turso panic from wedging the DB
    /// permanently: the Mutex serializes access but cannot repair the
    /// connection, so the repair has to happen here.
    #[cfg(test)]
    async fn locked(&self) -> LocalGuard<'_> {
        self.round_trips
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        self.repair_after_panic().await;
        LocalGuard {
            inner: self.local.lock().await,
            needs_reopen: &self.needs_reopen,
        }
    }

    #[cfg(not(test))]
    async fn locked(&self) -> LocalGuard<'_> {
        self.repair_after_panic().await;
        LocalGuard {
            inner: self.local.lock().await,
            needs_reopen: &self.needs_reopen,
        }
    }

    /// If a prior operation panicked, replace the poisoned connection with a
    /// freshly opened one before it can be used again. Best effort: if the
    /// reopen fails the flag stays set and the next call retries.
    async fn repair_after_panic(&self) {
        if self.needs_reopen.load(Ordering::SeqCst) {
            let _ = self.reopen_local().await;
        }
    }

    /// Run a database operation in a panic-containing wrapper. A turso panic
    /// (e.g. the WAL's "cannot start a new read tx without ending an existing
    /// one", or a `todo!()` on unsupported SQL) unwinds through the operation;
    /// it is caught here, the connection is marked so the next `locked()`
    /// replaces it, and the caller gets an error instead of the process/task
    /// dying with a wedged DB.
    async fn contained<T, E, F>(&self, work: F) -> Result<T, E>
    where
        E: From<String>,
        F: std::future::Future<Output = Result<T, E>>,
    {
        use futures_util::FutureExt;
        match std::panic::AssertUnwindSafe(work).catch_unwind().await {
            Ok(result) => result,
            Err(_) => {
                // The guard's Drop already marked the connection for reopen
                // during the unwind; marking again is harmless and also covers
                // a panic that happened outside the guard. The next `locked()`
                // replaces the connection before it is used again.
                self.needs_reopen.store(true, Ordering::SeqCst);
                Err(E::from(
                    "database operation panicked; connection will be reopened".to_string(),
                ))
            }
        }
    }

    /// Test-only: read the call count and reset it to zero, so a test can measure
    /// exactly what happened between two points.
    #[cfg(test)]
    pub fn take_round_trips(&self) -> usize {
        self.round_trips
            .swap(0, std::sync::atomic::Ordering::SeqCst)
    }

    /// Test-only: panic while holding the DB lock, simulating a turso panic
    /// mid-query. Proves the poisoned connection is replaced (reopened) on the
    /// next operation instead of being reused forever.
    #[cfg(test)]
    pub async fn force_panic_while_locked(&self) {
        let _guard = self.locked().await;
        panic!("simulated turso panic while holding the DB lock");
    }

    /// Test-only: panic inside a `contained` operation while holding the DB lock,
    /// simulating a turso panic on one of the public read paths. The containment
    /// wrapper must turn it into an error instead of unwinding the caller.
    #[cfg(test)]
    pub async fn force_panic_in_contained_read(&self) -> Result<(), String> {
        self.contained(async {
            let _guard = self.locked().await;
            panic!("simulated turso panic inside a contained read");
            #[allow(unreachable_code)]
            Ok(())
        })
        .await
    }

    /// Test-only: run an arbitrary statement (e.g. to seed a row with an
    /// unexpected column type) through the same panic-containing path.
    #[cfg(test)]
    pub async fn exec_raw(&self, sql: &str) -> Result<(), Box<dyn std::error::Error>> {
        self.contained(async {
            let conn = self.locked().await;
            let conn = conn.as_ref().ok_or("Local database not initialized")?;
            conn.execute(sql, ()).await?;
            Ok(())
        })
        .await
    }

    /// True when a backup DB path is configured (and thus a backup is usable).
    pub fn backup_configured(&self) -> bool {
        self.config
            .remote_url
            .as_deref()
            .map(|p| !p.trim().is_empty())
            .unwrap_or(false)
    }

    /// Ensure the backup file's parent directory exists (0o700 on unix). Best
    /// effort — a failure surfaces via the copy/rename that follows. The default
    /// backup lives in the home directory, whose parent may not exist yet.
    fn ensure_backup_parent(backup_path: &str) {
        let path = std::path::Path::new(backup_path);
        let Some(parent) = path.parent() else { return };
        if parent.as_os_str().is_empty() {
            return;
        }
        let _ = std::fs::create_dir_all(parent);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(parent, std::fs::Permissions::from_mode(0o700));
        }
    }

    /// Size of the local timeline DB main file in bytes (the warning logic
    /// compares this against the configured target).
    pub fn db_size_bytes(&self) -> u64 {
        std::fs::metadata(&self.config.local_path)
            .map(|m| m.len())
            .unwrap_or(0)
    }

    /// The configured target size (MB) for the local DB.
    pub fn target_mb(&self) -> u32 {
        self.config.local_target_mb
    }

    /// The configured minimum severity (0.0–1.0) persisted to the timeline.
    pub fn log_min_severity(&self) -> f32 {
        self.config.log_min_severity
    }

    /// Whether the local timeline connection has been opened yet. `false` while
    /// the engine is BLOCKED on a missing timeline DB: `db_status` still works
    /// (it reads config, not the connection), but every query that touches the
    /// DB returns "Local database not initialized".
    pub async fn is_initialized(&self) -> bool {
        self.local.lock().await.is_some()
    }

    /// The size floor below which the startup integrity check is skipped.
    fn integrity_floor_bytes(&self) -> u64 {
        (self.config.integrity_check_min_mb as u64) * 1024 * 1024
    }

    /// Verify the local DB before turso opens it. A hard kill can tear a btree
    /// write and leave a DB that still OPENS but cannot be scanned/deleted from
    /// (turso then fails the hourly cull with `IdxDelete`). The old restore path
    /// only ran when opening failed, so it never saw this case.
    ///
    /// On corruption: restore a VERIFIED-CLEAN backup if one exists, otherwise
    /// move the corrupt file (and its -wal/-shm) aside and let `open_local`
    /// create a fresh empty DB. Nothing is deleted — the operator can still run
    /// `scripts/repair-timeline-db.sh`.
    async fn integrity_gate_on_open(&self) {
        if !self.config.integrity_check_on_open {
            return;
        }
        let path = &self.config.local_path;
        if path == Path::new(":memory:") {
            return;
        }
        let Ok(meta) = std::fs::metadata(path) else {
            return; // no file yet: a fresh DB
        };
        if !meta.is_file() || meta.len() < self.integrity_floor_bytes() {
            return;
        }
        match check_file_integrity(path).await {
            IntegrityVerdict::Clean => {}
            IntegrityVerdict::Corrupt(detail) => {
                eprintln!("[Database] STARTUP INTEGRITY CHECK FAILED: {detail}");
                if self.restore_clean_backup().await {
                    return;
                }
                self.move_corrupt_aside("failed the startup integrity check");
            }
            IntegrityVerdict::Skipped(reason) => {
                eprintln!("[Database] startup integrity check skipped: {reason}");
            }
        }
    }

    /// Replace the local DB with the backup, but ONLY after verifying the backup
    /// itself is clean. A backup is a plain copy of the live DB, so it can be
    /// corrupt too; blindly restoring it would trade one corrupt DB for another.
    /// The restore is written to a temp sibling and renamed into place so a
    /// failed copy cannot leave a half-written main file.
    async fn restore_clean_backup(&self) -> bool {
        let Some(bp) = self.config.remote_url.as_deref() else {
            return false;
        };
        if bp.trim().is_empty() {
            return false;
        }
        let backup = Path::new(bp);
        if !backup.is_file() {
            return false;
        }
        match check_file_integrity(backup).await {
            IntegrityVerdict::Clean => {}
            IntegrityVerdict::Corrupt(detail) => {
                eprintln!(
                    "[Database] backup at {bp} is ALSO CORRUPT ({detail}) — NOT restoring it"
                );
                return false;
            }
            IntegrityVerdict::Skipped(reason) => {
                eprintln!("[Database] cannot verify backup at {bp} ({reason}) — NOT restoring it");
                return false;
            }
        }

        eprintln!("[Database] restoring VERIFIED-CLEAN backup {bp} over the corrupt local DB");
        let local = self.config.local_path.to_string_lossy();
        // Stale sidecars for the corrupt local DB would be re-applied over the
        // restored file; drop them before the swap.
        let _ = std::fs::remove_file(format!("{local}-wal"));
        let _ = std::fs::remove_file(format!("{local}-shm"));

        let tmp = format!("{local}.restore.tmp");
        let _ = std::fs::remove_file(&tmp);
        if let Err(e) = std::fs::copy(backup, &tmp) {
            eprintln!("[Database] backup restore failed while copying: {e}");
            let _ = std::fs::remove_file(&tmp);
            return false;
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o600));
        }
        if let Err(e) = std::fs::rename(&tmp, &self.config.local_path) {
            eprintln!("[Database] backup restore failed while swapping in the snapshot: {e}");
            let _ = std::fs::remove_file(&tmp);
            return false;
        }
        eprintln!("[Database] backup restored; the corrupt local DB has been replaced");
        true
    }

    /// Move the local DB (and its -wal/-shm) out of the way so a fresh empty DB
    /// can be created. The original file is preserved for offline repair.
    fn move_corrupt_aside(&self, reason: &str) {
        let path = &self.config.local_path;
        if !path.is_file() {
            return;
        }
        let aside = format!("{}.corrupt.{}", path.to_string_lossy(), Self::now_ms());
        if let Err(e) = std::fs::rename(path, &aside) {
            eprintln!(
                "[Database] !! timeline DB {reason}, but moving it aside FAILED: {e}. \
                 The engine will stay blocked; run scripts/repair-timeline-db.sh."
            );
            return;
        }
        for suffix in ["-wal", "-shm"] {
            let src = format!("{}{suffix}", path.to_string_lossy());
            if Path::new(&src).exists() {
                let _ = std::fs::rename(&src, format!("{aside}{suffix}"));
            }
        }
        eprintln!(
            "[Database] !! TIMELINE DB {reason}: moved to {aside}. Starting with a FRESH EMPTY \
             database. Run scripts/repair-timeline-db.sh (engine stopped) to recover the old data."
        );
    }

    pub async fn initialize(&self) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
        // Catch a corrupt-but-openable DB before turso touches it. If it is
        // corrupt, this either restores a verified-clean backup or moves the
        // file aside so the open below creates a fresh DB.
        self.integrity_gate_on_open().await;

        // First boot with an archive configured: adopt the existing scratch as
        // the initial archive (preserving history) so the scratch starts fresh
        // and bounded. Runs after the integrity gate, so a clean scratch is what
        // gets adopted.
        self.migrate_existing_scratch_to_archive().await;

        // Open the local DB (the write buffer / queue). If it still cannot be
        // opened, try a verified-clean backup, then fall back to moving the
        // unusable file aside.
        let local_result = Self::open_local(&self.config.local_path).await;
        let conn = match local_result {
            Ok(c) => c,
            Err(open_err) => {
                if self.restore_clean_backup().await {
                    Self::open_local(&self.config.local_path).await?
                } else if self.config.local_path.is_file() {
                    self.move_corrupt_aside("could not be opened");
                    Self::open_local(&self.config.local_path).await?
                } else {
                    return Err(open_err);
                }
            }
        };

        {
            let mut local = self.locked().await;
            *local = Some(conn);
        }

        println!("[Database] Initialized at {:?}", self.config.local_path);

        if self.backup_configured() {
            // The default backup lives in the home directory; make sure its
            // parent exists before the first snapshot lands.
            if let Some(bp) = self.config.remote_url.as_deref() {
                Self::ensure_backup_parent(bp);
            }
            println!(
                "[Database] Backup enabled at {} (periodic snapshot)",
                self.config.remote_url.as_deref().unwrap_or("")
            );
        } else {
            println!("[Database] NO BACKUP SET — a corruption could mean TOTAL DATA LOSS");
        }

        Ok(())
    }

    async fn open_local(
        path: &std::path::Path,
    ) -> Result<turso::Connection, Box<dyn std::error::Error + Send + Sync>> {
        let db = turso::Builder::new_local(path.to_string_lossy().as_ref())
            .build()
            .await?;
        let conn = db.connect()?;
        conn.execute(CREATE_TIMELINE_EVENTS, ()).await?;
        conn.execute(CREATE_SYNCED_INDEX, ()).await?;
        conn.execute(CREATE_STATUS_INDEX, ()).await?;
        conn.execute(CREATE_PERSISTED_INDEX, ()).await?;
        conn.execute(CREATE_PLATFORM_STATUS_INDEX, ()).await?;
        conn.execute(CREATE_STATUS_USER_COMMAND_INDEX, ()).await?;
        conn.execute(CREATE_USER_PERSISTED_INDEX, ()).await?;
        conn.execute(CREATE_STREAM_STREAKS, ()).await?;
        // Best-effort: turso 0.1.5 may not support triggers. The engine query
        // gate is the guaranteed protection; the trigger adds a DB-level layer
        // when the engine supports it.
        if let Err(e) = conn.execute(CREATE_DELETE_AUDIT_TRIGGER, ()).await {
            eprintln!(
                "[Database] delete-audit immutability trigger NOT applied (turso may not support triggers): {e}"
            );
        }
        Ok(conn)
    }

    /// Replace the local connection with a fresh one. Used after a query
    /// panics: a turso/Limbo panic poisons the shared connection (even clones),
    /// so we discard it and reopen the DB file. Called automatically by
    /// [`Self::locked`] whenever the previous operation panicked, and directly
    /// by the containment wrapper [`Self::contained`].
    ///
    /// The poisoned connection is dropped before the replacement is opened so
    /// its file/WAL handles are released first. Locks `local` directly (never
    /// through `locked`) to avoid recursing back into the repair path.
    pub async fn reopen_local(&self) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
        {
            let mut local = self.local.lock().await;
            *local = None;
        }
        let fresh = Self::open_local(&self.config.local_path).await?;
        {
            let mut local = self.local.lock().await;
            *local = Some(fresh);
        }
        self.needs_reopen.store(false, Ordering::SeqCst);
        Ok(())
    }

    fn now_ms() -> i64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_millis() as i64)
            .unwrap_or(0)
    }

    /// Drain a [`turso::Rows`] to `Done`, returning the first drain error. Used
    /// on the error path so an aborted read cannot leak turso's single WAL read
    /// transaction (the next read would then panic).
    async fn drain_rows(&self, rows: &mut turso::Rows) -> Result<(), String> {
        loop {
            match rows.next().await {
                Ok(Some(_)) => {}
                Ok(None) => return Ok(()),
                Err(e) => {
                    // A failed drain can leave the read tx open; force a reopen
                    // before this connection is used again.
                    self.needs_reopen.store(true, Ordering::SeqCst);
                    return Err(format!("row drain failed: {}", e));
                }
            }
        }
    }

    /// Collect every remaining row through `f`, always draining the `Rows` to
    /// `Done`. If `f` fails (e.g. a column has an unexpected type) the rest of
    /// the rows are still drained best-effort before the error is returned, so
    /// an early exit cannot leave the WAL read transaction open.
    async fn collect_rows<T, F>(&self, rows: &mut turso::Rows, mut f: F) -> Result<Vec<T>, String>
    where
        F: FnMut(&turso::Row) -> Result<T, String>,
    {
        let mut out = Vec::new();
        loop {
            match rows.next().await {
                Ok(Some(row)) => match f(&row) {
                    Ok(v) => out.push(v),
                    Err(e) => {
                        let _ = self.drain_rows(rows).await;
                        return Err(e);
                    }
                },
                Ok(None) => return Ok(out),
                Err(e) => {
                    self.needs_reopen.store(true, Ordering::SeqCst);
                    return Err(format!("row read failed: {}", e));
                }
            }
        }
    }

    pub async fn insert_event(
        &self,
        uuid7: &[u8],
        event_type: i32,
        platform: &str,
        raw_data: &[u8],
        raw_message: &str,
        command: &str,
        flags: &str,
    ) -> Result<(), Box<dyn std::error::Error>> {
        self.contained(async {
            let conn = self.locked().await;
            let conn = conn.as_ref().ok_or("Local database not initialized")?;

            conn.execute(
                "INSERT INTO timeline_events (uuid7, schema_version, event_type, platform, raw_data, raw_message, command, flags, pipeline_status)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, 'queued')",
                turso::params![
                    uuid7,
                    SCHEMA_VERSION,
                    event_type,
                    platform,
                    raw_data,
                    raw_message,
                    command,
                    flags,
                ],
            ).await?;

            Ok(())
        })
        .await
    }

    /// The one write that ENDS a message: the final processed text, the audio,
    /// the stage-completion timestamps and the terminal status all land in a
    /// single round-trip. This replaces the twelve writes (fourteen calls into
    /// this layer — `set_audio` is two statements) the pipeline used to issue
    /// against the same row for one message through all three stages:
    /// `set_pipeline_status` at the start, `set_processed_message` / `set_audio` /
    /// `update_stage_completed` per stage, then the completion tail. The row ends
    /// up with exactly the same columns and values, it just stops being rewritten
    /// while the message is in flight.
    ///
    /// Two rules keep that equivalence:
    ///
    /// * A column the run never produced is left OUT of the SET list rather than
    ///   bound as NULL — so a message with no audio keeps whatever `data_blob` /
    ///   `flags` the row already had instead of being clobbered with empties.
    /// * `post_process_completed_at` / `persisted_at` are stamped by this write
    ///   and only for [`PipelineOutcome::Complete`]: they mean "the whole
    ///   pipeline ran", so a failed, dropped or held message must not get them —
    ///   exactly the contract the two `update_stage_completed` calls at the end
    ///   of the old completion path had.
    ///
    /// A row held for audit is never moved to 'complete'. The hold is the
    /// operator's queue item and only `release_audit` may release it, so a
    /// pipeline that finishes a held message must not publish it behind the
    /// operator's back; every other outcome lands exactly as it always did.
    pub async fn write_terminal_outcome(
        &self,
        uuid7: &[u8],
        outcome: &PipelineOutcome,
        result: &PipelineResult,
    ) -> Result<(), Box<dyn std::error::Error>> {
        self.contained(async {
        let now = Self::now_ms();
        let mut sets: Vec<String> = Vec::new();
        let mut args: Vec<Value> = Vec::new();

        // The terminal status. `AuditHeld` deliberately writes no status at all:
        // the row is already held and stays exactly as it is.
        if let Some(status) = outcome.status() {
            push_set(
                &mut sets,
                &mut args,
                "pipeline_status",
                Value::Text(status.to_string()),
            );
        }
        if let Some(error) = outcome.error() {
            push_set(
                &mut sets,
                &mut args,
                "error_message",
                Value::Text(error.to_string()),
            );
        }

        // What the run produced. `None` means "the run never got here".
        if let Some(processed) = &result.processed_message {
            push_set(
                &mut sets,
                &mut args,
                "processed_message",
                Value::Text(processed.clone()),
            );
        }
        if let Some(ts) = result.pre_process_completed_at {
            push_set(
                &mut sets,
                &mut args,
                "pre_process_completed_at",
                Value::Integer(ts),
            );
        }
        if let Some(ts) = result.in_process_completed_at {
            push_set(
                &mut sets,
                &mut args,
                "in_process_completed_at",
                Value::Integer(ts),
            );
        }
        if matches!(outcome, PipelineOutcome::Complete) {
            push_set(
                &mut sets,
                &mut args,
                "post_process_completed_at",
                Value::Integer(now),
            );
            push_set(&mut sets, &mut args, "persisted_at", Value::Integer(now));
        }

        // Audio: the bytes go in `data_blob` and the content type rides in
        // `flags` as `audio_type=<mime>`. Appending to the row's own flags —
        // rather than re-deriving the whole string in memory — is what lets one
        // statement serve a normal row and a HELD one, whose `flags` column is
        // the operator's hold reason and must survive. The join reproduces
        // `set_audio`'s output exactly, empty-flags case included.
        let audio = result
            .audio
            .as_ref()
            .filter(|(_, bytes)| !bytes.is_empty() && !result.audio_type_markers.is_empty());
        match audio {
            Some((_, bytes)) => {
                push_set(
                    &mut sets,
                    &mut args,
                    "data_blob",
                    Value::Blob(bytes.clone()),
                );
                let joined = args.len() + 1;
                sets.push(format!(
                    "flags = CASE WHEN flags IS NULL OR flags = '' THEN ?{joined} ELSE flags || ',' || ?{joined} END"
                ));
                args.push(Value::Text(result.audio_type_markers.join(",")));
            }
            None => {
                if let PipelineOutcome::Audit(reason) = outcome {
                    push_set(&mut sets, &mut args, "flags", Value::Text(reason.clone()));
                }
            }
        }

        // Nothing to say — an `AuditHeld` write for a row whose in-memory state
        // is already gone. A bare `SET` is not a statement, and the row needs no
        // change, so don't spend a round-trip on it.
        if sets.is_empty() {
            return Ok(());
        }

        let uuid_arg = args.len() + 1;
        args.push(Value::Blob(uuid7.to_vec()));
        let mut sql = format!(
            "UPDATE timeline_events SET {} WHERE uuid7 = ?{}",
            sets.join(", "),
            uuid_arg
        );
        if matches!(outcome, PipelineOutcome::Complete) {
            sql.push_str(" AND pipeline_status <> 'audit'");
        }

        let conn = self.locked().await;
        let conn = conn.as_ref().ok_or("Local database not initialized")?;
        conn.execute(&sql, args).await?;

        Ok(())
        })
        .await
    }

    /// Insert a timeline archival event that is already 'complete' and marked
    /// as synced, so the message-pipeline queue and the remote sync never touch
    /// it. Used for module lifecycle logging and outbound platform messages
    /// (SendToPlatforms) so the actor who sent them is recorded in the timeline.
    /// `command` distinguishes the event's semantic kind (e.g.
    /// "module_lifecycle" for connect/disconnect/log, "send_to_platforms" for
    /// outbound sends, "test_archive" for compliance results).
    pub async fn insert_archival_event(
        &self,
        platform: &str,
        command: &str,
        raw_message: &str,
        flags: &str,
    ) -> Result<(), Box<dyn std::error::Error>> {
        self.contained(async {
        let conn = self.locked().await;
        let conn = conn.as_ref().ok_or("Local database not initialized")?;

        let uuid7 = Uuid::now_v7().as_bytes().to_vec();
        let now = Self::now_ms();

        conn.execute(
            "INSERT INTO timeline_events (uuid7, schema_version, event_type, platform, raw_message, command, flags, pipeline_status, synced_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, 'complete', ?8)",
            turso::params![
                uuid7.as_slice(),
                SCHEMA_VERSION,
                5, // event_type = 5 (user message)
                platform,
                raw_message,
                command,
                flags,
                now,
            ],
        ).await?;

        Ok(())
        })
        .await
    }

    /// Record a score delta as a lightweight `command='score'` timeline event so
    /// a user's "score earned" can be bucketed over time. `user_uuid7` and
    /// `persisted_at` are set (unlike [`Self::insert_archival_event`]) because the
    /// user-activity chart groups by user and timestamp.
    pub async fn insert_score_event(
        &self,
        platform: &str,
        user_uuid7: &str,
        kind: &str,
        delta: i32,
        reason: &str,
    ) -> Result<(), Box<dyn std::error::Error>> {
        self.contained(async {
        let conn = self.locked().await;
        let conn = conn.as_ref().ok_or("Local database not initialized")?;

        let uuid7 = Uuid::now_v7().as_bytes().to_vec();
        let now = Self::now_ms();
        let flags = serde_json::json!({
            "kind": kind,
            "delta": delta,
            "reason": reason,
        })
        .to_string();

        conn.execute(
            "INSERT INTO timeline_events (uuid7, schema_version, event_type, platform, raw_message, command, flags, user_uuid7, pipeline_status, synced_at, persisted_at)
             VALUES (?1, ?2, 5, ?3, '', 'score', ?4, ?5, 'complete', ?6, ?6)",
            turso::params![uuid7.as_slice(), SCHEMA_VERSION, platform, flags, user_uuid7, now],
        )
        .await?;

        Ok(())
        })
        .await
    }

    /// One user's timeline activity over a time window, as `(persisted_at,
    /// event_type, command, flags)` rows. Covers chat messages (`event_type=1`)
    /// and score events (`command='score'`). The caller buckets and classifies
    /// them. Bound-parameterised so the user uuid is never string-interpolated.
    pub async fn user_activity_rows(
        &self,
        user_uuid7: &str,
        since_ms: i64,
        until_ms: i64,
    ) -> Result<Vec<(i64, i32, String, String)>, String> {
        self.contained(async {
            let conn = self.locked().await;
            let conn = conn.as_ref().ok_or("Local database not initialized")?;
            self.user_activity_rows_on(conn, user_uuid7, since_ms, until_ms)
                .await
        })
        .await
    }

    /// [`Self::user_activity_rows`] against the merged archive (read-mostly).
    pub async fn user_activity_rows_archive(
        &self,
        user_uuid7: &str,
        since_ms: i64,
        until_ms: i64,
    ) -> Result<Vec<(i64, i32, String, String)>, String> {
        self.contained(async {
            let _archive_op = self.archive_op.lock().await;
            let Some(conn) = self.archive_conn().await.map_err(|e| e.to_string())? else {
                return Ok(Vec::new());
            };
            self.user_activity_rows_on(&conn, user_uuid7, since_ms, until_ms)
                .await
        })
        .await
    }

    async fn user_activity_rows_on(
        &self,
        conn: &turso::Connection,
        user_uuid7: &str,
        since_ms: i64,
        until_ms: i64,
    ) -> Result<Vec<(i64, i32, String, String)>, String> {
        let mut rows = conn
            .query(
                "SELECT persisted_at, event_type, command, flags FROM timeline_events \
                 WHERE user_uuid7 = ?1 AND persisted_at >= ?2 AND persisted_at <= ?3 \
                 AND (event_type = 1 OR command = 'score') \
                 ORDER BY persisted_at ASC",
                turso::params![user_uuid7, since_ms, until_ms],
            )
            .await
            .map_err(|e| format!("user_activity query failed: {}", e))?;
        self.collect_rows(&mut rows, |row| {
            let persisted_at: i64 = row.get(0).unwrap_or(0);
            let event_type: i32 = row.get(1).unwrap_or(0);
            let command: Option<String> = row.get(2).ok();
            let flags: Option<String> = row.get(3).ok();
            Ok((
                persisted_at,
                event_type,
                command.unwrap_or_default(),
                flags.unwrap_or_default(),
            ))
        })
        .await
    }

    /// Most recent persisted chat-message timestamp for a user, checking both
    /// the scratch DB and the archive (whichever has the later event).
    pub async fn last_message_at_ms(&self, user_uuid7: &str) -> Result<Option<i64>, String> {
        if user_uuid7.trim().is_empty() {
            return Ok(None);
        }
        let local = self
            .contained(async {
                let conn = self.locked().await;
                let conn = conn.as_ref().ok_or("Local database not initialized")?;
                self.last_message_at_ms_on(conn, user_uuid7).await
            })
            .await?;
        let archived = self
            .contained(async {
                let _archive_op = self.archive_op.lock().await;
                let Some(conn) = self.archive_conn().await.map_err(|e| e.to_string())? else {
                    return Ok(None);
                };
                self.last_message_at_ms_on(&conn, user_uuid7).await
            })
            .await
            .unwrap_or(None);
        Ok(match (local, archived) {
            (Some(a), Some(b)) => Some(a.max(b)),
            (a, b) => a.or(b),
        })
    }

    async fn last_message_at_ms_on(
        &self,
        conn: &turso::Connection,
        user_uuid7: &str,
    ) -> Result<Option<i64>, String> {
        let mut rows = conn
            .query(
                "SELECT MAX(persisted_at) FROM timeline_events \
                 WHERE user_uuid7 = ?1 AND event_type = 1 AND persisted_at IS NOT NULL",
                turso::params![user_uuid7],
            )
            .await
            .map_err(|e| format!("last_message query failed: {}", e))?;
        match rows.next().await.map_err(|e| format!("last_message row failed: {}", e))? {
            Some(row) => Ok(row.get::<Option<i64>>(0).unwrap_or(None)),
            None => Ok(None),
        }
    }

    pub async fn update_stage_completed(
        &self,
        uuid7: &[u8],
        stage: &str,
    ) -> Result<(), Box<dyn std::error::Error>> {
        self.contained(async {
        let field = match stage {
            "pre_process" => "pre_process_completed_at",
            "in_process" => "in_process_completed_at",
            "post_process" => "post_process_completed_at",
            "persisted" => "persisted_at",
            _ => return Err(format!("Unknown stage: {}", stage).into()),
        };

        let now = Self::now_ms();
        let conn = self.locked().await;
        let conn = conn.as_ref().ok_or("Local database not initialized")?;

        let sql = format!("UPDATE timeline_events SET {} = ?1 WHERE uuid7 = ?2", field);
        conn.execute(&sql, turso::params![now, uuid7]).await?;

        Ok(())
        })
        .await
    }

    pub async fn set_pipeline_status(
        &self,
        uuid7: &[u8],
        status: &str,
    ) -> Result<(), Box<dyn std::error::Error>> {
        self.contained(async {
        let conn = self.locked().await;
        let conn = conn.as_ref().ok_or("Local database not initialized")?;

        conn.execute(
            "UPDATE timeline_events SET pipeline_status = ?1 WHERE uuid7 = ?2",
            turso::params![status, uuid7],
        )
        .await?;

        Ok(())
        })
        .await
    }

    pub async fn set_error(
        &self,
        uuid7: &[u8],
        error: &str,
    ) -> Result<(), Box<dyn std::error::Error>> {
        self.contained(async {
        let conn = self.locked().await;
        let conn = conn.as_ref().ok_or("Local database not initialized")?;

        conn.execute(
            "UPDATE timeline_events SET error_message = ?1, pipeline_status = 'failed' WHERE uuid7 = ?2",
            turso::params![error, uuid7],
        ).await?;

        Ok(())
        })
        .await
    }

    pub async fn set_processed_message(
        &self,
        uuid7: &[u8],
        processed: &str,
    ) -> Result<(), Box<dyn std::error::Error>> {
        self.contained(async {
        let conn = self.locked().await;
        let conn = conn.as_ref().ok_or("Local database not initialized")?;

        conn.execute(
            "UPDATE timeline_events SET processed_message = ?1 WHERE uuid7 = ?2",
            turso::params![processed, uuid7],
        )
        .await?;

        Ok(())
        })
        .await
    }

    pub async fn set_user_uuid(
        &self,
        uuid7: &[u8],
        user_uuid: &str,
    ) -> Result<(), Box<dyn std::error::Error>> {
        self.contained(async {
        let conn = self.locked().await;
        let conn = conn.as_ref().ok_or("Local database not initialized")?;

        conn.execute(
            "UPDATE timeline_events SET user_uuid7 = ?1 WHERE uuid7 = ?2 AND user_uuid7 IS NULL",
            turso::params![user_uuid, uuid7],
        )
        .await?;

        Ok(())
        })
        .await
    }

    pub async fn set_data_blob(
        &self,
        uuid7: &[u8],
        data: &[u8],
    ) -> Result<(), Box<dyn std::error::Error>> {
        self.contained(async {
        let conn = self.locked().await;
        let conn = conn.as_ref().ok_or("Local database not initialized")?;

        conn.execute(
            "UPDATE timeline_events SET data_blob = ?1 WHERE uuid7 = ?2",
            turso::params![data, uuid7],
        )
        .await?;

        Ok(())
        })
        .await
    }

    pub async fn set_flags(
        &self,
        uuid7: &[u8],
        flags: &str,
    ) -> Result<(), Box<dyn std::error::Error>> {
        self.contained(async {
        let conn = self.locked().await;
        let conn = conn.as_ref().ok_or("Local database not initialized")?;

        conn.execute(
            "UPDATE timeline_events SET flags = ?1 WHERE uuid7 = ?2",
            turso::params![flags, uuid7],
        )
        .await?;

        Ok(())
        })
        .await
    }

    /// Store rendered audio on a message: the bytes go in `data_blob` and the
    /// content type rides in the `flags` column as `audio_type=<mime>`, so the
    /// web UI / displays can retrieve it later.
    pub async fn set_audio(
        &self,
        uuid7: &[u8],
        audio_type: &str,
        audio: &[u8],
    ) -> Result<(), Box<dyn std::error::Error>> {
        self.contained(async {
            let conn = self.locked().await;
            let conn = conn.as_ref().ok_or("Local database not initialized")?;

            // Append the content type to any existing flags.
            let mut existing_flags = conn
                .query(
                    "SELECT flags FROM timeline_events WHERE uuid7 = ?1",
                    turso::params![uuid7],
                )
                .await?;
            let mut flags = String::new();
            // Drain to `Done`: a `Rows` abandoned mid-step leaks turso's single
            // WAL read transaction and the next read panics.
            while let Some(row) = existing_flags.next().await? {
                if let Ok(f) = row.get::<String>(0) {
                    flags = f;
                }
            }
            drop(existing_flags);
            let audio_marker = format!("audio_type={}", audio_type);
            if !flags.split(',').any(|p| p == audio_marker) {
                if !flags.is_empty() {
                    flags.push(',');
                }
                flags.push_str(&audio_marker);
            }

            conn.execute(
                "UPDATE timeline_events SET data_blob = ?1, flags = ?2 WHERE uuid7 = ?3",
                turso::params![audio, flags, uuid7],
            )
            .await?;

            Ok(())
        })
        .await
    }

    /// Fetch a message's rendered audio (content type, bytes) if it has any.
    pub async fn get_audio(
        &self,
        uuid7: &[u8],
    ) -> Result<Option<(String, Vec<u8>)>, Box<dyn std::error::Error>> {
        self.contained(async {
            let conn = self.locked().await;
            let conn = conn.as_ref().ok_or("Local database not initialized")?;

            let mut rows = conn
                .query(
                    "SELECT data_blob, flags FROM timeline_events WHERE uuid7 = ?1",
                    turso::params![uuid7],
                )
                .await?;
            let mut out = None;
            if let Some(row) = rows.next().await? {
                let blob: Option<Vec<u8>> = row.get(0).unwrap_or(None);
                let flags: String = row.get(1).unwrap_or_default();
                if let Some(bytes) = blob
                    && !bytes.is_empty()
                {
                    let audio_type = flags
                        .split(',')
                        .find_map(|p| p.strip_prefix("audio_type="))
                        .unwrap_or("audio/mpeg")
                        .to_string();
                    out = Some((audio_type, bytes));
                }
            }
            // Drain any remaining rows so the read transaction is ended before
            // the guard (and the connection) is returned.
            while rows.next().await?.is_some() {}
            Ok(out)
        })
        .await
    }

    pub async fn mark_synced(&self, uuid7s: &[Vec<u8>]) -> Result<(), Box<dyn std::error::Error>> {
        self.contained(async {
        let conn = self.locked().await;
        let conn = conn.as_ref().ok_or("Local database not initialized")?;
        let now = Self::now_ms();

        for uuid in uuid7s {
            conn.execute(
                "UPDATE timeline_events SET synced_at = ?1 WHERE uuid7 = ?2",
                turso::params![now, uuid.as_slice()],
            )
            .await?;
        }

        Ok(())
        })
        .await
    }

    pub async fn get_next_queued(&self) -> Result<Option<Vec<u8>>, Box<dyn std::error::Error>> {
        self.contained(async {
            let conn = self.locked().await;
            let conn = conn.as_ref().ok_or("Local database not initialized")?;

            let mut rows = conn.query(
                "SELECT uuid7 FROM timeline_events WHERE pipeline_status = 'queued' ORDER BY uuid7 ASC LIMIT 1",
                (),
            ).await?;

            let out = if let Some(row) = rows.next().await? {
                let uuid7: Vec<u8> = row.get(0)?;
                Some(uuid7)
            } else {
                None
            };
            // Drain to `Done` so the read transaction is not left open.
            while rows.next().await?.is_some() {}
            Ok(out)
        })
        .await
    }

    pub async fn get_incomplete(&self) -> Result<Vec<Vec<u8>>, Box<dyn std::error::Error>> {
        self.contained(async {
        let conn = self.locked().await;
        let conn = conn.as_ref().ok_or("Local database not initialized")?;

        let mut rows = conn.query(
            "SELECT uuid7 FROM timeline_events WHERE pipeline_status IN ('queued', 'processing') AND synced_at IS NULL ORDER BY uuid7 ASC",
            (),
        ).await?;

        let results = self
            .collect_rows(&mut rows, |row| {
                row.get::<Vec<u8>>(0)
                    .map_err(|e| format!("get_incomplete row decode failed: {}", e))
            })
            .await?;

        Ok(results)
        })
        .await
    }

    pub async fn get_unsynced_count(&self) -> Result<i32, Box<dyn std::error::Error>> {
        self.contained(async {
            let conn = self.locked().await;
            let conn = conn.as_ref().ok_or("Local database not initialized")?;

            let mut rows = conn.query(
                "SELECT COUNT(*) FROM timeline_events WHERE synced_at IS NULL AND pipeline_status = 'complete'",
                (),
            ).await?;

            let out = if let Some(row) = rows.next().await? {
                let count: i64 = row.get(0)?;
                count as i32
            } else {
                0
            };
            // Drain to `Done` so the read transaction is not left open.
            while rows.next().await?.is_some() {}
            Ok(out)
        })
        .await
    }

    pub async fn get_event_as_json(
        &self,
        uuid7: &[u8],
    ) -> Result<Option<String>, Box<dyn std::error::Error>> {
        self.contained(async {
            let conn = self.locked().await;
            let conn = conn.as_ref().ok_or("Local database not initialized")?;

            let mut rows = conn.query(
                "SELECT schema_version, event_type, platform, raw_message, command, flags, user_uuid7, processed_message, error_message, pre_process_completed_at, in_process_completed_at, post_process_completed_at, persisted_at, pipeline_status, synced_at FROM timeline_events WHERE uuid7 = ?1",
                turso::params![uuid7],
            ).await?;

            let mut out = None;
            if let Some(row) = rows.next().await? {
                let schema_version: i32 = row.get(0)?;
                let event_type: i32 = row.get(1)?;
                let platform: Option<String> = row.get(2)?;
                let raw_message: String = row.get(3)?;
                let command: Option<String> = row.get(4)?;
                let flags: Option<String> = row.get(5)?;
                let user_uuid7: Option<String> = row.get(6)?;
                let processed_message: Option<String> = row.get(7)?;
                let error_message: Option<String> = row.get(8)?;
                let pre: Option<i64> = row.get(9)?;
                let in_p: Option<i64> = row.get(10)?;
                let post: Option<i64> = row.get(11)?;
                let persisted: Option<i64> = row.get(12)?;
                let status: String = row.get(13)?;
                let synced: Option<i64> = row.get(14)?;

                let json = serde_json::json!({
                    "schema_version": schema_version,
                    "event_type": event_type,
                    "platform": platform,
                    "raw_message": raw_message,
                    "command": command,
                    "flags": flags,
                    "user_uuid7": user_uuid7,
                    "processed_message": processed_message,
                    "error_message": error_message,
                    "pre_process_completed_at": pre,
                    "in_process_completed_at": in_p,
                    "post_process_completed_at": post,
                    "persisted_at": persisted,
                    "pipeline_status": status,
                    "synced_at": synced,
                });

                out = Some(serde_json::to_string(&json)?);
            }
            // Drain to `Done` so the read transaction is not left open.
            while rows.next().await?.is_some() {}
            Ok(out)
        })
        .await
    }

    /// Query timeline events by filter. `None`/empty filters mean "any". Only
    /// read-only SQL is built, from a fixed set of columns, with bound
    /// parameters — never string-concatenated input. Returns JSON rows.
    #[allow(clippy::too_many_arguments)]
    pub async fn query_timeline(
        &self,
        timeline_id_uuid7: Option<&[u8]>,
        event_type: Option<i32>,
        platform: Option<&str>,
        user_uuid7: Option<&str>,
        kind: Option<&str>,
        command: Option<&str>,
        raw_prefix: Option<&str>,
        since_ms: Option<i64>,
        pipeline_status: Option<&str>,
        limit: i32,
        offset: i32,
    ) -> Result<String, String> {
        self.contained(async {
            let conn = self.locked().await;
            let conn = conn.as_ref().ok_or("Local database not initialized")?;
            let (sql, args) = build_timeline_query(
                timeline_id_uuid7,
                event_type,
                platform,
                user_uuid7,
                kind,
                command,
                raw_prefix,
                since_ms,
                pipeline_status,
                limit,
                offset,
            );
            self.collect_timeline_rows(conn, &sql, args).await
        })
        .await
    }

    /// [`Self::query_timeline`] against the merged archive (read-mostly). Returns
    /// an empty array when no archive is configured.
    #[allow(clippy::too_many_arguments)]
    pub async fn query_timeline_archive(
        &self,
        timeline_id_uuid7: Option<&[u8]>,
        event_type: Option<i32>,
        platform: Option<&str>,
        user_uuid7: Option<&str>,
        kind: Option<&str>,
        command: Option<&str>,
        raw_prefix: Option<&str>,
        since_ms: Option<i64>,
        pipeline_status: Option<&str>,
        limit: i32,
        offset: i32,
    ) -> Result<String, String> {
        self.contained(async {
            let _archive_op = self.archive_op.lock().await;
            let Some(conn) = self.archive_conn().await.map_err(|e| e.to_string())? else {
                return Ok("[]".to_string());
            };
            let (sql, args) = build_timeline_query(
                timeline_id_uuid7,
                event_type,
                platform,
                user_uuid7,
                kind,
                command,
                raw_prefix,
                since_ms,
                pipeline_status,
                limit,
                offset,
            );
            self.collect_timeline_rows(&conn, &sql, args).await
        })
        .await
    }

    /// Collect timeline rows into the JSON shape the timeline viewer expects.
    async fn collect_timeline_rows(
        &self,
        conn: &turso::Connection,
        sql: &str,
        args: Vec<Value>,
    ) -> Result<String, String> {
        let mut rows = conn
            .query(sql, turso::params_from_iter(args))
            .await
            .map_err(|e| format!("timeline query failed: {}", e))?;

        let out = self
            .collect_rows(&mut rows, |row| {
                let uuid7: Option<Vec<u8>> = row.get(0).ok();
                let event_type: i32 = row.get(1).unwrap_or(0);
                let platform: Option<String> = row.get(2).ok();
                let raw_message: String = row.get(3).unwrap_or_default();
                let command: Option<String> = row.get(4).ok();
                let flags: Option<String> = row.get(5).ok();
                let data_blob: Option<Vec<u8>> = row.get(6).ok();
                let user_uuid7: Option<String> = row.get(7).ok();
                let processed_message: Option<String> = row.get(8).ok();
                let error_message: Option<String> = row.get(9).ok();
                let persisted_at: Option<i64> = row.get(10).ok();
                let pipeline_status: Option<String> = row.get(11).ok();

                let id_hex = uuid7
                    .as_deref()
                    .and_then(|b| uuid::Uuid::from_slice(b).ok())
                    .map(|u| u.to_string())
                    .unwrap_or_default();
                Ok(serde_json::json!({
                    "timeline_id_uuid7": id_hex,
                    "event_type": event_type,
                    "platform": platform,
                    "raw_message": raw_message,
                    "command": command,
                    "flags": flags,
                    "data_blob": data_blob,
                    "user_uuid7": user_uuid7,
                    "processed_message": processed_message,
                    "error_message": error_message,
                    "persisted_at": persisted_at,
                    "pipeline_status": pipeline_status,
                }))
            })
            .await?;

        serde_json::to_string(&out).map_err(|e| format!("json encode failed: {}", e))
    }

    /// Execute an arbitrary read-only SQL query and return results as JSON.
    /// Returns an array of objects where keys are column names and values are the cell values.
    pub async fn execute_query(&self, sql: &str) -> Result<String, String> {
        // Return a `String` error (Send) so callers can run this in a contained
        // task that catches turso/Limbo panics on unsupported SQL.
        //
        // Hold the shared DB lock for the WHOLE query. turso 0.1.5's WAL panics
        // with "cannot start a new read tx without ending an existing one" when
        // two read transactions overlap, and the engine issues reads from
        // several tasks at once (the TUI's `stats` poll, timeline reads, the
        // message hot path, the periodic WAL checkpoint). The Mutex is
        // SERIALIZATION ONLY: it is not poisoned by a panic and it does not
        // repair the connection, so a panic leaves the shared connection wedged
        // and every later read panics. The `contained` wrapper below catches
        // that panic and reopens a fresh connection, so one bad query cannot
        // take the timeline DB down.
        let run = async {
            let guard = self.locked().await;
            let conn = guard.as_ref().ok_or("Local database not initialized")?;
            self.query_json(conn, sql).await
        };
        self.contained(run).await
    }

    /// Like [`Self::execute_query`] but against the merged archive (read-mostly).
    /// Returns an empty array when no archive is configured.
    pub async fn execute_query_archive(&self, sql: &str) -> Result<String, String> {
        let run = async {
            let _archive_op = self.archive_op.lock().await;
            let Some(conn) = self.archive_conn().await.map_err(|e| e.to_string())? else {
                return Ok("[]".to_string());
            };
            self.query_json(&conn, sql).await
        };
        self.contained(run).await
    }

    /// Run a read-only SQL query on `conn` and return rows as a JSON array of
    /// objects (column name -> value).
    async fn query_json(&self, conn: &turso::Connection, sql: &str) -> Result<String, String> {
        let mut stmt = conn.prepare(sql).await.map_err(|e| e.to_string())?;
        let columns: Vec<String> = stmt.columns().iter().map(|c| c.name().to_string()).collect();
        let mut rows = stmt.query(()).await.map_err(|e| e.to_string())?;

        let results = self
            .collect_rows(&mut rows, |row| {
                let mut map = serde_json::Map::new();
                let col_count = row.column_count();
                for i in 0..col_count {
                    let name = columns
                        .get(i)
                        .cloned()
                        .unwrap_or_else(|| format!("col_{}", i));
                    let val = row
                        .get_value(i)
                        .map_err(|e| format!("query_json column decode failed: {}", e))?;
                    match val {
                        Value::Integer(n) => {
                            map.insert(name, serde_json::Value::Number(n.into()));
                        }
                        Value::Real(f) => {
                            if let Some(num) = serde_json::Number::from_f64(f) {
                                map.insert(name, serde_json::Value::Number(num));
                            } else {
                                map.insert(name, serde_json::Value::Null);
                            }
                        }
                        Value::Text(s) => {
                            map.insert(name, serde_json::Value::String(s));
                        }
                        Value::Blob(b) => {
                            map.insert(
                                name,
                                serde_json::Value::String(String::from_utf8_lossy(&b).to_string()),
                            );
                        }
                        Value::Null => {
                            map.insert(name, serde_json::Value::Null);
                        }
                    }
                }
                Ok(serde_json::Value::Object(map))
            })
            .await?;

        serde_json::to_string(&results).map_err(|e| format!("json encode failed: {}", e))
    }

    /// Fan out a single aggregate SQL query across the scratch and the archive,
    /// summing an integer `n` column from each. Correct for `COUNT(*)`-style
    /// queries where the two partitions are disjoint (rotation never overlaps).
    pub async fn fanout_sum(&self, sql: &str) -> Result<i64, String> {
        let local = self.execute_query(sql).await.unwrap_or_else(|_| "[]".into());
        let archive = self.execute_query_archive(sql).await.unwrap_or_else(|_| "[]".into());
        let mut total = 0i64;
        for part in [local, archive] {
            if let Some(arr) = serde_json::from_str::<serde_json::Value>(&part)
                .ok()
                .and_then(|v| v.as_array().cloned())
            {
                for row in arr {
                    if let Some(n) = row.get("n").and_then(|x| x.as_i64()) {
                        total += n;
                    }
                }
            }
        }
        Ok(total)
    }

    /// Fan out a `GROUP BY <col>` count query across the scratch and archive,
    /// merging the per-key counts. Returns `[(key, count), ...]`.
    pub async fn fanout_group_counts(
        &self,
        sql: &str,
        key_col: &str,
    ) -> Result<Vec<(String, i64)>, String> {
        let mut totals: std::collections::BTreeMap<String, i64> = std::collections::BTreeMap::new();
        for part in [self.execute_query(sql).await, self.execute_query_archive(sql).await] {
            let Ok(v) = part.and_then(|s| serde_json::from_str::<serde_json::Value>(&s).map_err(|e| e.to_string())) else {
                continue;
            };
            let Some(arr) = v.as_array() else { continue };
            for row in arr {
                let key = row.get(key_col).and_then(|k| k.as_str()).unwrap_or("").to_string();
                let n = row.get("n").and_then(|x| x.as_i64()).unwrap_or(0);
                *totals.entry(key).or_insert(0) += n;
            }
        }
        Ok(totals.into_iter().collect())
    }

    /// Fan out `COUNT(DISTINCT user_uuid7)` across the scratch and archive by
    /// unioning the distinct user ids (a user may appear in both partitions).
    pub async fn fanout_distinct_users(&self) -> Result<i64, String> {
        const SQL: &str = "SELECT DISTINCT user_uuid7 FROM timeline_events WHERE user_uuid7 != '' AND user_uuid7 IS NOT NULL AND pipeline_status != 'audit'";
        let mut set: std::collections::HashSet<String> = std::collections::HashSet::new();
        for part in [self.execute_query(SQL).await, self.execute_query_archive(SQL).await] {
            let Ok(v) =
                part.and_then(|s| serde_json::from_str::<serde_json::Value>(&s).map_err(|e| e.to_string()))
            else {
                continue;
            };
            if let Some(arr) = v.as_array() {
                for row in arr {
                    if let Some(u) = row.get("user_uuid7").and_then(|x| x.as_str()) {
                        set.insert(u.to_string());
                    }
                }
            }
        }
        Ok(set.len() as i64)
    }

    /// Fan out a `SELECT MIN(<col>) AS m ...` query: the minimum across both
    /// partitions.
    pub async fn fanout_min(&self, sql: &str) -> Result<Option<i64>, String> {
        let mut min: Option<i64> = None;
        for part in [self.execute_query(sql).await, self.execute_query_archive(sql).await] {
            let Ok(v) =
                part.and_then(|s| serde_json::from_str::<serde_json::Value>(&s).map_err(|e| e.to_string()))
            else {
                continue;
            };
            if let Some(arr) = v.as_array() {
                for row in arr {
                    if let Some(m) = row.get("m").and_then(|x| x.as_i64()) {
                        min = Some(min.map_or(m, |cur| cur.min(m)));
                    }
                }
            }
        }
        Ok(min)
    }

    /// Fan out a `(bucket, platform) -> COUNT(*)` chart query, merging the two
    /// partitions by summing `n` per (bucket, platform).
    pub async fn fanout_chart(&self, sql: &str) -> Result<Vec<serde_json::Value>, String> {
        let mut merged: std::collections::BTreeMap<(i64, String), i64> =
            std::collections::BTreeMap::new();
        for part in [self.execute_query(sql).await, self.execute_query_archive(sql).await] {
            let Ok(v) =
                part.and_then(|s| serde_json::from_str::<serde_json::Value>(&s).map_err(|e| e.to_string()))
            else {
                continue;
            };
            if let Some(arr) = v.as_array() {
                for row in arr {
                    let bucket = row.get("bucket").and_then(|x| x.as_i64()).unwrap_or(0);
                    let platform = row
                        .get("platform")
                        .and_then(|x| x.as_str())
                        .unwrap_or("")
                        .to_string();
                    let n = row.get("n").and_then(|x| x.as_i64()).unwrap_or(0);
                    *merged.entry((bucket, platform)).or_insert(0) += n;
                }
            }
        }
        let mut out = Vec::new();
        for ((bucket, platform), n) in merged {
            out.push(serde_json::json!({"bucket": bucket, "platform": platform, "n": n}));
        }
        Ok(out)
    }


    /// Mark every 'processing' row as failed with the given reason. Returns the
    /// number of rows updated.
    ///
    /// NOTHING THIS ENGINE WRITES IS EVER 'processing' ANY MORE, so this sweep
    /// has no rows of its own to act on: a message is inserted 'queued' and
    /// stays 'queued' until the single terminal write at the end of its chain
    /// (see [`DatabaseManager::write_terminal_outcome`]), because the in-memory
    /// pipeline state — not `pipeline_status` — is what marks a message as in
    /// flight. It is kept, deliberately and harmlessly, for the one case it can
    /// still serve: rows stranded in 'processing' by an engine build that
    /// predates the consolidation. Those can never be resumed (the recovery
    /// drain only re-drives 'queued' rows), so failing them is the right
    /// outcome — and matching on 'processing' means it can never touch a row
    /// the current engine owns.
    ///
    /// It is NOT the crash-recovery path any more. A message that was mid-flight
    /// when the engine died is still 'queued' and is replayed to completion by
    /// `get_queued_uuids` + `recover_one`, which now claims rows in memory.
    pub async fn mark_all_processing_as_failed(
        &self,
        reason: &str,
    ) -> Result<u32, Box<dyn std::error::Error + Send + Sync>> {
        self.contained(async {
        let conn = self.locked().await;
        let conn = conn.as_ref().ok_or("Local database not initialized")?;

        let result = conn.execute(
            "UPDATE timeline_events SET pipeline_status = 'failed', error_message = ?1 WHERE pipeline_status = 'processing'",
            turso::params![reason],
        ).await?;

        Ok(result as u32)
        })
        .await
    }

    /// Load a queued row's content by uuid7, if it is still `pipeline_status =
    /// 'queued'`. Returns None when the row is missing or has already been
    /// driven past 'queued' by a terminal write.
    ///
    /// NOTE: a message that is IN FLIGHT is 'queued' too now (the pipeline
    /// writes no intermediate status), so this is no longer the "is a live
    /// pipeline running this?" check it used to be — callers must pair it with
    /// the in-memory claim (`recover_one` does, via `pipeline_states`).
    pub async fn load_queued_message(
        &self,
        uuid7: &[u8],
    ) -> Result<Option<QueuedMessage>, Box<dyn std::error::Error>> {
        self.contained(async {
            let conn = self.locked().await;
            let conn = conn.as_ref().ok_or("Local database not initialized")?;

            let mut rows = conn.query(
                "SELECT event_type, platform, raw_message, command, flags, user_uuid7 FROM timeline_events WHERE uuid7 = ?1 AND pipeline_status = 'queued'",
                turso::params![uuid7],
            ).await?;

            let mut out = None;
            if let Some(row) = rows.next().await? {
                let event_type: i32 = row.get(0)?;
                let platform: Option<String> = row.get(1)?;
                let raw_message: String = row.get(2)?;
                let command: Option<String> = row.get(3)?;
                let flags: Option<String> = row.get(4)?;
                let user_uuid7: Option<String> = row.get(5)?;
                out = Some(QueuedMessage {
                    event_type,
                    platform: platform.unwrap_or_default(),
                    raw_message,
                    command: command.unwrap_or_default(),
                    flags: flags.unwrap_or_default(),
                    user_uuid7: user_uuid7.unwrap_or_default(),
                });
            }
            // Drain to `Done` so the read transaction is not left open.
            while rows.next().await?.is_some() {}
            Ok(out)
        })
        .await
    }

    /// Every uuid7 currently `pipeline_status = 'queued'`, in ascending uuid7
    /// order — the crash-recovery drain set.
    /// Uuids of every stranded 'queued' row, oldest first. The uuid7 column may be
    /// stored as BLOB or TEXT depending on how the row was inserted (turso's
    /// `FromValue for Vec<u8>` only accepts BLOB and `String` only TEXT, so
    /// neither alone is safe) — use `get_value` and decode both.
    pub async fn get_queued_uuids(&self) -> Result<Vec<String>, Box<dyn std::error::Error>> {
        self.contained(async {
        let conn = self.locked().await;
        let conn = conn.as_ref().ok_or("Local database not initialized")?;

        let mut rows = conn.query(
            "SELECT uuid7 FROM timeline_events WHERE pipeline_status = 'queued' ORDER BY uuid7 ASC",
            (),
        ).await?;

        let results = self
            .collect_rows(&mut rows, |row| {
                let uuid7 = row
                    .get_value(0)
                    .map_err(|e| format!("get_queued_uuids row decode failed: {}", e))?;
                Ok(match uuid7 {
                    turso::Value::Text(t) => Some(t),
                    turso::Value::Blob(b) => Some(String::from_utf8_lossy(&b).to_string()),
                    _ => None,
                })
            })
            .await?;

        Ok(results.into_iter().flatten().collect())
        })
        .await
    }

    /// Normalize uuid7 storage to BLOB. Historical rows (e.g. direct SQL
    /// inserts with a string, or older writers) can store the uuid as TEXT;
    /// every keyed read/write in the pipeline binds the uuid as bytes (BLOB),
    /// and SQLite's type rules mean a BLOB param never equals a TEXT column.
    /// Re-write those rows as BLOB so all byte-keyed queries (status updates,
    /// stage completion, recovery) work on them. Returns rows normalized.
    pub async fn normalize_uuid_storage(
        &self,
    ) -> Result<u32, Box<dyn std::error::Error + Send + Sync>> {
        self.contained(async {
        let conn = self.locked().await;
        let conn = conn.as_ref().ok_or("Local database not initialized")?;

        let mut rows = conn
            .query(
                "SELECT uuid7 FROM timeline_events WHERE typeof(uuid7) = 'text'",
                (),
            )
            .await?;
        let text_uuids = self
            .collect_rows(&mut rows, |row| {
                let v = row
                    .get_value(0)
                    .map_err(|e| format!("normalize_uuid_storage row decode failed: {}", e))?;
                Ok(match v {
                    turso::Value::Text(t) => Some(t),
                    _ => None,
                })
            })
            .await?;

        let mut normalized = 0u32;
        for u in text_uuids.into_iter().flatten() {
            // Match the TEXT row by string; set the same bytes as a BLOB.
            conn.execute(
                "UPDATE timeline_events SET uuid7 = ?1 WHERE uuid7 = ?2 AND typeof(uuid7) = 'text'",
                turso::params![u.as_bytes(), u.as_str()],
            )
            .await?;
            normalized += 1;
        }
        Ok(normalized)
        })
        .await
    }

    // ── Stream streaks ─────────────────────────────────────────────────

    /// Load every persisted per-user stream streak as
    /// `(uuid7, last_stream_uuid, streak_count)`. Called once at startup to
    /// seed the in-memory [`crate::stream_rewards::StreamTracker`].
    pub async fn load_stream_streaks(
        &self,
    ) -> Result<Vec<(String, String, i64)>, Box<dyn std::error::Error>> {
        self.contained(async {
        let conn = self.locked().await;
        let conn = conn.as_ref().ok_or("Local database not initialized")?;

        let mut rows = conn
            .query(
                "SELECT uuid7, last_stream_uuid, streak_count FROM stream_streaks",
                (),
            )
            .await?;

        let out = self
            .collect_rows(&mut rows, |row| {
                let uuid7: String = row
                    .get(0)
                    .map_err(|e| format!("load_stream_streaks uuid7 decode failed: {}", e))?;
                let last_stream_uuid: Option<String> = row
                    .get(1)
                    .map_err(|e| format!("load_stream_streaks last_stream_uuid decode failed: {}", e))?;
                let streak_count: Option<i64> = row
                    .get(2)
                    .map_err(|e| format!("load_stream_streaks streak_count decode failed: {}", e))?;
                Ok((
                    uuid7,
                    last_stream_uuid.unwrap_or_default(),
                    streak_count.unwrap_or(0),
                ))
            })
            .await?;
        Ok(out)
        })
        .await
    }

    /// Upsert one user's streak after a stream closes.
    pub async fn upsert_stream_streak(
        &self,
        uuid7: &str,
        last_stream_uuid: &str,
        streak_count: i64,
    ) -> Result<(), Box<dyn std::error::Error>> {
        self.contained(async {
        let conn = self.locked().await;
        let conn = conn.as_ref().ok_or("Local database not initialized")?;
        // turso 0.1.5 rejects `INSERT OR REPLACE` / `ON CONFLICT` ("ON CONFLICT
        // clause is not supported"), so upsert as delete-then-insert.
        conn.execute(
            "DELETE FROM stream_streaks WHERE uuid7 = ?1",
            turso::params![uuid7],
        )
        .await?;
        conn.execute(
            "INSERT INTO stream_streaks (uuid7, last_stream_uuid, streak_count)
             VALUES (?1, ?2, ?3)",
            turso::params![uuid7, last_stream_uuid, streak_count],
        )
        .await?;
        Ok(())
        })
        .await
    }

    // ── Audit (held-for-review messages) ───────────────────────────────

    /// Hold a message for human review: status 'audit', reason stored in flags.
    ///
    /// A hold is a terminal outcome like any other, so it goes through the same
    /// single write — with an EMPTY result, because taking a hold must not touch
    /// any of the columns the pipeline accumulates. The statement is identical
    /// to the one this used to issue (`pipeline_status = 'audit'`, `flags` =
    /// reason) and is still awaited inline by the caller: it has to land before
    /// the flagging module's ack is processed.
    pub async fn mark_audit(
        &self,
        uuid7: &[u8],
        reason: &str,
    ) -> Result<(), Box<dyn std::error::Error>> {
        self.write_terminal_outcome(
            uuid7,
            &PipelineOutcome::Audit(reason.to_string()),
            &PipelineResult::default(),
        )
        .await
    }

    /// Whether a message is currently held for audit.
    pub async fn is_audited(&self, uuid7: &[u8]) -> Result<bool, Box<dyn std::error::Error>> {
        self.contained(async {
            let conn = self.locked().await;
            let conn = conn.as_ref().ok_or("Local database not initialized")?;
            let mut rows = conn
                .query(
                    "SELECT 1 FROM timeline_events WHERE uuid7 = ?1 AND pipeline_status = 'audit'",
                    turso::params![uuid7],
                )
                .await?;
            let found = rows.next().await?.is_some();
            // Drain to `Done` so the read transaction is not left open. This is
            // the hot path (called from the pipeline and the message loop), so a
            // leaked transaction here is what wedged the WAL.
            while rows.next().await?.is_some() {}
            Ok(found)
        })
        .await
    }

    /// Fetch the content of a held message for the audit prompt.
    pub async fn get_audit_entry(
        &self,
        uuid7: &[u8],
    ) -> Result<Option<serde_json::Value>, Box<dyn std::error::Error>> {
        self.contained(async {
            let conn = self.locked().await;
            let conn = conn.as_ref().ok_or("Local database not initialized")?;
            let mut rows = conn
                .query(
                    "SELECT platform, raw_message, user_uuid7, flags FROM timeline_events WHERE uuid7 = ?1",
                    turso::params![uuid7],
                )
                .await?;
            let mut out = None;
            if let Some(row) = rows.next().await? {
                let platform: Option<String> = row.get(0)?;
                let raw_message: String = row.get(1)?;
                let user_uuid7: Option<String> = row.get(2)?;
                let flags: Option<String> = row.get(3)?;
                out = Some(serde_json::json!({
                    "platform": platform,
                    "raw_message": raw_message,
                    "user_uuid7": user_uuid7,
                    "reason": flags,
                }));
            }
            // Drain to `Done` so the read transaction is not left open.
            while rows.next().await?.is_some() {}
            Ok(out)
        })
        .await
    }

    /// List held-for-audit messages as JSON rows (uuid, platform, message,
    /// user, reason, persisted_at).
    pub async fn list_audit(
        &self,
        limit: i32,
        offset: i32,
    ) -> Result<Vec<serde_json::Value>, Box<dyn std::error::Error>> {
        self.contained(async {
        let conn = self.locked().await;
        let conn = conn.as_ref().ok_or("Local database not initialized")?;
        let limit = if limit <= 0 { 100 } else { limit };
        let offset = if offset < 0 { 0 } else { offset };

        let mut rows = conn
            .query(
                "SELECT uuid7, platform, raw_message, user_uuid7, flags, persisted_at
                 FROM timeline_events WHERE pipeline_status = 'audit'
                 ORDER BY persisted_at ASC LIMIT ?1 OFFSET ?2",
                turso::params![limit, offset],
            )
            .await?;

        let out = self
            .collect_rows(&mut rows, |row| {
                let uuid7: Vec<u8> = row
                    .get(0)
                    .map_err(|e| format!("list_audit uuid7 decode failed: {}", e))?;
                let platform: Option<String> = row
                    .get(1)
                    .map_err(|e| format!("list_audit platform decode failed: {}", e))?;
                let raw_message: String = row
                    .get(2)
                    .map_err(|e| format!("list_audit raw_message decode failed: {}", e))?;
                let user_uuid7: Option<String> = row
                    .get(3)
                    .map_err(|e| format!("list_audit user_uuid7 decode failed: {}", e))?;
                let flags: Option<String> = row
                    .get(4)
                    .map_err(|e| format!("list_audit flags decode failed: {}", e))?;
                let persisted_at: Option<i64> = row
                    .get(5)
                    .map_err(|e| format!("list_audit persisted_at decode failed: {}", e))?;
                Ok(serde_json::json!({
                    "uuid7": String::from_utf8_lossy(&uuid7).to_string(),
                    "platform": platform,
                    "raw_message": raw_message,
                    "user_uuid7": user_uuid7,
                    "reason": flags,
                    "persisted_at": persisted_at,
                }))
            })
            .await?;
        Ok(out)
        })
        .await
    }

    /// Release an audited message. approve=true resubmits it into the timeline
    /// as a normal ('complete') message; approve=false marks it 'failed' and
    /// tags it with [`AUDIT_REJECTED_ERROR`] so it is distinguishable from a
    /// genuine pipeline failure.
    pub async fn release_audit(
        &self,
        uuid7: &[u8],
        approve: bool,
    ) -> Result<bool, Box<dyn std::error::Error>> {
        self.contained(async {
        let conn = self.locked().await;
        let conn = conn.as_ref().ok_or("Local database not initialized")?;
        if approve {
            conn.execute(
                "UPDATE timeline_events SET pipeline_status = 'complete', error_message = NULL, persisted_at = ?2 WHERE uuid7 = ?1 AND pipeline_status = 'audit'",
                turso::params![uuid7, Self::now_ms()],
            )
            .await?;
        } else {
            conn.execute(
                "UPDATE timeline_events SET pipeline_status = 'failed', error_message = ?2 WHERE uuid7 = ?1 AND pipeline_status = 'audit'",
                turso::params![uuid7, AUDIT_REJECTED_ERROR],
            )
            .await?;
        }
        Ok(true)
        })
        .await
    }

    /// Write a consistent snapshot of the local DB to the configured backup path.
    /// Merges the WAL into the main file under the DB lock, then copies the file
    /// WITHOUT holding the lock so the message pipeline stays responsive during
    /// the (potentially slow) copy. Returns 1 on success, 0 when no backup is
    /// configured.
    pub async fn sync_to_remote(&self) -> Result<u32, Box<dyn std::error::Error>> {
        self.contained(async {
            let Some(bp) = self.config.remote_url.as_deref() else {
                return Ok(0);
            };
            if bp.trim().is_empty() {
                return Ok(0);
            }

            // Phase 1: merge the WAL into the main file under the lock, then let
            // the guard drop so the copy below is lock-free. Only checkpoint when
            // a -wal file actually exists for the local DB (checkpointing a
            // missing WAL should not fail the backup). (PRAGMA returns a result
            // row — drain it to `Done` so the read transaction is ended; an error
            // mid-drain may leave the tx open, so force a reopen before the
            // connection is used again.)
            //
            // A failed checkpoint means the main file is NOT a trustworthy
            // snapshot of the source (the WAL may hold a torn write), so the
            // backup is skipped rather than promoting a possibly-corrupt file.
            let mut checkpoint_failed = false;
            {
                let conn = self.locked().await;
                let conn = conn.as_ref().ok_or("Local database not initialized")?;
                let wal_path = format!("{}-wal", self.config.local_path.to_string_lossy());
                if std::path::Path::new(&wal_path).exists() {
                    match conn.query("PRAGMA wal_checkpoint(TRUNCATE)", ()).await {
                        Ok(mut stmt) => loop {
                            match stmt.next().await {
                                Ok(Some(_)) => {}
                                Ok(None) => break,
                                Err(_) => {
                                    checkpoint_failed = true;
                                    self.needs_reopen.store(true, Ordering::SeqCst);
                                    break;
                                }
                            }
                        },
                        Err(_) => {
                            checkpoint_failed = true;
                            self.needs_reopen.store(true, Ordering::SeqCst);
                        }
                    }
                }
            }

            if checkpoint_failed {
                eprintln!(
                    "[Database] backup SKIPPED: WAL checkpoint failed; keeping the \
                     last-known-good backup at {bp}. If this persists, the timeline DB may be \
                     corrupt — stop the engine and run scripts/repair-timeline-db.sh."
                );
                return Err("timeline WAL checkpoint failed; backup skipped".into());
            }

            // Phase 2: copy WITHOUT the lock. After the checkpoint above the main
            // file is a stable snapshot — new writes land in the WAL and the next
            // checkpoint merges them — so copying lock-free cannot tear the
            // snapshot and keeps the message pipeline responsive during the copy.
            Self::ensure_backup_parent(bp);
            let tmp = format!("{}.tmp", bp);
            let _ = std::fs::remove_file(&tmp);
            // Copy the snapshot on the blocking thread pool so a multi-GB local
            // DB never stalls a tokio worker (and therefore the whole engine)
            // for the duration of the copy.
            tokio::fs::copy(&self.config.local_path, &tmp)
                .await
                .map_err(|e| Box::<dyn std::error::Error>::from(e.to_string()))?;
            // The timeline holds chat data; keep the snapshot owner-only.
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let _ = std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o600));
            }

            // Phase 3: verify the SNAPSHOT before it replaces the last-known-good
            // backup. The tmp file is exactly what would be promoted, so a corrupt
            // source (or a torn copy) can never overwrite a healthy backup.
            if self.config.integrity_check_on_backup {
                match check_file_integrity(Path::new(&tmp)).await {
                    IntegrityVerdict::Clean => {}
                    IntegrityVerdict::Corrupt(detail) => {
                        let _ = std::fs::remove_file(&tmp);
                        eprintln!(
                            "[Database] backup SKIPPED: timeline DB failed the integrity check \
                             ({detail}); keeping the last-known-good backup at {bp}. Stop the \
                             engine and run scripts/repair-timeline-db.sh."
                        );
                        return Err(format!(
                            "timeline DB failed the integrity check; backup skipped: {detail}"
                        )
                        .into());
                    }
                    IntegrityVerdict::Skipped(reason) => {
                        let _ = std::fs::remove_file(&tmp);
                        eprintln!(
                            "[Database] backup SKIPPED: could not verify the snapshot ({reason}); \
                             keeping the last-known-good backup at {bp}"
                        );
                        return Err(format!(
                            "timeline DB integrity check unavailable; backup skipped: {reason}"
                        )
                        .into());
                    }
                }
            }

            // The sqlite3 read-only retry may have created sidecars next to the
            // tmp snapshot. The backup is a single main file, so do not promote
            // them (and do not leave them behind after the rename).
            let _ = std::fs::remove_file(format!("{tmp}-wal"));
            let _ = std::fs::remove_file(format!("{tmp}-shm"));

            // POSIX rename() atomically replaces an existing target — never delete
            // the last good backup before the new snapshot lands.
            std::fs::rename(&tmp, bp)
                .map_err(|e| Box::<dyn std::error::Error>::from(e.to_string()))?;
            Ok(1)
        })
        .await
    }

    /// `COUNT(*)` of rows matching `noise`.
    async fn count_noise(
        conn: &turso::Connection,
        noise: &str,
    ) -> Result<u64, Box<dyn std::error::Error>> {
        let mut rows = conn
            .query(
                &format!("SELECT COUNT(*) FROM timeline_events WHERE {noise}"),
                (),
            )
            .await?;
        let count = match rows.next().await? {
            Some(row) => match row.get_value(0)? {
                turso::Value::Integer(n) => n as u64,
                _ => 0,
            },
            None => 0,
        };
        // Drain to `Done` so the read transaction is not left open.
        while rows.next().await?.is_some() {}
        Ok(count)
    }

    /// Whether an archive path is configured (rotation is enabled).
    pub fn archive_enabled(&self) -> bool {
        self.config
            .archive_path
            .as_ref()
            .map(|p| !p.as_os_str().is_empty())
            .unwrap_or(false)
    }

    /// Ensure the archive directory exists.
    fn ensure_archive_parent(&self) {
        let Some(parent) = self.config.archive_path.as_ref().and_then(|p| p.parent()) else {
            return;
        };
        if !parent.as_os_str().is_empty() {
            let _ = std::fs::create_dir_all(parent);
        }
    }

    /// Open (and cache) the archive connection. Returns `None` when no archive is
    /// configured.
    async fn archive_conn(
        &self,
    ) -> Result<Option<turso::Connection>, Box<dyn std::error::Error + Send + Sync>> {
        let Some(path) = self.config.archive_path.clone() else {
            return Ok(None);
        };
        if path.as_os_str().is_empty() {
            return Ok(None);
        }
        self.ensure_archive_parent();
        {
            let mut archive = self.archive.lock().await;
            if archive.is_none() {
                let conn = Self::open_local(&path).await?;
                *archive = Some(conn);
            }
            Ok(archive.clone())
        }
    }

    /// First boot with an archive configured: if the scratch already holds a
    /// history (the archive file does not exist yet), adopt the whole scratch as
    /// the initial archive so it is preserved and the scratch starts fresh and
    /// bounded. Idempotent — a no-op once the archive exists or the scratch is
    /// missing.
    async fn migrate_existing_scratch_to_archive(&self) {
        if !self.archive_enabled() {
            return;
        }
        let archive = self.config.archive_path.as_ref().unwrap();
        if archive.is_file() {
            return; // archive already exists — nothing to migrate
        }
        if !self.config.local_path.is_file() {
            return; // no scratch yet (fresh install)
        }
        self.ensure_archive_parent();
        if let Err(e) = std::fs::rename(&self.config.local_path, archive) {
            eprintln!(
                "[Database] could not migrate existing timeline DB into the archive: {e}"
            );
            return;
        }
        println!(
            "[Database] migrated existing timeline DB into the archive at {}",
            archive.display()
        );
    }

    /// Whether the scratch should rotate now: its file has reached 80% of the cap,
    /// or the archive interval has elapsed since the last rotation. A time-based
    /// rotation of a still-tiny scratch is skipped so an idle engine doesn't
    /// churn daily.
    pub fn should_rotate(&self, last_rotation: Option<Instant>) -> bool {
        if !self.archive_enabled() {
            return false;
        }
        let size = self.db_size_bytes();
        let cap = (self.config.local_max_mb as u64) * 1024 * 1024;
        let size_due = cap > 0 && size >= (cap * 4) / 5;
        if size_due {
            return true;
        }
        let interval = Duration::from_secs(self.config.archive_interval_hours as u64 * 3600);
        let time_due = last_rotation
            .map(|t| t.elapsed() >= interval)
            .unwrap_or(false);
        // Only rotate on time when there is something meaningful to archive.
        time_due && size >= 5 * 1024 * 1024
    }

    /// Rotate the scratch into the archive when [`Self::should_rotate`] says so.
    /// Returns `Ok(Some(n))` when a rotation ran (n rows archived), `Ok(None)`
    /// when no rotation was due.
    pub async fn rotate_if_due(
        &self,
        last_rotation: Option<Instant>,
    ) -> Result<Option<u64>, Box<dyn std::error::Error + Send + Sync>> {
        if !self.should_rotate(last_rotation) {
            return Ok(None);
        }
        let n = self.rotate_to_archive().await?;
        Ok(Some(n))
    }

    /// Rotate the scratch into the archive, mirror the archive to the backup
    /// location, and replace the scratch with a fresh file that holds only the
    /// rows that could not be archived (in-flight and held-for-review). Returns
    /// the number of rows archived.
    ///
    /// Data safety: terminal rows are archived first from a frozen snapshot of
    /// the old scratch, then the archive is mirrored, and only then is the old
    /// scratch deleted — so a crash at any point never loses data.
    pub async fn rotate_to_archive(
        &self,
    ) -> Result<u64, Box<dyn std::error::Error + Send + Sync>> {
        self.contained(async {
        let _guard = self.rotate_lock.lock().await;
        let Some(archive_path) = self.config.archive_path.clone() else {
            return Ok(0);
        };
        if archive_path.as_os_str().is_empty() {
            return Ok(0);
        }

        // Phase 1 — swap the scratch (brief): collect the rows that must survive
        // (in-flight + held), then move the old file aside and start a fresh
        // scratch holding only those rows. This is the only part that pauses
        // writes, and it is short because surviving rows are few.
        let old_path = {
            let mut old = self.config.local_path.clone();
            let name = format!(
                "{}.rotate.{}",
                old.file_name().and_then(|s| s.to_str()).unwrap_or("db"),
                Self::now_ms()
            );
            old.set_file_name(name);
            old
        };
        let surviving = {
            let mut guard = self.locked().await;
            let conn = guard.as_ref().ok_or("Local database not initialized")?;
            let sql = format!(
                "SELECT {TIMELINE_COLUMNS} FROM timeline_events WHERE {ROTATE_SURVIVING_PREDICATE}"
            );
            let mut rows = conn.query(&sql, ()).await?;
            let out = self
                .collect_rows(&mut rows, |row| {
                    let mut vals = Vec::with_capacity(TIMELINE_COLS.len());
                    for i in 0..TIMELINE_COLS.len() {
                        vals.push(
                            row.get_value(i)
                                .map_err(|e| format!("rotate_surviving decode failed: {}", e))?,
                        );
                    }
                    Ok(vals)
                })
                .await?;
            drop(rows);
            // Drop the connection (closes the file) while still holding the lock,
            // then swap the file and install a fresh scratch.
            *guard = None;
            out
        };

        // Move the old scratch aside, then open a fresh one in its place.
        std::fs::rename(&self.config.local_path, &old_path)?;
        let fresh = Self::open_local(&self.config.local_path).await?;
        if !surviving.is_empty() {
            let insert_sql = Self::insert_columns_sql();
            for vals in &surviving {
                fresh
                    .execute(&insert_sql, turso::params_from_iter(vals.clone()))
                    .await?;
            }
        }
        {
            let mut guard = self.local.lock().await;
            *guard = Some(fresh);
        }

        // Phase 2 — archive the terminal rows from the frozen old scratch. This
        // runs against a now-immutable file on its own connection, so it does not
        // block writes.
        let archived = self.archive_from(&old_path).await?;

        // Phase 3 — mirror the (now larger) archive to the backup location.
        self.mirror_archive(&archive_path).await?;

        // Phase 4 — the archived data is mirrored; the old scratch is no longer
        // needed.
        let _ = std::fs::remove_file(&old_path);

        Ok(archived)
        })
        .await
    }

    /// Copy every terminal row from `src_path` into the configured archive,
    /// returning the number of rows archived.
    async fn archive_from(
        &self,
        src_path: &std::path::Path,
    ) -> Result<u64, Box<dyn std::error::Error + Send + Sync>> {
        let src = Self::open_local(src_path).await?;
        let _archive_op = self.archive_op.lock().await;
        let archive = self.archive_conn().await?.ok_or("archive not configured")?;
        let sql = format!(
            "SELECT {TIMELINE_COLUMNS} FROM timeline_events WHERE {ROTATE_ARCHIVE_PREDICATE}"
        );
        let mut rows = src.query(&sql, ()).await?;
        let insert_sql = Self::insert_columns_sql();
        let mut count = 0u64;
        while let Some(row) = rows.next().await? {
            let mut vals = Vec::with_capacity(TIMELINE_COLS.len());
            for i in 0..TIMELINE_COLS.len() {
                vals.push(row.get_value(i)?);
            }
            archive
                .execute(&insert_sql, turso::params_from_iter(vals))
                .await?;
            count += 1;
        }
        Ok(count)
    }

    /// `INSERT INTO timeline_events (<cols>) VALUES (?1..?18)`.
    fn insert_columns_sql() -> String {
        let placeholders = (1..=TIMELINE_COLS.len())
            .map(|i| format!("?{i}"))
            .collect::<Vec<_>>()
            .join(", ");
        format!("INSERT INTO timeline_events ({TIMELINE_COLUMNS}) VALUES ({placeholders})")
    }

    /// Copy the archive file to the backup location (atomic tmp + rename). This
    /// is the "mirror": the archive is the merged source of truth and the backup
    /// is a byte-for-byte copy for disaster recovery.
    async fn mirror_archive(
        &self,
        archive_path: &std::path::Path,
    ) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
        let Some(bp) = self.config.remote_url.as_deref() else {
            return Ok(());
        };
        if bp.trim().is_empty() {
            return Ok(());
        }
        Self::ensure_backup_parent(bp);
        let tmp = format!("{bp}.tmp");
        let _ = std::fs::remove_file(&tmp);
        tokio::fs::copy(archive_path, &tmp).await?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o600));
        }
        std::fs::rename(&tmp, bp)?;
        Ok(())
    }

    /// Cull low-value lifecycle noise (module connect/disconnect/log rows) from
    /// the timeline, keeping the newest `keep` of them. Intended to run after a
    /// successful backup when the DB is over target, so the dropped rows are
    /// still recoverable from the snapshot. Returns the number of rows deleted.
    /// The `VACUUM` that follows is best-effort and never fails the method.
    pub async fn cull_timeline_noise(&self, keep: u32) -> Result<u64, Box<dyn std::error::Error>> {
        self.contained(async {
            let conn = self.locked().await;
            let conn = conn.as_ref().ok_or("Local database not initialized")?;
            // `flags` is compact JSON written by serde_json, so the kind markers
            // appear literally. This keeps chat (event_type=1), module_reject,
            // module_error, send_to_platforms and test_archive rows.
            let noise = "event_type = 5 AND command = 'module_lifecycle' AND (flags LIKE '%\"kind\":\"module_log\"%' OR flags LIKE '%\"kind\":\"module_connect\"%' OR flags LIKE '%\"kind\":\"module_disconnect\"%')";

            // turso 0.1.5 cannot express this as `... NOT IN (SELECT ...)`: its
            // translator hits a `todo!()` on a subquery IN. So find the cutoff
            // uuid7 — the OLDEST row to KEEP — and delete the noise rows older
            // than it. uuid7 is time-ordered, so `ORDER BY uuid7 DESC LIMIT 1
            // OFFSET keep-1` is the keep-th newest; fewer than `keep` noise rows
            // means nothing to cull. The cutoff is inlined as an `X'..'` literal
            // (the bytes come straight from the DB, so they are safe), and the
            // count is COUNT(*) before minus after: turso's `execute` return
            // value (`n_change`) is unreliable for this DELETE.
            let deleted = if keep == 0 {
                let before = Self::count_noise(conn, noise).await?;
                conn.execute(&format!("DELETE FROM timeline_events WHERE {noise}"), ())
                    .await?;
                before
            } else {
                // Scope the read so its turso transaction ends before the DELETE.
                let cutoff: Option<Vec<u8>> = {
                    // `keep` is a u32 we control; inline it — turso ignores a
                    // bound parameter in OFFSET.
                    let mut rows = conn
                        .query(
                            &format!("SELECT uuid7 FROM timeline_events WHERE {noise} ORDER BY uuid7 DESC LIMIT 1 OFFSET {}", keep - 1),
                            (),
                        )
                        .await?;
                    let cutoff = match rows.next().await? {
                        Some(row) => match row.get_value(0)? {
                            turso::Value::Blob(b) => Some(b),
                            turso::Value::Text(t) => Some(t.into_bytes()),
                            _ => None,
                        },
                        None => None,
                    };
                    // Drain to `Done` so the read transaction is not left open
                    // before the DELETE runs on the same connection.
                    while rows.next().await?.is_some() {}
                    cutoff
                };
                match cutoff {
                    Some(c) => {
                        let hex: String = c.iter().map(|b| format!("{:02X}", b)).collect();
                        let before = Self::count_noise(conn, noise).await?;
                        conn.execute(
                            &format!(
                                "DELETE FROM timeline_events WHERE {noise} AND uuid7 < X'{hex}'"
                            ),
                            (),
                        )
                        .await?;
                        let after = Self::count_noise(conn, noise).await?;
                        before.saturating_sub(after)
                    }
                    None => 0,
                }
            };

            // Best-effort compaction; turso may not support VACUUM, which is fine.
            let _ = conn.execute("VACUUM", ()).await;
            Ok(deleted)
        })
        .await
    }

    /// Delete timeline rows older than `cutoff_ms` that match `predicate`, and
    /// return the number removed. `predicate` is a fixed engine-built SQL string
    /// (never caller input); it always excludes `delete_audit` rows. The count is
    /// `COUNT(*)` before the DELETE — turso's `execute` return value is
    /// unreliable for DELETE (see [`Self::cull_timeline_noise`]).
    pub async fn delete_timeline_before(
        &self,
        cutoff_ms: i64,
        predicate: &str,
    ) -> Result<u64, Box<dyn std::error::Error>> {
        self.contained(async {
            let conn = self.locked().await;
            let conn = conn.as_ref().ok_or("Local database not initialized")?;
            let count_sql = format!(
                "SELECT COUNT(*) FROM timeline_events WHERE persisted_at < ?1 AND ({predicate})"
            );
            let mut rows = conn.query(&count_sql, turso::params![cutoff_ms]).await?;
            let before = match rows.next().await? {
                Some(row) => match row.get_value(0)? {
                    turso::Value::Integer(n) => n as u64,
                    _ => 0,
                },
                None => 0,
            };
            while rows.next().await?.is_some() {}
            let delete_sql = format!(
                "DELETE FROM timeline_events WHERE persisted_at < ?1 AND ({predicate})"
            );
            conn.execute(&delete_sql, turso::params![cutoff_ms]).await?;
            Ok(before)
        })
        .await
    }

    /// Force the local SQLite write-ahead log to merge into the main file and
    /// truncate. Called periodically and when the WAL exceeds ~5 MB.
    pub async fn checkpoint_wal(&self) {
        // Hold the lock for the checkpoint too: it opens a read transaction, and
        // running it on a cloned connection while another read is in flight is
        // the same turso WAL collision that `execute_query` documents.
        let _ = self
            .contained(async {
                let guard = self.locked().await;
                let Some(conn) = guard.as_ref() else {
                    return Ok(());
                };
                let Ok(mut stmt) = conn.query("PRAGMA wal_checkpoint(TRUNCATE)", ()).await else {
                    return Ok(());
                };
                // Drain to `Done`: a statement abandoned mid-step leaks the read
                // transaction. An error mid-drain may leave it open too, so mark
                // the connection for reopen before it is used again.
                loop {
                    match stmt.next().await {
                        Ok(Some(_)) => {}
                        Ok(None) => break,
                        Err(_) => {
                            self.needs_reopen.store(true, Ordering::SeqCst);
                            break;
                        }
                    }
                }
                Ok::<(), String>(())
            })
            .await;
    }

    /// Approximate size of the local DB's write-ahead log in bytes.
    pub fn wal_size(&self) -> u64 {
        let mut path = self.config.local_path.as_os_str().to_owned();
        path.push("-wal");
        std::fs::metadata(&path).map(|m| m.len()).unwrap_or(0)
    }
}

#[cfg(test)]
mod timeline_path_tests {
    use super::timeline_db_path_problem;

    #[test]
    fn empty_location_is_a_problem() {
        assert!(timeline_db_path_problem("").is_some());
        assert!(timeline_db_path_problem("   ").is_some());
    }

    #[test]
    fn a_directory_is_not_a_valid_db_path() {
        let dir = std::env::temp_dir().join(format!("ckt-tl-{}", uuid::Uuid::now_v7()));
        std::fs::create_dir_all(&dir).unwrap();
        let problem = timeline_db_path_problem(&dir.to_string_lossy());
        assert!(problem.as_deref().unwrap_or("").contains("is a directory"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_missing_parent_is_created_not_reported() {
        let root = std::env::temp_dir().join(format!("ckt-tl-{}", uuid::Uuid::now_v7()));
        let nested = root.join("a").join("b").join("timeline.db");
        // Parent does not exist yet: the check creates it and reports no problem.
        assert!(timeline_db_path_problem(&nested.to_string_lossy()).is_none());
        assert!(root.join("a").join("b").is_dir(), "parent was created");
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn a_plain_filename_in_the_cwd_is_fine() {
        assert!(timeline_db_path_problem("./cockatiel_data.db").is_none());
    }
}
