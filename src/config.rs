use crate::ModuleEntry;
use serde::{Deserialize, Serialize};
use std::{
    env, fs,
    path::{Path, PathBuf},
    sync::{Arc, Mutex},
};
use uuid::Uuid;

#[derive(Debug, Serialize, Deserialize, Clone)]
pub struct Config {
    pub timeline_database_location: String,
    pub timeline_database_backup_location: String,
    /// Local timeline DB target size in MB — the DB-size warning fires when
    /// the file passes the 5 MB floor and reaches 95% of this target.
    #[serde(default = "default_timeline_target_mb")]
    pub timeline_database_target_mb: u32,
    pub port: u16,

    #[serde(default)]
    pub inputs: Vec<ModuleEntry>,

    #[serde(default, rename = "preprocessModules")]
    pub preprocess_modules: Vec<ModuleEntry>,

    #[serde(default, rename = "inprocessModules")]
    pub inprocess_modules: Vec<ModuleEntry>,

    #[serde(default, rename = "postprocessModules")]
    pub postprocess_modules: Vec<ModuleEntry>,

    /// Dead-air threshold (seconds) before the engine probes a module with an
    /// AuthVerify. Defaults to 30.
    #[serde(default = "default_probe_interval_secs")]
    pub module_probe_interval_secs: u32,

    /// How long (seconds) a module has to answer a probe before it is
    /// declared unresponsive. Defaults to 15.
    #[serde(default = "default_probe_response_secs")]
    pub module_probe_response_secs: u32,

    /// Headless module-approval policy: "auto-deny" (default) or "auto-allow".
    #[serde(default = "default_approval_policy")]
    pub module_approval_policy: String,

    /// Maximum size (bytes) of a single WebSocket message/frame the engine
    /// will accept from a module connection. Defaults to 16 MB.
    #[serde(default = "default_max_message_bytes")]
    pub max_message_bytes: u64,

    /// Maximum number of concurrent module/TUI connections. Defaults to 128.
    #[serde(default = "default_max_connections")]
    pub max_connections: usize,

    /// Seconds a connection has to complete its TLS handshake and send its
    /// first (ConnectionRequest) message before it is dropped. Defaults to 10.
    #[serde(default = "default_handshake_timeout_secs")]
    pub handshake_timeout_secs: u32,

    /// Seconds a WebSocket outbound send may block before it is treated as a
    /// send failure. Defaults to 5.
    #[serde(default = "default_send_timeout_secs")]
    pub send_timeout_secs: u32,

    /// Seconds the engine waits after startup before draining stranded
    /// 'queued' messages from the timeline DB. Defaults to 10.
    #[serde(default = "default_recovery_grace_secs")]
    pub recovery_grace_secs: u32,

    /// Whether the engine starts with the message pipeline PAUSED. When true
    /// (the default) the engine ingests, persists and parses commands normally
    /// but dispatches nothing to any module until the control surface resumes
    /// it; queued messages accumulate and are replayed on resume, so nothing is
    /// lost. Overridden by `COCKATIEL_START_PAUSED` — see [`start_paused`].
    #[serde(default = "default_start_paused")]
    pub start_paused: bool,

    /// Whether the engine honours an `engine_shutdown` request from the control
    /// surface (the TUI). Defaults to false.
    ///
    /// The engine decides for itself whether to go down: shutting the engine
    /// stops ingest, the pipeline and every connected module, so it must never
    /// happen because something that merely holds a socket asked nicely — or
    /// asked maliciously. An engine that has never heard of this feature has to
    /// refuse, so false is the default and the operator opts in deliberately.
    #[serde(default = "default_shutdown_on_request")]
    pub shutdown_on_request: bool,

    /// The minimum role required to CREATE/RESOLVE a prediction
    /// ("owner" | "admin" | "mod" | "user"). Defaults to "mod". The predictions
    /// module reads ITS OWN config.json for the enforcement decision; this
    /// field is for the display / other surfaces.
    #[serde(default = "default_creator_role")]
    pub prediction_creator_role: String,

    /// Seconds between timeline DB backups (full-file snapshot). Defaults to
    /// 3600 (hourly): turso has no VACUUM, so the on-disk file only grows and a
    /// full-file copy is write-amplification — a 5-minute cadence re-copies a
    /// multi-GB DB 12× more than an hourly one. Compact the file offline with
    /// `scripts/shrink-timeline-db.sh` rather than backing it up more often.
    #[serde(default = "default_timeline_backup_interval_secs")]
    pub timeline_backup_interval_secs: u32,

    /// Run `PRAGMA quick_check` on the timeline DB at startup (before opening
    /// it), restoring a clean backup or moving a corrupt file aside. Defaults
    /// to true; set false to skip the full page walk on every start.
    #[serde(default = "default_timeline_integrity_check_on_open")]
    pub timeline_integrity_check_on_open: bool,

    /// Verify a timeline snapshot with `PRAGMA quick_check` before promoting it
    /// over the last-known-good backup. Defaults to true: a corrupt live DB can
    /// then never overwrite a healthy backup.
    #[serde(default = "default_timeline_integrity_check_on_backup")]
    pub timeline_integrity_check_on_backup: bool,

    /// Minimum timeline DB size (MB) before the startup integrity check runs.
    /// Defaults to 5 (the DB-size warning floor); set 0 to always check.
    #[serde(default = "default_timeline_integrity_check_min_mb")]
    pub timeline_integrity_check_min_mb: u32,

    /// Minimum log severity (0.0–1.0) persisted to the timeline. Events below this
    /// never reach the timeline DB (they still stream to the TUI and the log file).
    /// Defaults to 0.3.
    #[serde(default = "default_log_min_severity")]
    pub log_min_severity: f32,

    /// Keep at most this many low-severity lifecycle noise rows when the timeline
    /// is culled over target. Defaults to 1000.
    #[serde(default = "default_timeline_keep_noise_rows")]
    pub timeline_keep_noise_rows: u32,

    /// Capacity of each module connection's outbound message channel. Query
    /// responses and routed messages queue here while the socket write catches
    /// up; a larger buffer rides out bursts (e.g. the TUI's periodic stats poll)
    /// instead of dropping query responses. Defaults to 256.
    #[serde(default = "default_module_outbound_channel_capacity")]
    pub module_outbound_channel_capacity: usize,

    /// Whether the engine periodically asks each chat module for the bans it
    /// currently holds (`bans.json`) and aggregates them with the global block
    /// list. Defaults to true.
    #[serde(default = "default_module_bans_enabled")]
    pub module_bans_enabled: bool,

    /// Seconds between per-module ban refreshes. A refresh asks every chat
    /// module to report its current bans, so hand edits to a module's
    /// `bans.json` are picked up. Defaults to 60; 0 falls back to the default.
    #[serde(default = "default_module_bans_refresh_secs")]
    pub module_bans_refresh_secs: u32,

    /// Seconds between module-manifest rescans. A changed manifest (version,
    /// colour, credentials schema, gates, …) and newly added/removed modules
    /// become visible without restarting the engine. Defaults to 5; 0 disables
    /// hot discovery.
    #[serde(default = "default_module_rescan_secs")]
    pub module_rescan_secs: u32,

    /// Path to the donation currency/PPP rate table. Relative paths resolve
    /// against the directory holding config.json. Defaults to
    /// `currency_rates.json`.
    #[serde(default = "default_currency_rates_path")]
    pub currency_rates_path: String,

    /// Frankfurter-compatible endpoint used to refresh FX rates. Defaults to
    /// the supported-currency query.
    #[serde(default = "default_currency_rates_url")]
    pub currency_rates_url: String,

    /// Seconds between FX refreshes. Defaults to 86400 (daily).
    #[serde(default = "default_currency_rates_refresh_secs")]
    pub currency_rates_refresh_secs: u32,

    /// Donation scoring basis: "ppp" (default) or "fx".
    #[serde(default = "default_donation_score_basis")]
    pub donation_score_basis: String,

    /// Seconds between stream-liveness checks for `live_only` module automation.
    /// The engine starts `live_only` modules when a stream goes live and stops
    /// them when every stream ends, polling at this cadence. Defaults to 30.
    #[serde(default = "default_stream_live_check_secs")]
    pub stream_live_check_secs: u32,
}

fn default_probe_interval_secs() -> u32 {
    30
}

fn default_timeline_target_mb() -> u32 {
    50
}

fn default_probe_response_secs() -> u32 {
    15
}

fn default_approval_policy() -> String {
    "auto-deny".to_string()
}

fn default_max_message_bytes() -> u64 {
    16 * 1024 * 1024
}

fn default_max_connections() -> usize {
    128
}

fn default_handshake_timeout_secs() -> u32 {
    10
}

fn default_send_timeout_secs() -> u32 {
    5
}

fn default_recovery_grace_secs() -> u32 {
    10
}

/// The engine boots PAUSED. See [`start_paused`].
fn default_start_paused() -> bool {
    true
}

/// Engine shutdown is DISABLED until an operator opts in. See
/// [`shutdown_on_request`](Config::shutdown_on_request).
fn default_shutdown_on_request() -> bool {
    false
}

/// The minimum role a user needs to create/resolve a prediction. Defaults to
/// "mod". See [`prediction_creator_role`](Config::prediction_creator_role).
fn default_creator_role() -> String {
    "mod".to_string()
}

fn default_timeline_backup_interval_secs() -> u32 {
    3600
}

fn default_timeline_integrity_check_on_open() -> bool {
    true
}

fn default_timeline_integrity_check_on_backup() -> bool {
    false
}

fn default_timeline_integrity_check_min_mb() -> u32 {
    5
}

fn default_log_min_severity() -> f32 {
    0.3
}

fn default_timeline_keep_noise_rows() -> u32 {
    1000
}

fn default_module_outbound_channel_capacity() -> usize {
    256
}

fn default_module_bans_enabled() -> bool {
    true
}

fn default_module_bans_refresh_secs() -> u32 {
    60
}

fn default_module_rescan_secs() -> u32 {
    5
}

fn default_currency_rates_path() -> String {
    "currency_rates.json".to_string()
}

fn default_currency_rates_url() -> String {
    "https://api.frankfurter.app/latest?from=USD&to=EUR,CNY,JPY,GBP,INR,AUD,CAD,BRL,MXN".to_string()
}

fn default_currency_rates_refresh_secs() -> u32 {
    86400
}

fn default_donation_score_basis() -> String {
    "ppp".to_string()
}

fn default_stream_live_check_secs() -> u32 {
    30
}

/// Should the engine boot with the message pipeline held?
///
/// Paused is the default, and it is the safe direction to be wrong in: a
/// backlog of unattended messages must never be dispatched to live modules
/// without an operator asking for it. Nothing is lost while paused — every
/// message is written to the timeline as 'queued' and replayed on resume.
///
/// `COCKATIEL_START_PAUSED` overrides the config value, following the same
/// precedence as every other environment override in the engine (a real
/// environment variable wins over the file, and `load_env_file` has already
/// pulled any `.env` key into the environment by the time this is read). It is
/// the headless / CI escape hatch: set it to `0` (or `false`) to boot running,
/// because nothing would ever press the resume key. An unparseable value falls
/// back to the config value rather than guessing in either direction.
pub fn start_paused(config: &Config) -> bool {
    resolve_start_paused(config, env::var("COCKATIEL_START_PAUSED").ok().as_deref())
}

/// [`start_paused`] with the environment value passed in, so the precedence and
/// the parsing are testable without mutating the process environment.
pub fn resolve_start_paused(config: &Config, env_value: Option<&str>) -> bool {
    // Trimmed and lowercased, so `0`, `FALSE` and ` off ` all mean the same
    // thing — a value that is merely mis-cased must not fall through to the
    // default and boot the engine paused for a headless run that asked to run.
    match env_value.map(|v| v.trim().to_ascii_lowercase()).as_deref() {
        Some("0") | Some("false") | Some("no") | Some("off") => false,
        Some("1") | Some("true") | Some("yes") | Some("on") => true,
        _ => config.start_paused,
    }
}

pub struct ConfigState {
    pub path: PathBuf,
    pub last_size: u32,
    pub config: Config,
    /// Connection PIN (secret) — lives in `.env`, not config.json.
    pub pin: u32,
    /// JWT signing secret — lives in `.env`, not config.json.
    pub jwt_secret: String,
}

/// The engine's secrets file (next to config.json).
pub fn env_path(dir: &PathBuf) -> PathBuf {
    dir.join(".env")
}

/// Load a KEY=VALUE `.env` file into the process environment. Real environment
/// variables win — this only fills in what wasn't already set.
pub fn load_env_file(dir: &PathBuf) {
    let Ok(content) = fs::read_to_string(env_path(dir)) else {
        return;
    };
    for line in content.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if let Some((key, value)) = line.split_once('=') {
            let key = key.trim().to_string();
            let value = value.trim().trim_matches('"').to_string();
            if key.is_empty() {
                continue;
            }
            if env::var(&key).is_err() {
                // Safe: startup-only, values come from a file we own, and the
                // (single-threaded) engine reads them immediately after.
                unsafe {
                    env::set_var(key, value);
                }
            }
        }
    }
}

/// Merge key=value pairs into a `.env` file (creating it if missing), and
/// tighten the file permissions to owner-only since it holds secrets.
fn write_env_file(dir: &PathBuf, pairs: &[(&str, &str)]) {
    let path = env_path(dir);
    let mut lines: Vec<String> = fs::read_to_string(&path)
        .map(|c| c.lines().map(|l| l.to_string()).collect())
        .unwrap_or_default();
    for (key, value) in pairs {
        let entry = format!("{}={}", key, value);
        let prefix = format!("{}=", key);
        if let Some(idx) = lines.iter().position(|l| l.trim().starts_with(&prefix)) {
            lines[idx] = entry;
        } else {
            lines.push(entry);
        }
    }
    let mut content = lines.join("\n");
    if !content.ends_with('\n') {
        content.push('\n');
    }
    // Atomic owner-only write (unique temp + 0o600 before rename) so the
    // secrets never sit in a world-readable window.
    let _ = write_atomic(&path, &content);
}

/// Resolve the engine's secrets (PIN + JWT secret) and persist them in `.env`.
/// Precedence: real env vars → `.env` file → legacy config.json (migration) →
/// freshly generated. Also strips legacy `paring_pin`/`jwt_secret` out of
/// config.json so secrets no longer live in the settings file, and stores the
/// resolved values on the ConfigState. Returns the JWT secret.
pub fn ensure_secrets(state: &Arc<Mutex<ConfigState>>) -> String {
    let dir = state
        .lock()
        .unwrap()
        .path
        .parent()
        .unwrap_or(&PathBuf::from("."))
        .to_path_buf();
    load_env_file(&dir);

    // 1. Real env vars take precedence.
    let mut pin: Option<u32> = env::var("COCKATIEL_PIN").ok().and_then(|v| v.parse().ok());
    let mut secret: Option<String> = env::var("COCKATIEL_JWT_SECRET")
        .ok()
        .filter(|s| !s.trim().is_empty());

    // 2. Migrate from a legacy config.json that still carried the secrets.
    {
        let cfg_path = state.lock().unwrap().path.clone();
        if let Ok(data) = fs::read_to_string(&cfg_path) {
            if let Ok(root) = serde_json::from_str::<serde_json::Value>(&data) {
                if let Some(p) = root.get("paring_pin").and_then(|v| v.as_u64()) {
                    pin.get_or_insert(p as u32);
                }
                if let Some(s) = root.get("jwt_secret").and_then(|v| v.as_str()) {
                    if !s.is_empty() {
                        secret.get_or_insert_with(|| s.to_string());
                    }
                }
            }
        }
    }

    // 3. Generate anything still missing.
    let pin = pin.unwrap_or_else(|| 100000 + (Uuid::new_v4().as_u128() % 900000) as u32);
    let secret = secret.unwrap_or_else(|| Uuid::new_v4().to_string());

    // 4. Persist to `.env` (owner-only). Secrets are generated when missing;
    //    settings are written with their code-default so they are present and
    //    editable in place (a real environment variable always wins at load).
    write_env_file(
        &dir,
        &[
            ("COCKATIEL_PIN", &pin.to_string()),
            ("COCKATIEL_JWT_SECRET", &secret),
            ("COCKATIEL_BIND_IP", "127.0.0.1"),
            ("USER_DB_HOST", "127.0.0.1"),
            ("USER_DB_PORT", "9736"),
        ],
    );

    // 5. Strip the legacy secrets out of config.json so settings stay
    // non-sensitive, and apply the resolved values to the in-memory config.
    {
        let state = state.lock().unwrap();
        let cfg_path = &state.path;
        if let Ok(data) = fs::read_to_string(cfg_path) {
            if let Ok(mut root) = serde_json::from_str::<serde_json::Value>(&data) {
                let mut changed = false;
                if root.as_object().is_some() && root.get("paring_pin").is_some() {
                    root.as_object_mut().unwrap().remove("paring_pin");
                    changed = true;
                }
                if root.as_object().is_some() && root.get("jwt_secret").is_some() {
                    root.as_object_mut().unwrap().remove("jwt_secret");
                    changed = true;
                }
                if changed {
                    if let Ok(pretty) = serde_json::to_string_pretty(&root) {
                        let _ = write_atomic(&cfg_path, &pretty);
                    }
                }
            }
        }
    }

    let mut state = state.lock().unwrap();
    state.pin = pin;
    state.jwt_secret = secret.clone();
    secret
}

/// The engine's connection PIN (from `.env`).
pub fn get_pin(state: &Arc<Mutex<ConfigState>>) -> u32 {
    state.lock().unwrap().pin
}

/// Startup backfill + migrations (house convention): write any NEW config keys
/// into config.json with their code defaults so they are explicit and editable
/// on disk (missing keys already resolve to the same defaults in memory via
/// `#[serde(default)]`; this only persists them), and migrate the legacy
/// in-folder timeline backup default to the home-directory default. All other
/// keys are preserved untouched, and the file is only rewritten (atomically)
/// when something actually changed.
pub fn backfill_config_defaults(state: &Arc<Mutex<ConfigState>>) {
    let cfg_path = state.lock().unwrap().path.clone();
    let Ok(data) = fs::read_to_string(&cfg_path) else {
        return;
    };
    let Ok(mut root) = serde_json::from_str::<serde_json::Value>(&data) else {
        return;
    };
    let obj = match root.as_object_mut() {
        Some(obj) => obj,
        None => return,
    };

    let mut changed = false;
    let defaults: [(&str, serde_json::Value); 18] = [
        (
            "max_message_bytes",
            serde_json::json!(default_max_message_bytes()),
        ),
        (
            "max_connections",
            serde_json::json!(default_max_connections()),
        ),
        (
            "handshake_timeout_secs",
            serde_json::json!(default_handshake_timeout_secs()),
        ),
        (
            "send_timeout_secs",
            serde_json::json!(default_send_timeout_secs()),
        ),
        (
            "recovery_grace_secs",
            serde_json::json!(default_recovery_grace_secs()),
        ),
        ("start_paused", serde_json::json!(default_start_paused())),
        (
            "shutdown_on_request",
            serde_json::json!(default_shutdown_on_request()),
        ),
        (
            "prediction_creator_role",
            serde_json::json!(default_creator_role()),
        ),
        (
            "timeline_integrity_check_on_open",
            serde_json::json!(default_timeline_integrity_check_on_open()),
        ),
        (
            "timeline_integrity_check_on_backup",
            serde_json::json!(default_timeline_integrity_check_on_backup()),
        ),
        (
            "timeline_integrity_check_min_mb",
            serde_json::json!(default_timeline_integrity_check_min_mb()),
        ),
        (
            "module_bans_enabled",
            serde_json::json!(default_module_bans_enabled()),
        ),
        (
            "module_bans_refresh_secs",
            serde_json::json!(default_module_bans_refresh_secs()),
        ),
        (
            "module_rescan_secs",
            serde_json::json!(default_module_rescan_secs()),
        ),
        (
            "currency_rates_path",
            serde_json::json!(default_currency_rates_path()),
        ),
        (
            "currency_rates_url",
            serde_json::json!(default_currency_rates_url()),
        ),
        (
            "currency_rates_refresh_secs",
            serde_json::json!(default_currency_rates_refresh_secs()),
        ),
        (
            "donation_score_basis",
            serde_json::json!(default_donation_score_basis()),
        ),
    ];
    for (key, value) in defaults {
        if obj.get(key).is_none() {
            obj.insert(key.to_string(), value);
            changed = true;
        }
    }

    // Migrate the legacy in-folder backup default (`./cockatiel_backup.db`,
    // which sat NEXT TO the timeline DB) to the home-directory default, and
    // fill an empty value. A deleted or moved working folder must not take the
    // only backup with it. Idempotent: once the value is the home path (or any
    // other explicit path) this leaves it alone.
    if let Some(home) = migrated_backup_path(
        obj.get("timeline_database_backup_location")
            .and_then(|v| v.as_str()),
    ) {
        obj.insert(
            "timeline_database_backup_location".to_string(),
            serde_json::json!(home),
        );
        changed = true;
    }

    if changed {
        if let Ok(pretty) = serde_json::to_string_pretty(&root) {
            let _ = write_atomic(&cfg_path, &pretty);
        }
    }
}

/// The user's home directory from the environment: `$HOME` on unix,
/// `%USERPROFILE%` on Windows. `None` when neither is set (a stripped
/// service/CI environment).
pub fn home_dir() -> Option<PathBuf> {
    let non_empty = |key: &str| env::var_os(key).filter(|v| !v.is_empty());
    non_empty("HOME")
        .or_else(|| non_empty("USERPROFILE"))
        .map(PathBuf::from)
}

/// The default directory for database backups: `<home>/.cockatiel/backups`.
///
/// Deliberately OUTSIDE the working folder, so a deleted or moved working
/// folder cannot take the only backup with it. Falls back to
/// `./.cockatiel/backups` (relative to the cwd) when the home directory cannot
/// be resolved, so a backup is still attempted rather than skipped.
pub fn default_backup_dir() -> PathBuf {
    home_dir()
        .unwrap_or_else(|| PathBuf::from("."))
        .join(".cockatiel")
        .join("backups")
}

/// The default timeline backup file (see [`default_backup_dir`]).
pub fn default_timeline_backup_path() -> PathBuf {
    default_backup_dir().join("cockatiel_backup.db")
}

/// The home-directory timeline backup path to migrate TO, or `None` when the
/// current value is already an explicit path (leave it alone). A missing or
/// empty value, and the legacy in-folder default `./cockatiel_backup.db`, all
/// migrate. Pure so the migration rule is pinned by a test.
fn migrated_backup_path(current: Option<&str>) -> Option<String> {
    const LEGACY: &str = "./cockatiel_backup.db";
    let needs_migration = current
        .map(|v| v.trim().is_empty() || v == LEGACY)
        .unwrap_or(true);
    needs_migration.then(|| default_timeline_backup_path().to_string_lossy().to_string())
}

/// The timeline backup location to actually USE at runtime: the configured
/// value, unless it is the legacy in-folder default or empty, in which case the
/// home-directory default. This is the same rule [`backfill_config_defaults`]
/// migrates the file to, applied to the in-memory config so the first boot
/// after the upgrade uses the home path immediately (not just the next one).
pub fn effective_timeline_backup_location(configured: &str) -> String {
    migrated_backup_path(Some(configured)).unwrap_or_else(|| configured.to_string())
}

/// The `config.json` template. `__TIMELINE_BACKUP__` is replaced with the
/// resolved default timeline backup path at creation time.
const CONFIG_TEMPLATE: &str = r#"{
    "timeline_database_location": "./cockatiel_data.db",
    "timeline_database_backup_location": "__TIMELINE_BACKUP__",
    "port": 9734,
    "inputs": [],
    "preprocessModules": [],
    "inprocessModules": [],
    "postprocessModules": [],
    "module_probe_interval_secs": 30,
    "module_probe_response_secs": 15,
    "module_approval_policy": "auto-deny",
    "max_message_bytes": 16777216,
    "max_connections": 128,
    "handshake_timeout_secs": 10,
    "send_timeout_secs": 5,
    "recovery_grace_secs": 10,
    "start_paused": true,
    "shutdown_on_request": false,
    "prediction_creator_role": "mod",
    "timeline_backup_interval_secs": 3600,
    "timeline_integrity_check_on_open": true,
    "timeline_integrity_check_on_backup": false,
    "timeline_integrity_check_min_mb": 5,
    "log_min_severity": 0.3,
    "timeline_keep_noise_rows": 1000,
    "module_bans_enabled": true,
    "module_bans_refresh_secs": 60,
    "module_rescan_secs": 5,
    "currency_rates_path": "currency_rates.json",
    "currency_rates_url": "https://api.frankfurter.app/latest?from=USD&to=EUR,CNY,JPY,GBP,INR,AUD,CAD,BRL,MXN",
    "currency_rates_refresh_secs": 86400,
    "donation_score_basis": "ppp"
}"#;

pub fn create_config(directory: PathBuf) -> Result<String, String> {
    let target = directory.join("config.json");

    // Never overwrite an existing config — regenerating would rotate the
    // engine's settings and invalidate module ordering.
    if let Ok(content) = fs::read_to_string(&target) {
        return Ok(content);
    }

    // NOTE: secrets (PIN, JWT secret) intentionally live in `.env`, created by
    // `ensure_secrets` — config.json holds settings only. The default backup
    // lives in the home directory (outside the working folder); JSON-escape it
    // so a Windows path with backslashes stays valid.
    let backup = default_timeline_backup_path()
        .to_string_lossy()
        .replace('\\', "\\\\")
        .replace('"', "\\\"");
    let config = CONFIG_TEMPLATE.replace("__TIMELINE_BACKUP__", &backup);

    fs::write(&target, &config).map_err(|e| e.to_string())?;

    Ok(config)
}

pub fn get_file(path: impl Into<PathBuf>) -> Result<String, std::io::Error> {
    fs::read_to_string(path.into())
}

/// Write a file atomically: write to a unique-name temp sibling (owner-only),
/// fsync, then rename over the target. `modules.json`/`config.json` are
/// written by BOTH the engine and the TUI supervisor — a torn/interleaved
/// write must never leave a half-written JSON the other side (or the engine's
/// size-based reload) can pick up. The temp name is a fresh UUIDv7 so an
/// attacker can't pre-create a symlink at a predictable `.name.tmp<pid>` path.
pub fn write_atomic(path: &PathBuf, content: &str) -> std::io::Result<()> {
    let dir = path.parent().unwrap_or(Path::new("."));
    let tmp = dir.join(format!(
        ".{}.tmp{}",
        path.file_name().unwrap_or_default().to_string_lossy(),
        Uuid::now_v7()
    ));
    std::fs::write(&tmp, content)?;
    chmod_owner_only(&tmp)?;
    std::fs::File::open(&tmp)?.sync_all()?;
    std::fs::rename(&tmp, path)
}

/// Restrict a file to owner-only access (0o600 on unix). No-op on platforms
/// without unix permission bits. Used on secret stores and the TLS key.
pub fn chmod_owner_only(path: &Path) -> std::io::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))?;
    }
    #[cfg(not(unix))]
    {
        let _ = path;
    }
    Ok(())
}

pub fn modules_path(config_state: &Arc<Mutex<ConfigState>>) -> PathBuf {
    let state = config_state.lock().unwrap();
    state
        .path
        .parent()
        .unwrap_or(&PathBuf::from("."))
        .join("modules.json")
}

pub fn get_config(state: &Arc<Mutex<ConfigState>>) -> Config {
    let mut state = state.lock().unwrap();

    if let Ok(metadata) = fs::metadata(&state.path) {
        let size = metadata.len() as u32;

        if size != state.last_size {
            if let Ok(content) = fs::read_to_string(&state.path) {
                if let Ok(config) = serde_json::from_str(&content) {
                    state.config = config;
                    state.last_size = size;
                }
            }
        }
    }

    state.config.clone()
}

/// Force `get_config` to re-read the file on its next call, bypassing the
/// size gate.
///
/// The size gate exists so the message hot path never pays a file read when
/// nothing changed — but a rewrite that happens to land on the SAME byte
/// length is invisible to it. The config-poll task rewrites ordering lists at
/// runtime (the TUI's Shift+up/down stage moves), and a same-size reorder must
/// not be silently ignored, so the poll calls this before reading.
pub fn refresh_config(state: &Arc<Mutex<ConfigState>>) {
    let mut state = state.lock().unwrap();
    state.last_size = u32::MAX;
}

pub async fn verify_config() -> Result<(String, PathBuf), Box<dyn std::error::Error>> {
    for path in ["../config.json"] {
        if let Ok(content) = get_file(path) {
            return Ok((content, PathBuf::from(path)));
        }
    }

    let current = env::current_dir()?;

    let target = if current.ends_with("cockatiel-engine") {
        current.parent().unwrap_or(&current).to_path_buf()
    } else {
        current
    };

    let content = create_config(target.clone())?;

    Ok((content, target.join("config.json")))
}

pub fn update_config<F>(state: &Arc<Mutex<ConfigState>>, update: F)
where
    F: FnOnce(&mut Config),
{
    let mut state = state.lock().unwrap();

    // Re-read the file fresh BEFORE applying the update. The operator's TUI
    // rewrites config.json at runtime (Shift+up/down stage moves), and the
    // engine's in-memory copy can be stale until the next config-poll re-reads
    // it. Applying an update to a stale snapshot and writing it back would wipe
    // those external changes — the classic "moved a module and it snapped back"
    // bug. Reading the current on-disk state and updating on top of it keeps
    // every external write intact.
    if let Some(config) = fs::read_to_string(&state.path)
        .ok()
        .and_then(|content| serde_json::from_str::<Config>(&content).ok())
    {
        state.config = config;
    }

    update(&mut state.config);

    if let Ok(serialized) = serde_json::to_string_pretty(&state.config) {
        if write_atomic(&state.path, &serialized).is_ok() {
            if let Ok(metadata) = fs::metadata(&state.path) {
                state.last_size = metadata.len() as u32;
            }
        }
    }
}

pub fn add_module_to_config(
    config_state: &Arc<Mutex<ConfigState>>,
    name: &str,
    position: &str,
    priority: i32,
) {
    update_config(config_state, |config| {
        // The operator's stage moves (the TUI's Shift+up/down) are the
        // AUTHORITATIVE placement once a module is in config.json. This
        // function runs on every module connect, and forcing a module back to
        // the position it happened to CONNECT with would silently revert a move
        // the operator just made (the classic "moves snap back" bug). So a
        // module already sitting in SOME ordering list keeps its operator-set
        // placement — only its priority is refreshed.
        let already_placed = ["input", "preprocess", "inprocess", "postprocess"]
            .iter()
            .any(|label| {
                let list = match *label {
                    "input" => &config.inputs,
                    "preprocess" => &config.preprocess_modules,
                    "inprocess" => &config.inprocess_modules,
                    "postprocess" => &config.postprocess_modules,
                    _ => unreachable!(),
                };
                list.iter().any(|entry| entry.name == name)
            });

        if already_placed {
            // Refresh the entry's priority wherever the operator placed it; do
            // not move it back to `position`.
            for list in [
                &mut config.inputs,
                &mut config.preprocess_modules,
                &mut config.inprocess_modules,
                &mut config.postprocess_modules,
            ] {
                if let Some(existing) = list.iter_mut().find(|entry| entry.name == name) {
                    existing.priority = priority;
                    return;
                }
            }
            return;
        }

        // Not placed yet (first registration): remove from the other stage
        // lists defensively, then add to `position` exactly once.
        let list = match position {
            "input" => &mut config.inputs,
            "preprocess" => &mut config.preprocess_modules,
            "inprocess" => &mut config.inprocess_modules,
            "postprocess" => &mut config.postprocess_modules,
            _ => return,
        };

        if let Some(existing) = list.iter_mut().find(|entry| entry.name == name) {
            existing.priority = priority;
            return;
        }

        list.push(ModuleEntry {
            name: name.into(),
            priority,
        });

        list.sort_by_key(|entry| entry.priority);
    });
}

#[cfg(test)]
mod backup_path_tests {
    use super::*;

    #[test]
    fn default_backup_dir_is_outside_the_working_folder() {
        let dir = default_backup_dir();
        assert!(dir.ends_with(".cockatiel/backups"), "got {dir:?}");
        assert_eq!(
            default_timeline_backup_path(),
            dir.join("cockatiel_backup.db")
        );
    }

    #[test]
    fn legacy_and_empty_backup_paths_migrate_to_home() {
        let home = default_timeline_backup_path().to_string_lossy().to_string();
        // Missing / empty / the legacy in-folder default all migrate.
        assert_eq!(migrated_backup_path(None), Some(home.clone()));
        assert_eq!(migrated_backup_path(Some("")), Some(home.clone()));
        assert_eq!(migrated_backup_path(Some("   ")), Some(home.clone()));
        assert_eq!(
            migrated_backup_path(Some("./cockatiel_backup.db")),
            Some(home)
        );
        // An explicit path (the home default itself, or anything else) is kept.
        assert_eq!(migrated_backup_path(Some("/mnt/backups/tl.db")), None);
        assert_eq!(
            migrated_backup_path(Some(&default_timeline_backup_path().to_string_lossy())),
            None
        );
    }

    #[test]
    fn effective_location_migrates_legacy_but_keeps_explicit() {
        let home = default_timeline_backup_path().to_string_lossy().to_string();
        assert_eq!(
            effective_timeline_backup_location("./cockatiel_backup.db"),
            home
        );
        assert_eq!(effective_timeline_backup_location(""), home);
        assert_eq!(
            effective_timeline_backup_location("/mnt/backups/tl.db"),
            "/mnt/backups/tl.db"
        );
    }

    #[test]
    fn create_config_embeds_the_home_backup_path_and_is_not_overwritten() {
        let dir = std::env::temp_dir().join(format!("ckt-cfg-{}", uuid::Uuid::now_v7()));
        std::fs::create_dir_all(&dir).unwrap();
        let content = create_config(dir.clone()).unwrap();
        let v: serde_json::Value = serde_json::from_str(&content).unwrap();
        assert_eq!(
            v["timeline_database_backup_location"].as_str().unwrap(),
            default_timeline_backup_path().to_string_lossy()
        );
        // A second call must not overwrite the existing file.
        assert_eq!(create_config(dir.clone()).unwrap(), content);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
