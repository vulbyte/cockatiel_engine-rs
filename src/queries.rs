//! The engine's `DatabaseQuery` surface: every operation the engine answers
//! for a connected module, and the gate that decides who may ask.
//!
//! This is the landing site of the `Payload::DatabaseQuery` arm that used to
//! be an ~340-line `if / else if` chain inside the WebSocket receive loop in
//! `main.rs`. The split is deliberately behaviour-preserving: the arm's chain
//! order, its gate strings, and its `(success, result_blob, error)` results are
//! all reproduced here exactly, because that chain order is load-bearing (see
//! [`classify_query`] and [`caller_gate`]) and its strings are matched on by
//! the TUI and the compliance test runner.
//!
//! Two things make the chain testable in isolation, which it never was while
//! it lived in the socket loop:
//!
//! * [`classify_query`] — the pure routing decision, query_id -> [`QueryRoute`].
//!   Extracted from the chain so the branch set can be asserted, not eyeballed.
//! * [`caller_gate`] — the pure authorisation decision, (op, caller) -> denial.
//!   Extracted from the chain's inline `if !is_control_surface(..)` guards.

#![allow(clippy::type_complexity)]

use prost::Message;
use std::{
    collections::HashMap,
    env,
    sync::{
        Arc, Mutex,
        atomic::{AtomicU64, Ordering},
    },
    time::{Duration, Instant},
};
use uuid::Uuid;

use crate::auth::AuthStore;
use crate::cockatiel_protobuf::{
    AuthVerify, ChatMessage, ContainerForModule, DatabaseQueryResult, Log, MessagePreProcess,
    Prompt, QueryOp as WireQueryOp, QueryParams, Shutdown, container_for_module::Payload,
};
use crate::config::{Config, ConfigState, get_config};
use crate::credentials::{
    credential_values_map, is_config_complete, save_module_credentials, validate_credential_fields,
};
use crate::database::DatabaseManager;
use crate::module_manager::ModuleRegistry;
use crate::module_registry::ModuleRegistryPersistence;
use crate::pipeline::{PipelineOrchestrator, SendOutcome};
use crate::platform_polls::SharedPlatformPolls;
use crate::stream_rewards::{SharedStreamTracker, apply_multiplier};
use crate::user_db_client::{
    SharedUserDbClient, user_achievement_to_json, user_badge_to_json, user_equipped_to_json,
    user_to_json, user_unlock_to_json, userdb_response_to_json,
};
use crate::{
    EngineState, PromptSink, SharedChannelStats, SharedPromptRoutes, effective_permissions,
    is_control_surface, is_test_runner, log_event, log_event_broadcast, may_read_other_credentials,
    userdb_actor_perm,
};

/// TEMPORARY account-merge bridge.
///
/// The external `cockatiel-proto` revision is unpublished, so there is no
/// `MergeUsers` op to call yet. Until there is, the `userdb_merge_users` route
/// tunnels a merge request through the existing `write_user_value` op using this
/// reserved key (NUL + `__cockatiel_merge__`, which no user value will ever
/// legitimately use); the user-db's `WriteUserValue` handler intercepts the key
/// and merges instead of writing.
///
/// MUST stay byte-identical to `MERGE_RESERVED_KEY` in the user-db's
/// `src/main.rs`. Delete this const (and the bridge) once the proto
/// `MergeUsers` op ships.
pub(crate) const MERGE_RESERVED_KEY: &str = "\u{0}__cockatiel_merge__";

/// Write bridge key for per-user module config. A write under this key
/// deep-merges the JSON patch into the user's `"user_config"` object instead of
/// storing the key. MUST stay byte-identical to `USER_CONFIG_RESERVED_KEY` in
/// the user-db's `src/main.rs` and in `src/user_db_client.rs`.
pub(crate) const USER_CONFIG_RESERVED_KEY: &str = "\u{0}__cockatiel_user_config__";

/// The result of answering one query: the triple the dispatcher has always
/// produced. Kept as a named struct so the response envelope and the dispatch
/// chain agree on one shape, with [`From`] to build it from a bare tuple.
pub(crate) struct QueryOutcome {
    pub success: bool,
    pub result_blob: Vec<u8>,
    pub error: String,
}

/// The engine's build identity, stamped into the binary by `build.rs`.
///
/// Kept separate from the `engine_info` payload so the values can be asserted
/// without constructing an engine/config.
fn engine_build_identity() -> (&'static str, &'static str) {
    (env!("CARGO_PKG_VERSION"), env!("COCKATIEL_GIT_HASH"))
}

/// The canonical authority tier ladder exposed to modules by `engine_info`.
/// Order is display order; values are the gate numbers from
/// [`crate::pipeline`]. Kept as a pure constant so the payload is testable.
pub(crate) const AUTHORITY_TIERS: [(&str, u32); 5] = [
    ("user", crate::pipeline::AUTHORITY_USER),
    ("sponsor", crate::pipeline::AUTHORITY_SPONSOR),
    ("mod", crate::pipeline::AUTHORITY_MOD),
    ("admin", crate::pipeline::AUTHORITY_ADMIN),
    ("owner", crate::pipeline::AUTHORITY_OWNER),
];

/// The `authority_tiers` array for `engine_info`, rendered from
/// [`AUTHORITY_TIERS`].
fn authority_tiers_json() -> serde_json::Value {
    AUTHORITY_TIERS
        .iter()
        .map(|(name, value)| serde_json::json!({ "name": name, "value": value }))
        .collect::<Vec<_>>()
        .into()
}

/// The pure `engine_info` JSON payload: connection metadata plus the build
/// identity the TUI renders as `Engine: v<version> (<commit>)`.
fn engine_info_json(
    port: u16,
    pin: serde_json::Value,
    timeline_database_location: &str,
    command_token: &str,
) -> serde_json::Value {
    let (version, git_commit) = engine_build_identity();
    serde_json::json!({
        "port": port,
        "pin": pin,
        "timeline_database_location": timeline_database_location,
        "version": version,
        "git_commit": git_commit,
        "authority_tiers": authority_tiers_json(),
        "command_token": crate::config::normalize_command_token(command_token),
    })
}

impl QueryOutcome {
    fn success(blob: Vec<u8>) -> Self {
        Self {
            success: true,
            result_blob: blob,
            error: String::new(),
        }
    }

    fn denied(error: impl Into<String>) -> Self {
        Self {
            success: false,
            result_blob: Vec::new(),
            error: error.into(),
        }
    }
}

impl From<(bool, Vec<u8>, String)> for QueryOutcome {
    fn from((success, result_blob, error): (bool, Vec<u8>, String)) -> Self {
        Self {
            success,
            result_blob,
            error,
        }
    }
}

/// How far along the control-surface shutdown is.
///
/// The two-step [`ShutdownStage::Requested`] -> [`ShutdownStage::Answered`]
/// split IS the guarantee that the caller is told the answer before the process
/// goes away. Collapsing it into one flag is the bug this type exists to make
/// impossible: a shutdown that fires the moment the request is accepted tears
/// the socket down mid-response, and the TUI is left holding a dead connection
/// with no idea whether its request was honoured.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ShutdownStage {
    /// Nobody has asked.
    Idle,
    /// The engine accepted the request; the answer is on its way to the caller.
    Requested,
    /// The answer has been written to the caller's socket (or the socket is
    /// gone, so no answer is possible any more). The process may exit.
    Answered,
}

/// The engine's control-surface shutdown signal, carried on
/// [`QueryContext`] and observed by the main loop.
///
/// One-shot and monotonic: `Idle` -> `Requested` -> `Answered`, never back. It
/// is a `watch` channel rather than a bare `AtomicBool` so an observer that
/// arrives after the fact still reads the current stage instead of blocking on
/// a notification that was already sent — the same shape the per-session kill
/// switch in `main.rs` uses.
pub(crate) struct ShutdownSignal {
    tx: tokio::sync::watch::Sender<ShutdownStage>,
    /// A retained receiver, purely to keep the channel OPEN. A `watch` channel
    /// whose last receiver is dropped refuses `send`, which would turn every
    /// shutdown request into a silent no-op — the one failure mode this type
    /// must not have.
    keep_open: tokio::sync::watch::Receiver<ShutdownStage>,
}

pub(crate) type SharedShutdown = Arc<ShutdownSignal>;

impl ShutdownSignal {
    /// A fresh signal, parked at [`ShutdownStage::Idle`].
    pub(crate) fn new() -> SharedShutdown {
        let (tx, keep_open) = tokio::sync::watch::channel(ShutdownStage::Idle);
        Arc::new(Self { tx, keep_open })
    }

    /// The current stage. Cheap, and never blocks.
    pub(crate) fn stage(&self) -> ShutdownStage {
        *self.keep_open.borrow()
    }

    /// Raise the request. Called from the query path the moment the engine has
    /// DECIDED to honour a shutdown — the response is still to be written, so
    /// this deliberately does not release the exit.
    pub(crate) fn request(&self) {
        let _ = self.tx.send(ShutdownStage::Requested);
    }

    /// The answer has reached the caller's socket (or the socket died with the
    /// answer still queued, in which case no answer is ever coming). Only now
    /// may the process begin exiting.
    pub(crate) fn mark_answered(&self) {
        let _ = self.tx.send(ShutdownStage::Answered);
    }

    /// Resolve once the answer is confirmed, so the main loop can exit. Resolves
    /// immediately if it is already confirmed — including when the engine
    /// observed the request before this was awaited.
    pub(crate) async fn wait_answered(&self) {
        let mut stage = self.tx.subscribe();
        loop {
            if *stage.borrow_and_update() == ShutdownStage::Answered {
                return;
            }
            // Cannot error: the Sender is held by `self`, which outlives this
            // borrow. Looping re-reads the value, so a notification that
            // arrives before the first poll is never lost.
            let _ = stage.changed().await;
        }
    }

    /// A receiver for the main loop's accept loop to select on. Separate from
    /// [`ShutdownSignal::wait_answered`] so the loop can watch for the REQUEST
    /// and only then wait for the answer.
    pub(crate) fn subscribe(&self) -> tokio::sync::watch::Receiver<ShutdownStage> {
        self.tx.subscribe()
    }
}

/// Everything the query surface needs from the connection loop, borrowed for
/// the duration of one `DatabaseQuery`.
///
/// The fields are the same `Arc`/`Mutex` shapes the loop already held; this
/// only gives the query code a name for them instead of reaching into the
/// loop's locals.
/// The latest stream leaderboard JSON, pushed by the `stream-leaderboard`
/// module (`leaderboard_report`) and served to the control surface
/// (`stream_leaderboard`). `None` until the module reports.
pub(crate) type SharedLeaderboard = Arc<Mutex<Option<serde_json::Value>>>;

/// The operator's desired stream control (title / scheduled start / thumbnail),
/// set by the TUI via `stream_control`. Platform adapters poll `stream_schedule`
/// and apply it. `revision` bumps on every change so an adapter can tell whether
/// it has already applied the current values.
#[derive(Debug, Clone, Default, serde::Serialize, serde::Deserialize)]
pub(crate) struct StreamControl {
    #[serde(default)]
    pub title: String,
    /// Scheduled start, epoch milliseconds. `0` = no schedule.
    #[serde(default)]
    pub scheduled_start_ms: i64,
    /// Local filesystem path to a thumbnail image (the service uploads it).
    #[serde(default)]
    pub thumbnail_path: String,
    /// Bumped on every `stream_control` write.
    #[serde(default)]
    pub revision: u64,
    #[serde(default)]
    pub updated_at_ms: i64,
}

/// An adapter's report of applying a `StreamControl` revision.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub(crate) struct StreamControlStatus {
    pub platform: String,
    pub revision: u64,
    pub ok: bool,
    pub message: String,
    pub applied_at_ms: i64,
}

/// The engine's stream-control state: the desired control plus each adapter's
/// last apply status, keyed by platform.
#[derive(Debug, Clone, Default)]
pub(crate) struct StreamSchedule {
    pub control: StreamControl,
    pub statuses: HashMap<String, StreamControlStatus>,
    /// Where the control is persisted (set at startup). `None` disables
    /// persistence — used by tests, which must not write to the cwd.
    pub persist_path: Option<std::path::PathBuf>,
}

/// Shared stream-control state (see [`StreamSchedule`]).
pub(crate) type SharedStreamSchedule = Arc<Mutex<StreamSchedule>>;

impl StreamSchedule {
    /// Load the persisted control from `path` (if present) and remember it for
    /// future saves. A missing/corrupt file yields a fresh empty schedule.
    pub fn load(path: std::path::PathBuf) -> Self {
        let mut schedule = Self::default();
        if let Ok(data) = std::fs::read_to_string(&path) {
            schedule.control = serde_json::from_str::<StreamControl>(&data).unwrap_or_default();
        }
        schedule.persist_path = Some(path);
        schedule
    }

    /// The JSON the TUI reads (`stream_schedule`) and the adapters poll: the
    /// desired control plus every adapter's last status.
    fn to_json(&self) -> serde_json::Value {
        let statuses: Vec<serde_json::Value> = self
            .statuses
            .values()
            .map(|s| {
                serde_json::json!({
                    "platform": s.platform,
                    "revision": s.revision,
                    "ok": s.ok,
                    "message": s.message,
                    "applied_at_ms": s.applied_at_ms,
                })
            })
            .collect();
        serde_json::json!({
            "title": self.control.title,
            "scheduled_start_ms": self.control.scheduled_start_ms,
            "thumbnail_path": self.control.thumbnail_path,
            "revision": self.control.revision,
            "updated_at_ms": self.control.updated_at_ms,
            "statuses": statuses,
        })
    }
}

/// A module's self-reported resident-set size, as last reported to the engine.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct ModuleMetrics {
    pub rss_bytes: u64,
    /// When the engine accepted the report (epoch milliseconds).
    pub updated_at_ms: i64,
}

/// Self-reported module RAM metrics, keyed by the CALLING module's name.
///
/// A module may be remote (a separate process, possibly on another host), so
/// the engine cannot measure this itself; the value is trusted only as far as
/// the module's own report goes and is never attributed to another module.
pub(crate) type SharedModuleMetrics = Arc<Mutex<HashMap<String, ModuleMetrics>>>;

pub(crate) struct QueryContext<'a> {
    /// The timeline database.
    pub db: &'a DatabaseManager,
    /// Live module sessions (for `module_list` and `test_probe` liveness).
    pub auth_store: &'a AuthStore,
    /// Used to reach a module's socket for `test_probe`.
    pub orchestrator: &'a PipelineOrchestrator,
    /// Engine log/timeline sink; every branch logs through it.
    pub ui_state: &'a Arc<Mutex<EngineState>>,
    /// The engine-internal user database.
    pub user_db_client: &'a SharedUserDbClient,
    /// Per-user stream streak + activity multiplier, applied to positive score
    /// deltas in `userdb_adjust_score`.
    pub stream_tracker: &'a SharedStreamTracker,
    /// Config + PIN, for `engine_info` and `test_run`.
    pub config_state: &'a Arc<Mutex<ConfigState>>,
    /// Persisted `modules.json` knowledge, for `module_list`.
    pub module_registry: &'a ModuleRegistryPersistence,
    /// Manifests discovered on disk, for `module_list` + `set_credentials`.
    pub discovered_registry: &'a Arc<Mutex<ModuleRegistry>>,
    /// Where a prompt is waiting to be answered, for `module_list`.
    pub prompt_routes: &'a SharedPromptRoutes,
    /// Per-channel viewer/member counts, for `channel_viewers`.
    pub channel_stats: &'a SharedChannelStats,
    /// Latest stream leaderboard report, for `stream_leaderboard` /
    /// `leaderboard_report`.
    pub leaderboard: &'a SharedLeaderboard,
    /// Desired stream control + adapter statuses, for `stream_control` /
    /// `stream_schedule` / `stream_control_status`.
    pub stream_schedule: &'a SharedStreamSchedule,
    /// Latest platform-poll command + adapter reports, for
    /// `platform_poll_command` / `platform_poll_control` /
    /// `platform_poll_report` / `platform_poll_status`.
    pub platform_polls: &'a SharedPlatformPolls,
    /// Self-reported module RAM metrics, for `module_metrics_report` and the
    /// `ram_bytes` column of `module_list`.
    pub module_metrics: &'a SharedModuleMetrics,
    /// The engine-owned metrics database, for `stats_chart` / `stats_metrics`.
    pub stats_db: &'a crate::stats::SharedStatsDb,
    /// Engine config-sync manager + module state DB, for `config_sync_*` /
    /// `module_state_get`.
    pub config_sync: &'a crate::config_sync::SharedConfigSync,
    /// The engine-owned process table, for `module_start` / `module_stop` /
    /// `module_restart` (the single-WebSocket control-surface rewrite).
    pub supervisor: &'a crate::SharedSupervisor,
    /// Manual stream-liveness override, for `stream_set_live` / `stream_live`.
    pub stream_override: &'a crate::SharedStreamOverride,
    /// The calling module — this is what every gate keys off.
    pub module_name: &'a str,
    /// The calling module's instance uuid, echoed on the response.
    pub instance_uuid7: &'a str,
    /// Outbound channel to the calling module.
    pub tx: &'a tokio::sync::mpsc::Sender<ContainerForModule>,
    /// The engine's control-surface shutdown signal. `engine_shutdown` raises
    /// it; the main loop waits on it.
    pub shutdown: &'a SharedShutdown,
    /// Whether the caller connected over loopback; grants owner perms in the
    /// privileged userdb mutations.
    pub peer_loopback: bool,
}

/// Where the dispatcher sends a query. One variant per branch of the original
/// `if / else if` chain, in the chain's order.
///
/// The two family variants (`ModFamily`, `UserdbFamily`) exist because the
/// chain routed on a PREFIX, not on a known name: `mod_foo` and `userdb_foo`
/// reach their family's handler and are rejected *there*, after the prefix
/// match, with `Unknown mod query: foo`. A classification that only knew the
/// named operations would send those to the read-only SQL fallback instead,
/// which is a different answer to the same request.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum QueryRoute {
    DbStatus,
    ModuleList,
    EngineInfo,
    /// Hold / release the whole message pipeline. Control surface only.
    PipelineSetPaused,
    /// Ask the engine to shut down, if its own config permits. Control surface
    /// only.
    EngineShutdown,
    TestRun,
    TestProbe,
    AuditList,
    AuditApprove,
    AuditReject,
    /// Any `mod_`-prefixed query_id.
    ModFamily,
    ChatMerit,
    ChatDemerit,
    ChatVerifyIdentity,
    /// Platform-verified sponsor flag only (e.g. Discord server boosts).
    ChatSetSponsor,
    /// Engine-originated platform reply on behalf of a module (the engine
    /// authors the message, so there is no actor gate). Restricted to the
    /// `clip` module and the control surface.
    ChatReply,
    UserdbAdjustScore,
    /// Read a user's current score. Predictions module + control surface only.
    PredictionGetScore,
    /// Read the engine's in-memory per-channel viewer/member counts. Open to
    /// every authenticated module — the data is public stream information.
    ChannelViewers,
    /// Read whether ANY channel is currently live, plus the live platforms.
    /// Open to every authenticated module (public stream information).
    StreamLive,
    /// Manually force (or clear) the stream-liveness override, for testing and
    /// manual control. Control surface only. Payload `{"live": true|false|null}`.
    StreamSetLive,
    /// Read the cached stream leaderboard (the `stream-leaderboard` module's
    /// last report). Control surface only.
    StreamLeaderboard,
    /// The `stream-leaderboard` module's report of the current per-stream
    /// leaderboard; the engine caches it and serves it via `stream_leaderboard`.
    /// Restricted to that module.
    StreamLeaderboardReport,
    /// Set the desired stream control (title / scheduled start / thumbnail).
    /// Control surface only.
    StreamControl,
    /// Read the desired stream control + each adapter's apply status. Open to
    /// every authenticated module — the adapters poll it.
    StreamSchedule,
    /// An adapter's report of applying a `stream_control` revision. Restricted
    /// to the platform adapters.
    StreamControlStatus,
    /// Write the latest platform-poll command. Control surface or
    /// `poll:integrate`.
    PlatformPollCommand,
    /// Read the latest platform-poll command. Open to every module.
    PlatformPollControl,
    /// An adapter's report of a native platform poll. Control surface or
    /// `adapter:poll`.
    PlatformPollReport,
    /// Read latest platform-poll reports, optionally filtered by poll id.
    /// Control surface or `poll:integrate`.
    PlatformPollStatus,
    /// Start a module's child process (`module_start`). Control surface only.
    ModuleStart,
    /// List known/pending nodes and placements (`node_list`). Control surface only.
    NodeList,
    /// Dial + auto-trust a remote node (`node_connect`). Control surface only.
    NodeConnect,
    /// Add selected modules from a node's inventory as local aliases
    /// (`node_add_modules`). Control surface only.
    NodeAddModules,
    /// Approve a pending node (`node_approve`). Control surface only.
    NodeApprove,
    /// Deny/remove a pending node (`node_deny`). Control surface only.
    NodeDeny,
    /// Place a module on a node (`node_place`). Control surface only.
    NodePlace,
    /// Remove a module placement (`node_unplace`). Control surface only.
    NodeUnplace,
    /// Send SET_LISTEN to an online node (`node_set_listen`). Control surface only.
    NodeSetListen,
    /// Remove a node registry entry + placements (`node_remove`). Control surface only.
    NodeRemove,
    /// Stop a module's child process (`module_stop`). Control surface only.
    ModuleStop,
    /// Restart a module's child process (`module_restart`). Control surface only.
    ModuleRestart,
    /// Delete a module (`module_delete`): stop it, drop its approval entry, and
    /// remove it from the pipeline ordering. Control surface only.
    ModuleDelete,
    /// Toggle a module's autostart manifest flag (`module_set_autostart`).
    /// Control surface only.
    ModuleSetAutostart,
    /// Update allowlisted manifest fields (`module_update_manifest`): autostart,
    /// live_only, price, min_rank, authority. Control surface only.
    ModuleUpdateManifest,
    /// Empty a module's `.env` + `config.json` values (keys kept)
    /// (`module_clear_config`). Control surface only.
    ModuleClearConfig,
    /// Duplicate a module under a new name sharing its binary/manifest, then
    /// launch it as its own process (`module_duplicate`). Control surface only.
    ModuleDuplicate,
    /// List engine-owned module profiles (`profile_list`). Read-only, open to
    /// every authenticated module.
    ProfileList,
    /// Create a custom profile (`profile_create`). Control surface only.
    ProfileCreate,
    /// Delete a custom profile (`profile_delete`). Control surface only.
    ProfileDelete,
    /// Rename a custom profile (`profile_rename`). Control surface only.
    ProfileRename,
    /// Replace a profile's module set (`profile_set_modules`). Control surface only.
    ProfileSetModules,
    /// Set the active profile or `"auto"` (`profile_set_active`). Control surface only.
    ProfileSetActive,
    /// Update a profile's display abbreviation/color (`profile_set_style`).
    /// Control surface only.
    ProfileSetStyle,
    /// List editable config targets (`config_targets`). Control surface only.
    ConfigTargets,
    /// Read one config source of a target (`config_read`). Control surface only.
    ConfigRead,
    /// Write one config source of a target (`config_write`). Control surface only.
    ConfigWrite,
    /// List pending config-sync conflicts (`config_sync_conflicts`). Control
    /// surface only.
    ConfigSyncConflicts,
    /// Resolve a pending config-sync conflict (`config_sync_resolve`). Control
    /// surface only.
    ConfigSyncResolve,
    /// Read stored module state (`module_state_get`). Control surface only.
    ModuleStateGet,
    /// Global block / unblock (`userdb_block`, `userdb_unblock`). Open to any
    /// authenticated module at the dispatcher; the handler
    /// (`resolve_block_actor_and_target`) enforces that the *actor* named in
    /// the payload is a mod/admin/owner. Same "gated in the handler" shape as
    /// the `mod_*` family.
    UserdbBlock,
    /// Read-only presentation metadata for a batch of users
    /// (`userdb_get_user_meta`). Open to the control surface and to any module
    /// declaring `userdb:read-meta`; exposes only uuid7 + display fields.
    UserdbMeta,
    /// Public user profile lookup via `userdb_get_profile` (open to modules
    /// with `userdb:read-profile`; exposes safe profile fields, never flags
    /// or raw user values beyond the display name color).
    UserdbProfile,
    /// Set a user's primary/user-info color (`head_background_color`) or accent
    /// color (`accent_color`) via `userdb_set_color`.
    /// Gated on `userdb:write-color`; modifying another user also requires the
    /// actor to be mod/admin/owner (verified against the user DB).
    UserdbSetColor,
    /// Link platform-native user ids (e.g. Discord snowflakes) to existing
    /// users by platform handle. Gated on `userdb:link-channel` so adapters
    /// can backfill id lookups without gaining general userdb access.
    UserdbLinkChannels,
    /// Read a user's achievements, unlocks and equipped slots
    /// (`userdb_get_achievement_state`). Gate: control surface or
    /// `userdb:read-achievements`.
    UserdbGetAchievementState,
    /// Atomically grant achievements/unlocks (`userdb_grant_rewards`). Gate:
    /// control surface or `userdb:write-achievements`.
    UserdbGrantRewards,
    /// Equip/clear an unlock slot (`userdb_set_equipped`). Gate: control
    /// surface or `userdb:write-achievements`.
    UserdbSetEquipped,
    /// Paginated list of achievement candidate users
    /// (`userdb_achievement_candidates`). Gate: control surface or
    /// `userdb:read-achievements`.
    UserdbAchievementCandidates,
    /// Read a user's per-module config (`userdb_get_user_config`). Gate:
    /// control surface or `userdb:read-user-config`.
    UserdbGetUserConfig,
    /// Deep-merge a patch into a user's per-module config
    /// (`userdb_update_user_config`). Gate: control surface or
    /// `userdb:write-user-config`.
    UserdbUpdateUserConfig,
    /// A chat module's report of the bans it currently holds
    /// (`module_bans_report`). The engine merges each reported identity into the
    /// module-ban cache, so a ban manually added/removed in a module's
    /// `bans.json` is picked up on the next refresh. Open to every authenticated
    /// module: a module reports only its OWN bans and the engine aggregates.
    ModuleBansReport,
    /// A module's self-reported resident memory (`module_metrics_report`).
    /// Open to every authenticated module: a module reports only its OWN
    /// footprint, and the engine stores it under `ctx.module_name` — never a
    /// name taken from the payload. The caller may be remote, so this is the
    /// only source of RAM data the engine has.
    ModuleMetricsReport,
    /// Any `userdb_`-prefixed query_id, after the exact `userdb_adjust_score`
    /// and `userdb_block`/`userdb_unblock` matches above have had their chance.
    UserdbFamily,
    SetCredentials,
    TestArchive,
    /// Bucketed metric time series from the engine-owned stats DB (`stats_chart`).
    /// Control surface only.
    StatsChart,
    /// Distinct metric names in the stats DB (`stats_metrics`). Control surface only.
    StatsMetrics,
    /// Database-manager inspection: paths/sizes/counts (`db_info`). Control surface only.
    DbInfo,
    /// Preview an age-tier cleanup (`db_cleanup_preview`). Control surface only.
    DbCleanupPreview,
    /// Execute an age-tier cleanup (`db_cleanup`). Control surface only.
    DbCleanup,
    /// One-shot timeline aggregates (total messages / users / commands,
    /// platform counts and errors, recent chart buckets). Control surface.
    Stats,
    /// A single user's activity over a time window (messages, commands, score,
    /// merits, demerits, donations, plus ban/timeout point events).
    /// Control surface.
    UserActivity,
    /// List timeline events with filters + pagination + per-kind counts. Control
    /// surface.
    TimelineList,
    /// Delete non-critical (logs + errors) timeline events older than a date and
    /// record an immutable `delete_audit` event. Control surface.
    TimelineCleanup,
    /// List the immutable delete-audit events. Control surface.
    TimelineDeleteAudit,
    /// Any query the engine does not name. Denied outright — there is no raw
    /// SQL fallback.
    Unsupported,
}

/// The routing decision, split out of the dispatch chain so the branch set is
/// assertable.
///
/// **The order of the tests below IS the behaviour.** Two entries only make
/// sense in their current position:
///
/// * `userdb_adjust_score` (and its suffixed `userdb_adjust_score:<id>`
///   correlation form) must be matched before the `userdb_` prefix test,
///   because `"userdb_adjust_score".starts_with("userdb_")` is true — moved
///   down, it would be swallowed by the family and answered by
///   `userdb_virtual_query`, which has no case for it and would answer
///   `Unknown userdb query: userdb_adjust_score` instead of applying the
///   delta. Its own three-way gate (control surface OR `score-messages` OR
///   `predictions`) would also be replaced by the family's control-surface-only
///   gate. Exact `"userdb_adjust_score"` keeps matching first.
/// * `userdb_adjust_score` must sit after `chat_verify_identity` and the
///   `mod_` prefix test for the same family-ordering reason: a rename that
///   collided with an earlier prefix would change which handler runs.
///
/// The `mod_` prefix test precedes the `userdb_` prefix test. That ordering is
/// not actually load-bearing — no string begins with both `mod_` and
/// `userdb_` — but it is preserved as-is rather than tidied.
pub(crate) fn classify_query(query_id: &str) -> QueryRoute {
    match query_id {
        "db_status" => QueryRoute::DbStatus,
        "module_list" => QueryRoute::ModuleList,
        "engine_info" => QueryRoute::EngineInfo,
        "pipeline_set_paused" => QueryRoute::PipelineSetPaused,
        "engine_shutdown" => QueryRoute::EngineShutdown,
        "test_run" => QueryRoute::TestRun,
        "test_probe" => QueryRoute::TestProbe,
        "audit_list" => QueryRoute::AuditList,
        "audit_approve" => QueryRoute::AuditApprove,
        "audit_reject" => QueryRoute::AuditReject,
        _ if query_id.starts_with("mod_") => QueryRoute::ModFamily,
        "chat_merit" => QueryRoute::ChatMerit,
        "chat_demerit" => QueryRoute::ChatDemerit,
        "chat_verify_identity" => QueryRoute::ChatVerifyIdentity,
        "chat_set_sponsor" => QueryRoute::ChatSetSponsor,
        "chat_reply" => QueryRoute::ChatReply,
        // Must precede the `userdb_` prefix test below — see the doc comment.
        "userdb_adjust_score" => QueryRoute::UserdbAdjustScore,
        // Suffixed form lets a module correlate its own DatabaseQueryResult
        // per adjustment; handlers ignore the suffix.
        id if id.starts_with("userdb_adjust_score:") => QueryRoute::UserdbAdjustScore,
        // Also must precede the `userdb_` prefix test: block/unblock are the
        // one slice of the userdb family a normal module may call, with the
        // actor gate applied inside the handler.
        "userdb_block" | "userdb_unblock" => QueryRoute::UserdbBlock,
        // Also must precede the `userdb_` prefix test: the read-only meta batch
        // is the one other slice a normal module (web-chat) may call, gated on
        // `userdb:read-meta` rather than the control surface.
        // Prefix match so a caller can append a unique request suffix and
        // match its own DatabaseQueryResult (the DB reader matches by query_id).
        id if id == "userdb_get_user_meta" || id.starts_with("userdb_get_user_meta:") => {
            QueryRoute::UserdbMeta
        }
        id if id == "userdb_get_profile" || id.starts_with("userdb_get_profile:") => {
            QueryRoute::UserdbProfile
        }
        id if id == "userdb_set_color" || id.starts_with("userdb_set_color:") => {
            QueryRoute::UserdbSetColor
        }
        id if id == "userdb_link_channels" || id.starts_with("userdb_link_channels:") => {
            QueryRoute::UserdbLinkChannels
        }
        id if id == "userdb_get_achievement_state"
            || id.starts_with("userdb_get_achievement_state:") =>
        {
            QueryRoute::UserdbGetAchievementState
        }
        id if id == "userdb_grant_rewards" || id.starts_with("userdb_grant_rewards:") => {
            QueryRoute::UserdbGrantRewards
        }
        id if id == "userdb_set_equipped" || id.starts_with("userdb_set_equipped:") => {
            QueryRoute::UserdbSetEquipped
        }
        id if id == "userdb_achievement_candidates"
            || id.starts_with("userdb_achievement_candidates:") =>
        {
            QueryRoute::UserdbAchievementCandidates
        }
        id if id == "userdb_get_user_config"
            || id.starts_with("userdb_get_user_config:") =>
        {
            QueryRoute::UserdbGetUserConfig
        }
        id if id == "userdb_update_user_config"
            || id.starts_with("userdb_update_user_config:") =>
        {
            QueryRoute::UserdbUpdateUserConfig
        }
        // A module's report of its own bans — merged into the engine cache.
        "module_bans_report" => QueryRoute::ModuleBansReport,
        // A module's self-report of its own RAM footprint. Stored under the
        // CALLING module (`ctx.module_name`), never a name in the payload.
        "module_metrics_report" => QueryRoute::ModuleMetricsReport,
        _ if query_id.starts_with("userdb_") => QueryRoute::UserdbFamily,
        "prediction_get_score" => QueryRoute::PredictionGetScore,
        "channel_viewers" => QueryRoute::ChannelViewers,
        "stream_live" => QueryRoute::StreamLive,
        "stream_set_live" => QueryRoute::StreamSetLive,
        "stream_leaderboard" => QueryRoute::StreamLeaderboard,
        "leaderboard_report" => QueryRoute::StreamLeaderboardReport,
        "stream_control" => QueryRoute::StreamControl,
        "stream_schedule" => QueryRoute::StreamSchedule,
        "stream_control_status" => QueryRoute::StreamControlStatus,
        "platform_poll_command" => QueryRoute::PlatformPollCommand,
        "platform_poll_control" => QueryRoute::PlatformPollControl,
        "platform_poll_report" => QueryRoute::PlatformPollReport,
        "platform_poll_status" => QueryRoute::PlatformPollStatus,
        "node_list" => QueryRoute::NodeList,
        "node_connect" => QueryRoute::NodeConnect,
        "node_add_modules" => QueryRoute::NodeAddModules,
        "node_approve" => QueryRoute::NodeApprove,
        "node_deny" => QueryRoute::NodeDeny,
        "node_place" => QueryRoute::NodePlace,
        "node_unplace" => QueryRoute::NodeUnplace,
        "node_set_listen" => QueryRoute::NodeSetListen,
        "node_remove" => QueryRoute::NodeRemove,
        "module_start" => QueryRoute::ModuleStart,
        "module_stop" => QueryRoute::ModuleStop,
        "module_restart" => QueryRoute::ModuleRestart,
        "module_delete" => QueryRoute::ModuleDelete,
        "module_set_autostart" => QueryRoute::ModuleSetAutostart,
        "module_update_manifest" => QueryRoute::ModuleUpdateManifest,
        "module_clear_config" => QueryRoute::ModuleClearConfig,
        "module_duplicate" => QueryRoute::ModuleDuplicate,
        "profile_list" => QueryRoute::ProfileList,
        "profile_create" => QueryRoute::ProfileCreate,
        "profile_delete" => QueryRoute::ProfileDelete,
        "profile_rename" => QueryRoute::ProfileRename,
        "profile_set_modules" => QueryRoute::ProfileSetModules,
        "profile_set_active" => QueryRoute::ProfileSetActive,
        "profile_set_style" => QueryRoute::ProfileSetStyle,
        "config_targets" => QueryRoute::ConfigTargets,
        "config_read" => QueryRoute::ConfigRead,
        "config_write" => QueryRoute::ConfigWrite,
        "config_sync_conflicts" => QueryRoute::ConfigSyncConflicts,
        "config_sync_resolve" => QueryRoute::ConfigSyncResolve,
        "module_state_get" => QueryRoute::ModuleStateGet,
        "set_credentials" => QueryRoute::SetCredentials,
        "test_archive" => QueryRoute::TestArchive,
        "stats" => QueryRoute::Stats,
        "stats_chart" => QueryRoute::StatsChart,
        "stats_metrics" => QueryRoute::StatsMetrics,
        "db_info" => QueryRoute::DbInfo,
        "db_cleanup_preview" => QueryRoute::DbCleanupPreview,
        "db_cleanup" => QueryRoute::DbCleanup,
        "user_activity" => QueryRoute::UserActivity,
        "timeline_list" => QueryRoute::TimelineList,
        "timeline_cleanup" => QueryRoute::TimelineCleanup,
        "timeline_delete_audit" => QueryRoute::TimelineDeleteAudit,
        // No raw-SQL escape hatch: a module that asks for something the engine
        // does not name is denied, never handed arbitrary SQL. Phase 2 removed
        // the ReadOnlySql fallback.
        _ => QueryRoute::Unsupported,
    }
}

/// The authorisation decision, split out of the dispatch chain: may `caller`
/// invoke `route` at all? `None` means yes.
///
/// `Some(msg)` is the denial, and `msg` is the exact string the chain has
/// always returned — the TUI and the compliance test runner match on it, so it
/// is load-bearing and lives here as a single source of truth.
///
/// This is only the gate the DISPATCHER applies. Some operations carry a
/// second, handler-level gate that this cannot express because it needs the
/// user database or a payload: `mod_*` verifies a mod/admin/owner actor
/// (`mod_virtual_query`), `chat_merit`/`chat_demerit` are restricted to
/// their own dedicated modules (`chat_rating_virtual_query`),
/// `chat_verify_identity` to `term-chat` (`chat_verify_identity_virtual_query`),
/// and `audit_approve`/`audit_reject` require a `uuid7` in the payload.
/// Operations with no dispatcher gate at all — `db_status`, `module_list`,
/// `engine_info` — are open to any connected module;
/// `engine_info` and `module_list` redact the secrets a normal module may not
/// see, and `db_status` exposes no secrets at all.
/// Whether the caller's manifest declares `adapter:stream-control` — the
/// capability that lets a module report stream control status. Name-free, so
/// the stub (or any future adapter) can exercise the flow by declaring it.
fn has_stream_control(permissions: &[String]) -> bool {
    permissions
        .iter()
        .any(|permission| permission == "adapter:stream-control")
}

pub(crate) fn caller_gate(
    route: QueryRoute,
    permissions: &[String],
) -> Option<&'static str> {
    let control_surface = is_control_surface(permissions);
    let has = |permission: &str| crate::has_permission(permissions, permission);
    match route {
        QueryRoute::TestRun => {
            (!control_surface).then_some("Test runner access denied: not the TUI")
        }
        QueryRoute::TestProbe => (!control_surface && !is_test_runner(permissions))
            .then_some("test_probe denied: not the TUI/test-runner"),
        QueryRoute::PipelineSetPaused => {
            (!control_surface).then_some("pipeline_set_paused denied: not the TUI")
        }
        // Killing the engine is the most consequential thing a caller can ask
        // for, so the gate is the control surface alone. The compliance
        // test-runner is NOT admitted for the same reason it is not admitted
        // for `pipeline_set_paused`: it must not be able to stop the engine
        // that is timing it. Whether the *TUI* is allowed to ask at all is a
        // separate question, answered by the engine's own
        // `shutdown_on_request` config flag in the branch body.
        QueryRoute::EngineShutdown => {
            (!control_surface).then_some("engine_shutdown denied: not the TUI")
        }
        QueryRoute::AuditList | QueryRoute::AuditApprove | QueryRoute::AuditReject => {
            (!control_surface).then_some("Audit access denied: not the TUI")
        }
        QueryRoute::UserdbAdjustScore => (!control_surface && !has("score:adjust"))
            .then_some("userdb_adjust_score denied: not the TUI, score-messages, or events"),
        QueryRoute::ChatReply => (!control_surface && !has("chat:reply"))
            .then_some("chat_reply denied: not the clip module or the TUI"),
        QueryRoute::PredictionGetScore => {
            (!control_surface && !has("prediction:read-score"))
                .then_some("prediction_get_score denied: not the events module")
        }
        // Block / unblock are the one slice of the userdb family a normal
        // module may call: admitted here, with the actor named in the payload
        // required to be mod/admin/owner inside the handler (exactly the
        // "gated in the handler, not here" shape of the `mod_*` family).
        QueryRoute::UserdbBlock => None,
        QueryRoute::UserdbMeta => (!control_surface && !has("userdb:read-meta"))
            .then_some("userdb_get_user_meta denied: not the control surface or a module with userdb:read-meta"),
        QueryRoute::UserdbProfile => (!control_surface && !has("userdb:read-profile"))
            .then_some("userdb_get_profile denied: not the control surface or a module with userdb:read-profile"),
        QueryRoute::UserdbSetColor => (!control_surface && !has("userdb:write-color"))
            .then_some("userdb_set_color denied: not the control surface or a module with userdb:write-color"),
        QueryRoute::UserdbLinkChannels => (!control_surface && !has("userdb:link-channel"))
            .then_some("userdb_link_channels denied: not the control surface or a module with userdb:link-channel"),
        QueryRoute::UserdbGetAchievementState => {
            (!control_surface && !has("userdb:read-achievements")).then_some(
                "userdb_get_achievement_state denied: not the control surface or a module with userdb:read-achievements",
            )
        }
        QueryRoute::UserdbAchievementCandidates => {
            (!control_surface && !has("userdb:read-achievements")).then_some(
                "userdb_achievement_candidates denied: not the control surface or a module with userdb:read-achievements",
            )
        }
        QueryRoute::UserdbGrantRewards => {
            (!control_surface && !has("userdb:write-achievements")).then_some(
                "userdb_grant_rewards denied: not the control surface or a module with userdb:write-achievements",
            )
        }
        QueryRoute::UserdbSetEquipped => {
            (!control_surface && !has("userdb:write-achievements")).then_some(
                "userdb_set_equipped denied: not the control surface or a module with userdb:write-achievements",
            )
        }
        QueryRoute::UserdbGetUserConfig => {
            (!control_surface && !has("userdb:read-user-config")).then_some(
                "userdb_get_user_config denied: not the control surface or a module with userdb:read-user-config",
            )
        }
        QueryRoute::UserdbUpdateUserConfig => {
            (!control_surface && !has("userdb:write-user-config")).then_some(
                "userdb_update_user_config denied: not the control surface or a module with userdb:write-user-config",
            )
        }
        // Any authenticated module may report its own bans; the engine just
        // aggregates them. There is no cross-module privilege to protect — a
        // module that lies about its bans only affects its own scope.
        QueryRoute::ModuleBansReport => None,
        // Any authenticated module may report its own RAM; the engine keys it
        // by the caller, so one module cannot speak for another.
        QueryRoute::ModuleMetricsReport => None,
        QueryRoute::UserdbFamily => {
            (!control_surface).then_some("User database access denied: not the TUI")
        }
        QueryRoute::SetCredentials => {
            (!control_surface).then_some("set_credentials denied: not the TUI")
        }
        QueryRoute::TestArchive => {
            (!has("test:archive")).then_some("test_archive access denied: not the test runner")
        }
        QueryRoute::Stats => {
            (!control_surface).then_some("stats access denied: not the control surface")
        }
        QueryRoute::StatsChart | QueryRoute::StatsMetrics => {
            (!control_surface).then_some("stats access denied: not the control surface")
        }
        QueryRoute::DbInfo | QueryRoute::DbCleanupPreview | QueryRoute::DbCleanup => {
            (!control_surface).then_some("database access denied: not the control surface")
        }
        QueryRoute::UserActivity => {
            (!control_surface).then_some("user_activity denied: not the control surface")
        }
        QueryRoute::TimelineList => {
            (!control_surface).then_some("timeline_list denied: not the control surface")
        }
        QueryRoute::TimelineCleanup => {
            (!control_surface).then_some("timeline_cleanup denied: not the control surface")
        }
        QueryRoute::TimelineDeleteAudit => {
            (!control_surface).then_some("timeline_delete_audit denied: not the control surface")
        }
        QueryRoute::StreamLeaderboard => {
            (!control_surface).then_some("stream_leaderboard denied: not the TUI")
        }
        QueryRoute::StreamLeaderboardReport => {
            (!has("leaderboard:report"))
                .then_some("leaderboard_report denied: not the stream-leaderboard module")
        }
        QueryRoute::StreamControl => {
            (!control_surface).then_some("stream_control denied: not the TUI")
        }
        QueryRoute::StreamSetLive => {
            (!control_surface).then_some("stream_set_live denied: not the control surface")
        }
        QueryRoute::StreamControlStatus => (!has_stream_control(permissions))
            .then_some("stream_control_status denied: not a platform adapter"),
        QueryRoute::PlatformPollCommand => (!control_surface && !has("poll:integrate"))
            .then_some("platform_poll_command denied: not the control surface or a module with poll:integrate"),
        QueryRoute::PlatformPollControl => None,
        QueryRoute::PlatformPollReport => (!control_surface && !has("adapter:poll"))
            .then_some("platform_poll_report denied: not the control surface or a module with adapter:poll"),
        QueryRoute::PlatformPollStatus => (!control_surface && !has("poll:integrate"))
            .then_some("platform_poll_status denied: not the control surface or a module with poll:integrate"),
        QueryRoute::ModuleStart | QueryRoute::ModuleStop | QueryRoute::ModuleRestart => {
            (!control_surface).then_some("module lifecycle denied: not the control surface")
        }
        QueryRoute::NodeList
        | QueryRoute::NodeConnect
        | QueryRoute::NodeAddModules
        | QueryRoute::NodeApprove
        | QueryRoute::NodeDeny
        | QueryRoute::NodePlace
        | QueryRoute::NodeUnplace
        | QueryRoute::NodeSetListen
        | QueryRoute::NodeRemove => {
            (!control_surface).then_some("node management denied: not the control surface")
        }
        QueryRoute::ModuleDelete
        | QueryRoute::ModuleSetAutostart
        | QueryRoute::ModuleUpdateManifest
        | QueryRoute::ModuleClearConfig
        | QueryRoute::ModuleDuplicate => {
            (!control_surface).then_some("module management denied: not the control surface")
        }
        QueryRoute::ProfileCreate
        | QueryRoute::ProfileDelete
        | QueryRoute::ProfileRename
        | QueryRoute::ProfileSetModules
        | QueryRoute::ProfileSetActive
        | QueryRoute::ProfileSetStyle => {
            (!control_surface).then_some("profile management denied: not the control surface")
        }
        QueryRoute::ConfigTargets | QueryRoute::ConfigRead | QueryRoute::ConfigWrite => {
            (!control_surface).then_some("config editor denied: not the control surface")
        }
        QueryRoute::ConfigSyncConflicts
        | QueryRoute::ConfigSyncResolve
        | QueryRoute::ModuleStateGet => {
            (!control_surface).then_some("config sync denied: not the control surface")
        }
        // There is no raw-SQL escape hatch and no unknown-query path: a query
        // the engine does not name is denied outright.
        QueryRoute::Unsupported => Some("query denied: no such operation"),
        QueryRoute::DbStatus
        | QueryRoute::ModuleList
        | QueryRoute::ProfileList
        | QueryRoute::EngineInfo
        | QueryRoute::ModFamily
        | QueryRoute::ChatMerit
        | QueryRoute::ChatDemerit
        | QueryRoute::ChatVerifyIdentity
        | QueryRoute::ChatSetSponsor
        | QueryRoute::StreamSchedule
        | QueryRoute::ChannelViewers
        | QueryRoute::StreamLive => None,
    }
}

/// Build the `DatabaseQueryResult` response for a finished query.
///
/// One function so the envelope is constructed in exactly one place: a success
/// carries a blob and an empty error, a failure carries an error and an empty
/// blob.
pub(crate) fn build_query_response(
    auth_token: &str,
    instance_uuid7: &str,
    query_id: &str,
    outcome: QueryOutcome,
) -> ContainerForModule {
    ContainerForModule {
        version: 3,
        auth_token: auth_token.to_string(),
        module_instance_uuid7: instance_uuid7.to_string(),
        payload: Some(Payload::DatabaseQueryResult(DatabaseQueryResult {
            query_id: query_id.to_string(),
            success: outcome.success,
            error: outcome.error,
            result_blob: outcome.result_blob,
        })),
    }
}

/// Build the response and hand it to the caller, under the same 1s bound the
/// connection loop has always used. A wedged outbound channel drops the
/// response rather than stalling the module's read loop, and says so.
///
/// Returns whether the response made it onto the outbound channel. The
/// `engine_shutdown` branch needs that: it is the difference between "the answer
/// is queued and still to be written" (the process must wait for the write) and
/// "the answer was dropped on a full channel" (there is nothing to wait for).
pub(crate) async fn send_query_response(
    ctx: &QueryContext<'_>,
    auth_token: &str,
    query_id: &str,
    outcome: QueryOutcome,
) -> bool {
    let response = build_query_response(auth_token, ctx.instance_uuid7, query_id, outcome);
    match tokio::time::timeout(Duration::from_millis(1000), ctx.tx.send(response)).await {
        Ok(_) => true,
        Err(_) => {
            report_dropped_query_response(ctx);
            false
        }
    }
}

/// Count of query responses dropped because a module's outbound channel was full,
/// accumulated since the last report. Reported at most once per
/// [`DROP_REPORT_INTERVAL`] so a burst cannot flood the log with one line per
/// drop (a single saturated window used to emit tens of thousands of identical
/// lines).
static DROPPED_QUERY_RESPONSES: AtomicU64 = AtomicU64::new(0);
static LAST_DROP_REPORT: Mutex<Option<Instant>> = Mutex::new(None);
const DROP_REPORT_INTERVAL: Duration = Duration::from_secs(30);

/// Log a dropped query response — but at most one aggregated line per
/// [`DROP_REPORT_INTERVAL`]. The per-drop detail is otherwise identical and
/// useless at volume, and the drop itself is already best-effort by design.
fn report_dropped_query_response(ctx: &QueryContext<'_>) {
    DROPPED_QUERY_RESPONSES.fetch_add(1, Ordering::Relaxed);
    let due = {
        let mut last = LAST_DROP_REPORT.lock().unwrap();
        let due = match *last {
            Some(t) => t.elapsed() >= DROP_REPORT_INTERVAL,
            None => true,
        };
        if due {
            *last = Some(Instant::now());
        }
        due
    };
    if due {
        let total = DROPPED_QUERY_RESPONSES.swap(0, Ordering::Relaxed);
        log_event_broadcast(
            ctx.ui_state,
            format!(
                "dropped {total} query response(s) since the last report \
                 (outbound channel full; latest: {}; {} slots free)",
                ctx.module_name,
                ctx.tx.capacity()
            ),
        );
    }
}

/// Order a `module_list` result for display.
///
/// Only in-process is an ordered chain: `inprocess` preserves the config
/// `inprocessModules` order (with modules absent from the chain falling back
/// alphabetically). Every other stage — inputs/adapters (including control
/// entries whose reported position may be input or control), pre-process and
/// post-process — is displayed alphabetically by module name. Position remains
/// the primary key so the TUI's stage groups stay grouped.
fn sort_module_list(config: &Config, list: &mut [serde_json::Value]) {
    fn index_of(list: &[crate::ModuleEntry]) -> std::collections::HashMap<String, usize> {
        list.iter()
            .enumerate()
            .map(|(i, m)| (m.name.clone(), i))
            .collect()
    }
    let in_order = index_of(&config.inprocess_modules);
    let inprocess_rank = |name: &str| -> Option<usize> { in_order.get(name).copied() };
    list.sort_by(|a, b| {
        let aname = a.get("name").and_then(|v| v.as_str()).unwrap_or("");
        let bname = b.get("name").and_then(|v| v.as_str()).unwrap_or("");
        let apos = a.get("position").and_then(|v| v.as_str()).unwrap_or("");
        let bpos = b.get("position").and_then(|v| v.as_str()).unwrap_or("");
        apos.cmp(bpos)
            .then_with(|| {
                if apos == "inprocess" && bpos == "inprocess" {
                    match (inprocess_rank(aname), inprocess_rank(bname)) {
                        (Some(i), Some(j)) => i.cmp(&j),
                        (Some(_), None) => std::cmp::Ordering::Less,
                        (None, Some(_)) => std::cmp::Ordering::Greater,
                        (None, None) => std::cmp::Ordering::Equal,
                    }
                } else {
                    std::cmp::Ordering::Equal
                }
            })
            .then_with(|| aname.cmp(bname))
    });
}

/// The module's CURRENT autostart flag.
///
/// The engine caches manifests at discovery, but the TUI can toggle a module's
/// autostart in its manifest file at runtime (`a` in the modules window). If we
/// kept reporting the cached value, the TUI's `A` marker would flip back on the
/// next poll. Re-read the manifest's `autostart` fresh per query — this is a
/// low-frequency control query, so the file read is negligible — falling back
/// to the discovery-time value when the file can't be read.
fn current_autostart(discovered: &crate::module_manager::DiscoveredModule) -> bool {
    let path = discovered.directory.join("cockatiel_module_info.json");
    std::fs::read_to_string(&path)
        .ok()
        .and_then(|data| serde_json::from_str::<serde_json::Value>(&data).ok())
        .and_then(|m| m.get("autostart").and_then(|v| v.as_bool()))
        .unwrap_or(discovered.manifest.autostart)
}

/// The module's CURRENT `live_only` flag, re-read from disk exactly like
/// [`current_autostart`] so a TUI toggle is reflected on the next poll.
fn current_live_only(discovered: &crate::module_manager::DiscoveredModule) -> bool {
    let path = discovered.directory.join("cockatiel_module_info.json");
    std::fs::read_to_string(&path)
        .ok()
        .and_then(|data| serde_json::from_str::<serde_json::Value>(&data).ok())
        .and_then(|m| m.get("live_only").and_then(|v| v.as_bool()))
        .unwrap_or(discovered.manifest.live_only)
}

/// Build the `module_list` JSON row for a module found on disk.
///
/// Kept as a pure helper so the manifest `version` and cached `git_commit`
/// (null when not a git work tree) are directly testable.
#[allow(clippy::too_many_arguments)]
fn discovered_module_entry(
    name: &str,
    discovered: &crate::module_manager::DiscoveredModule,
    price: u32,
    min_rank: f32,
    authority: u32,
    avg_ms: Option<f32>,
    credential_values: std::collections::HashMap<String, String>,
    config_complete: bool,
) -> serde_json::Value {
    serde_json::json!({
        "name": name,
        "description": discovered.manifest.description,
        "version": discovered.manifest.version,
        "color": discovered.manifest.color,
        "git_commit": discovered.git_revision,
        "uuid7": null,
        "position": "unknown",
        "capabilities": discovered.manifest.capabilities,
        "kind": discovered.manifest.kind,
        "priority": null,
        "autostart": current_autostart(discovered),
        "live_only": current_live_only(discovered),
        "price": price,
        "min_rank": min_rank,
        "authority": authority,
        "avg_ms": avg_ms,
        "connected_at": null,
        "shutdown_at": null,
        "credentials": discovered.manifest.credentials,
        "setup_url": discovered.manifest.setup_url,
        "directory": discovered.directory.to_string_lossy().to_string(),
        "credential_values": credential_values,
        "config_complete": config_complete,
    })
}

/// Populate each `module_list` entry's `derived_from` and `is_remote` fields
/// from the remote module map (`derived_from` is empty and `is_remote` false for
/// local/standalone modules).
fn apply_remote_derived_fields(
    entries: &mut HashMap<String, serde_json::Value>,
    remote_map: &crate::remote_modules::RemoteModuleMap,
) {
    for (name, entry) in entries.iter_mut() {
        let record = remote_map.get(name);
        entry["derived_from"] =
            serde_json::json!(record.map(|r| r.derived_from.clone()).unwrap_or_default());
        entry["is_remote"] = serde_json::json!(record.is_some());
    }
}

/// Override remote aliases' `color` with the quaternion-derived colour of their
/// source node (current registry address, falling back to a hash of node_id).
/// Local modules keep their manifest colour.
fn apply_remote_colors(
    entries: &mut HashMap<String, serde_json::Value>,
    remote_map: &crate::remote_modules::RemoteModuleMap,
    registry: &crate::node_link::NodeRegistry,
) {
    for (name, entry) in entries.iter_mut() {
        let Some(record) = remote_map.get(name) else {
            continue;
        };
        let host = registry
            .get(&record.node_id)
            .and_then(|entry| entry.address)
            .map(|address| address.host);
        entry["color"] = serde_json::json!(
            crate::quaternion_color::color_for_node_address(host.as_deref(), &record.node_id)
        );
    }
}

/// Parse the optional `share_settings` map from a `node_add_modules` payload.
fn parse_share_settings_payload(
    payload: &serde_json::Value,
) -> std::collections::BTreeMap<String, String> {
    payload
        .get("share_settings")
        .and_then(|v| v.as_object())
        .map(|obj| {
            obj.iter()
                .filter_map(|(k, v)| {
                    let key = k.trim();
                    let base = v.as_str()?.trim();
                    (!key.is_empty() && !base.is_empty())
                        .then(|| (key.to_string(), base.to_string()))
                })
                .collect()
        })
        .unwrap_or_default()
}

/// Apply the empty defaults every `module_list` row carries even when it only
/// came from `modules.json` or a live session (never discovered on disk).
/// Kept as a pure helper so the fallback columns (`version`, `git_commit`,
/// `color`) are directly testable.
fn apply_module_row_defaults(entry: &mut serde_json::Value) {
    if entry.get("version").is_none() {
        entry["version"] = serde_json::json!("");
    }
    if entry.get("git_commit").is_none() {
        entry["git_commit"] = serde_json::Value::Null;
    }
    if entry.get("color").is_none() {
        entry["color"] = serde_json::json!("");
    }
    if entry.get("setup_url").is_none() {
        entry["setup_url"] = serde_json::json!("");
    }
    if entry.get("capabilities").is_none() {
        entry["capabilities"] = serde_json::json!("");
    }
    if entry.get("kind").is_none() {
        entry["kind"] = serde_json::json!("");
    }
    if entry.get("ram_bytes").is_none() {
        entry["ram_bytes"] = serde_json::Value::Null;
    }
    if entry.get("build_percent").is_none() {
        entry["build_percent"] = serde_json::json!(0);
    }
    if entry.get("ping_ms").is_none() {
        entry["ping_ms"] = serde_json::json!(0);
    }
    if entry.get("is_remote").is_none() {
        entry["is_remote"] = serde_json::json!(false);
    }
}

/// The LIVE gate fields (`price`, `min_rank`, `authority`) for a discovered
/// module, re-read from its manifest on disk. The TUI edits a module's manifest
/// at runtime (price / rank gate / authority); the cached discovery snapshot
/// would otherwise report the OLD values and the TUI's optimistic edit would
/// revert on the next `module_list` poll — the same reason `current_autostart`
/// reads the live file. Falls back to the discovery snapshot if the file is
/// missing or a field is absent.
fn live_gate(discovered: &crate::module_manager::DiscoveredModule) -> (u32, f32, u32) {
    let path = discovered.directory.join("cockatiel_module_info.json");
    let parsed = std::fs::read_to_string(&path)
        .ok()
        .and_then(|data| serde_json::from_str::<serde_json::Value>(&data).ok());
    let price = parsed
        .as_ref()
        .and_then(|m| m.get("price").and_then(|v| v.as_u64()))
        .map(|v| v as u32)
        .unwrap_or(discovered.manifest.price);
    let min_rank = parsed
        .as_ref()
        .and_then(|m| m.get("min_rank").and_then(|v| v.as_f64()))
        .map(|v| v as f32)
        .unwrap_or(discovered.manifest.min_rank);
    let authority = parsed
        .as_ref()
        .and_then(|m| m.get("authority").and_then(|v| v.as_u64()))
        .map(|v| v as u32)
        .unwrap_or(discovered.manifest.authority);
    (price, min_rank, authority)
}

/// Answer one `DatabaseQuery` and return the result triple. The single entry
/// point the connection loop calls.
pub(crate) async fn handle_query(
    ctx: &QueryContext<'_>,
    query_id: &str,
    sql: &str,
) -> QueryOutcome {
    let route = classify_query(query_id);
    let permissions = effective_permissions(
        &ctx.discovered_registry.lock().unwrap(),
        ctx.module_name,
    );
    if let Some(denial) = caller_gate(route, &permissions) {
        return QueryOutcome::denied(denial);
    }
    dispatch(ctx, route, query_id, sql, &permissions).await
}

/// Map a wire `QueryOp` to the route it answers. `None` for an operation the
/// dispatcher has no branch for (or `Unspecified`).
pub(crate) fn route_from_op(op: WireQueryOp) -> Option<QueryRoute> {
    use WireQueryOp::*;
    Some(match op {
        DbStatus => QueryRoute::DbStatus,
        ModuleList => QueryRoute::ModuleList,
        EngineInfo => QueryRoute::EngineInfo,
        PipelineSetPaused => QueryRoute::PipelineSetPaused,
        EngineShutdown => QueryRoute::EngineShutdown,
        TestRun => QueryRoute::TestRun,
        TestProbe => QueryRoute::TestProbe,
        AuditList => QueryRoute::AuditList,
        AuditApprove => QueryRoute::AuditApprove,
        AuditReject => QueryRoute::AuditReject,
        ModMerit | ModDemerit | ModBan | ModTimeout => QueryRoute::ModFamily,
        ChatMerit => QueryRoute::ChatMerit,
        ChatDemerit => QueryRoute::ChatDemerit,
        ChatVerifyIdentity => QueryRoute::ChatVerifyIdentity,
        UserdbAdjustScore => QueryRoute::UserdbAdjustScore,
        PredictionGetScore => QueryRoute::PredictionGetScore,
        ChannelViewers => QueryRoute::ChannelViewers,
        SetCredentials => QueryRoute::SetCredentials,
        TestArchive => QueryRoute::TestArchive,
        Stats => QueryRoute::Stats,
        // The userdb family needs the exact operation name to pick the right
        // handler, but the dispatcher runs them through `userdb_virtual_query`
        // on the query_id string; map the named family ops to the family.
        UserdbAddUser
        | UserdbDeleteUserRecord
        | UserdbAddScore
        | UserdbRemoveScore
        | UserdbAddChannel
        | UserdbRemoveChannel
        | UserdbGetUser
        | UserdbListUsers
        | UserdbUpdateFlags
        | UserdbSetRoles
        | UserdbReadUserValue
        | UserdbWriteUserValue
        | UserdbDeleteUserValue
        | UserdbListUserValues
        | UserdbMerit
        | UserdbDemerit
        | UserdbBan
        | UserdbTimeout => QueryRoute::UserdbFamily,
        // Timeline reads use the dedicated TimelineQuery payload, not this op.
        TimelineRead => return None,
        // The audio side-channel is gone: the op remains on the wire contract
        // but the engine answers it with no route, so the caller is denied.
        AudioForMessage => return None,
        // There is no raw-SQL operation on the wire surface at all.
        Unspecified => return None,
    })
}

/// Build the `sql` string a dispatch branch parses, from a `QueryRequest`'s
/// params. For the ops that still carry a JSON blob (the `mod_*`/`userdb_*`
/// families, set_credentials, pipeline pause, test_archive) that blob is the
/// `params.json` escape; the rest ignore params entirely.
fn sql_from_params(params: Option<&QueryParams>) -> String {
    params.map(|p| p.json.clone()).unwrap_or_default()
}

/// Answer one typed `QueryRequest` (the Phase-2 wire surface) and return the
/// outcome. The connection loop ships it back as a `QueryResponse`.
pub(crate) async fn handle_query_request(
    ctx: &QueryContext<'_>,
    req: &crate::cockatiel_protobuf::QueryRequest,
) -> QueryOutcome {
    let op = WireQueryOp::try_from(req.operation).unwrap_or(WireQueryOp::Unspecified);
    let Some(route) = route_from_op(op) else {
        return QueryOutcome::denied("query denied: no such operation");
    };
    let permissions = effective_permissions(
        &ctx.discovered_registry.lock().unwrap(),
        ctx.module_name,
    );
    if let Some(denial) = caller_gate(route, &permissions) {
        return QueryOutcome::denied(denial);
    }
    // For the ops that still parse a JSON blob, the params ride in `json`;
    // everything else ignores params. The query_id is derived from the op so
    // the branch internals that key off the string keep working.
    let query_id = op.as_str_name().to_ascii_lowercase();
    dispatch(
        ctx,
        route,
        &query_id,
        &sql_from_params(req.params.as_ref()),
        &permissions,
    )
    .await
}

/// The chart options carried in the `stats` query's existing `sql` field as a
/// JSON payload (the TUI writes them there on the wire). All fields are
/// optional:
///
/// * `window_secs` — look-back window; `0` (or absent) means ALL TIME.
/// * `columns` — target number of time buckets, clamped to `1..=2000`;
///   defaults to 240.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct StatsChartParams {
    pub window_secs: u64,
    pub columns: u32,
}

pub(crate) const STATS_DEFAULT_COLUMNS: u32 = 240;
pub(crate) const STATS_MIN_COLUMNS: u32 = 1;
pub(crate) const STATS_MAX_COLUMNS: u32 = 2000;

/// How long the `stats` aggregate counts (`total_messages`, `total_users`, …)
/// stay cached before the engine re-runs the full-table `COUNT` scans. These
/// counts only move as messages reach a terminal state, so re-scanning on every
/// 2s TUI poll is pure waste once the timeline is large.
pub(crate) const STATS_AGGREGATE_CACHE_TTL_MS: i64 = 30_000;

/// Parse the `stats` payload. Invalid / non-object JSON yields the defaults
/// (all time, 240 columns) rather than failing the query — the stats surface is
/// read-only diagnostics and a malformed option must not take it down.
pub(crate) fn parse_stats_chart_params(payload: &str) -> StatsChartParams {
    let value: serde_json::Value = serde_json::from_str(payload).unwrap_or_default();
    let window_secs = value
        .get("window_secs")
        .and_then(|v| v.as_u64())
        .unwrap_or(0);
    let columns = value
        .get("columns")
        .and_then(|v| v.as_u64())
        .map(|c| c.clamp(STATS_MIN_COLUMNS as u64, STATS_MAX_COLUMNS as u64) as u32)
        .unwrap_or(STATS_DEFAULT_COLUMNS);
    StatsChartParams {
        window_secs,
        columns,
    }
}

/// The resolved chart window. `bucket_ms` is kept at least one millisecond so
/// the chart SQL always has a sane divisor and a very wide pane can still get
/// one bucket per display column.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct ChartRange {
    pub start_ms: i64,
    pub end_ms: i64,
    pub bucket_ms: i64,
}

/// Resolve the chart window from the request and (for ALL TIME) the earliest
/// persisted event timestamp. `min_persisted_at_ms` is `None` when the timeline
/// has no persisted events, in which case the window collapses to `now_ms`.
///
/// The start is aligned DOWN to a bucket boundary after the bucket size is
/// chosen, so every bucket label is stable regardless of `now_ms`.
pub(crate) fn chart_range(
    now_ms: i64,
    window_secs: u64,
    columns: u32,
    min_persisted_at_ms: Option<i64>,
) -> ChartRange {
    let raw_start = if window_secs > 0 {
        now_ms - (window_secs as i64) * 1000
    } else {
        min_persisted_at_ms.unwrap_or(now_ms)
    };
    let end_ms = now_ms;
    let span_ms = end_ms.saturating_sub(raw_start);
    let bucket_ms = (span_ms / columns.max(1) as i64).max(1);
    let start_ms = (raw_start / bucket_ms) * bucket_ms;
    ChartRange {
        start_ms,
        end_ms,
        bucket_ms,
    }
}

/// The lifecycle action the control surface may request for a module.
#[derive(Clone, Copy)]
enum ModuleAction {
    Start,
    Stop,
    Restart,
}

/// Extract the target module name from a lifecycle payload. The payload is a
/// JSON object with a `name` (or legacy `module`) field.
fn lifecycle_module_name(sql: &str) -> String {
    serde_json::from_str::<serde_json::Value>(sql)
        .ok()
        .and_then(|v| {
            v.get("name")
                .or_else(|| v.get("module"))
                .and_then(|n| n.as_str())
                .map(str::to_string)
        })
        .unwrap_or_default()
}

/// Execute a module lifecycle action against the engine's process table.
///
/// The engine is the process supervisor now (see repo-root
/// `ENGINE_SUPERVISION.md`): it resolves the module's manifest + connection
/// settings and spawns/kills the child itself, so the control surface needs no
/// filesystem or process access of its own. `module_stop` always answers
/// success with the prior running state; `module_start`/`module_restart` answer
/// with the spawn outcome.
fn module_lifecycle(
    supervisor: &crate::SharedSupervisor,
    config_state: &std::sync::Arc<std::sync::Mutex<crate::config::ConfigState>>,
    discovered_registry: &std::sync::Arc<std::sync::Mutex<ModuleRegistry>>,
    ui_state: &std::sync::Arc<std::sync::Mutex<crate::EngineState>>,
    action: ModuleAction,
    sql: &str,
) -> QueryOutcome {
    let name = lifecycle_module_name(sql);
    if name.is_empty() {
        return QueryOutcome::denied("module lifecycle requires a module name");
    }

    let placement = configured_placement(config_state, &name);
    if let Some(node_id) = placement {
        let hub = crate::node_link::global();
        let online = hub
            .as_ref()
            .map(|h| h.is_online(&node_id))
            .unwrap_or(false);
        if !online {
            return QueryOutcome::denied(format!("node {node_id} offline"));
        }
        let hub = hub.unwrap();
        if matches!(action, ModuleAction::Stop) {
            match remote_send_stop(&hub, &node_id, &name) {
                Ok(op_id) => {
                    clear_module_manual_running(supervisor, &name);
                    log_event_broadcast(
                        ui_state,
                        format!("[node] stopping {name} on {node_id} (op {op_id})"),
                    );
                    return QueryOutcome::success(
                        serde_json::json!({
                            "name": name,
                            "stopped": true,
                            "node_id": node_id,
                            "op_id": op_id,
                        })
                        .to_string()
                        .into_bytes(),
                    );
                }
                Err(e) => return QueryOutcome::denied(e),
            }
        }
        let force = lifecycle_force(sql, false);
        let restart = matches!(action, ModuleAction::Restart);
        return match remote_send_start(
            &hub,
            config_state,
            discovered_registry,
            ui_state,
            &node_id,
            &name,
            restart,
            force,
        ) {
            Ok(op_id) => {
                // Explicit control-surface start/restart keeps the module wanted
                // against profile reconcile, matching the manual-restart override.
                supervisor.lock().unwrap().mark_manual_running(&name);
                QueryOutcome::success(
                    serde_json::json!({
                        "name": name,
                        "started": true,
                        "building": true,
                        "node_id": node_id,
                        "op_id": op_id,
                    })
                    .to_string()
                    .into_bytes(),
                )
            }
            Err(e) => QueryOutcome::denied(format!("failed to start module {name}: {e}")),
        };
    }

    if matches!(action, ModuleAction::Stop) {
        let stopped = stop_module(supervisor, &name);
        // An explicit operator stop ends any manual restart/launch override so
        // profile reconcile may stop this module again.
        clear_module_manual_running(supervisor, &name);
        return QueryOutcome::success(
            serde_json::json!({ "name": name, "stopped": stopped })
                .to_string()
                .into_bytes(),
        );
    }

    // A control surface may pass a preferred terminal emulator for
    // `terminal: true` modules; the module's own config still wins.
    let terminal_emulator = lifecycle_terminal_emulator(sql);
    let force = lifecycle_force(sql, false);
    match start_module(
        supervisor,
        config_state,
        discovered_registry,
        ui_state,
        &name,
        terminal_emulator.as_deref(),
        force,
    ) {
        Ok(building) => QueryOutcome::success(
            serde_json::json!({ "name": name, "started": true, "building": building })
                .to_string()
                .into_bytes(),
        ),
        Err(e) => QueryOutcome::denied(format!("failed to start module {name}: {e}")),
    }
}

/// Extract an optional `terminal_emulator` from a lifecycle payload.
fn lifecycle_terminal_emulator(sql: &str) -> Option<String> {
    serde_json::from_str::<serde_json::Value>(sql)
        .ok()
        .and_then(|v| v.get("terminal_emulator").cloned())
        .and_then(|v| v.as_str().map(str::trim).map(str::to_string))
        .filter(|s| !s.is_empty())
}

/// Extract an optional `"force"` flag from a lifecycle payload
/// (`module_start`/`module_restart`), falling back to `default` when absent.
/// Both actions default false: a manual restart only rebuilds when the source is
/// outdated; an explicit `"force": true` still forces a rebuild.
fn lifecycle_force(sql: &str, default: bool) -> bool {
    serde_json::from_str::<serde_json::Value>(sql)
        .ok()
        .and_then(|v| v.get("force").and_then(|f| f.as_bool()))
        .unwrap_or(default)
}

/// Mint a fresh per-launch JWT for `name` (scoped to a new instance uuid).
fn mint_module_secret(jwt_secret: &str, name: &str) -> String {
    let instance_uuid = uuid::Uuid::now_v7().to_string();
    crate::auth::generate_auth_token(jwt_secret, &instance_uuid, name)
}

/// The configured remote node placement for `name`, if any (empty/absent means
/// local supervision).
fn configured_placement(
    config_state: &std::sync::Arc<std::sync::Mutex<crate::config::ConfigState>>,
    name: &str,
) -> Option<String> {
    let config = crate::config::get_config(config_state);
    config
        .module_placements
        .get(name)
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
}

fn position_numeric(stage: &str) -> i32 {
    match stage {
        "input" => 4,
        "preprocess" => 1,
        "inprocess" => 2,
        "postprocess" => 3,
        _ => 1,
    }
}

fn config_module_priority(config: &crate::config::Config, name: &str) -> i32 {
    for list in [
        &config.inputs,
        &config.preprocess_modules,
        &config.inprocess_modules,
        &config.postprocess_modules,
    ] {
        if let Some(entry) = list.iter().find(|e| e.name == name) {
            return entry.priority;
        }
    }
    100
}

/// Build the `config_json` handed to a remote node: the module's engine-side
/// data-dir config (preserving `module_specific`) with the engine connection
/// fields pointed at the advertised engine address.
fn remote_module_config_json(
    config_state: &std::sync::Arc<std::sync::Mutex<crate::config::ConfigState>>,
    name: &str,
) -> Vec<u8> {
    let (config, pin) = {
        let state = config_state.lock().unwrap();
        (state.config.clone(), state.pin)
    };
    let mut root: serde_json::Value = std::fs::read_to_string(
        crate::module_paths::module_config_path(name),
    )
    .ok()
    .and_then(|content| serde_json::from_str(&content).ok())
    .filter(|v: &serde_json::Value| v.is_object())
    .unwrap_or_else(|| serde_json::json!({}));
    let obj = root.as_object_mut().unwrap();
    let module_specific = obj
        .get("module_specific")
        .cloned()
        .filter(|v| v.is_object())
        .unwrap_or_else(|| serde_json::json!({}));
    let position = module_position_from_config(&config, name)
        .unwrap_or_else(|| "preprocess".to_string());
    obj.insert(
        "ip".to_string(),
        serde_json::json!(crate::config::effective_node_advertise_ip(
            &config.node_advertise_ip
        )),
    );
    obj.insert("port".to_string(), serde_json::json!(config.port));
    obj.insert("pin".to_string(), serde_json::json!(pin));
    obj.insert("module_name".to_string(), serde_json::json!(name));
    obj.insert(
        "position".to_string(),
        serde_json::json!(position_numeric(&position)),
    );
    obj.insert(
        "priority".to_string(),
        serde_json::json!(config_module_priority(&config, name)),
    );
    obj.insert("module_specific".to_string(), module_specific);
    serde_json::to_vec(&root).unwrap_or_else(|_| b"{}".to_vec())
}

fn config_revision_for(config_json: &[u8]) -> String {
    use std::hash::{Hash, Hasher};
    let mut hasher = std::collections::hash_map::DefaultHasher::new();
    config_json.hash(&mut hasher);
    format!("engine-{:016x}", hasher.finish())
}

/// Build the start/restart parameters for a remote placement.
fn remote_start_params(
    config_state: &std::sync::Arc<std::sync::Mutex<crate::config::ConfigState>>,
    discovered_registry: &std::sync::Arc<std::sync::Mutex<ModuleRegistry>>,
    hub: &crate::node_link::NodeHub,
    node_id: &str,
    name: &str,
    placement: &crate::node_link::PlacementRef,
) -> crate::cockatiel_protobuf::NodeStartParams {
    let (jwt_secret, command_token, allow_standby_cfg, standby_idle_secs) = {
        let state = config_state.lock().unwrap();
        (
            state.jwt_secret.clone(),
            crate::config::normalize_command_token(&state.config.command_token),
            state.config.allow_standby,
            state.config.standby_idle_secs,
        )
    };
    let manifest_allow = {
        let reg = discovered_registry.lock().unwrap();
        reg.get(name).and_then(|m| m.manifest.allow_standby)
    };
    let allow_standby =
        crate::standby::effective_allow_standby(allow_standby_cfg, manifest_allow);
    let config_json = remote_module_config_json(config_state, name);
    let config_revision = config_revision_for(&config_json);
    let secret = mint_module_secret(&jwt_secret, name);
    let boot_id = hub.node_boot_id(node_id).unwrap_or_default();
    let env = serde_json::json!({
        "COCKATIEL_SECRET": secret,
        "COCKATIEL_COMMAND_TOKEN": command_token,
        "COCKATIEL_NODE_ID": node_id,
        "COCKATIEL_PLACEMENT_INSTANCE_ID": placement.instance_id,
        "COCKATIEL_NODE_BOOT_ID": boot_id,
    });
    crate::cockatiel_protobuf::NodeStartParams {
        config_revision,
        config_json,
        env_json: serde_json::to_vec(&env).unwrap_or_default(),
        artifact_hash: String::new(),
        force_rebuild: false,
        allow_standby,
        standby_idle_secs,
    }
}

#[allow(clippy::too_many_arguments)]
fn remote_send_start(
    hub: &crate::node_link::NodeHub,
    config_state: &std::sync::Arc<std::sync::Mutex<crate::config::ConfigState>>,
    discovered_registry: &std::sync::Arc<std::sync::Mutex<ModuleRegistry>>,
    ui_state: &std::sync::Arc<std::sync::Mutex<crate::EngineState>>,
    node_id: &str,
    name: &str,
    restart: bool,
    force: bool,
) -> Result<String, String> {
    if !hub.is_online(node_id) {
        return Err(format!("node {node_id} offline"));
    }
    let placement = hub.placement_instance_for_start(node_id, name);
    let params =
        remote_start_params(config_state, discovered_registry, hub, node_id, name, &placement);
    let config_dir = config_state
        .lock()
        .unwrap()
        .path
        .parent()
        .unwrap_or(std::path::Path::new("."))
        .to_path_buf();
    let source_module_name =
        crate::remote_modules::source_for_alias(&config_dir, name).unwrap_or_default();
    let op_id = uuid::Uuid::now_v7().to_string();
    let kind = if restart {
        crate::cockatiel_protobuf::NodeOpKind::Restart
    } else {
        crate::cockatiel_protobuf::NodeOpKind::Start
    };
    let op = crate::cockatiel_protobuf::NodeOperation {
        op_id: op_id.clone(),
        kind: kind as i32,
        instance_id: placement.instance_id.clone(),
        module_name: name.to_string(),
        node_id: node_id.to_string(),
        engine_epoch: hub.engine_epoch(),
        placement_generation: placement.generation,
        timeout_secs: 60,
        source_module_name: source_module_name.clone(),
        params: Some(
            crate::cockatiel_protobuf::node_operation::Params::Start(params),
        ),
    };
    let _ = force;
    hub.send_operation(node_id, op)?;
    log_event_broadcast(
        ui_state,
        format!(
            "[node] {} {name} on {node_id} (instance {}, op {})",
            if restart { "restarting" } else { "starting" },
            placement.instance_id,
            op_id
        ),
    );
    Ok(op_id)
}

fn remote_send_stop(
    hub: &crate::node_link::NodeHub,
    node_id: &str,
    name: &str,
) -> Result<String, String> {
    if !hub.is_online(node_id) {
        return Err(format!("node {node_id} offline"));
    }
    if let Some(existing) = hub.pending_operation(
        node_id,
        name,
        &[crate::cockatiel_protobuf::NodeOpKind::Stop as i32],
    ) {
        return Ok(existing);
    }
    let placement = hub.placement_instance(node_id, name);
    let op_id = uuid::Uuid::now_v7().to_string();
    let op = crate::cockatiel_protobuf::NodeOperation {
        op_id: op_id.clone(),
        kind: crate::cockatiel_protobuf::NodeOpKind::Stop as i32,
        instance_id: placement.instance_id.clone(),
        module_name: name.to_string(),
        node_id: node_id.to_string(),
        engine_epoch: hub.engine_epoch(),
        placement_generation: placement.generation,
        timeout_secs: 10,
        source_module_name: String::new(),
        params: Some(
            crate::cockatiel_protobuf::node_operation::Params::Stop(
                crate::cockatiel_protobuf::NodeStopParams {
                    graceful: true,
                    grace_secs: 2,
                },
            ),
        ),
    };
    hub.send_operation(node_id, op)?;
    Ok(op_id)
}

fn node_proto_state_name(state: i32) -> &'static str {
    match crate::cockatiel_protobuf::NodeInstanceState::try_from(state) {
        Ok(crate::cockatiel_protobuf::NodeInstanceState::Stopped) => "stopped",
        Ok(crate::cockatiel_protobuf::NodeInstanceState::Building) => "building",
        Ok(crate::cockatiel_protobuf::NodeInstanceState::Starting) => "starting",
        Ok(crate::cockatiel_protobuf::NodeInstanceState::Running) => "running",
        Ok(crate::cockatiel_protobuf::NodeInstanceState::Stopping) => "stopping",
        Ok(crate::cockatiel_protobuf::NodeInstanceState::Standby) => "standby",
        Ok(crate::cockatiel_protobuf::NodeInstanceState::Failed) => "failed",
        _ => "unspecified",
    }
}

fn node_instance_json(inst: &crate::cockatiel_protobuf::NodeInstance) -> serde_json::Value {
    serde_json::json!({
        "instance_id": inst.instance_id,
        "module_name": inst.module_name,
        "state": node_proto_state_name(inst.state),
        "state_code": inst.state,
        "pid": inst.pid,
        "started_at_ms": inst.started_at_ms,
        "restart_count": inst.restart_count,
        "rss_bytes": inst.rss_bytes,
        "pss_bytes": inst.pss_bytes,
        "placement_generation": inst.placement_generation,
    })
}

fn node_inventory_module_json(
    m: &crate::cockatiel_protobuf::NodeModuleInventory,
) -> serde_json::Value {
    serde_json::json!({
        "name": m.module_name,
        "module_name": m.module_name,
        "description": m.description,
        "version": m.version,
        "capabilities": m.capabilities,
        "manifest_json": m.manifest_json,
        "artifact_hash": m.artifact_hash,
        "has_binary": m.has_binary,
    })
}

fn node_inventory_modules_json(
    inventory: Option<&crate::cockatiel_protobuf::NodeInventory>,
) -> Vec<serde_json::Value> {
    let mut out: Vec<serde_json::Value> = inventory
        .map(|inv| inv.modules.iter().map(node_inventory_module_json).collect())
        .unwrap_or_default();
    out.sort_by(|a, b| {
        a.get("module_name")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .cmp(b.get("module_name").and_then(|v| v.as_str()).unwrap_or(""))
    });
    out
}

fn node_placements_for_config(config: &Config, node_id: &str) -> Vec<String> {
    let mut out: Vec<String> = config
        .module_placements
        .iter()
        .filter(|(_, n)| n.trim() == node_id)
        .map(|(m, _)| m.clone())
        .collect();
    out.sort();
    out
}

fn node_registry_json(entry: &crate::node_link::NodeRegistryEntry, online: bool) -> serde_json::Value {
    serde_json::json!({
        "node_id": entry.node_id,
        "name": entry.name,
        "online": online,
        "approved": entry.approved,
        "pending": entry.pending(),
        "source": entry.source,
        "address": entry.address_string(),
        "fingerprint": entry.fingerprint,
        "os": entry.os,
        "arch": entry.arch,
        "node_version": entry.node_version,
        "created_at_ms": entry.created_at_ms,
        "updated_at_ms": entry.updated_at_ms,
        "approved_at_ms": entry.approved_at_ms,
        "last_seen_ms": entry.last_seen_ms,
        "pending_since_ms": entry.pending_since_ms,
    })
}

fn node_list_query(ctx: &QueryContext<'_>) -> QueryOutcome {
    let Some(hub) = crate::node_link::global() else {
        return QueryOutcome::success(
            serde_json::json!({"nodes": [], "pending": []})
                .to_string()
                .into_bytes(),
        );
    };
    let config = get_config(ctx.config_state);
    QueryOutcome::success(node_list_json(&hub, &config).to_string().into_bytes())
}

/// Pure `node_list` payload builder (also used by unit tests).
pub(crate) fn node_list_json(
    hub: &crate::node_link::NodeHub,
    config: &Config,
) -> serde_json::Value {
    let mut nodes: Vec<serde_json::Value> = Vec::new();
    let mut pending: Vec<serde_json::Value> = Vec::new();
    let mut seen = std::collections::HashSet::new();
    for entry in hub.registry().entries() {
        seen.insert(entry.node_id.clone());
        let online = hub.is_online(&entry.node_id);
        let snap = hub.node_snapshot(&entry.node_id);
        let mut instances: Vec<serde_json::Value> = snap
            .as_ref()
            .map(|s| s.instances.values().map(node_instance_json).collect())
            .unwrap_or_default();
        instances.sort_by(|a, b| {
            a.get("instance_id")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .cmp(b.get("instance_id").and_then(|v| v.as_str()).unwrap_or(""))
        });
        let placements = node_placements_for_config(config, &entry.node_id);
        let modules = node_inventory_modules_json(
            snap.as_ref().and_then(|s| s.inventory.as_ref()),
        );
        let mut obj = node_registry_json(&entry, online);
        obj["instances"] = serde_json::json!(instances);
        obj["placements"] = serde_json::json!(placements);
        obj["modules"] = serde_json::json!(modules);
        obj["available_modules"] = serde_json::json!(modules);
        if entry.pending() {
            let mut p = node_registry_json(&entry, false);
            p["requested_at_ms"] = serde_json::json!(entry.pending_since_ms);
            pending.push(p);
        }
        nodes.push(obj);
    }
    // Include live hub records that somehow are not in the registry (e.g. an
    // old in-memory test registration) so node_list never hides an online node.
    for snap in hub.list_nodes() {
        if seen.contains(&snap.node_id) {
            continue;
        }
        let mut instances: Vec<serde_json::Value> = snap
            .instances
            .values()
            .map(node_instance_json)
            .collect();
        instances.sort_by(|a, b| {
            a.get("instance_id")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .cmp(b.get("instance_id").and_then(|v| v.as_str()).unwrap_or(""))
        });
        let placements = node_placements_for_config(config, &snap.node_id);
        let modules = node_inventory_modules_json(snap.inventory.as_ref());
        let name = snap
            .identity
            .as_ref()
            .map(|i| i.name.clone())
            .unwrap_or_default();
        nodes.push(serde_json::json!({
            "node_id": snap.node_id,
            "name": name,
            "online": hub.is_online(&snap.node_id),
            "approved": true,
            "pending": false,
            "source": "outbound",
            "address": null,
            "fingerprint": "",
            "instances": instances,
            "placements": placements,
            "modules": modules,
            "available_modules": modules,
        }));
    }
    nodes.sort_by(|a, b| {
        a.get("node_id")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .cmp(b.get("node_id").and_then(|v| v.as_str()).unwrap_or(""))
    });
    pending.sort_by(|a, b| {
        a.get("node_id")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .cmp(b.get("node_id").and_then(|v| v.as_str()).unwrap_or(""))
    });
    serde_json::json!({"nodes": nodes, "pending": pending})
}

fn start_remote_module_for_node(
    hub: &crate::node_link::NodeHub,
    config_state: &Arc<Mutex<ConfigState>>,
    discovered_registry: &Arc<Mutex<ModuleRegistry>>,
    ui_state: &Arc<Mutex<EngineState>>,
    supervisor: &crate::SharedSupervisor,
    node_id: &str,
    module: &str,
) -> Result<String, String> {
    if !hub.is_online(node_id) {
        return Err(format!("node {node_id} offline"));
    }
    if let Some(existing) = hub.pending_operation(
        node_id,
        module,
        &[
            crate::cockatiel_protobuf::NodeOpKind::Start as i32,
            crate::cockatiel_protobuf::NodeOpKind::Restart as i32,
        ],
    ) {
        supervisor.lock().unwrap().mark_manual_running(module);
        return Ok(existing);
    }
    if hub.remote_instance_active(node_id, module) {
        supervisor.lock().unwrap().mark_manual_running(module);
        return Ok(String::new());
    }
    let op_id = remote_send_start(
        hub,
        config_state,
        discovered_registry,
        ui_state,
        node_id,
        module,
        false,
        false,
    )?;
    // Explicit connect/approve/place starts keep a remote module wanted against
    // profile reconcile even when it is not in the active profile.
    supervisor.lock().unwrap().mark_manual_running(module);
    Ok(op_id)
}

/// Start every module currently placed on `node_id` (used on approval/reconnect
/// and by connect/place). Returns (started module names, warnings).
pub(crate) fn start_placed_modules_for_node(
    hub: &crate::node_link::NodeHub,
    config_state: &Arc<Mutex<ConfigState>>,
    discovered_registry: &Arc<Mutex<ModuleRegistry>>,
    ui_state: &Arc<Mutex<EngineState>>,
    supervisor: &crate::SharedSupervisor,
    node_id: &str,
) -> (Vec<String>, Vec<String>) {
    let mut started = Vec::new();
    let mut warnings = Vec::new();
    if !hub.is_online(node_id) {
        return (started, warnings);
    }
    let config = get_config(config_state);
    for module in node_placements_for_config(&config, node_id) {
        match start_remote_module_for_node(
            hub,
            config_state,
            discovered_registry,
            ui_state,
            supervisor,
            node_id,
            &module,
        ) {
            Ok(_) => started.push(module),
            Err(e) => warnings.push(format!("{module}: {e}")),
        }
    }
    (started, warnings)
}

fn node_config_dir(config_state: &Arc<Mutex<ConfigState>>) -> std::path::PathBuf {
    config_state
        .lock()
        .unwrap()
        .path
        .parent()
        .unwrap_or(std::path::Path::new("."))
        .to_path_buf()
}

fn registered_node_name(hub: &crate::node_link::NodeHub, node_id: &str) -> String {
    hub.registry()
        .get(node_id)
        .map(|e| e.name.trim().to_string())
        .filter(|s| !s.is_empty())
        .or_else(|| {
            hub.node_snapshot(node_id)
                .and_then(|s| s.identity.map(|i| i.name.trim().to_string()))
                .filter(|s| !s.is_empty())
        })
        .unwrap_or_default()
}

fn profile_list_contains(list: &[String], name: &str) -> bool {
    list.iter().any(|m| m == name)
}

fn add_profile_member(list: &mut Vec<String>, name: &str) {
    if !profile_list_contains(list, name) {
        list.push(name.to_string());
        list.sort();
        list.dedup();
    }
}

/// Add a remote alias to the config placement map, the capability-appropriate
/// pipeline list (priority 100 when new), and the reserved profiles so profile
/// reconcile can start/stop it like a local module.
fn place_remote_alias_in_config(
    config_state: &Arc<Mutex<ConfigState>>,
    alias: &str,
    node_id: &str,
    stage: &str,
    live_only: bool,
) {
    let alias = alias.to_string();
    let node_id = node_id.to_string();
    let stage = stage.to_string();
    crate::config::update_config(config_state, |cfg| {
        cfg.module_placements.insert(alias.clone(), node_id);
        let already_placed = [
            &cfg.inputs,
            &cfg.preprocess_modules,
            &cfg.inprocess_modules,
            &cfg.postprocess_modules,
        ]
        .iter()
        .any(|list| list.iter().any(|e| e.name == alias));
        if !already_placed {
            let list = match stage.as_str() {
                "input" => &mut cfg.inputs,
                "preprocess" => &mut cfg.preprocess_modules,
                "inprocess" => &mut cfg.inprocess_modules,
                "postprocess" => &mut cfg.postprocess_modules,
                _ => &mut cfg.preprocess_modules,
            };
            list.push(crate::ModuleEntry {
                name: alias.clone(),
                priority: 100,
            });
            list.sort_by_key(|e| e.priority);
        }
        if !live_only {
            add_profile_member(&mut cfg.profiles.not_live.modules, &alias);
        }
        add_profile_member(&mut cfg.profiles.currently_live.modules, &alias);
    });
}

/// Remove a remote alias's mapping, synthetic manifest, discovered entry,
/// modules.json approval, placement, pipeline ordering and profile membership.
/// Returns the removed mapping when the name was a remote alias.
pub(crate) fn cleanup_remote_alias(
    config_dir: &std::path::Path,
    alias: &str,
    config_state: &Arc<Mutex<ConfigState>>,
    discovered_registry: &Arc<Mutex<ModuleRegistry>>,
    module_registry: &ModuleRegistryPersistence,
) -> Option<crate::remote_modules::RemoteModuleRecord> {
    let removed = crate::remote_modules::remove_alias(config_dir, alias);
    if removed.is_some() {
        if let Ok(mut reg) = discovered_registry.lock() {
            reg.remove(alias);
        }
        module_registry.remove(alias);
        let alias_owned = alias.to_string();
        crate::config::update_config(config_state, |cfg| {
            cfg.module_placements.remove(&alias_owned);
            for list in [
                &mut cfg.inputs,
                &mut cfg.preprocess_modules,
                &mut cfg.inprocess_modules,
                &mut cfg.postprocess_modules,
            ] {
                list.retain(|e| e.name != alias_owned);
            }
            cfg.profiles
                .not_live
                .modules
                .retain(|m| m != &alias_owned);
            cfg.profiles
                .currently_live
                .modules
                .retain(|m| m != &alias_owned);
            for def in cfg.profiles.custom.values_mut() {
                def.modules.retain(|m| m != &alias_owned);
            }
        });
    }
    removed
}

pub(crate) struct NodeModuleAddOutcome {
    pub(crate) system_name: String,
    pub(crate) added: Vec<String>,
    pub(crate) skipped: Vec<String>,
    pub(crate) placements: Vec<String>,
    pub(crate) started: Vec<String>,
    pub(crate) warnings: Vec<String>,
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn add_node_modules(
    hub: &crate::node_link::NodeHub,
    config_state: &Arc<Mutex<ConfigState>>,
    module_registry: &ModuleRegistryPersistence,
    discovered_registry: &Arc<Mutex<ModuleRegistry>>,
    ui_state: &Arc<Mutex<EngineState>>,
    supervisor: &crate::SharedSupervisor,
    node_id: &str,
    system_name_override: Option<&str>,
    modules: &[String],
    share_settings: &std::collections::BTreeMap<String, String>,
    start: bool,
) -> Result<NodeModuleAddOutcome, String> {
    if hub.registry().get(node_id).is_none() && hub.node_snapshot(node_id).is_none() {
        return Err(format!("unknown node: {node_id}"));
    }
    let raw_system_name = system_name_override
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .unwrap_or_else(|| registered_node_name(hub, node_id));
    if raw_system_name.trim().is_empty() {
        return Err("node_add_modules requires system_name (node has no registered name)".to_string());
    }
    let system_name = crate::remote_modules::sanitize_system_name(&raw_system_name);
    if system_name.is_empty() {
        return Err(format!("invalid system_name '{raw_system_name}'"));
    }
    let inventory = hub
        .node_inventory(node_id)
        .ok_or_else(|| format!("node {node_id} has no reported module inventory"))?;
    let config_dir = node_config_dir(config_state);
    let mut remote_map = crate::remote_modules::load(&config_dir);

    let offline = !hub.is_online(node_id);
    let mut offline_warned = false;
    let mut added = Vec::new();
    let mut skipped = Vec::new();
    let mut started = Vec::new();
    let mut warnings = Vec::new();
    let mut seen_sources = std::collections::HashSet::new();

    for raw in modules {
        let source = raw.trim();
        if source.is_empty() {
            skipped.push("empty source module name".to_string());
            continue;
        }
        if !crate::remote_modules::valid_source_name(source) {
            skipped.push(format!("{source}: invalid source module name"));
            continue;
        }
        if !seen_sources.insert(source.to_string()) {
            skipped.push(format!("{source}: duplicate source module"));
            continue;
        }
        let Some(inv_module) = inventory
            .modules
            .iter()
            .find(|m| m.module_name == source)
        else {
            skipped.push(format!("{source}: not in node inventory"));
            continue;
        };
        let alias = crate::remote_modules::alias_for(&system_name, source);
        if !crate::remote_modules::valid_alias_name(&alias) {
            skipped.push(format!("{source}: invalid alias '{alias}'"));
            continue;
        }
        // One alias per source module: a source already imported (on this node
        // or any other) must not be aliased twice, or two modules would own the
        // same commands/config. Same alias is an idempotent re-add; a changed
        // system_name/node is reported with the existing alias and left alone.
        let existing_for_source = remote_map
            .iter()
            .find(|(_, rec)| rec.source_module_name.trim() == source)
            .map(|(name, _)| name.clone());
        if let Some(existing_alias) = existing_for_source {
            if existing_alias == alias {
                skipped.push(format!("{alias}: already added"));
            } else {
                skipped.push(format!("{alias}: already added as {existing_alias}"));
            }
            continue;
        }
        let alias_exists = remote_map.contains_key(&alias)
            || discovered_registry
                .lock()
                .unwrap()
                .get(&alias)
                .is_some()
            || get_config(config_state)
                .module_placements
                .contains_key(&alias);
        if alias_exists {
            skipped.push(format!("{alias}: alias already exists"));
            continue;
        }
        let mut derived_from = String::new();
        if let Some(raw_base) = share_settings.get(source) {
            let base = raw_base.trim();
            let cfg = get_config(config_state);
            let exists = crate::remote_modules::base_module_exists(
                &config_dir,
                &cfg,
                &discovered_registry.lock().unwrap(),
                module_registry,
                base,
            ) || remote_map.contains_key(base)
                || remote_map.values().any(|r| r.source_module_name == base);
            if !exists {
                skipped.push(format!(
                    "{alias}: share_settings base '{base}' does not exist"
                ));
                continue;
            }
            derived_from = base.to_string();
        }
        let mut manifest_json = crate::remote_modules::synthetic_manifest_json(
            &alias,
            &inv_module.module_name,
            &inv_module.description,
            &inv_module.version,
            &inv_module.capabilities,
            &inv_module.manifest_json,
        );
        let node_host = hub
            .registry()
            .get(node_id)
            .and_then(|entry| entry.address)
            .map(|address| address.host);
        let alias_color =
            crate::quaternion_color::color_for_node_address(node_host.as_deref(), node_id);
        manifest_json["color"] = serde_json::json!(alias_color);
        let manifest: crate::module_manager::ModuleManifest =
            match serde_json::from_value(manifest_json.clone()) {
                Ok(m) => m,
                Err(e) => {
                    skipped.push(format!("{alias}: invalid source manifest: {e}"));
                    continue;
                }
            };
        let dir = match crate::remote_modules::write_alias_manifest(&config_dir, &alias, &manifest_json)
        {
            Ok(dir) => dir,
            Err(e) => {
                skipped.push(format!("{alias}: {e}"));
                continue;
            }
        };
        let record = crate::remote_modules::RemoteModuleRecord {
            node_id: node_id.to_string(),
            source_module_name: source.to_string(),
            system_name: system_name.clone(),
            autostart: manifest.autostart,
            manifest: manifest_json,
            derived_from: derived_from.clone(),
        };
        if let Err(e) = crate::remote_modules::put_record(&config_dir, &alias, record.clone()) {
            let _ = std::fs::remove_dir_all(&dir);
            skipped.push(format!("{alias}: persist remote mapping failed: {e}"));
            continue;
        }
        remote_map.insert(alias.clone(), record);
        let capabilities = manifest.capabilities.clone();
        let live_only = manifest.live_only;
        let stage = crate::remote_modules::stage_for_capabilities(&capabilities).to_string();
        discovered_registry
            .lock()
            .unwrap()
            .insert_discovered(manifest, dir);
        module_registry.register(crate::module_registry::RegisteredModule {
            name: alias.clone(),
            instance_uuid7: uuid::Uuid::now_v7().to_string(),
            position: stage.clone(),
            priority: 100,
            auto_auth: true,
            auth_token: String::new(),
        });
        place_remote_alias_in_config(config_state, &alias, node_id, &stage, live_only);
        added.push(alias.clone());

        // A remote alias supersedes the local source module: remove the local
        // source from local pipeline/profile use and stop any supervised local
        // child so the two cannot collide on commands or double-render. A source
        // itself placed on a node (legacy `module_placements`) is left alone.
        let source_placed_remotely = get_config(config_state)
            .module_placements
            .contains_key(source);
        if !source_placed_remotely {
            let removed = crate::remote_modules::suppress_local_source(config_state, source);
            let stopped = {
                let mut sup = supervisor.lock().unwrap();
                sup.clear_manual_running(source);
                sup.clear_restarting(source);
                sup.stop(source)
            };
            if removed || stopped {
                crate::log_event_broadcast(
                    ui_state,
                    format!(
                        "[node] remote alias '{alias}' replaces local module '{source}' (removed from profiles/pipeline; stopped local process)"
                    ),
                );
            }
        }

        if start {
            if offline {
                if !offline_warned {
                    warnings.push(format!(
                        "node {node_id} offline; aliases persisted but start skipped"
                    ));
                    offline_warned = true;
                }
            } else {
                match start_remote_module_for_node(
                    hub,
                    config_state,
                    discovered_registry,
                    ui_state,
                    supervisor,
                    node_id,
                    &alias,
                ) {
                    Ok(_) => started.push(alias.clone()),
                    Err(e) => warnings.push(format!("{alias}: {e}")),
                }
            }
        }
    }

    let config = get_config(config_state);
    let placements = node_placements_for_config(&config, node_id);
    Ok(NodeModuleAddOutcome {
        system_name,
        added,
        skipped,
        placements,
        started,
        warnings,
    })
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn node_connect_response_json(
    hub: &crate::node_link::NodeHub,
    node_id: &str,
    address: &str,
    fingerprint: &str,
    placements: Vec<String>,
    added: Vec<String>,
    skipped: Vec<String>,
    started: Vec<String>,
    warnings: Vec<String>,
) -> serde_json::Value {
    let modules = node_inventory_modules_json(hub.node_inventory(node_id).as_ref());
    let mut response = serde_json::json!({
        "node_id": node_id,
        "accepted": true,
        "online": true,
        "address": address,
        "name": registered_node_name(hub, node_id),
        "fingerprint": fingerprint,
        "modules": modules,
        "placements": placements,
        "added": added,
        "skipped": skipped,
        "started": started,
    });
    if !warnings.is_empty() {
        response["warning"] = serde_json::json!(warnings.join("; "));
    }
    response
}

async fn wait_for_node_inventory(
    hub: &crate::node_link::NodeHub,
    node_id: &str,
    timeout: Duration,
) -> Option<crate::cockatiel_protobuf::NodeInventory> {
    let deadline = Instant::now() + timeout;
    loop {
        if let Some(inv) = hub.node_inventory(node_id) {
            return Some(inv);
        }
        if Instant::now() >= deadline {
            return None;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
}

async fn node_connect_query(ctx: &QueryContext<'_>, sql: &str) -> QueryOutcome {
    let payload: serde_json::Value = serde_json::from_str(sql).unwrap_or(serde_json::Value::Null);
    let host = payload
        .get("host")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .unwrap_or("");
    if host.is_empty() {
        return QueryOutcome::denied("node_connect requires host");
    }
    let Some(port_num) = payload.get("port").and_then(|v| v.as_u64()) else {
        return QueryOutcome::denied("node_connect requires port");
    };
    if port_num == 0 || port_num > u16::MAX as u64 {
        return QueryOutcome::denied("node_connect port must be 1..=65535");
    }
    let port = port_num as u16;
    let name = payload
        .get("name")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);
    let mut modules: Vec<String> = Vec::new();
    if let Some(arr) = payload.get("modules").and_then(|v| v.as_array()) {
        for item in arr {
            let Some(m) = item.as_str().map(str::trim).filter(|s| !s.is_empty()) else {
                continue;
            };
            if !modules.iter().any(|x| x == m) {
                modules.push(m.to_string());
            }
        }
    }
    let start = payload
        .get("start")
        .and_then(|v| v.as_bool())
        .unwrap_or(true);
    let Some(hub) = crate::node_link::global() else {
        return QueryOutcome::denied("node link unavailable");
    };
    let dialed = match crate::node_link::dial_node(&hub, host, port, 10).await {
        Ok(d) => d,
        Err(e) => return QueryOutcome::denied(format!("node_connect failed: {e}")),
    };
    if let Some(name) = name.as_deref() {
        hub.registry().set_name(&dialed.node_id, name);
    }
    // A freshly registered node sends its inventory immediately; wait briefly so
    // connect returns the reported module list and alias-add can validate it.
    let _ = wait_for_node_inventory(&hub, &dialed.node_id, Duration::from_millis(1500)).await;
    let mut added = Vec::new();
    let mut skipped = Vec::new();
    let mut started = Vec::new();
    let mut warnings = Vec::new();
    if !modules.is_empty() {
        match add_node_modules(
            &hub,
            ctx.config_state,
            ctx.module_registry,
            ctx.discovered_registry,
            ctx.ui_state,
            ctx.supervisor,
            &dialed.node_id,
            None,
            &modules,
            &Default::default(),
            start,
        ) {
            Ok(outcome) => {
                added = outcome.added;
                skipped = outcome.skipped;
                started = outcome.started;
                warnings.extend(outcome.warnings);
            }
            Err(e) => warnings.push(e),
        }
    }
    let config = get_config(ctx.config_state);
    let placements = node_placements_for_config(&config, &dialed.node_id);
    let response = node_connect_response_json(
        &hub,
        &dialed.node_id,
        &dialed.address.to_string(),
        &dialed.fingerprint,
        placements,
        added,
        skipped,
        started,
        warnings,
    );
    QueryOutcome::success(response.to_string().into_bytes())
}

fn node_add_modules_query(ctx: &QueryContext<'_>, sql: &str) -> QueryOutcome {
    let payload: serde_json::Value = serde_json::from_str(sql).unwrap_or(serde_json::Value::Null);
    let node_id = payload
        .get("node_id")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .unwrap_or("");
    if node_id.is_empty() {
        return QueryOutcome::denied("node_add_modules requires node_id");
    }
    let system_name = payload
        .get("system_name")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let modules: Vec<String> = payload
        .get("modules")
        .and_then(|v| v.as_array())
        .map(|arr| {
            arr.iter()
                .filter_map(|item| item.as_str().map(str::trim))
                .filter(|s| !s.is_empty())
                .map(str::to_string)
                .collect()
        })
        .unwrap_or_default();
    if modules.is_empty() {
        return QueryOutcome::denied("node_add_modules requires modules");
    }
    let start = payload
        .get("start")
        .and_then(|v| v.as_bool())
        .unwrap_or(true);
    let share_settings = parse_share_settings_payload(&payload);
    let Some(hub) = crate::node_link::global() else {
        return QueryOutcome::denied("node link unavailable");
    };
    match add_node_modules(
        &hub,
        ctx.config_state,
        ctx.module_registry,
        ctx.discovered_registry,
        ctx.ui_state,
        ctx.supervisor,
        node_id,
        system_name,
        &modules,
        &share_settings,
        start,
    ) {
        Ok(outcome) => {
            let mut response = serde_json::json!({
                "node_id": node_id,
                "system_name": outcome.system_name,
                "added": outcome.added,
                "skipped": outcome.skipped,
                "placements": outcome.placements,
                "started": outcome.started,
            });
            if !outcome.warnings.is_empty() {
                response["warning"] = serde_json::json!(outcome.warnings.join("; "));
            }
            QueryOutcome::success(response.to_string().into_bytes())
        }
        Err(e) => QueryOutcome::denied(e),
    }
}

fn node_approve_query(ctx: &QueryContext<'_>, sql: &str) -> QueryOutcome {
    let payload: serde_json::Value = serde_json::from_str(sql).unwrap_or(serde_json::Value::Null);
    let node_id = payload
        .get("node_id")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .unwrap_or("");
    if node_id.is_empty() {
        return QueryOutcome::denied("node_approve requires node_id");
    }
    let Some(hub) = crate::node_link::global() else {
        return QueryOutcome::denied("node link unavailable");
    };
    let entry = match hub.approve_node(node_id) {
        Ok(e) => e,
        Err(e) => return QueryOutcome::denied(e),
    };
    let config = get_config(ctx.config_state);
    let placements = node_placements_for_config(&config, node_id);
    let online = hub.is_online(node_id);
    let (started, warnings) = if online {
        start_placed_modules_for_node(
            &hub,
            ctx.config_state,
            ctx.discovered_registry,
            ctx.ui_state,
            ctx.supervisor,
            node_id,
        )
    } else {
        (Vec::new(), Vec::new())
    };
    let mut response = serde_json::json!({
        "node_id": node_id,
        "approved": true,
        "pending": entry.pending(),
        "online": online,
        "fingerprint": entry.fingerprint,
        "address": entry.address_string(),
        "placements": placements,
        "started": started,
    });
    if !online && !placements.is_empty() {
        response["warning"] = serde_json::json!(
            "node offline; placed modules will start automatically when it reconnects"
        );
    } else if !warnings.is_empty() {
        response["warning"] = serde_json::json!(warnings.join("; "));
    }
    QueryOutcome::success(response.to_string().into_bytes())
}

fn node_deny_query(_ctx: &QueryContext<'_>, sql: &str) -> QueryOutcome {
    let payload: serde_json::Value = serde_json::from_str(sql).unwrap_or(serde_json::Value::Null);
    let node_id = payload
        .get("node_id")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .unwrap_or("");
    if node_id.is_empty() {
        return QueryOutcome::denied("node_deny requires node_id");
    }
    let Some(hub) = crate::node_link::global() else {
        return QueryOutcome::denied("node link unavailable");
    };
    match hub.deny_node(node_id) {
        Ok(removed) => QueryOutcome::success(
            serde_json::json!({
                "node_id": node_id,
                "denied": true,
                "removed": true,
                "fingerprint": removed.fingerprint,
                "address": removed.address_string(),
            })
            .to_string()
            .into_bytes(),
        ),
        Err(e) => QueryOutcome::denied(e),
    }
}

fn node_place_query(ctx: &QueryContext<'_>, sql: &str) -> QueryOutcome {
    let payload: serde_json::Value = serde_json::from_str(sql).unwrap_or(serde_json::Value::Null);
    let module = payload
        .get("module_name")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .unwrap_or("");
    let node_id = payload
        .get("node_id")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .unwrap_or("");
    if module.is_empty() || node_id.is_empty() {
        return QueryOutcome::denied("node_place requires module_name and node_id");
    }
    let module = module.to_string();
    let node_id = node_id.to_string();
    crate::config::update_config(ctx.config_state, |config| {
        config
            .module_placements
            .insert(module.clone(), node_id.clone());
    });
    let config = get_config(ctx.config_state);
    let hub = crate::node_link::global();
    if let Some(hub) = hub.as_ref() {
        hub.set_placements(config.module_placements.clone());
    }
    let mut started = false;
    let mut op_id: Option<String> = None;
    let mut warning: Option<String> = None;
    if let Some(hub) = hub.as_ref()
        && hub.is_online(&node_id)
    {
        match start_remote_module_for_node(
            hub,
            ctx.config_state,
            ctx.discovered_registry,
            ctx.ui_state,
            ctx.supervisor,
            &node_id,
            &module,
        ) {
            Ok(id) => {
                started = true;
                if !id.is_empty() {
                    op_id = Some(id);
                }
            }
            Err(e) => warning = Some(e),
        }
    }
    let placements = node_placements_for_config(&config, &node_id);
    let mut response = serde_json::json!({
        "module_name": module,
        "node_id": node_id,
        "placements": placements,
        "started": started,
        "op_id": op_id,
    });
    if let Some(w) = warning {
        response["warning"] = serde_json::json!(w);
    }
    QueryOutcome::success(response.to_string().into_bytes())
}

fn node_unplace_query(ctx: &QueryContext<'_>, sql: &str) -> QueryOutcome {
    let payload: serde_json::Value = serde_json::from_str(sql).unwrap_or(serde_json::Value::Null);
    let module = payload
        .get("module_name")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .unwrap_or("");
    if module.is_empty() {
        return QueryOutcome::denied("node_unplace requires module_name");
    }
    let module = module.to_string();
    let mut removed = false;
    crate::config::update_config(ctx.config_state, |config| {
        removed = config.module_placements.remove(&module).is_some();
    });
    // A remote alias only exists as long as it is mapped to its node: clean up
    // its synthetic manifest, discovered entry, registry approval, ordering and
    // profile memberships too.
    let config_dir = node_config_dir(ctx.config_state);
    let removed_alias = cleanup_remote_alias(
        &config_dir,
        &module,
        ctx.config_state,
        ctx.discovered_registry,
        ctx.module_registry,
    )
    .is_some();
    let config = get_config(ctx.config_state);
    if let Some(hub) = crate::node_link::global() {
        hub.set_placements(config.module_placements.clone());
    }
    QueryOutcome::success(
        serde_json::json!({
            "module_name": module,
            "removed": removed,
            "removed_alias": removed_alias,
            "placements": config.module_placements,
        })
        .to_string()
        .into_bytes(),
    )
}

fn node_set_listen_query(ctx: &QueryContext<'_>, sql: &str) -> QueryOutcome {
    let payload: serde_json::Value = serde_json::from_str(sql).unwrap_or(serde_json::Value::Null);
    let node_id = payload
        .get("node_id")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .unwrap_or("");
    if node_id.is_empty() {
        return QueryOutcome::denied("node_set_listen requires node_id");
    }
    let Some(port_num) = payload.get("port").and_then(|v| v.as_u64()) else {
        return QueryOutcome::denied("node_set_listen requires port");
    };
    if port_num > u16::MAX as u64 {
        return QueryOutcome::denied("node_set_listen port must be 0..=65535");
    }
    let port = port_num as u32;
    let bind_addr = payload
        .get("bind_addr")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("0.0.0.0")
        .to_string();
    let enabled = payload
        .get("enabled")
        .and_then(|v| v.as_bool())
        .unwrap_or(true);
    let Some(hub) = crate::node_link::global() else {
        return QueryOutcome::denied("node link unavailable");
    };
    if !hub.is_online(node_id) {
        return QueryOutcome::denied(format!("node {node_id} offline"));
    }
    let op_id = uuid::Uuid::now_v7().to_string();
    let op = crate::cockatiel_protobuf::NodeOperation {
        op_id: op_id.clone(),
        kind: crate::cockatiel_protobuf::NodeOpKind::SetListen as i32,
        instance_id: String::new(),
        module_name: String::new(),
        node_id: node_id.to_string(),
        engine_epoch: hub.engine_epoch(),
        placement_generation: 0,
        timeout_secs: 15,
        source_module_name: String::new(),
        params: Some(
            crate::cockatiel_protobuf::node_operation::Params::SetListen(
                crate::cockatiel_protobuf::NodeListenParams {
                    bind_addr: bind_addr.clone(),
                    port,
                    enabled,
                },
            ),
        ),
    };
    if let Err(e) = hub.send_operation(node_id, op) {
        return QueryOutcome::denied(e);
    }
    log_event_broadcast(
        ctx.ui_state,
        format!(
            "[node] requested listen {}:{} (enabled {enabled}) on node '{node_id}' (op {op_id})",
            bind_addr, port
        ),
    );
    QueryOutcome::success(
        serde_json::json!({
            "node_id": node_id,
            "op_id": op_id,
            "pending": true,
            "bind_addr": bind_addr,
            "port": port,
            "enabled": enabled,
        })
        .to_string()
        .into_bytes(),
    )
}

fn node_remove_query(ctx: &QueryContext<'_>, sql: &str) -> QueryOutcome {
    let payload: serde_json::Value = serde_json::from_str(sql).unwrap_or(serde_json::Value::Null);
    let node_id = payload
        .get("node_id")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .unwrap_or("");
    if node_id.is_empty() {
        return QueryOutcome::denied("node_remove requires node_id");
    }
    let node_id = node_id.to_string();
    let removed_entry = crate::node_link::global()
        .and_then(|hub| hub.registry().remove(&node_id));
    let mut placements_removed = Vec::new();
    crate::config::update_config(ctx.config_state, |config| {
        let keys: Vec<String> = config
            .module_placements
            .iter()
            .filter(|(_, n)| n.trim() == node_id)
            .map(|(m, _)| m.clone())
            .collect();
        for key in keys {
            config.module_placements.remove(&key);
            placements_removed.push(key);
        }
    });
    placements_removed.sort();
    let config_dir = node_config_dir(ctx.config_state);
    let aliases: Vec<String> = crate::remote_modules::load(&config_dir)
        .into_iter()
        .filter(|(_, rec)| rec.node_id.trim() == node_id)
        .map(|(alias, _)| alias)
        .collect();
    let mut aliases_removed = Vec::new();
    for alias in aliases {
        if cleanup_remote_alias(
            &config_dir,
            &alias,
            ctx.config_state,
            ctx.discovered_registry,
            ctx.module_registry,
        )
        .is_some()
        {
            aliases_removed.push(alias);
        }
    }
    aliases_removed.sort();
    let config = get_config(ctx.config_state);
    if let Some(hub) = crate::node_link::global() {
        hub.set_placements(config.module_placements.clone());
    }
    QueryOutcome::success(
        serde_json::json!({
            "node_id": node_id,
            "removed": removed_entry.is_some(),
            "placements_removed": placements_removed,
            "aliases_removed": aliases_removed,
            "placements": config.module_placements,
        })
        .to_string()
        .into_bytes(),
    )
}

/// Build the connection/data-dir environment injected into a module child.
fn module_launch_env(
    name: &str,
    data_dir: &std::path::Path,
    secret: &str,
    command_token: &str,
) -> Vec<(String, String)> {
    let tls_cert = crate::tls::cert_path()
        .canonicalize()
        .unwrap_or_else(|_| crate::tls::cert_path());
    let mut env: Vec<(String, String)> = vec![
        (
            "COCKATIEL_TLS_CERT".to_string(),
            tls_cert.to_string_lossy().to_string(),
        ),
        (
            "COCKATIEL_DATA_DIR".to_string(),
            crate::module_paths::data_root().to_string_lossy().to_string(),
        ),
        (
            "COCKATIEL_MODULE_DATA_DIR".to_string(),
            data_dir.to_string_lossy().to_string(),
        ),
        ("COCKATIEL_SECRET".to_string(), secret.to_string()),
        (
            "COCKATIEL_COMMAND_TOKEN".to_string(),
            crate::config::normalize_command_token(command_token),
        ),
    ];
    for flag in ["COCKATIEL_DEV", "COCKATIEL_NOCLEAR"] {
        if let Ok(v) = std::env::var(flag) {
            env.push((flag.to_string(), v));
        }
    }
    let _ = name;
    env
}

/// Launch a module child through the engine's process table. Fresh prebuilt
/// binaries and `launch_command`-only modules spawn synchronously; a stale or
/// missing binary with a build command returns `Ok(true)` immediately and runs
/// the build in a background task (which later spawns the binary with a freshly
/// minted JWT). `force` forces a rebuild for a configured binary route.
pub(crate) fn start_module(
    supervisor: &crate::SharedSupervisor,
    config_state: &std::sync::Arc<std::sync::Mutex<crate::config::ConfigState>>,
    discovered_registry: &std::sync::Arc<std::sync::Mutex<ModuleRegistry>>,
    ui_state: &std::sync::Arc<std::sync::Mutex<crate::EngineState>>,
    name: &str,
    terminal_emulator: Option<&str>,
    force: bool,
) -> Result<bool, String> {
    if let Some(node_id) = configured_placement(config_state, name) {
        let Some(hub) = crate::node_link::global() else {
            return Err(format!("node {node_id} offline"));
        };
        if !hub.is_online(&node_id) {
            return Err(format!("node {node_id} offline"));
        }
        let pending_stop = hub
            .pending_operation(
                &node_id,
                name,
                &[crate::cockatiel_protobuf::NodeOpKind::Stop as i32],
            )
            .is_some();
        let pending_start = hub
            .pending_operation(
                &node_id,
                name,
                &[
                    crate::cockatiel_protobuf::NodeOpKind::Start as i32,
                    crate::cockatiel_protobuf::NodeOpKind::Restart as i32,
                ],
            )
            .is_some();
        if !pending_stop
            && (pending_start || hub.remote_instance_active(&node_id, name))
        {
            return Ok(true);
        }
        remote_send_start(
            &hub,
            config_state,
            discovered_registry,
            ui_state,
            &node_id,
            name,
            false,
            force,
        )?;
        return Ok(true);
    }
    let (manifest, directory) = {
        let registry = discovered_registry.lock().unwrap();
        match registry.get(name) {
            Some(module) => (module.manifest.clone(), module.directory.clone()),
            None => return Err(format!("unknown module: {name}")),
        }
    };
    let (port, jwt_secret) = {
        let state = config_state.lock().unwrap();
        (state.config.port, state.jwt_secret.clone())
    };
    let command_token = crate::config::normalize_command_token(
        &crate::config::get_config(config_state).command_token,
    );
    let data_dir = crate::module_paths::module_data_dir(name);
    let secret = mint_module_secret(&jwt_secret, name);
    let plan = crate::supervision::resolve_launch_plan(
        &manifest,
        &directory,
        &data_dir,
        crate::supervision::DEFAULT_IP,
        port,
        &secret,
        terminal_emulator,
        force,
        &command_token,
    )?;

    match plan {
        crate::supervision::LaunchPlan::RunBinary { binary: _, launch } => {
            let env = module_launch_env(name, &data_dir, &secret, &command_token);
            supervisor.lock().unwrap().start(
                name,
                &launch.cmd,
                &launch.args,
                None,
                Some(&launch.cwd),
                &env,
            )?;
            Ok(false)
        }
        crate::supervision::LaunchPlan::Direct { launch } => {
            if launch.building {
                log_event_broadcast(
                    ui_state,
                    format!("[supervision] building {name} from source — this can take a while"),
                );
            }
            let env = module_launch_env(name, &data_dir, &secret, &command_token);
            supervisor.lock().unwrap().start(
                name,
                &launch.cmd,
                &launch.args,
                None,
                Some(&launch.cwd),
                &env,
            )?;
            Ok(launch.building)
        }
        crate::supervision::LaunchPlan::BuildThenRun {
            binary,
            build,
            module_dir,
            fallback,
        } => {
            let handle = {
                let mut table = supervisor.lock().unwrap();
                if table.is_building(name) || table.is_building_directory(&module_dir) {
                    // A build for this module (or an alias sharing its source
                    // tree) is already in flight — do not race a second build.
                    return Ok(true);
                }
                // Stop any prior child/build for this name before building.
                table.stop(name);
                let Some(handle) = table.begin_build(name, &module_dir) else {
                    return Ok(true);
                };
                handle
            };
            log_event_broadcast(
                ui_state,
                format!("[supervision] building {name} from source — this can take a while"),
            );
            let build_future = run_background_build(
                std::sync::Arc::clone(supervisor),
                std::sync::Arc::clone(ui_state),
                name.to_string(),
                manifest,
                directory,
                data_dir,
                port,
                jwt_secret,
                command_token.clone(),
                terminal_emulator.map(str::to_string),
                binary,
                build,
                fallback,
                handle,
            );
            match tokio::runtime::Handle::try_current() {
                Ok(rt) => {
                    rt.spawn(build_future);
                }
                Err(_) => {
                    std::thread::spawn(move || {
                        if let Ok(rt) = tokio::runtime::Builder::new_current_thread()
                            .enable_all()
                            .build()
                        {
                            rt.block_on(build_future);
                        }
                    });
                }
            }
            Ok(true)
        }
    }
}

/// Wait until a build's cancellation channel flips true (or its sender drops).
async fn wait_for_build_cancel(cancel: &mut tokio::sync::watch::Receiver<bool>) {
    loop {
        if *cancel.borrow() {
            return;
        }
        if cancel.changed().await.is_err() {
            return;
        }
    }
}

/// Last `max` bytes of a captured output stream, lossily decoded and trimmed.
fn output_tail(bytes: &[u8], max: usize) -> String {
    let start = bytes.len().saturating_sub(max);
    String::from_utf8_lossy(&bytes[start..]).trim().to_string()
}

/// Run a module build in the background, then launch its freshly built binary
/// (or roll back to the stale prebuilt binary on failure). Cancelled builds
/// never spawn anything.
#[allow(clippy::too_many_arguments)]
async fn run_background_build(
    supervisor: crate::SharedSupervisor,
    ui_state: std::sync::Arc<std::sync::Mutex<crate::EngineState>>,
    name: String,
    manifest: crate::module_manager::ModuleManifest,
    directory: std::path::PathBuf,
    data_dir: std::path::PathBuf,
    port: u16,
    jwt_secret: String,
    command_token: String,
    terminal_emulator: Option<String>,
    binary: std::path::PathBuf,
    build: crate::supervision::BuildSpec,
    fallback: Option<std::path::PathBuf>,
    handle: crate::supervision::BuildHandle,
) {
    let mut cancel = handle.cancel;
    let token = handle.token;
    let mut command = tokio::process::Command::new(&build.cmd);
    command
        .args(&build.args)
        .current_dir(&directory)
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .kill_on_drop(true);
    let child = match command.spawn() {
        Ok(child) => child,
        Err(e) => {
            rollback_after_failed_build(
                &supervisor,
                &ui_state,
                &name,
                &manifest,
                &directory,
                &data_dir,
                port,
                &jwt_secret,
                &command_token,
                terminal_emulator.as_deref(),
                token,
                &fallback,
                format!("failed to run build command '{}': {e}", build.cmd),
            );
            return;
        }
    };
    let output = tokio::select! {
        _ = wait_for_build_cancel(&mut cancel) => {
            // Dropping the wait future drops (and kills) the build child.
            return;
        }
        out = child.wait_with_output() => out,
    };
    match output {
        Ok(out) if out.status.success() => {
            if !binary.is_file() {
                rollback_after_failed_build(
                    &supervisor,
                    &ui_state,
                    &name,
                    &manifest,
                    &directory,
                    &data_dir,
                    port,
                    &jwt_secret,
                    &command_token,
                    terminal_emulator.as_deref(),
                    token,
                    &fallback,
                    format!(
                        "build command succeeded but binary {} is missing",
                        binary.display()
                    ),
                );
                return;
            }
            if *cancel.borrow() {
                let _ = supervisor.lock().unwrap().finish_build(&name, token);
                return;
            }
            // Re-mint a fresh per-launch JWT now — the build may have taken
            // minutes, and the token must be fresh at the final spawn.
            let secret = mint_module_secret(&jwt_secret, &name);
            let env = module_launch_env(&name, &data_dir, &secret, &command_token);
            let launch = crate::supervision::resolve_binary_launch(
                &manifest,
                &directory,
                &data_dir,
                crate::supervision::DEFAULT_IP,
                port,
                &secret,
                terminal_emulator.as_deref(),
                &binary,
                &command_token,
            );
            let result = supervisor.lock().unwrap().finish_build_and_start(
                &name,
                token,
                Some((&launch.cmd, &launch.args, Some(&launch.cwd), &env)),
            );
            match result {
                Ok(true) => log_event_broadcast(
                    &ui_state,
                    format!("[supervision] built and launched {name}"),
                ),
                Ok(false) => {}
                Err(e) => log_event_broadcast(
                    &ui_state,
                    format!("[supervision] failed to launch built {name}: {e}"),
                ),
            }
        }
        Ok(out) => {
            let mut detail = String::new();
            let stderr = output_tail(&out.stderr, 4000);
            let stdout = output_tail(&out.stdout, 2000);
            if !stderr.is_empty() {
                detail.push_str(&stderr);
            }
            if !stdout.is_empty() {
                if !detail.is_empty() {
                    detail.push('\n');
                }
                detail.push_str(&stdout);
            }
            if detail.is_empty() {
                detail = format!("build exited with status {}", out.status);
            }
            rollback_after_failed_build(
                &supervisor,
                &ui_state,
                &name,
                &manifest,
                &directory,
                &data_dir,
                port,
                &jwt_secret,
                &command_token,
                terminal_emulator.as_deref(),
                token,
                &fallback,
                detail,
            );
        }
        Err(e) => {
            rollback_after_failed_build(
                &supervisor,
                &ui_state,
                &name,
                &manifest,
                &directory,
                &data_dir,
                port,
                &jwt_secret,
                &command_token,
                terminal_emulator.as_deref(),
                token,
                &fallback,
                format!("build wait failed: {e}"),
            );
        }
    }
}

/// Clear the build state after a failure; if a stale prebuilt binary exists,
/// launch it as a rollback (matching legacy behaviour), else log an error and
/// launch nothing.
#[allow(clippy::too_many_arguments)]
fn rollback_after_failed_build(
    supervisor: &crate::SharedSupervisor,
    ui_state: &std::sync::Arc<std::sync::Mutex<crate::EngineState>>,
    name: &str,
    manifest: &crate::module_manager::ModuleManifest,
    directory: &std::path::Path,
    data_dir: &std::path::Path,
    port: u16,
    jwt_secret: &str,
    command_token: &str,
    terminal_emulator: Option<&str>,
    token: u64,
    fallback: &Option<std::path::PathBuf>,
    detail: String,
) {
    log_event_broadcast(
        ui_state,
        format!("[supervision] build {name} failed: {detail}"),
    );
    let Some(bin) = fallback.as_ref().filter(|bin| bin.is_file()) else {
        if supervisor.lock().unwrap().finish_build(name, token) {
            log_event_broadcast(
                ui_state,
                format!("[supervision] build {name} failed and no prebuilt binary exists; not launching"),
            );
        }
        return;
    };
    let secret = mint_module_secret(jwt_secret, name);
    let env = module_launch_env(name, data_dir, &secret, command_token);
    let launch = crate::supervision::resolve_binary_launch(
        manifest,
        directory,
        data_dir,
        crate::supervision::DEFAULT_IP,
        port,
        &secret,
        terminal_emulator,
        bin,
        command_token,
    );
    let result = supervisor.lock().unwrap().finish_build_and_start(
        name,
        token,
        Some((&launch.cmd, &launch.args, Some(&launch.cwd), &env)),
    );
    match result {
        Ok(true) => log_event_broadcast(
            ui_state,
            format!(
                "[supervision] warning: build {name} failed — rolling back to existing prebuilt binary"
            ),
        ),
        Ok(false) => {}
        Err(e) => log_event_broadcast(
            ui_state,
            format!("[supervision] rollback launch of {name} failed: {e}"),
        ),
    }
}

/// Stop (and reap) a module child. Returns `true` when a child was present.
pub(crate) fn stop_module(supervisor: &crate::SharedSupervisor, name: &str) -> bool {
    if let Some(hub) = crate::node_link::global() {
        if let Some(node_id) = hub.placement_for(name) {
            if !hub.is_online(&node_id) {
                return false;
            }
            match remote_send_stop(&hub, &node_id, name) {
                Ok(_) => return true,
                Err(e) => {
                    hub.log_fallback(format!("[node] stop {name} on {node_id} failed: {e}"));
                    return false;
                }
            }
        }
    }
    supervisor.lock().unwrap().stop(name)
}

/// Clear the manual-running override for `name` (operator stop/delete).
pub(crate) fn clear_module_manual_running(supervisor: &crate::SharedSupervisor, name: &str) {
    supervisor.lock().unwrap().clear_manual_running(name);
}

/// Delete a module (`module_delete`): stop its process, drop its approval entry,
/// and remove it from every pipeline ordering list. The folder is left on disk
/// (it will be re-discovered on the next engine start), matching the TUI. Control
/// surface only (gated in `caller_gate`).
fn module_delete(
    supervisor: &crate::SharedSupervisor,
    config_state: &std::sync::Arc<std::sync::Mutex<crate::config::ConfigState>>,
    module_registry: &crate::module_registry::ModuleRegistryPersistence,
    discovered_registry: &std::sync::Arc<std::sync::Mutex<ModuleRegistry>>,
    ui_state: &std::sync::Arc<std::sync::Mutex<crate::EngineState>>,
    sql: &str,
) -> QueryOutcome {
    let name = lifecycle_module_name(sql);
    if name.is_empty() {
        return QueryOutcome::denied("module_delete requires a module name");
    }
    let stopped = stop_module(supervisor, &name);
    clear_module_manual_running(supervisor, &name);
    module_registry.remove(&name);
    crate::config::update_config(config_state, |cfg| {
        for list in [
            &mut cfg.inputs,
            &mut cfg.preprocess_modules,
            &mut cfg.inprocess_modules,
            &mut cfg.postprocess_modules,
        ] {
            list.retain(|entry| entry.name != name);
        }
    });
    // Drop it from the in-memory discovered list so it leaves the module list now.
    if let Ok(mut reg) = discovered_registry.lock() {
        reg.remove(&name);
    }
    let config_dir = node_config_dir(config_state);
    let removed_alias = cleanup_remote_alias(
        &config_dir,
        &name,
        config_state,
        discovered_registry,
        module_registry,
    )
    .is_some();
    log_event_broadcast(ui_state, format!("[supervision] deleted {name}"));
    QueryOutcome::success(
        serde_json::json!({
            "name": name,
            "deleted": true,
            "stopped": stopped,
            "removed_alias": removed_alias,
        })
        .to_string()
        .into_bytes(),
    )
}

/// Toggle a module's `autostart` manifest flag (`module_set_autostart`). Writes
/// the module's `cockatiel_module_info.json` in place; the engine picks it up on
/// its next rescan / restart. Control surface only.
fn module_set_autostart(
    discovered_registry: &std::sync::Arc<std::sync::Mutex<ModuleRegistry>>,
    ui_state: &std::sync::Arc<std::sync::Mutex<crate::EngineState>>,
    sql: &str,
) -> QueryOutcome {
    let v: serde_json::Value = match serde_json::from_str(sql) {
        Ok(v) => v,
        Err(_) => return QueryOutcome::denied("module_set_autostart requires JSON"),
    };
    let name = v.get("name").and_then(|x| x.as_str()).unwrap_or("").trim().to_string();
    let autostart = v.get("autostart").and_then(|x| x.as_bool()).unwrap_or(false);
    if name.is_empty() {
        return QueryOutcome::denied("module_set_autostart requires a module name");
    }
    let dir = {
        let reg = discovered_registry.lock().unwrap();
        reg.get(&name).map(|m| m.directory.clone())
    };
    let Some(dir) = dir else {
        return QueryOutcome::denied(format!("unknown module: {name}"));
    };
    let path = dir.join("cockatiel_module_info.json");
    let mut root: serde_json::Value = match std::fs::read_to_string(&path)
        .ok()
        .and_then(|c| serde_json::from_str(&c).ok())
    {
        Some(v) => v,
        None => return QueryOutcome::denied(format!("cannot read manifest for {name}")),
    };
    if let Some(obj) = root.as_object_mut() {
        obj.insert("autostart".to_string(), serde_json::json!(autostart));
    } else {
        return QueryOutcome::denied(format!("malformed manifest for {name}"));
    }
    if let Err(e) = std::fs::write(&path, serde_json::to_string(&root).unwrap_or_default()) {
        return QueryOutcome::denied(format!("cannot write manifest for {name}: {e}"));
    }
    // Reflect it in the in-memory discovery so the module list updates now.
    if let Ok(mut reg) = discovered_registry.lock() {
        reg.set_autostart(&name, autostart);
    }
    log_event_broadcast(
        ui_state,
        format!("[supervision] {name} autostart = {autostart}"),
    );
    QueryOutcome::success(
        serde_json::json!({ "name": name, "autostart": autostart })
            .to_string()
            .into_bytes(),
    )
}

/// Update allowlisted manifest fields for a module (`module_update_manifest`).
/// Control surface only. Accepts `autostart`/`live_only` (bools), `price`
/// (`u32`, clamped to the 32-bit cap), `min_rank` (`f32`, clamped 0..=1), and
/// `authority` (clamped to a valid tier 0..=4). Writes the manifest in place,
/// updates the in-memory discovery snapshot so the next `module_list` poll sees
/// it, and broadcasts a log line. Control surface only (gated in `caller_gate`).
fn module_update_manifest(
    discovered_registry: &std::sync::Arc<std::sync::Mutex<ModuleRegistry>>,
    ui_state: &std::sync::Arc<std::sync::Mutex<crate::EngineState>>,
    sql: &str,
) -> QueryOutcome {
    let v: serde_json::Value = match serde_json::from_str::<serde_json::Value>(sql) {
        Ok(v) if v.is_object() => v,
        _ => return QueryOutcome::denied("module_update_manifest requires a JSON object"),
    };
    let name = v
        .get("name")
        .and_then(|x| x.as_str())
        .unwrap_or("")
        .trim()
        .to_string();
    if name.is_empty() {
        return QueryOutcome::denied("module_update_manifest requires a module name");
    }
    let dir = {
        let reg = discovered_registry.lock().unwrap();
        reg.get(&name).map(|m| m.directory.clone())
    };
    let Some(dir) = dir else {
        return QueryOutcome::denied(format!("unknown module: {name}"));
    };
    let path = dir.join("cockatiel_module_info.json");
    let mut root: serde_json::Value = match std::fs::read_to_string(&path)
        .ok()
        .and_then(|c| serde_json::from_str(&c).ok())
    {
        Some(v) => v,
        None => return QueryOutcome::denied(format!("cannot read manifest for {name}")),
    };
    let Some(obj) = root.as_object_mut() else {
        return QueryOutcome::denied(format!("malformed manifest for {name}"));
    };

    let max_authority = AUTHORITY_TIERS
        .iter()
        .map(|(_, value)| *value)
        .max()
        .unwrap_or(4);

    let mut changed: Vec<&'static str> = Vec::new();
    let mut autostart_val: Option<bool> = None;
    let mut live_only_val: Option<bool> = None;
    let mut price_val: Option<u32> = None;
    let mut min_rank_val: Option<f32> = None;
    let mut authority_val: Option<u32> = None;

    if let Some(field) = v.get("autostart") {
        let Some(b) = field.as_bool() else {
            return QueryOutcome::denied("autostart must be a boolean");
        };
        autostart_val = Some(b);
        changed.push("autostart");
    }
    if let Some(field) = v.get("live_only") {
        let Some(b) = field.as_bool() else {
            return QueryOutcome::denied("live_only must be a boolean");
        };
        live_only_val = Some(b);
        changed.push("live_only");
    }
    if let Some(field) = v.get("price") {
        let Some(n) = field.as_f64().filter(|n| n.is_finite() && *n >= 0.0) else {
            return QueryOutcome::denied("price must be a non-negative number");
        };
        let clamped = n.min(u32::MAX as f64).floor() as u32;
        price_val = Some(clamped);
        changed.push("price");
    }
    if let Some(field) = v.get("min_rank") {
        let Some(n) = field.as_f64().filter(|n| n.is_finite()) else {
            return QueryOutcome::denied("min_rank must be a finite number");
        };
        let clamped = n.clamp(0.0, 1.0) as f32;
        min_rank_val = Some(clamped);
        changed.push("min_rank");
    }
    if let Some(field) = v.get("authority") {
        let Some(n) = field.as_u64() else {
            return QueryOutcome::denied("authority must be a non-negative integer");
        };
        let clamped = n.min(max_authority as u64) as u32;
        authority_val = Some(clamped);
        changed.push("authority");
    }
    if changed.is_empty() {
        return QueryOutcome::denied(
            "module_update_manifest requires at least one of autostart, live_only, price, min_rank, authority",
        );
    }

    if let Some(b) = autostart_val {
        obj.insert("autostart".to_string(), serde_json::json!(b));
    }
    if let Some(b) = live_only_val {
        obj.insert("live_only".to_string(), serde_json::json!(b));
    }
    if let Some(n) = price_val {
        obj.insert("price".to_string(), serde_json::json!(n));
    }
    if let Some(n) = min_rank_val {
        obj.insert("min_rank".to_string(), serde_json::json!(n));
    }
    if let Some(n) = authority_val {
        obj.insert("authority".to_string(), serde_json::json!(n));
    }
    let pretty = serde_json::to_string_pretty(&root).unwrap_or_default();
    if let Err(e) = std::fs::write(&path, pretty) {
        return QueryOutcome::denied(format!("cannot write manifest for {name}: {e}"));
    }
    if let Ok(mut reg) = discovered_registry.lock() {
        reg.mutate_manifest(&name, |m| {
            if let Some(b) = autostart_val {
                m.autostart = b;
            }
            if let Some(b) = live_only_val {
                m.live_only = b;
            }
            if let Some(n) = price_val {
                m.price = n;
            }
            if let Some(n) = min_rank_val {
                m.min_rank = n;
            }
            if let Some(n) = authority_val {
                m.authority = n;
            }
        });
    }
    log_event_broadcast(
        ui_state,
        format!("[supervision] {name} manifest updated: {}", changed.join(", ")),
    );
    QueryOutcome::success(
        serde_json::json!({
            "name": name,
            "updated": true,
            "autostart": autostart_val,
            "live_only": live_only_val,
            "price": price_val,
            "min_rank": min_rank_val,
            "authority": authority_val,
        })
        .to_string()
        .into_bytes(),
    )
}

/// Map a manifest capability string to a pipeline ordering stage (mirrors the
/// TUI supervisor's `config_list_key` and the engine's approval-time
/// normalization).
fn duplicate_stage_for_capabilities(capabilities: &str) -> &'static str {
    match capabilities.trim().to_lowercase().as_str() {
        "input" | "inputs" | "connection" => "input",
        "inprocess" | "process" => "inprocess",
        "postprocess" | "output" | "outputs" | "display" | "post" => "postprocess",
        _ => "preprocess",
    }
}

/// Derive the config.json ordering stage + priority for a duplicate: copy the
/// source module's placement when it is already ordered, else fall back to its
/// manifest capability with the same default priority the TUI uses.
fn duplicate_placement(
    config: &crate::config::Config,
    name: &str,
    capabilities: &str,
) -> (String, i32) {
    let lists: [(&str, &[crate::ModuleEntry]); 4] = [
        ("input", &config.inputs),
        ("preprocess", &config.preprocess_modules),
        ("inprocess", &config.inprocess_modules),
        ("postprocess", &config.postprocess_modules),
    ];
    for (label, list) in lists {
        if let Some(entry) = list.iter().find(|entry| entry.name == name) {
            return (label.to_string(), entry.priority);
        }
    }
    (duplicate_stage_for_capabilities(capabilities).to_string(), 100)
}

/// Copy the source module's runtime config (`config.json` + `.env`) into the
/// duplicate's data dir when present, so the new instance starts with the same
/// settings/credentials. Never overwrites an existing destination file.
fn copy_duplicate_runtime_files(source: &str, alias: &str) {
    let src = crate::module_paths::module_data_dir(source);
    let dst = crate::module_paths::module_data_dir(alias);
    if src == dst || !src.is_dir() {
        return;
    }
    if std::fs::create_dir_all(&dst).is_err() {
        return;
    }
    for file in ["config.json", ".env"] {
        let from = src.join(file);
        let to = dst.join(file);
        if from.is_file()
            && !to.exists()
            && std::fs::copy(&from, &to).is_ok()
        {
            let _ = crate::config::chmod_owner_only(&to);
        }
    }
}

/// Duplicate a module (`module_duplicate`): register an alias sharing the
/// source's directory/manifest, auto-approve it in modules.json, place it in
/// the same config.json ordering stage, copy its runtime config, and launch it
/// as its own process (`--name <alias>`). Control surface only.
fn module_duplicate(
    supervisor: &crate::SharedSupervisor,
    config_state: &std::sync::Arc<std::sync::Mutex<crate::config::ConfigState>>,
    module_registry: &crate::module_registry::ModuleRegistryPersistence,
    discovered_registry: &std::sync::Arc<std::sync::Mutex<ModuleRegistry>>,
    ui_state: &std::sync::Arc<std::sync::Mutex<crate::EngineState>>,
    sql: &str,
) -> QueryOutcome {
    let name = lifecycle_module_name(sql);
    if name.is_empty() {
        return QueryOutcome::denied("module_duplicate requires a module name");
    }
    let source = {
        let reg = discovered_registry.lock().unwrap();
        match reg.get(&name) {
            Some(m) => m.clone(),
            None => return QueryOutcome::denied(format!("unknown module: {name}")),
        }
    };
    let mut alias = String::new();
    {
        let reg = discovered_registry.lock().unwrap();
        for n in 1u32.. {
            let candidate = format!("{name}-{n}");
            if reg.get(&candidate).is_none() && module_registry.find(&candidate).is_none() {
                alias = candidate;
                break;
            }
        }
    }
    if alias.is_empty() {
        return QueryOutcome::denied("could not allocate a duplicate module name");
    }
    if let Err(e) = discovered_registry
        .lock()
        .unwrap()
        .duplicate(&name, &alias)
    {
        return QueryOutcome::denied(e);
    }
    let (position, priority) = {
        let st = config_state.lock().unwrap();
        duplicate_placement(&st.config, &name, &source.manifest.capabilities)
    };
    module_registry.register(crate::module_registry::RegisteredModule {
        name: alias.clone(),
        instance_uuid7: uuid::Uuid::now_v7().to_string(),
        position: position.clone(),
        priority,
        auto_auth: true,
        auth_token: String::new(),
    });
    crate::config::add_module_to_config(config_state, &alias, &position, priority);
    copy_duplicate_runtime_files(&name, &alias);
    match start_module(
        supervisor,
        config_state,
        discovered_registry,
        ui_state,
        &alias,
        None,
        false,
    ) {
        Ok(building) => {
            log_event_broadcast(
                ui_state,
                format!("[supervision] duplicated {name} -> {alias} (new process/data dir)"),
            );
            QueryOutcome::success(
                serde_json::json!({
                    "name": name,
                    "new_name": alias,
                    "duplicate": true,
                    "started": true,
                    "building": building,
                })
                .to_string()
                .into_bytes(),
            )
        }
        Err(e) => {
            // Roll back the registration so a failed spawn does not leave a
            // phantom duplicate in the list/registry.
            if let Ok(mut reg) = discovered_registry.lock() {
                reg.remove(&alias);
            }
            module_registry.remove(&alias);
            crate::config::update_config(config_state, |cfg| {
                for list in [
                    &mut cfg.inputs,
                    &mut cfg.preprocess_modules,
                    &mut cfg.inprocess_modules,
                    &mut cfg.postprocess_modules,
                ] {
                    list.retain(|entry| entry.name != alias);
                }
            });
            QueryOutcome::denied(format!(
                "failed to start duplicate module {alias}: {e}"
            ))
        }
    }
}

/// Clear a module's `.env` and `config.json` values (`module_clear_config`),
/// keeping keys/structure. Control surface only (gated in `caller_gate`).
fn module_clear_config(
    discovered_registry: &std::sync::Arc<std::sync::Mutex<ModuleRegistry>>,
    ui_state: &std::sync::Arc<std::sync::Mutex<crate::EngineState>>,
    sql: &str,
) -> QueryOutcome {
    let name = lifecycle_module_name(sql);
    if name.is_empty() {
        return QueryOutcome::denied("module_clear_config requires a module name");
    }
    let result = {
        let reg = discovered_registry.lock().unwrap();
        crate::config_io::clear_module_config(&reg, &name)
    };
    match result {
        Ok(()) => {
            log_event_broadcast(
                ui_state,
                format!("[supervision] cleared {name}'s config values (.env + config.json)"),
            );
            QueryOutcome::success(
                serde_json::json!({ "name": name, "cleared": true })
                    .to_string()
                    .into_bytes(),
            )
        }
        Err(e) => QueryOutcome::denied(format!("failed to clear {name}'s config: {e}")),
    }
}

/// Whether the engine currently has a live child for `name`.
pub(crate) fn module_running(supervisor: &crate::SharedSupervisor, name: &str) -> bool {
    if supervisor.lock().unwrap().running(name) {
        return true;
    }
    if let Some(hub) = crate::node_link::global() {
        if let Some(node_id) = hub.placement_for(name) {
            if !hub.is_online(&node_id) {
                return false;
            }
            return hub.remote_instance_active(&node_id, name)
                || hub
                    .pending_operation(
                        &node_id,
                        name,
                        &[
                            crate::cockatiel_protobuf::NodeOpKind::Start as i32,
                            crate::cockatiel_protobuf::NodeOpKind::Restart as i32,
                            crate::cockatiel_protobuf::NodeOpKind::Stop as i32,
                        ],
                    )
                    .is_some();
        }
    }
    false
}

/// Whether the engine has an in-flight async build for `name`.
pub(crate) fn module_building(supervisor: &crate::SharedSupervisor, name: &str) -> bool {
    if supervisor.lock().unwrap().is_building(name) {
        return true;
    }
    if let Some(hub) = crate::node_link::global() {
        if let Some(node_id) = hub.placement_for(name) {
            if !hub.is_online(&node_id) {
                return false;
            }
            return hub.remote_instance_building(&node_id, name)
                || hub
                    .pending_operation(
                        &node_id,
                        name,
                        &[
                            crate::cockatiel_protobuf::NodeOpKind::Start as i32,
                            crate::cockatiel_protobuf::NodeOpKind::Restart as i32,
                        ],
                    )
                    .is_some();
        }
    }
    false
}

/// Fill a `module_list` row's `building` + `build_percent` fields. Kept pure
/// enough to test the JSON shape directly: remote START/RESTART progress drives
/// `build_percent`, local builds report 0, non-building rows report 0.
fn apply_module_build_fields(
    entry: &mut serde_json::Value,
    supervisor: &crate::SharedSupervisor,
    name: &str,
) {
    let was_building = entry
        .get("building")
        .and_then(serde_json::Value::as_bool)
        .unwrap_or(false);
    let building_now = was_building || module_building(supervisor, name);
    entry["building"] = serde_json::json!(building_now);
    entry["build_percent"] = serde_json::json!(if building_now {
        module_build_percent(supervisor, name)
    } else {
        0
    });
}

/// Current build progress percent (0-100) for `module_list`'s `build_percent`
/// column: remote modules use the hub's latest START/RESTART progress; local
/// builds (and non-building modules) report 0.
pub(crate) fn module_build_percent(supervisor: &crate::SharedSupervisor, name: &str) -> u32 {
    if supervisor.lock().unwrap().is_building(name) {
        return 0;
    }
    if let Some(hub) = crate::node_link::global()
        && let Some(node_id) = hub.placement_for(name)
    {
        if !hub.is_online(&node_id) {
            return 0;
        }
        return hub.remote_instance_build_percent(&node_id, name);
    }
    0
}

/// Whether a manual-restart hold is active for `name` (expired holds prune).
pub(crate) fn module_restarting(supervisor: &crate::SharedSupervisor, name: &str) -> bool {
    supervisor.lock().unwrap().is_restarting(name)
}

/// Whether `name` has an operator manual-running override (survives restart
/// hold expiry; profile reconcile treats it as wanted).
pub(crate) fn module_manually_running(
    supervisor: &crate::SharedSupervisor,
    name: &str,
) -> bool {
    supervisor.lock().unwrap().is_manual_running(name)
}

/// How long a live `ChannelStats` report is trusted without a refresh. Adapters
/// poll every ~30s, so this only drops entries whose reporter died/stalled
/// (which would otherwise keep the engine "live" forever).
const CHANNEL_LIVE_STALE_MS: i64 = 5 * 60 * 1000;

/// Whether ANY channel is currently live. A manual override (set by
/// `stream_set_live`) wins over the adapter-pushed `ChannelStats`; with no
/// override, any *fresh* adapter-pushed `is_live` makes it live. A stale entry
/// (no refresh for [`CHANNEL_LIVE_STALE_MS`], or a bogus/non-positive timestamp)
/// is ignored so a dead adapter cannot pin the engine live.
pub(crate) fn any_stream_live(
    channel_stats: &crate::SharedChannelStats,
    stream_override: &crate::SharedStreamOverride,
) -> bool {
    if let Some(forced) = *stream_override.lock().unwrap() {
        return forced;
    }
    let now = now_ms();
    channel_stats.lock().unwrap().values().any(|e| {
        e.is_live && (e.updated_at <= 0 || now.saturating_sub(e.updated_at) < CHANNEL_LIVE_STALE_MS)
    })
}

/// The body of each branch, reached only once [`caller_gate`] has admitted the
/// caller. The per-branch comments are the originals, carried over with the
/// code they describe.
async fn dispatch(
    ctx: &QueryContext<'_>,
    route: QueryRoute,
    query_id: &str,
    sql: &str,
    permissions: &[String],
) -> QueryOutcome {
    let QueryContext {
        db,
        auth_store,
        orchestrator,
        ui_state,
        user_db_client,
        stream_tracker,
        config_state,
        module_registry,
        discovered_registry,
        prompt_routes,
        module_name,
        shutdown,
        peer_loopback,
        module_metrics,
        stats_db,
        supervisor,
        ..
    } = ctx;
    let module_name: &str = module_name;
    match route {
        QueryRoute::DbStatus => {
            // Backup status for the timeline + user database, so
            // the UI can warn the operator about data-loss risk.
            let userdb_backup = std::env::var("USER_DB_BACKUP_PATH")
                .map(|p| !p.trim().is_empty())
                .unwrap_or(false);
            // `pipeline_paused` lives HERE rather than on `engine_info`
            // because this is the query the UIs already poll on a refresh timer
            // (the TUI re-reads it every 2s and parses this object into its
            // stats), whereas `engine_info` is a once-on-connect metadata read —
            // a pause that began after the UI connected would be invisible. The
            // field exposes no secret, so it stays ungated for every module.
            // `blocked_reason` is a missing required dependency (timeline DB or
            // user DB). While set, dispatch is held exactly like a pause, but the
            // UIs show BLOCKED rather than PAUSED so the operator knows the cause.
            // `resume_when_unblocked` says whether the engine will open the gate
            // by itself once the dependency appears.
            let blocked = orchestrator.blocked_reason().await;
            let status = serde_json::json!({
                "timeline_backup": db.backup_configured(),
                "userdb_backup": userdb_backup,
                "timeline_db_size_bytes": db.db_size_bytes(),
                "timeline_db_target_mb": db.target_mb(),
                "pipeline_paused": orchestrator.is_paused().await,
                "blocked_reason": blocked.map(|r| r.as_str()),
                "resume_when_unblocked": orchestrator.will_resume_on_unblock().await,
            });
            QueryOutcome::success(status.to_string().into_bytes())
        }
        QueryRoute::ModuleList => {
            // The config's ordering lists are the AUTHORITATIVE position — the
            // TUI rewrites them at runtime (Shift+up/down stage moves), so a
            // module's reported stage must follow config.json, not the stage it
            // happened to connect on. Force a fresh read so a same-byte-length
            // rewrite (which the size gate would otherwise skip) is still seen;
            // this is a low-frequency control query, not the message hot path.
            crate::config::refresh_config(config_state);
            let config = get_config(config_state);
            // Profile membership is rendered per-row so a UI can show which
            // profiles each module belongs to, marking the active one.
            let mut profiles_cfg = config.profiles.clone();
            profiles_cfg.normalize_styles();
            let active_profile =
                profiles_cfg.active_name(any_stream_live(ctx.channel_stats, ctx.stream_override));
            // name -> {abbr, color} for every profile, so a UI can render each
            // membership with its custom label and color.
            let profile_styles: serde_json::Map<String, serde_json::Value> = profiles_cfg
                .names()
                .into_iter()
                .map(|n| {
                    let d = profiles_cfg.def(&n);
                    (
                        n,
                        serde_json::json!({
                            "abbr": d.map(|x| x.abbr.clone()).unwrap_or_default(),
                            "color": d.map(|x| x.color.clone()).unwrap_or_default(),
                        }),
                    )
                })
                .collect();
            let sessions = auth_store.values();
            // Aggregate module-loading state for the TUI's status bar — see
            // [`module_load_counts`] for the expected / liveness rules. Snapshot
            // the discovered registry once; the count re-reads each manifest's
            // live `autostart` flag.
            let (modules_configured, modules_live, modules_ready) = {
                let discovered = discovered_registry.lock().unwrap();
                module_load_counts(&discovered, &sessions)
            };
            // Rolling per-module processing averages (ms), for the TUI's ms
            // column. Snapshot once so every entry reads the same numbers.
            let module_timings = orchestrator.module_timings.lock().await.all_avgs();
            // Modules with an unanswered prompt are waiting on
            // the operator (e.g. a setup/credential question) —
            // expose it so UIs and the test harness can tell a
            // connected-but-stuck module apart from an idle one.
            let pending_prompts: std::collections::HashSet<String> = prompt_routes
                .lock()
                .unwrap()
                .values()
                .filter_map(|sink| match sink {
                    PromptSink::Module(origin, _) => Some(origin.clone()),
                    PromptSink::Engine(_) => None,
                })
                .collect();
            let registered = module_registry.values();
            let remote_map = crate::remote_modules::load(&node_config_dir(config_state));

            // Merge by module name: discovered (manifests on disk) +
            // registered (persisted modules.json) + live sessions.
            let mut entries: HashMap<String, serde_json::Value> = HashMap::new();

            // Which modules have a LIVE connection right now. A module whose
            // child the engine spawned but which has not connected yet is
            // "building" (a `cargo run` compile) — surfaced so the TUI does not
            // show it as plain "offline" while it is mid-build.
            let live_names: std::collections::HashSet<String> = sessions
                .iter()
                .filter(|s| s.shutdown_at.is_none())
                .map(|s| s.module_name.clone())
                .collect();

            // 1. Discovered modules — what the engine can find on disk
            // `credential_values` contains `.env` secrets; only the
            // TUI control surface and term-chat (OAuth login) may see
            // them. Other modules get the structural list redacted.
            let expose_creds = may_read_other_credentials(permissions);
            for (name, discovered) in discovered_registry.lock().unwrap().iter() {
                let (price, min_rank, authority) = live_gate(discovered);
                let cred_values = credential_values_map(discovered);
                let config_complete =
                    is_config_complete(&discovered.manifest.credentials, &cred_values);
                let exposed_values = if expose_creds {
                    cred_values
                } else {
                    std::collections::HashMap::new()
                };
                let mut entry = discovered_module_entry(
                    name,
                    discovered,
                    price,
                    min_rank,
                    authority,
                    module_timings.get(name.as_str()).copied(),
                    exposed_values,
                    config_complete,
                );
                entry["building"] = serde_json::json!(
                    module_building(supervisor, name)
                        || (module_running(supervisor, name) && !live_names.contains(name))
                );
                entries.insert(name.clone(), entry);
            }

            // 2. Registered modules — persisted knowledge from modules.json
            for m in &registered {
                let entry = entries.entry(m.name.clone()).or_insert_with(|| {
                    serde_json::json!({
                        "name": m.name,
                        "version": "",
                        "git_commit": null,
                        "uuid7": null,
                        "position": "unknown",
                        "priority": null,
                        "autostart": null,
                        "avg_ms": null,
                        "connected_at": null,
                        "shutdown_at": null,
                    })
                });
                entry["uuid7"] = serde_json::json!(m.instance_uuid7);
                entry["avg_ms"] = module_timings
                    .get(m.name.as_str())
                    .copied()
                    .map(|v| serde_json::json!(v))
                    .unwrap_or(serde_json::Value::Null);
                // Position comes from the CONFIG ordering lists, not the
                // connect-time registration in modules.json — an operator stage
                // move rewrites config.json and must be what a UI reports, even
                // for a module that is not currently connected. Only fall back
                // to the recorded position if the module is not in any list.
                entry["position"] = serde_json::json!(
                    module_position_from_config(&config, &m.name)
                        .unwrap_or_else(|| m.position.clone())
                );
                entry["priority"] = serde_json::json!(m.priority);
            }

            // 3. Live sessions — overlay current state on top.
            // Shutdown sessions (disconnected but cleanup not
            // yet finished) are NOT live: they must not appear
            // as connected (that made UIs probe a dead module
            // and restart it).
            for s in sessions.iter().filter(|s| s.shutdown_at.is_none()) {
                let entry = entries.entry(s.module_name.clone()).or_insert_with(|| {
                    serde_json::json!({
                        "name": s.module_name,
                        "version": "",
                        "git_commit": null,
                        "uuid7": null,
                        "position": "unknown",
                        "priority": null,
                        "autostart": null,
                        "avg_ms": null,
                        "connected_at": null,
                        "shutdown_at": null,
                    })
                });
                entry["uuid7"] = serde_json::json!(s.instance_uuid7);
                entry["avg_ms"] = module_timings
                    .get(s.module_name.as_str())
                    .copied()
                    .map(|v| serde_json::json!(v))
                    .unwrap_or(serde_json::Value::Null);
                entry["position"] = serde_json::json!(
                    module_position_from_config(&config, &s.module_name)
                        .unwrap_or_else(|| s.position.clone())
                );
                entry["priority"] = serde_json::json!(s.priority);
                entry["connected_at"] = serde_json::json!(s.connected_at);
                entry["shutdown_at"] = serde_json::json!(s.shutdown_at);
                entry["alive"] = serde_json::json!(!s.unresponsive);
                entry["last_seen"] = serde_json::json!(s.last_activity_ms);
                entry["ping_ms"] = serde_json::json!(s.ping_ms);
                entry["pending_prompt"] =
                    serde_json::json!(pending_prompts.contains(&s.module_name));
            }

            // Transient suppression: a module the operator deleted from the TUI
            // was just DISCOVERED on disk, so without this it would reappear in
            // the list immediately. Drop any entry whose name is in the removed
            // file. The engine clears the name when the module reconnects (and
            // the whole file at startup), so this only hides it until it comes
            // back — it is not a permanent delete.
            let removed = crate::removed_modules::load_removed(
                &crate::removed_modules::removed_modules_path(config_state),
            );
            if !removed.is_empty() {
                entries.retain(|name, _| !removed.contains(name));
            }

            // `module_list` is (and stays) a JSON array for every existing
            // consumer, so the aggregate is carried on each entry rather than
            // wrapped in a new top-level object. The values are identical on
            // every row; the TUI reads them from the first.
            // Self-reported RAM is judged once, against a single instant, and
            // only reports fresher than the TTL are exposed; a stale (or
            // never-heard-from) module gets null. The engine also measures each
            // supervised process group's RSS so a module that never self-reports
            // still shows a figure — the self-report wins, the measurement fills
            // the gap (mirroring the TUI's old local `ps` sample).
            let ram_now_ms = now_ms();
            let fresh_ram = fresh_module_ram_metrics(module_metrics, ram_now_ms);
            let measured_ram = {
                let pids = supervisor.lock().unwrap().pids();
                crate::supervision::sample_process_rss(&pids)
            };
            let (adapter_names, locked_names, control_names): (
                std::collections::HashSet<String>,
                std::collections::HashSet<String>,
                std::collections::HashSet<String>,
            ) = {
                let reg = discovered_registry.lock().unwrap();
                let mut adapters = std::collections::HashSet::new();
                let mut locked = std::collections::HashSet::new();
                let mut controls = std::collections::HashSet::new();
                for (n, m) in reg.iter() {
                    let adapt = m.manifest.is_adapter();
                    let control = m.manifest.capabilities == "control"
                        || m.manifest.kind == "tui"
                        || m.manifest.permissions.iter().any(|p| p == "surface:control");
                    if adapt {
                        adapters.insert(n.clone());
                    }
                    if control {
                        controls.insert(n.clone());
                    }
                    // Not manageable from a profile: control surfaces and
                    // interactive terminal modules are always on / user-run.
                    // Adapters ARE profile-managed (an operator may want to omit
                    // one platform, e.g. disable the bot on Twitch while live).
                    if control || m.manifest.terminal {
                        locked.insert(n.clone());
                    }
                }
                (adapters, locked, controls)
            };
            for (name, entry) in entries.iter_mut() {
                // Rows that only ever came from modules.json / live sessions
                // still carry the TUI's SEMVER + GIT + COLOUR columns, empty.
                apply_module_row_defaults(entry);
                // Built-in control surfaces (cockatiel-tui etc.) are skipped by
                // discovery (`kind: tui`), so classify them via their compat
                // permissions too — otherwise they would fall into [ADAPTERS].
                let builtin_control = crate::builtin_core_permissions(name)
                    .iter()
                    .any(|p| *p == crate::PERM_SURFACE_CONTROL);
                let is_control = control_names.contains(name) || builtin_control;
                entry["is_adapter"] = serde_json::json!(adapter_names.contains(name));
                entry["profile_locked"] =
                    serde_json::json!(locked_names.contains(name) || is_control);
                entry["is_control"] = serde_json::json!(is_control);
                let ram_bytes = fresh_ram
                    .get(name)
                    .copied()
                    .or_else(|| measured_ram.get(name).copied());
                entry["ram_bytes"] = ram_bytes
                    .map(|bytes| serde_json::json!(bytes))
                    .unwrap_or(serde_json::Value::Null);
                entry["modules_configured"] = serde_json::json!(modules_configured);
                entry["modules_live"] = serde_json::json!(modules_live);
                entry["modules_ready"] = serde_json::json!(modules_ready);
                let membership = profiles_cfg.containing(name);
                entry["in_active_profile"] =
                    serde_json::json!(membership.iter().any(|p| p == &active_profile));
                entry["profiles"] = serde_json::json!(membership);
                entry["active_profile"] = serde_json::json!(active_profile);
                entry["profile_styles"] = serde_json::Value::Object(profile_styles.clone());
                apply_module_build_fields(entry, supervisor, name);
            }
            apply_remote_derived_fields(&mut entries, &remote_map);
            let node_registry = crate::node_link::global()
                .map(|hub| hub.registry())
                .unwrap_or_else(|| {
                    crate::node_link::NodeRegistry::load(&node_config_dir(config_state))
                });
            apply_remote_colors(&mut entries, &remote_map, &node_registry);

            // Refresh the in-memory gates from the LIVE manifests so a
            // price/rank/authority edit made in the TUI takes effect without an
            // engine restart. `module_list` is the TUI's 2s control poll, so the
            // staleness window is bounded to that. The lock is dropped before
            // `set_module_gates` (which takes its own lock) — never nested.
            {
                let gates: std::collections::HashMap<String, crate::pipeline::ModuleGate> = {
                    let reg = discovered_registry.lock().unwrap();
                    reg.iter()
                        .map(|(name, m)| {
                            let (price, min_rank, authority) = live_gate(m);
                            (
                                name.clone(),
                                crate::pipeline::ModuleGate {
                                    authority,
                                    min_rank,
                                    price,
                                },
                            )
                        })
                        .collect()
                };
                orchestrator.set_module_gates(gates);
            }

            let mut list: Vec<serde_json::Value> = entries.into_values().collect();
            sort_module_list(&config, &mut list);
            let json = serde_json::to_string(&list).unwrap_or_else(|_| "[]".to_string());
            QueryOutcome::success(json.into_bytes())
        }
        QueryRoute::EngineInfo => {
            let config = get_config(config_state);
            // The PIN is the master key for first connections — only
            // the TUI control surface may read it. Other callers get
            // connection metadata only.
            let pin = if is_control_surface(permissions) {
                serde_json::json!(crate::config::get_pin(config_state))
            } else {
                serde_json::Value::Null
            };
            let json = engine_info_json(
                config.port,
                pin,
                &config.timeline_database_location,
                &config.command_token,
            )
            .to_string();
            QueryOutcome::success(json.into_bytes())
        }
        QueryRoute::PipelineSetPaused => {
            // Hold or release the whole message pipeline. Control surface only
            // (the gate above), and the one operation here that changes engine
            // state rather than reading or writing engine DATA.
            //
            // Paused: the engine keeps ingesting, parsing commands and writing
            // the timeline, but dispatches nothing to any module; messages
            // accumulate as 'queued' and nothing is lost. Resumed: it works
            // through exactly that backlog. Expects JSON: { "paused": true|false }.
            let payload: serde_json::Value =
                serde_json::from_str(sql).unwrap_or(serde_json::json!({}));
            let Some(paused) = payload.get("paused").and_then(|v| v.as_bool()) else {
                return QueryOutcome::denied("pipeline_set_paused requires paused: true or false");
            };
            let blocked = orchestrator.blocked_reason().await;
            if paused {
                if blocked.is_some() {
                    // While blocked the gate is already held; record that the
                    // engine must STAY paused once the block clears.
                    orchestrator.defer_pause().await;
                }
                let changed = if blocked.is_some() {
                    false
                } else {
                    orchestrator.pause().await
                };
                if changed {
                    log_event_broadcast(
                        ui_state,
                        "[pipeline] paused by the control surface — messages are queued but nothing is dispatched",
                    );
                }
                let json = serde_json::json!({
                    "paused": true,
                    "changed": changed,
                    "held_messages": orchestrator.held_count().await,
                    "blocked_reason": blocked.map(|r| r.as_str()),
                    "resume_when_unblocked": orchestrator.will_resume_on_unblock().await,
                })
                .to_string();
                QueryOutcome::success(json.into_bytes())
            } else if let Some(reason) = blocked {
                // A resume request while blocked does NOT open the gate (the
                // dependency is still missing); it records the intent so the
                // engine resumes itself the moment the block clears.
                orchestrator.defer_resume().await;
                log_event_broadcast(
                    ui_state,
                    format!(
                        "[pipeline] resume deferred — engine is BLOCKED ({}); will resume when it clears",
                        reason.as_str()
                    ),
                );
                let json = serde_json::json!({
                    "paused": true,
                    "changed": false,
                    "blocked_reason": reason.as_str(),
                    "resume_when_unblocked": true,
                })
                .to_string();
                QueryOutcome::success(json.into_bytes())
            } else {
                let outcome = orchestrator.resume().await;
                if outcome.was_paused {
                    log_event_broadcast(
                        ui_state,
                        format!(
                            "[pipeline] resumed by the control surface — releasing {} held message(s)",
                            outcome.resumed_messages
                        ),
                    );
                }
                for error in &outcome.errors {
                    log_event_broadcast(ui_state, format!("[pipeline] resume: {}", error));
                }
                let json = serde_json::json!({
                    "paused": false,
                    "changed": outcome.was_paused,
                    "resumed_messages": outcome.resumed_messages,
                    "errors": outcome.errors,
                    "blocked_reason": serde_json::Value::Null,
                    "resume_when_unblocked": false,
                })
                .to_string();
                QueryOutcome::success(json.into_bytes())
            }
        }
        QueryRoute::EngineShutdown => {
            engine_shutdown(config_state, shutdown, ui_state, module_name)
        }
        QueryRoute::TestRun => {
            // Compliance test runner — TUI-only gate, mirrors userdb.
            let engine_pin = crate::config::get_pin(config_state);
            run_test_suite(sql, ui_state, engine_pin).await.into()
        }
        QueryRoute::TestProbe => {
            // Per-module probe: the engine sends a payload of the
            // requested type to one module's connection and
            // measures the round-trip. TUI/test-runner gated.
            match handle_test_probe(sql, orchestrator, auth_store, ui_state).await {
                Ok(json) => QueryOutcome::success(json.into_bytes()),
                Err(e) => QueryOutcome::denied(e),
            }
        }
        QueryRoute::AuditList => {
            // List held-for-audit messages. TUI-only.
            let payload: serde_json::Value =
                serde_json::from_str(sql).unwrap_or(serde_json::json!({}));
            let limit = payload.get("limit").and_then(|v| v.as_i64()).unwrap_or(100) as i32;
            let offset = payload.get("offset").and_then(|v| v.as_i64()).unwrap_or(0) as i32;
            match db.list_audit(limit, offset).await {
                Ok(items) => {
                    let json = serde_json::to_string(&items).unwrap_or_else(|_| "[]".to_string());
                    QueryOutcome::success(json.into_bytes())
                }
                Err(e) => QueryOutcome::denied(format!("audit_list failed: {}", e)),
            }
        }
        QueryRoute::AuditApprove | QueryRoute::AuditReject => {
            // Approve (resubmit as normal) or reject an audited message. TUI-only.
            let payload: serde_json::Value =
                serde_json::from_str(sql).unwrap_or(serde_json::json!({}));
            let uuid7 = payload.get("uuid7").and_then(|v| v.as_str()).unwrap_or("");
            if uuid7.is_empty() {
                QueryOutcome::denied("audit action requires uuid7")
            } else {
                let approve = route == QueryRoute::AuditApprove;
                // A held block appeal has extra side effects: approval clears
                // the user's block and either decision is relayed to the block
                // module so its appeal record matches the TUI.
                let reason = db
                    .get_audit_entry(uuid7.as_bytes())
                    .await
                    .ok()
                    .flatten()
                    .and_then(|e| e.get("reason").and_then(|v| v.as_str()).map(str::to_string))
                    .unwrap_or_default();
                resolve_block_appeal(
                    db,
                    user_db_client,
                    &orchestrator.module_senders,
                    discovered_registry,
                    ui_state,
                    uuid7,
                    &reason,
                    approve,
                )
                .await;
                match db.release_audit(uuid7.as_bytes(), approve).await {
                    Ok(_) => {
                        let json =
                            serde_json::json!({ "uuid7": uuid7, "released": approve }).to_string();
                        QueryOutcome::success(json.into_bytes())
                    }
                    Err(e) => QueryOutcome::denied(format!("audit action failed: {}", e)),
                }
            }
        }
        QueryRoute::ModFamily => {
            // Mod commands from adapters: resolve the target user
            // by platform + handle, then apply the action. The
            // actor (human trigger) is verified first.
            mod_virtual_query(
                user_db_client,
                db,
                orchestrator,
                ui_state,
                discovered_registry,
                query_id,
                sql,
                module_name,
                permissions,
            )
            .await
            .into()
        }
        QueryRoute::ChatMerit | QueryRoute::ChatDemerit => {
            // Chat-command ratings (merit/demerit modules):
            // ANY verified user may rate another user (no mod
            // status required). The 24h demerit cooldown is
            // enforced in the user-db rating_history.
            chat_rating_virtual_query(
                db,
                user_db_client,
                query_id,
                sql,
                ui_state,
                module_name,
                permissions,
            )
            .await
            .into()
        }
        QueryRoute::ChatVerifyIdentity => {
            // Identity bootstrap / write-through — term-chat only.
            chat_verify_identity_virtual_query(
                user_db_client,
                sql,
                ui_state,
                module_name,
                permissions,
            )
            .await
            .into()
        }
        QueryRoute::ChatSetSponsor => {
            // Platform-verified sponsor status only (Discord boosts, etc.).
            // Handler-gated on the narrow `sponsor:write` permission; it can
            // never grant mod/admin/owner.
            chat_set_sponsor_virtual_query(
                user_db_client,
                sql,
                ui_state,
                module_name,
                permissions,
            )
            .await
            .into()
        }
        QueryRoute::ChatReply => {
            // Engine-originated platform reply on behalf of a module. The engine
            // (not the module) authors the message, so there is no actor gate —
            // the query gate above restricts WHICH module may ask. Payload:
            // { "platform": "twitch", "channel_id": "...", "message": "..." }.
            let payload: serde_json::Value =
                serde_json::from_str(sql).unwrap_or(serde_json::json!({}));
            let platform = payload
                .get("platform")
                .and_then(|v| v.as_str())
                .unwrap_or("");
            let channel_id = payload
                .get("channel_id")
                .and_then(|v| v.as_str())
                .unwrap_or("");
            let message = payload
                .get("message")
                .and_then(|v| v.as_str())
                .unwrap_or("");
            if platform.is_empty() || message.is_empty() {
                QueryOutcome::denied("chat_reply requires platform and message")
            } else {
                crate::engine_reply_to_platform(
                    orchestrator,
                    ui_state,
                    discovered_registry,
                    platform,
                    channel_id,
                    message,
                )
                .await;
                QueryOutcome::success(serde_json::json!({ "sent": true }).to_string().into_bytes())
            }
        }
        QueryRoute::UserdbAdjustScore => {
            // Real arbitrary score delta for the score-messages
            // module (no ±1 clamp, no user-db rating cooldown).
            // The TUI control surface may also call it.
            userdb_adjust_score_virtual_query(
                db,
                user_db_client,
                stream_tracker,
                sql,
                ui_state,
                module_name,
            )
            .await
            .into()
        }
        QueryRoute::PredictionGetScore => {
            // Read a user's current score BEFORE the predictions module
            // places a bet. uuid-only: the brain passes the actor's
            // `chat.user_uuid7` directly — no platform+handle resolution.
            prediction_get_score_virtual_query(user_db_client, sql)
                .await
                .into()
        }
        QueryRoute::ChannelViewers => {
            // Read the engine's in-memory per-channel viewer/member counts.
            // Public stream data, so no caller gate — any authenticated module
            // may read it on demand.
            channel_viewers_virtual_query(ctx.channel_stats, sql).into()
        }
        QueryRoute::StreamLive => {
            // Whether ANY channel is live right now, plus which, plus the manual
            // override. Public stream data, ungated, so the TUI / modules can
            // render liveness.
            //
            // Lock `channel_stats` exactly once: `any_stream_live` also locks it,
            // so calling it while the guard here is still alive would deadlock.
            let override_val = *ctx.stream_override.lock().unwrap();
            let (live, live_platforms) = {
                let stats = ctx.channel_stats.lock().unwrap();
                let mut v: Vec<String> = stats
                    .values()
                    .filter(|e| e.is_live)
                    .map(|e| e.platform.clone())
                    .collect();
                v.sort();
                v.dedup();
                let live = override_val.unwrap_or(!v.is_empty());
                (live, v)
            };
            QueryOutcome::success(
                serde_json::json!({
                    "live": live,
                    "manual_override": override_val,
                    "platforms": live_platforms,
                })
                .to_string()
                .into_bytes(),
            )
        }
        QueryRoute::StreamSetLive => {
            // Manually force (true/false) or clear (null) the stream liveness
            // override, so an operator can test live-only automation without an
            // actual stream.
            let value: serde_json::Value = match serde_json::from_str(sql) {
                Ok(v) => v,
                Err(_) => return QueryOutcome::denied("stream_set_live requires valid JSON"),
            };
            let Some(live) = value.get("live") else {
                return QueryOutcome::denied("stream_set_live requires {\"live\": true|false|null}");
            };
            let new_override: Option<bool> = if live.is_null() {
                None
            } else {
                match live.as_bool() {
                    Some(b) => Some(b),
                    None => {
                        return QueryOutcome::denied("stream_set_live: \"live\" must be a boolean");
                    }
                }
            };
            *ctx.stream_override.lock().unwrap() = new_override;
            QueryOutcome::success(
                serde_json::json!({ "manual_override": new_override }).to_string().into_bytes(),
            )
        }
        QueryRoute::StreamLeaderboardReport => {
            // The `stream-leaderboard` module pushes its current ranking here.
            // The engine only caches the last report and echoes it back to the
            // TUI; it never computes the ranking itself.
            leaderboard_report(ctx.leaderboard, sql)
        }
        QueryRoute::StreamLeaderboard => {
            // Serve the last report to the control surface, or an empty
            // leaderboard before the module has reported.
            leaderboard_read(ctx.leaderboard)
        }
        QueryRoute::StreamControl => {
            // The TUI sets the desired title / scheduled start / thumbnail.
            stream_control_write(ctx.stream_schedule, sql)
        }
        QueryRoute::StreamSchedule => {
            // Any module may read the desired control (the adapters poll it).
            stream_schedule_read(ctx.stream_schedule)
        }
        QueryRoute::StreamControlStatus => {
            // A platform adapter reports the result of applying a revision.
            stream_control_status_write(ctx.stream_schedule, sql)
        }
        QueryRoute::PlatformPollCommand => {
            platform_poll_command_write(ctx.platform_polls, sql)
        }
        QueryRoute::PlatformPollControl => platform_poll_control_read(ctx.platform_polls),
        QueryRoute::PlatformPollReport => {
            platform_poll_report_write(ctx.platform_polls, sql)
        }
        QueryRoute::PlatformPollStatus => {
            platform_poll_status_read(ctx.platform_polls, sql)
        }
        QueryRoute::NodeList => node_list_query(ctx),
        QueryRoute::NodeConnect => node_connect_query(ctx, sql).await,
        QueryRoute::NodeAddModules => node_add_modules_query(ctx, sql),
        QueryRoute::NodeApprove => {
            node_approve_query(ctx, sql)
        }
        QueryRoute::NodeDeny => node_deny_query(ctx, sql),
        QueryRoute::NodePlace => node_place_query(ctx, sql),
        QueryRoute::NodeUnplace => node_unplace_query(ctx, sql),
        QueryRoute::NodeSetListen => node_set_listen_query(ctx, sql),
        QueryRoute::NodeRemove => node_remove_query(ctx, sql),
        QueryRoute::ModuleStart => {
            // The control surface asks the engine to launch a module child.
            module_lifecycle(supervisor, config_state, discovered_registry, ui_state, ModuleAction::Start, sql)
        }
        QueryRoute::ModuleStop => {
            module_lifecycle(supervisor, config_state, discovered_registry, ui_state, ModuleAction::Stop, sql)
        }
        QueryRoute::ModuleRestart => {
            module_lifecycle(
                supervisor,
                config_state,
                discovered_registry,
                ui_state,
                ModuleAction::Restart,
                sql,
            )
        }
        QueryRoute::ModuleDelete => {
            module_delete(supervisor, config_state, module_registry, discovered_registry, ui_state, sql)
        }
        QueryRoute::ModuleSetAutostart => {
            module_set_autostart(discovered_registry, ui_state, sql)
        }
        QueryRoute::ModuleUpdateManifest => {
            module_update_manifest(discovered_registry, ui_state, sql)
        }
        QueryRoute::ModuleClearConfig => {
            module_clear_config(discovered_registry, ui_state, sql)
        }
        QueryRoute::ModuleDuplicate => module_duplicate(
            supervisor,
            config_state,
            module_registry,
            discovered_registry,
            ui_state,
            sql,
        ),
        QueryRoute::ProfileList => {
            let any_live = any_stream_live(ctx.channel_stats, ctx.stream_override);
            crate::profiles::profile_list(config_state, any_live)
        }
        QueryRoute::ProfileCreate => crate::profiles::profile_create(config_state, sql),
        QueryRoute::ProfileDelete => crate::profiles::profile_delete(config_state, sql),
        QueryRoute::ProfileRename => crate::profiles::profile_rename(config_state, sql),
        QueryRoute::ProfileSetModules => {
            crate::profiles::profile_set_modules(
                config_state,
                discovered_registry,
                module_registry,
                auth_store,
                sql,
            )
        }
        QueryRoute::ProfileSetActive => crate::profiles::profile_set_active(config_state, sql),
        QueryRoute::ProfileSetStyle => crate::profiles::profile_set_style(config_state, sql),
        QueryRoute::ConfigTargets => {
            let st = config_state.lock().unwrap();
            let reg = discovered_registry.lock().unwrap();
            let v = crate::config_io::targets(&st, &reg);
            QueryOutcome {
                success: true,
                result_blob: v.to_string().into_bytes(),
                error: String::new(),
            }
        }
        QueryRoute::ConfigRead => {
            let payload: serde_json::Value = serde_json::from_str(sql).unwrap_or_default();
            let target = payload.get("target").and_then(|v| v.as_str()).unwrap_or("");
            let source = payload.get("source").and_then(|v| v.as_str()).unwrap_or("json");
            let st = config_state.lock().unwrap();
            let reg = discovered_registry.lock().unwrap();
            match crate::config_io::read(&st, &reg, target, source) {
                Ok(v) => QueryOutcome {
                    success: true,
                    result_blob: v.to_string().into_bytes(),
                    error: String::new(),
                },
                Err(e) => QueryOutcome {
                    success: false,
                    result_blob: Vec::new(),
                    error: e,
                },
            }
        }
        QueryRoute::ConfigWrite => {
            let payload: serde_json::Value = match serde_json::from_str(sql) {
                Ok(v) => v,
                Err(_) => {
                    return QueryOutcome {
                        success: false,
                        result_blob: Vec::new(),
                        error: "config_write requires JSON".to_string(),
                    }
                }
            };
            let target = payload.get("target").and_then(|v| v.as_str()).unwrap_or("");
            let source = payload.get("source").and_then(|v| v.as_str()).unwrap_or("json");
            let st = config_state.lock().unwrap();
            let reg = discovered_registry.lock().unwrap();
            match crate::config_io::write(&st, &reg, target, source, &payload) {
                Ok(()) => QueryOutcome {
                    success: true,
                    result_blob: b"{\"ok\":true}".to_vec(),
                    error: String::new(),
                },
                Err(e) => QueryOutcome {
                    success: false,
                    result_blob: Vec::new(),
                    error: e,
                },
            }
        }
        QueryRoute::ConfigSyncConflicts => {
            let v = serde_json::json!({ "conflicts": ctx.config_sync.list_pending() });
            QueryOutcome::success(v.to_string().into_bytes())
        }
        QueryRoute::ConfigSyncResolve => {
            let payload: serde_json::Value = match serde_json::from_str(sql) {
                Ok(v) => v,
                Err(_) => return QueryOutcome::denied("config_sync_resolve requires JSON"),
            };
            let module_name = payload
                .get("module_name")
                .and_then(|v| v.as_str())
                .map(str::trim)
                .filter(|s| !s.is_empty());
            let Some(module_name) = module_name else {
                return QueryOutcome::denied("config_sync_resolve requires module_name");
            };
            let keep = payload
                .get("keep")
                .and_then(|v| v.as_str())
                .map(str::trim)
                .unwrap_or("");
            let keep_module = match keep {
                "engine" => false,
                "module" => true,
                _ => {
                    return QueryOutcome::denied(
                        "config_sync_resolve requires keep: \"engine\" or \"module\"",
                    );
                }
            };
            let request_id = payload.get("request_id").and_then(|v| v.as_str());
            match ctx
                .config_sync
                .resolve_by_query(ctx.config_state, module_name, request_id, keep_module)
                .await
            {
                Ok(Some((target_module, ack))) => {
                    let sender = {
                        let senders = orchestrator.module_senders.lock().await;
                        senders.get(&target_module).cloned()
                    };
                    if let Some(sender) = sender {
                        let session = auth_store
                            .values()
                            .into_iter()
                            .find(|s| s.module_name == target_module && s.shutdown_at.is_none());
                        let (auth_token, instance_uuid7) = session
                            .map(|s| (s.auth_token, s.instance_uuid7))
                            .unwrap_or_default();
                        let reply = ContainerForModule {
                            version: 3,
                            auth_token,
                            module_instance_uuid7: instance_uuid7,
                            payload: Some(Payload::ModuleConfigSyncAck(ack.clone())),
                        };
                        let _ = tokio::time::timeout(
                            std::time::Duration::from_millis(1000),
                            sender.send(reply),
                        )
                        .await;
                    }
                    let v = serde_json::json!({
                        "resolved": true,
                        "module_name": target_module,
                        "settings_key": ack.settings_key,
                        "settings_sha256": ack.settings_sha256,
                        "conflict_keys": ack.conflict_keys,
                    });
                    QueryOutcome::success(v.to_string().into_bytes())
                }
                Ok(None) => {
                    let v = serde_json::json!({
                        "resolved": false,
                        "error": "no pending conflict for that module/request",
                    });
                    QueryOutcome::success(v.to_string().into_bytes())
                }
                Err(e) => QueryOutcome::denied(e),
            }
        }
        QueryRoute::ModuleStateGet => {
            let payload: serde_json::Value =
                serde_json::from_str(sql).unwrap_or(serde_json::Value::Null);
            let module_name = payload
                .get("module_name")
                .and_then(|v| v.as_str())
                .map(str::trim)
                .filter(|s| !s.is_empty());
            let Some(module_name) = module_name else {
                return QueryOutcome::denied("module_state_get requires module_name");
            };
            let file_key = payload
                .get("file_key")
                .and_then(|v| v.as_str())
                .map(str::trim)
                .filter(|s| !s.is_empty());
            match ctx
                .config_sync
                .state_get(ctx.config_state, module_name, file_key)
                .await
            {
                Ok(v) => QueryOutcome::success(v.to_string().into_bytes()),
                Err(e) => QueryOutcome::denied(e),
            }
        }
        QueryRoute::UserdbBlock => {
            // Global block / unblock. Any authenticated module reaches the
            // handler; `userdb_virtual_query` → `resolve_block_actor_and_target`
            // verifies the payload's actor holds a mod/admin/owner role.
            userdb_virtual_query(
                user_db_client,
                orchestrator,
                discovered_registry,
                query_id,
                sql,
                ui_state,
                module_name,
                *peer_loopback,
            )
            .await
            .into()
        }
        QueryRoute::UserdbMeta => {
            // Read-only presentation metadata for web-chat. Same client the
            // sibling userdb handler uses; only uuid7 + display fields leave.
            userdb_meta_virtual_query(user_db_client, sql).await.into()
        }
        QueryRoute::UserdbProfile => {
            userdb_profile_virtual_query(user_db_client, sql).await.into()
        }
        QueryRoute::UserdbSetColor => {
            userdb_set_color_virtual_query(user_db_client, sql).await.into()
        }
        QueryRoute::UserdbLinkChannels => {
            userdb_link_channels_virtual_query(user_db_client, sql).await.into()
        }
        QueryRoute::UserdbGetAchievementState => {
            userdb_get_achievement_state_virtual_query(user_db_client, sql)
                .await
                .into()
        }
        QueryRoute::UserdbGrantRewards => {
            userdb_grant_rewards_virtual_query(user_db_client, sql)
                .await
                .into()
        }
        QueryRoute::UserdbSetEquipped => {
            userdb_set_equipped_virtual_query(user_db_client, sql)
                .await
                .into()
        }
        QueryRoute::UserdbAchievementCandidates => {
            userdb_achievement_candidates_virtual_query(user_db_client, sql)
                .await
                .into()
        }
        QueryRoute::UserdbGetUserConfig => {
            userdb_get_user_config_virtual_query(user_db_client, sql)
                .await
                .into()
        }
        QueryRoute::UserdbUpdateUserConfig => {
            userdb_update_user_config_virtual_query(user_db_client, sql)
                .await
                .into()
        }
        QueryRoute::ModuleBansReport => {
            // A chat module's current bans. Replace that module's slice of the
            // aggregate cache; an empty report clears it. A malformed blob is a
            // request error, never a panic.
            match parse_module_bans_report(sql) {
                Ok(keys) => {
                    orchestrator.replace_module_bans(module_name, keys);
                    QueryOutcome::success(Vec::new())
                }
                Err(e) => QueryOutcome::denied(e),
            }
        }
        QueryRoute::ModuleMetricsReport => {
            // A module's self-reported RAM. The report is keyed by the CALLING
            // module, so a caller cannot claim another module's footprint by
            // putting a name in the payload. Malformed, zero, or absurd values
            // are refused outright rather than poisoning the shared map.
            let outcome = apply_module_metrics_report(module_metrics, module_name, sql);
            // Also record the sample(s) in the stats DB: `rss_bytes` as "ram",
            // plus any extra named `metrics` the module reports (cpu/gpu/disk/…).
            if outcome.success {
                if let Ok(v) = serde_json::from_str::<serde_json::Value>(sql) {
                    if let Some(rss) = v.get("rss_bytes").and_then(|x| x.as_f64()) {
                        let _ = stats_db.ingest(module_name, "ram", rss as f32).await;
                    }
                    if let Some(map) = v.get("metrics").and_then(|x| x.as_object()) {
                        for (metric, value) in map {
                            if let Some(num) = value.as_f64() {
                                let _ = stats_db.ingest(module_name, metric, num as f32).await;
                            }
                        }
                    }
                }
            }
            outcome
        }
        QueryRoute::UserdbFamily => {
            // User database is engine-internal — only the TUI
            // control surface may access it. Modules are denied.
            userdb_virtual_query(
                user_db_client,
                orchestrator,
                discovered_registry,
                query_id,
                sql,
                ui_state,
                module_name,
                *peer_loopback,
            )
            .await
            .into()
        }
        QueryRoute::SetCredentials => {
            // Writing credentials to another module's `.env` /
            // `config.json` is a control-surface operation — only
            // the TUI may do it. Otherwise any authenticated module
            // could rewrite any other module's secrets.
            // Expects JSON: { "module_name": "...", "values": { "key": "value", ... } }
            //
            // NOTE: the `module_name` bound below SHADOWS the caller's name for
            // the rest of this branch — the log line and the "Unknown module"
            // error name the TARGET module, not the caller. Preserved as-is.
            let mut result = QueryOutcome::denied("Failed to parse set_credentials payload");
            if let Ok(payload) = serde_json::from_str::<serde_json::Value>(sql) {
                let module_name = payload
                    .get("module_name")
                    .and_then(|v| v.as_str())
                    .unwrap_or("");
                let values: HashMap<String, String> = payload
                    .get("values")
                    .and_then(|v| v.as_object())
                    .map(|obj| {
                        obj.iter()
                            .filter_map(|(k, v)| v.as_str().map(|s| (k.clone(), s.to_string())))
                            .collect()
                    })
                    .unwrap_or_default();

                let found = discovered_registry
                    .lock()
                    .unwrap()
                    .get(module_name)
                    .cloned();
                match found {
                    Some(module) => {
                        let fields = module.manifest.credentials.clone();
                        match validate_credential_fields(&fields, &values) {
                            Ok(()) => {
                                match save_module_credentials(&module, &fields, &values) {
                                    Ok(()) => {
                                        log_event_broadcast(
                                            ui_state,
                                            format!(
                                                "[{}] Credentials updated for '{}'",
                                                module_name, module_name
                                            ),
                                        );
                                        // The TUI supervisor owns process lifecycle — it restarts the
                                        // module after this query so the new config is picked up.
                                        result = QueryOutcome::success(serde_json::json!({"success": true, "message": format!("Credentials saved for '{}'", module_name)}).to_string().into_bytes());
                                    }
                                    Err(e) => result = QueryOutcome::denied(e),
                                }
                            }
                            Err(e) => result = QueryOutcome::denied(e),
                        }
                    }
                    None => {
                        result = QueryOutcome::denied(format!("Unknown module: {}", module_name))
                    }
                }
            }
            result
        }
        QueryRoute::TestArchive => {
            // Compliance-test archival — test-runner only. The
            // engine inserts archival rows via its own method
            // (insert_archival_event) rather than allowing raw
            // INSERTs through the SQL fallback.
            let payload: serde_json::Value =
                serde_json::from_str(sql).unwrap_or(serde_json::json!({}));
            let batch_uuid = payload
                .get("batch_uuid")
                .and_then(|v| v.as_str())
                .unwrap_or("test");
            let mut inserted = 0u32;
            let mut error = String::new();
            if let Some(entries) = payload.get("entries").and_then(|v| v.as_array()) {
                for e in entries {
                    let json = e.get("json").and_then(|v| v.as_str()).unwrap_or("");
                    if json.is_empty() {
                        continue;
                    }
                    match db
                        .insert_archival_event(
                            "test",
                            "test_archive",
                            json,
                            &format!("test-runner|{}", batch_uuid),
                        )
                        .await
                    {
                        Ok(()) => inserted += 1,
                        Err(e) => {
                            error = format!("{}", e);
                            break;
                        }
                    }
                }
            }
            if error.is_empty() {
                let out = serde_json::json!({ "inserted": inserted }).to_string();
                QueryOutcome::success(out.into_bytes())
            } else {
                QueryOutcome::denied(format!(
                    "test_archive failed after {} inserts: {}",
                    inserted, error
                ))
            }
        }
        QueryRoute::DbInfo => {
            let cfg = get_config(config_state);
            let now = now_ms();
            let _ = now;
            let size_of = |p: &std::path::Path| std::fs::metadata(p).map(|m| m.len()).unwrap_or(0);
            let tl = std::path::PathBuf::from(&cfg.timeline_database_location);
            let arch = std::path::PathBuf::from(&cfg.timeline_archive_location);
            let st = std::path::PathBuf::from(&cfg.stats_database_location);
            let stats_info = stats_db.info().await.unwrap_or(serde_json::Value::Null);
            let v = serde_json::json!({
                "targets": [
                    {"id": "timeline", "label": "timeline (scratch)", "path": tl.display().to_string(), "exists": tl.exists(), "size_bytes": size_of(&tl)},
                    {"id": "archive", "label": "timeline archive", "path": arch.display().to_string(), "exists": arch.exists(), "size_bytes": size_of(&arch)},
                    {"id": "stats", "label": "stats.db", "path": st.display().to_string(), "exists": st.exists(), "size_bytes": size_of(&st), "info": stats_info},
                ]
            });
            QueryOutcome { success: true, result_blob: v.to_string().into_bytes(), error: String::new() }
        }
        QueryRoute::DbCleanupPreview | QueryRoute::DbCleanup => {
            let payload: serde_json::Value = match serde_json::from_str(sql) {
                Ok(v) => v,
                Err(_) => {
                    return QueryOutcome { success: false, result_blob: Vec::new(), error: "cleanup requires JSON".to_string() };
                }
            };
            let target = payload.get("target").and_then(|v| v.as_str()).unwrap_or("");
            let days = payload.get("older_than_days").and_then(|v| v.as_i64()).unwrap_or(0).max(0);
            let cutoff = now_ms().saturating_sub(days * 86_400_000);
            if target != "stats" {
                return QueryOutcome { success: false, result_blob: Vec::new(), error: format!("cleanup not supported for target: {target}") };
            }
            if route == QueryRoute::DbCleanupPreview {
                match stats_db.count_older(cutoff).await {
                    Ok(n) => QueryOutcome { success: true, result_blob: serde_json::json!({"target": target, "older_than_days": days, "count": n}).to_string().into_bytes(), error: String::new() },
                    Err(e) => QueryOutcome { success: false, result_blob: Vec::new(), error: e },
                }
            } else {
                match stats_db.delete_older(cutoff).await {
                    Ok(()) => QueryOutcome { success: true, result_blob: serde_json::json!({"target": target, "ok": true}).to_string().into_bytes(), error: String::new() },
                    Err(e) => QueryOutcome { success: false, result_blob: Vec::new(), error: e },
                }
            }
        }
        QueryRoute::StatsChart => {
            let payload: serde_json::Value = serde_json::from_str(sql).unwrap_or_default();
            let metric = payload.get("metric").and_then(|v| v.as_str()).unwrap_or("");
            if metric.is_empty() {
                return QueryOutcome {
                    success: false,
                    result_blob: Vec::new(),
                    error: "stats_chart requires a metric".to_string(),
                };
            }
            let source = payload.get("source").and_then(|v| v.as_str());
            let window_secs = payload.get("window_secs").and_then(|v| v.as_u64()).unwrap_or(3600) as u32;
            let buckets = payload.get("buckets").and_then(|v| v.as_u64()).unwrap_or(60) as u32;
            match stats_db.chart(metric, source, window_secs, buckets).await {
                Ok(v) => QueryOutcome {
                    success: true,
                    result_blob: v.to_string().into_bytes(),
                    error: String::new(),
                },
                Err(e) => QueryOutcome {
                    success: false,
                    result_blob: Vec::new(),
                    error: e,
                },
            }
        }
        QueryRoute::StatsMetrics => match stats_db.metrics().await {
            Ok(v) => QueryOutcome {
                success: true,
                result_blob: v.to_string().into_bytes(),
                error: String::new(),
            },
            Err(e) => QueryOutcome {
                success: false,
                result_blob: Vec::new(),
                error: e,
            },
        },
        QueryRoute::Stats => {
            // One-shot timeline aggregates for the control surface (the TUI
            // used to fire six raw-SQL stats queries every poll). Computed
            // engine-internally — a module can never reach this SQL.
            //
            // The chart window is chosen by the caller via the JSON payload in
            // the payload's `sql` field (`window_secs`, `columns`); see
            // [`parse_stats_chart_params`].
            let params = parse_stats_chart_params(sql);
            let now_ms = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_millis() as i64)
                .unwrap_or(0);

            let min_persisted_at_ms = if params.window_secs == 0 {
                db.fanout_min(
                    "SELECT MIN(persisted_at) AS m FROM timeline_events WHERE persisted_at IS NOT NULL AND pipeline_status != 'audit'",
                )
                .await
                .ok()
                .flatten()
            } else {
                None
            };
            let range = chart_range(
                now_ms,
                params.window_secs,
                params.columns,
                min_persisted_at_ms,
            );

            // The aggregate counts (total_messages, total_users, …) are the
            // expensive part: they are full-table scans that only change as
            // messages reach a terminal state, yet the TUI polls them every 2s.
            // Cache them for a short window so a long stream doesn't re-scan the
            // whole (growing) timeline on every poll. Each count fans out across
            // the scratch and the archive (rotation partitions the timeline).
            let aggregates = {
                let cached = ui_state
                    .lock()
                    .unwrap()
                    .stats_cache
                    .clone()
                    .filter(|(ts, _)| now_ms - ts < STATS_AGGREGATE_CACHE_TTL_MS);
                if let Some((_, val)) = cached {
                    val
                } else {
                    let mut agg = serde_json::Map::new();
                    if let Ok(n) = db
                        .fanout_sum(
                            "SELECT COUNT(*) AS n FROM timeline_events WHERE pipeline_status != 'audit'",
                        )
                        .await
                    {
                        agg.insert("total_messages".into(), serde_json::json!(n));
                    }
                    if let Ok(n) = db.fanout_distinct_users().await {
                        agg.insert("total_users".into(), serde_json::json!(n));
                    }
                    if let Ok(n) = db
                        .fanout_sum(
                            "SELECT COUNT(*) AS n FROM timeline_events WHERE command != '' AND command IS NOT NULL AND pipeline_status != 'audit'",
                        )
                        .await
                    {
                        agg.insert("total_commands".into(), serde_json::json!(n));
                    }
                    if let Ok(rows) = db
                        .fanout_group_counts(
                            "SELECT platform, COUNT(*) AS n FROM timeline_events WHERE pipeline_status != 'audit' GROUP BY platform",
                            "platform",
                        )
                        .await
                    {
                        agg.insert(
                            "platform_counts".into(),
                            serde_json::Value::Array(
                                rows.into_iter()
                                    .map(|(platform, n)| serde_json::json!({"platform": platform, "n": n}))
                                    .collect(),
                            ),
                        );
                    }
                    if let Ok(rows) = db
                        .fanout_group_counts(&platform_errors_sql(), "platform")
                        .await
                    {
                        agg.insert(
                            "platform_errors".into(),
                            serde_json::Value::Array(
                                rows.into_iter()
                                    .map(|(platform, n)| serde_json::json!({"platform": platform, "n": n}))
                                    .collect(),
                            ),
                        );
                    }
                    if let Ok(rows) = db
                        .fanout_group_counts(&audit_rejections_sql(), "platform")
                        .await
                    {
                        agg.insert(
                            "audit_rejections".into(),
                            serde_json::Value::Array(
                                rows.into_iter()
                                    .map(|(platform, n)| serde_json::json!({"platform": platform, "n": n}))
                                    .collect(),
                            ),
                        );
                    }
                    let val = serde_json::Value::Object(agg);
                    ui_state.lock().unwrap().stats_cache = Some((now_ms, val.clone()));
                    val
                }
            };

            let mut out = match aggregates {
                serde_json::Value::Object(map) => map,
                _ => serde_json::Map::new(),
            };

            let chart_sql = format!(
                "SELECT (persisted_at / {bucket}) * {bucket} AS bucket, platform, COUNT(*) AS n FROM timeline_events WHERE persisted_at >= {start} AND persisted_at <= {end} AND pipeline_status != 'audit' GROUP BY bucket, platform ORDER BY bucket ASC",
                bucket = range.bucket_ms,
                start = range.start_ms,
                end = range.end_ms,
            );
            if let Ok(v) = db.fanout_chart(&chart_sql).await {
                out.insert("chart_data".into(), serde_json::Value::Array(v));
            }
            out.insert("chart_start_ms".into(), serde_json::json!(range.start_ms));
            out.insert("chart_end_ms".into(), serde_json::json!(range.end_ms));
            out.insert("chart_bucket_ms".into(), serde_json::json!(range.bucket_ms));

            QueryOutcome::success(serde_json::to_string(&out).unwrap_or_default().into_bytes())
        }
        QueryRoute::UserActivity => user_activity_virtual_query(db, user_db_client, sql).await.into(),
        QueryRoute::TimelineList => timeline_list_virtual_query(db, sql).await.into(),
        QueryRoute::TimelineCleanup => timeline_cleanup_virtual_query(db, sql).await.into(),
        QueryRoute::TimelineDeleteAudit => timeline_delete_audit_virtual_query(db, sql).await.into(),
        // There is no raw-SQL escape hatch: a query the engine does not name is
        // denied outright (this route is unreachable past the caller_gate, which
        // denies Unsupported, but it exists so the match is exhaustive).
        QueryRoute::Unsupported => QueryOutcome::denied("query denied: no such operation"),
    }
}

/// Genuine failures only: a failed row whose `error_message` is NOT the
/// moderator-rejection marker. `IS NULL` is included so pre-consolidation /
/// stranded failures with no reason still count as platform errors.
pub(crate) fn platform_errors_sql() -> String {
    format!(
        "SELECT platform, COUNT(*) AS n FROM timeline_events WHERE pipeline_status = 'failed' AND (error_message IS NULL OR error_message != '{}') GROUP BY platform",
        crate::database::AUDIT_REJECTED_ERROR
    )
}

/// Moderator-rejected audit holds (tracked separately so they stay visible
/// without inflating platform errors).
pub(crate) fn audit_rejections_sql() -> String {
    format!(
        "SELECT platform, COUNT(*) AS n FROM timeline_events WHERE pipeline_status = 'failed' AND error_message = '{}' GROUP BY platform",
        crate::database::AUDIT_REJECTED_ERROR
    )
}

/// The timeline SQL predicate for the "logs" cleanup class: module
/// connect/disconnect/log lifecycle noise. Kept literal and fixed — never built
/// from caller input.
const LOGS_PREDICATE: &str = "(event_type = 5 AND command = 'module_lifecycle' AND (flags LIKE '%\"kind\":\"module_log\"%' OR flags LIKE '%\"kind\":\"module_connect\"%' OR flags LIKE '%\"kind\":\"module_disconnect\"%'))";

/// The timeline SQL predicate for the "errors" cleanup class: module
/// error/reject rows, rejected messages, and failed pipeline rows.
const ERRORS_PREDICATE: &str = "(event_type = 5 AND command = 'module_lifecycle' AND (flags LIKE '%\"kind\":\"module_error\"%' OR flags LIKE '%\"kind\":\"module_reject\"%')) OR pipeline_status = 'failed' OR (event_type = 5 AND command = 'chat_rejected')";

/// One user's activity over a window, as `{series, bans, timeouts}` JSON.
/// Control surface only (gated in [`caller_gate`]).
async fn user_activity_virtual_query(
    db: &DatabaseManager,
    client: &SharedUserDbClient,
    sql: &str,
) -> (bool, Vec<u8>, String) {
    let payload: serde_json::Value = serde_json::from_str(sql).unwrap_or_default();
    let uuid7 = payload.get("uuid7").and_then(|v| v.as_str()).unwrap_or("");
    if uuid7.is_empty() {
        return (false, Vec::new(), "user_activity requires a uuid7".to_string());
    }
    let window_secs = payload.get("window_secs").and_then(|v| v.as_u64()).unwrap_or(0);
    let columns = payload
        .get("columns")
        .and_then(|v| v.as_u64())
        .map(|c| c.clamp(1, 2000) as u32)
        .unwrap_or(240);
    let now_ms = now_ms();

    let mut rows = match db.user_activity_rows(uuid7, 0, now_ms).await {
        Ok(r) => r,
        Err(e) => return (false, Vec::new(), format!("user_activity query failed: {e}")),
    };
    // Fan out to the archive (rotation partitions the timeline) and re-sort so
    // the buckets below walk time in order across both partitions.
    if let Ok(mut archived) = db.user_activity_rows_archive(uuid7, 0, now_ms).await {
        rows.append(&mut archived);
    }
    rows.sort_unstable_by_key(|r| r.0);
    let earliest = rows.first().map(|r| r.0).unwrap_or(now_ms);
    let raw_start = if window_secs > 0 {
        now_ms - (window_secs as i64) * 1000
    } else {
        earliest
    };
    let start_ms = raw_start.max(earliest);
    let span_ms = (now_ms - start_ms).max(1);
    let bucket_ms = (span_ms / columns.max(1) as i64).max(1);

    // (messages, commands, score, merits, demerits, donations)
    type Bucket = (i64, i64, i64, i64, i64, i64);
    let mut buckets: std::collections::HashMap<i64, Bucket> = std::collections::HashMap::new();

    for (ts, event_type, command, flags) in &rows {
        if *ts < start_ms {
            continue;
        }
        let key = (ts / bucket_ms) * bucket_ms;
        let b = buckets.entry(key).or_insert((0, 0, 0, 0, 0, 0));
        if command == "score" {
            if let Ok(f) = serde_json::from_str::<serde_json::Value>(flags) {
                let kind = f.get("kind").and_then(|v| v.as_str()).unwrap_or("");
                let delta = f.get("delta").and_then(|v| v.as_i64()).unwrap_or(0);
                b.2 += delta;
                if kind == "donation" {
                    b.5 += delta;
                }
            }
        } else if *event_type == 1 {
            b.0 += 1;
            if !command.is_empty() {
                b.1 += 1;
            }
        }
    }

    // Merits / demerits come from the user-db rating_history, not the
    // timeline.
    let history = client
        .get_rating_history(uuid7, "", 100_000, 0)
        .await
        .unwrap_or_default();
    for entry in &history {
        if entry.created_at < start_ms {
            continue;
        }
        let key = (entry.created_at / bucket_ms) * bucket_ms;
        let b = buckets.entry(key).or_insert((0, 0, 0, 0, 0, 0));
        if entry.kind == "merit" {
            b.3 += 1;
        } else {
            b.4 += 1;
        }
    }

    let mut keys: Vec<i64> = buckets.keys().copied().collect();
    keys.sort_unstable();
    let series: Vec<serde_json::Value> = keys
        .into_iter()
        .map(|k| {
            let b = buckets[&k];
            serde_json::json!({
                "bucket": k,
                "messages": b.0,
                "commands": b.1,
                "score": b.2,
                "merits": b.3,
                "demerits": b.4,
                "donations": b.5,
            })
        })
        .collect();

    let bans: Vec<serde_json::Value> = client
        .list_user_bans(uuid7)
        .await
        .unwrap_or_default()
        .into_iter()
        .map(|r| {
            serde_json::json!({
                "banned_at": r.banned_at,
                "unbanned_at": r.unbanned_at,
                "reason": r.reason,
                "issuer_uuid7": r.issuer_uuid7,
            })
        })
        .collect();

    let timeouts: Vec<serde_json::Value> = client
        .list_user_timeouts(uuid7)
        .await
        .unwrap_or_default()
        .into_iter()
        .map(|r| {
            serde_json::json!({
                "issued_at": r.issued_at,
                "duration_secs": r.duration_secs,
                "reason": r.reason,
                "issuer_uuid7": r.issuer_uuid7,
            })
        })
        .collect();

    let out = serde_json::json!({
        "uuid7": uuid7,
        "window_start_ms": start_ms,
        "window_end_ms": now_ms,
        "bucket_ms": bucket_ms,
        "series": series,
        "bans": bans,
        "timeouts": timeouts,
    });
    (true, out.to_string().into_bytes(), String::new())
}

/// List timeline events with filters, plus per-class counts for the cleanup
/// checkboxes. Control surface only.
async fn timeline_list_virtual_query(db: &DatabaseManager, sql: &str) -> (bool, Vec<u8>, String) {
    let payload: serde_json::Value = serde_json::from_str(sql).unwrap_or_default();
    let event_type = payload
        .get("event_type")
        .and_then(|v| v.as_i64())
        .and_then(|v| if v == 0 { None } else { Some(v as i32) });
    let platform = payload.get("platform").and_then(|v| v.as_str()).filter(|s| !s.is_empty());
    let status = payload.get("status").and_then(|v| v.as_str()).filter(|s| !s.is_empty());
    let since_ms = payload.get("since_ms").and_then(|v| v.as_i64());
    let limit = payload.get("limit").and_then(|v| v.as_i64()).unwrap_or(100) as i32;
    let offset = payload.get("offset").and_then(|v| v.as_i64()).unwrap_or(0) as i32;

    // Fan out events across the scratch and archive (rotation partitions the
    // timeline), merge, sort newest-first, then paginate in Rust.
    let mut merged: Vec<serde_json::Value> = Vec::new();
    for part in [
        db.query_timeline(
            None,
            event_type,
            platform,
            None,
            None,
            None,
            None,
            since_ms,
            status,
            500,
            0,
        )
        .await,
        db.query_timeline_archive(
            None,
            event_type,
            platform,
            None,
            None,
            None,
            None,
            since_ms,
            status,
            500,
            0,
        )
        .await,
    ] {
        if let Some(arr) = part
            .ok()
            .and_then(|s| serde_json::from_str::<serde_json::Value>(&s).ok())
            .and_then(|v| v.as_array().cloned())
        {
            merged.extend(arr);
        }
    }
    merged.sort_by(|a, b| {
        let pa = a.get("persisted_at").and_then(|v| v.as_i64()).unwrap_or(0);
        let pb = b.get("persisted_at").and_then(|v| v.as_i64()).unwrap_or(0);
        pb.cmp(&pa)
    });
    let skip = offset.max(0) as usize;
    let page: Vec<serde_json::Value> = merged
        .into_iter()
        .skip(skip)
        .take(limit.max(0) as usize)
        .collect();
    let events = serde_json::to_string(&page).unwrap_or_else(|_| "[]".to_string());

    // Per-class counts (full-table counts; the viewer is on-demand, not polled),
    // fanned out across scratch + archive.
    let mut counts = serde_json::Map::new();
    for (name, pred) in [
        ("total", None),
        ("chat", Some("event_type = 1 AND pipeline_status != 'failed'")),
        ("logs", Some(LOGS_PREDICATE)),
        ("errors", Some(ERRORS_PREDICATE)),
        ("score", Some("command = 'score'")),
        ("audit", Some("command = 'delete_audit'")),
    ] {
        let sql = match pred {
            Some(p) => format!("SELECT COUNT(*) AS n FROM timeline_events WHERE {p}"),
            None => "SELECT COUNT(*) AS n FROM timeline_events".to_string(),
        };
        if let Ok(n) = db.fanout_sum(&sql).await {
            counts.insert(name.to_string(), serde_json::json!(n));
        }
    }

    let out = serde_json::json!({
        "events": serde_json::from_str::<serde_json::Value>(&events).unwrap_or_else(|_| serde_json::json!([])),
        "counts": serde_json::Value::Object(counts),
    });
    (true, out.to_string().into_bytes(), String::new())
}

/// Delete non-critical timeline rows older than a cutoff, writing an immutable
/// `delete_audit` event. Control surface only.
async fn timeline_cleanup_virtual_query(db: &DatabaseManager, sql: &str) -> (bool, Vec<u8>, String) {
    let payload: serde_json::Value = serde_json::from_str(sql).unwrap_or_default();
    let cutoff_ms = payload.get("cutoff_ms").and_then(|v| v.as_i64()).unwrap_or(0);
    let delete_logs = payload.get("logs").and_then(|v| v.as_bool()).unwrap_or(false);
    let delete_errors = payload.get("errors").and_then(|v| v.as_bool()).unwrap_or(false);
    let actor = payload.get("actor").and_then(|v| v.as_str()).unwrap_or("operator");
    if cutoff_ms <= 0 || (!delete_logs && !delete_errors) {
        return (false, Vec::new(), "timeline_cleanup requires cutoff_ms and at least one class".to_string());
    }

    // Build the deletable predicate from the selected classes. delete_audit rows
    // never match (their command is 'delete_audit', not module_lifecycle).
    let mut classes: Vec<&str> = Vec::new();
    if delete_logs {
        classes.push(LOGS_PREDICATE);
    }
    if delete_errors {
        classes.push(ERRORS_PREDICATE);
    }
    let pred = classes
        .iter()
        .map(|c| format!("({c})"))
        .collect::<Vec<_>>()
        .join(" OR ");

    let deleted = match db.delete_timeline_before(cutoff_ms, &pred).await {
        Ok(n) => n,
        Err(e) => return (false, Vec::new(), format!("timeline_cleanup failed: {e}")),
    };

    // Write the immutable audit event.
    let audit_id = uuid::Uuid::now_v7().to_string();
    let flags = serde_json::json!({
        "kind": "delete_audit",
        "audit_id": audit_id,
        "actor": actor,
        "cutoff_ms": cutoff_ms,
        "deleted": deleted,
        "classes": { "logs": delete_logs, "errors": delete_errors },
    })
    .to_string();
    if let Err(e) = db
        .insert_archival_event("engine", "delete_audit", "timeline cleanup", &flags)
        .await
    {
        return (false, Vec::new(), format!("timeline_cleanup deleted {deleted} rows but failed to record the audit event: {e}"));
    }

    let out = serde_json::json!({
        "deleted": deleted,
        "cutoff_ms": cutoff_ms,
        "audit_id": audit_id,
    });
    (true, out.to_string().into_bytes(), String::new())
}

/// List the immutable delete-audit events. Control surface only.
async fn timeline_delete_audit_virtual_query(db: &DatabaseManager, sql: &str) -> (bool, Vec<u8>, String) {
    let payload: serde_json::Value = serde_json::from_str(sql).unwrap_or_default();
    let limit = payload.get("limit").and_then(|v| v.as_i64()).unwrap_or(100) as i32;
    let offset = payload.get("offset").and_then(|v| v.as_i64()).unwrap_or(0) as i32;
    let events = db
        .query_timeline(None, None, None, None, None, Some("delete_audit"), None, None, None, limit, offset)
        .await
        .unwrap_or_else(|e| serde_json::json!({"error": e}).to_string());
    (true, events.into_bytes(), String::new())
}

/// The `engine_shutdown` branch body, split out of [`dispatch`] so the flag
/// decision and the shutdown signal can be exercised without a live socket —
/// this is the load-bearing half of the operation and the part that decides
/// whether the process goes down at all.
///
/// Two gates, in this order, and both must pass:
///
/// 1. [`caller_gate`] — the TUI control surface only (done by the caller).
/// 2. The engine's OWN `shutdown_on_request` config flag. A connected module
///    can therefore never talk the engine down on its own authority; the
///    operator has to have said yes in config.json first.
///
/// Ordering of the shutdown itself: this function only moves the signal to
/// [`ShutdownStage::Requested`] and returns the outcome. It does NOT release
/// the exit — the response has still to be built, queued and written to the
/// caller's socket by the connection task, and only when that write completes
/// does the connection task call [`ShutdownSignal::mark_answered`]. The main
/// loop waits for `Answered` before it exits, so the caller always learns
/// whether its request was accepted instead of finding a dead socket.
fn engine_shutdown(
    config_state: &Arc<Mutex<ConfigState>>,
    shutdown: &SharedShutdown,
    ui_state: &Arc<Mutex<EngineState>>,
    requester: &str,
) -> QueryOutcome {
    // Read through `get_config`, like `engine_info` does, so an operator who
    // flips the flag does not have to restart the engine for the next request to
    // be honoured. (The flag is only consulted here; a shutdown already in
    // flight is not revoked by turning it back off.)
    if !get_config(config_state).shutdown_on_request {
        log_event_broadcast(
            ui_state,
            format!(
                "[{}] engine_shutdown refused: shutdown_on_request is false in config.json",
                requester
            ),
        );
        // The engine keeps running — an unconfigured engine is not killable
        // over the wire, and the refusal says which key would change that.
        return QueryOutcome::denied(ENGINE_SHUTDOWN_DISABLED);
    }

    log_event_broadcast(
        ui_state,
        format!(
            "[{}] engine_shutdown: accepted — answering, then exiting",
            requester
        ),
    );
    // Requested, not answered: the response for this very query is still to be
    // written. See the doc comment above for who closes that gap.
    shutdown.request();
    let json = serde_json::json!({ "shutdown": true, "requested_by": requester }).to_string();
    QueryOutcome::success(json.into_bytes())
}

/// The refusal the engine returns when `shutdown_on_request` is false. Names
/// the config key, because the caller's only useful move is to go and set it.
const ENGINE_SHUTDOWN_DISABLED: &str = "engine_shutdown denied: engine shutdown is disabled (shutdown_on_request is false in config.json)";

/// Handle a `test_run` virtual query from the TUI. The SQL field carries a JSON
/// payload: { "suite": "chain"|"modules"|"all", "module": "name?", "iterations": n }.
/// Spawns the compliance test runner, captures its output, and returns it.
async fn run_test_suite(
    sql: &str,
    ui_state: &Arc<Mutex<EngineState>>,
    engine_pin: u32,
) -> (bool, Vec<u8>, String) {
    let payload: serde_json::Value = match serde_json::from_str(sql) {
        Ok(v) => v,
        Err(e) => {
            return (
                false,
                Vec::new(),
                format!("Invalid test_run payload: {}", e),
            );
        }
    };

    let suite = payload
        .get("suite")
        .and_then(|v| v.as_str())
        .unwrap_or("all");
    let module = payload.get("module").and_then(|v| v.as_str()).unwrap_or("");
    let iterations = payload
        .get("iterations")
        .and_then(|v| v.as_i64())
        .unwrap_or(100);

    let mut args = vec!["--suite".to_string(), suite.to_string()];
    if !module.is_empty() {
        args.push("--module".to_string());
        args.push(module.to_string());
    }
    args.push("--iterations".to_string());
    args.push(iterations.to_string());
    args.push("--json".to_string());

    // Locate the runner binary relative to the engine's working directory.
    let engine_dir = env::current_dir().unwrap_or_default();
    let runner_dir = engine_dir
        .parent()
        .unwrap_or(&engine_dir)
        .join("modules")
        .join("cockatiel_module-test_runner-rs");
    let runner_bin = runner_dir
        .join("target")
        .join("release")
        .join("cockatiel-test-runner");
    let runner_bin = if runner_bin.exists() {
        runner_bin
    } else {
        runner_dir
            .join("target")
            .join("debug")
            .join("cockatiel-test-runner")
    };

    if !runner_bin.exists() {
        return (
            false,
            Vec::new(),
            format!("test-runner binary not found at {}", runner_bin.display()),
        );
    }

    log_event(
        ui_state,
        format!(
            "[test] running suite '{}' (module: '{}', n={})",
            suite, module, iterations
        ),
    );

    let output = match tokio::time::timeout(
        Duration::from_secs(300),
        tokio::process::Command::new(&runner_bin)
            .args(&args)
            .current_dir(runner_dir)
            .env("COCKATIEL_PIN", engine_pin.to_string())
            .output(),
    )
    .await
    {
        Ok(Ok(o)) => o,
        Ok(Err(e)) => {
            return (
                false,
                Vec::new(),
                format!("failed to spawn test runner: {}", e),
            );
        }
        Err(_) => {
            return (
                false,
                Vec::new(),
                "test runner timed out after 300s".to_string(),
            );
        }
    };

    let stdout = String::from_utf8_lossy(&output.stdout).to_string();
    let stderr = String::from_utf8_lossy(&output.stderr).to_string();

    // Surface progress lines as engine logs so the TUI shows them live.
    for line in stdout.lines() {
        log_event(ui_state, format!("[test] {}", line));
    }
    if !stderr.trim().is_empty() {
        log_event(ui_state, format!("[test] stderr: {}", stderr.trim()));
    }

    let exit_ok = output.status.success();
    (
        exit_ok,
        stdout.into_bytes(),
        if exit_ok { String::new() } else { stderr },
    )
}

/// Validate a `userdb_merge_users` payload and build the bridge value JSON the
/// engine will send under [`MERGE_RESERVED_KEY`].
///
/// TEMPORARY: this exists only so the account-merge route can tunnel through
/// `write_user_value` while the proto `MergeUsers` op is unpublished. Requires a
/// non-empty `primary_uuid7` and `secondary_uuid7` that differ; `username` is
/// passed through (empty stays empty) and `roles_from_secondary` defaults to
/// `false`. Returns `(primary_uuid7, value_json)`.
fn build_merge_payload(payload: &serde_json::Value) -> Result<(String, String), String> {
    let primary = payload
        .get("primary_uuid7")
        .and_then(|v| v.as_str())
        .unwrap_or("");
    let secondary = payload
        .get("secondary_uuid7")
        .and_then(|v| v.as_str())
        .unwrap_or("");
    if primary.is_empty() {
        return Err("userdb_merge_users requires primary_uuid7".to_string());
    }
    if secondary.is_empty() {
        return Err("userdb_merge_users requires secondary_uuid7".to_string());
    }
    if primary == secondary {
        return Err("userdb_merge_users primary and secondary must differ".to_string());
    }
    let username = payload
        .get("username")
        .and_then(|v| v.as_str())
        .unwrap_or("");
    let roles_from_secondary = payload
        .get("roles_from_secondary")
        .and_then(|v| v.as_bool())
        .unwrap_or(false);
    let value = serde_json::json!({
        "primary_uuid7": primary,
        "secondary_uuid7": secondary,
        "username": username,
        "roles_from_secondary": roles_from_secondary,
    })
    .to_string();
    Ok((primary.to_string(), value))
}

/// Validate a `userdb_split_channel` payload. Requires a non-empty `uuid7`,
/// `platform` and `channel_id`; `handle` is optional (the new user's username
/// falls back to `channel_id` when it is empty). Returns the source user's
/// uuid7 and the channel to detach.
fn parse_split_channel_payload(
    payload: &serde_json::Value,
) -> Result<(String, crate::user_db_client::proto::ChannelRef), String> {
    let uuid7 = payload.get("uuid7").and_then(|v| v.as_str()).unwrap_or("");
    let platform = payload
        .get("platform")
        .and_then(|v| v.as_str())
        .unwrap_or("");
    let channel_id = payload
        .get("channel_id")
        .and_then(|v| v.as_str())
        .unwrap_or("");
    let handle = payload.get("handle").and_then(|v| v.as_str()).unwrap_or("");
    if uuid7.is_empty() {
        return Err("userdb_split_channel requires uuid7".to_string());
    }
    if platform.is_empty() {
        return Err("userdb_split_channel requires platform".to_string());
    }
    if channel_id.is_empty() {
        return Err("userdb_split_channel requires channel_id".to_string());
    }
    Ok((
        uuid7.to_string(),
        crate::user_db_client::proto::ChannelRef {
            platform: platform.to_string(),
            channel_id: channel_id.to_string(),
            handle: handle.to_string(),
        },
    ))
}

/// The block/unblock actor gate, as a pure predicate over a resolved user:
/// only a moderator, admin, or owner may block or unblock anyone. Split out so
/// the "a non-mod actor is rejected" rule is unit-testable without a live user
/// DB.
fn block_actor_has_authority(user: &crate::user_db_client::proto::User) -> bool {
    user.is_moderator || user.is_admin || user.is_owner
}

/// Handle a `userdb_*` virtual query from the TUI. The SQL field carries a JSON
/// payload specific to each operation. Only the engine's control surface (TUI)
/// may reach the user database.
/// Resolve and verify both sides of a global-block operation, mirroring
/// `mod_virtual_query`:
///
/// * the **actor** (the human issuing it) is verified from the payload's
///   `actor` object — a uuid7 or a `(platform, handle)` pair — and must hold a
///   moderator/admin/owner role in the user DB, otherwise the operation is
///   denied;
/// * the **target** is the payload's `uuid7`, or the user resolved from
///   `(platform, handle)`.
///
/// Returns `(target_uuid7, actor_json)` where `actor_json` is the canonical
/// actor object stored on the block.
async fn resolve_block_actor_and_target(
    client: &SharedUserDbClient,
    payload: &serde_json::Value,
    ui_state: &Arc<Mutex<EngineState>>,
    requester: &str,
    query_id: &str,
) -> Result<(String, String), String> {
    // ── Actor verification (mirrors `mod_virtual_query`) ────────────────
    let actor = payload.get("actor").filter(|a| !a.is_null());
    let Some(actor) = actor else {
        log_event(
            ui_state,
            format!("[{}] {} denied: missing actor", requester, query_id),
        );
        return Err("permission denied: missing actor".to_string());
    };
    let actor_uuid = actor.get("uuid7").and_then(|v| v.as_str()).unwrap_or("");
    let actor_platform = actor.get("platform").and_then(|v| v.as_str()).unwrap_or("");
    let actor_handle = actor.get("handle").and_then(|v| v.as_str()).unwrap_or("");
    let resolved = if !actor_uuid.is_empty() {
        client.get_user(actor_uuid, "", "", "").await
    } else {
        client
            .get_user("", actor_platform, actor_handle, actor_handle)
            .await
    };
    let resolved = resolved.map_err(|e| format!("Actor lookup failed: {}", e))?;
    let Some(user) = resolved.user else {
        log_event(
            ui_state,
            format!(
                "[{}] {} denied: actor '{}' not found in user DB",
                requester, query_id, actor_handle
            ),
        );
        return Err("permission denied: actor is not a moderator/admin/owner".to_string());
    };
    if !block_actor_has_authority(&user) {
        log_event(
            ui_state,
            format!(
                "[{}] {} denied: actor '{}' lacks a mod/admin/owner role",
                requester, query_id, user.username
            ),
        );
        return Err("permission denied: actor is not a moderator/admin/owner".to_string());
    }
    let actor_json = serde_json::json!({
        "uuid7": user.uuid7,
        "platform": actor_platform,
        "handle": if actor_handle.is_empty() { user.username.as_str() } else { actor_handle },
    })
    .to_string();

    // ── Target resolution (mirrors `mod_virtual_query`) ─────────────────
    let explicit_uuid = payload.get("uuid7").and_then(|v| v.as_str()).unwrap_or("");
    let platform = payload
        .get("platform")
        .and_then(|v| v.as_str())
        .unwrap_or("");
    let handle = payload.get("handle").and_then(|v| v.as_str()).unwrap_or("");
    let target = if !explicit_uuid.is_empty() {
        explicit_uuid.to_string()
    } else if !platform.is_empty() && !handle.is_empty() {
        let resolved = client.get_user("", platform, handle, handle).await?;
        let Some(user) = resolved.user else {
            return Err(format!("User '{}' not found on {}", handle, platform));
        };
        user.uuid7
    } else {
        return Err(format!("{} requires uuid7 or platform + handle", query_id));
    };
    Ok((target, actor_json))
}

/// Parse a module's `module_bans_report` payload into the set of banned
/// identities. The wire shape is `{"bans": ["id", ...]}`; a bare JSON array is
/// also accepted so a module need not wrap it. Blank identities are dropped.
/// Anything else is an error the caller is told about (never a panic).
fn parse_module_bans_report(sql: &str) -> Result<std::collections::HashSet<String>, String> {
    let value: serde_json::Value =
        serde_json::from_str(sql).map_err(|e| format!("Invalid module bans payload: {}", e))?;
    let list = match &value {
        serde_json::Value::Object(map) => map
            .get("bans")
            .and_then(|v| v.as_array())
            .ok_or_else(|| "module bans payload requires a `bans` array".to_string())?,
        serde_json::Value::Array(items) => items,
        _ => return Err("module bans payload must be an object or an array".to_string()),
    };
    let mut keys = std::collections::HashSet::new();
    for item in list {
        if let Some(id) = item.as_str() {
            let id = id.trim();
            if !id.is_empty() {
                keys.insert(id.to_string());
            }
        }
    }
    Ok(keys)
}

/// How long a self-reported module RAM value stays valid in `module_list`.
pub(crate) const MODULE_METRICS_TTL_MS: i64 = 30_000;
/// Reject reports above this (1 TiB) as absurd.
const MODULE_METRICS_MAX_RSS_BYTES: u64 = 1 << 40;

/// Parse a module's `module_metrics_report` payload. The wire shape is
/// `{"rss_bytes": <u64>}`. Zero is meaningless (a live process always uses
/// some memory) and values above 1 TiB are treated as bogus, so neither can
/// pollute the shared map.
fn parse_module_metrics_report(sql: &str) -> Result<u64, String> {
    let value: serde_json::Value =
        serde_json::from_str(sql).map_err(|e| format!("Invalid module metrics payload: {}", e))?;
    let rss_bytes = value
        .get("rss_bytes")
        .and_then(|v| v.as_u64())
        .ok_or_else(|| {
            "module metrics payload requires rss_bytes as a positive integer".to_string()
        })?;
    if rss_bytes == 0 {
        return Err("module metrics rss_bytes must be greater than zero".to_string());
    }
    if rss_bytes > MODULE_METRICS_MAX_RSS_BYTES {
        return Err(format!(
            "module metrics rss_bytes exceeds the {} byte limit",
            MODULE_METRICS_MAX_RSS_BYTES
        ));
    }
    Ok(rss_bytes)
}

/// Accept a `module_metrics_report`: validate the report and store it under the
/// CALLING module's name (`caller`), never a name from the payload.
pub(crate) fn apply_module_metrics_report(
    store: &SharedModuleMetrics,
    caller: &str,
    sql: &str,
) -> QueryOutcome {
    match parse_module_metrics_report(sql) {
        Ok(rss_bytes) => {
            store.lock().unwrap().insert(
                caller.to_string(),
                ModuleMetrics {
                    rss_bytes,
                    updated_at_ms: now_ms(),
                },
            );
            QueryOutcome::success(br#"{"ok":true}"#.to_vec())
        }
        Err(e) => QueryOutcome::denied(e),
    }
}

/// Snapshot the module RAM values that are still fresh at `now_ms`, keyed by
/// module name. `module_list` takes this once per response so every row is
/// judged against the same instant.
pub(crate) fn fresh_module_ram_metrics(
    store: &SharedModuleMetrics,
    now_ms: i64,
) -> HashMap<String, u64> {
    store
        .lock()
        .unwrap()
        .iter()
        .filter(|(_, m)| now_ms.saturating_sub(m.updated_at_ms) < MODULE_METRICS_TTL_MS)
        .map(|(name, m)| (name.clone(), m.rss_bytes))
        .collect()
}

/// Prefix the block module puts in the audit `flags` of a held appeal. A held
/// row whose flags carry it is a block appeal, not an ordinary flagged message.
pub(crate) const BLOCK_APPEAL_REASON_PREFIX: &str = "block appeal ";
/// Engine→block-module notification of a TUI audit decision, over the existing
/// `DatabaseQueryResult` payload (no proto change). The block module updates its
/// local appeal record; the engine itself performs the unblock on approval.
pub(crate) const BLOCK_APPEAL_RESOLVE_QUERY: &str = "block_appeal_resolve";

/// Whether a held row's `flags`/reason marks it as a block appeal. Audio
/// markers may be appended to the flags by a later stage write, so scan the
/// comma-separated parts rather than only the first one.
pub(crate) fn is_block_appeal_reason(reason: &str) -> bool {
    reason
        .split(',')
        .any(|part| part.trim().starts_with(BLOCK_APPEAL_REASON_PREFIX))
}

/// Resolve a held block appeal on a TUI audit decision.
///
/// * approval unblocks the appealing user directly through the user DB (the TUI
///   is a trusted control surface, so its audit action is the authority — the
///   chat path's actor gate does not apply);
/// * either decision is relayed to every module declaring
///   `block:appeal-resolve` over the legacy `DatabaseQueryResult` pair so its
///   local `appeals.json` record is resolved too. Best-effort: a disconnected
///   module must not fail the audit action.
///
/// The `"block appeal "` reason prefix stays a protocol convention between the
/// engine and the block module (see [`BLOCK_APPEAL_REASON_PREFIX`]); only the
/// target lookup is permission-driven.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn resolve_block_appeal(
    db: &DatabaseManager,
    user_db_client: &SharedUserDbClient,
    module_senders: &Arc<
        tokio::sync::Mutex<HashMap<String, tokio::sync::mpsc::Sender<ContainerForModule>>>,
    >,
    discovered_registry: &Arc<Mutex<ModuleRegistry>>,
    ui_state: &Arc<Mutex<EngineState>>,
    uuid7: &str,
    reason: &str,
    approved: bool,
) {
    if !is_block_appeal_reason(reason) {
        return;
    }
    let user_uuid7 = db
        .get_audit_entry(uuid7.as_bytes())
        .await
        .ok()
        .flatten()
        .and_then(|e| {
            e.get("user_uuid7")
                .and_then(|v| v.as_str())
                .map(str::to_string)
        })
        .unwrap_or_default();
    if approved && !user_uuid7.is_empty() {
        match user_db_client.unblock_user(&user_uuid7).await {
            Ok(r) if r.success => log_event(
                ui_state,
                format!("[audit] block appeal approved — unblocked {}", user_uuid7),
            ),
            Ok(_) => log_event(
                ui_state,
                format!(
                    "[audit] block appeal approved but unblock failed for {}",
                    user_uuid7
                ),
            ),
            Err(e) => log_event(
                ui_state,
                format!("[audit] block appeal unblock failed: {}", e),
            ),
        }
    }
    let status = if approved { "approved" } else { "denied" };
    let blob = serde_json::json!({ "uuid7": uuid7, "status": status }).to_string();
    let container = ContainerForModule {
        version: 3,
        auth_token: String::new(),
        module_instance_uuid7: String::new(),
        payload: Some(Payload::DatabaseQueryResult(DatabaseQueryResult {
            query_id: BLOCK_APPEAL_RESOLVE_QUERY.to_string(),
            success: approved,
            error: String::new(),
            result_blob: blob.into_bytes(),
        })),
    };
    let targets = block_appeal_targets(&discovered_registry.lock().unwrap());
    for target in targets {
        let _ = crate::pipeline::send_to_module(
            module_senders,
            &target,
            container.clone(),
            "block_appeal_resolve",
        )
        .await;
    }
}

/// Every discovered module that declares `block:appeal-resolve`, sorted by
/// name for deterministic delivery. Name-free: a fork or rename is reached as
/// long as its manifest carries the permission.
pub(crate) fn block_appeal_targets(registry: &ModuleRegistry) -> Vec<String> {
    registry.modules_with_permission("block:appeal-resolve")
}

async fn userdb_meta_virtual_query(
    client: &SharedUserDbClient,
    sql: &str,
) -> (bool, Vec<u8>, String) {
    let payload: serde_json::Value = match serde_json::from_str(sql) {
        Ok(v) => v,
        Err(e) => {
            return (
                false,
                Vec::new(),
                format!("Invalid userdb meta payload: {}", e),
            )
        }
    };

    let mut users = Vec::new();
    if let Some(uuids) = payload.get("uuids").and_then(|v| v.as_array()) {
        for uuid in uuids.iter().take(200) {
            let uuid = match uuid.as_str() {
                Some(u) if !u.is_empty() => u,
                _ => continue,
            };
            match client.get_user(uuid, "", "", "").await {
                Ok(resp) if resp.success => {
                    if let Some(user) = resp.user {
                        users.push(serde_json::json!({
                            "uuid7": user.uuid7,
                            "head_background_color": user.head_background_color,
                            "accent_color": user.accent_color,
                            "message_animation": user.message_animation,
                            "avatar_url": user.avatar_url,
                            "achievement_count": user.achievement_count,
                            "badge_count": user.badge_count,
                            "badge_shelf": user.badge_shelf.iter().map(user_badge_to_json).collect::<Vec<_>>(),
                        }));
                    }
                }
                // Skip per-user errors; the batch must not fail wholesale.
                _ => {}
            }
        }
    }

    let body = serde_json::to_vec(&serde_json::json!({
        "success": true,
        "users": users,
    }))
    .unwrap_or_default();
    (true, body, String::new())
}

/// Resolve a `{ "uuid7": ... }` or `{ "platform": ..., "handle": ... }`
/// user reference from a query payload.
async fn resolve_profile_user(
    client: &SharedUserDbClient,
    payload: &serde_json::Value,
) -> Result<crate::user_db_client::proto::User, String> {
    let uuid7 = payload.get("uuid7").and_then(|v| v.as_str()).unwrap_or("");
    let platform = payload.get("platform").and_then(|v| v.as_str()).unwrap_or("");
    let handle = payload.get("handle").and_then(|v| v.as_str()).unwrap_or("");
    // Optional platform-native user id (e.g. a Discord snowflake). Lookups check
    // both channel_id and handle so @name and numeric-id references both work.
    let platform_id = payload
        .get("platform_id")
        .or_else(|| payload.get("channel_id"))
        .and_then(|v| v.as_str())
        .unwrap_or("");
    if uuid7.is_empty() && (platform.is_empty() || (handle.is_empty() && platform_id.is_empty())) {
        return Err("user reference requires uuid7 or platform + handle/platform_id".to_string());
    }
    let mut last_err = String::new();
    if !uuid7.is_empty() {
        match client.get_user(uuid7, "", "", "").await {
            Ok(resp) if resp.success && resp.user.is_some() => return Ok(resp.user.unwrap()),
            Ok(resp) => {
                if !resp.error.is_empty() {
                    last_err = resp.error;
                }
            }
            Err(e) => last_err = e,
        }
    }
    if !platform.is_empty() && (!handle.is_empty() || !platform_id.is_empty()) {
        let channel_lookup = if !platform_id.is_empty() { platform_id } else { handle };
        match client.get_user("", platform, channel_lookup, handle).await {
            Ok(resp) if resp.success && resp.user.is_some() => {
                let user = resp.user.unwrap();
                if !platform_id.is_empty() {
                    let has_id = user
                        .channels
                        .iter()
                        .any(|c| c.platform == platform && c.channel_id == platform_id);
                    if !has_id {
                        let handle_for_link = if !handle.is_empty() {
                            handle.to_string()
                        } else {
                            user.username.clone()
                        };
                        let _ = client
                            .add_channel(
                                &user.uuid7,
                                Some(&crate::user_db_client::proto::ChannelRef {
                                    platform: platform.to_string(),
                                    channel_id: platform_id.to_string(),
                                    handle: handle_for_link,
                                }),
                            )
                            .await;
                    }
                }
                return Ok(user);
            }
            Ok(resp) => {
                if !resp.error.is_empty() {
                    last_err = resp.error;
                }
            }
            Err(e) => last_err = e,
        }
    }
    Err(if last_err.is_empty() { "User not found".to_string() } else { last_err })
}

/// Normalize a user color (`#rgb`/`#rrggbb`/`#rgba`/`#rrggbbaa`,
/// `rgb(...)`, `rgba(...)`, or reset/default/none) into `#rrggbb` or empty for
/// reset. Alpha is ignored for compatibility with the hex-only renderers.
fn normalize_user_color(value: &str) -> Option<String> {
    let raw = value.trim().to_ascii_lowercase();
    if raw.is_empty() || matches!(raw.as_str(), "reset" | "default" | "none") {
        return Some(String::new());
    }
    fn expand_hex(hex: &str) -> Option<String> {
        if !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
            return None;
        }
        let chars: Vec<char> = hex.chars().collect();
        let rgb = match chars.len() {
            3 | 4 => vec![chars[0], chars[0], chars[1], chars[1], chars[2], chars[2]],
            6 | 8 => chars[..6].to_vec(),
            _ => return None,
        };
        Some(format!("#{}", rgb.into_iter().collect::<String>()))
    }
    if let Some(hex) = raw.strip_prefix('#') {
        return expand_hex(hex);
    }
    let (inner, is_rgba) = if let Some(v) = raw.strip_prefix("rgb(").and_then(|v| v.strip_suffix(')')) {
        (v, false)
    } else if let Some(v) = raw.strip_prefix("rgba(").and_then(|v| v.strip_suffix(')')) {
        (v, true)
    } else {
        return None;
    };
    let parts: Vec<&str> = inner
        .split(|c: char| c == ',' || c == '/' || c.is_whitespace())
        .filter(|s| !s.is_empty())
        .collect();
    let expected = if is_rgba { 4 } else { 3 };
    if parts.len() != expected {
        return None;
    }
    let mut channels = Vec::with_capacity(3);
    for part in parts.iter().take(3) {
        let n: u32 = part.parse().ok()?;
        if n > 255 {
            return None;
        }
        channels.push(n as u8);
    }
    if is_rgba {
        let alpha: f32 = parts[3].parse().ok()?;
        if !(0.0..=1.0).contains(&alpha) {
            return None;
        }
    }
    Some(format!("#{:02x}{:02x}{:02x}", channels[0], channels[1], channels[2]))
}

async fn userdb_profile_virtual_query(
    client: &SharedUserDbClient,
    sql: &str,
) -> (bool, Vec<u8>, String) {
    let payload: serde_json::Value = match serde_json::from_str(sql) {
        Ok(v) => v,
        Err(e) => return (false, Vec::new(), format!("Invalid profile payload: {}", e)),
    };
    let user = match resolve_profile_user(client, &payload).await {
        Ok(u) => u,
        Err(e) => return (false, Vec::new(), e),
    };
    let name_color = match client.read_user_value(&user.uuid7, "name_color").await {
        Ok(r) if r.success => r.value.map(|v| v.value).unwrap_or_default(),
        _ => String::new(),
    };
    // Best-effort achievement state: a missing/failed lookup must not break the
    // profile, so fall back to empty arrays.
    let achievement_state = match client.get_achievement_state(&user.uuid7).await {
        Ok(resp) if resp.success => resp,
        _ => Default::default(),
    };
    let reputation = user.merits.saturating_sub(user.demerits);
    let body = serde_json::to_vec(&serde_json::json!({
        "success": true,
        "user": {
            "uuid7": user.uuid7,
            "username": user.username,
            "score": user.score,
            "total_score": user.total_score,
            "rank": user.rank,
            "rank_name": crate::rank_chart::tier_name(user.rank),
            "merits": user.merits,
            "demerits": user.demerits,
            "reputation": reputation,
            "is_sponsor": user.is_sponsor,
            "is_moderator": user.is_moderator,
            "is_admin": user.is_admin,
            "is_owner": user.is_owner,
            "name_color": name_color,
            "accent_color": user.accent_color,
            "head_background_color": user.head_background_color,
            "message_animation": user.message_animation,
            "avatar_url": user.avatar_url,
            "donation_total_ppp_micros": user.donation_total_ppp_micros,
            "streams_attended": user.streams_attended,
            "achievement_count": user.achievement_count,
            "badge_count": user.badge_count,
            "badge_shelf": user.badge_shelf.iter().map(user_badge_to_json).collect::<Vec<_>>(),
            "channels": user.channels.iter().map(|c| serde_json::json!({
                "platform": c.platform,
                "channel_id": c.channel_id,
                "handle": c.handle,
            })).collect::<Vec<_>>(),
        },
        "achievements": achievement_state
            .achievements
            .iter()
            .map(user_achievement_to_json)
            .collect::<Vec<_>>(),
        "unlocks": achievement_state
            .unlocks
            .iter()
            .map(user_unlock_to_json)
            .collect::<Vec<_>>(),
        "equipped": achievement_state
            .equipped
            .iter()
            .map(user_equipped_to_json)
            .collect::<Vec<_>>(),
    }))
    .unwrap_or_default();
    (true, body, String::new())
}

/// Resolve a payload's target user uuid7: an explicit `uuid7` is used as-is,
/// otherwise `(platform, handle)` is resolved through the user DB.
async fn resolve_target_uuid(
    client: &SharedUserDbClient,
    payload: &serde_json::Value,
) -> Result<String, String> {
    let uuid7 = payload.get("uuid7").and_then(|v| v.as_str()).unwrap_or("");
    if !uuid7.is_empty() {
        return Ok(uuid7.to_string());
    }
    resolve_profile_user(client, payload)
        .await
        .map(|u| u.uuid7)
}

fn json_string_list(
    payload: &serde_json::Value,
    primary: &str,
    alias: &str,
) -> Vec<String> {
    payload
        .get(primary)
        .or_else(|| payload.get(alias))
        .and_then(|v| v.as_array())
        .map(|items| {
            items
                .iter()
                .filter_map(|v| v.as_str().map(str::to_string))
                .collect()
        })
        .unwrap_or_default()
}

/// Link platform-native user ids to existing users by platform handle. Payload:
/// `{ "platform": "discord", "members": [{ "channel_id": "<id>", "handle": "<name>" }, ...] }`.
/// Used by adapters to backfill existing accounts (e.g. Discord snowflakes)
/// without granting general userdb access.
async fn userdb_link_channels_virtual_query(
    client: &SharedUserDbClient,
    sql: &str,
) -> (bool, Vec<u8>, String) {
    let payload: serde_json::Value = match serde_json::from_str(sql) {
        Ok(v) => v,
        Err(e) => return (false, Vec::new(), format!("Invalid link_channels payload: {}", e)),
    };
    let platform = payload.get("platform").and_then(|v| v.as_str()).unwrap_or("");
    if platform.is_empty() {
        return (false, Vec::new(), "link_channels requires platform".to_string());
    }
    let members = payload
        .get("members")
        .and_then(|v| v.as_array())
        .cloned()
        .unwrap_or_default();
    let mut linked = 0u32;
    for member in members {
        let channel_id = member
            .get("channel_id")
            .and_then(|v| v.as_str())
            .unwrap_or("");
        let handle = member.get("handle").and_then(|v| v.as_str()).unwrap_or("");
        if channel_id.is_empty() || handle.is_empty() {
            continue;
        }
        let Ok(resp) = client.get_user("", platform, "", handle).await else {
            continue;
        };
        if !resp.success {
            continue;
        }
        let Some(user) = resp.user else {
            continue;
        };
        let has_id = user
            .channels
            .iter()
            .any(|c| c.platform == platform && c.channel_id == channel_id);
        if has_id {
            continue;
        }
        let channel = crate::user_db_client::proto::ChannelRef {
            platform: platform.to_string(),
            channel_id: channel_id.to_string(),
            handle: handle.to_string(),
        };
        if client.add_channel(&user.uuid7, Some(&channel)).await.is_ok_and(|r| r.success) {
            linked += 1;
        }
    }
    let body = serde_json::json!({ "success": true, "linked": linked });
    (true, body.to_string().into_bytes(), String::new())
}

async fn userdb_get_achievement_state_virtual_query(
    client: &SharedUserDbClient,
    sql: &str,
) -> (bool, Vec<u8>, String) {
    let payload: serde_json::Value = match serde_json::from_str(sql) {
        Ok(v) => v,
        Err(e) => {
            return (
                false,
                Vec::new(),
                format!("Invalid userdb_get_achievement_state payload: {}", e),
            )
        }
    };
    let user = match resolve_profile_user(client, &payload).await {
        Ok(u) => u,
        Err(e) => return (false, Vec::new(), e),
    };
    let resp = match client.get_achievement_state(&user.uuid7).await {
        Ok(r) => r,
        Err(e) => return (false, Vec::new(), e),
    };
    if !resp.success {
        return (
            false,
            Vec::new(),
            if resp.error.is_empty() {
                "failed to get achievement state".to_string()
            } else {
                resp.error
            },
        );
    }
    let user_json = resp
        .user
        .as_ref()
        .map(user_to_json)
        .unwrap_or_else(|| user_to_json(&user));
    let body = serde_json::to_vec(&serde_json::json!({
        "success": true,
        "user": user_json,
        "achievements": resp.achievements.iter().map(user_achievement_to_json).collect::<Vec<_>>(),
        "unlocks": resp.unlocks.iter().map(user_unlock_to_json).collect::<Vec<_>>(),
        "equipped": resp.equipped.iter().map(user_equipped_to_json).collect::<Vec<_>>(),
    }))
    .unwrap_or_default();
    (true, body, String::new())
}

#[derive(serde::Deserialize)]
struct UnlockGrantPayload {
    unlock_id: String,
    #[serde(default)]
    slot: String,
    #[serde(default)]
    name: String,
}

async fn userdb_grant_rewards_virtual_query(
    client: &SharedUserDbClient,
    sql: &str,
) -> (bool, Vec<u8>, String) {
    let payload: serde_json::Value = match serde_json::from_str(sql) {
        Ok(v) => v,
        Err(e) => {
            return (
                false,
                Vec::new(),
                format!("Invalid userdb_grant_rewards payload: {}", e),
            )
        }
    };
    let uuid7 = match resolve_target_uuid(client, &payload).await {
        Ok(u) => u,
        Err(e) => return (false, Vec::new(), e),
    };
    let achievement_ids = json_string_list(&payload, "achievement_ids", "achievements");
    let unlock_ids = json_string_list(&payload, "unlock_ids", "unlocks");
    let unlock_grants: Vec<crate::user_db_client::proto::UserUnlockGrant> = payload
        .get("unlock_grants")
        .and_then(|v| v.as_array())
        .map(|items| {
            items
                .iter()
                .filter_map(|v| {
                    serde_json::from_value::<UnlockGrantPayload>(v.clone())
                        .ok()
                        .map(|g| crate::user_db_client::proto::UserUnlockGrant {
                            unlock_id: g.unlock_id,
                            slot: g.slot,
                            name: g.name,
                        })
                })
                .collect()
        })
        .unwrap_or_default();
    let source = payload
        .get("source")
        .and_then(|v| v.as_str())
        .unwrap_or("engine");
    let resp = match client
        .grant_rewards_with_grants(&uuid7, &achievement_ids, &unlock_ids, &unlock_grants, source)
        .await
    {
        Ok(r) => r,
        Err(e) => return (false, Vec::new(), e),
    };
    if !resp.success {
        return (
            false,
            Vec::new(),
            if resp.error.is_empty() {
                "failed to grant rewards".to_string()
            } else {
                resp.error
            },
        );
    }
    let body = serde_json::to_vec(&serde_json::json!({
        "success": true,
        "uuid7": uuid7,
        "newly_granted_achievements": resp.newly_granted_achievements,
        "newly_granted_unlocks": resp.newly_granted_unlocks,
    }))
    .unwrap_or_default();
    (true, body, String::new())
}

async fn userdb_set_equipped_virtual_query(
    client: &SharedUserDbClient,
    sql: &str,
) -> (bool, Vec<u8>, String) {
    let payload: serde_json::Value = match serde_json::from_str(sql) {
        Ok(v) => v,
        Err(e) => {
            return (
                false,
                Vec::new(),
                format!("Invalid userdb_set_equipped payload: {}", e),
            )
        }
    };
    let uuid7 = match resolve_target_uuid(client, &payload).await {
        Ok(u) => u,
        Err(e) => return (false, Vec::new(), e),
    };
    let slot = payload.get("slot").and_then(|v| v.as_str()).unwrap_or("");
    if slot.is_empty() {
        return (
            false,
            Vec::new(),
            "userdb_set_equipped requires slot".to_string(),
        );
    }
    let unlock_id = payload
        .get("unlock_id")
        .and_then(|v| v.as_str())
        .unwrap_or("");
    let resp = match client.set_equipped(&uuid7, slot, unlock_id).await {
        Ok(r) => r,
        Err(e) => return (false, Vec::new(), e),
    };
    if !resp.success {
        return (
            false,
            Vec::new(),
            if resp.error.is_empty() {
                "failed to set equipped item".to_string()
            } else {
                resp.error
            },
        );
    }
    let body = serde_json::to_vec(&serde_json::json!({
        "success": true,
        "uuid7": uuid7,
        "slot": slot,
        "unlock_id": unlock_id,
    }))
    .unwrap_or_default();
    (true, body, String::new())
}

async fn userdb_achievement_candidates_virtual_query(
    client: &SharedUserDbClient,
    sql: &str,
) -> (bool, Vec<u8>, String) {
    let payload: serde_json::Value = match serde_json::from_str(sql) {
        Ok(v) => v,
        Err(e) => {
            return (
                false,
                Vec::new(),
                format!("Invalid userdb_achievement_candidates payload: {}", e),
            )
        }
    };
    let limit = payload
        .get("limit")
        .and_then(|v| v.as_i64())
        .unwrap_or(100) as i32;
    let offset = payload
        .get("offset")
        .and_then(|v| v.as_i64())
        .unwrap_or(0) as i32;
    let resp = match client.list_achievement_candidates(limit, offset).await {
        Ok(r) => r,
        Err(e) => return (false, Vec::new(), e),
    };
    if !resp.success {
        return (
            false,
            Vec::new(),
            if resp.error.is_empty() {
                "failed to list achievement candidates".to_string()
            } else {
                resp.error
            },
        );
    }
    let body = serde_json::to_vec(&serde_json::json!({
        "success": true,
        "users": resp.users.iter().map(user_to_json).collect::<Vec<_>>(),
        "limit": limit,
        "offset": offset,
    }))
    .unwrap_or_default();
    (true, body, String::new())
}

async fn userdb_set_color_virtual_query(
    client: &SharedUserDbClient,
    sql: &str,
) -> (bool, Vec<u8>, String) {
    let payload: serde_json::Value = match serde_json::from_str(sql) {
        Ok(v) => v,
        Err(e) => return (false, Vec::new(), format!("Invalid set_color payload: {}", e)),
    };
    let color = match payload.get("color").and_then(|v| v.as_str()) {
        Some(c) => match normalize_user_color(c) {
            Some(normalized) => normalized,
            None => {
                return (
                    false,
                    Vec::new(),
                    "invalid color: use #rrggbb, #rgb, rgb(r,g,b), rgba(r,g,b,a), or reset".to_string(),
                )
            }
        },
        None => return (false, Vec::new(), "set_color requires a color".to_string()),
    };
    let field = payload
        .get("field")
        .and_then(|v| v.as_str())
        .unwrap_or("head_background_color");
    if field != "head_background_color" && field != "accent_color" && field != "name_color" {
        return (
            false,
            Vec::new(),
            "field must be 'head_background_color', 'accent_color' or 'name_color'".to_string(),
        );
    }
    let actor_ref = payload.get("actor").unwrap_or(&serde_json::Value::Null);
    let target_ref = payload.get("target").unwrap_or(&serde_json::Value::Null);
    let actor = match resolve_profile_user(client, actor_ref).await {
        Ok(u) => u,
        Err(e) => return (false, Vec::new(), format!("actor not found: {}", e)),
    };
    let target = match resolve_profile_user(client, target_ref).await {
        Ok(u) => u,
        Err(e) => return (false, Vec::new(), format!("target not found: {}", e)),
    };
    if actor.uuid7 != target.uuid7
        && !(actor.is_moderator || actor.is_admin || actor.is_owner)
    {
        return (
            false,
            Vec::new(),
            "permission denied: only moderators, admins, or owners may change another user's color"
                .to_string(),
        );
    }
    let resp = match field {
        "accent_color" => client.set_accent_color(&target.uuid7, &color).await,
        "head_background_color" => {
            client
                .set_head_background_color(&target.uuid7, &color)
                .await
        }
        _ => {
            client
                .write_user_value(&target.uuid7, "name_color", &color)
                .await
        }
    };
    let resp = match resp {
        Ok(r) => r,
        Err(e) => return (false, Vec::new(), e),
    };
    if !resp.success {
        return (
            false,
            Vec::new(),
            if resp.error.is_empty() {
                "failed to set color".to_string()
            } else {
                resp.error
            },
        );
    }
    let body = serde_json::to_vec(&serde_json::json!({
        "success": true,
        "uuid7": target.uuid7,
        "username": target.username,
        "field": field,
        "color": color,
    }))
    .unwrap_or_default();
    (true, body, String::new())
}

async fn userdb_get_user_config_virtual_query(
    client: &SharedUserDbClient,
    sql: &str,
) -> (bool, Vec<u8>, String) {
    let payload: serde_json::Value = match serde_json::from_str(sql) {
        Ok(v) => v,
        Err(e) => {
            return (
                false,
                Vec::new(),
                format!("Invalid get_user_config payload: {}", e),
            )
        }
    };
    let user = match resolve_profile_user(client, &payload).await {
        Ok(u) => u,
        Err(e) => return (false, Vec::new(), format!("target not found: {}", e)),
    };
    let config = match client.get_user_config(&user.uuid7).await {
        Ok(c) => c,
        Err(e) => return (false, Vec::new(), e),
    };
    let body = serde_json::to_vec(&serde_json::json!({
        "success": true,
        "uuid7": user.uuid7,
        "config": config,
    }))
    .unwrap_or_default();
    (true, body, String::new())
}

async fn userdb_update_user_config_virtual_query(
    client: &SharedUserDbClient,
    sql: &str,
) -> (bool, Vec<u8>, String) {
    let payload: serde_json::Value = match serde_json::from_str(sql) {
        Ok(v) => v,
        Err(e) => {
            return (
                false,
                Vec::new(),
                format!("Invalid update_user_config payload: {}", e),
            )
        }
    };
    let Some(patch) = payload.get("patch") else {
        return (
            false,
            Vec::new(),
            "update_user_config requires patch".to_string(),
        );
    };
    if !patch.is_object() {
        return (
            false,
            Vec::new(),
            "update_user_config patch must be a JSON object".to_string(),
        );
    }
    let user = match resolve_profile_user(client, &payload).await {
        Ok(u) => u,
        Err(e) => return (false, Vec::new(), format!("target not found: {}", e)),
    };
    let patch_json = patch.to_string();
    let resp = match client
        .write_user_value(&user.uuid7, USER_CONFIG_RESERVED_KEY, &patch_json)
        .await
    {
        Ok(r) => r,
        Err(e) => return (false, Vec::new(), e),
    };
    if !resp.success {
        return (
            false,
            Vec::new(),
            if resp.error.is_empty() {
                "failed to update user config".to_string()
            } else {
                resp.error
            },
        );
    }
    let merged_raw = resp.value.map(|v| v.value).unwrap_or_default();
    let config = match serde_json::from_str::<serde_json::Value>(&merged_raw) {
        Ok(v) if v.is_object() => v,
        _ => {
            return (
                false,
                Vec::new(),
                "user db returned an invalid config".to_string(),
            )
        }
    };
    let body = serde_json::to_vec(&serde_json::json!({
        "success": true,
        "uuid7": user.uuid7,
        "config": config,
    }))
    .unwrap_or_default();
    (true, body, String::new())
}

/// Resolve the actor for operator-issued `userdb_ban`/`userdb_timeout`: the
/// payload's actor uuid7 if present, else the engine's own timestamped actor id.
fn userdb_moderation_actor(payload: &serde_json::Value) -> String {
    if let Some(actor) = payload.get("actor") {
        if let Some(uuid) = actor
            .get("uuid7")
            .and_then(|v| v.as_str())
            .filter(|v| !v.is_empty())
        {
            return uuid.to_string();
        }
        if let Some(uuid) = actor.as_str().filter(|v| !v.is_empty()) {
            return uuid.to_string();
        }
    }
    if let Some(uuid) = payload
        .get("actor_uuid7")
        .and_then(|v| v.as_str())
        .filter(|v| !v.is_empty())
    {
        return uuid.to_string();
    }
    crate::actor_id::cockatiel_actor_id()
}

fn payload_str<'a>(payload: &'a serde_json::Value, key: &str) -> &'a str {
    payload.get(key).and_then(|v| v.as_str()).unwrap_or("")
}

#[allow(clippy::too_many_arguments)]
async fn userdb_virtual_query(
    client: &SharedUserDbClient,
    orchestrator: &crate::pipeline::PipelineOrchestrator,
    discovered_registry: &Arc<Mutex<ModuleRegistry>>,
    query_id: &str,
    sql: &str,
    ui_state: &Arc<Mutex<EngineState>>,
    requester: &str,
    peer_loopback: bool,
) -> (bool, Vec<u8>, String) {
    let payload: serde_json::Value = match serde_json::from_str(sql) {
        Ok(v) => v,
        Err(e) => return (false, Vec::new(), format!("Invalid userdb payload: {}", e)),
    };

    let outcome = match query_id {
        "userdb_add_user" => {
            let username = payload
                .get("username")
                .and_then(|v| v.as_str())
                .unwrap_or("");
            let channel = parse_channel_ref(payload.get("channel"));
            client.add_user(username, channel.as_ref()).await
        }
        "userdb_rename_user" => {
            let uuid7 = payload.get("uuid7").and_then(|v| v.as_str()).unwrap_or("");
            let username = payload
                .get("username")
                .and_then(|v| v.as_str())
                .unwrap_or("");
            if uuid7.is_empty() || username.trim().is_empty() {
                return (
                    false,
                    Vec::new(),
                    "userdb_rename_user requires uuid7 and a non-empty username".to_string(),
                );
            }
            client.set_username(uuid7, username).await
        }
        "userdb_delete_user" => {
            let uuid7 = payload.get("uuid7").and_then(|v| v.as_str()).unwrap_or("");
            let actor = payload
                .get("actor_uuid7")
                .and_then(|v| v.as_str())
                .unwrap_or("");
            let role = userdb_actor_perm(
                peer_loopback,
                payload
                    .get("actor_role")
                    .and_then(|v| v.as_str())
                    .unwrap_or("user"),
            );
            client.delete_user(uuid7, actor, &role).await
        }
        "userdb_add_score" => {
            let uuid7 = payload.get("uuid7").and_then(|v| v.as_str()).unwrap_or("");
            let delta = payload
                .get("delta")
                .and_then(|v| v.as_i64())
                .map(|d| d as i32)
                .unwrap_or(1);
            let reason = payload.get("reason").and_then(|v| v.as_str()).unwrap_or("");
            client.add_score(uuid7, delta, reason).await
        }
        "userdb_remove_score" => {
            let uuid7 = payload.get("uuid7").and_then(|v| v.as_str()).unwrap_or("");
            let delta = payload
                .get("delta")
                .and_then(|v| v.as_i64())
                .map(|d| d as i32)
                .unwrap_or(1);
            let reason = payload.get("reason").and_then(|v| v.as_str()).unwrap_or("");
            client.remove_score(uuid7, delta, reason).await
        }
        "userdb_add_channel" => {
            let uuid7 = payload.get("uuid7").and_then(|v| v.as_str()).unwrap_or("");
            let channel = parse_channel_ref(payload.get("channel"));
            client.add_channel(uuid7, channel.as_ref()).await
        }
        "userdb_remove_channel" => {
            let uuid7 = payload.get("uuid7").and_then(|v| v.as_str()).unwrap_or("");
            let platform = payload
                .get("platform")
                .and_then(|v| v.as_str())
                .unwrap_or("");
            let channel_id = payload
                .get("channel_id")
                .and_then(|v| v.as_str())
                .unwrap_or("");
            client.remove_channel(uuid7, platform, channel_id).await
        }
        "userdb_split_channel" => {
            // Detach a channel from its current user and create a NEW account
            // for it. Two sequential user-db ops: the split only makes sense if
            // the detach succeeded, so a failed remove is surfaced and the new
            // account is NOT created.
            let (uuid7, channel) = match parse_split_channel_payload(&payload) {
                Ok(v) => v,
                Err(e) => return (false, Vec::new(), e),
            };
            match client
                .remove_channel(&uuid7, &channel.platform, &channel.channel_id)
                .await
            {
                Ok(resp) if resp.success => {}
                Ok(resp) => {
                    let err = if resp.error.is_empty() {
                        "userdb_split_channel: remove_channel failed".to_string()
                    } else {
                        resp.error
                    };
                    return (false, Vec::new(), err);
                }
                Err(e) => return (false, Vec::new(), e),
            }
            let username = if channel.handle.is_empty() {
                channel.channel_id.clone()
            } else {
                channel.handle.clone()
            };
            client.add_user(&username, Some(&channel)).await
        }
        "userdb_get_user" => {
            let uuid7 = payload.get("uuid7").and_then(|v| v.as_str()).unwrap_or("");
            let platform = payload
                .get("platform")
                .and_then(|v| v.as_str())
                .unwrap_or("");
            let channel_id = payload
                .get("channel_id")
                .and_then(|v| v.as_str())
                .unwrap_or("");
            let handle = payload.get("handle").and_then(|v| v.as_str()).unwrap_or("");
            client.get_user(uuid7, platform, channel_id, handle).await
        }
        "userdb_list_users" => {
            let platform = payload
                .get("platform")
                .and_then(|v| v.as_str())
                .unwrap_or("");
            let limit = payload.get("limit").and_then(|v| v.as_i64()).unwrap_or(100) as i32;
            let offset = payload.get("offset").and_then(|v| v.as_i64()).unwrap_or(0) as i32;
            client.list_users(platform, limit, offset).await
        }
        "userdb_update_flags" => {
            let uuid7 = payload.get("uuid7").and_then(|v| v.as_str()).unwrap_or("");
            let flags = payload
                .get("flags")
                .and_then(|v| v.as_str())
                .unwrap_or("{}");
            client.update_flags(uuid7, flags).await
        }
        "userdb_set_roles" => {
            let uuid7 = payload.get("uuid7").and_then(|v| v.as_str()).unwrap_or("");
            let actor = payload
                .get("actor_uuid7")
                .and_then(|v| v.as_str())
                .unwrap_or("");
            let role = userdb_actor_perm(
                peer_loopback,
                payload
                    .get("actor_role")
                    .and_then(|v| v.as_str())
                    .unwrap_or("user"),
            );
            let sponsor = payload
                .get("is_sponsor")
                .and_then(|v| v.as_bool())
                .unwrap_or(false);
            let mod_ = payload
                .get("is_moderator")
                .and_then(|v| v.as_bool())
                .unwrap_or(false);
            let admin = payload
                .get("is_admin")
                .and_then(|v| v.as_bool())
                .unwrap_or(false);
            let owner = payload
                .get("is_owner")
                .and_then(|v| v.as_bool())
                .unwrap_or(false);
            client
                .set_roles(uuid7, actor, &role, sponsor, mod_, admin, owner)
                .await
        }
        "userdb_merge_users" => {
            // TEMPORARY account-merge bridge (see `MERGE_RESERVED_KEY`): tunnel
            // the merge through `write_user_value` under a reserved key until
            // the proto `MergeUsers` op ships. Validation failures return early.
            match build_merge_payload(&payload) {
                Ok((primary, value)) => {
                    client
                        .write_user_value(&primary, MERGE_RESERVED_KEY, &value)
                        .await
                }
                Err(e) => return (false, Vec::new(), e),
            }
        }
        "userdb_read_user_value" => {
            let uuid7 = payload.get("uuid7").and_then(|v| v.as_str()).unwrap_or("");
            let key = payload.get("key").and_then(|v| v.as_str()).unwrap_or("");
            client.read_user_value(uuid7, key).await
        }
        "userdb_write_user_value" => {
            let uuid7 = payload.get("uuid7").and_then(|v| v.as_str()).unwrap_or("");
            let key = payload.get("key").and_then(|v| v.as_str()).unwrap_or("");
            let value = payload.get("value").and_then(|v| v.as_str()).unwrap_or("");
            client.write_user_value(uuid7, key, value).await
        }
        "userdb_delete_user_value" => {
            let uuid7 = payload.get("uuid7").and_then(|v| v.as_str()).unwrap_or("");
            let key = payload.get("key").and_then(|v| v.as_str()).unwrap_or("");
            client.delete_user_value(uuid7, key).await
        }
        "userdb_list_user_values" => {
            let uuid7 = payload.get("uuid7").and_then(|v| v.as_str()).unwrap_or("");
            client.list_user_values(uuid7).await
        }
        // Mod commands: map to user DB operations.
        "userdb_merit" => {
            // { uuid7, reason? } → +1 score (merit)
            let uuid7 = payload.get("uuid7").and_then(|v| v.as_str()).unwrap_or("");
            let reason = payload.get("reason").and_then(|v| v.as_str()).unwrap_or("");
            client.add_score(uuid7, 1, reason).await
        }
        "userdb_demerit" => {
            // { uuid7, reason? } → -1 score (demerit)
            let uuid7 = payload.get("uuid7").and_then(|v| v.as_str()).unwrap_or("");
            let reason = payload.get("reason").and_then(|v| v.as_str()).unwrap_or("");
            client.remove_score(uuid7, 1, reason).await
        }
        "userdb_rate_user" => {
            // { uuid7, kind: "merit"|"demerit", reason? } → a real rating
            // recorded with the engine as the giver. Unlike the chat-command
            // route this is the operator acting from the TUI, so the giver is
            // the engine's own timestamped actor id (which intentionally
            // bypasses the per-giver 24h demerit cooldown).
            let uuid7 = payload.get("uuid7").and_then(|v| v.as_str()).unwrap_or("");
            let kind = payload.get("kind").and_then(|v| v.as_str()).unwrap_or("");
            let reason = payload.get("reason").and_then(|v| v.as_str()).unwrap_or("");
            let is_merit = match kind {
                "merit" => true,
                "demerit" => false,
                _ => {
                    return (
                        false,
                        Vec::new(),
                        format!(
                            "userdb_rate_user requires kind 'merit' or 'demerit', got '{}'",
                            kind
                        ),
                    );
                }
            };
            if uuid7.is_empty() {
                return (
                    false,
                    Vec::new(),
                    "userdb_rate_user requires uuid7".to_string(),
                );
            }
            let giver = crate::actor_id::cockatiel_actor_id();
            client
                .rate_user(&giver, uuid7, is_merit, "", "", reason)
                .await
        }
        "userdb_ban" => {
            let uuid7 = payload_str(&payload, "uuid7");
            if uuid7.is_empty() {
                return (false, Vec::new(), "userdb_ban requires uuid7".to_string());
            }
            let action = crate::moderation::ModAction {
                kind: crate::moderation::ModActionKind::Ban,
                target_uuid7: uuid7.to_string(),
                target_name: String::new(),
                target_handle: payload_str(&payload, "handle").to_string(),
                platform: payload_str(&payload, "platform").to_string(),
                channel_id: payload_str(&payload, "channel_id").to_string(),
                actor_uuid7: userdb_moderation_actor(&payload),
                reason: payload_str(&payload, "reason").to_string(),
                duration_secs: 0,
                timeline_event_id: payload_str(&payload, "timeline_event_id").to_string(),
                correlation_id: payload_str(&payload, "correlation_id").to_string(),
            };
            return crate::moderation::execute_mod_action(
                client,
                orchestrator,
                ui_state,
                discovered_registry,
                &action,
                "",
                false,
            )
            .await;
        }
        "userdb_block" => {
            // Global block: { platform?, handle?, uuid7?, reason, actor } → set
            // the user's "blocked" flag. The actor must be mod/admin/owner.
            let (target, actor_json) = match resolve_block_actor_and_target(
                client, &payload, ui_state, requester, query_id,
            )
            .await
            {
                Ok(v) => v,
                Err(e) => return (false, Vec::new(), e),
            };
            let reason = payload.get("reason").and_then(|v| v.as_str()).unwrap_or("");
            let resp = client.block_user(&target, reason, &actor_json).await;
            // Keep the engine's unconditional block cache in step: index the
            // blocked user's uuid7 + platform channels so their next message is
            // dropped even if it is never enriched. Only a confirmed success is
            // cached.
            if let Ok(r) = &resp
                && r.success
            {
                let channels = r
                    .user
                    .as_ref()
                    .map(|u| u.channels.as_slice())
                    .unwrap_or(&[]);
                orchestrator.mark_user_blocked(&target, channels);
            }
            resp
        }
        "userdb_unblock" => {
            // Global unblock: clears the user's "blocked" flag. Only an
            // actor's mod/admin/owner role is required; the clearing actor is
            // not recorded (the block is simply removed).
            let (target, _actor_json) = match resolve_block_actor_and_target(
                client, &payload, ui_state, requester, query_id,
            )
            .await
            {
                Ok(v) => v,
                Err(e) => return (false, Vec::new(), e),
            };
            let resp = client.unblock_user(&target).await;
            // Drop the user (and their platform aliases) from the cache.
            if let Ok(r) = &resp
                && r.success
            {
                let channels = r
                    .user
                    .as_ref()
                    .map(|u| u.channels.as_slice())
                    .unwrap_or(&[]);
                orchestrator.mark_user_unblocked(&target, channels);
            }
            resp
        }
        "userdb_timeout" => {
            let uuid7 = payload_str(&payload, "uuid7");
            if uuid7.is_empty() {
                return (false, Vec::new(), "userdb_timeout requires uuid7".to_string());
            }
            let duration_secs = payload
                .get("duration_secs")
                .and_then(|v| v.as_i64())
                .unwrap_or(300)
                .clamp(1, crate::moderation::MAX_TIMEOUT_SECS as i64) as i32;
            let action = crate::moderation::ModAction {
                kind: crate::moderation::ModActionKind::Timeout,
                target_uuid7: uuid7.to_string(),
                target_name: String::new(),
                target_handle: payload_str(&payload, "handle").to_string(),
                platform: payload_str(&payload, "platform").to_string(),
                channel_id: payload_str(&payload, "channel_id").to_string(),
                actor_uuid7: userdb_moderation_actor(&payload),
                reason: payload_str(&payload, "reason").to_string(),
                duration_secs,
                timeline_event_id: payload_str(&payload, "timeline_event_id").to_string(),
                correlation_id: payload_str(&payload, "correlation_id").to_string(),
            };
            return crate::moderation::execute_mod_action(
                client,
                orchestrator,
                ui_state,
                discovered_registry,
                &action,
                "",
                false,
            )
            .await;
        }
        _ => {
            return (
                false,
                Vec::new(),
                format!("Unknown userdb query: {}", query_id),
            );
        }
    };

    match outcome {
        Ok(resp) => {
            let json = userdb_response_to_json(&resp);
            (
                resp.success,
                json.into_bytes(),
                if resp.success {
                    String::new()
                } else {
                    resp.error.clone()
                },
            )
        }
        Err(e) => {
            log_event(ui_state, format!("[{}] UserDB error: {}", requester, e));
            (false, Vec::new(), e)
        }
    }
}

/// Whether `userdb_adjust_score` should scale a positive delta by the stream
/// streak/activity multiplier. Absent or `true` keeps the original behaviour
/// (the score-messages path); an explicit `false` skips it so an operator can
/// apply a raw delta. A non-boolean value falls back to the default (on).
fn use_score_multiplier(payload: &serde_json::Value) -> bool {
    payload
        .get("multiplier")
        .and_then(|v| v.as_bool())
        .unwrap_or(true)
}

/// Handle the `userdb_adjust_score` virtual query: apply a REAL arbitrary delta
/// to a user's `score` (no ±1 clamp, no user-db rating cooldown, no counter
/// inflation). Unlike `mod_merit`/`mod_demerit` it accepts any signed delta
/// and uses the user-db's dedicated score-only op.
///
/// Gate: the score-messages module, the predictions module, or the TUI control
/// surface may call it.
async fn userdb_adjust_score_virtual_query(
    db: &DatabaseManager,
    client: &SharedUserDbClient,
    stream_tracker: &SharedStreamTracker,
    sql: &str,
    ui_state: &Arc<Mutex<EngineState>>,
    requester: &str,
) -> (bool, Vec<u8>, String) {
    let payload: serde_json::Value = match serde_json::from_str(sql) {
        Ok(v) => v,
        Err(e) => {
            return (
                false,
                Vec::new(),
                format!("Invalid userdb_adjust_score payload: {}", e),
            );
        }
    };

    let delta = payload
        .get("delta")
        .and_then(|v| v.as_i64())
        .map(|d| d as i32)
        .unwrap_or(0);
    let reason = payload
        .get("reason")
        .and_then(|v| v.as_str())
        .unwrap_or("userdb_adjust_score");

    // Resolve the target user: prefer an explicit uuid7, else by (platform, handle).
    let explicit_uuid = payload.get("uuid7").and_then(|v| v.as_str()).unwrap_or("");
    let platform = payload
        .get("platform")
        .and_then(|v| v.as_str())
        .unwrap_or("");
    let handle = payload.get("handle").and_then(|v| v.as_str()).unwrap_or("");

    let uuid7 = if !explicit_uuid.is_empty() {
        explicit_uuid.to_string()
    } else if !platform.is_empty() && !handle.is_empty() {
        let resolved = match client.get_user("", platform, handle, handle).await {
            Ok(r) => r,
            Err(e) => return (false, Vec::new(), e),
        };
        if !resolved.success {
            log_event(
                ui_state,
                format!(
                    "[{}] userdb_adjust_score: target '{}' not found on '{}'",
                    requester, handle, platform
                ),
            );
            return (
                false,
                Vec::new(),
                format!("User '{}' not found on {}", handle, platform),
            );
        }
        let Some(user) = resolved.user else {
            return (
                false,
                Vec::new(),
                format!("User '{}' not found on {}", handle, platform),
            );
        };
        user.uuid7
    } else {
        return (
            false,
            Vec::new(),
            "userdb_adjust_score requires uuid7 or platform + handle".to_string(),
        );
    };

    // Record attendance under the CANONICAL uuid7 so the streak/activity
    // multiplier (which is looked up by canonical id, below) can match it. The
    // ingest-time `note_attendance` in the pipeline keys on whatever the adapter
    // put in `user_uuid7` — often the raw platform login, not the canonical
    // uuid7 — so without this the multiplier lookup always misses and the
    // streak/activity bonus is silently dropped.
    let (first_attendance, stream_uuid) = {
        let mut tracker = stream_tracker.lock().unwrap();
        let first = tracker.note_attendance(&uuid7, now_ms());
        (first, tracker.current_stream_uuid.clone())
    };
    // Mirror the first attendance in an open stream to the user DB (idempotent
    // per user + stream). Fire-and-forget so a slow user DB never stalls the
    // score path.
    if first_attendance
        && let Some(stream_uuid) = stream_uuid
        && !stream_uuid.is_empty()
    {
        let client = client.clone();
        let user_uuid7 = uuid7.clone();
        tokio::spawn(async move {
            match client
                .record_stream_attendance(&user_uuid7, &stream_uuid)
                .await
            {
                Ok(resp) if !resp.success => eprintln!(
                    "[attendance] record_stream_attendance failed for {}: {}",
                    user_uuid7, resp.error
                ),
                Err(e) => eprintln!(
                    "[attendance] record_stream_attendance failed for {}: {}",
                    user_uuid7, e
                ),
                _ => {}
            }
        });
    }

    if delta == 0 {
        let json = serde_json::json!({ "success": true, "uuid7": uuid7, "delta": 0 }).to_string();
        return (true, json.into_bytes(), String::new());
    }

    // Scale a POSITIVE delta by the user's stream streak x activity multiplier.
    // The user-db proto is external and cannot carry a multiplier, so it is
    // computed and applied here. Negative/zero deltas (penalties, no-ops) are
    // left exactly as the caller sent them — and an explicit
    // `"multiplier": false` skips the scaling entirely so an operator can apply
    // a raw delta.
    let (delta, streak_count, combined) = if use_score_multiplier(&payload) {
        let (streak_count, combined) = stream_tracker.lock().unwrap().multiplier(&uuid7, now_ms());
        (apply_multiplier(delta, combined), streak_count, combined)
    } else {
        (delta, 0, 1.0)
    };

    let outcome = client.adjust_score_only(&uuid7, delta, reason).await;

    match outcome {
        Ok(resp) => {
            if resp.success {
                crate::database::archive_score(
                    db,
                    &platform,
                    &uuid7,
                    "message",
                    delta,
                    reason,
                )
                .await;
            }
            log_event(
                ui_state,
                format!(
                    "[{}] userdb_adjust_score {} (streak {} x{:.1}) -> {}",
                    requester, delta, streak_count, combined, uuid7
                ),
            );
            let json = userdb_response_to_json(&resp);
            (
                resp.success,
                json.into_bytes(),
                if resp.success {
                    String::new()
                } else {
                    resp.error.clone()
                },
            )
        }
        Err(e) => {
            log_event(
                ui_state,
                format!("[{}] userdb_adjust_score error: {}", requester, e),
            );
            (false, Vec::new(), e)
        }
    }
}

/// Handle the `prediction_get_score` virtual query: read a user's CURRENT
/// score before the predictions module places a bet.
///
/// The payload is uuid-only: `{ "uuid7": "<user uuid7>" }` — the brain passes
/// the actor's `chat.user_uuid7` directly, no platform + handle resolution.
/// On success the answer is `{ "uuid7": "...", "score": <i64> }`; a missing or
/// unknown user is an error, in the same style as `userdb_adjust_score`.
async fn prediction_get_score_virtual_query(
    client: &SharedUserDbClient,
    sql: &str,
) -> (bool, Vec<u8>, String) {
    let payload: serde_json::Value = match serde_json::from_str(sql) {
        Ok(v) => v,
        Err(e) => {
            return (
                false,
                Vec::new(),
                format!("Invalid prediction_get_score payload: {}", e),
            );
        }
    };

    let uuid7 = payload.get("uuid7").and_then(|v| v.as_str()).unwrap_or("");
    if uuid7.is_empty() {
        return (
            false,
            Vec::new(),
            "prediction_get_score requires uuid7".to_string(),
        );
    }

    let resolved = match client.get_user(uuid7, "", "", "").await {
        Ok(r) => r,
        Err(e) => return (false, Vec::new(), e),
    };
    if !resolved.success {
        return (false, Vec::new(), format!("User '{}' not found", uuid7));
    }
    let Some(user) = resolved.user else {
        return (false, Vec::new(), format!("User '{}' not found", uuid7));
    };

    let json = serde_json::json!({ "uuid7": user.uuid7, "score": user.score }).to_string();
    (true, json.into_bytes(), String::new())
}

/// Read the engine's in-memory per-channel viewer/member counts, as pushed by
/// the platform adapters. Returns a JSON object of every known
/// platform+channel with its current `viewers`, `is_live`, `title` and
/// `updated_at`. Open to every authenticated module — the data is public
/// stream information. The optional `sql` body may filter with
/// `{"platform": "twitch"}`.
fn channel_viewers_virtual_query(
    channel_stats: &SharedChannelStats,
    sql: &str,
) -> (bool, Vec<u8>, String) {
    let filter: Option<String> = match serde_json::from_str::<serde_json::Value>(sql) {
        Ok(v) => v
            .get("platform")
            .and_then(|p| p.as_str())
            .map(|p| p.to_string()),
        Err(_) => None,
    };

    let entries: Vec<serde_json::Value> = {
        let stats = channel_stats.lock().unwrap();
        stats
            .values()
            .filter(|e| filter.as_deref().is_none_or(|p| e.platform == p))
            .map(|e| {
                serde_json::json!({
                    "platform": e.platform,
                    "channel": e.channel,
                    "viewers": e.viewers,
                    "is_live": e.is_live,
                    "title": e.title,
                    "updated_at": e.updated_at,
                })
            })
            .collect()
    };

    let json = serde_json::json!({ "channels": entries }).to_string();
    (true, json.into_bytes(), String::new())
}

/// Store the `stream-leaderboard` module's latest ranking report.
fn leaderboard_report(store: &SharedLeaderboard, sql: &str) -> QueryOutcome {
    match serde_json::from_str::<serde_json::Value>(sql) {
        Ok(value) => {
            *store.lock().unwrap() = Some(value);
            QueryOutcome::success(b"{\"success\":true}".to_vec())
        }
        Err(e) => QueryOutcome::denied(format!("leaderboard_report: invalid JSON: {e}")),
    }
}

/// Serve the cached leaderboard report (or an empty one before any report).
fn leaderboard_read(store: &SharedLeaderboard) -> QueryOutcome {
    let current = store.lock().unwrap().clone();
    let value = current.unwrap_or_else(|| serde_json::json!({ "entries": [] }));
    QueryOutcome::success(value.to_string().into_bytes())
}

fn now_ms() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0)
}

/// Merge a `stream_control` payload into the schedule, bump the revision, drop
/// stale adapter statuses (a new revision invalidates them), persist, and return
/// the new schedule JSON. Absent keys leave the current value.
fn stream_control_write(store: &SharedStreamSchedule, sql: &str) -> QueryOutcome {
    let payload: serde_json::Value = match serde_json::from_str(sql) {
        Ok(v) => v,
        Err(e) => return QueryOutcome::denied(format!("stream_control: invalid JSON: {e}")),
    };
    let mut st = store.lock().unwrap();
    if let Some(t) = payload.get("title").and_then(|v| v.as_str()) {
        st.control.title = t.to_string();
    }
    if let Some(ms) = payload.get("scheduled_start_ms").and_then(|v| v.as_i64()) {
        st.control.scheduled_start_ms = ms;
    }
    if let Some(p) = payload.get("thumbnail_path").and_then(|v| v.as_str()) {
        st.control.thumbnail_path = p.to_string();
    }
    st.control.revision = st.control.revision.wrapping_add(1);
    st.control.updated_at_ms = now_ms();
    st.statuses.clear();
    let json = st.to_json();
    save_schedule(&st);
    QueryOutcome::success(json.to_string().into_bytes())
}

/// Serve the current schedule (control + adapter statuses) to the caller.
fn stream_schedule_read(store: &SharedStreamSchedule) -> QueryOutcome {
    let st = store.lock().unwrap();
    QueryOutcome::success(st.to_json().to_string().into_bytes())
}

/// Record an adapter's report of applying a `stream_control` revision.
fn stream_control_status_write(store: &SharedStreamSchedule, sql: &str) -> QueryOutcome {
    let payload: serde_json::Value = match serde_json::from_str(sql) {
        Ok(v) => v,
        Err(e) => return QueryOutcome::denied(format!("stream_control_status: invalid JSON: {e}")),
    };
    let platform = payload
        .get("platform")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();
    if platform.is_empty() {
        return QueryOutcome::denied("stream_control_status: missing 'platform'");
    }
    let status = StreamControlStatus {
        platform: platform.clone(),
        revision: payload
            .get("revision")
            .and_then(|v| v.as_u64())
            .unwrap_or(0),
        ok: payload.get("ok").and_then(|v| v.as_bool()).unwrap_or(false),
        message: payload
            .get("message")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string(),
        applied_at_ms: now_ms(),
    };
    let mut st = store.lock().unwrap();
    st.statuses.insert(platform, status);
    QueryOutcome::success(b"{\"success\":true}".to_vec())
}

/// Store the latest platform-poll command and return the engine revision.
fn platform_poll_command_write(store: &SharedPlatformPolls, sql: &str) -> QueryOutcome {
    let mut st = store.lock().unwrap();
    match st.apply_command(sql, now_ms()) {
        Ok(revision) => QueryOutcome::success(
            serde_json::json!({ "ok": true, "revision": revision })
                .to_string()
                .into_bytes(),
        ),
        Err(e) => QueryOutcome::denied(format!("platform_poll_command: {e}")),
    }
}

/// Serve the latest platform-poll command (or the zero sentinel) to adapters.
fn platform_poll_control_read(store: &SharedPlatformPolls) -> QueryOutcome {
    let json = store.lock().unwrap().control_json();
    QueryOutcome::success(json.to_string().into_bytes())
}

/// Record an adapter's latest report for a `(platform, poll_id)`.
fn platform_poll_report_write(store: &SharedPlatformPolls, sql: &str) -> QueryOutcome {
    let mut st = store.lock().unwrap();
    match st.apply_report(sql) {
        Ok(()) => QueryOutcome::success(br#"{"ok":true}"#.to_vec()),
        Err(e) => QueryOutcome::denied(format!("platform_poll_report: {e}")),
    }
}

/// Serve stored adapter reports, optionally filtered by local poll id.
fn platform_poll_status_read(store: &SharedPlatformPolls, sql: &str) -> QueryOutcome {
    let poll_id = if sql.trim().is_empty() {
        None
    } else {
        let payload: serde_json::Value = match serde_json::from_str(sql) {
            Ok(v) => v,
            Err(e) => return QueryOutcome::denied(format!("platform_poll_status: invalid JSON: {e}")),
        };
        payload
            .get("poll_id")
            .and_then(|v| v.as_str())
            .filter(|id| !id.is_empty())
            .map(str::to_string)
    };
    let json = store.lock().unwrap().status_json(poll_id.as_deref());
    QueryOutcome::success(json.to_string().into_bytes())
}

/// Persist the control (not the statuses — those are transient) to disk.
fn save_schedule(st: &StreamSchedule) {
    let Some(path) = &st.persist_path else { return };
    let value = serde_json::json!({
        "title": st.control.title,
        "scheduled_start_ms": st.control.scheduled_start_ms,
        "thumbnail_path": st.control.thumbnail_path,
        "revision": st.control.revision,
        "updated_at_ms": st.control.updated_at_ms,
    });
    if let Ok(pretty) = serde_json::to_string_pretty(&value) {
        let _ = std::fs::write(path, pretty);
    }
}

/// Handle a `mod_*` virtual query from an adapter (e.g. a mod typing a command
/// in chat). The adapter identifies the target by platform + handle; the engine
/// resolves the user DB record and applies the action.
/// Query IDs: mod_merit, mod_demerit, mod_ban, mod_timeout, mod_kick,
/// mod_unban, mod_untimeout.
///
/// The actor (the human triggering the action) MUST be verified against the
/// user database before any privileged action runs; a missing or unauthorized
/// actor is rejected. The only exception is the SYSTEM path: the automated
/// scorer module ("score-messages") applies ±1 score deltas (mod_merit /
/// mod_demerit) without a human actor.
#[allow(clippy::too_many_arguments)]
async fn mod_virtual_query(
    client: &SharedUserDbClient,
    db: &DatabaseManager,
    orchestrator: &crate::pipeline::PipelineOrchestrator,
    ui_state: &Arc<Mutex<EngineState>>,
    discovered_registry: &Arc<Mutex<ModuleRegistry>>,
    query_id: &str,
    sql: &str,
    requester: &str,
    permissions: &[String],
) -> (bool, Vec<u8>, String) {
    let payload: serde_json::Value = match serde_json::from_str(sql) {
        Ok(v) => v,
        Err(e) => return (false, Vec::new(), format!("Invalid mod payload: {}", e)),
    };

    // ── Actor verification ──────────────────────────────────────────────
    // The optional `actor` object is { "platform", "handle", "uuid7" }.
    let actor = payload.get("actor").filter(|a| !a.is_null());
    let (actor_uuid7, actor_handle, actor_platform, actor_user) = match actor {
        Some(actor) => {
            let actor_uuid = actor.get("uuid7").and_then(|v| v.as_str()).unwrap_or("");
            let actor_platform = actor.get("platform").and_then(|v| v.as_str()).unwrap_or("");
            let actor_handle = actor.get("handle").and_then(|v| v.as_str()).unwrap_or("");
            let resolved = if !actor_uuid.is_empty() {
                client.get_user(actor_uuid, "", "", "").await
            } else {
                client.get_user("", actor_platform, "", actor_handle).await
            };
            let resolved = match resolved {
                Ok(r) => r,
                Err(e) => return (false, Vec::new(), format!("Actor lookup failed: {}", e)),
            };
            let Some(user) = resolved.user else {
                let actor_where = if actor_platform.is_empty() {
                    String::new()
                } else {
                    format!(" on {}", actor_platform)
                };
                log_event(
                    ui_state,
                    format!(
                        "[{}] {} denied: actor '{}{}' not found in user DB",
                        requester, query_id, actor_handle, actor_where
                    ),
                );
                return (
                    false,
                    Vec::new(),
                    "permission denied: actor is not a moderator/admin/owner".to_string(),
                );
            };
            if !(user.is_moderator || user.is_admin || user.is_owner) {
                log_event(
                    ui_state,
                    format!(
                        "[{}] {} denied: actor '{}' lacks a mod/admin/owner role",
                        requester, query_id, user.username
                    ),
                );
                return (
                    false,
                    Vec::new(),
                    "permission denied: actor is not a moderator/admin/owner".to_string(),
                );
            }
            let handle = if actor_handle.trim().is_empty() {
                user.username.clone()
            } else {
                actor_handle.to_string()
            };
            let platform = if actor_platform.trim().is_empty() {
                user.channels
                    .first()
                    .map(|channel| channel.platform.clone())
                    .unwrap_or_default()
            } else {
                actor_platform.to_string()
            };
            (user.uuid7.clone(), handle, platform, Some(user))
        }
        None => {
            // SYSTEM path: the automated scorer applies ±1 score deltas for
            // every message. No other mod_* action may run without an actor.
            // The scorer is identified by its declared rating permission, not
            // by name, so a renamed/forked scorer works the same way.
            let required = match query_id {
                "mod_merit" => Some("chat:merit"),
                "mod_demerit" => Some("chat:demerit"),
                _ => None,
            };
            if !required.is_some_and(|permission| crate::has_permission(permissions, permission)) {
                log_event(
                    ui_state,
                    format!(
                        "[{}] {} denied: missing actor (module '{}')",
                        requester, query_id, requester
                    ),
                );
                return (
                    false,
                    Vec::new(),
                    "permission denied: missing actor".to_string(),
                );
            }
            (
                String::new(),
                format!("system:{}", requester),
                String::new(),
                None,
            )
        }
    };

    let platform = payload_str(&payload, "platform");
    let handle = payload_str(&payload, "handle");
    let reason = payload_str(&payload, "reason");
    let channel_id = payload_str(&payload, "channel_id");
    let timeline_event_id = payload_str(&payload, "timeline_event_id");
    let correlation_id = payload_str(&payload, "correlation_id");
    let duration_secs = payload
        .get("duration_secs")
        .and_then(|v| v.as_i64())
        .unwrap_or(300)
        .clamp(1, crate::moderation::MAX_TIMEOUT_SECS as i64) as i32;
    let explicit_uuid = payload_str(&payload, "uuid7");
    let action_kind = crate::moderation::ModActionKind::from_query_id(query_id);

    // Resolve the target user: prefer an explicit uuid7, else exact
    // (platform, handle) lookup.
    let mut target_user = if !explicit_uuid.is_empty() {
        match client.get_user(explicit_uuid, "", "", "").await {
            Ok(resp) => resp.user,
            Err(e) => return (false, Vec::new(), format!("Target lookup failed: {}", e)),
        }
    } else if !platform.is_empty() && !handle.is_empty() {
        match client.get_user("", platform, "", handle).await {
            Ok(resp) => resp.user.filter(|user| {
                platform.is_empty()
                    || user
                        .channels
                        .iter()
                        .any(|channel| channel.platform.eq_ignore_ascii_case(platform))
            }),
            Err(e) => return (false, Vec::new(), format!("Target lookup failed: {}", e)),
        }
    } else {
        return (
            false,
            Vec::new(),
            "mod query requires uuid7 or platform + handle".to_string(),
        );
    };

    let skip_fuzzy = matches!(
        action_kind,
        Some(
            crate::moderation::ModActionKind::Unban
                | crate::moderation::ModActionKind::Untimeout
        )
    );
    if target_user.is_none() && explicit_uuid.is_empty() && !skip_fuzzy
        && let Some(kind) = action_kind
    {
            let matches = match crate::moderation::find_fuzzy_users(client, platform, handle).await
            {
                Ok(users) => users,
                Err(e) => return (false, Vec::new(), e),
            };
            match matches.len() {
                0 => {
                    let message = format!("User '{}' not found on {}", handle, platform);
                    log_event(
                        ui_state,
                        format!(
                            "[{}] mod: target '{}' not found on '{}'",
                            requester, handle, platform
                        ),
                    );
                    if !channel_id.trim().is_empty() {
                        crate::engine_reply_to_platform(
                            orchestrator,
                            ui_state,
                            discovered_registry,
                            platform,
                            channel_id,
                            &message,
                        )
                        .await;
                    }
                    return (false, Vec::new(), message);
                }
                1 => {
                    let matched = matches.into_iter().next().unwrap();
                    if let Some(actor_user) = &actor_user
                        && let Err(e) =
                            crate::moderation::check_moderation_hierarchy(actor_user, &matched)
                    {
                        log_event(
                            ui_state,
                            format!("[{}] {} denied: {}", requester, query_id, e),
                        );
                        return (false, Vec::new(), e);
                    }
                    if channel_id.trim().is_empty() {
                        return (
                            false,
                            Vec::new(),
                            "fuzzy match requires a chat channel for confirmation".to_string(),
                        );
                    }
                    let target_name = crate::moderation::display_name(&matched, handle);
                    let target_handle = crate::moderation::platform_handle(&matched, platform)
                        .unwrap_or_else(|| handle.to_string());
                    let last_message = db
                        .last_message_at_ms(&matched.uuid7)
                        .await
                        .unwrap_or(None);
                    let now_instant = Instant::now();
                    let confirm_secs = crate::moderation::MOD_CONFIRM_TIMEOUT_SECS;
                    let prompt = crate::moderation::format_confirmation_prompt(
                        kind.verb(),
                        &target_name,
                        platform,
                        last_message,
                        now_ms(),
                        confirm_secs,
                    );
                    let pending = crate::moderation::PendingMod {
                        requester: requester.to_string(),
                        action: query_id.to_string(),
                        target_uuid7: matched.uuid7.clone(),
                        target_handle,
                        target_username: target_name,
                        platform: platform.to_string(),
                        channel_id: channel_id.to_string(),
                        actor_uuid7: actor_uuid7.clone(),
                        actor_username: actor_handle.clone(),
                        actor_platform: actor_platform.clone(),
                        reason: reason.to_string(),
                        duration_secs,
                        expires_at: now_instant + Duration::from_secs(confirm_secs),
                    };
                    ui_state
                        .lock()
                        .unwrap()
                        .pending_mod_confirmations
                        .insert(platform, channel_id, pending, now_instant);
                    crate::engine_reply_to_platform(
                        orchestrator,
                        ui_state,
                        discovered_registry,
                        platform,
                        channel_id,
                        &prompt,
                    )
                    .await;
                    log_event(
                        ui_state,
                        format!(
                            "[{}] {} awaiting confirmation for '{}' on {}",
                            requester, query_id, handle, platform
                        ),
                    );
                    let blob = serde_json::json!({ "pending_confirmation": true })
                        .to_string()
                        .into_bytes();
                    return (true, blob, String::new());
                }
                total => {
                    let mut names: Vec<String> = matches
                        .iter()
                        .map(|user| crate::moderation::display_name(user, handle))
                        .collect();
                    let truncated = names.len() > 10;
                    names.truncate(10);
                    let mut listing = names.join(", ");
                    if truncated {
                        listing.push_str(&format!(", … (+{} more)", total - 10));
                    }
                    let message = format!(
                        "Multiple users match '{}' on {}: {} — be more specific.",
                        handle, platform, listing
                    );
                    log_event(ui_state, format!("[{}] {}: {}", requester, query_id, message));
                    if !channel_id.trim().is_empty() {
                        crate::engine_reply_to_platform(
                            orchestrator,
                            ui_state,
                            discovered_registry,
                            platform,
                            channel_id,
                            &message,
                        )
                        .await;
                    }
                    return (false, Vec::new(), "ambiguous match".to_string());
                }
            }
    }

    let Some(target) = target_user.take() else {
        let message = if explicit_uuid.is_empty() {
            format!("User '{}' not found on {}", handle, platform)
        } else {
            format!("User '{}' not found", explicit_uuid)
        };
        log_event(
            ui_state,
            format!("[{}] mod: {}", requester, message),
        );
        if skip_fuzzy && !channel_id.trim().is_empty() {
            crate::engine_reply_to_platform(
                orchestrator,
                ui_state,
                discovered_registry,
                platform,
                channel_id,
                &message,
            )
            .await;
        }
        return (false, Vec::new(), message);
    };

    if let Some(actor_user) = &actor_user
        && let Err(e) = crate::moderation::check_moderation_hierarchy(actor_user, &target)
    {
        log_event(
            ui_state,
            format!("[{}] {} denied: {}", requester, query_id, e),
        );
        return (false, Vec::new(), e);
    }

    match action_kind {
        None => {
            let outcome = match query_id {
                "mod_merit" => client.add_score(&target.uuid7, 1, reason).await,
                "mod_demerit" => client.remove_score(&target.uuid7, 1, reason).await,
                _ => {
                    return (
                        false,
                        Vec::new(),
                        format!("Unknown mod query: {}", query_id),
                    );
                }
            };
            match outcome {
                Ok(resp) => {
                    log_event(
                        ui_state,
                        format!(
                            "[{}] {} by {} -> {} (actor={})",
                            requester, query_id, actor_handle, handle, actor_uuid7
                        ),
                    );
                    let json = userdb_response_to_json(&resp);
                    (
                        resp.success,
                        json.into_bytes(),
                        if resp.success {
                            String::new()
                        } else {
                            resp.error.clone()
                        },
                    )
                }
                Err(e) => {
                    log_event(
                        ui_state,
                        format!("[{}] Mod command error: {}", requester, e),
                    );
                    (false, Vec::new(), e)
                }
            }
        }
        Some(kind) => {
            let action = crate::moderation::ModAction {
                kind,
                target_uuid7: target.uuid7.clone(),
                target_name: crate::moderation::display_name(&target, handle),
                target_handle: crate::moderation::platform_handle(&target, platform)
                    .unwrap_or_else(|| handle.to_string()),
                platform: platform.to_string(),
                channel_id: channel_id.to_string(),
                actor_uuid7: actor_uuid7.clone(),
                reason: reason.to_string(),
                duration_secs,
                timeline_event_id: timeline_event_id.to_string(),
                correlation_id: correlation_id.to_string(),
            };
            let outcome = crate::moderation::execute_mod_action(
                client,
                orchestrator,
                ui_state,
                discovered_registry,
                &action,
                requester,
                true,
            )
            .await;
            log_event(
                ui_state,
                format!(
                    "[{}] {} by {} -> {} (actor={})",
                    requester, query_id, actor_handle, handle, actor_uuid7
                ),
            );
            outcome
        }
    }
}

/// Handle a `chat_merit` / `chat_demerit` virtual query from the merit /
/// demerit command modules. Unlike `mod_*`, the actor does NOT need mod
/// status — any verified user may rate another user. The user-db enforces the
/// 24h demerit cooldown atomically (rating_history); a denial returns
/// success=false with the cooldown reason.
async fn chat_rating_virtual_query(
    db: &DatabaseManager,
    client: &SharedUserDbClient,
    query_id: &str,
    sql: &str,
    ui_state: &Arc<Mutex<EngineState>>,
    requester: &str,
    permissions: &[String],
) -> (bool, Vec<u8>, String) {
    // Gate to the rating capability so no random module can fake ratings. The
    // permission (not the module's name) decides, so a renamed or forked
    // merit/demerit module is admitted when it declares the right one.
    let expected = if query_id == "chat_merit" {
        "chat:merit"
    } else {
        "chat:demerit"
    };
    if !crate::has_permission(permissions, expected) {
        log_event(
            ui_state,
            format!(
                "[{}] {} denied: module lacks the '{}' permission",
                requester, query_id, expected
            ),
        );
        return (
            false,
            Vec::new(),
            format!("{} denied: missing '{}' permission", query_id, expected),
        );
    }

    let payload: serde_json::Value = match serde_json::from_str(sql) {
        Ok(v) => v,
        Err(e) => return (false, Vec::new(), format!("Invalid rating payload: {}", e)),
    };

    // Actor (the giver) — resolve + require existence (ANY role is fine).
    let actor = payload.get("actor").filter(|a| !a.is_null());
    let Some(actor) = actor else {
        return (false, Vec::new(), "rating requires an actor".to_string());
    };
    let actor_uuid = actor.get("uuid7").and_then(|v| v.as_str()).unwrap_or("");
    let actor_platform = actor.get("platform").and_then(|v| v.as_str()).unwrap_or("");
    let actor_handle = actor.get("handle").and_then(|v| v.as_str()).unwrap_or("");
    let giver_uuid7 = if !actor_uuid.is_empty() {
        actor_uuid.to_string()
    } else if !actor_platform.is_empty() && !actor_handle.is_empty() {
        match client
            .get_user("", actor_platform, actor_handle, actor_handle)
            .await
        {
            Ok(resp) if resp.success && resp.user.is_some() => resp.user.unwrap().uuid7,
            Ok(_) => {
                log_event(
                    ui_state,
                    format!(
                        "[{}] rating denied: giver '{}' not found",
                        requester, actor_handle
                    ),
                );
                return (
                    false,
                    Vec::new(),
                    format!("giver '{}' not found on {}", actor_handle, actor_platform),
                );
            }
            Err(e) => return (false, Vec::new(), format!("giver lookup failed: {}", e)),
        }
    } else {
        return (
            false,
            Vec::new(),
            "rating actor requires uuid7 or platform+handle".to_string(),
        );
    };

    // Target (the recipient) — resolve by uuid7 or platform + handle.
    let platform = payload
        .get("platform")
        .and_then(|v| v.as_str())
        .unwrap_or("");
    let handle = payload.get("handle").and_then(|v| v.as_str()).unwrap_or("");
    let reason = payload.get("reason").and_then(|v| v.as_str()).unwrap_or("");
    let explicit_uuid = payload.get("uuid7").and_then(|v| v.as_str()).unwrap_or("");
    let recipient_uuid7 = if !explicit_uuid.is_empty() {
        explicit_uuid.to_string()
    } else if !platform.is_empty() && !handle.is_empty() {
        match client.get_user("", platform, handle, handle).await {
            Ok(resp) if resp.success && resp.user.is_some() => resp.user.unwrap().uuid7,
            Ok(_) => {
                log_event(
                    ui_state,
                    format!(
                        "[{}] rating denied: target '{}' not found",
                        requester, handle
                    ),
                );
                return (
                    false,
                    Vec::new(),
                    format!("target '{}' not found on {}", handle, platform),
                );
            }
            Err(e) => return (false, Vec::new(), format!("target lookup failed: {}", e)),
        }
    } else {
        return (
            false,
            Vec::new(),
            "rating requires uuid7 or platform+handle".to_string(),
        );
    };

    if recipient_uuid7 == giver_uuid7 {
        return (false, Vec::new(), "you cannot rate yourself".to_string());
    }

    let is_merit = query_id == "chat_merit";
    match client
        .rate_user(
            &giver_uuid7,
            &recipient_uuid7,
            is_merit,
            platform,
            handle,
            reason,
        )
        .await
    {
        Ok(resp) => {
            if resp.success {
                crate::database::archive_score(
                    db,
                    &platform,
                    &recipient_uuid7,
                    if is_merit { "merit" } else { "demerit" },
                    if is_merit { 1 } else { -1 },
                    &reason,
                )
                .await;
                log_event(
                    ui_state,
                    format!("[{}] {} applied to '{}'", requester, query_id, handle),
                );
                (true, resp.message.into_bytes(), String::new())
            } else {
                // Cooldown denial — surface the reason to the module (it logs it).
                let err = if resp.error.is_empty() {
                    resp.message
                } else {
                    resp.error
                };
                log_event(
                    ui_state,
                    format!("[{}] {} denied: {}", requester, query_id, err),
                );
                (false, Vec::new(), err)
            }
        }
        Err(e) => (false, Vec::new(), format!("rating failed: {}", e)),
    }
}

/// Handle a `chat_verify_identity` virtual query from the terminal chat module.
/// This is the identity bootstrap / write-through path: term-chat sends the
/// platform identity it just authenticated and the roles the platform vouches
/// for. The engine creates-or-finds the user and elevates their roles to the
/// union of existing + verified roles (ELEVATE, never revoke).
async fn chat_verify_identity_virtual_query(
    client: &SharedUserDbClient,
    sql: &str,
    ui_state: &Arc<Mutex<EngineState>>,
    module_name: &str,
    permissions: &[String],
) -> (bool, Vec<u8>, String) {
    if !crate::may_write_identity(permissions) {
        log_event(
            ui_state,
            format!(
                "[{}] chat_verify_identity denied: module lacks the 'identity:write' permission",
                module_name
            ),
        );
        return (
            false,
            Vec::new(),
            "access denied: missing 'identity:write' permission".to_string(),
        );
    }

    let payload: serde_json::Value = match serde_json::from_str(sql) {
        Ok(v) => v,
        Err(e) => {
            return (
                false,
                Vec::new(),
                format!("Invalid chat_verify_identity payload: {}", e),
            );
        }
    };

    let platform = payload
        .get("platform")
        .and_then(|v| v.as_str())
        .unwrap_or("");
    let handle = payload.get("handle").and_then(|v| v.as_str()).unwrap_or("");

    // Create-or-find the user keyed by channel (the service already does
    // find-by-channel and returns the existing record).
    let channel = parse_channel_ref(Some(&serde_json::json!({
        "platform": platform,
        "channel_id": "",
        "handle": handle,
    })));
    let add_resp = match client.add_user(handle, channel.as_ref()).await {
        Ok(r) => r,
        Err(e) => {
            log_event(
                ui_state,
                format!("[{}] chat_verify_identity userdb error: {}", module_name, e),
            );
            return (false, Vec::new(), e);
        }
    };
    if !add_resp.success {
        return (false, Vec::new(), add_resp.error.clone());
    }
    let Some(user) = add_resp.user else {
        return (
            false,
            Vec::new(),
            "chat_verify_identity: no user returned".to_string(),
        );
    };

    // term-chat asserts its platform-verified roles as booleans under
    // `verified_roles`. The engine must NOT union those onto the stored record
    // (that can never revoke — and a self-asserted login_kick handle would
    // stick elevated roles onto the matching stored user forever). Set each
    // role EXACTLY from the claim so a role that is no longer asserted is
    // revoked (straight assignment, never AND/OR with the stored value).
    // When the payload carries no verified_roles at all, preserve the stored
    // roles (previous behavior) but surface a warning — the claim is untrusted.
    let verified_roles = payload.get("verified_roles");
    let (is_sponsor, is_moderator, is_admin, is_owner) = match verified_roles {
        Some(verified) if verified.is_object() => (
            verified
                .get("is_sponsor")
                .and_then(|v| v.as_bool())
                .unwrap_or(false),
            verified
                .get("is_moderator")
                .and_then(|v| v.as_bool())
                .unwrap_or(false),
            verified
                .get("is_admin")
                .and_then(|v| v.as_bool())
                .unwrap_or(false),
            verified
                .get("is_owner")
                .and_then(|v| v.as_bool())
                .unwrap_or(false),
        ),
        _ => {
            log_event(
                ui_state,
                format!(
                    "[{}] chat_verify_identity: payload for '{}' on '{}' carries no verified_roles — preserving stored roles (unverified claim)",
                    module_name, handle, platform
                ),
            );
            (
                user.is_sponsor,
                user.is_moderator,
                user.is_admin,
                user.is_owner,
            )
        }
    };

    let set_resp = match client
        .set_roles(
            &user.uuid7,
            "",
            "owner",
            is_sponsor,
            is_moderator,
            is_admin,
            is_owner,
        )
        .await
    {
        Ok(r) => r,
        Err(e) => {
            log_event(
                ui_state,
                format!(
                    "[{}] chat_verify_identity set_roles error: {}",
                    module_name, e
                ),
            );
            return (false, Vec::new(), e);
        }
    };
    if !set_resp.success {
        return (false, Vec::new(), set_resp.error.clone());
    }

    log_event(
        ui_state,
        format!(
            "[{}] verified identity: {} on {} (mod={})",
            module_name, handle, platform, is_moderator
        ),
    );

    let json = userdb_response_to_json(&set_resp);
    (true, json.into_bytes(), String::new())
}

/// Handle a `chat_set_sponsor` virtual query from a platform adapter (e.g.
/// Discord boost state). Toggles ONLY `is_sponsor`, preserving mod/admin/owner
/// flags. Requires the narrow `sponsor:write` permission.
///
/// Payload: `{"platform":"discord","handle":"username","is_sponsor":true}`.
async fn chat_set_sponsor_virtual_query(
    client: &SharedUserDbClient,
    sql: &str,
    ui_state: &Arc<Mutex<EngineState>>,
    module_name: &str,
    permissions: &[String],
) -> (bool, Vec<u8>, String) {
    if !crate::may_write_sponsor(permissions) {
        log_event(
            ui_state,
            format!(
                "[{}] chat_set_sponsor denied: module lacks the 'sponsor:write' permission",
                module_name
            ),
        );
        return (
            false,
            Vec::new(),
            "access denied: missing 'sponsor:write' permission".to_string(),
        );
    }

    let payload: serde_json::Value = match serde_json::from_str(sql) {
        Ok(v) => v,
        Err(e) => return (false, Vec::new(), format!("Invalid chat_set_sponsor payload: {}", e)),
    };
    let platform = payload
        .get("platform")
        .and_then(|v| v.as_str())
        .unwrap_or("");
    let handle = payload.get("handle").and_then(|v| v.as_str()).unwrap_or("");
    let Some(is_sponsor) = payload.get("is_sponsor").and_then(|v| v.as_bool()) else {
        return (
            false,
            Vec::new(),
            "chat_set_sponsor requires a boolean is_sponsor".to_string(),
        );
    };
    if platform.is_empty() || handle.is_empty() {
        return (
            false,
            Vec::new(),
            "chat_set_sponsor requires platform and handle".to_string(),
        );
    }

    // Match the adapter's user identity shape: platform + channel_id=handle +
    // handle (the engine's enrich path keys adapter users this way).
    let channel = parse_channel_ref(Some(&serde_json::json!({
        "platform": platform,
        "channel_id": handle,
        "handle": handle,
    })));
    let add_resp = match client.add_user(handle, channel.as_ref()).await {
        Ok(r) => r,
        Err(e) => {
            log_event(
                ui_state,
                format!("[{}] chat_set_sponsor userdb error: {}", module_name, e),
            );
            return (false, Vec::new(), e);
        }
    };
    if !add_resp.success {
        return (false, Vec::new(), add_resp.error.clone());
    }
    let Some(user) = add_resp.user else {
        return (
            false,
            Vec::new(),
            "chat_set_sponsor: no user returned".to_string(),
        );
    };

    let set_resp = match client
        .set_roles(
            &user.uuid7,
            "",
            "owner",
            is_sponsor,
            user.is_moderator,
            user.is_admin,
            user.is_owner,
        )
        .await
    {
        Ok(r) => r,
        Err(e) => {
            log_event(
                ui_state,
                format!("[{}] chat_set_sponsor set_roles error: {}", module_name, e),
            );
            return (false, Vec::new(), e);
        }
    };
    if !set_resp.success {
        return (false, Vec::new(), set_resp.error.clone());
    }

    log_event(
        ui_state,
        format!(
            "[{}] {} sponsor={} on {}",
            module_name, handle, is_sponsor, platform
        ),
    );
    let json = userdb_response_to_json(&set_resp);
    (true, json.into_bytes(), String::new())
}

fn parse_channel_ref(
    value: Option<&serde_json::Value>,
) -> Option<crate::user_db_client::proto::ChannelRef> {
    let Some(value) = value else {
        return None;
    };
    if value.is_null() {
        return None;
    }
    Some(crate::user_db_client::proto::ChannelRef {
        platform: value
            .get("platform")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string(),
        channel_id: value
            .get("channel_id")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string(),
        handle: value
            .get("handle")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string(),
    })
}

/// The pipeline stage a module currently sits in, per the engine's `config.json`
/// ordering lists — the AUTHORITATIVE position, because the TUI rewrites those
/// lists at runtime to move modules between stages.
///
/// Returns `None` when the module is not in any ordering list (e.g. a remote or
/// unregistered module); callers fall back to the module's connect-time stage.
fn module_position_from_config(config: &Config, name: &str) -> Option<String> {
    if config.preprocess_modules.iter().any(|m| m.name == name) {
        Some("preprocess".to_string())
    } else if config.inprocess_modules.iter().any(|m| m.name == name) {
        Some("inprocess".to_string())
    } else if config.postprocess_modules.iter().any(|m| m.name == name) {
        Some("postprocess".to_string())
    } else if config.inputs.iter().any(|m| m.name == name) {
        Some("input".to_string())
    } else {
        None
    }
}

/// Aggregate module-load state for `module_list`: (configured, live, ready).
///
/// Configured is the set of modules EXPECTED to run: every discovered module
/// whose manifest says `autostart: true`, PLUS any module that is live right
/// now (a manually-started module must count too, or the bar would stall below
/// its target). The config ordering lists are deliberately NOT the source: the
/// engine auto-places every discovered module — including dev/test entries and
/// the host — into them, so they over-count and "ready" would never be
/// reachable. The host control surface (`cockatiel-tui` / `-child`) never
/// counts.
///
/// Live counts the expected modules with an authenticated session that has not
/// shut down and has not been declared unresponsive. Ready is true when every
/// expected module is live (and trivially when none are expected).
fn module_load_counts(
    discovered: &crate::module_manager::ModuleRegistry,
    sessions: &[crate::auth::AuthSession],
) -> (usize, usize, bool) {
    let live_names: std::collections::HashSet<&str> = sessions
        .iter()
        .filter(|s| s.authenticated && s.shutdown_at.is_none() && !s.unresponsive)
        .map(|s| s.module_name.as_str())
        .filter(|name| !is_control_surface(&effective_permissions(discovered, name)))
        .collect();
    let mut expected: std::collections::HashSet<&str> = discovered
        .iter()
        .filter(|(_, m)| current_autostart(m))
        .map(|(name, _)| name.as_str())
        .filter(|name| !is_control_surface(&effective_permissions(discovered, name)))
        .collect();
    expected.extend(live_names.iter().copied());
    let configured = expected.len();
    let live = expected
        .iter()
        .filter(|name| live_names.contains(*name))
        .count();
    (configured, live, live >= configured)
}

/// Build a ContainerForModule payload of the requested probe type. `payload_json`
/// carries optional fields (e.g. a log line, a SQL string). Unknown types
/// yield None (the probe is skipped).
fn build_probe_payload(ptype: &str, json: &serde_json::Value) -> Option<Payload> {
    match ptype {
        "auth_verify" => Some(Payload::AuthVerify(AuthVerify {
            cur_auth: String::new(),
        })),
        "log" => Some(Payload::Log(Log {
            log: json
                .get("log")
                .and_then(|v| v.as_str())
                .unwrap_or("test probe")
                .to_string(),
            blob: vec![],
        })),
        "message_pre_process" => Some(Payload::MessagePreProcess(MessagePreProcess {
            message_uuid7: String::new(),
            raw_message: Some(ChatMessage {
                platform: json
                    .get("platform")
                    .and_then(|v| v.as_str())
                    .unwrap_or("test")
                    .to_string(),
                raw_data: vec![],
                raw_message: json
                    .get("raw_message")
                    .and_then(|v| v.as_str())
                    .unwrap_or("probe")
                    .to_string(),
                user_uuid7: String::new(),
                command: None,
                user_data: None,
                channel_id: String::new(),
            }),
            audio: Vec::new(),
            audio_type: String::new(),
        })),
        "prompt" => Some(Payload::Prompt(Prompt {
            prompt_id_uuid7: Uuid::now_v7().to_string(),
            prompt: json
                .get("prompt")
                .and_then(|v| v.as_str())
                .unwrap_or("test probe")
                .to_string(),
            details: json
                .get("details")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string(),
            yes_dialog: String::new(),
            no_dialog: String::new(),
            timeout: 30,
            origin: "cockatiel".to_string(),
            origin_uuid7: String::new(),
            instructions: String::new(),
            link: String::new(),
            input_label: String::new(),
            prompt_type: 0,
            fields: Vec::new(),
        })),
        "shutdown" => Some(Payload::Shutdown(Shutdown {
            reason: "test probe".to_string(),
        })),
        _ => None,
    }
}

/// `test_probe` virtual query: send a payload of the requested type to ONE
/// module's connection and measure the round-trip (the module's session
/// `last_activity` advancing proves a response). Returns
/// `{ module, type, responded, latency_ms }`.
async fn handle_test_probe(
    sql: &str,
    orchestrator: &PipelineOrchestrator,
    auth_store: &AuthStore,
    ui_state: &Arc<Mutex<EngineState>>,
) -> Result<String, String> {
    let payload: serde_json::Value =
        serde_json::from_str(sql).map_err(|e| format!("Invalid test_probe payload: {}", e))?;
    let module = payload
        .get("module")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();
    let ptype = payload
        .get("type")
        .and_then(|v| v.as_str())
        .unwrap_or("log")
        .to_string();
    let pjson = payload
        .get("payload_json")
        .cloned()
        .unwrap_or_else(|| serde_json::json!({}));
    if module.is_empty() {
        return Err("test_probe requires a module".to_string());
    }

    let (instance_uuid, last_activity) = auth_store
        .find_by_module(&module)
        .ok_or_else(|| format!("module '{}' not connected", module))?;

    let probe_payload = build_probe_payload(&ptype, &pjson);
    let container = ContainerForModule {
        version: 3,
        auth_token: String::new(),
        module_instance_uuid7: instance_uuid.clone(),
        payload: probe_payload,
    };
    let mut buf = Vec::new();
    container
        .encode(&mut buf)
        .map_err(|e| format!("probe encode failed: {}", e))?;

    let sent = crate::pipeline::send_to_module(
        &orchestrator.module_senders,
        &module,
        container,
        "test_probe",
    )
    .await;
    if !matches!(sent, SendOutcome::Sent) {
        return Err(format!("module '{}' has no sender", module));
    }

    let now_ms = || -> i64 {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_millis() as i64)
            .unwrap_or(0)
    };
    let sent_at = now_ms();
    let mut responded = false;
    let mut latency = 0i32;
    for _ in 0..200 {
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        if let Some((_, la)) = auth_store.find_by_module(&module)
            && la > last_activity
        {
            responded = true;
            latency = now_ms().saturating_sub(sent_at) as i32;
            break;
        }
    }
    log_event_broadcast(
        ui_state,
        format!(
            "[test_probe] '{}' <- {} responded={} latency={}ms",
            module, ptype, responded, latency
        ),
    );
    Ok(serde_json::json!({
        "module": module,
        "type": ptype,
        "responded": responded,
        "latency_ms": latency,
    })
    .to_string())
}

#[cfg(test)]
mod tests {
    //! The gates and the branch set, asserted in isolation.
    //!
    //! Before this module existed the only way to exercise a query gate was to
    //! stand up the engine, stand up a module, and drive a real WebSocket
    //! round-trip — which is why the compliance test runner is the only place
    //! the permissions were ever checked, and why a gate silently widening
    //! would not have been caught by `cargo test`.

    use super::*;
    use crate::cockatiel_protobuf::container_for_module::Payload;

    const TUI: &str = "cockatiel-tui";
    const TUI_CHILD: &str = "cockatiel-tui-child";
    const TEST_RUNNER: &str = "cockatiel-test-runner";
    const SCORE_MESSAGES: &str = "score-messages";
    const TERM_CHAT: &str = "term-chat";
    const EVENTS: &str = "events";
    const CLIP: &str = "clip";
    /// An ordinary adapter: authenticated, not a control surface, not the
    /// runner, not the automated scorer.
    const NORMAL: &str = "twitch-adapter";

    /// Manifest permission fixtures for the gate matrix. Every route now keys
    /// off a declared permission; the caller name is only a label for the
    /// fixture, never an input to the gate.
    fn test_permissions(caller: &str) -> Vec<String> {
        let permissions: &[&str] = match caller {
            TUI => &["surface:control"],
            TUI_CHILD => &["surface:control-child"],
            TEST_RUNNER => &["surface:test-runner", "test:archive"],
            SCORE_MESSAGES => &["score:adjust", "chat:merit", "chat:demerit"],
            "predictions" => &["score:adjust", "prediction:read-score"],
            EVENTS => &[
                "score:adjust",
                "prediction:read-score",
                "broadcast:prediction",
                "broadcast:poll",
                "broadcast:timer",
                "poll:integrate",
            ],
            TERM_CHAT => &["identity:write", "credentials:read-others"],
            "user-management" => &["userdb:read-profile", "userdb:write-color"],
            "achievements-reader" => &["userdb:read-achievements"],
            "achievements-writer" => &["userdb:write-achievements"],
            "user-config-reader" => &["userdb:read-user-config"],
            "user-config-writer" => &["userdb:write-user-config"],
            CLIP => &["chat:reply"],
            "web-chat" => &["userdb:read-meta"],
            "stream-leaderboard" => &["leaderboard:report"],
            "twitch-adapter"
            | "youtube-adapter"
            | "kick-adapter"
            | "discord-adapter"
            | "picarto-adapter"
            | "stream-manager-stub" => &["adapter:stream-control", "adapter:poll"],
            _ => &[],
        };
        permissions
            .iter()
            .map(|permission| (*permission).to_string())
            .collect()
    }

    /// Is this operation available to `caller` at all, per the real gate?
    fn allows(query_id: &str, caller: &str) -> bool {
        caller_gate(classify_query(query_id), &test_permissions(caller)).is_none()
    }

    /// The exact denial string the caller would see, or `None` if allowed.
    fn denial(query_id: &str, caller: &str) -> Option<&'static str> {
        caller_gate(classify_query(query_id), &test_permissions(caller))
    }

    // ── 1. Permission / routing matrix ────────────────────────────────────
    //
    // (query_id, caller) -> whether the dispatcher's gate admits the caller.
    // The denial strings are asserted byte-for-byte in
    // `gate_denial_strings_are_byte_identical` below, because the TUI and the
    // compliance test runner match on them.

    #[test]
    fn permission_matrix_matches_the_gates_the_dispatcher_applies() {
        // (query_id, caller, admitted)
        let matrix: &[(&str, &str, bool)] = &[
            // ── Ungated engine metadata: any connected module may read it.
            // (db_status exposes only backup/size numbers; engine_info and
            // module_list redact what a normal module may not see.)
            ("db_status", NORMAL, true),
            ("db_status", TERM_CHAT, true),
            ("db_status", "", true),
            ("module_list", NORMAL, true),
            ("engine_info", NORMAL, true),
            // ── module_metrics_report: every authenticated module may report
            // its OWN RAM; the engine keys the report by the caller, so there
            // is no cross-module privilege to protect.
            ("module_metrics_report", NORMAL, true),
            ("module_metrics_report", TERM_CHAT, true),
            ("module_metrics_report", SCORE_MESSAGES, true),
            ("module_metrics_report", TEST_RUNNER, true),
            ("module_metrics_report", TUI, true),
            ("module_metrics_report", "", true),
            // ── test_run: the TUI control surface ONLY. Note the test runner
            // itself is NOT admitted — it is a different caller.
            ("test_run", TUI, true),
            ("test_run", TUI_CHILD, true),
            ("test_run", TEST_RUNNER, false),
            ("test_run", NORMAL, false),
            ("test_run", "", false),
            // ── pipeline_set_paused: the TUI ONLY. Stopping and starting the
            // message pipeline is an operator decision, so neither the test
            // runner nor an ordinary module may do it — and the runner in
            // particular must never be able to hold the engine that is timing
            // it (it boots unpaused instead, via COCKATIEL_START_PAUSED=0).
            ("pipeline_set_paused", TUI, true),
            ("pipeline_set_paused", TUI_CHILD, true),
            ("pipeline_set_paused", TEST_RUNNER, false),
            ("pipeline_set_paused", TERM_CHAT, false),
            ("pipeline_set_paused", SCORE_MESSAGES, false),
            ("pipeline_set_paused", NORMAL, false),
            ("pipeline_set_paused", "", false),
            // ── engine_shutdown: the TUI ONLY, for the same reason — a test
            // runner must never be able to kill the engine that is timing it,
            // and no ordinary module may talk the engine down. Note this is the
            // CALLER gate only; whether the TUI is allowed to ask at all is the
            // engine's own `shutdown_on_request` flag, asserted separately.
            ("engine_shutdown", TUI, true),
            ("engine_shutdown", TUI_CHILD, true),
            ("engine_shutdown", TEST_RUNNER, false),
            ("engine_shutdown", TERM_CHAT, false),
            ("engine_shutdown", SCORE_MESSAGES, false),
            ("engine_shutdown", NORMAL, false),
            ("engine_shutdown", "", false),
            // ── test_probe: the TUI OR the test runner.
            ("test_probe", TUI, true),
            ("test_probe", TEST_RUNNER, true),
            ("test_probe", NORMAL, false),
            ("test_probe", "", false),
            // ── test_archive: the test runner ONLY. The TUI is NOT admitted.
            ("test_archive", TEST_RUNNER, true),
            ("test_archive", TUI, false),
            ("test_archive", TUI_CHILD, false),
            ("test_archive", NORMAL, false),
            // ── The audit queue: the TUI ONLY.
            ("audit_list", TUI, true),
            ("audit_list", TEST_RUNNER, false),
            ("audit_list", NORMAL, false),
            ("audit_approve", TUI, true),
            ("audit_approve", NORMAL, false),
            ("audit_reject", TUI, true),
            ("audit_reject", NORMAL, false),
            // ── userdb_adjust_score: the three-way gate — the TUI, the
            // score-messages module, OR the predictions module (the brain bets
            // against a user's score, so it must be able to deduct/credit the
            // same way the scorer does). Everything else is refused.
            ("userdb_adjust_score", TUI, true),
            ("userdb_adjust_score", TUI_CHILD, true),
            ("userdb_adjust_score", SCORE_MESSAGES, true),
            ("userdb_adjust_score", EVENTS, true),
            ("userdb_adjust_score", TEST_RUNNER, false),
            ("userdb_adjust_score", TERM_CHAT, false),
            ("userdb_adjust_score", NORMAL, false),
            // ── prediction_get_score: the TUI control surface OR the
            // predictions module (the brain reads a user's score before a bet).
            // Everything else is refused.
            ("prediction_get_score", TUI, true),
            ("prediction_get_score", TUI_CHILD, true),
            ("prediction_get_score", EVENTS, true),
            ("prediction_get_score", SCORE_MESSAGES, false),
            ("prediction_get_score", TEST_RUNNER, false),
            ("prediction_get_score", TERM_CHAT, false),
            ("prediction_get_score", NORMAL, false),
            ("prediction_get_score", "", false),
            // ── chat_reply: the engine-originated reply path. Only the `clip`
            // module (which asks the engine to say something on its behalf) and
            // the TUI control surface may ask; there is no actor gate because the
            // engine authors the message. Everything else is refused.
            ("chat_reply", CLIP, true),
            ("chat_reply", TUI, true),
            ("chat_reply", TUI_CHILD, true),
            ("chat_reply", TEST_RUNNER, false),
            ("chat_reply", TERM_CHAT, false),
            ("chat_reply", SCORE_MESSAGES, false),
            ("chat_reply", NORMAL, false),
            ("chat_reply", "", false),
            // ── The rest of the userdb family: the TUI ONLY. score-messages is
            // NOT special here — only adjust_score has the three-way gate.
            ("userdb_get_user", TUI, true),
            ("userdb_set_roles", TUI, true),
            ("userdb_get_user", SCORE_MESSAGES, false),
            ("userdb_set_roles", SCORE_MESSAGES, false),
            ("userdb_get_user", TEST_RUNNER, false),
            ("userdb_get_user", TERM_CHAT, false),
            ("userdb_get_user", NORMAL, false),
            ("userdb_ban", TUI, true),
            ("userdb_ban", NORMAL, false),
            // ── userdb_block / userdb_unblock: open at the dispatcher to any
            // authenticated module (the block module issues them); the handler
            // requires the payload's *actor* to be mod/admin/owner, so the
            // effective gate is the actor role, not the caller.
            ("userdb_block", TUI, true),
            ("userdb_block", NORMAL, true),
            ("userdb_unblock", TUI, true),
            ("userdb_unblock", NORMAL, true),
            // ── userdb_get_user_meta: read-only display metadata, open to the
            // control surface and to any module declaring `userdb:read-meta`
            // (web-chat). A plain module without that permission is refused.
            ("userdb_get_user_meta", TUI, true),
            ("userdb_get_user_meta", TUI_CHILD, true),
            ("userdb_get_user_meta", "web-chat", true),
            ("userdb_get_user_meta", NORMAL, false),
            ("userdb_get_profile", NORMAL, false),
            ("userdb_set_color", NORMAL, false),
            // ── Achievement routes: read gate is `userdb:read-achievements`,
            // write gate is `userdb:write-achievements`; control surface always
            // admitted, a module needs the matching declared permission.
            ("userdb_get_achievement_state", TUI, true),
            ("userdb_get_achievement_state", TUI_CHILD, true),
            ("userdb_get_achievement_state", "achievements-reader", true),
            ("userdb_get_achievement_state", "achievements-writer", false),
            ("userdb_get_achievement_state", NORMAL, false),
            ("userdb_achievement_candidates", TUI, true),
            ("userdb_achievement_candidates", TUI_CHILD, true),
            ("userdb_achievement_candidates", "achievements-reader", true),
            ("userdb_achievement_candidates", "achievements-writer", false),
            ("userdb_achievement_candidates", NORMAL, false),
            ("userdb_grant_rewards", TUI, true),
            ("userdb_grant_rewards", TUI_CHILD, true),
            ("userdb_grant_rewards", "achievements-writer", true),
            ("userdb_grant_rewards", "achievements-reader", false),
            ("userdb_grant_rewards", NORMAL, false),
            ("userdb_set_equipped", TUI, true),
            ("userdb_set_equipped", TUI_CHILD, true),
            ("userdb_set_equipped", "achievements-writer", true),
            ("userdb_set_equipped", "achievements-reader", false),
            ("userdb_set_equipped", NORMAL, false),
            // ── Per-user module config: read gate is `userdb:read-user-config`,
            // write gate is `userdb:write-user-config`; control surface always
            // admitted.
            ("userdb_get_user_config", TUI, true),
            ("userdb_get_user_config", TUI_CHILD, true),
            ("userdb_get_user_config", "user-config-reader", true),
            ("userdb_get_user_config", "user-config-writer", false),
            ("userdb_get_user_config", NORMAL, false),
            ("userdb_update_user_config", TUI, true),
            ("userdb_update_user_config", TUI_CHILD, true),
            ("userdb_update_user_config", "user-config-writer", true),
            ("userdb_update_user_config", "user-config-reader", false),
            ("userdb_update_user_config", NORMAL, false),
            // ── userdb_merge_users rides the userdb family gate (TUI only):
            // it is the temporary write_user_value bridge, so it must stay on
            // the same control-surface-only path as every other mutation.
            ("userdb_merge_users", TUI, true),
            ("userdb_merge_users", NORMAL, false),
            // ── userdb_rate_user: the TUI ONLY (the operator stamps the engine
            // actor id). Same family gate as the rest of the userdb routes.
            ("userdb_rate_user", TUI, true),
            ("userdb_rate_user", TUI_CHILD, true),
            ("userdb_rate_user", SCORE_MESSAGES, false),
            ("userdb_rate_user", TEST_RUNNER, false),
            ("userdb_rate_user", TERM_CHAT, false),
            ("userdb_rate_user", NORMAL, false),
            // ── set_credentials: the TUI ONLY (a module must not be able to
            // rewrite another module's secrets).
            ("set_credentials", TUI, true),
            ("set_credentials", TERM_CHAT, false),
            ("set_credentials", NORMAL, false),
            // ── channel_viewers: public stream data — open to every
            // authenticated module, including a brand-new one.
            ("channel_viewers", NORMAL, true),
            ("channel_viewers", TERM_CHAT, true),
            ("channel_viewers", SCORE_MESSAGES, true),
            ("channel_viewers", TEST_RUNNER, true),
            ("channel_viewers", TUI, true),
            ("channel_viewers", "", true),
            // ── stream_leaderboard: the cached report is the control surface's
            // to read; the module pushes its own report and nobody else may.
            ("stream_leaderboard", TUI, true),
            ("stream_leaderboard", NORMAL, false),
            ("stream_leaderboard", TERM_CHAT, false),
            ("leaderboard_report", "stream-leaderboard", true),
            ("leaderboard_report", NORMAL, false),
            ("leaderboard_report", TUI, false),
            // ── stream control: the TUI sets it; every module may read it; only
            // the platform adapters (and the stub) may report a status.
            ("stream_control", TUI, true),
            ("stream_control", NORMAL, false),
            ("stream_control", TERM_CHAT, false),
            ("stream_schedule", TUI, true),
            ("stream_schedule", NORMAL, true),
            ("stream_schedule", TERM_CHAT, true),
            ("stream_control_status", "youtube-adapter", true),
            // NORMAL is `"twitch-adapter"` — an adapter, so admitted here.
            ("stream_control_status", NORMAL, true),
            ("stream_control_status", "stream-manager-stub", true),
            ("stream_control_status", TERM_CHAT, false),
            ("stream_control_status", TUI, false),
            // ── platform polls: events writes/reads the broker (or the TUI),
            // every module may poll the latest command, and adapters report
            // native poll state with `adapter:poll`.
            ("platform_poll_command", EVENTS, true),
            ("platform_poll_command", TUI, true),
            ("platform_poll_command", TUI_CHILD, true),
            ("platform_poll_command", TERM_CHAT, false),
            ("platform_poll_command", NORMAL, false),
            ("platform_poll_command", "", false),
            ("platform_poll_control", EVENTS, true),
            ("platform_poll_control", TUI, true),
            ("platform_poll_control", TERM_CHAT, true),
            ("platform_poll_control", NORMAL, true),
            ("platform_poll_control", "", true),
            ("platform_poll_report", TUI, true),
            ("platform_poll_report", TUI_CHILD, true),
            ("platform_poll_report", NORMAL, true),
            ("platform_poll_report", "youtube-adapter", true),
            ("platform_poll_report", "discord-adapter", true),
            ("platform_poll_report", EVENTS, false),
            ("platform_poll_report", TERM_CHAT, false),
            ("platform_poll_status", EVENTS, true),
            ("platform_poll_status", TUI, true),
            ("platform_poll_status", TUI_CHILD, true),
            ("platform_poll_status", NORMAL, false),
            ("platform_poll_status", TERM_CHAT, false),
            ("platform_poll_status", "", false),
            // ── stream_live: ungated (public stream information), like
            // channel_viewers.
            ("stream_live", NORMAL, true),
            ("stream_live", TUI, true),
            ("stream_live", "", true),
            // ── stream_set_live: control surface only (it forces the stream
            // state, so only the operator may do it).
            ("stream_set_live", TUI, true),
            ("stream_set_live", TUI_CHILD, true),
            ("stream_set_live", NORMAL, false),
            // ── Module lifecycle: the control surface ONLY. A normal module
            // must not start/stop/restart other modules (or the engine itself).
            ("module_start", TUI, true),
            ("module_start", TUI_CHILD, true),
            ("module_start", NORMAL, false),
            ("module_start", TEST_RUNNER, false),
            ("module_stop", TUI, true),
            ("module_stop", NORMAL, false),
            ("module_restart", TUI, true),
            ("module_restart", NORMAL, false),
            // ── Gated in the handler, not here: the dispatcher admits these and
            // the helper refuses. Asserted so the two layers stay distinct.
            ("mod_merit", NORMAL, true),
            ("mod_ban", NORMAL, true),
            ("mod_kick", NORMAL, true),
            ("chat_merit", NORMAL, true),
            ("chat_demerit", NORMAL, true),
            ("chat_verify_identity", NORMAL, true),
            ("chat_set_sponsor", NORMAL, true),
            // ── There is NO raw-SQL fallback: a query the engine doesn't name
            // is denied for every caller.
            ("SELECT * FROM timeline_events", NORMAL, false),
            ("SELECT * FROM timeline_events", TUI, false),
            ("", NORMAL, false),
            // ── stats: the control surface only.
            ("stats", TUI, true),
            ("stats", NORMAL, false),
        ];

        for (query_id, caller, admitted) in matrix {
            assert_eq!(
                allows(query_id, caller),
                *admitted,
                "query_id={query_id:?} caller={caller:?}: expected admitted={admitted}, got {}",
                allows(query_id, caller)
            );
        }
    }

    #[test]
    fn stream_control_status_keys_off_the_permission_not_the_name() {
        let route = classify_query("stream_control_status");
        let with_permission = vec!["adapter:stream-control".to_string()];

        // A name the engine has never heard of is admitted when its manifest
        // declares the capability (the old hardcoded list would have refused).
        assert!(caller_gate(route, &with_permission).is_none());
        // A familiar adapter name without the permission is refused (fail
        // closed on missing/old manifests).
        assert!(caller_gate(route, &[]).is_some());
        assert!(caller_gate(route, &[]).is_some());
    }

    #[test]
    fn gates_admit_a_renamed_module_and_deny_a_name_without_the_permission() {
        // A fork/rename carrying the right permission is admitted...
        assert!(caller_gate(
            classify_query("chat_reply"),
            &["chat:reply".to_string()]
        )
        .is_none());
        assert!(caller_gate(
            classify_query("prediction_get_score"),
            &["prediction:read-score".to_string()]
        )
        .is_none());
        assert!(caller_gate(
            classify_query("leaderboard_report"),
            &["leaderboard:report".to_string()]
        )
        .is_none());
        assert!(caller_gate(
            classify_query("test_archive"),
            &["test:archive".to_string()]
        )
        .is_none());
        assert!(caller_gate(
            classify_query("userdb_adjust_score"),
            &["score:adjust".to_string()]
        )
        .is_none());

        // ...while the familiar names WITHOUT the permission are refused.
        assert!(caller_gate(classify_query("chat_reply"), &[]).is_some());
        assert!(caller_gate(classify_query("prediction_get_score"), &[]).is_some());
        assert!(caller_gate(classify_query("leaderboard_report"), &[]).is_some());
        assert!(caller_gate(classify_query("test_archive"), &[]).is_some());
        assert!(caller_gate(classify_query("userdb_adjust_score"), &[]).is_some());
    }

    #[test]
    fn block_appeal_targets_are_found_by_permission_not_by_name() {
        let dir = std::env::temp_dir().join(format!("ckt-appeal-{}", Uuid::new_v4()));
        let write_manifest = |name: &str, permissions: &str| {
            let mdir = dir.join(name);
            std::fs::create_dir_all(&mdir).unwrap();
            std::fs::write(
                mdir.join("cockatiel_module_info.json"),
                format!(r#"{{"name":"{}","permissions":{}}}"#, name, permissions),
            )
            .unwrap();
        };
        write_manifest("block-fork", r#"["block:appeal-resolve"]"#);
        write_manifest("block", r#"["platform:twitch"]"#);
        write_manifest("another-appealer", r#"["block:appeal-resolve"]"#);

        let mut registry = crate::module_manager::ModuleRegistry::new();
        registry.discover(std::slice::from_ref(&dir)).unwrap();

        assert_eq!(
            block_appeal_targets(&registry),
            vec!["another-appealer".to_string(), "block-fork".to_string()],
            "lookup must follow the permission, sorted, and ignore the bare name"
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn block_and_unblock_admit_normal_callers_at_the_dispatcher_gate() {
        // The block module is an ordinary adapter (NORMAL): it must reach the
        // handler, which is where the mod/admin/owner actor check lives.
        assert!(allows("userdb_block", NORMAL));
        assert!(allows("userdb_unblock", NORMAL));
        // The control surface keeps its access too.
        assert!(allows("userdb_block", TUI));
        assert!(allows("userdb_unblock", TUI_CHILD));
        // They route to the dedicated block route, not the TUI-only family.
        assert_eq!(classify_query("userdb_block"), QueryRoute::UserdbBlock);
        assert_eq!(classify_query("userdb_unblock"), QueryRoute::UserdbBlock);
    }

    #[test]
    fn userdb_get_user_meta_routes_and_gates_on_read_meta() {
        // Routes to its own read-only variant, not the TUI-only family.
        assert_eq!(
            classify_query("userdb_get_user_meta"),
            QueryRoute::UserdbMeta
        );
        // A per-request suffix keeps concurrent responses distinct but still
        // routes to the same read-only meta handler.
        assert_eq!(
            classify_query("userdb_get_user_meta:42"),
            QueryRoute::UserdbMeta
        );
        // A plain module without `userdb:read-meta` is denied.
        assert!(caller_gate(classify_query("userdb_get_user_meta"), &[]).is_some());
        // A module declaring the permission (web-chat) is admitted...
        assert!(caller_gate(
            classify_query("userdb_get_user_meta"),
            &["userdb:read-meta".to_string()]
        )
        .is_none());
        // ...and the control surface keeps its access.
        assert!(allows("userdb_get_user_meta", TUI));
        assert!(allows("userdb_get_user_meta", TUI_CHILD));
        assert!(allows("userdb_get_user_meta", "web-chat"));
        assert!(!allows("userdb_get_user_meta", NORMAL));
    }

    #[test]
    fn achievement_routes_classify_with_optional_suffix_and_gate_on_permissions() {
        assert_eq!(
            classify_query("userdb_get_achievement_state"),
            QueryRoute::UserdbGetAchievementState
        );
        assert_eq!(
            classify_query("userdb_get_achievement_state:req-1"),
            QueryRoute::UserdbGetAchievementState
        );
        assert_eq!(
            classify_query("userdb_grant_rewards"),
            QueryRoute::UserdbGrantRewards
        );
        assert_eq!(
            classify_query("userdb_grant_rewards:req-2"),
            QueryRoute::UserdbGrantRewards
        );
        assert_eq!(
            classify_query("userdb_set_equipped"),
            QueryRoute::UserdbSetEquipped
        );
        assert_eq!(
            classify_query("userdb_set_equipped:req-3"),
            QueryRoute::UserdbSetEquipped
        );
        assert_eq!(
            classify_query("userdb_achievement_candidates"),
            QueryRoute::UserdbAchievementCandidates
        );
        assert_eq!(
            classify_query("userdb_achievement_candidates:req-4"),
            QueryRoute::UserdbAchievementCandidates
        );

        // Read routes admit the read permission, deny the write-only permission.
        for q in ["userdb_get_achievement_state", "userdb_achievement_candidates"] {
            assert!(caller_gate(classify_query(q), &["userdb:read-achievements".to_string()]).is_none());
            assert!(caller_gate(classify_query(q), &["userdb:write-achievements".to_string()]).is_some());
            assert!(caller_gate(classify_query(q), &[]).is_some());
        }
        // Write routes admit the write permission, deny the read-only permission.
        for q in ["userdb_grant_rewards", "userdb_set_equipped"] {
            assert!(caller_gate(classify_query(q), &["userdb:write-achievements".to_string()]).is_none());
            assert!(caller_gate(classify_query(q), &["userdb:read-achievements".to_string()]).is_some());
            assert!(caller_gate(classify_query(q), &[]).is_some());
        }
        // Control surface admitted regardless of permissions.
        assert_eq!(denial("userdb_get_achievement_state", TUI), None);
        assert_eq!(denial("userdb_grant_rewards", TUI), None);

        assert_eq!(
            denial("userdb_get_achievement_state", NORMAL),
            Some("userdb_get_achievement_state denied: not the control surface or a module with userdb:read-achievements")
        );
        assert_eq!(
            denial("userdb_achievement_candidates", NORMAL),
            Some("userdb_achievement_candidates denied: not the control surface or a module with userdb:read-achievements")
        );
        assert_eq!(
            denial("userdb_grant_rewards", NORMAL),
            Some("userdb_grant_rewards denied: not the control surface or a module with userdb:write-achievements")
        );
        assert_eq!(
            denial("userdb_set_equipped", NORMAL),
            Some("userdb_set_equipped denied: not the control surface or a module with userdb:write-achievements")
        );
    }

    #[test]
    fn user_config_routes_classify_with_optional_suffix_and_gate_on_permissions() {
        assert_eq!(
            classify_query("userdb_get_user_config"),
            QueryRoute::UserdbGetUserConfig
        );
        assert_eq!(
            classify_query("userdb_get_user_config:req-1"),
            QueryRoute::UserdbGetUserConfig
        );
        assert_eq!(
            classify_query("userdb_update_user_config"),
            QueryRoute::UserdbUpdateUserConfig
        );
        assert_eq!(
            classify_query("userdb_update_user_config:req-2"),
            QueryRoute::UserdbUpdateUserConfig
        );

        assert!(caller_gate(
            classify_query("userdb_get_user_config"),
            &["userdb:read-user-config".to_string()]
        )
        .is_none());
        assert!(caller_gate(
            classify_query("userdb_get_user_config"),
            &["userdb:write-user-config".to_string()]
        )
        .is_some());
        assert!(caller_gate(classify_query("userdb_get_user_config"), &[]).is_some());

        assert!(caller_gate(
            classify_query("userdb_update_user_config"),
            &["userdb:write-user-config".to_string()]
        )
        .is_none());
        assert!(caller_gate(
            classify_query("userdb_update_user_config"),
            &["userdb:read-user-config".to_string()]
        )
        .is_some());
        assert!(caller_gate(classify_query("userdb_update_user_config"), &[]).is_some());

        assert_eq!(denial("userdb_get_user_config", TUI), None);
        assert_eq!(denial("userdb_update_user_config", TUI), None);
        assert_eq!(
            denial("userdb_get_user_config", NORMAL),
            Some("userdb_get_user_config denied: not the control surface or a module with userdb:read-user-config")
        );
        assert_eq!(
            denial("userdb_update_user_config", NORMAL),
            Some("userdb_update_user_config denied: not the control surface or a module with userdb:write-user-config")
        );
    }

    #[test]
    fn block_actor_gate_rejects_non_mods() {
        use crate::user_db_client::proto::User;
        // A plain member (no roles) is denied.
        assert!(!block_actor_has_authority(&User::default()));
        // Any one of mod/admin/owner admits.
        assert!(block_actor_has_authority(&User {
            is_moderator: true,
            ..Default::default()
        }));
        assert!(block_actor_has_authority(&User {
            is_admin: true,
            ..Default::default()
        }));
        assert!(block_actor_has_authority(&User {
            is_owner: true,
            ..Default::default()
        }));
    }

    #[test]
    fn gate_denial_strings_are_byte_identical() {
        // Other code matches on these. Changing one is a wire-visible change.
        assert_eq!(
            denial("test_run", NORMAL),
            Some("Test runner access denied: not the TUI")
        );
        assert_eq!(
            denial("test_probe", NORMAL),
            Some("test_probe denied: not the TUI/test-runner")
        );
        assert_eq!(
            denial("pipeline_set_paused", NORMAL),
            Some("pipeline_set_paused denied: not the TUI")
        );
        assert_eq!(
            denial("pipeline_set_paused", TEST_RUNNER),
            Some("pipeline_set_paused denied: not the TUI")
        );
        assert_eq!(
            denial("engine_shutdown", NORMAL),
            Some("engine_shutdown denied: not the TUI")
        );
        // The compliance test runner is refused by name here, exactly as it is
        // for `pipeline_set_paused`: it must not be able to stop the engine that
        // is timing it.
        assert_eq!(
            denial("engine_shutdown", TEST_RUNNER),
            Some("engine_shutdown denied: not the TUI")
        );
        assert_eq!(
            denial("test_archive", TUI),
            Some("test_archive access denied: not the test runner")
        );
        assert_eq!(
            denial("audit_list", NORMAL),
            Some("Audit access denied: not the TUI")
        );
        assert_eq!(
            denial("audit_approve", NORMAL),
            Some("Audit access denied: not the TUI")
        );
        assert_eq!(
            denial("audit_reject", NORMAL),
            Some("Audit access denied: not the TUI")
        );
        assert_eq!(
            denial("userdb_get_user", NORMAL),
            Some("User database access denied: not the TUI")
        );
        assert_eq!(
            denial("userdb_adjust_score", NORMAL),
            Some("userdb_adjust_score denied: not the TUI, score-messages, or events")
        );
        assert_eq!(
            denial("prediction_get_score", NORMAL),
            Some("prediction_get_score denied: not the events module")
        );
        assert_eq!(
            denial("set_credentials", NORMAL),
            Some("set_credentials denied: not the TUI")
        );
        assert_eq!(
            denial("module_start", NORMAL),
            Some("module lifecycle denied: not the control surface")
        );
        assert_eq!(
            denial("module_stop", NORMAL),
            Some("module lifecycle denied: not the control surface")
        );
        assert_eq!(
            denial("module_restart", NORMAL),
            Some("module lifecycle denied: not the control surface")
        );
        assert_eq!(
            denial("stream_set_live", NORMAL),
            Some("stream_set_live denied: not the control surface")
        );
        // Admitted callers get no denial at all.
        assert_eq!(denial("test_run", TUI), None);
        assert_eq!(denial("test_archive", TEST_RUNNER), None);
        assert_eq!(denial("pipeline_set_paused", TUI), None);
        assert_eq!(denial("engine_shutdown", TUI), None);
        assert_eq!(denial("engine_shutdown", TUI_CHILD), None);
        assert_eq!(denial("prediction_get_score", EVENTS), None);
        assert_eq!(denial("prediction_get_score", TUI), None);
        assert_eq!(denial("module_start", TUI), None);
        assert_eq!(denial("module_stop", TUI), None);
        assert_eq!(denial("module_restart", TUI), None);
    }

    #[test]
    fn a_detached_tui_sub_window_is_the_same_control_surface_as_the_tui() {
        // `cockatiel-tui-child` is a second TUI window, not a lesser module:
        // it must get every gate the parent gets, or the operator's split
        // layout silently loses half its powers.
        for query_id in [
            "test_run",
            "test_probe",
            "audit_list",
            "audit_approve",
            "audit_reject",
            "userdb_get_user",
            "userdb_adjust_score",
            "prediction_get_score",
            "set_credentials",
            "pipeline_set_paused",
            "engine_shutdown",
            "module_start",
            "module_stop",
            "module_restart",
        ] {
            assert_eq!(
                allows(query_id, TUI),
                allows(query_id, TUI_CHILD),
                "TUI and TUI child disagree on {query_id:?}"
            );
        }
    }

    #[test]
    fn lifecycle_module_name_parses_both_shapes() {
        assert_eq!(lifecycle_module_name(r#"{"name":"tts-rs"}"#), "tts-rs");
        assert_eq!(lifecycle_module_name(r#"{"module":"kick-adapter"}"#), "kick-adapter");
        assert_eq!(lifecycle_module_name("not json"), "");
        assert_eq!(lifecycle_module_name(r#"{}"#), "");
    }

    #[test]
    fn any_stream_live_reflects_the_cached_channel_stats_and_override() {
        let stats: crate::SharedChannelStats = Arc::new(Mutex::new(HashMap::new()));
        let ovr: crate::SharedStreamOverride = Arc::new(Mutex::new(None));
        assert!(!any_stream_live(&stats, &ovr), "no channels → not live");

        stats.lock().unwrap().insert(
            "twitch:chan".to_string(),
            crate::ChannelStatsEntry {
                platform: "twitch".into(),
                channel: "chan".into(),
                viewers: 0,
                is_live: true,
                title: String::new(),
                updated_at: 0,
            },
        );
        assert!(any_stream_live(&stats, &ovr), "one live channel → live");

        // A manual override wins over the adapter-pushed state, both ways.
        *ovr.lock().unwrap() = Some(false);
        assert!(!any_stream_live(&stats, &ovr), "forced offline wins");
        *ovr.lock().unwrap() = Some(true);
        assert!(any_stream_live(&stats, &ovr), "forced live wins");

        // Clearing the override falls back to the adapter state.
        *ovr.lock().unwrap() = None;
        assert!(any_stream_live(&stats, &ovr), "auto → adapter says live");
    }

    #[test]
    fn any_stream_live_ignores_stale_reports() {
        let stats: crate::SharedChannelStats = Arc::new(Mutex::new(HashMap::new()));
        let ovr: crate::SharedStreamOverride = Arc::new(Mutex::new(None));
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_millis() as i64;
        stats.lock().unwrap().insert(
            "twitch:chan".to_string(),
            crate::ChannelStatsEntry {
                platform: "twitch".into(),
                channel: "chan".into(),
                viewers: 0,
                is_live: true,
                title: String::new(),
                updated_at: now - CHANNEL_LIVE_STALE_MS - 1_000,
            },
        );
        assert!(
            !any_stream_live(&stats, &ovr),
            "a stale live report must not keep the engine live"
        );
        // A fresh report counts again.
        stats.lock().unwrap().get_mut("twitch:chan").unwrap().updated_at = now;
        assert!(any_stream_live(&stats, &ovr), "fresh live report counts");
    }

    #[test]
    fn adjust_score_multiplier_defaults_on_and_opts_out_on_false() {
        // Absent → the score-messages behaviour (multiplier applied).
        assert!(use_score_multiplier(&serde_json::json!({})));
        assert!(use_score_multiplier(&serde_json::json!({ "delta": 5 })));
        assert!(use_score_multiplier(
            &serde_json::json!({ "multiplier": true })
        ));
        // Explicit false → raw delta, no streak/activity scaling.
        assert!(!use_score_multiplier(
            &serde_json::json!({ "multiplier": false })
        ));
        // A non-boolean value falls back to the default (on).
        assert!(use_score_multiplier(
            &serde_json::json!({ "multiplier": "no" })
        ));
        assert!(use_score_multiplier(
            &serde_json::json!({ "multiplier": 0 })
        ));
    }

    // ── 2. Branch coverage: no query_id was lost in the move ──────────────

    /// Every query_id the dispatcher recognised before the refactor, with the
    /// route it takes. If the refactor had dropped or reordered a branch, this
    /// is the test that would notice.
    const RECOGNISED: &[(&str, QueryRoute)] = &[
        // Engine metadata.
        ("db_status", QueryRoute::DbStatus),
        ("module_list", QueryRoute::ModuleList),
        ("engine_info", QueryRoute::EngineInfo),
        ("set_credentials", QueryRoute::SetCredentials),
        // Pipeline control.
        ("pipeline_set_paused", QueryRoute::PipelineSetPaused),
        // Engine lifecycle.
        ("engine_shutdown", QueryRoute::EngineShutdown),
        // Held-for-audit queue.
        ("audit_list", QueryRoute::AuditList),
        ("audit_approve", QueryRoute::AuditApprove),
        ("audit_reject", QueryRoute::AuditReject),
        // Compliance test surface.
        ("test_run", QueryRoute::TestRun),
        ("test_probe", QueryRoute::TestProbe),
        ("test_archive", QueryRoute::TestArchive),
        // Moderation, matched by the `mod_` prefix.
        ("mod_merit", QueryRoute::ModFamily),
        ("mod_demerit", QueryRoute::ModFamily),
        ("mod_ban", QueryRoute::ModFamily),
        ("mod_timeout", QueryRoute::ModFamily),
        // Chat-command ratings.
        ("chat_merit", QueryRoute::ChatMerit),
        ("chat_demerit", QueryRoute::ChatDemerit),
        ("chat_verify_identity", QueryRoute::ChatVerifyIdentity),
        ("chat_set_sponsor", QueryRoute::ChatSetSponsor),
        ("chat_reply", QueryRoute::ChatReply),
        // The arbitrary score delta, which must beat the `userdb_` prefix.
        ("userdb_adjust_score", QueryRoute::UserdbAdjustScore),
        // The user database family, matched by the `userdb_` prefix.
        ("userdb_add_user", QueryRoute::UserdbFamily),
        ("userdb_delete_user", QueryRoute::UserdbFamily),
        ("userdb_add_score", QueryRoute::UserdbFamily),
        ("userdb_remove_score", QueryRoute::UserdbFamily),
        ("userdb_add_channel", QueryRoute::UserdbFamily),
        ("userdb_remove_channel", QueryRoute::UserdbFamily),
        ("userdb_split_channel", QueryRoute::UserdbFamily),
        ("userdb_get_user", QueryRoute::UserdbFamily),
        ("userdb_list_users", QueryRoute::UserdbFamily),
        ("userdb_update_flags", QueryRoute::UserdbFamily),
        ("userdb_set_roles", QueryRoute::UserdbFamily),
        ("userdb_read_user_value", QueryRoute::UserdbFamily),
        ("userdb_write_user_value", QueryRoute::UserdbFamily),
        ("userdb_delete_user_value", QueryRoute::UserdbFamily),
        ("userdb_list_user_values", QueryRoute::UserdbFamily),
        ("userdb_merit", QueryRoute::UserdbFamily),
        ("userdb_demerit", QueryRoute::UserdbFamily),
        ("userdb_rate_user", QueryRoute::UserdbFamily),
        ("userdb_ban", QueryRoute::UserdbFamily),
        ("userdb_timeout", QueryRoute::UserdbFamily),
        ("userdb_merge_users", QueryRoute::UserdbFamily),
        ("userdb_block", QueryRoute::UserdbBlock),
        ("userdb_get_user_meta", QueryRoute::UserdbMeta),
        ("userdb_get_profile", QueryRoute::UserdbProfile),
        ("userdb_set_color", QueryRoute::UserdbSetColor),
        ("userdb_get_achievement_state", QueryRoute::UserdbGetAchievementState),
        ("userdb_grant_rewards", QueryRoute::UserdbGrantRewards),
        ("userdb_set_equipped", QueryRoute::UserdbSetEquipped),
        ("userdb_achievement_candidates", QueryRoute::UserdbAchievementCandidates),
        ("userdb_get_user_config", QueryRoute::UserdbGetUserConfig),
        ("userdb_update_user_config", QueryRoute::UserdbUpdateUserConfig),
        ("userdb_unblock", QueryRoute::UserdbBlock),
        // A module's own-ban report (any authenticated module).
        ("module_bans_report", QueryRoute::ModuleBansReport),
        // A module's self-reported RAM (any authenticated module).
        ("module_metrics_report", QueryRoute::ModuleMetricsReport),
        // Predictions read surface.
        ("prediction_get_score", QueryRoute::PredictionGetScore),
        // Config sync + module state (control surface).
        ("config_sync_conflicts", QueryRoute::ConfigSyncConflicts),
        ("config_sync_resolve", QueryRoute::ConfigSyncResolve),
        ("module_state_get", QueryRoute::ModuleStateGet),
        // Remote-node management (control surface).
        ("node_list", QueryRoute::NodeList),
        ("node_connect", QueryRoute::NodeConnect),
        ("node_add_modules", QueryRoute::NodeAddModules),
        ("node_approve", QueryRoute::NodeApprove),
        ("node_deny", QueryRoute::NodeDeny),
        ("node_place", QueryRoute::NodePlace),
        ("node_unplace", QueryRoute::NodeUnplace),
        ("node_set_listen", QueryRoute::NodeSetListen),
        ("node_remove", QueryRoute::NodeRemove),
        // One-shot timeline aggregates (control surface).
        ("stats", QueryRoute::Stats),
        // Platform poll broker.
        ("platform_poll_command", QueryRoute::PlatformPollCommand),
        ("platform_poll_control", QueryRoute::PlatformPollControl),
        ("platform_poll_report", QueryRoute::PlatformPollReport),
        ("platform_poll_status", QueryRoute::PlatformPollStatus),
    ];

    #[test]
    fn every_recognised_query_id_still_routes_where_it_did() {
        for (query_id, expected) in RECOGNISED {
            assert_eq!(classify_query(query_id), *expected, "query_id={query_id:?}");
        }
    }

    #[test]
    fn merge_users_payload_validation() {
        // Missing/empty secondary is rejected.
        let missing_secondary = serde_json::json!({ "primary_uuid7": "a" });
        assert!(build_merge_payload(&missing_secondary).is_err());
        // Missing primary is rejected too.
        let missing_primary = serde_json::json!({ "secondary_uuid7": "b" });
        assert!(build_merge_payload(&missing_primary).is_err());
        // Self-merge is rejected.
        let same = serde_json::json!({ "primary_uuid7": "a", "secondary_uuid7": "a" });
        assert!(build_merge_payload(&same).is_err());

        // A valid payload builds the bridge value with the expected fields.
        let valid = serde_json::json!({
            "primary_uuid7": "a",
            "secondary_uuid7": "b",
            "username": "merged",
            "roles_from_secondary": true,
        });
        let (primary, value) = build_merge_payload(&valid).unwrap();
        assert_eq!(primary, "a");
        let parsed: serde_json::Value = serde_json::from_str(&value).unwrap();
        assert_eq!(parsed["primary_uuid7"], "a");
        assert_eq!(parsed["secondary_uuid7"], "b");
        assert_eq!(parsed["username"], "merged");
        assert_eq!(parsed["roles_from_secondary"], true);

        // Optional fields default: empty username and false roles.
        let minimal = serde_json::json!({ "primary_uuid7": "a", "secondary_uuid7": "b" });
        let (_, value) = build_merge_payload(&minimal).unwrap();
        let parsed: serde_json::Value = serde_json::from_str(&value).unwrap();
        assert_eq!(parsed["username"], "");
        assert_eq!(parsed["roles_from_secondary"], false);
    }

    #[test]
    fn split_channel_payload_validation() {
        // Missing uuid7 is rejected.
        assert!(
            parse_split_channel_payload(&serde_json::json!({
                "platform": "twitch", "channel_id": "c1"
            }))
            .is_err()
        );
        // Missing platform is rejected.
        assert!(
            parse_split_channel_payload(&serde_json::json!({
                "uuid7": "u1", "channel_id": "c1"
            }))
            .is_err()
        );
        // Missing channel_id is rejected.
        assert!(
            parse_split_channel_payload(&serde_json::json!({
                "uuid7": "u1", "platform": "twitch"
            }))
            .is_err()
        );
        // Empty strings count as missing.
        assert!(
            parse_split_channel_payload(&serde_json::json!({
                "uuid7": "", "platform": "twitch", "channel_id": "c1"
            }))
            .is_err()
        );
        // An empty payload is rejected.
        assert!(parse_split_channel_payload(&serde_json::json!({})).is_err());

        // A valid payload yields the source uuid7 and the channel to detach;
        // an absent handle stays empty (the caller falls back to channel_id).
        let (uuid7, channel) = parse_split_channel_payload(&serde_json::json!({
            "uuid7": "u1", "platform": "twitch", "channel_id": "c1"
        }))
        .unwrap();
        assert_eq!(uuid7, "u1");
        assert_eq!(channel.platform, "twitch");
        assert_eq!(channel.channel_id, "c1");
        assert_eq!(channel.handle, "");

        // A handle is carried through verbatim.
        let (_, channel) = parse_split_channel_payload(&serde_json::json!({
            "uuid7": "u1", "platform": "twitch", "channel_id": "c1", "handle": "alice_tv"
        }))
        .unwrap();
        assert_eq!(channel.handle, "alice_tv");
    }

    #[test]
    fn the_dispatcher_recognises_exactly_the_operations_it_used_to() {
        // Every route in the enum is reachable, and nothing extra answers: an
        // unrecognised query_id is denied (Unsupported) — there is no read-only
        // SQL fallback anymore (Phase 2 removed it).
        //
        // The bare prefixes belong to their families — `mod_` and `userdb_` are
        // prefix matches, so they route to the family handler (which refuses
        // them) rather than to the deny. That is the original's behaviour and
        // it is why the families are modelled explicitly.
        let falls_through = [
            "",
            "nonsense",
            "chat_",
            "audit_",
            "set_credential",
            "userdbx",
        ];
        let mut reachable: Vec<QueryRoute> = RECOGNISED.iter().map(|(_, r)| *r).collect();
        reachable.extend(falls_through.iter().map(|q| classify_query(q)));
        reachable.push(classify_query("mod_"));
        reachable.push(classify_query("userdb_"));

        for route in [
            QueryRoute::DbStatus,
            QueryRoute::ModuleList,
            QueryRoute::EngineInfo,
            QueryRoute::PipelineSetPaused,
            QueryRoute::EngineShutdown,
            QueryRoute::TestRun,
            QueryRoute::TestProbe,
            QueryRoute::AuditList,
            QueryRoute::AuditApprove,
            QueryRoute::AuditReject,
            QueryRoute::ModFamily,
            QueryRoute::ChatMerit,
            QueryRoute::ChatDemerit,
            QueryRoute::ChatVerifyIdentity,
            QueryRoute::ChatSetSponsor,
            QueryRoute::UserdbAdjustScore,
            QueryRoute::UserdbGetAchievementState,
            QueryRoute::UserdbGrantRewards,
            QueryRoute::UserdbSetEquipped,
            QueryRoute::UserdbAchievementCandidates,
            QueryRoute::UserdbGetUserConfig,
            QueryRoute::UserdbUpdateUserConfig,
            QueryRoute::UserdbFamily,
            QueryRoute::SetCredentials,
            QueryRoute::TestArchive,
            QueryRoute::Stats,
            QueryRoute::Unsupported,
            QueryRoute::PredictionGetScore,
            QueryRoute::NodeList,
            QueryRoute::NodeConnect,
            QueryRoute::NodeApprove,
            QueryRoute::NodeDeny,
            QueryRoute::NodePlace,
            QueryRoute::NodeUnplace,
            QueryRoute::NodeSetListen,
            QueryRoute::NodeRemove,
            QueryRoute::PlatformPollCommand,
            QueryRoute::PlatformPollControl,
            QueryRoute::PlatformPollReport,
            QueryRoute::PlatformPollStatus,
            QueryRoute::ConfigSyncConflicts,
            QueryRoute::ConfigSyncResolve,
            QueryRoute::ModuleStateGet,
        ] {
            assert!(
                reachable.contains(&route),
                "route {route:?} is unreachable — a branch was lost"
            );
        }

        // Unrecognised ids are denied — no raw-SQL fallback remains.
        for unknown in falls_through {
            assert_eq!(
                classify_query(unknown),
                QueryRoute::Unsupported,
                "unknown query_id {unknown:?} must be denied, not executed"
            );
        }
        assert_eq!(classify_query("mod_"), QueryRoute::ModFamily);
        assert_eq!(classify_query("userdb_"), QueryRoute::UserdbFamily);
        // A prefix that merely looks similar is not claimed by a family.
        assert_eq!(classify_query("userdbx"), QueryRoute::Unsupported);
        assert_eq!(classify_query("modules_list"), QueryRoute::Unsupported);
        assert_eq!(classify_query("set_credential"), QueryRoute::Unsupported);
    }

    #[test]
    fn branch_order_is_load_bearing_for_adjust_score() {
        // The whole reason `classify_query` is a separate function with a test:
        // `"userdb_adjust_score".starts_with("userdb_")` is true, so testing
        // the prefix before the exact name would route the score delta into
        // the family handler, which has no case for it and would answer
        // `Unknown userdb query: userdb_adjust_score` — and would replace the
        // three-way (control surface OR score-messages OR predictions) gate
        // with the family's control-surface-only gate, locking score-messages
        // and predictions out of their own op.
        assert_eq!(
            classify_query("userdb_adjust_score"),
            QueryRoute::UserdbAdjustScore
        );
        assert!(query_id_starts_with_family(
            "userdb_adjust_score",
            "userdb_"
        ));
        // And it must not be reachable by the family, whatever else changes.
        assert_ne!(
            classify_query("userdb_adjust_score"),
            QueryRoute::UserdbFamily
        );
        // The three-way gate is the one that depends on it.
        assert!(allows("userdb_adjust_score", SCORE_MESSAGES));
        assert!(!allows("userdb_get_user", SCORE_MESSAGES));
    }

    #[test]
    fn suffixed_adjust_score_routes_and_keeps_its_gate() {
        assert_eq!(
            classify_query("userdb_adjust_score"),
            QueryRoute::UserdbAdjustScore
        );
        assert_eq!(
            classify_query("userdb_adjust_score:01a2b3c4-adjust"),
            QueryRoute::UserdbAdjustScore
        );
        // The suffixed form keeps the three-way gate (control surface,
        // score-messages, or a module with score:adjust) and stays out of the
        // userdb family.
        assert_eq!(
            denial("userdb_adjust_score:01a2b3c4-adjust", NORMAL),
            Some("userdb_adjust_score denied: not the TUI, score-messages, or events")
        );
        assert!(allows("userdb_adjust_score:01a2b3c4-adjust", SCORE_MESSAGES));
        assert!(allows("userdb_adjust_score:01a2b3c4-adjust", EVENTS));
        assert!(allows("userdb_adjust_score:01a2b3c4-adjust", "predictions"));
        assert!(allows("userdb_adjust_score:01a2b3c4-adjust", TUI));
        assert!(allows("prediction_get_score", "predictions"));
        assert_ne!(
            classify_query("userdb_adjust_score:01a2b3c4-adjust"),
            QueryRoute::UserdbFamily
        );
        // A colonless misspelling is still not the adjust route.
        assert_eq!(
            classify_query("userdb_adjust_score_extra"),
            QueryRoute::UserdbFamily
        );
    }

    /// Restates the prefix test the classification performs, so the ordering
    /// assertion above cannot pass by accident if the prefix ever changes.
    fn query_id_starts_with_family(query_id: &str, prefix: &str) -> bool {
        query_id.starts_with(prefix)
    }

    #[test]
    fn the_mod_family_is_matched_by_prefix_not_by_name() {
        // The chain routed on `starts_with("mod_")`, so an id the handler has
        // no case for still reaches the handler and is refused THERE, by actor
        // verification first. A classification that only knew the four named
        // mod operations would send these to the SQL fallback instead, which
        // would answer a *different* question.
        for query_id in [
            "mod_merit",
            "mod_demerit",
            "mod_ban",
            "mod_timeout",
            "mod_kick",
            "mod_anything_else",
            "mod_",
        ] {
            assert_eq!(
                classify_query(query_id),
                QueryRoute::ModFamily,
                "{query_id:?}"
            );
        }
    }

    // ── 3. The engine-shutdown decision ──────────────────────────────────
    //
    // `engine_shutdown` is the only operation that can end the process, so its
    // two gates are asserted as behaviour, not just as strings: the caller gate
    // (above) plus the engine's OWN config flag. A green "the TUI is allowed"
    // test is not the same claim as "the engine goes down when it is asked" —
    // this is the half that can actually kill it.

    /// A ConfigState pointed at a throwaway config.json holding the required
    /// keys, with the engine-shutdown flag set to `allowed`. Mirrors what
    /// `get_config` reads at query time (a missing key would resolve to the
    /// serde default, i.e. false).
    fn shutdown_config(dir: &std::path::Path, allowed: bool) -> Arc<Mutex<ConfigState>> {
        use crate::config::Config;
        std::fs::create_dir_all(dir).unwrap();
        let content = format!(
            r#"{{
    "timeline_database_location": "./test.db",
    "timeline_database_backup_location": "./test-backup.db",
    "port": 9734,
    "shutdown_on_request": {}
}}"#,
            allowed
        );
        let path = dir.join("config.json");
        std::fs::write(&path, &content).unwrap();
        let config: Config = serde_json::from_str(&content).unwrap();
        Arc::new(Mutex::new(ConfigState {
            path,
            last_size: content.len() as u32,
            last_modified: None,
            config,
            pin: 0,
            jwt_secret: String::new(),
        }))
    }

    fn temp_dir(tag: &str) -> std::path::PathBuf {
        std::env::temp_dir().join(format!("cockatiel-shutdown-{}-{}", tag, Uuid::new_v4()))
    }

    /// The load-bearing test, refused half: with the flag false the request is
    /// REFUSED, the error names the key that would change that, and — the part
    /// that matters most — the shutdown signal is never raised, so the engine
    /// keeps running.
    #[test]
    fn a_disabled_engine_refuses_the_request_and_keeps_running() {
        let dir = temp_dir("disabled");
        let config_state = shutdown_config(&dir, false);
        let shutdown = ShutdownSignal::new();
        let ui_state = Arc::new(Mutex::new(EngineState::new()));

        let outcome = engine_shutdown(&config_state, &shutdown, &ui_state, TUI);

        assert!(
            !outcome.success,
            "a disabled engine must not report success"
        );
        assert_eq!(outcome.error, ENGINE_SHUTDOWN_DISABLED);
        // The refusal has to be actionable: it names the config key.
        assert!(
            outcome.error.contains("shutdown_on_request"),
            "the refusal must name the config key that would enable it: {}",
            outcome.error
        );
        assert!(
            outcome.result_blob.is_empty(),
            "a refusal carries no payload — only the error"
        );
        // Nothing was raised, so the main loop's exit is never released.
        assert_eq!(
            shutdown.stage(),
            ShutdownStage::Idle,
            "a refused shutdown must leave the engine running"
        );
        std::fs::remove_dir_all(&dir).ok();
    }

    /// The load-bearing test, accepted half: with the flag true the request is
    /// ACCEPTED and the shutdown is raised — as `Requested`, not `Answered`,
    /// because the response is still to be written.
    #[test]
    fn an_enabled_engine_accepts_the_request_and_raises_the_shutdown() {
        let dir = temp_dir("enabled");
        let config_state = shutdown_config(&dir, true);
        let shutdown = ShutdownSignal::new();
        let ui_state = Arc::new(Mutex::new(EngineState::new()));

        let outcome = engine_shutdown(&config_state, &shutdown, &ui_state, TUI);

        assert!(outcome.success, "an enabled engine must accept the request");
        assert_eq!(outcome.error, "");
        let json: serde_json::Value = serde_json::from_slice(&outcome.result_blob)
            .expect("the acceptance is machine-readable");
        assert_eq!(json["shutdown"], true);
        assert_eq!(json["requested_by"], TUI);
        // Requested, NOT answered: the answer is still queued, and the process
        // must not be allowed to exit until it has been written.
        assert_eq!(
            shutdown.stage(),
            ShutdownStage::Requested,
            "the exit must wait for the answer"
        );
        std::fs::remove_dir_all(&dir).ok();
    }

    /// An engine that has never heard of the flag — a config.json written
    /// before it existed — refuses. This is the state almost every deployment
    /// is actually in, and it must not be killable over the wire.
    #[test]
    fn an_engine_without_the_key_refuses_by_default() {
        let dir = temp_dir("absent");
        std::fs::create_dir_all(&dir).unwrap();
        let content = r#"{
    "timeline_database_location": "./test.db",
    "timeline_database_backup_location": "./test-backup.db",
    "port": 9734
}"#;
        let path = dir.join("config.json");
        std::fs::write(&path, content).unwrap();
        let config: crate::config::Config = serde_json::from_str(content).unwrap();
        assert!(
            !config.shutdown_on_request,
            "an absent key must resolve to disabled, not to permitted"
        );
        let config_state = Arc::new(Mutex::new(ConfigState {
            path,
            last_size: content.len() as u32,
            last_modified: None,
            config,
            pin: 0,
            jwt_secret: String::new(),
        }));
        let shutdown = ShutdownSignal::new();
        let ui_state = Arc::new(Mutex::new(EngineState::new()));

        let outcome = engine_shutdown(&config_state, &shutdown, &ui_state, TUI);
        assert!(!outcome.success);
        assert_eq!(outcome.error, ENGINE_SHUTDOWN_DISABLED);
        assert_eq!(shutdown.stage(), ShutdownStage::Idle);
        std::fs::remove_dir_all(&dir).ok();
    }

    /// The whole point of the two-stage signal: the process may not exit until
    /// the answer has reached the caller's socket. This walks the exact
    /// sequence the connection task runs, on a real channel.
    #[tokio::test]
    async fn the_answer_reaches_the_socket_before_the_process_may_exit() {
        let dir = temp_dir("ordering");
        let config_state = shutdown_config(&dir, true);
        let shutdown = ShutdownSignal::new();
        let ui_state = Arc::new(Mutex::new(EngineState::new()));

        // The process is watching for the answer from the start.
        let observer = shutdown.clone();
        let exit = tokio::spawn(async move { observer.wait_answered().await });

        // 1. The query path accepts and raises the request; the answer is built.
        let outcome = engine_shutdown(&config_state, &shutdown, &ui_state, TUI);
        assert!(outcome.success);
        assert_eq!(shutdown.stage(), ShutdownStage::Requested);

        // 2. The connection task queues the answer…
        let (tx, mut rx) = tokio::sync::mpsc::channel::<ContainerForModule>(64);
        tx.send(build_query_response(
            "tok",
            "uuid",
            "engine_shutdown",
            outcome,
        ))
        .await
        .expect("the answer is queued");
        // …and only THEN arms the flush. Everything enqueued after this point
        // is behind the answer, because the channel is FIFO.
        let shutdown_flush = true;

        // Traffic from another task (the log broadcast) lands after the arm.
        tx.send(build_query_response(
            "tok",
            "uuid",
            "db_status",
            QueryOutcome::success(b"{}".to_vec()),
        ))
        .await
        .expect("later traffic is queued behind the answer");

        // 3. The process must still be waiting: the answer is on the channel,
        //    not on the socket yet.
        tokio::time::sleep(Duration::from_millis(20)).await;
        assert!(
            !exit.is_finished(),
            "the engine must not exit while the answer is still queued"
        );
        assert_eq!(shutdown.stage(), ShutdownStage::Requested);

        // 4. The first frame this socket writes is the answer — the write
        //    completes, and only then does the connection hand the exit back.
        let first = rx.recv().await.expect("a frame is written");
        assert_eq!(
            result_of(&first).query_id,
            "engine_shutdown",
            "the first frame after the flush is armed must be the answer"
        );
        assert!(result_of(&first).success);
        assert!(
            !exit.is_finished(),
            "the frame is written, but the handoff has not happened yet"
        );
        if shutdown_flush {
            shutdown.mark_answered();
        }

        // 5. Only now may the process exit.
        tokio::time::timeout(Duration::from_secs(1), exit)
            .await
            .expect("the exit is released once the answer is confirmed")
            .expect("the observer did not panic");
        assert_eq!(shutdown.stage(), ShutdownStage::Answered);
        std::fs::remove_dir_all(&dir).ok();
    }

    /// The same guarantee from the other direction: an engine nobody asked to
    /// stop never releases the exit, however long the process watches.
    #[tokio::test]
    async fn an_engine_that_was_not_asked_never_releases_its_exit() {
        let shutdown = ShutdownSignal::new();
        assert_eq!(shutdown.stage(), ShutdownStage::Idle);
        assert!(
            tokio::time::timeout(Duration::from_millis(50), shutdown.wait_answered())
                .await
                .is_err(),
            "the process must keep running until a shutdown is requested AND answered"
        );
    }

    /// The socket died with the answer still queued: no answer can ever arrive,
    /// so the exit must be released rather than left hanging. This is the
    /// end-of-connection path in `handle_connection`.
    #[tokio::test]
    async fn a_dead_socket_releases_the_exit_instead_of_hanging_the_process() {
        let shutdown = ShutdownSignal::new();
        let observer = shutdown.clone();
        let exit = tokio::spawn(async move { observer.wait_answered().await });

        shutdown.request();
        // The connection ended before the frame was written.
        shutdown.mark_answered();

        tokio::time::timeout(Duration::from_secs(1), exit)
            .await
            .expect("the exit is released even when the answer never arrived")
            .expect("the observer did not panic");
    }

    /// An engine watching for the request must see it, and the stage must be
    /// readable without awaiting (the main loop also checks it per connection).
    #[tokio::test]
    async fn a_subscriber_sees_the_request() {
        let shutdown = ShutdownSignal::new();
        let mut stage = shutdown.subscribe();
        assert_eq!(*stage.borrow_and_update(), ShutdownStage::Idle);

        shutdown.request();
        tokio::time::timeout(Duration::from_secs(1), stage.changed())
            .await
            .expect("a pending request wakes the accept loop")
            .expect("the sender is alive");
        assert_eq!(*stage.borrow(), ShutdownStage::Requested);
    }

    /// Restart semantics: a shutdown request must leave NOTHING behind for the
    /// next boot. The engine keeps no "asked to stop" state — config.json is
    /// untouched and the pipeline is not paused or released on the way out — so
    /// a restart is governed by exactly the settings it would have been had
    /// the request never come: it comes back per `start_paused` (paused by
    /// default) and the recovery drain picks up anything still 'queued'.
    ///
    /// The pipeline point matters: releasing held messages on the way out would
    /// dispatch them to modules that are about to be disconnected, and pausing
    /// would be a state change nobody asked for. They stay 'queued', which is
    /// the one durable state the engine already keeps.
    #[test]
    fn a_shutdown_request_leaves_nothing_behind_for_the_next_boot() {
        for allowed in [false, true] {
            let dir = temp_dir(if allowed { "written-yes" } else { "written-no" });
            let config_state = shutdown_config(&dir, allowed);
            let path = config_state.lock().unwrap().path.clone();
            let before = std::fs::read_to_string(&path).unwrap();

            let shutdown = ShutdownSignal::new();
            let ui_state = Arc::new(Mutex::new(EngineState::new()));
            let _ = engine_shutdown(&config_state, &shutdown, &ui_state, TUI);

            assert_eq!(
                std::fs::read_to_string(&path).unwrap(),
                before,
                "a shutdown request must not write to config.json (allowed={allowed})"
            );
            std::fs::remove_dir_all(&dir).ok();
        }
    }

    // ── 4. The response envelope ──────────────────────────────────────────

    fn result_of(
        container: &ContainerForModule,
    ) -> &crate::cockatiel_protobuf::DatabaseQueryResult {
        match container.payload.as_ref().expect("payload present") {
            Payload::DatabaseQueryResult(r) => r,
            other => panic!("expected DatabaseQueryResult, got {other:?}"),
        }
    }

    #[test]
    fn a_successful_result_carries_a_blob_and_no_error() {
        let blob = br#"{"timeline_backup":true}"#.to_vec();
        let container = build_query_response(
            "token-abc",
            "0192f0aa-1111-7aaa-8000-000000000001",
            "db_status",
            QueryOutcome::success(blob.clone()),
        );
        // Envelope.
        assert_eq!(container.version, cockatiel_proto::PROTOCOL_VERSION);
        assert_eq!(container.auth_token, "token-abc");
        assert_eq!(
            container.module_instance_uuid7,
            "0192f0aa-1111-7aaa-8000-000000000001"
        );
        // Result.
        let r = result_of(&container);
        assert!(r.success);
        assert_eq!(r.error, "");
        assert_eq!(r.result_blob, blob);
        assert_eq!(r.query_id, "db_status");
    }

    #[test]
    fn a_denied_result_carries_an_error_and_no_blob() {
        let container = build_query_response(
            "token-abc",
            "0192f0aa-1111-7aaa-8000-000000000002",
            "userdb_get_user",
            QueryOutcome::denied("User database access denied: not the TUI"),
        );
        let r = result_of(&container);
        assert!(!r.success);
        assert_eq!(r.error, "User database access denied: not the TUI");
        assert!(r.result_blob.is_empty(), "a denial must not carry a blob");
        assert_eq!(r.query_id, "userdb_get_user");
    }

    #[test]
    fn every_gate_denial_produces_a_well_formed_failure_envelope() {
        // End-to-end over the pure path: classify -> gate -> deny -> envelope.
        for query_id in [
            "test_run",
            "test_probe",
            "test_archive",
            "pipeline_set_paused",
            "engine_shutdown",
            "audit_list",
            "audit_approve",
            "audit_reject",
            "userdb_adjust_score",
            "userdb_get_user",
            "set_credentials",
        ] {
            let expected = denial(query_id, NORMAL).expect("this query_id is gated");
            let container = build_query_response(
                "tok",
                "uuid",
                query_id,
                QueryOutcome::denied(
                    caller_gate(classify_query(query_id), &test_permissions(NORMAL))
                        .unwrap(),
                ),
            );
            let r = result_of(&container);
            assert!(!r.success, "{query_id:?} denial must not report success");
            assert_eq!(r.error, expected, "{query_id:?}");
            assert!(
                r.result_blob.is_empty(),
                "{query_id:?} denial must not carry a blob"
            );
        }
    }

    #[test]
    fn the_outcome_triple_still_converts_from_the_bare_tuple() {
        // The helpers all return `(bool, Vec<u8>, String)`; that is the shape
        // the dispatcher has always produced and it must survive the move.
        let from_tuple: QueryOutcome = (true, b"raw".to_vec(), String::new()).into();
        assert!(from_tuple.success);
        assert_eq!(from_tuple.result_blob, b"raw");
        assert_eq!(from_tuple.error, "");

        let denied: QueryOutcome = (false, Vec::new(), "boom".to_string()).into();
        assert!(!denied.success);
        assert!(denied.result_blob.is_empty());
        assert_eq!(denied.error, "boom");
    }

    #[test]
    fn a_success_with_no_payload_stays_a_success() {
        // An empty-blob success is a SUCCESS, not a failure. Easy to conflate
        // with a denial; the distinction is what lets a caller distinguish
        // "nothing to return" from "refused", so it is asserted here.
        let outcome = QueryOutcome::success(Vec::new());
        assert!(outcome.success);
        assert!(outcome.result_blob.is_empty());
        assert_eq!(outcome.error, "");
    }

    // ── 5. Self-reported module RAM ───────────────────────────────────────

    fn metrics_store() -> SharedModuleMetrics {
        Arc::new(Mutex::new(HashMap::new()))
    }

    #[test]
    fn a_metrics_report_is_accepted_from_an_arbitrary_module_and_stored_under_it() {
        let store = metrics_store();
        let outcome =
            apply_module_metrics_report(&store, "youtube-adapter", r#"{"rss_bytes": 123456789}"#);
        assert!(outcome.success);
        assert_eq!(outcome.result_blob, br#"{"ok":true}"#);
        let map = store.lock().unwrap();
        let stored = map.get("youtube-adapter").expect("stored under the caller");
        assert_eq!(stored.rss_bytes, 123_456_789);
        assert!(stored.updated_at_ms > 0);
    }

    #[test]
    fn a_metrics_report_cannot_spoof_another_modules_key() {
        // The payload names another module; the engine must ignore it and key
        // the report by the authenticated caller.
        let store = metrics_store();
        let outcome = apply_module_metrics_report(
            &store,
            "twitch-adapter",
            r#"{"rss_bytes": 4096, "module_name": "cockatiel-tui", "name": "cockatiel-tui"}"#,
        );
        assert!(outcome.success);
        let map = store.lock().unwrap();
        assert!(
            map.contains_key("twitch-adapter"),
            "the caller owns the report"
        );
        assert!(
            !map.contains_key("cockatiel-tui"),
            "a payload name must never become a map key"
        );
    }

    #[test]
    fn malformed_zero_and_absurd_metrics_reports_are_rejected() {
        let store = metrics_store();
        for payload in [
            "",
            "{",
            "{}",
            "[]",
            r#"{"rss_bytes": 0}"#,
            r#"{"rss_bytes": -1}"#,
            r#"{"rss_bytes": "123"}"#,
            r#"{"rss_bytes": 1099511627777}"#,
        ] {
            let outcome = apply_module_metrics_report(&store, NORMAL, payload);
            assert!(!outcome.success, "payload {payload:?} must be denied");
            assert!(outcome.result_blob.is_empty());
        }
        assert!(
            store.lock().unwrap().is_empty(),
            "a rejected report must not be stored"
        );
    }

    #[test]
    fn module_list_ram_exposes_fresh_values_and_hides_stale_ones() {
        let store = metrics_store();
        let now = now_ms();
        {
            let mut map = store.lock().unwrap();
            map.insert(
                "fresh".to_string(),
                ModuleMetrics {
                    rss_bytes: 4096,
                    updated_at_ms: now - 1_000,
                },
            );
            map.insert(
                "at-ttl".to_string(),
                ModuleMetrics {
                    rss_bytes: 8192,
                    updated_at_ms: now - MODULE_METRICS_TTL_MS,
                },
            );
            map.insert(
                "stale".to_string(),
                ModuleMetrics {
                    rss_bytes: 16_384,
                    updated_at_ms: now - MODULE_METRICS_TTL_MS - 1,
                },
            );
        }
        let fresh = fresh_module_ram_metrics(&store, now);
        assert_eq!(fresh.get("fresh"), Some(&4096));
        assert!(!fresh.contains_key("at-ttl"), "30s old is stale");
        assert!(!fresh.contains_key("stale"));
        assert!(
            !fresh.contains_key("never-reported"),
            "a module with no report has no value"
        );
    }

    #[test]
    fn module_list_build_percent_tracks_remote_start_progress_updates() {
        use crate::cockatiel_protobuf::{
            node_envelope::Payload, NodeEnvelope, NodeIdentity, NodeInstance,
            NodeInstanceState, NodeOpKind, NodeOpOutcome, NodeOperation,
            NodeOperationProgress, NodeOperationResult, NodeRegister, NodeStartParams,
            NodeStateReport,
        };
        let mut placements = HashMap::new();
        placements.insert("remote-mod".to_string(), "node-1".to_string());
        let hub = crate::node_link::NodeHub::new_with_logger(
            1,
            "",
            30,
            1024 * 1024,
            placements,
            Some(std::sync::Arc::new(|_| {})),
        );
        hub.registry().preapprove_node("node-1", "rig", "");
        let (tx, _rx) = tokio::sync::mpsc::channel(16);
        let ack = hub.register_node(
            1,
            &NodeRegister {
                identity: Some(NodeIdentity {
                    node_id: "node-1".into(),
                    node_boot_id: "boot-1".into(),
                    name: "rig".into(),
                    os: "linux".into(),
                    arch: "x86_64".into(),
                    node_version: "0.1.0".into(),
                }),
                protocol_version: cockatiel_proto::NODE_PROTOCOL_VERSION,
                engine_epoch: 1,
                auth_token: String::new(),
            },
            tx,
        );
        assert!(ack.accepted);
        crate::node_link::init_global(hub.clone());

        let supervisor = std::sync::Arc::new(std::sync::Mutex::new(
            crate::supervision::ProcessTable::new(),
        ));
        hub.send_operation(
            "node-1",
            NodeOperation {
                op_id: "op-remote-start".into(),
                kind: NodeOpKind::Start as i32,
                instance_id: "inst-r".into(),
                module_name: "remote-mod".into(),
                node_id: "node-1".into(),
                engine_epoch: 1,
                placement_generation: 1,
                timeout_secs: 60,
                source_module_name: String::new(),
                params: Some(crate::cockatiel_protobuf::node_operation::Params::Start(
                    NodeStartParams::default(),
                )),
            },
        )
        .unwrap();
        let envelope = |payload: Payload| NodeEnvelope {
            version: cockatiel_proto::NODE_PROTOCOL_VERSION,
            engine_epoch: 1,
            node_id: "node-1".into(),
            correlation_id: String::new(),
            seq: 1,
            payload: Some(payload),
        };

        let mut row = serde_json::json!({ "name": "remote-mod" });
        apply_module_build_fields(&mut row, &supervisor, "remote-mod");
        // START op pending before building progress: module_list already marks
        // building (no session yet) and progress starts at 0.
        assert_eq!(row["building"], serde_json::json!(true));
        assert_eq!(row["build_percent"], serde_json::json!(0));

        for percent in [42u32, 87u32] {
            hub.handle_envelope(
                "node-1",
                1,
                envelope(Payload::OperationProgress(NodeOperationProgress {
                    op_id: "op-remote-start".into(),
                    state: NodeInstanceState::Building as i32,
                    stage: "build".into(),
                    detail: String::new(),
                    percent,
                })),
            )
            .unwrap();
            let mut row = serde_json::json!({ "name": "remote-mod" });
            apply_module_build_fields(&mut row, &supervisor, "remote-mod");
            assert_eq!(row["building"], serde_json::json!(true));
            assert_eq!(row["build_percent"], serde_json::json!(percent));
        }

        hub.handle_envelope(
            "node-1",
            1,
            envelope(Payload::OperationResult(NodeOperationResult {
                op_id: "op-remote-start".into(),
                outcome: NodeOpOutcome::Succeeded as i32,
                reason: String::new(),
                exit_code: 0,
                error_code: String::new(),
                detail: String::new(),
            })),
        )
        .unwrap();
        hub.handle_envelope(
            "node-1",
            1,
            envelope(Payload::StateReport(NodeStateReport {
                seq: 1,
                instances: vec![NodeInstance {
                    instance_id: "inst-r".into(),
                    module_name: "remote-mod".into(),
                    state: NodeInstanceState::Running as i32,
                    pid: 123,
                    started_at_ms: 0,
                    restart_count: 0,
                    rss_bytes: 0,
                    pss_bytes: 0,
                    placement_generation: 1,
                }],
                generated_at_ms: 0,
                engine_epoch: 1,
            })),
        )
        .unwrap();
        let mut row = serde_json::json!({ "name": "remote-mod" });
        apply_module_build_fields(&mut row, &supervisor, "remote-mod");
        assert_eq!(row["building"], serde_json::json!(false));
        assert_eq!(row["build_percent"], serde_json::json!(0));
    }

    #[test]
    fn module_list_rows_default_ram_bytes_to_null() {
        let mut row = serde_json::json!({ "name": "clip" });
        apply_module_row_defaults(&mut row);
        assert_eq!(row["ram_bytes"], serde_json::Value::Null);
        // An existing value must survive the defaults pass.
        let mut reported = serde_json::json!({ "name": "clip", "ram_bytes": 1234 });
        apply_module_row_defaults(&mut reported);
        assert_eq!(reported["ram_bytes"], serde_json::json!(1234));
    }

    #[test]
    fn module_list_rows_default_ping_ms_to_zero() {
        let mut row = serde_json::json!({ "name": "clip" });
        apply_module_row_defaults(&mut row);
        assert_eq!(row["ping_ms"], serde_json::json!(0));
        // A measured latency must survive the defaults pass.
        let mut measured = serde_json::json!({ "name": "clip", "ping_ms": 12 });
        apply_module_row_defaults(&mut measured);
        assert_eq!(measured["ping_ms"], serde_json::json!(12));
    }
}

#[test]
fn module_position_from_config_uses_the_ordering_lists() {
    // The engine config's ordering lists are the AUTHORITATIVE position — the
    // TUI rewrites them at runtime, so a connected module's reported stage must
    // follow config.json, not the stage it connected on. This is what stops the
    // TUI's stage-move view from resetting on the next module_list poll.
    let config: Config = serde_json::from_str(
        r#"{
        "timeline_database_location": "./t.db",
        "timeline_database_backup_location": "./b.db",
        "port": 9734,
        "inputs": [{"name":"twitch","priority":100}],
        "preprocessModules": [{"name":"clip","priority":100}],
        "inprocessModules": [{"name":"ban","priority":100}],
        "postprocessModules": [{"name":"tts","priority":100}]
    }"#,
    )
    .unwrap();

    assert_eq!(
        module_position_from_config(&config, "twitch").as_deref(),
        Some("input")
    );
    assert_eq!(
        module_position_from_config(&config, "clip").as_deref(),
        Some("preprocess")
    );
    assert_eq!(
        module_position_from_config(&config, "ban").as_deref(),
        Some("inprocess")
    );
    assert_eq!(
        module_position_from_config(&config, "tts").as_deref(),
        Some("postprocess")
    );
    assert_eq!(module_position_from_config(&config, "not-listed"), None);
}

#[test]
fn module_load_counts_expects_autostart_plus_live_and_excludes_the_host() {
    // Expected = discovered autostart-true modules ∪ live modules. The config
    // ordering lists are NOT consulted (the engine auto-places everything,
    // including dev/test entries and the host, so they over-count). Liveness
    // follows the per-row rules: authenticated, not shut down, not
    // unresponsive. The host control surface never counts.
    let dir = std::env::temp_dir().join(format!("ckt-load-{}", uuid::Uuid::new_v4()));
    let write_manifest = |name: &str, autostart: bool| {
        let mdir = dir.join(name);
        std::fs::create_dir_all(&mdir).unwrap();
        std::fs::write(
            mdir.join("cockatiel_module_info.json"),
            format!(r#"{{"name":"{}","autostart":{}}}"#, name, autostart),
        )
        .unwrap();
    };
    write_manifest("twitch", true);
    write_manifest("clip", true);
    write_manifest("ban", true);
    write_manifest("manual", false);
    // A host-named manifest is still excluded from the expected set.
    write_manifest("cockatiel-tui", true);

    let mut registry = crate::module_manager::ModuleRegistry::new();
    registry.discover(std::slice::from_ref(&dir)).unwrap();

    let session = |name: &str, authenticated: bool, shutdown: bool, unresponsive: bool| {
        crate::auth::AuthSession {
            module_name: name.to_string(),
            instance_uuid7: format!("uuid-{name}"),
            auth_token: String::new(),
            position: "preprocess".to_string(),
            priority: 100,
            authenticated,
            connected_at: Some(1),
            shutdown_at: if shutdown { Some(2) } else { None },
            last_activity_ms: 1,
            last_probe_at_ms: 0,
            probe_deadline_ms: 0,
            ping_ms: 0,
            ping_sent_at_ms: 0,
            unresponsive,
            peer_loopback: true,
            socket_token: 1,
        }
    };

    let sessions = vec![
        session("twitch", true, false, false),
        session("clip", true, false, false),
        // A manually-started, non-autostart module — counts because it is live.
        session("manual", true, false, false),
        // Autostart but not live.
        session("ban", true, true, false),
        // The host is live but must not count.
        session("cockatiel-tui", true, false, false),
    ];
    assert_eq!(
        module_load_counts(&registry, &sessions),
        (4, 3, false),
        "twitch+clip+ban(autostart)+manual(live) expected; twitch+clip+manual live"
    );

    // An unresponsive module is not live either, so `manual` (only expected
    // while live) drops out of the denominator too.
    let sessions = vec![session("twitch", true, false, true)];
    assert_eq!(module_load_counts(&registry, &sessions), (3, 0, false));

    // An unauthenticated session does not count.
    let sessions = vec![session("twitch", false, false, false)];
    assert_eq!(module_load_counts(&registry, &sessions), (3, 0, false));

    // Nothing discovered and nothing live → ready by definition.
    let empty = crate::module_manager::ModuleRegistry::new();
    assert_eq!(module_load_counts(&empty, &[]), (0, 0, true));

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn sort_module_list_alphabetizes_fixed_stages_and_keeps_the_inprocess_chain() {
    let config: Config = serde_json::from_str(
        r#"{
        "timeline_database_location": "./t.db",
        "timeline_database_backup_location": "./b.db",
        "port": 9734,
        "inputs": [{"name":"twitch","priority":100},{"name":"discord","priority":100}],
        "preprocessModules": [{"name":"zeta","priority":100},{"name":"alpha","priority":100}],
        "inprocessModules": [{"name":"score-messages","priority":100},{"name":"demerit","priority":100}],
        "postprocessModules": [{"name":"tts","priority":100},{"name":"clip","priority":100}]
    }"#,
    )
    .unwrap();
    let mk = |name: &str, pos: &str| serde_json::json!({ "name": name, "position": pos });
    let mut list = vec![
        mk("mystery-b", "unknown"),
        mk("alpha", "preprocess"),
        mk("clip", "postprocess"),
        mk("discord", "input"),
        mk("demerit", "inprocess"),
        mk("zeta", "preprocess"),
        mk("mystery-a", "unknown"),
        mk("tts", "postprocess"),
        mk("score-messages", "inprocess"),
        mk("twitch", "input"),
        mk("control-z", "control"),
        mk("control-a", "control"),
    ];
    sort_module_list(&config, &mut list);

    let names_for = |pos: &str| -> Vec<String> {
        list.iter()
            .filter(|e| e["position"] == pos)
            .map(|e| e["name"].as_str().unwrap().to_string())
            .collect()
    };
    assert_eq!(names_for("input"), vec!["discord", "twitch"]);
    assert_eq!(names_for("preprocess"), vec!["alpha", "zeta"]);
    assert_eq!(names_for("inprocess"), vec!["score-messages", "demerit"]);
    assert_eq!(names_for("postprocess"), vec!["clip", "tts"]);
    assert_eq!(names_for("control"), vec!["control-a", "control-z"]);
    assert_eq!(names_for("unknown"), vec!["mystery-a", "mystery-b"]);
}

#[test]
fn sort_module_list_keeps_the_inprocess_chain_order_visible() {
    // The in-process stage is an ordered chain; the TUI renders module_list in
    // response order, so the chain position must be preserved there while the
    // pre-process stage now preserves its config order too.
    let config: Config = serde_json::from_str(
        r#"{
        "timeline_database_location": "./t.db",
        "timeline_database_backup_location": "./b.db",
        "port": 9734,
        "inprocessModules": [
            {"name":"score-messages","priority":100},
            {"name":"demerit","priority":100},
            {"name":"predictions","priority":100}
        ],
        "preprocessModules": [{"name":"banned-words","priority":100},{"name":"clip","priority":100}]
    }"#,
    )
    .unwrap();

    let mk = |name: &str, pos: &str| serde_json::json!({ "name": name, "position": pos });
    let mut list = vec![
        mk("demerit", "inprocess"),
        mk("clip", "preprocess"),
        mk("predictions", "inprocess"),
        mk("score-messages", "inprocess"),
        mk("banned-words", "preprocess"),
    ];
    sort_module_list(&config, &mut list);

    let names: Vec<&str> = list.iter().map(|e| e["name"].as_str().unwrap()).collect();
    assert_eq!(
        names,
        vec![
            "score-messages",
            "demerit",
            "predictions",
            "banned-words",
            "clip"
        ],
        "in-process modules must keep their chain order (config order), pre-process stays alphabetical"
    );
}

#[test]
fn current_autostart_reads_the_live_manifest_not_the_discovery_snapshot() {
    // The TUI toggles autostart by rewriting the module's manifest file at
    // runtime. `current_autostart` must reflect that write (the cached discovery
    // value would otherwise report the OLD state and the TUI's A marker would
    // flip back on the next poll).
    let dir = std::env::temp_dir().join(format!("cockatiel-autostart-{}", uuid::Uuid::new_v4()));
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(
        dir.join("cockatiel_module_info.json"),
        r#"{"name":"m","autostart":false}"#,
    )
    .unwrap();
    let discovered = crate::module_manager::DiscoveredModule {
        manifest: crate::module_manager::ModuleManifest {
            name: "m".into(),
            description: String::new(),
            version: String::new(),
            color: String::new(),
            kind: String::new(),
            capabilities: "postprocess".into(),
            root_file: String::new(),
            launch_command: String::new(),
            command_flags: vec![],
            autostart: false,
            live_only: false,
            binary: serde_json::Value::Null,
            build_command: String::new(),
            build_flags: vec![],
            terminal: false,
            adapter: false,
            credentials: vec![],
            permissions: vec![],
            setup_url: String::new(),
            unresponsive_timeout_secs: 0,
            probe_response_secs: 0,
            price: 0,
            min_rank: 0.0,
            authority: crate::module_manager::default_authority(),
            allow_standby: None,
        },
        directory: dir.clone(),
        git_revision: None,
    };
    // Discovery snapshot says false; the file says false -> false.
    assert!(!current_autostart(&discovered));

    // Toggle the file (what the TUI's `a` press does); the helper now reports
    // true even though the discovery snapshot is still false.
    std::fs::write(
        dir.join("cockatiel_module_info.json"),
        r#"{"name":"m","autostart":true}"#,
    )
    .unwrap();
    assert!(
        current_autostart(&discovered),
        "must read the live manifest, not the snapshot"
    );

    // A missing/unreadable file falls back to the snapshot value.
    std::fs::remove_file(dir.join("cockatiel_module_info.json")).unwrap();
    assert!(
        !current_autostart(&discovered),
        "fallback to the discovery value"
    );

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn discovered_module_entry_exposes_version_and_git_commit() {
    let manifest: crate::module_manager::ModuleManifest = serde_json::from_value(
        serde_json::json!({ "name": "m", "version": "1.2.3", "color": "#9146FF" }),
    )
    .expect("minimal manifest deserializes");
    let discovered = crate::module_manager::DiscoveredModule {
        manifest,
        directory: std::path::PathBuf::from("/nonexistent/cockatiel-module"),
        git_revision: Some("abc1234".to_string()),
    };

    let entry = discovered_module_entry(
        "m",
        &discovered,
        0,
        0.0,
        crate::module_manager::default_authority(),
        None,
        HashMap::new(),
        false,
    );

    assert_eq!(entry["version"], serde_json::json!("1.2.3"));
    assert_eq!(entry["color"], serde_json::json!("#9146FF"));
    assert_eq!(entry["git_commit"], serde_json::json!("abc1234"));
    // A manifest without a setup URL reports the empty default.
    assert_eq!(entry["setup_url"], serde_json::json!(""));
}

#[test]
fn discovered_module_entry_exposes_the_manifest_setup_url() {
    // The TUI credential form shows the same setup link as the approval prompt;
    // module_list must carry the manifest's `setup_url` for discovered modules.
    let manifest: crate::module_manager::ModuleManifest = serde_json::from_value(
        serde_json::json!({
            "name": "m",
            "setup_url": "https://example.test/setup"
        }),
    )
    .expect("manifest with setup_url deserializes");
    let discovered = crate::module_manager::DiscoveredModule {
        manifest,
        directory: std::path::PathBuf::from("/nonexistent/cockatiel-module"),
        git_revision: None,
    };

    let entry = discovered_module_entry(
        "m",
        &discovered,
        0,
        0.0,
        crate::module_manager::default_authority(),
        None,
        HashMap::new(),
        false,
    );

    assert_eq!(
        entry["setup_url"],
        serde_json::json!("https://example.test/setup")
    );
}

#[test]
fn discovered_module_entry_reports_null_git_commit_when_unknown() {
    let manifest: crate::module_manager::ModuleManifest =
        serde_json::from_value(serde_json::json!({ "name": "m" }))
            .expect("minimal manifest deserializes");
    let discovered = crate::module_manager::DiscoveredModule {
        manifest,
        directory: std::path::PathBuf::from("/nonexistent/cockatiel-module"),
        git_revision: None,
    };

    let entry = discovered_module_entry(
        "m",
        &discovered,
        0,
        0.0,
        crate::module_manager::default_authority(),
        None,
        HashMap::new(),
        false,
    );

    assert_eq!(entry["version"], serde_json::json!(""));
    assert!(entry["git_commit"].is_null());
}

#[test]
fn non_discovered_module_rows_get_empty_colour_and_defaults() {
    // A row built only from modules.json / a live session never passes through
    // `discovered_module_entry`, so the aggregate loop must fill the missing
    // display fields with their empty defaults.
    let mut row = serde_json::json!({ "name": "registered-only" });
    apply_module_row_defaults(&mut row);
    assert_eq!(row["version"], serde_json::json!(""));
    assert!(row["git_commit"].is_null());
    assert_eq!(row["color"], serde_json::json!(""));
    assert_eq!(row["setup_url"], serde_json::json!(""));

    // An existing colour is preserved (discovered rows already carry it).
    let mut with_color = serde_json::json!({ "name": "m", "color": "#9146FF" });
    apply_module_row_defaults(&mut with_color);
    assert_eq!(with_color["color"], serde_json::json!("#9146FF"));
}

#[test]
fn stats_payload_defaults_to_all_time_and_240_columns() {
    let absent = parse_stats_chart_params("");
    assert_eq!(absent.window_secs, 0);
    assert_eq!(absent.columns, 240);

    // Not an object (and invalid JSON) still falls back to the defaults.
    assert_eq!(parse_stats_chart_params("not json"), absent);
    assert_eq!(parse_stats_chart_params("[]"), absent);
    assert_eq!(parse_stats_chart_params(r#"{"window_secs":null}"#), absent);
}

#[test]
fn stats_payload_reads_window_and_clamps_columns() {
    let parsed = parse_stats_chart_params(r#"{"window_secs":300,"columns":500}"#);
    assert_eq!(parsed.window_secs, 300);
    assert_eq!(parsed.columns, 500);

    // An absent columns field keeps the default; a PRESENT 0 is clamped to 1.
    assert_eq!(
        parse_stats_chart_params(r#"{"window_secs":5,"columns":0}"#).columns,
        1
    );
    assert_eq!(
        parse_stats_chart_params(r#"{"window_secs":5}"#).columns,
        240
    );
    // Clamp to 1..=2000.
    assert_eq!(parse_stats_chart_params(r#"{"columns":0}"#).columns, 1);
    assert_eq!(
        parse_stats_chart_params(r#"{"columns":99999}"#).columns,
        2000
    );
    assert_eq!(parse_stats_chart_params(r#"{"columns":1}"#).columns, 1);
    assert_eq!(
        parse_stats_chart_params(r#"{"columns":2000}"#).columns,
        2000
    );
}

#[test]
fn chart_range_for_16_hours_and_240_columns() {
    let now = 1_700_000_000_000i64;
    let range = chart_range(now, 16 * 60 * 60, 240, None);
    // 16h / 240 = 4 min buckets; 16h is an exact multiple so alignment is a
    // no-op apart from rounding down to the 4-minute grid.
    assert_eq!(range.bucket_ms, 240_000);
    assert_eq!(range.end_ms, now);
    assert_eq!(range.start_ms % range.bucket_ms, 0);
    assert!(range.start_ms <= now - 16 * 60 * 60 * 1000);
}

#[test]
fn chart_range_scales_buckets_to_the_requested_columns() {
    let now = 1_700_000_000_000i64;
    let range = chart_range(now, 5 * 60, 240, None);
    // 300s / 240 = 1.25s -> 1250ms.
    assert_eq!(range.bucket_ms, 1_250);
    assert_eq!(range.start_ms, (now - 300_000) / 1_250 * 1_250);

    // A very wide pane on a small window still gets sub-second buckets, so it
    // can fill every display column instead of collapsing into the left edge.
    let wide = chart_range(now, 5 * 60, 2000, None);
    assert_eq!(wide.bucket_ms, 150);
    assert_eq!(wide.start_ms, (now - 300_000) / 150 * 150);

    // The bucket never goes below 1ms.
    let tiny = chart_range(now, 1, 2000, None);
    assert_eq!(tiny.bucket_ms, 1);
}

#[test]
fn chart_range_all_time_starts_at_earliest_persisted_event() {
    let now = 1_700_000_000_000i64;
    let earliest = now - 86_400_000; // a day of history
    let range = chart_range(now, 0, 240, Some(earliest));
    assert_eq!(range.end_ms, now);
    assert_eq!(range.bucket_ms, 86_400_000 / 240);
    assert_eq!(range.start_ms, earliest / range.bucket_ms * range.bucket_ms);

    // No persisted events at all: the window collapses to `now`; the 1ms
    // bucket floor keeps the SQL divisor sane.
    let empty = chart_range(now, 0, 240, None);
    assert_eq!(
        empty,
        ChartRange {
            start_ms: now,
            end_ms: now,
            bucket_ms: 1,
        }
    );
}

#[cfg(test)]
fn stale_gate_discovered(dir: &std::path::Path) -> crate::module_manager::DiscoveredModule {
    crate::module_manager::DiscoveredModule {
        manifest: crate::module_manager::ModuleManifest {
            name: "m".into(),
            description: String::new(),
            version: String::new(),
            color: String::new(),
            kind: String::new(),
            capabilities: "postprocess".into(),
            root_file: String::new(),
            launch_command: String::new(),
            command_flags: vec![],
            autostart: false,
            live_only: false,
            binary: serde_json::Value::Null,
            build_command: String::new(),
            build_flags: vec![],
            terminal: false,
            adapter: false,
            credentials: vec![],
            permissions: vec![],
            setup_url: String::new(),
            unresponsive_timeout_secs: 0,
            probe_response_secs: 0,
            // STALE discovery snapshot: the TUI has not edited these yet.
            price: 0,
            min_rank: 0.0,
            authority: 0,
            allow_standby: None,
        },
        directory: dir.to_path_buf(),
        git_revision: None,
    }
}

#[test]
fn live_gate_reads_the_live_manifest_not_the_discovery_snapshot() {
    // The TUI edits a module's price / rank gate / authority by rewriting the
    // manifest at runtime. `live_gate` must report the file's values, not the
    // cached discovery snapshot (which would make the TUI's optimistic edit
    // revert on the next `module_list` poll).
    let dir = std::env::temp_dir().join(format!("cockatiel-livegate-{}", uuid::Uuid::new_v4()));
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(
        dir.join("cockatiel_module_info.json"),
        r#"{"price":42,"min_rank":0.5,"authority":1}"#,
    )
    .unwrap();
    let discovered = stale_gate_discovered(&dir);

    assert_eq!(
        live_gate(&discovered),
        (42, 0.5, 1),
        "must read the live manifest, not the snapshot"
    );

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn live_gate_falls_back_to_the_snapshot_when_the_manifest_is_missing_or_partial() {
    let dir = std::env::temp_dir().join(format!(
        "cockatiel-livegate-fallback-{}",
        uuid::Uuid::new_v4()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    let discovered = stale_gate_discovered(&dir);

    // A missing file falls back to the snapshot values.
    assert_eq!(
        live_gate(&discovered),
        (0, 0.0, 0),
        "missing manifest falls back to the discovery snapshot"
    );

    // A partial manifest falls back per-field: the absent fields use the
    // snapshot, the present ones are read live.
    std::fs::write(dir.join("cockatiel_module_info.json"), r#"{"price":7}"#).unwrap();
    assert_eq!(
        live_gate(&discovered),
        (7, 0.0, 0),
        "absent fields fall back to the snapshot, present fields are live"
    );

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn channel_viewers_returns_stored_counts_and_honours_filter() {
    let stats: SharedChannelStats = Arc::new(Mutex::new(HashMap::new()));
    {
        let mut map = stats.lock().unwrap();
        map.insert(
            "twitch:vulbyte".to_string(),
            crate::ChannelStatsEntry {
                platform: "twitch".to_string(),
                channel: "vulbyte".to_string(),
                viewers: 1234,
                is_live: true,
                title: "hello stream".to_string(),
                updated_at: 1_700_000_000_000,
            },
        );
        map.insert(
            "kick:someone".to_string(),
            crate::ChannelStatsEntry {
                platform: "kick".to_string(),
                channel: "someone".to_string(),
                viewers: 56,
                is_live: true,
                title: String::new(),
                updated_at: 1_700_000_000_001,
            },
        );
        map.insert(
            "discord:111222".to_string(),
            crate::ChannelStatsEntry {
                platform: "discord".to_string(),
                channel: "111222".to_string(),
                viewers: 900,
                is_live: false,
                title: String::new(),
                updated_at: 1_700_000_000_002,
            },
        );
    }

    // No filter: every channel comes back.
    let (ok, body, err) = channel_viewers_virtual_query(&stats, "{}");
    assert!(ok, "expected success, got {err}");
    let json: serde_json::Value = serde_json::from_slice(&body).unwrap();
    let channels = json["channels"].as_array().unwrap();
    assert_eq!(channels.len(), 3);

    // Platform filter: only twitch.
    let (ok, body, _) = channel_viewers_virtual_query(&stats, r#"{"platform":"twitch"}"#);
    assert!(ok);
    let json: serde_json::Value = serde_json::from_slice(&body).unwrap();
    let channels = json["channels"].as_array().unwrap();
    assert_eq!(channels.len(), 1);
    assert_eq!(channels[0]["channel"], "vulbyte");
    assert_eq!(channels[0]["viewers"], 1234);
    assert_eq!(channels[0]["is_live"], true);

    // A malformed body is treated as "no filter" (never an error).
    let (ok, body, _) = channel_viewers_virtual_query(&stats, "not-json");
    assert!(ok);
    let json: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(json["channels"].as_array().unwrap().len(), 3);
}

#[test]
fn leaderboard_report_then_read_round_trips() {
    let store: SharedLeaderboard = Arc::new(Mutex::new(None));

    // Before any report, the reader serves an empty leaderboard (never errors).
    let read = leaderboard_read(&store);
    assert!(read.success);
    let json: serde_json::Value = serde_json::from_slice(&read.result_blob).unwrap();
    assert_eq!(json["entries"].as_array().unwrap().len(), 0);

    // The module's report replaces the cache and is echoed verbatim.
    let report = leaderboard_report(
        &store,
        r#"{"entries":[{"username":"vulbyte","earned":42,"score":100}]}"#,
    );
    assert!(report.success, "report rejected: {}", report.error);
    let read = leaderboard_read(&store);
    let json: serde_json::Value = serde_json::from_slice(&read.result_blob).unwrap();
    assert_eq!(json["entries"][0]["username"], "vulbyte");
    assert_eq!(json["entries"][0]["earned"], 42);

    // A malformed report is refused AND does not clobber the cache.
    let bad = leaderboard_report(&store, "not-json");
    assert!(!bad.success);
    let read = leaderboard_read(&store);
    let json: serde_json::Value = serde_json::from_slice(&read.result_blob).unwrap();
    assert_eq!(
        json["entries"][0]["username"], "vulbyte",
        "cache survived a bad report"
    );
}

#[test]
fn stream_control_round_trips_and_statuses_reset_on_write() {
    let store: SharedStreamSchedule = Arc::new(Mutex::new(StreamSchedule::default()));

    // Empty initially.
    let read = stream_schedule_read(&store);
    let json: serde_json::Value = serde_json::from_slice(&read.result_blob).unwrap();
    assert_eq!(json["title"], "");
    assert_eq!(json["revision"], 0);

    // A write sets fields and bumps the revision.
    let w = stream_control_write(
        &store,
        r#"{"title":"Coffee & Code","scheduled_start_ms":1700000000000}"#,
    );
    assert!(w.success, "write failed: {}", w.error);
    let json: serde_json::Value = serde_json::from_slice(&w.result_blob).unwrap();
    assert_eq!(json["title"], "Coffee & Code");
    assert_eq!(json["scheduled_start_ms"], 1_700_000_000_000i64);
    assert_eq!(json["revision"], 1);

    // An adapter reports a status.
    let s = stream_control_status_write(
        &store,
        r#"{"platform":"youtube","revision":1,"ok":true,"message":"title set"}"#,
    );
    assert!(s.success, "status failed: {}", s.error);
    let read = stream_schedule_read(&store);
    let json: serde_json::Value = serde_json::from_slice(&read.result_blob).unwrap();
    assert_eq!(json["statuses"][0]["platform"], "youtube");
    assert_eq!(json["statuses"][0]["ok"], true);

    // A second write bumps the revision and drops the now-stale status.
    let w = stream_control_write(&store, r#"{"title":"New Title"}"#);
    let json: serde_json::Value = serde_json::from_slice(&w.result_blob).unwrap();
    assert_eq!(json["title"], "New Title");
    assert_eq!(
        json["scheduled_start_ms"], 1_700_000_000_000i64,
        "unset field kept"
    );
    assert_eq!(json["revision"], 2);
    assert_eq!(
        json["statuses"].as_array().unwrap().len(),
        0,
        "stale statuses cleared"
    );

    // Malformed payloads are refused, and so is a status with no platform.
    assert!(!stream_control_write(&store, "not-json").success);
    assert!(!stream_control_status_write(&store, r#"{"ok":true}"#).success);
}

#[test]
fn stream_schedule_load_round_trips_through_disk() {
    let dir = std::env::temp_dir().join(format!("ckt-sched-{}", Uuid::now_v7()));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("stream_schedule.json");

    let store: SharedStreamSchedule = Arc::new(Mutex::new(StreamSchedule::load(path.clone())));
    stream_control_write(
        &store,
        r#"{"title":"Persisted","thumbnail_path":"/tmp/t.png"}"#,
    );

    // Reload from disk: the control survives (statuses are transient, not saved).
    let reloaded = StreamSchedule::load(path.clone());
    assert_eq!(reloaded.control.title, "Persisted");
    assert_eq!(reloaded.control.thumbnail_path, "/tmp/t.png");
    assert_eq!(reloaded.control.revision, 1);
    assert!(reloaded.statuses.is_empty());

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn engine_info_carries_the_semver_and_git_commit() {
    let json = engine_info_json(
        9734,
        serde_json::json!(123456),
        "./cockatiel_data.db",
        "!",
    );

    assert_eq!(
        json.get("version").and_then(|v| v.as_str()),
        Some(env!("CARGO_PKG_VERSION")),
        "engine_info must report the crate's semver"
    );
    // Outside a git checkout the build script stamps "unknown"; the key is
    // still present and non-empty either way.
    let commit = json
        .get("git_commit")
        .and_then(|v| v.as_str())
        .expect("engine_info must report a git_commit");
    assert!(!commit.is_empty(), "git_commit must never be empty");

    // The pre-existing connection fields are untouched.
    assert_eq!(json.get("port").and_then(|v| v.as_u64()), Some(9734));
    assert_eq!(
        json.get("timeline_database_location")
            .and_then(|v| v.as_str()),
        Some("./cockatiel_data.db")
    );
    assert_eq!(json.get("command_token").and_then(|v| v.as_str()), Some("!"));
    let custom = engine_info_json(
        9734,
        serde_json::json!(123456),
        "./cockatiel_data.db",
        "?",
    );
    assert_eq!(
        custom.get("command_token").and_then(|v| v.as_str()),
        Some("?")
    );
}

#[test]
fn module_launch_env_carries_the_normalized_command_token() {
    let env = module_launch_env(
        "m",
        std::path::Path::new("/tmp/m"),
        "secret",
        "?",
    );
    assert!(
        env.contains(&("COCKATIEL_COMMAND_TOKEN".to_string(), "?".to_string())),
        "module launch env must carry the global token: {env:?}"
    );
    let fallback = module_launch_env(
        "m",
        std::path::Path::new("/tmp/m"),
        "secret",
        "not a token",
    );
    assert!(
        fallback.contains(&("COCKATIEL_COMMAND_TOKEN".to_string(), "!".to_string())),
        "invalid tokens must fall back to `!` in the launch env: {fallback:?}"
    );
}

#[test]
fn engine_info_carries_the_canonical_authority_tiers() {
    let json = engine_info_json(
        9734,
        serde_json::json!(123456),
        "./cockatiel_data.db",
        "!",
    );

    assert_eq!(
        json.get("authority_tiers"),
        Some(&serde_json::json!([
            {"name": "user", "value": 0},
            {"name": "sponsor", "value": 1},
            {"name": "mod", "value": 2},
            {"name": "admin", "value": 3},
            {"name": "owner", "value": 4},
        ])),
        "engine_info must expose the canonical 5-tier authority scale"
    );
}

#[test]
fn platform_poll_routes_classify_and_gate_on_their_permissions() {
    assert_eq!(
        classify_query("platform_poll_command"),
        QueryRoute::PlatformPollCommand
    );
    assert_eq!(
        classify_query("platform_poll_control"),
        QueryRoute::PlatformPollControl
    );
    assert_eq!(
        classify_query("platform_poll_report"),
        QueryRoute::PlatformPollReport
    );
    assert_eq!(
        classify_query("platform_poll_status"),
        QueryRoute::PlatformPollStatus
    );

    let tui = vec!["surface:control".to_string()];
    assert!(caller_gate(QueryRoute::PlatformPollCommand, &[]).is_some());
    assert!(caller_gate(
        QueryRoute::PlatformPollCommand,
        &["poll:integrate".to_string()]
    )
    .is_none());
    assert!(caller_gate(QueryRoute::PlatformPollCommand, &tui).is_none());

    // The control read is ungated, like `stream_schedule`.
    assert!(caller_gate(QueryRoute::PlatformPollControl, &[]).is_none());

    assert!(caller_gate(QueryRoute::PlatformPollReport, &[]).is_some());
    assert!(caller_gate(
        QueryRoute::PlatformPollReport,
        &["adapter:poll".to_string()]
    )
    .is_none());
    assert!(caller_gate(QueryRoute::PlatformPollReport, &tui).is_none());

    assert!(caller_gate(QueryRoute::PlatformPollStatus, &[]).is_some());
    assert!(caller_gate(
        QueryRoute::PlatformPollStatus,
        &["poll:integrate".to_string()]
    )
    .is_none());
    assert!(caller_gate(QueryRoute::PlatformPollStatus, &tui).is_none());
}

#[test]
fn platform_poll_query_wrappers_round_trip() {
    let store: SharedPlatformPolls = Arc::new(Mutex::new(crate::platform_polls::PlatformPollStore::new()));

    let read = platform_poll_control_read(&store);
    let json: serde_json::Value = serde_json::from_slice(&read.result_blob).unwrap();
    assert_eq!(json["revision"], 0);
    assert_eq!(json["action"], "");

    let w = platform_poll_command_write(
        &store,
        r#"{"poll_id":"p1","action":"create","title":"Pick","options":["A","B"],"duration_secs":300,"platforms":[]}"#,
    );
    assert!(w.success, "command failed: {}", w.error);
    let json: serde_json::Value = serde_json::from_slice(&w.result_blob).unwrap();
    assert_eq!(json["ok"], true);
    assert_eq!(json["revision"], 1);

    let read = platform_poll_control_read(&store);
    let json: serde_json::Value = serde_json::from_slice(&read.result_blob).unwrap();
    assert_eq!(json["revision"], 1);
    assert_eq!(json["action"], "create");
    assert_eq!(json["poll_id"], "p1");

    let r = platform_poll_report_write(
        &store,
        r#"{"platform":"twitch","poll_id":"p1","revision":1,"ok":true,"status":"active","counts":[1,2]}"#,
    );
    assert!(r.success, "report failed: {}", r.error);
    let json: serde_json::Value = serde_json::from_slice(&r.result_blob).unwrap();
    assert_eq!(json["ok"], true);

    let s = platform_poll_status_read(&store, r#"{"poll_id":"p1"}"#);
    assert!(s.success, "status failed: {}", s.error);
    let json: serde_json::Value = serde_json::from_slice(&s.result_blob).unwrap();
    assert_eq!(json["reports"].as_array().unwrap().len(), 1);
    assert_eq!(json["reports"][0]["platform"], "twitch");
    assert_eq!(json["reports"][0]["counts"], serde_json::json!([1, 2]));

    let all = platform_poll_status_read(&store, "");
    let json: serde_json::Value = serde_json::from_slice(&all.result_blob).unwrap();
    assert_eq!(json["reports"].as_array().unwrap().len(), 1);

    let bad = platform_poll_status_read(&store, "not-json");
    assert!(!bad.success);
    assert!(!platform_poll_command_write(&store, "not-json").success);
    assert!(!platform_poll_report_write(&store, r#"{"ok":true}"#).success);
}

// ── Manifest / duplicate / config-io control-surface tests ────────────

#[cfg(test)]
fn manifest_test_registry(tag: &str) -> (std::path::PathBuf, std::sync::Arc<std::sync::Mutex<crate::module_manager::ModuleRegistry>>) {
    let dir = std::env::temp_dir().join(format!("ckt-manifest-{tag}-{}", uuid::Uuid::now_v7()));
    let mdir = dir.join("demo");
    std::fs::create_dir_all(&mdir).unwrap();
    std::fs::write(
        mdir.join("cockatiel_module_info.json"),
        r#"{"name":"demo","description":"demo module","launch_command":"true","capabilities":"inprocess","autostart":false,"live_only":false,"price":0,"min_rank":0.0,"authority":2}"#,
    )
    .unwrap();
    let mut registry = crate::module_manager::ModuleRegistry::new();
    registry.discover(std::slice::from_ref(&dir)).unwrap();
    (dir, std::sync::Arc::new(std::sync::Mutex::new(registry)))
}

#[test]
fn module_manifest_routes_are_control_surface_only() {
    let tui = vec!["surface:control".to_string()];
    for q in [
        "module_update_manifest",
        "module_clear_config",
        "module_duplicate",
        "module_delete",
        "module_set_autostart",
        "config_targets",
        "config_read",
        "config_write",
    ] {
        assert!(caller_gate(classify_query(q), &tui).is_none(), "{q} must admit control surface");
        assert!(caller_gate(classify_query(q), &[]).is_some(), "{q} must deny normal callers");
        assert!(caller_gate(classify_query(q), &["surface:test-runner".to_string()]).is_some(), "{q} must deny test runner");
    }
    assert_eq!(classify_query("module_duplicate"), QueryRoute::ModuleDuplicate);
    assert_eq!(classify_query("module_update_manifest"), QueryRoute::ModuleUpdateManifest);
    assert_eq!(classify_query("module_clear_config"), QueryRoute::ModuleClearConfig);
}

#[test]
fn module_update_manifest_writes_validated_clamped_fields() {
    let (dir, registry) = manifest_test_registry("update");
    let ui_state = std::sync::Arc::new(std::sync::Mutex::new(crate::EngineState::new()));

    let outcome = module_update_manifest(
        &registry,
        &ui_state,
        r#"{"name":"demo","autostart":true,"live_only":true,"price":12.9,"min_rank":2.5,"authority":99}"#,
    );
    assert!(outcome.success, "update failed: {}", outcome.error);
    let json: serde_json::Value = serde_json::from_slice(&outcome.result_blob).unwrap();
    assert_eq!(json["autostart"], true);
    assert_eq!(json["live_only"], true);
    assert_eq!(json["price"], 12);
    assert_eq!(json["min_rank"], 1.0);
    assert_eq!(json["authority"], 4);

    let on_disk: serde_json::Value = serde_json::from_str(
        &std::fs::read_to_string(dir.join("demo").join("cockatiel_module_info.json")).unwrap(),
    )
    .unwrap();
    assert_eq!(on_disk["autostart"], true);
    assert_eq!(on_disk["live_only"], true);
    assert_eq!(on_disk["price"], 12);
    assert_eq!(on_disk["min_rank"], 1.0);
    assert_eq!(on_disk["authority"], 4);

    let reg = registry.lock().unwrap();
    let m = &reg.get("demo").unwrap().manifest;
    assert!(m.autostart && m.live_only);
    assert_eq!(m.price, 12);
    assert_eq!(m.min_rank, 1.0);
    assert_eq!(m.authority, 4);
    drop(reg);

    // Bad payloads are refused and never silently rewrite the manifest.
    for bad in [
        r#"{"name":"demo"}"#,
        r#"{"name":"missing","autostart":true}"#,
        r#"{"name":"demo","autostart":"yes"}"#,
        r#"{"name":"demo","price":-1}"#,
        r#"{"name":"demo","min_rank":"high"}"#,
        r#"{"name":"demo","authority":-1}"#,
        "not-json",
    ] {
        let out = module_update_manifest(&registry, &ui_state, bad);
        assert!(!out.success, "payload must be rejected: {bad}");
    }
    // Lower bound clamp for min_rank.
    let out = module_update_manifest(&registry, &ui_state, r#"{"name":"demo","min_rank":-3}"#);
    assert!(out.success, "{}", out.error);
    let json: serde_json::Value = serde_json::from_slice(&out.result_blob).unwrap();
    assert_eq!(json["min_rank"], 0.0);

    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn module_duplicate_alias_survives_rescan_and_drops_with_source() {
    let (dir, registry) = manifest_test_registry("alias");
    {
        let mut reg = registry.lock().unwrap();
        reg.duplicate("demo", "demo-1").unwrap();
        let dup = reg.get("demo-1").unwrap().clone();
        assert_eq!(dup.manifest.name, "demo-1");
        assert_eq!(dup.directory, reg.get("demo").unwrap().directory);
        assert!(reg.duplicate("demo", "demo-1").is_err(), "alias collision refused");
        assert!(reg.duplicate("nope", "nope-1").is_err(), "unknown source refused");

        // A rescan fresh snapshot knows only the original; the alias survives.
        let mut fresh = crate::module_manager::ModuleRegistry::new();
        fresh.discover(std::slice::from_ref(&dir)).unwrap();
        let delta = reg.merge_discovery(fresh, true);
        assert!(delta.added.is_empty(), "unchanged alias must not churn: {delta:?}");
        assert!(reg.get("demo-1").is_some(), "alias must survive a rescan");
        assert_eq!(reg.get("demo-1").unwrap().manifest.name, "demo-1");
    }

    // Removing the original also removes its alias.
    registry.lock().unwrap().remove("demo");
    assert!(registry.lock().unwrap().get("demo-1").is_none());
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn module_duplicate_denies_unknown_module() {
    let (dir, registry) = manifest_test_registry("dup-unknown");
    let ui_state = std::sync::Arc::new(std::sync::Mutex::new(crate::EngineState::new()));
    let out = module_duplicate(
        &std::sync::Arc::new(std::sync::Mutex::new(crate::supervision::ProcessTable::new())),
        &test_config_state(&dir),
        &crate::module_registry::ModuleRegistryPersistence::load(&test_config_state(&dir)),
        &registry,
        &ui_state,
        r#"{"name":"missing"}"#,
    );
    assert!(!out.success);
    assert!(out.error.contains("unknown module"));
    let _ = std::fs::remove_dir_all(dir);
}

#[cfg(test)]
fn test_config_state(dir: &std::path::Path) -> std::sync::Arc<std::sync::Mutex<crate::config::ConfigState>> {
    let content = r#"{"timeline_database_location":"./t.db","timeline_database_backup_location":"./b.db","port":9734}"#;
    let path = dir.join("config.json");
    let _ = std::fs::write(&path, content);
    let config: crate::config::Config = serde_json::from_str(content).unwrap();
    std::sync::Arc::new(std::sync::Mutex::new(crate::config::ConfigState {
        path,
        last_size: content.len() as u32,
        last_modified: None,
        config,
        pin: 0,
        jwt_secret: String::new(),
    }))
}

#[tokio::test]
async fn remote_alias_start_and_stop_ops_route_source_and_placement_instance() {
    use crate::cockatiel_protobuf::{
        node_envelope::Payload, NodeIdentity, NodeOpKind, NodeRegister,
    };
    let dir = std::env::temp_dir().join(format!("ckt-remote-alias-ops-{}", uuid::Uuid::now_v7()));
    std::fs::create_dir_all(&dir).unwrap();
    let config_state = test_config_state(&dir);
    {
        let mut st = config_state.lock().unwrap();
        st.config
            .module_placements
            .insert("rig-tts".into(), "node-1".into());
        st.jwt_secret = "jwt-secret".into();
    }
    crate::remote_modules::put_record(
        &dir,
        "rig-tts",
        crate::remote_modules::RemoteModuleRecord {
            node_id: "node-1".into(),
            source_module_name: "tts".into(),
            system_name: "rig".into(),
            autostart: false,
            manifest: serde_json::json!({}),
            derived_from: String::new(),
        },
    )
    .unwrap();
    let registry = std::sync::Arc::new(std::sync::Mutex::new(
        crate::module_manager::ModuleRegistry::new(),
    ));
    let ui_state = std::sync::Arc::new(std::sync::Mutex::new(crate::EngineState::new()));
    let hub = crate::node_link::NodeHub::new_with_logger(
        1,
        "",
        30,
        1024 * 1024,
        HashMap::new(),
        Some(std::sync::Arc::new(|_| {})),
    );
    hub.registry().preapprove_node("node-1", "rig", "");
    let (tx, mut rx) = tokio::sync::mpsc::channel(16);
    let ack = hub.register_node(
        1,
        &NodeRegister {
            identity: Some(NodeIdentity {
                node_id: "node-1".into(),
                node_boot_id: "boot-1".into(),
                name: "rig".into(),
                os: "linux".into(),
                arch: "x86_64".into(),
                node_version: "0.1.0".into(),
            }),
            protocol_version: cockatiel_proto::NODE_PROTOCOL_VERSION,
            engine_epoch: 1,
            auth_token: String::new(),
        },
        tx,
    );
    assert!(ack.accepted);

    let start_id = remote_send_start(
        &hub,
        &config_state,
        &registry,
        &ui_state,
        "node-1",
        "rig-tts",
        false,
        false,
    )
    .unwrap();
    let sent = rx.try_recv().expect("START envelope");
    let Some(Payload::Operation(start_op)) = sent.payload else {
        panic!("expected operation");
    };
    assert_eq!(start_op.op_id, start_id);
    assert_eq!(start_op.kind, NodeOpKind::Start as i32);
    assert_eq!(start_op.module_name, "rig-tts");
    assert_eq!(start_op.source_module_name, "tts");
    let instance_id = start_op.instance_id.clone();
    let generation = start_op.placement_generation;
    assert_eq!(
        hub.placement_instance("node-1", "rig-tts").generation,
        generation
    );
    assert_eq!(
        hub.placement_instance("node-1", "rig-tts").instance_id,
        instance_id
    );

    let stop_id = remote_send_stop(&hub, "node-1", "rig-tts").unwrap();
    let sent_stop = rx.try_recv().expect("STOP envelope");
    let Some(Payload::Operation(stop_op)) = sent_stop.payload else {
        panic!("expected operation");
    };
    assert_eq!(stop_op.op_id, stop_id);
    assert_eq!(stop_op.kind, NodeOpKind::Stop as i32);
    assert_eq!(stop_op.module_name, "rig-tts");
    assert_eq!(stop_op.instance_id, instance_id);
    assert_eq!(stop_op.placement_generation, generation);

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn remote_start_params_uses_effective_standby_policy_and_idle_secs() {
    let dir = std::env::temp_dir().join(format!("ckt-standby-params-{}", uuid::Uuid::now_v7()));
    std::fs::create_dir_all(dir.join("plain")).unwrap();
    std::fs::create_dir_all(dir.join("tts")).unwrap();
    std::fs::write(
        dir.join("plain/cockatiel_module_info.json"),
        r#"{"name":"plain","version":"0.1.0","launch_command":"sh"}"#,
    )
    .unwrap();
    std::fs::write(
        dir.join("tts/cockatiel_module_info.json"),
        r#"{"name":"tts","version":"0.1.0","launch_command":"sh","allow_standby":false}"#,
    )
    .unwrap();
    let mut registry = ModuleRegistry::new();
    registry.discover(std::slice::from_ref(&dir)).unwrap();
    let discovered_registry = std::sync::Arc::new(std::sync::Mutex::new(registry));

    let config_state = test_config_state(&dir);
    {
        let mut state = config_state.lock().unwrap();
        state.config.allow_standby = true;
        state.config.standby_idle_secs = 123;
    }
    let hub = crate::node_link::NodeHub::new(
        1,
        "token",
        30,
        1024 * 1024,
        HashMap::new(),
    );
    let placement = crate::node_link::PlacementRef {
        instance_id: "inst-1".into(),
        generation: 1,
    };

    let plain = remote_start_params(
        &config_state,
        &discovered_registry,
        &hub,
        "node-1",
        "plain",
        &placement,
    );
    assert!(plain.allow_standby, "manifest absent defers to engine config");
    assert_eq!(plain.standby_idle_secs, 123);

    let tts = remote_start_params(
        &config_state,
        &discovered_registry,
        &hub,
        "node-1",
        "tts",
        &placement,
    );
    assert!(
        !tts.allow_standby,
        "manifest allow_standby=false overrides engine config"
    );
    assert_eq!(tts.standby_idle_secs, 123);

    {
        let mut state = config_state.lock().unwrap();
        state.config.allow_standby = false;
    }
    let plain_off = remote_start_params(
        &config_state,
        &discovered_registry,
        &hub,
        "node-1",
        "plain",
        &placement,
    );
    assert!(!plain_off.allow_standby, "engine config off disables all");

    let _ = std::fs::remove_dir_all(&dir);
}

#[cfg(unix)]
#[test]
fn module_duplicate_registers_places_and_launches_a_new_name() {
    let (dir, registry) = manifest_test_registry("dup-full");
    let config_state = test_config_state(&dir);
    let module_registry = crate::module_registry::ModuleRegistryPersistence::load(&config_state);
    let supervisor = std::sync::Arc::new(std::sync::Mutex::new(crate::supervision::ProcessTable::new()));
    let ui_state = std::sync::Arc::new(std::sync::Mutex::new(crate::EngineState::new()));
    // Seed the original in the ordering so the duplicate inherits its stage.
    crate::config::add_module_to_config(&config_state, "demo", "inprocess", 42);

    let out = module_duplicate(
        &supervisor,
        &config_state,
        &module_registry,
        &registry,
        &ui_state,
        r#"{"name":"demo"}"#,
    );
    assert!(out.success, "duplicate failed: {}", out.error);
    let json: serde_json::Value = serde_json::from_slice(&out.result_blob).unwrap();
    assert_eq!(json["new_name"], "demo-1");
    assert_eq!(json["started"], true);
    assert!(registry.lock().unwrap().get("demo-1").is_some());
    assert!(module_registry.find("demo-1").map(|m| m.auto_auth).unwrap_or(false));
    {
        let st = config_state.lock().unwrap();
        let entry = st.config.inprocess_modules.iter().find(|e| e.name == "demo-1").expect("ordered");
        assert_eq!(entry.priority, 42);
    }
    // The spawned `true` process exits immediately; stop cleans up the entry.
    crate::supervision::ProcessTable::stop(&mut supervisor.lock().unwrap(), "demo-1");
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn lifecycle_force_defaults_and_explicit_override() {
        // All lifecycle actions default false: only an explicit true forces a
        // rebuild; Start and Restart both skip rebuilds when the source is fresh.
        assert!(lifecycle_force(r#"{"name":"m","force":true}"#, false));
        assert!(!lifecycle_force(r#"{"name":"m","force":false}"#, false));
        assert!(!lifecycle_force(r#"{"name":"m"}"#, false));
        assert!(!lifecycle_force("not json", false));
        // The default passed is still honoured (only false is used now).
        assert!(!lifecycle_force(r#"{"name":"m","force":false}"#, true));
        assert!(lifecycle_force(r#"{"name":"m"}"#, true));
        assert!(lifecycle_force("not json", true));
    }

    #[cfg(all(test, unix))]
    const TEST_MTIME_BASE: u64 = 1_600_000_000;

    #[cfg(all(test, unix))]
    fn set_test_mtime(path: &std::path::Path, secs: u64) {
        let t = std::time::UNIX_EPOCH + std::time::Duration::from_secs(secs);
        let file = std::fs::OpenOptions::new().write(true).open(path).unwrap();
        file.set_modified(t).unwrap();
    }

    #[cfg(all(test, unix))]
    fn write_test_file(path: &std::path::Path, content: &str, secs: u64) {
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent).unwrap();
        }
        std::fs::write(path, content).unwrap();
        set_test_mtime(path, secs);
    }

    #[cfg(all(test, unix))]
    fn make_executable(path: &std::path::Path) {
        use std::os::unix::fs::PermissionsExt;
        let mut perms = std::fs::metadata(path).unwrap().permissions();
        perms.set_mode(0o755);
        std::fs::set_permissions(path, perms).unwrap();
    }

    #[cfg(all(test, unix))]
    fn test_binary_route() -> serde_json::Value {
        let os = match std::env::consts::OS {
            "macos" => "macos",
            "windows" => "windows",
            _ => "linux",
        };
        let mut arch = serde_json::Map::new();
        arch.insert(
            std::env::consts::ARCH.to_string(),
            serde_json::json!("target/release/m"),
        );
        let mut map = serde_json::Map::new();
        map.insert(os.to_string(), serde_json::Value::Object(arch));
        serde_json::Value::Object(map)
    }

    #[cfg(all(test, unix))]
    fn write_async_module(
        root: &std::path::Path,
        name: &str,
        json: &serde_json::Value,
    ) -> std::path::PathBuf {
        let mdir = root.join(name);
        std::fs::create_dir_all(mdir.join("src")).unwrap();
        std::fs::write(
            mdir.join("cockatiel_module_info.json"),
            json.to_string(),
        )
        .unwrap();
        mdir
    }

    #[cfg(all(test, unix))]
    fn discover_async_registry(
        root: &std::path::Path,
    ) -> std::sync::Arc<std::sync::Mutex<ModuleRegistry>> {
        let mut registry = ModuleRegistry::new();
        registry.discover(std::slice::from_ref(&root.to_path_buf())).unwrap();
        std::sync::Arc::new(std::sync::Mutex::new(registry))
    }

    #[cfg(all(test, unix))]
    async fn wait_until(
        mut cond: impl FnMut() -> bool,
        timeout: std::time::Duration,
    ) -> bool {
        let deadline = Instant::now() + timeout;
        loop {
            if cond() {
                return true;
            }
            if Instant::now() >= deadline {
                return false;
            }
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        }
    }

    #[cfg(all(test, unix))]
    #[tokio::test]
    async fn async_build_marks_building_dedupes_and_launches_binary() {
        let name = format!("build-{}", uuid::Uuid::now_v7());
        let root = std::env::temp_dir().join(format!("ckt-async-build-{}", uuid::Uuid::now_v7()));
        let manifest = serde_json::json!({
            "name": name,
            "binary": test_binary_route(),
            "build_command": "sh",
            "build_flags": ["build.sh"],
            "launch_command": "",
            "root_file": "./src/main.rs",
        });
        let mdir = write_async_module(&root, &name, &manifest);
        write_test_file(&mdir.join("Cargo.toml"), "[package]\nname = \"m\"\n", TEST_MTIME_BASE - 100);
        write_test_file(&mdir.join("src/main.rs"), "fn main() {}\n", TEST_MTIME_BASE - 100);
        write_test_file(
            &mdir.join("build.sh"),
            "#!/bin/sh\necho x >> build_count.txt\nsleep 0.3\nmkdir -p target/release\nprintf '#!/bin/sh\\nexec sleep 5\\n' > target/release/m\nchmod +x target/release/m\n",
            TEST_MTIME_BASE - 100,
        );
        let registry = discover_async_registry(&root);
        let config_state = test_config_state(&root);
        let ui_state = std::sync::Arc::new(std::sync::Mutex::new(crate::EngineState::new()));
        let supervisor = std::sync::Arc::new(std::sync::Mutex::new(crate::supervision::ProcessTable::new()));
        let data_dir = crate::module_paths::module_data_dir(&name);
        std::fs::create_dir_all(&data_dir).unwrap();

        assert_eq!(
            start_module(&supervisor, &config_state, &registry, &ui_state, &name, None, false),
            Ok(true)
        );
        assert!(module_building(&supervisor, &name));
        // A second start while building must not start another build.
        assert_eq!(
            start_module(&supervisor, &config_state, &registry, &ui_state, &name, None, false),
            Ok(true)
        );
        assert!(
            wait_until(
                || {
                    let mut table = supervisor.lock().unwrap();
                    !table.is_building(&name) && table.running(&name)
                },
                std::time::Duration::from_secs(5),
            )
            .await,
            "build should finish and launch the binary"
        );
        let count = std::fs::read_to_string(mdir.join("build_count.txt"))
            .unwrap()
            .lines()
            .count();
        assert_eq!(count, 1, "deduped starts must run exactly one build");
        assert!(mdir.join("target/release/m").is_file());

        stop_module(&supervisor, &name);
        let _ = std::fs::remove_dir_all(&root);
        let _ = std::fs::remove_dir_all(&data_dir);
    }

    #[cfg(all(test, unix))]
    #[tokio::test]
    async fn async_build_failure_rolls_back_to_stale_binary() {
        let name = format!("rollback-{}", uuid::Uuid::now_v7());
        let root = std::env::temp_dir().join(format!("ckt-async-rollback-{}", uuid::Uuid::now_v7()));
        let manifest = serde_json::json!({
            "name": name,
            "binary": test_binary_route(),
            "build_command": "sh",
            "build_flags": ["build.sh"],
            "launch_command": "",
            "root_file": "./src/main.rs",
        });
        let mdir = write_async_module(&root, &name, &manifest);
        write_test_file(&mdir.join("Cargo.toml"), "[package]\nname = \"m\"\n", TEST_MTIME_BASE);
        write_test_file(&mdir.join("src/main.rs"), "fn main() {}\n", TEST_MTIME_BASE);
        write_test_file(
            &mdir.join("build.sh"),
            "#!/bin/sh\necho 'compile error' >&2\nexit 7\n",
            TEST_MTIME_BASE,
        );
        let bin = mdir.join("target/release/m");
        write_test_file(&bin, "#!/bin/sh\nexec sleep 5\n", TEST_MTIME_BASE);
        make_executable(&bin);
        // Make the binary stale relative to Cargo.toml so BuildThenRun runs.
        set_test_mtime(&mdir.join("Cargo.toml"), TEST_MTIME_BASE + 100);
        let registry = discover_async_registry(&root);
        let config_state = test_config_state(&root);
        let ui_state = std::sync::Arc::new(std::sync::Mutex::new(crate::EngineState::new()));
        let supervisor = std::sync::Arc::new(std::sync::Mutex::new(crate::supervision::ProcessTable::new()));
        let data_dir = crate::module_paths::module_data_dir(&name);
        std::fs::create_dir_all(&data_dir).unwrap();

        assert_eq!(
            start_module(&supervisor, &config_state, &registry, &ui_state, &name, None, false),
            Ok(true)
        );
        assert!(
            wait_until(
                || {
                    let mut table = supervisor.lock().unwrap();
                    if table.is_building(&name) {
                        return false;
                    }
                    table.running(&name)
                },
                std::time::Duration::from_secs(5),
            )
            .await,
            "failed build should roll back to the stale binary"
        );
        let logged: Vec<String> = {
            let st = ui_state.lock().unwrap();
            st.timeline.iter().map(|e| e.text.clone()).collect()
        };
        assert!(logged.iter().any(|l| l.contains("build") && l.contains("failed")));
        assert!(logged.iter().any(|l| l.contains("rolling back")));

        stop_module(&supervisor, &name);
        let _ = std::fs::remove_dir_all(&root);
        let _ = std::fs::remove_dir_all(&data_dir);
    }

    #[cfg(all(test, unix))]
    #[tokio::test]
    async fn async_build_failure_without_binary_logs_and_does_not_spawn() {
        let name = format!("nofallback-{}", uuid::Uuid::now_v7());
        let root = std::env::temp_dir().join(format!("ckt-async-nofallback-{}", uuid::Uuid::now_v7()));
        let manifest = serde_json::json!({
            "name": name,
            "binary": test_binary_route(),
            "build_command": "sh",
            "build_flags": ["build.sh"],
            "launch_command": "",
            "root_file": "./src/main.rs",
        });
        let mdir = write_async_module(&root, &name, &manifest);
        write_test_file(&mdir.join("Cargo.toml"), "[package]\nname = \"m\"\n", TEST_MTIME_BASE);
        write_test_file(&mdir.join("src/main.rs"), "fn main() {}\n", TEST_MTIME_BASE);
        write_test_file(&mdir.join("build.sh"), "#!/bin/sh\nexit 3\n", TEST_MTIME_BASE);
        let registry = discover_async_registry(&root);
        let config_state = test_config_state(&root);
        let ui_state = std::sync::Arc::new(std::sync::Mutex::new(crate::EngineState::new()));
        let supervisor = std::sync::Arc::new(std::sync::Mutex::new(crate::supervision::ProcessTable::new()));

        assert_eq!(
            start_module(&supervisor, &config_state, &registry, &ui_state, &name, None, false),
            Ok(true)
        );
        assert!(
            wait_until(
                || !supervisor.lock().unwrap().is_building(&name),
                std::time::Duration::from_secs(5),
            )
            .await
        );
        assert!(!module_running(&supervisor, &name), "no binary means no spawn");
        let logged: Vec<String> = {
            let st = ui_state.lock().unwrap();
            st.timeline.iter().map(|e| e.text.clone()).collect()
        };
        assert!(logged.iter().any(|l| l.contains("no prebuilt binary")));
        let _ = std::fs::remove_dir_all(&root);
    }

    #[cfg(all(test, unix))]
    #[tokio::test]
    async fn stop_module_cancels_in_flight_build() {
        let name = format!("cancel-{}", uuid::Uuid::now_v7());
        let root = std::env::temp_dir().join(format!("ckt-async-cancel-{}", uuid::Uuid::now_v7()));
        let manifest = serde_json::json!({
            "name": name,
            "binary": test_binary_route(),
            "build_command": "sh",
            "build_flags": ["build.sh"],
            "launch_command": "",
            "root_file": "./src/main.rs",
        });
        let mdir = write_async_module(&root, &name, &manifest);
        write_test_file(&mdir.join("Cargo.toml"), "[package]\nname = \"m\"\n", TEST_MTIME_BASE);
        write_test_file(&mdir.join("src/main.rs"), "fn main() {}\n", TEST_MTIME_BASE);
        write_test_file(
            &mdir.join("build.sh"),
            "#!/bin/sh\ntouch started\nsleep 0.6\nmkdir -p target/release\nprintf '#!/bin/sh\\nexec sleep 5\\n' > target/release/m\nchmod +x target/release/m\n",
            TEST_MTIME_BASE,
        );
        let registry = discover_async_registry(&root);
        let config_state = test_config_state(&root);
        let ui_state = std::sync::Arc::new(std::sync::Mutex::new(crate::EngineState::new()));
        let supervisor = std::sync::Arc::new(std::sync::Mutex::new(crate::supervision::ProcessTable::new()));

        assert_eq!(
            start_module(&supervisor, &config_state, &registry, &ui_state, &name, None, false),
            Ok(true)
        );
        assert!(
            wait_until(
                || mdir.join("started").is_file(),
                std::time::Duration::from_secs(3),
            )
            .await,
            "build should have started"
        );
        assert!(module_building(&supervisor, &name));
        assert!(stop_module(&supervisor, &name));
        assert!(!module_building(&supervisor, &name));
        tokio::time::sleep(std::time::Duration::from_millis(800)).await;
        assert!(
            !mdir.join("target/release/m").exists(),
            "cancelled build must not create/spawn the binary"
        );
        assert!(!module_running(&supervisor, &name));
        let _ = std::fs::remove_dir_all(&root);
    }

    #[cfg(all(test, unix))]
    #[tokio::test]
    async fn force_start_rebuilds_a_fresh_binary() {
        let name = format!("force-{}", uuid::Uuid::now_v7());
        let root = std::env::temp_dir().join(format!("ckt-async-force-{}", uuid::Uuid::now_v7()));
        let manifest = serde_json::json!({
            "name": name,
            "binary": test_binary_route(),
            "build_command": "sh",
            "build_flags": ["build.sh"],
            "launch_command": "",
            "root_file": "./src/main.rs",
        });
        let mdir = write_async_module(&root, &name, &manifest);
        write_test_file(&mdir.join("Cargo.toml"), "[package]\nname = \"m\"\n", TEST_MTIME_BASE - 100);
        write_test_file(&mdir.join("src/main.rs"), "fn main() {}\n", TEST_MTIME_BASE - 100);
        let bin = mdir.join("target/release/m");
        write_test_file(&bin, "#!/bin/sh\nexec sleep 5\n", TEST_MTIME_BASE);
        make_executable(&bin);
        write_test_file(
            &mdir.join("build.sh"),
            "#!/bin/sh\ntouch rebuilt\nsleep 0.3\nmkdir -p target/release\nprintf '#!/bin/sh\\nexec sleep 5\\n' > target/release/m\nchmod +x target/release/m\n",
            TEST_MTIME_BASE - 100,
        );
        let registry = discover_async_registry(&root);
        let config_state = test_config_state(&root);
        let ui_state = std::sync::Arc::new(std::sync::Mutex::new(crate::EngineState::new()));
        let supervisor = std::sync::Arc::new(std::sync::Mutex::new(crate::supervision::ProcessTable::new()));
        let data_dir = crate::module_paths::module_data_dir(&name);
        std::fs::create_dir_all(&data_dir).unwrap();

        // Without force the fresh binary runs directly.
        assert_eq!(
            start_module(&supervisor, &config_state, &registry, &ui_state, &name, None, false),
            Ok(false)
        );
        stop_module(&supervisor, &name);
        assert!(!mdir.join("rebuilt").exists());

        // With force, even a fresh binary is rebuilt.
        assert_eq!(
            start_module(&supervisor, &config_state, &registry, &ui_state, &name, None, true),
            Ok(true)
        );
        assert!(
            wait_until(
                || mdir.join("rebuilt").is_file(),
                std::time::Duration::from_secs(3),
            )
            .await
        );
        assert!(
            wait_until(
                || {
                    let mut table = supervisor.lock().unwrap();
                    !table.is_building(&name) && table.running(&name)
                },
                std::time::Duration::from_secs(5),
            )
            .await
        );
        stop_module(&supervisor, &name);
        let _ = std::fs::remove_dir_all(&root);
        let _ = std::fs::remove_dir_all(&data_dir);
    }

#[cfg(test)]
mod config_sync_query_tests {
    use super::*;

    #[test]
    fn module_list_rows_carry_derived_from_from_remote_map() {
        let mut entries: HashMap<String, serde_json::Value> = HashMap::new();
        entries.insert("fish".to_string(), serde_json::json!({"name": "fish"}));
        entries.insert("rig-fish".to_string(), serde_json::json!({"name": "rig-fish"}));
        let mut map = crate::remote_modules::RemoteModuleMap::new();
        map.insert(
            "rig-fish".to_string(),
            crate::remote_modules::RemoteModuleRecord {
                node_id: "node-1".to_string(),
                source_module_name: "fish".to_string(),
                system_name: "rig".to_string(),
                autostart: false,
                manifest: serde_json::json!({}),
                derived_from: "fish".to_string(),
            },
        );
        apply_remote_derived_fields(&mut entries, &map);
        assert_eq!(entries["fish"]["derived_from"], "");
        assert_eq!(entries["fish"]["is_remote"], false);
        assert_eq!(entries["rig-fish"]["derived_from"], "fish");
        assert_eq!(entries["rig-fish"]["is_remote"], true);
    }

    #[test]
    fn module_list_rows_default_is_remote_false() {
        let mut row = serde_json::json!({ "name": "clip" });
        apply_module_row_defaults(&mut row);
        assert_eq!(row["is_remote"], serde_json::json!(false));
        let mut remote = serde_json::json!({ "name": "rig-clip", "is_remote": true });
        apply_module_row_defaults(&mut remote);
        assert_eq!(remote["is_remote"], serde_json::json!(true));
    }

    #[test]
    fn module_list_override_uses_quaternion_color_for_remote_aliases_only() {
        let mut entries: HashMap<String, serde_json::Value> = HashMap::new();
        entries.insert(
            "fish".to_string(),
            serde_json::json!({"name": "fish", "color": "#123456"}),
        );
        entries.insert(
            "rig-fish".to_string(),
            serde_json::json!({"name": "rig-fish", "color": "#000000"}),
        );
        let mut map = crate::remote_modules::RemoteModuleMap::new();
        map.insert(
            "rig-fish".to_string(),
            crate::remote_modules::RemoteModuleRecord {
                node_id: "node-1".to_string(),
                source_module_name: "fish".to_string(),
                system_name: "rig".to_string(),
                autostart: false,
                manifest: serde_json::json!({}),
                derived_from: String::new(),
            },
        );
        let registry = crate::node_link::NodeRegistry::in_memory();
        registry.preapprove_node("node-1", "rig", "");
        registry.update_address("node-1", crate::node_link::NodeAddress::new("101.102.103.104", 9735));
        apply_remote_colors(&mut entries, &map, &registry);
        assert_eq!(entries["fish"]["color"], "#123456");
        assert_eq!(entries["rig-fish"]["color"], "#7dff81");

        // Address missing or non-IPv4 -> deterministic node_id hash fallback.
        let empty = crate::node_link::NodeRegistry::in_memory();
        apply_remote_colors(&mut entries, &map, &empty);
        assert_eq!(
            entries["rig-fish"]["color"],
            crate::quaternion_color::color_for_node_address(None, "node-1")
        );
    }

    #[test]
    fn share_settings_payload_maps_source_to_base() {
        let payload = serde_json::json!({
            "share_settings": {
                "tts-rs": "base-tts",
                "fish": "fish-base",
                "": "ignored",
                "bad": ""
            }
        });
        let parsed = parse_share_settings_payload(&payload);
        assert_eq!(parsed.get("tts-rs").map(String::as_str), Some("base-tts"));
        assert_eq!(parsed.get("fish").map(String::as_str), Some("fish-base"));
        assert_eq!(parsed.len(), 2);
    }

    #[test]
    fn config_sync_routes_are_control_surface_only() {
        for q in ["config_sync_conflicts", "config_sync_resolve", "module_state_get"] {
            let route = classify_query(q);
            assert!(caller_gate(route, &[]).is_some());
            assert!(caller_gate(route, &["surface:control".to_string()]).is_none());
        }
    }
}
