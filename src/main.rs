#![allow(clippy::type_complexity)]

use futures_util::{SinkExt, StreamExt};
use prost::Message;
use serde::{Deserialize, Serialize};
use std::{
    collections::HashMap,
    env, fs,
    path::{Path, PathBuf},
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, AtomicU32, Ordering},
    },
    time::{Duration, SystemTime, UNIX_EPOCH},
};
use tokio::net::TcpListener;
use tokio::sync::oneshot;
use tokio_tungstenite::{
    WebSocketStream, accept_async_with_config,
    tungstenite::protocol::{Message as WsMessage, WebSocketConfig},
};
use uuid::Uuid;

/* MODULES & CONFIG */
#[path = "./module_manager.rs"]
mod module_manager;
use module_manager::{DiscoveryDelta, ModuleRegistry};

mod engine_supervisor;

mod supervision;

mod stale_processes;

mod tls;

mod node_link;

mod remote_modules;

mod quaternion_color;

#[cfg(feature = "iroh-transport")]
mod iroh_transport;

mod config;
use config::{Config, ConfigState, get_config, verify_config};

mod module_paths;

mod removed_modules;

mod auth;
use auth::{AuthSession, AuthStore, verify_pin};

mod command_aliases;
use command_aliases::CommandAliases;

mod command_registry;
use command_registry::{CommandRegistry, parse_command};

mod restart_command;

mod moderation;

mod module_registry;
use module_registry::ModuleRegistryPersistence;

mod auto_config;

mod prompts;

mod database;
use database::{DatabaseConfig, DatabaseManager};

mod credentials;

mod help;
mod pipeline;
use pipeline::{PipelineConfig, PipelineOrchestrator, SendOutcome};

/* QUERY SURFACE */
mod events;
use events::{ApplyResult, EventRegistry, SharedEvents};

mod platform_polls;
use platform_polls::{PlatformPollStore, SharedPlatformPolls};

mod queries;
mod profiles;
mod standby;
mod config_io;
mod config_sync;
mod module_states;
mod stats;
use queries::{QueryContext, SharedModuleMetrics, SharedShutdown, ShutdownStage};

mod currency;
mod rank_chart;
mod stream_rewards;
use stream_rewards::SharedStreamTracker;
mod actor_id;
mod user_db_client;
use user_db_client::{SharedUserDbClient, UserDbClient};

/* PROTOBUF STUFF */
pub use cockatiel_proto::proto as cockatiel_protobuf;

use cockatiel_protobuf::{
    ContainerForEngine, ContainerForModule, EngineTick, Log, ModuleLastSeen, ProcessPosition,
    Prompt, PromptType, StatusNotice, TimelineQueryResult,
    container_for_engine::Payload as EnginePayload,
    container_for_module::Payload as ModulePayload,
};

/// Where a PromptResponse should be routed. The engine's own prompts (module
/// connection approval) wait on a oneshot; prompts originating from a module
/// are forwarded back to that module's connection.
pub(crate) enum PromptSink {
    Engine(oneshot::Sender<bool>),
    /// A module-originated prompt: (origin module name, response channel).
    Module(String, tokio::sync::mpsc::Sender<ContainerForModule>),
}

pub(crate) type SharedPromptRoutes = Arc<Mutex<HashMap<String, PromptSink>>>;

/// One channel's latest viewer/member stats, as reported by its adapter.
#[derive(Debug, Clone, Default)]
pub(crate) struct ChannelStatsEntry {
    pub platform: String,
    pub channel: String,
    pub viewers: i32,
    pub is_live: bool,
    pub title: String,
    pub updated_at: i64,
}

/// The engine's in-memory store of per-channel viewer/member counts. Adapters
/// push their latest `ChannelStats` on each poll; other modules read them on
/// demand via the `channel_viewers` virtual query.
pub(crate) type SharedChannelStats = Arc<Mutex<HashMap<String, ChannelStatsEntry>>>;

/// The engine-owned module process table. The control surface starts/stops
/// module children through `module_start`/`module_stop`/`module_restart`, which
/// operate on this shared table (see `supervision::ProcessTable`).
pub(crate) type SharedSupervisor = Arc<Mutex<supervision::ProcessTable>>;

/// Manual stream-liveness override: `None` = auto-detect from adapter
/// `ChannelStats`, `Some(true)`/`Some(false)` = force live/offline. Set by the
/// control surface via `stream_set_live`, read by `stream_live` and the
/// live-only supervision task.
pub(crate) type SharedStreamOverride = Arc<Mutex<Option<bool>>>;

/// A channel whose adapter has not reported in this long is considered gone and
/// evicted from [`SharedChannelStats`] on the next report, so the map cannot
/// grow one entry per distinct channel the engine ever saw.
const CHANNEL_STATS_TTL_MS: i64 = 3_600_000;

/// The engine's in-memory store of the latest non-blocking status notice per
/// `source` (e.g. the YouTube adapter's quota banner). Modules publish a
/// `StatusNotice`; the engine keys it by `source` (last write wins, an empty
/// `text` clears it) and relays it to every other connected module.
pub(crate) type SharedStatusNotices = Arc<Mutex<HashMap<String, StatusNotice>>>;

/// The outbound targets for a `SendToPlatforms` request, resolved from the
/// CURRENT discovered manifests: `"all"` means every module that declares
/// `adapter:send`, and any other platform name means every module that
/// declares `platform:<name>`. Unknown platforms and modules without the
/// capability produce an empty list (fail closed).
pub(crate) fn platform_send_targets(registry: &ModuleRegistry, platform: &str) -> Vec<String> {
    if platform == "all" {
        registry.modules_with_permission("adapter:send")
    } else {
        registry.modules_for_platform(platform)
    }
}

/// The outcome of asking the user via a broadcast prompt.
enum PromptOutcome {
    /// A UI answered y/n.
    Decided(bool),
    /// No module/UI was connected to ask.
    NoUi,
    /// A UI was connected but never answered within the timeout.
    TimedOut,
}

/// Failed-PIN tracker keyed by `(peer IP, module name)`: 5 consecutive failures
/// lock that identity out for 60s; a correct PIN resets it.
///
/// The key is `(IP, name)` and NOT the IP alone. The engine binds loopback by
/// default, so EVERY local module and the TUI share `127.0.0.1`; a per-IP lock
/// would let one misbehaving (or stale) module lock out the operator's own TUI
/// and every healthy module with it. Keying by identity bounds the damage to the
/// offender while still throttling brute force (a remote attacker must now vary
/// the claimed module name, and each name gets only 5 tries).
/// Emit the event-validation rejection log once rather than flooding on a
/// misbehaving module that keeps publishing invalid updates.
static EVENT_VALIDATION_WARNED: AtomicBool = AtomicBool::new(false);

fn log_event_validation_once(
    ui_state: &Arc<Mutex<EngineState>>,
    module_name: &str,
    reason: &str,
) {
    if !EVENT_VALIDATION_WARNED.swap(true, Ordering::SeqCst) {
        log_event_broadcast(
            ui_state,
            format!(
                "[EventUpdate] ignored invalid event from '{}': {}",
                module_name, reason
            ),
        );
    }
}

#[derive(Default, Clone)]
struct PinGate {
    inner: Arc<Mutex<HashMap<(std::net::IpAddr, String), PinAttempt>>>,
}

#[derive(Default)]
struct PinAttempt {
    failures: u32,
    locked_until_ms: i64,
}

impl PinGate {
    /// Whether a PIN attempt for `(ip, name)` is currently allowed.
    fn check(&self, ip: std::net::IpAddr, name: &str) -> bool {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_millis() as i64)
            .unwrap_or(0);
        let inner = self.inner.lock().unwrap();
        match inner.get(&(ip, name.to_string())) {
            Some(attempt) => attempt.locked_until_ms <= now,
            None => true,
        }
    }

    /// Record a wrong PIN for `(ip, name)`. After 5 consecutive failures that
    /// identity is locked for 60s (checked via `locked_until_ms`).
    fn record_failure(&self, ip: std::net::IpAddr, name: &str) {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_millis() as i64)
            .unwrap_or(0);
        let mut inner = self.inner.lock().unwrap();
        // Bound the map: a flood of distinct names must not grow it forever.
        if inner.len() >= 4096 {
            inner.retain(|_, a| a.locked_until_ms > now);
        }
        let attempt = inner.entry((ip, name.to_string())).or_default();
        attempt.failures = attempt.failures.saturating_add(1);
        if attempt.failures >= 5 {
            attempt.locked_until_ms = now + 60_000;
        }
    }

    /// Record a correct PIN: clear the failure state for `(ip, name)`.
    fn record_success(&self, ip: std::net::IpAddr, name: &str) {
        self.inner.lock().unwrap().remove(&(ip, name.to_string()));
    }
}

#[derive(Debug, Serialize, Deserialize, Clone)]
pub struct ModuleEntry {
    pub name: String,
    pub priority: i32,
}

#[derive(Clone)]
pub struct ModuleInfo {
    pub name: String,
    pub instance_uuid7: String,
    pub priority: i32,
    pub process_position: String,
    pub connected_at: Option<i64>,
    pub shutdown_at: Option<i64>,
    pub sender: Option<tokio::sync::mpsc::Sender<ContainerForModule>>,
}

#[derive(Clone)]
pub struct TimelineDisplayEvent {
    pub id: String,
    pub timestamp: String,
    pub text: String,
}

#[derive(Clone)]
pub struct EngineState {
    pub modules: Vec<ModuleInfo>,
    pub timeline: Vec<TimelineDisplayEvent>,
    /// Best-effort channel for surfacing engine log lines to connected UIs.
    pub log_broadcast_tx: Option<tokio::sync::mpsc::UnboundedSender<String>>,
    /// Cached timeline aggregates for the `stats` query (see [`queries::Stats`]).
    /// `(computed_at_ms, aggregates)` where `aggregates` is a JSON object. The
    /// counts only change as messages reach a terminal state, so a short TTL
    /// avoids re-running full-table `COUNT` scans on every 2s TUI poll.
    pub stats_cache: Option<(i64, serde_json::Value)>,
    /// Pending `y`/`n` confirmations for restarting modules that are in use.
    pub pending_restarts: crate::restart_command::PendingRestartStore,
    /// Pending `y`/`n` confirmations for fuzzy-matched moderation targets.
    pub pending_mod_confirmations: crate::moderation::PendingModStore,
}

impl EngineState {
    pub fn new() -> Self {
        Self {
            modules: Vec::new(),
            timeline: Vec::new(),
            log_broadcast_tx: None,
            stats_cache: None,
            pending_restarts: crate::restart_command::PendingRestartStore::new(),
            pending_mod_confirmations: crate::moderation::PendingModStore::new(),
        }
    }
}

/// Resource bounds for module connections, read from config once at startup:
/// WS message size cap, max concurrent connections, and the handshake / send
/// timeouts that keep a wedged socket from stalling a connection task forever.
#[derive(Clone)]
struct EngineBounds {
    max_message_bytes: usize,
    max_connections: usize,
    handshake_timeout_secs: u32,
    send_timeout_secs: u32,
    module_outbound_channel_capacity: usize,
}

/// Slots held back from log broadcasts on each module channel, so a log storm
/// cannot consume the whole buffer and starve query responses (which share the
/// channel). A quarter of the capacity — but never the whole channel, so at
/// least one slot stays reachable for logs when the configured capacity is tiny.
fn log_reserve_for(capacity: usize) -> usize {
    let capacity = capacity.max(1);
    (capacity / 4).min(capacity.saturating_sub(1))
}

pub fn log_event(state: &Arc<Mutex<EngineState>>, text: impl Into<String>) {
    let text = text.into();
    println!("[Cockatiel] {}", text);

    let timestamp = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs().to_string())
        .unwrap_or_else(|_| "0".into());

    let mut state = state.lock().unwrap();

    state.timeline.push(TimelineDisplayEvent {
        id: Uuid::now_v7().to_string(),
        timestamp,
        text,
    });

    if state.timeline.len() > 100 {
        state.timeline.remove(0);
    }
}

/// Log an engine-originated line AND broadcast it to connected modules (UIs)
/// so it shows up live in the TUI log window. Module-originated Log/Err payloads
/// keep using `log_event` (their source is already surfaced by the UI).
pub fn log_event_broadcast(state: &Arc<Mutex<EngineState>>, text: impl Into<String>) {
    let text = text.into();
    log_event(state, text.clone());
    if let Some(tx) = state.lock().unwrap().log_broadcast_tx.clone() {
        let _ = tx.send(text);
    }
}

fn process_position_to_string(pos: ProcessPosition) -> String {
    match pos {
        ProcessPosition::Connection => "input",
        ProcessPosition::Preprocess => "preprocess",
        ProcessPosition::Inprocess => "inprocess",
        ProcessPosition::Postprocess => "postprocess",
        _ => "input",
    }
    .to_string()
}

/// Normalize a module manifest `capabilities` string to a canonical pipeline
/// stage name ("input"/"preprocess"/"inprocess"/"postprocess"). Known aliases
/// map to their stage; anything unrecognized is returned trimmed+lowercased
/// as-is so callers can tell it apart from a real stage.
fn normalize_capability(cap: &str) -> String {
    match cap.trim().to_lowercase().as_str() {
        "input" | "inputs" | "connection" => "input",
        "preprocess" | "pre" => "preprocess",
        "inprocess" | "process" => "inprocess",
        "postprocess" | "output" | "outputs" | "display" | "post" => "postprocess",
        other => other,
    }
    .to_string()
}

/// Best-effort startup warning when a module's manifest `capabilities`
/// (discovered_registry) normalizes to something OTHER than a known pipeline
/// stage. Known-stage capabilities are already honored by the approval-time
/// override in the connection flow (which trusts the manifest over the
/// requested process_position), so only genuinely unrecognized capabilities
/// warn here. Log-only — the module is still approved.
fn warn_stage_capability_mismatch(
    module_name: &str,
    discovered_registry: &Arc<Mutex<ModuleRegistry>>,
    ui_state: &Arc<Mutex<EngineState>>,
) {
    let capability = discovered_registry
        .lock()
        .unwrap()
        .get(module_name)
        .map(|m| m.manifest.capabilities.trim().to_lowercase())
        .unwrap_or_default();
    if capability.is_empty() {
        return;
    }
    let normalized = normalize_capability(&capability);
    if !matches!(
        normalized.as_str(),
        "input" | "preprocess" | "inprocess" | "postprocess"
    ) {
        log_event_broadcast(
            ui_state,
            format!(
                "WARN: module '{}' manifests unrecognized capability '{}' — verify config.json pipeline placement",
                module_name, capability
            ),
        );
    }
}

/// Discover modules using the shared search-path rules, returning the fresh
/// snapshot plus any non-fatal diagnostics (unreadable dirs, invalid manifests).
fn scan_modules(search_paths: &[PathBuf]) -> (ModuleRegistry, Vec<String>) {
    let mut registry = ModuleRegistry::new();
    let errors = registry.discover(search_paths).err().unwrap_or_default();
    (registry, errors)
}

/// The result of one hot-discovery pass. Kept separate from logging so the
/// "only notify on change" rule is testable.
#[derive(Debug, Default)]
pub(crate) struct RescanOutcome {
    pub(crate) delta: DiscoveryDelta,
    pub(crate) auto_log: Vec<String>,
    pub(crate) errors: Vec<String>,
}

/// Rescan the module roots, merge the snapshot into the live registry, and run
/// the startup auto-config pass so new modules are registered/ordered/wired.
///
/// A scan with diagnostics does not prune missing modules — a transient
/// unreadable directory or half-written manifest must never wipe the registry.
/// Additions and manifest updates that were found are still merged.
pub(crate) fn rescan_modules(
    registry: &Arc<Mutex<ModuleRegistry>>,
    search_paths: &[PathBuf],
    config_state: &Arc<Mutex<ConfigState>>,
) -> RescanOutcome {
    let (fresh, errors) = scan_modules(search_paths);
    let delta = {
        let mut guard = registry.lock().unwrap();
        guard.merge_discovery(fresh, errors.is_empty())
    };
    // auto_config is idempotent: existing registrations, operator ordering and
    // connection configs are preserved; only genuinely new/edited modules need
    // work. Snapshot the registry, then call it without holding the lock so a
    // slow filesystem cannot stall module_list / credential reads.
    let snapshot = registry.lock().unwrap().clone();
    let auto_log = auto_config::run(config_state, &snapshot);
    RescanOutcome {
        delta,
        auto_log,
        errors,
    }
}

/// Emit the changed names (and the auto-config work they triggered). A poll
/// with no additions/removals/manifest edits is silent.
pub(crate) fn notify_rescan_changes<F>(outcome: &RescanOutcome, mut notify: F)
where
    F: FnMut(String),
{
    if outcome.delta.is_empty() {
        return;
    }
    for line in &outcome.auto_log {
        notify(line.clone());
    }
    for error in &outcome.errors {
        notify(format!("Module discovery: {}", error));
    }
    notify(format!("Module registry changed: {}", outcome.delta));
}

/// The gate map for the current discovered manifests.
fn discovered_gates(
    registry: &Arc<Mutex<ModuleRegistry>>,
) -> std::collections::HashMap<String, crate::pipeline::ModuleGate> {
    let reg = registry.lock().unwrap();
    reg.iter()
        .map(|(name, m)| {
            (
                name.clone(),
                crate::pipeline::ModuleGate {
                    authority: m.manifest.authority,
                    min_rank: m.manifest.min_rank,
                    price: m.manifest.price,
                },
            )
        })
        .collect()
}

/// Keep the discovered registry fresh for the lifetime of the engine. The scan
/// and auto-config I/O run on the blocking pool so the connection/pipeline
/// tasks are never stalled by a slow filesystem.
fn spawn_module_rescan_task(
    interval_secs: u32,
    search_paths: Vec<PathBuf>,
    discovered_registry: Arc<Mutex<ModuleRegistry>>,
    config_state: Arc<Mutex<ConfigState>>,
    ui_state: Arc<Mutex<EngineState>>,
    orchestrator: PipelineOrchestrator,
) {
    if interval_secs == 0 {
        log_event_broadcast(
            &ui_state,
            "Module hot discovery disabled (module_rescan_secs=0)",
        );
        return;
    }
    log_event_broadcast(
        &ui_state,
        format!("Module hot discovery every {}s", interval_secs),
    );

    tokio::spawn(async move {
        let interval = Duration::from_secs(interval_secs as u64);
        loop {
            tokio::time::sleep(interval).await;

            let registry = Arc::clone(&discovered_registry);
            let config_state = Arc::clone(&config_state);
            let paths = search_paths.clone();
            let outcome = match tokio::task::spawn_blocking(move || {
                rescan_modules(&registry, &paths, &config_state)
            })
            .await
            {
                Ok(outcome) => outcome,
                Err(error) => {
                    log_event_broadcast(
                        &ui_state,
                        format!("Module hot discovery task failed: {}", error),
                    );
                    continue;
                }
            };

            if outcome.delta.is_empty() {
                continue;
            }
            notify_rescan_changes(&outcome, |line| log_event_broadcast(&ui_state, line));
            orchestrator.set_module_gates(discovered_gates(&discovered_registry));
        }
    });
}

fn module_search_paths() -> Vec<PathBuf> {
    let mut paths = Vec::new();

    if let Ok(custom) = env::var("COCKATIEL_MODULE_PATHS") {
        paths.extend(env::split_paths(&custom));
    }

    paths.push(PathBuf::from("./modules"));
    paths.push(PathBuf::from("./cockatiel-engine/modules"));

    if let Ok(current) = env::current_dir() {
        paths.push(current.join("modules"));
        paths.push(current.join("cockatiel-engine/modules"));
        // Also check parent directory (for when engine runs from cockpit-engine-rs/)
        if let Some(parent) = current.parent() {
            paths.push(parent.join("modules"));
        }
    }

    paths.sort();
    paths.dedup();

    paths
}

/// Enrich a ChatMessage with user data from the user database. If the message
/// carries a non-empty `user_uuid7`, look the user up (by uuid or channel/handle)
/// and attach a populated `UserData` (username, roles, name color) so downstream
/// modules (e.g. term-chat) can display the user nicely.
/// What to do with a raw chat message after command classification.
#[derive(Debug)]
enum CommandAction {
    /// Attach this parsed command (known command — pipeline routes it).
    Attach(crate::cockatiel_protobuf::Command),
    /// Send the built-in help list back to the chat. `Some(arg)` = the module
    /// name after `!help`, for the per-module detail view.
    Help(Option<String>),
    /// Engine-handled `<flag><target> restart`; handled after user enrichment
    /// so the admin/owner gate reads trusted `UserData`.
    Restart { flag: String, target: String },
    /// Send the invalid-command reply (unregistered command under an alerting
    /// flag): the typed `flag`+`name` for a helpful "did you mean …?" message.
    Alert { flag: String, name: String },
    /// Nothing (not a flagged command, or a known command already attached).
    None,
}

/// Read the engine's current global command token through `get_config` so a
/// hot-reloaded `command_token` takes effect without restarting the engine.
fn current_command_token(config_state: &Arc<Mutex<ConfigState>>) -> String {
    crate::config::normalize_command_token(&get_config(config_state).command_token)
}

/// Detect a live `command_token` change: returns the normalized new token when
/// it differs from the previously observed (normalized) `previous` value.
fn detect_command_token_change(previous: &str, configured: &str) -> Option<String> {
    let normalized = crate::config::normalize_command_token(configured);
    (normalized != previous).then_some(normalized)
}

/// Build the `ContainerForModule` that pushes the live `command_token` to a
/// connected module/adapter session. Delivered as a reserved
/// [`COMMAND_TOKEN_QUERY`](crate::command_registry::COMMAND_TOKEN_QUERY)
/// `DatabaseQueryResult` whose `result_blob` is `{"command_token": ...}`.
pub(crate) fn build_command_token_update(
    auth_token: &str,
    instance_uuid7: &str,
    token: &str,
) -> ContainerForModule {
    let normalized = crate::config::normalize_command_token(token);
    ContainerForModule {
        version: 3,
        auth_token: auth_token.to_string(),
        module_instance_uuid7: instance_uuid7.to_string(),
        payload: Some(ModulePayload::DatabaseQueryResult(
            cockatiel_protobuf::DatabaseQueryResult {
                query_id: crate::command_registry::COMMAND_TOKEN_QUERY.to_string(),
                success: true,
                error: String::new(),
                result_blob: serde_json::json!({ "command_token": normalized })
                    .to_string()
                    .into_bytes(),
            },
        )),
    }
}

/// Push the normalized `command_token` change to every currently connected,
/// authenticated live session that has a sender slot keyed by its module name.
/// Uses the bounded `send_to_module` so a slow module cannot stall the watcher.
pub(crate) async fn push_command_token_to_sessions(
    orchestrator: &PipelineOrchestrator,
    auth_store: &AuthStore,
    token: &str,
    ui_state: &Arc<Mutex<EngineState>>,
) {
    let normalized = crate::config::normalize_command_token(token);
    for session in auth_store.values() {
        if !session.authenticated
            || session.shutdown_at.is_some()
            || session.auth_token.is_empty()
            || session.module_name.trim().is_empty()
        {
            continue;
        }
        let container = build_command_token_update(
            &session.auth_token,
            &session.instance_uuid7,
            &normalized,
        );
        let outcome = crate::pipeline::send_to_module(
            &orchestrator.module_senders,
            &session.module_name,
            container,
            "engine_command_token",
        )
        .await;
        match outcome {
            SendOutcome::Sent => {}
            SendOutcome::Dropped => log_event_broadcast(
                ui_state,
                format!(
                    "[engine] command token update dropped for {} (outbound queue full)",
                    session.module_name
                ),
            ),
            SendOutcome::NotConnected => log_event_broadcast(
                ui_state,
                format!(
                    "[engine] command token update skipped for {} (not connected)",
                    session.module_name
                ),
            ),
        }
    }
}

/// Normalize a standalone `EnginePayload::Command`'s incoming flag to the
/// engine's global token, ignoring whatever prefix the sender supplied.
fn normalize_standalone_command(
    mut command: cockatiel_protobuf::Command,
    token: &str,
) -> cockatiel_protobuf::Command {
    command.command_flag = crate::config::normalize_command_token(token);
    command
}

/// Classify a raw chat message against the command registry. Runs entirely
/// synchronously so the std MutexGuard never crosses an await boundary.
#[allow(dead_code)]
fn classify_command(raw: &str, registry: &CommandRegistry, token: &str) -> CommandAction {
    classify_command_with_flags(raw, registry, token)
}

fn classify_command_with_flags(
    raw: &str,
    registry: &CommandRegistry,
    token: &str,
) -> CommandAction {
    let raw = raw.trim();
    if raw.is_empty() {
        return CommandAction::None;
    }
    let token = crate::config::normalize_command_token(token);
    // `<token>help` / `<token>help <module>` — token is matched exactly, the
    // `help` word case-insensitively. A multi-char token needs no separator
    // (`bothelp`, `bothelp tts`).
    if let Some(after) = raw.strip_prefix(&token) {
        if after.eq_ignore_ascii_case("help") {
            return CommandAction::Help(None);
        }
        if after.len() >= 4
            && after.is_char_boundary(4)
            && after[..4].eq_ignore_ascii_case("help")
        {
            let rest = &after[4..];
            if rest.chars().next().is_some_and(char::is_whitespace) {
                let arg = rest.trim().to_string();
                return CommandAction::Help(if arg.is_empty() { None } else { Some(arg) });
            }
        }
    }
    if let Some(request) = crate::restart_command::parse_restart(raw, &[token.as_str()]) {
        return CommandAction::Restart {
            flag: request.flag,
            target: request.target,
        };
    }
    let Some(parsed) = parse_command(raw, registry) else {
        return CommandAction::None;
    };
    let flag = parsed.command.command_flag.clone();
    let name = parsed.command.command_name.clone();
    if registry.owner(&flag, &name).is_some() {
        return CommandAction::Attach(parsed.command);
    }
    if registry.alert_owner_for(&flag).is_some() {
        return CommandAction::Alert { flag, name };
    }
    CommandAction::None
}

/// The registered command (under `flag`) closest to the typed `name`, if any is
/// close enough to be worth suggesting — a small edit distance, or a shared
/// prefix (so `!rolll` → `!roll`). `None` when nothing is close.
fn closest_command(reg: &CommandRegistry, flag: &str, name: &str) -> Option<String> {
    let want = name.to_ascii_lowercase();
    let mut best: Option<(usize, String)> = None;
    for n in reg.names(flag) {
        let d = edit_distance(&want, &n.to_ascii_lowercase());
        if best.as_ref().map(|(bd, _)| d < *bd).unwrap_or(true) {
            best = Some((d, n));
        }
    }
    best.and_then(|(d, n)| {
        let ln = n.to_ascii_lowercase();
        (d <= 2 || ln.starts_with(&want) || want.starts_with(&ln)).then_some(n)
    })
}

/// Levenshtein edit distance (small inputs — command names).
fn edit_distance(a: &str, b: &str) -> usize {
    let (a, b): (Vec<char>, Vec<char>) = (a.chars().collect(), b.chars().collect());
    let mut prev: Vec<usize> = (0..=b.len()).collect();
    for (i, ca) in a.iter().enumerate() {
        let mut cur = vec![i + 1];
        for (j, cb) in b.iter().enumerate() {
            let cost = if ca == cb { 0 } else { 1 };
            cur.push((prev[j + 1] + 1).min(cur[j] + 1).min(prev[j] + cost));
        }
        prev = cur;
    }
    prev[b.len()]
}

/// What the ingest-side command handling did to a message. The caller uses
/// this to decide whether the user-db lookup is warranted at all, so it must
/// distinguish "a registered command was attached to the message" from every
/// other case — see [`should_fetch_user_data`].
///
/// `!help` and the unknown-command apology are reported as
/// [`IngestCommandOutcome::EngineHandled`], NOT `Attached`, even though both
/// consume the message. Both are entirely engine-local replies that are built
/// from the command registry and the raw identifier already on the message
/// (the apology falls back to `chat.user_uuid7` precisely for the case where
/// `user_data` is absent), and neither forwards the message to a module. The
/// fetch condition in the ingest path is specifically about a *registered
/// command being attached*, so neither earns a user-db round-trip.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum IngestCommandOutcome {
    /// A registered command was attached to `chat.command`; the pipeline
    /// routes it to its owning module (plus any catch-alls).
    Attached,
    /// A `<flag><target> restart` was recognized; it is pending until after
    /// the user-data enrichment step so the admin/owner gate trusts `UserData`.
    Restart { flag: String, target: String },
    /// A `y`/`yes`/`n`/`no` answer to a pending restart confirmation; pending
    /// until after enrichment so the canonical user id and admin gate are known.
    RestartConfirmation { confirm: bool },
    /// Nothing was attached: either no command at all, or the engine handled
    /// the message itself (`!help` / the unknown-command apology).
    EngineHandled,
}

impl IngestCommandOutcome {
    /// Did a *registered* command get attached to the message? The one bit the
    /// fetch decision reads.
    pub fn command_attached(&self) -> bool {
        matches!(self, Self::Attached)
    }

    /// Does this outcome need enriched `user_data` downstream? Attached
    /// commands need it for actor authorization/attribution; a pending restart
    /// needs it for the admin/owner gate.
    pub fn needs_user_data(&self) -> bool {
        matches!(
            self,
            Self::Attached | Self::Restart { .. } | Self::RestartConfirmation { .. }
        )
    }
}

/// Should the engine spend two WebSocket round-trips to the user database
/// (`get_user` + `read_user_value` for `name_color`) on this message?
///
/// `enrich_chat_user` is the single most expensive thing on the ingest path and
/// the overwhelming majority of chat traffic never looks at the result, so the
/// lookup is gated on something downstream actually consuming `user_data`.
///
/// Fetch if and only if one of the three conditions holds:
///
/// 1. `command_attached` — a *registered* command was attached to the message.
///    Command modules (demerit, merit, tts, …) need the actor's roles,
///    score and canonical id to authorise the action and attribute the rating,
///    so the lookup is mandatory on this path. This is why the ingest arm
///    classifies the command BEFORE asking this question.
/// 2. a catch-all module is registered — `CommandRegistry::catch_alls()` is
///    exactly the set of modules that registered an EMPTY `Commands` list, and
///    those receive EVERY message regardless of routing, so any of them may
///    read `user_data`.
/// 3. a post-process (output display) module is configured AND connected.
///    This condition is NOT padding. The display modules (`term-chat`,
///    `cockatiel-audit-viewer`) never register a `Commands` payload at all, so
///    they are completely invisible to the command registry and only receive
///    messages through the pipeline's post-process stage fanout driven by the
///    config. Without this condition every ordinary (non-command) chat message
///    would reach each display with `user_data == None` and lose its rank /
///    name-colour / score styling — a real regression.
///
///    Liveness matters for the same reason the lookup does: a display that is
///    configured but not connected reads nothing, so there is nothing to pay
///    for. `connected` is the live-sender view of the configured list (a sender
///    slot whose channel is already closed means the module is gone, which is
///    the same test `send_to_module` applies), so a dead display in the config
///    does not hold the hot path open.
pub fn should_fetch_user_data(
    command_attached: bool,
    registry: &CommandRegistry,
    cfg: &PipelineConfig,
    connected: &[String],
) -> bool {
    command_attached
        || !registry.catch_alls().is_empty()
        || cfg
            .post_process_modules
            .iter()
            .any(|name| connected.iter().any(|live| live == name))
}

/// Snapshot of the module names that are currently connected with a live
/// outbound channel. This is the liveness input to [`should_fetch_user_data`].
async fn connected_module_names(
    senders: &Arc<
        tokio::sync::Mutex<HashMap<String, tokio::sync::mpsc::Sender<ContainerForModule>>>,
    >,
) -> Vec<String> {
    let senders = senders.lock().await;
    senders
        .iter()
        .filter(|(_, tx)| !tx.is_closed())
        .map(|(name, _)| name.clone())
        .collect()
}

/// Whether a `SendToPlatforms` may be routed. An ordinary send needs a verified
/// moderator/admin/owner actor (`actor_ok`). A **proxied** send (the Discord RP
/// "possess" feature) is authorized by the SENDING MODULE instead — the module
/// verifies that the human owns the character it is posting as — so the mod-only
/// gate does not apply to it. A module may also send on behalf of a user its own
/// `authority` gate admits (`module_ok`), which is how a public module (gate
/// authority 0) may reply to an ordinary user. Pure, so the policy is testable.
fn send_to_platforms_allowed(actor_ok: bool, is_proxy: bool, module_ok: bool) -> bool {
    is_proxy || actor_ok || module_ok
}

/// Parse a raw chat message for registered commands and act:
/// - a known command is attached to `chat.command` (the pipeline routes it);
/// - `!help` lists every registered command back to the chat;
/// - an unregistered command under a flag whose owner set
///   `alert_on_unknown_command` gets the apology reply.
///
/// Returns what it did — the ingest path needs the `Attached` / not-`Attached`
/// distinction to decide whether to fetch user data, so classification has to
/// complete before the fetch decision is made.
pub async fn handle_command_on_ingest(
    chat: &mut cockatiel_protobuf::ChatMessage,
    registry: &Arc<Mutex<CommandRegistry>>,
    aliases: &CommandAliases,
    orchestrator: &PipelineOrchestrator,
    ui_state: &Arc<Mutex<EngineState>>,
    discovered_registry: &Arc<Mutex<ModuleRegistry>>,
    token: &str,
) -> IngestCommandOutcome {
    if let Some(confirm) = crate::restart_command::parse_yes_no(&chat.raw_message) {
        let has_pending = {
            let now = std::time::Instant::now();
            let mut state = ui_state.lock().unwrap();
            state
                .pending_restarts
                .has_pending_for_chat(&chat.platform, &chat.channel_id, now)
                || state
                    .pending_mod_confirmations
                    .has_pending_for_chat(&chat.platform, &chat.channel_id, now)
        };
        if has_pending {
            return IngestCommandOutcome::RestartConfirmation { confirm };
        }
    }

    let token = crate::config::normalize_command_token(token);
    let action = {
        let mut reg = registry.lock().unwrap();
        // The global token is authoritative: normalize registered flags before
        // classifying/help/restart so hot reloads apply immediately.
        reg.set_token(&token);
        classify_command_with_flags(&chat.raw_message, &reg, &token)
    }; // guard dropped here — before any await.
    let _ = aliases;

    let mut outcome = IngestCommandOutcome::EngineHandled;
    match action {
        CommandAction::Attach(cmd) => {
            chat.command = Some(cmd);
            outcome = IngestCommandOutcome::Attached;
        }
        CommandAction::Help(arg) => {
            let reply = {
                let reg = registry.lock().unwrap();
                match arg {
                    Some(module) => match crate::help::format_module(&reg, &module) {
                        Some(text) => text,
                        None => {
                            format!("no module named '{module}' — try '{token}help' to see all modules")
                        }
                    },
                    None => crate::help::format_overview(&reg),
                }
            };
            let platform = chat.platform.clone();
            let channel_id = chat.channel_id.clone();
            engine_reply_to_platform(
                orchestrator,
                ui_state,
                discovered_registry,
                &platform,
                &channel_id,
                &reply,
            )
            .await;
        }
        CommandAction::Restart { flag, target } => {
            outcome = IngestCommandOutcome::Restart { flag, target };
        }
        CommandAction::Alert { flag, name } => {
            let who = if chat
                .user_data
                .as_ref()
                .map(|u| !u.username.is_empty())
                .unwrap_or(false)
            {
                chat.user_data.as_ref().unwrap().username.clone()
            } else if !chat.user_uuid7.is_empty() {
                chat.user_uuid7.clone()
            } else {
                "user".to_string()
            };
            let platform = chat.platform.clone();
            let channel_id = chat.channel_id.clone();
            let closest = {
                let reg = registry.lock().unwrap();
                closest_command(&reg, &flag, &name)
            };
            let reply = match closest {
                Some(c) => format!(
                    "{who}, `{flag}{name}` isn't a command — did you mean `{flag}{c}`? (see `{token}help`)"
                ),
                None => format!(
                    "{who}, `{flag}{name}` isn't a command — try `{token}help` to see all available commands"
                ),
            };
            engine_reply_to_platform(
                orchestrator,
                ui_state,
                discovered_registry,
                &platform,
                &channel_id,
                &reply,
            )
            .await;
        }
        CommandAction::None => {}
    }
    outcome
}

/// Send an engine-originated reply to a platform's adapters (no actor check —
/// this is the engine itself, not a human). Routes like SendToPlatforms.
pub async fn engine_reply_to_platform(
    orchestrator: &PipelineOrchestrator,
    ui_state: &Arc<Mutex<EngineState>>,
    discovered_registry: &Arc<Mutex<ModuleRegistry>>,
    platform: &str,
    channel_id: &str,
    msg: &str,
) {
    let _ = engine_reply_to_platform_inner(
        orchestrator,
        ui_state,
        discovered_registry,
        platform,
        channel_id,
        msg,
        false,
    )
    .await;
}

/// Like [`engine_reply_to_platform`], but waits for each target adapter's
/// connection writer to flush the reply frame to its socket. Returns `true`
/// only when there was at least one target and every target flushed/sent.
pub async fn engine_reply_to_platform_flush(
    orchestrator: &PipelineOrchestrator,
    ui_state: &Arc<Mutex<EngineState>>,
    discovered_registry: &Arc<Mutex<ModuleRegistry>>,
    platform: &str,
    channel_id: &str,
    msg: &str,
) -> bool {
    engine_reply_to_platform_inner(
        orchestrator,
        ui_state,
        discovered_registry,
        platform,
        channel_id,
        msg,
        true,
    )
    .await
}

async fn engine_reply_to_platform_inner(
    orchestrator: &PipelineOrchestrator,
    ui_state: &Arc<Mutex<EngineState>>,
    discovered_registry: &Arc<Mutex<ModuleRegistry>>,
    platform: &str,
    channel_id: &str,
    msg: &str,
    flush: bool,
) -> bool {
    let targets = {
        let registry = discovered_registry.lock().unwrap();
        platform_send_targets(&registry, platform)
    };
    if targets.is_empty() {
        log_event(
            ui_state,
            format!(
                "[Commands] no adapter for platform '{}' (or unknown platform)",
                platform
            ),
        );
        return false;
    }
    let send = cockatiel_protobuf::SendToPlatforms {
        msg: msg.to_string(),
        level: 0,
        module_uuid7: String::new(),
        pid: String::new(),
        platform: platform.to_string(),
        actor_platform: String::new(),
        actor_handle: "cockatiel".to_string(),
        actor_uuid7: String::new(),
        channel_id: channel_id.to_string(),
        // Engine-originated sends are never proxied and delete nothing.
        ..Default::default()
    };
    let container = ContainerForModule {
        version: 3,
        auth_token: String::new(),
        module_instance_uuid7: String::new(),
        payload: Some(ModulePayload::SendToPlatforms(send)),
    };
    let mut all_sent = true;
    for name in targets {
        let sent = if flush {
            orchestrator
                .send_to_module_and_flush(&name, container.clone(), "commands")
                .await
        } else {
            crate::pipeline::send_to_module(
                &orchestrator.module_senders,
                &name,
                container.clone(),
                "commands",
            )
            .await
        };
        if matches!(sent, SendOutcome::Sent) {
            log_event_broadcast(ui_state, format!("[Commands] reply '{}' -> {}", name, msg));
        } else {
            all_sent = false;
        }
    }
    all_sent
}

/// The actor id stored inside a block's `"by"` value. The engine stores the
/// actor as JSON (an object with a `uuid7`, or a bare string); extract the uuid
/// when present, otherwise fall back to the string form.
fn block_actor_id(by: &serde_json::Value) -> String {
    if let Some(uuid) = by.get("uuid7").and_then(|v| v.as_str()) {
        return uuid.to_string();
    }
    if let Some(s) = by.as_str() {
        return s.to_string();
    }
    by.to_string()
}

/// The `UserData.bans` entries implied by a user's `flags` JSON. A `"blocked"`
/// key becomes one active ban (`unbanned == false`); anything else — or a
/// malformed/absent flags blob — yields no bans. The ban is the global block:
/// `recipient_uuid7` is the blocked user, `giver_uuid7` the actor that set
/// it, and `reason` the stored reason.
pub fn bans_from_flags(user_uuid7: &str, flags: &str) -> Vec<cockatiel_protobuf::Ban> {
    let Ok(serde_json::Value::Object(map)) = serde_json::from_str::<serde_json::Value>(flags)
    else {
        return Vec::new();
    };
    let Some(blocked) = map.get("blocked") else {
        return Vec::new();
    };
    let reason = blocked
        .get("reason")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();
    let giver_uuid7 = blocked.get("by").map(block_actor_id).unwrap_or_default();
    vec![cockatiel_protobuf::Ban {
        giver_uuid7,
        recipient_uuid7: user_uuid7.to_string(),
        unbanned: false,
        reason,
        raw_message: String::new(),
        appeals: Vec::new(),
    }]
}

/// Load every globally-blocked user from the user database into the
/// orchestrator's in-memory block cache.
///
/// The user-db protocol has no blocked-only listing, so this pages through
/// `list_users` (which carries each user's `flags` and `channels`) and keeps
/// every user whose `flags` carry a `"blocked"` entry — the same test
/// [`bans_from_flags`] applies on the enrich path. Both the canonical uuid7 and
/// each `platform`+handle/channel alias are cached, so a blocked user's
/// un-enriched message (which carries the raw adapter login in `user_uuid7`) is
/// still dropped. Returns how many blocked users were cached.
async fn load_blocked_users(
    client: &SharedUserDbClient,
    orchestrator: &PipelineOrchestrator,
) -> Result<usize, String> {
    const PAGE: i32 = 500;
    let mut offset = 0i32;
    let mut blocked = 0usize;
    let mut keys: std::collections::HashSet<String> = std::collections::HashSet::new();
    loop {
        let resp = client
            .list_users("", PAGE, offset)
            .await
            .map_err(|e| format!("list_users failed: {}", e))?;
        let returned = resp.users.len() as i32;
        for user in &resp.users {
            if bans_from_flags(&user.uuid7, &user.flags).is_empty() {
                continue;
            }
            keys.insert(user.uuid7.clone());
            for ch in &user.channels {
                if !ch.channel_id.trim().is_empty() {
                    keys.insert(PipelineOrchestrator::blocked_alias_key(
                        &ch.platform,
                        &ch.channel_id,
                    ));
                }
                if !ch.handle.trim().is_empty() {
                    keys.insert(PipelineOrchestrator::blocked_alias_key(
                        &ch.platform,
                        &ch.handle,
                    ));
                }
            }
            blocked += 1;
        }
        if returned < PAGE {
            break;
        }
        offset += PAGE;
    }
    orchestrator.replace_blocked_users(keys);
    Ok(blocked)
}

/// How often the reachability task refreshes the canonical ban/timeout caches
/// once the initial load has succeeded.
const MODERATION_CACHE_REFRESH_SECS: u64 = 30;

/// Load the orchestrator's canonical-ban and timeout caches from the user DB,
/// atomically replacing both caches on success. Returns `(banned, timeouts)`
/// counts.
async fn load_banned_and_timed_out_users(
    client: &SharedUserDbClient,
    orchestrator: &PipelineOrchestrator,
) -> Result<(usize, usize), String> {
    let banned_ids = client.list_banned_users().await?;
    let banned: std::collections::HashSet<String> = banned_ids.into_iter().collect();
    let mut ban_keys: std::collections::HashSet<String> = std::collections::HashSet::new();
    let mut seen: std::collections::HashSet<String> = std::collections::HashSet::new();
    if !banned.is_empty() {
        const PAGE: i32 = 500;
        let mut offset = 0i32;
        loop {
            let resp = client
                .list_users("", PAGE, offset)
                .await
                .map_err(|e| format!("list_users failed: {}", e))?;
            let returned = resp.users.len() as i32;
            for user in &resp.users {
                if banned.contains(&user.uuid7) {
                    ban_keys.insert(user.uuid7.clone());
                    for ch in &user.channels {
                        if !ch.channel_id.trim().is_empty() {
                            ban_keys.insert(PipelineOrchestrator::blocked_alias_key(
                                &ch.platform,
                                &ch.channel_id,
                            ));
                        }
                        if !ch.handle.trim().is_empty() {
                            ban_keys.insert(PipelineOrchestrator::blocked_alias_key(
                                &ch.platform,
                                &ch.handle,
                            ));
                        }
                    }
                    seen.insert(user.uuid7.clone());
                }
            }
            if returned < PAGE {
                break;
            }
            offset += PAGE;
        }
        for uuid in &banned {
            if !seen.contains(uuid) {
                ban_keys.insert(uuid.clone());
            }
        }
    }

    let timeouts = client.list_timeouts().await?;
    let mut timeout_map: std::collections::HashMap<String, i64> =
        std::collections::HashMap::new();
    for record in &timeouts {
        timeout_map.insert(record.user_uuid7.clone(), record.expires_at);
        if !record.platform.trim().is_empty() {
            if !record.channel_id.trim().is_empty() {
                timeout_map.insert(
                    PipelineOrchestrator::blocked_alias_key(
                        &record.platform,
                        &record.channel_id,
                    ),
                    record.expires_at,
                );
            }
            if !record.handle.trim().is_empty() {
                timeout_map.insert(
                    PipelineOrchestrator::blocked_alias_key(&record.platform, &record.handle),
                    record.expires_at,
                );
            }
        }
    }
    orchestrator.replace_banned_users(ban_keys);
    orchestrator.replace_timed_out_users(timeout_map);
    Ok((banned.len(), timeouts.len()))
}

/// Donation → score conversion for a USD donation, kept as a thin wrapper over
/// the currency table so existing callers/tests share one scoring rule.
pub fn donation_score_delta(amount_micros: i64) -> i32 {
    currency::current_score_delta(amount_micros, "USD")
}

/// Credit a donation's score after the user was resolved/enriched. Best-effort:
/// a failed user-db write never drops the donation message.
async fn award_donation_score(
    db: &crate::database::DatabaseManager,
    client: &SharedUserDbClient,
    chat: &mut cockatiel_protobuf::ChatMessage,
    donation: &crate::pipeline::DonationInfo,
) -> Result<(), String> {
    // Achievement-only donation total, normalized to PPP USD-equivalent
    // micros. Best-effort and only for a canonical resolved uuid7; a failure
    // is logged but never drops the donation message or blocks scoring.
    if uuid::Uuid::parse_str(&chat.user_uuid7).is_ok() {
        let ppp_micros = currency::current_ppp_micros(
            donation.amount_micros,
            &donation.currency,
        );
        if ppp_micros > 0 {
            match client.record_donation_ppp(&chat.user_uuid7, ppp_micros).await {
                Ok(resp) if !resp.success => eprintln!(
                    "[donation] record_donation failed for {}: {}",
                    chat.user_uuid7, resp.error
                ),
                Err(e) => eprintln!(
                    "[donation] record_donation failed for {}: {}",
                    chat.user_uuid7, e
                ),
                _ => {}
            }
        }
    }
    let delta = currency::current_score_delta(donation.amount_micros, &donation.currency);
    if delta <= 0 || chat.user_uuid7.is_empty() {
        return Ok(());
    }
    let reason = format!("donation {} ({})", donation.kind, donation.currency);
    match client
        .adjust_score_only(&chat.user_uuid7, delta, &reason)
        .await
    {
        Ok(resp) if resp.success => {
            crate::database::archive_score(
                db,
                &chat.platform,
                &chat.user_uuid7,
                "donation",
                delta,
                &reason,
            )
            .await;
            if let Some(user) = resp.user {
                if let Some(styling) = chat.user_data.as_mut().and_then(|u| u.styling.as_mut()) {
                    styling
                        .css_properties
                        .insert("score".to_string(), user.score.to_string());
                    styling
                        .css_properties
                        .insert("total_score".to_string(), user.total_score.to_string());
                }
            }
        }
        Ok(resp) => {
            return Err(format!(
                "score credit failed for {}: {}",
                chat.user_uuid7, resp.error
            ));
        }
        Err(e) => {
            return Err(format!(
                "score credit failed for {}: {}",
                chat.user_uuid7, e
            ));
        }
    }
    Ok(())
}

pub async fn enrich_chat_user(
    client: &SharedUserDbClient,
    stream_tracker: &SharedStreamTracker,
    orchestrator: &crate::pipeline::PipelineOrchestrator,
    chat: &mut cockatiel_protobuf::ChatMessage,
) -> bool {
    if chat.user_uuid7.is_empty() {
        return false;
    }
    let uid = chat.user_uuid7.clone();
    // The adapter may supply the platform's human display name separately from
    // the stable account id (e.g. Picarto: `n` display name, `u` account id).
    // Keep it and any platform ids before the user-db record replaces `user_data`.
    let adapter_username = chat
        .user_data
        .as_ref()
        .map(|u| u.username.trim().to_string())
        .filter(|u| !u.is_empty());
    let adapter_platform_ids = chat
        .user_data
        .as_ref()
        .map(|u| u.platform_ids.clone())
        .unwrap_or_default();
    let platform_id = adapter_platform_ids
        .get(&chat.platform)
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_default();
    // If the identifier looks like a UUID, look up by uuid; otherwise treat it
    // as a platform handle/channel and resolve via find-by-channel.
    let looks_like_uuid = uid.len() == 36 && uid.chars().filter(|c| *c == '-').count() == 4;
    let resp = if looks_like_uuid {
        client.get_user(&uid, &chat.platform, "", "").await
    } else {
        client.get_user("", &chat.platform, &uid, &uid).await
    };
    let resp = match resp {
        Ok(r) => r,
        Err(_) => return false,
    };
    // Found → use it. Not found → CREATE the record so every chatter is tracked
    // (score/rank/message accounting accrues from their first message). Every
    // real adapter's identifier is a platform handle, so storing it as both
    // `channel_id` and `handle` makes the NEXT lookup find this record instead
    // of creating a duplicate. If the user-db is unreachable the create also
    // fails and `user_data` simply stays unset.
    let user = match resp.user {
        Some(u) => u,
        None => {
            let username = chat
                .user_data
                .as_ref()
                .map(|ud| ud.username.clone())
                .filter(|u| !u.is_empty())
                .unwrap_or_else(|| uid.clone());
            let channel = if !platform_id.is_empty() {
                crate::user_db_client::proto::ChannelRef {
                    platform: chat.platform.clone(),
                    channel_id: platform_id.clone(),
                    handle: username.clone(),
                }
            } else {
                crate::user_db_client::proto::ChannelRef {
                    platform: chat.platform.clone(),
                    channel_id: uid.clone(),
                    handle: uid.clone(),
                }
            };
            match client.add_user(&username, Some(&channel)).await {
                Ok(r) => match r.user {
                    Some(u) => u,
                    None => return false,
                },
                Err(_) => return false,
            }
        }
    };

    // Ensure lookups by the platform's own user id work for existing users too:
    // add a channel row keyed by the platform id while keeping the existing
    // handle so @name lookup still resolves the same account.
    if !platform_id.is_empty() {
        let has_id_channel = user
            .channels
            .iter()
            .any(|c| c.platform == chat.platform && c.channel_id == platform_id);
        if !has_id_channel {
            let handle = user
                .channels
                .iter()
                .find(|c| c.platform == chat.platform && !c.handle.trim().is_empty())
                .map(|c| c.handle.clone())
                .or_else(|| (!user.username.trim().is_empty()).then(|| user.username.clone()))
                .unwrap_or_else(|| uid.clone());
            let channel = crate::user_db_client::proto::ChannelRef {
                platform: chat.platform.clone(),
                channel_id: platform_id,
                handle,
            };
            let _ = client.add_channel(&user.uuid7, Some(&channel)).await;
        }
    }

    // Avatar: an adapter may ship the user's platform avatar URL in the
    // incoming `user_data`. Persist it to the user DB only when it changed
    // (write-once/update-on-change), then use the resolved URL below. When the
    // adapter sends nothing, the stored avatar is reused.
    let incoming_avatar = chat
        .user_data
        .as_ref()
        .map(|ud| ud.avatar_url.trim().to_string())
        .filter(|a| !a.is_empty());
    let mut avatar_url = user.avatar_url.clone();
    if let Some(url) = incoming_avatar {
        if url != avatar_url {
            let _ = client.set_avatar(&user.uuid7, &url).await;
            avatar_url = url;
        }
    }

    // Name color: check a "name_color" user value (e.g. set by mod tools).
    let mut name_color = String::new();
    if let Ok(vr) = client.read_user_value(&user.uuid7, "name_color").await {
        if vr.success {
            if let Some(v) = vr.value {
                name_color = v.value;
            }
        }
    }

    // Per-module user config: best-effort; each module's value is forwarded as
    // its serialized JSON string so consumers can parse only the keys they own.
    let mut user_config = std::collections::HashMap::new();
    if let Ok(vr) = client.read_user_value(&user.uuid7, "user_config").await
        && vr.success
        && let Some(v) = vr.value
        && let Ok(serde_json::Value::Object(map)) =
            serde_json::from_str::<serde_json::Value>(&v.value)
    {
        for (module_key, value) in map {
            if let Ok(serialized) = serde_json::to_string(&value) {
                user_config.insert(module_key, serialized);
            }
        }
    }

    let mut css = std::collections::HashMap::new();
    if !name_color.is_empty() {
        css.insert("color".to_string(), name_color);
    }
    if !user.accent_color.is_empty() {
        css.insert("accent_color".to_string(), user.accent_color.clone());
    }
    // Presentation metadata web-chat reads. Keys must stay exactly these.
    if !user.head_background_color.is_empty() {
        css.insert(
            "head_background_color".to_string(),
            user.head_background_color.clone(),
        );
    }
    if !user.message_animation.is_empty() {
        css.insert(
            "message_animation".to_string(),
            user.message_animation.clone(),
        );
    }
    if !avatar_url.is_empty() {
        css.insert("avatar_url".to_string(), avatar_url.clone());
    }
    // The numeric rank is 0-1 (numbers are for logic). The display tier NAME
    // comes from the shared root `rank_chart.json`; platform roles are separate
    // permission badges and never replace the mineral rank tier.
    let rank_name = crate::rank_chart::tier_name(user.rank);
    css.insert("rank".to_string(), rank_name);
    // Expose the numeric 0-1 rank so displays/gates can compare numbers without
    // loading the chart (e.g. term-chat's `image_min_rank` numeric gate).
    css.insert("rank_value".to_string(), format!("{:.6}", user.rank));
    // Expose the raw score too, so displays can apply their own trust level.
    css.insert("score".to_string(), user.score.to_string());
    // Expose the lifetime total score so displays can show long-term standing.
    css.insert("total_score".to_string(), user.total_score.to_string());
    // Expose the rating counters so displays can show a demerit indicator.
    css.insert("demerits".to_string(), user.demerits.to_string());
    css.insert("merits".to_string(), user.merits.to_string());
    // Achievement/badge counts and the equipped badge shelf for displays.
    css.insert("achievement_count".to_string(), user.achievement_count.to_string());
    css.insert("badge_count".to_string(), user.badge_count.to_string());
    let badge_shelf = user
        .badge_shelf
        .iter()
        .map(|b| {
            serde_json::json!({
                "slot": b.slot,
                "unlock_id": b.unlock_id,
                "name": b.name,
            })
        })
        .collect::<Vec<_>>();
    css.insert(
        "badge_shelf".to_string(),
        serde_json::to_string(&badge_shelf).unwrap_or_else(|_| "[]".to_string()),
    );
    // Expose the stream streak + combined multiplier for this message's user.
    // `streak` is the consecutive-stream count; `multiplier` is the combined
    // streak x activity factor formatted with one decimal (e.g. "1.4").
    {
        let (streak, combined) = stream_tracker
            .lock()
            .unwrap()
            .multiplier(&user.uuid7, crate::stream_rewards::now_ms());
        css.insert("streak".to_string(), streak.to_string());
        css.insert("multiplier".to_string(), format!("{:.1}", combined));
    }
    // A donation carried on `raw_data` (parsed once at ingest, forwarded here on
    // every enrich) advertises its facts alongside score/rank: `is_donation`,
    // `donation_kind`, `donation_amount` (= display), `donation_currency`.
    let donation = crate::pipeline::DonationInfo::parse(&chat.raw_data);
    crate::pipeline::add_donation_css(&mut css, donation.as_ref());

    let mut bans = bans_from_flags(&user.uuid7, &user.flags);
    // Aggregate in any PER-MODULE ban this user is subject to. The engine drops
    // a message when `UserData.bans` carries an active entry, so a module ban
    // must surface here too: the module may have reported a handle/id that only
    // matches after enrichment (which replaces the adapter identity with the
    // canonical uuid7). A synthetic ban with no giver records the reason.
    if orchestrator.has_module_ban_for(&user.uuid7, &user.channels) {
        bans.push(cockatiel_protobuf::Ban {
            giver_uuid7: String::new(),
            recipient_uuid7: user.uuid7.clone(),
            unbanned: false,
            reason: "banned by a module".to_string(),
            raw_message: String::new(),
            appeals: Vec::new(),
        });
    }
    // Canonical user-DB bans (mod_ban / !ban) are enforced by the engine's
    // in-memory cache; also surface them in UserData.bans so downstream modules
    // (notably the block module's appeal flow) see an active ban.
    if bans.is_empty() && orchestrator.is_identifier_banned("", &user.uuid7) {
        bans.push(cockatiel_protobuf::Ban {
            giver_uuid7: String::new(),
            recipient_uuid7: user.uuid7.clone(),
            unbanned: false,
            reason: "banned".to_string(),
            raw_message: String::new(),
            appeals: Vec::new(),
        });
    }
    // Older Picarto records were created before the display name was passed
    // separately, so their stored username can literally be the account id
    // (`user_uuid7`). Keep the stable id as the anchor but display the
    // adapter-provided human name in that case.
    let display_username = match adapter_username {
        Some(name) if user.username.trim().is_empty() || user.username == uid => name,
        _ => user.username,
    };
    chat.user_uuid7 = user.uuid7.clone();
    chat.user_data = Some(cockatiel_protobuf::UserData {
        uuid: user.uuid7,
        username: display_username,
        is_sponsor: user.is_sponsor,
        is_moderator: user.is_moderator,
        is_admin: user.is_admin,
        is_owner: user.is_owner,
        bans,
        merits: Vec::new(),
        styling: Some(cockatiel_protobuf::UserStylingTemplate {
            css_properties: css,
        }),
        platform_ids: std::collections::HashMap::new(),
        avatar_url,
        user_config,
    });
    true
}

/// Manifest permissions the engine keys privileged core behaviour off.
pub(crate) const PERM_SURFACE_CONTROL: &str = "surface:control";
pub(crate) const PERM_SURFACE_CONTROL_CHILD: &str = "surface:control-child";
pub(crate) const PERM_SURFACE_TEST_RUNNER: &str = "surface:test-runner";
pub(crate) const PERM_CREDENTIALS_READ_OTHERS: &str = "credentials:read-others";

/// Compatibility permissions for the built-in core components whose manifests
/// are NOT part of launchable module discovery (`kind` is `tui`/`test-runner`,
/// which discovery deliberately skips). Their manifests still declare these
/// permissions; this bridge lets the runtime identity resolve them until core
/// components are indexed by the registry too.
pub(crate) fn builtin_core_permissions(name: &str) -> &'static [&'static str] {
    match name {
        "cockatiel-tui" => &[PERM_SURFACE_CONTROL],
        "cockatiel-tui-child" => &[PERM_SURFACE_CONTROL_CHILD],
        "cockatiel-test-runner" => &[PERM_SURFACE_TEST_RUNNER, "test:archive"],
        _ => &[],
    }
}

/// The permissions that apply to a connected module: its discovered manifest's
/// declared permissions, or — for an unindexed built-in core component — the
/// compatibility fallback above. Ordinary modules get exactly what they
/// declared (including an empty list, which grants nothing).
pub(crate) fn effective_permissions(registry: &ModuleRegistry, name: &str) -> Vec<String> {
    let declared = registry.permissions(name);
    if !declared.is_empty() {
        return declared.to_vec();
    }
    builtin_core_permissions(name)
        .iter()
        .map(|permission| (*permission).to_string())
        .collect()
}

pub(crate) fn has_permission(permissions: &[String], permission: &str) -> bool {
    permissions
        .iter()
        .any(|declared| declared == permission)
}

/// The TUI (or a detached TUI sub-window) is the operator's control surface.
pub(crate) fn is_control_surface(permissions: &[String]) -> bool {
    has_permission(permissions, PERM_SURFACE_CONTROL)
        || has_permission(permissions, PERM_SURFACE_CONTROL_CHILD)
}

pub(crate) fn is_test_runner(permissions: &[String]) -> bool {
    has_permission(permissions, PERM_SURFACE_TEST_RUNNER)
}

/// The control surface is always trusted — otherwise it would block its own
/// connection waiting on a prompt it is supposed to show. The compliance test
/// runner is also trusted so it can run without an interactive prompt.
fn is_always_trusted(permissions: &[String]) -> bool {
    is_control_surface(permissions) || is_test_runner(permissions)
    // NOTE: cockatiel-audit-viewer is intentionally NOT always-trusted. It
    // connects via the client SDK, which performs a first-contact handshake
    // with a fresh instance uuid on every connect — and the control-surface
    // auto-approve now requires the pinned uuid. As a read-only viewer it
    // doesn't need that status: it auto-approves by name like any registered
    // module (modules.json auto_auth), so it reconnects without a prompt.
}

/// Whether a module should receive the per-second `EngineTick`. The tick is a
/// UI concern: it reaches the operator's control surfaces (TUI, detached TUI
/// child, web-control) plus any module declaring control-surface permission or
/// `capabilities: control`. The named surfaces are matched explicitly so a
/// web-control that discovery has not indexed is never missed.
pub(crate) fn is_engine_tick_target(registry: &ModuleRegistry, name: &str) -> bool {
    if matches!(name, "cockatiel-tui" | "cockatiel-tui-child" | "web-control") {
        return true;
    }
    let declared_control = registry.get(name).is_some_and(|discovered| {
        discovered.manifest.kind == "tui"
            || discovered.manifest.capabilities.eq_ignore_ascii_case("control")
    });
    if declared_control {
        return true;
    }
    is_control_surface(&effective_permissions(registry, name))
}

/// Build the `EngineTick` for connected control surfaces from a snapshot of
/// auth sessions. Pure so it can be unit-tested. Sessions that were never
/// authenticated, carry no token, or have already shut down are skipped — they
/// are not live peers and must not appear as "last contact". Duplicate module
/// names collapse to the most recent activity, and the result is sorted by name
/// for a stable payload.
pub(crate) fn build_engine_tick(now_ms: i64, sessions: &[AuthSession]) -> EngineTick {
    let mut by_name: HashMap<&str, i64> = HashMap::new();
    for session in sessions {
        if !session.authenticated
            || session.auth_token.is_empty()
            || session.shutdown_at.is_some()
        {
            continue;
        }
        let last = by_name
            .entry(session.module_name.as_str())
            .or_insert(session.last_activity_ms);
        if session.last_activity_ms > *last {
            *last = session.last_activity_ms;
        }
    }
    let mut modules: Vec<ModuleLastSeen> = by_name
        .into_iter()
        .map(|(module_name, last_seen_ms)| ModuleLastSeen {
            module_name: module_name.to_string(),
            last_seen_ms,
        })
        .collect();
    modules.sort_by(|a, b| a.module_name.cmp(&b.module_name));
    EngineTick { now_ms, modules }
}

/// True when a socket address is on the loopback interface (127.0.0.1/::1).
fn is_loopback_addr(addr: &std::net::SocketAddr) -> bool {
    addr.ip().is_loopback()
}

/// Startup remediation: tighten the engine's own secret files (`.env`,
/// `config.json`, `modules.json`, the TLS key) to owner-only 0o600. Best-effort
/// — a file that can't be chmodded (or doesn't exist yet) is logged, never fatal.
///
/// Run on the blocking pool: it touches a `std::sync::Mutex` (config_state) and
/// does file chmods — doing that inline on an async worker can deadlock against
/// a background task holding config_state (blocking std-Mutex locks on a tokio
/// worker must never wait on another task on the same worker).
fn remediate_secret_file_permissions(
    config_state: &Arc<Mutex<ConfigState>>,
    ui_state: &Arc<Mutex<EngineState>>,
) {
    let targets = {
        let state = config_state.lock().unwrap();
        let dir = state
            .path
            .parent()
            .unwrap_or(&PathBuf::from("."))
            .to_path_buf();
        // Capture every target path under ONE brief lock; never hold the lock
        // across the file operations below.
        [
            config::env_path(&dir),
            state.path.clone(),
            dir.join("modules.json"),
            tls::key_path(),
        ]
    };
    for path in targets {
        if !path.exists() {
            continue;
        }
        if let Err(e) = config::chmod_owner_only(&path) {
            log_event_broadcast(
                ui_state,
                format!(
                    "WARN: could not tighten permissions on {}: {}",
                    path.display(),
                    e
                ),
            );
        }
    }
}

/// Owner-perm override for privileged userdb mutations (set_roles, delete_user).
/// A TUI control-surface connection from loopback (the operator's own machine)
/// acts with owner perms regardless of any supplied actor; any other
/// connection must supply a valid actor (the remote TUI-login flow is a
/// separate, deferred task). The actor name-trust and control-surface gating
/// are unchanged.
pub(crate) fn userdb_actor_perm(peer_loopback: bool, actor_role: &str) -> String {
    if peer_loopback {
        "owner".to_string()
    } else {
        actor_role.to_string()
    }
}

/// Who may read OTHER modules' credential values from `module_list`.
/// The control surface (operator) and any module declaring
/// `credentials:read-others` (term-chat, which legitimately reads adapter
/// client ids/secrets to drive its OAuth login flows) may see them; every other
/// module gets the structural list with `credential_values` redacted, so one
/// module cannot dump another module's secrets.
pub(crate) fn may_read_other_credentials(permissions: &[String]) -> bool {
    is_control_surface(permissions)
        || has_permission(permissions, PERM_CREDENTIALS_READ_OTHERS)
}

/// Who may write platform-verified identity/roles through `chat_verify_identity`.
pub(crate) fn may_write_identity(permissions: &[String]) -> bool {
    has_permission(permissions, "identity:write")
}

/// Who may toggle only the sponsor flag through `chat_set_sponsor` (platform
/// boost/subscription state). Narrower than `identity:write`: it cannot grant
/// mod/admin/owner roles.
pub(crate) fn may_write_sponsor(permissions: &[String]) -> bool {
    has_permission(permissions, "sponsor:write")
}

/// Who may relay a signed event broadcast. The control surface keeps its relay
/// power; otherwise the caller must declare the broadcast's own permission.
pub(crate) fn may_broadcast(permissions: &[String], permission: &str) -> bool {
    is_control_surface(permissions) || has_permission(permissions, permission)
}

/// Link to the setup/docs page a module declares in its manifest. No
/// declaration means no link — the engine no longer guesses by module name.
fn prompt_link_for(registry: &ModuleRegistry, module_name: &str) -> String {
    registry.setup_url(module_name).to_string()
}

/// Build the container that forwards a module-originated `Prompt` to other
/// connected modules (the TUI). Forwarding must carry the prompt VERBATIM —
/// in particular `link` and `instructions`, which the TUI renders for OAuth /
/// setup flows. Only the envelope fields are taken from the origin container.
fn forwarded_prompt_container(
    source: &ContainerForEngine,
    prompt: Prompt,
) -> ContainerForModule {
    ContainerForModule {
        version: 3,
        auth_token: source.auth_token.clone(),
        module_instance_uuid7: source.module_instance_uuid7.clone(),
        payload: Some(ModulePayload::Prompt(prompt)),
    }
}

/// 0.0–1.0 severity for a timeline log kind. Only events at or above the
/// configured `log_min_severity` are persisted to the timeline; every event
/// still reaches the TUI and the log file.
fn log_severity(kind: &str) -> f32 {
    match kind {
        "module_connect" | "module_disconnect" => 0.1,
        "module_log" => 0.2,
        "module_reject" | "module_unresponsive" => 0.6,
        "module_error" => 0.8,
        _ => 0.5,
    }
}

/// Whether a error message names database-file corruption (as opposed to a
/// transient/query error). A corrupt timeline btree aborts full scans, which
/// pins the noise-cull; turso cannot repair it, so the operator must run the
/// offline repair. Detecting it lets the log say so instead of echoing a raw
/// `IdxDelete` forever.
fn is_corruption_error(message: &str) -> bool {
    message.contains("Corrupt database")
        || message.contains("IdxDelete")
        || message.contains("malformed")
}

/// Persist an engine/module lifecycle or log event into the timeline database
/// as an archival (already-complete) entry, so it is queryable without being
/// touched by the message pipeline.
async fn log_to_timeline(db: &DatabaseManager, kind: &str, source: &str, message: &str) {
    let severity = log_severity(kind);
    if severity < db.log_min_severity() {
        return; // below the persistence threshold; the TUI/log file already have it
    }
    let flags =
        serde_json::json!({ "source": source, "kind": kind, "severity": severity }).to_string();
    // Module lifecycle events are NOT platform sends — label them distinctly so
    // the `command` column stays meaningful (send_to_platforms vs lifecycle).
    if let Err(e) = db
        .insert_archival_event("engine", "module_lifecycle", message, &flags)
        .await
    {
        eprintln!("[Timeline] failed to record {}: {}", kind, e);
    }
}

/// Broadcast a Prompt to all connected modules (UIs, e.g. the TUI / term-chat)
/// and wait for the first response. First responder wins.
async fn broadcast_prompt_and_wait(
    prompt: Prompt,
    module_senders: &Arc<
        tokio::sync::Mutex<HashMap<String, tokio::sync::mpsc::Sender<ContainerForModule>>>,
    >,
    prompt_routes: &SharedPromptRoutes,
    ui_state: &Arc<Mutex<EngineState>>,
    log_label: &str,
) -> PromptOutcome {
    let prompt_id = prompt.prompt_id_uuid7.clone();
    let timeout = if prompt.timeout > 0 {
        prompt.timeout
    } else {
        30
    };

    let senders: Vec<tokio::sync::mpsc::Sender<ContainerForModule>> = {
        let senders = module_senders.lock().await;
        senders.values().cloned().collect()
    };
    if senders.is_empty() {
        return PromptOutcome::NoUi;
    }

    let (tx, rx) = oneshot::channel();
    prompt_routes
        .lock()
        .unwrap()
        .insert(prompt_id.clone(), PromptSink::Engine(tx));

    let container = ContainerForModule {
        version: 3,
        auth_token: String::new(),
        module_instance_uuid7: String::new(),
        payload: Some(ModulePayload::Prompt(prompt)),
    };
    for sender in senders {
        // A prompt must be surfaced reliably, so give a briefly-full queue a
        // moment to drain rather than dropping the prompt at the first instant
        // of back-pressure. Still bounded: one wedged module must never wedge
        // the broadcast for every other UI.
        if sender.try_send(container.clone()).is_err() {
            let _ =
                tokio::time::timeout(Duration::from_millis(500), sender.send(container.clone()))
                    .await;
        }
    }

    log_event(ui_state, log_label.to_string());

    let result = tokio::time::timeout(Duration::from_secs(timeout as u64), rx).await;
    prompt_routes.lock().unwrap().remove(&prompt_id);
    match result {
        Ok(Ok(decision)) => PromptOutcome::Decided(decision),
        // Channel dropped (UI gone) or timed out.
        Ok(Err(_)) | Err(_) => PromptOutcome::TimedOut,
    }
}

/// What happened when the engine asked a UI to approve a module connection.
/// `TimedOut` is deliberately distinct from `Denied` so the rejection can be
/// reported accurately, but both still REJECT the module (safety is unchanged).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ApprovalDecision {
    Approved,
    Denied,
    TimedOut,
    NoUi,
}

/// The (broadcast line, timeline reason) for a rejected module connection.
/// A timeout is still a rejection, but it must not be reported as the operator
/// denying the module.
fn approval_rejection_report(module_name: &str, timed_out: bool) -> (String, &'static str) {
    if timed_out {
        (
            format!(
                "Rejected: approval for module '{}' timed out (no response)",
                module_name
            ),
            "approval timed out",
        )
    } else {
        (
            format!("Rejected: user denied module '{}'", module_name),
            "user denied",
        )
    }
}

/// Ask the user (via a Prompt broadcast to connected modules, e.g. the TUI)
/// whether to allow a new module to connect. `NoUi` means no module was
/// connected to ask, so the caller can fall back to an interactive terminal
/// prompt.
async fn prompt_user_to_allow(
    module_name: &str,
    uuid7: &str,
    position: &str,
    priority: u32,
    module_senders: &Arc<
        tokio::sync::Mutex<HashMap<String, tokio::sync::mpsc::Sender<ContainerForModule>>>,
    >,
    prompt_routes: &SharedPromptRoutes,
    ui_state: &Arc<Mutex<EngineState>>,
    discovered_registry: &Arc<Mutex<ModuleRegistry>>,
) -> ApprovalDecision {
    // Context for the prompt: the module's own description (from its manifest)
    // when available, plus a link to where the user can configure / learn more.
    let (description, link) = {
        let registry = discovered_registry.lock().unwrap();
        let description = registry
            .get(module_name)
            .map(|m| m.manifest.description.clone())
            .filter(|d| !d.is_empty());
        (description, prompt_link_for(&registry, module_name))
    };

    let mut details = format!(
        "Module '{}' [{}] wants to connect on position '{}' (priority {}).",
        module_name, uuid7, position, priority
    );
    if let Some(desc) = description {
        details.push_str(&format!("\n\nWhat it is: {}", desc));
    }

    let instructions = format!(
        "This is the first time '{}' has connected, or its access was reset.\nAllow it only if you recognize it and want it talking to the engine.\nOnce approved it will reconnect automatically in the future.",
        module_name
    );

    let prompt = Prompt {
        prompt_id_uuid7: Uuid::now_v7().to_string(),
        prompt: "Allow this module to connect?".to_string(),
        details,
        yes_dialog: "Allow".to_string(),
        no_dialog: "Deny".to_string(),
        timeout: 30,
        origin: module_name.to_string(),
        origin_uuid7: uuid7.to_string(),
        instructions,
        link,
        input_label: String::new(),
        prompt_type: PromptType::Boolean as i32,
        fields: Vec::new(),
    };

    match broadcast_prompt_and_wait(
        prompt,
        module_senders,
        prompt_routes,
        ui_state,
        &format!("Prompting user to allow module '{}'", module_name),
    )
    .await
    {
        PromptOutcome::Decided(true) => ApprovalDecision::Approved,
        PromptOutcome::Decided(false) => ApprovalDecision::Denied,
        PromptOutcome::TimedOut => ApprovalDecision::TimedOut,
        PromptOutcome::NoUi => ApprovalDecision::NoUi,
    }
}

/// Hold a message for audit and ask the user (via a Prompt to connected UIs)
/// to approve (resubmit as a normal message) or reject it. First response wins.
/// If no UI answers, the message stays held.
/// Human-readable broadcast line for a rejected message (shown in UIs/log).
fn compose_rejection_broadcast(
    origin: &str,
    uuid: &str,
    reason: &str,
    raw: &str,
    processed: &str,
) -> String {
    format!(
        "[{}] rejected {}: {} (\"{}\" -> \"{}\")",
        origin, uuid, reason, raw, processed
    )
}

/// Searchable timeline record for a rejected message (persisted to the DB).
fn compose_rejection_record(origin: &str, reason: &str, raw: &str, processed: &str) -> String {
    format!(
        "[rejected by {}] {} : \"{}\" -> \"{}\"",
        origin, reason, raw, processed
    )
}

/// A module reported it rejected a message. Surface it clearly (structured
/// broadcast, no buried log strings) and persist a searchable timeline record.
/// The message itself still flows as the module chose — this is an audit
/// record, not a pipeline stop.
async fn handle_chat_message_rejected(
    db: &DatabaseManager,
    ui_state: &Arc<Mutex<EngineState>>,
    rej: &cockatiel_protobuf::ChatMessageRejected,
) {
    let origin = &rej.origin;
    let reason = &rej.reason;
    let raw = &rej
        .message
        .as_ref()
        .map(|m| m.raw_message.clone())
        .unwrap_or_default();
    let processed = rej.processed_message.as_deref().unwrap_or("");
    log_event_broadcast(
        ui_state,
        compose_rejection_broadcast(origin, &rej.message_uuid7, reason, raw, processed),
    );
    let platform = rej
        .message
        .as_ref()
        .map(|m| m.platform.clone())
        .unwrap_or_default();
    let record = compose_rejection_record(origin, reason, raw, processed);
    if let Err(e) = db
        .insert_archival_event(&platform, "chat_rejected", &record, raw)
        .await
    {
        log_event(
            ui_state,
            format!("[chat_rejected] failed to persist record: {}", e),
        );
    }
}

/// Detached continuation of an audit flag: the timeline row was ALREADY marked
/// `audit` synchronously by the caller (so the hold lands before the flagging
/// module's ack can be processed); this only drives the operator prompt and the
/// eventual release.
async fn handle_audit_flag(
    db: &DatabaseManager,
    user_db_client: &SharedUserDbClient,
    flag: &cockatiel_protobuf::AuditFlag,
    module_senders: &Arc<
        tokio::sync::Mutex<HashMap<String, tokio::sync::mpsc::Sender<ContainerForModule>>>,
    >,
    discovered_registry: &Arc<Mutex<ModuleRegistry>>,
    prompt_routes: &SharedPromptRoutes,
    ui_state: &Arc<Mutex<EngineState>>,
) {
    let uuid_bytes = flag.message_uuid7.as_bytes().to_vec();

    let entry = db.get_audit_entry(&uuid_bytes).await.ok().flatten();
    let details = match &entry {
        Some(e) => format!(
            "[{}] {}: \"{}\"\n\nReason: {}",
            e.get("platform").and_then(|v| v.as_str()).unwrap_or("?"),
            e.get("user_uuid7").and_then(|v| v.as_str()).unwrap_or("?"),
            e.get("raw_message").and_then(|v| v.as_str()).unwrap_or(""),
            e.get("reason")
                .and_then(|v| v.as_str())
                .unwrap_or("flagged"),
        ),
        None => format!(
            "Message [{}] held for audit (reason: {})",
            flag.message_uuid7, flag.reason
        ),
    };

    let prompt = Prompt {
        prompt_id_uuid7: Uuid::now_v7().to_string(),
        prompt: "Audit message".to_string(),
        details,
        yes_dialog: "Approve".to_string(),
        no_dialog: "Reject".to_string(),
        timeout: 120,
        origin: if flag.origin.is_empty() {
            "engine".to_string()
        } else {
            flag.origin.clone()
        },
        origin_uuid7: String::new(),
        instructions: String::new(),
        link: format!("http://localhost:3000/message/{}", flag.message_uuid7),
        input_label: String::new(),
        prompt_type: PromptType::Boolean as i32,
        fields: Vec::new(),
    };

    let outcome = broadcast_prompt_and_wait(
        prompt,
        module_senders,
        prompt_routes,
        ui_state,
        &format!("[audit] prompt for message {}", flag.message_uuid7),
    )
    .await;

    match outcome {
        PromptOutcome::Decided(true) => {
            crate::queries::resolve_block_appeal(
                db,
                user_db_client,
                module_senders,
                discovered_registry,
                ui_state,
                &flag.message_uuid7,
                &flag.reason,
                true,
            )
            .await;
            if db.release_audit(&uuid_bytes, true).await.is_ok() {
                log_event(
                    ui_state,
                    format!("[audit] approved + released: {}", flag.message_uuid7),
                );
            }
        }
        PromptOutcome::Decided(false) => {
            crate::queries::resolve_block_appeal(
                db,
                user_db_client,
                module_senders,
                discovered_registry,
                ui_state,
                &flag.message_uuid7,
                &flag.reason,
                false,
            )
            .await;
            if db.release_audit(&uuid_bytes, false).await.is_ok() {
                log_event(
                    ui_state,
                    format!("[audit] rejected: {}", flag.message_uuid7),
                );
            }
        }
        _ => {
            log_event(
                ui_state,
                format!("[audit] held (no UI response): {}", flag.message_uuid7),
            );
        }
    }
}

pub async fn broadcast_stage(
    modules: &Arc<Mutex<HashMap<String, ModuleInfo>>>,
    position: &str,
    container: &ContainerForModule,
    config_state: &Arc<Mutex<ConfigState>>,
) {
    let config = get_config(config_state);
    let mut entries = match position {
        "input" | "connections" => config.inputs.clone(),
        "preprocess" => config.preprocess_modules.clone(),
        "inprocess" => config.inprocess_modules.clone(),
        "postprocess" => config.postprocess_modules.clone(),
        _ => Vec::new(),
    };
    entries.sort_by_key(|entry| entry.priority);

    for entry in entries {
        let matching_senders: Vec<tokio::sync::mpsc::Sender<ContainerForModule>> = {
            let mods = modules.lock().unwrap();
            mods.values()
                .filter(|m| m.name == entry.name)
                .filter_map(|m| m.sender.clone())
                .collect()
        };
        for sender in matching_senders {
            let _ = sender.try_send(container.clone());
        }
    }
}

/// Resolves when the OS asks the engine to stop (SIGTERM/SIGINT on unix,
/// Ctrl+C elsewhere) so the accept loop can run the same graceful module
/// cleanup as `engine_shutdown`.
async fn wait_for_os_shutdown() {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{signal, SignalKind};
        let Ok(mut term) = signal(SignalKind::terminate()) else {
            return;
        };
        let Ok(mut int) = signal(SignalKind::interrupt()) else {
            return;
        };
        tokio::select! {
            _ = term.recv() => {}
            _ = int.recv() => {}
        }
    }
    #[cfg(not(unix))]
    {
        let _ = tokio::signal::ctrl_c().await;
    }
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    if engine_supervisor::should_supervise() {
        return engine_supervisor::run().await;
    }

    println!(
        r#"
                         X
        XXXXXXXXX      XXX
      XXXXXXXXXXXXXXXXXXX 
     XX    XXXXXXXXXXXXX  
  XXXX      XXXXXXXXXXXXXX
 XXXXXX    XXXXXXXXX XX   
   XXXXXXXXXXXXXXXXX      
     XXXXXXXXXXXXXXX      
     XXX XXXXXXX XXX      
     XX   XXXX    XX      
 
cockatiel
   -by vulbyte
"#
    );

    let ui_state = Arc::new(Mutex::new(EngineState::new()));
    let modules: Arc<Mutex<HashMap<String, ModuleInfo>>> = Arc::new(Mutex::new(HashMap::new()));

    let mut search_paths = module_search_paths();
    log_event_broadcast(
        &ui_state,
        format!("Searching for modules in {} paths...", search_paths.len()),
    );

    let (discovered_registry_inner, discovery_errors) = scan_modules(&search_paths);
    for error in discovery_errors {
        log_event_broadcast(&ui_state, format!("Module discovery: {}", error));
    }

    log_event_broadcast(
        &ui_state,
        format!("Discovered {} module(s)", discovered_registry_inner.len()),
    );
    for (name, m) in discovered_registry_inner.iter() {
        let auto = if m.manifest.autostart {
            " [autostart]"
        } else {
            ""
        };
        let term = if m.manifest.terminal {
            " [terminal]"
        } else {
            ""
        };
        log_event_broadcast(&ui_state, format!("  - {}{}{}", name, auto, term));
    }

    let (config_string, config_path) = verify_config().await?;
    let config: Config = serde_json::from_str(&config_string)?;
    let config_meta = fs::metadata(&config_path)?;
    let config_size = config_meta.len() as u32;
    let config_modified = config_meta.modified().ok();
    let config_state = Arc::new(Mutex::new(ConfigState {
        path: config_path,
        last_size: config_size,
        last_modified: config_modified,
        config: config.clone(),
        pin: 0,
        jwt_secret: String::new(),
    }));

    // A fresh boot re-discovers every module on disk: drop any transient
    // "deleted module" suppression a previous run left behind, so nothing stays
    // hidden across an engine restart.
    let _ = removed_modules::clear_all(&removed_modules::removed_modules_path(&config_state));

    // Secrets (PIN + JWT secret) come from `.env` (migrated out of a legacy
    // config.json that still carried them); config.json holds settings only.
    let jwt_secret = config::ensure_secrets(&config_state);
    // Backfill any newly-added settings keys into config.json (they already
    // resolved to code defaults in memory via #[serde(default)] — this makes
    // them explicit and editable on disk).
    config::backfill_config_defaults(&config_state);

    // Donation scoring: load the currency/PPP table and refresh FX in the
    // background (immediately, then daily by default). A relative path is
    // resolved next to config.json, never against whatever cwd the engine
    // happened to be started from.
    {
        let currency_path = {
            let state = config_state.lock().unwrap();
            let configured = PathBuf::from(&config.currency_rates_path);
            if configured.is_absolute() {
                configured
            } else {
                state
                    .path
                    .parent()
                    .unwrap_or_else(|| Path::new("."))
                    .join(configured)
            }
        };
        currency::init(&currency_path, &config.donation_score_basis);
        currency::spawn_refresh_task(
            currency_path.to_string_lossy().to_string(),
            config.currency_rates_url.clone(),
            config.currency_rates_refresh_secs,
            config.donation_score_basis.clone(),
        );
    }

    let auth_store = AuthStore::new(jwt_secret);
    let module_registry = ModuleRegistryPersistence::load(&config_state);

    // Engine-managed remote aliases live next to config.json; include that root
    // in hot-discovery rescans so their synthetic manifests survive pruning.
    let remote_config_dir = config_state
        .lock()
        .unwrap()
        .path
        .parent()
        .unwrap_or(Path::new("."))
        .to_path_buf();
    // Dev runs reset node/alias state (dev-* files) unless COCKATIEL_NOCLEAR.
    config::reset_dev_runtime_state(&remote_config_dir);
    let remote_modules_root = remote_modules::modules_root(&remote_config_dir);
    if !search_paths.iter().any(|p| p == &remote_modules_root) {
        search_paths.push(remote_modules_root);
    }

    // Auto-configure discovered modules: register them in modules.json, wire
    // them into the pipeline ordering, and give each a connection config.json
    // pointing at this engine (only filling missing keys — existing configs and
    // operator choices always win). This makes a fresh clone's ./modules/
    // self-sufficient without the TUI having to register/start each module.
    {
        let auto_log = auto_config::run(&config_state, &discovered_registry_inner);
        for line in &auto_log {
            log_event_broadcast(&ui_state, line.clone());
        }
    }

    let discovered_registry = Arc::new(Mutex::new(discovered_registry_inner));
    let restored_remote = remote_modules::restore_on_startup(
        &remote_config_dir,
        &config_state,
        &discovered_registry,
        &module_registry,
    );
    for alias in &restored_remote {
        log_event_broadcast(&ui_state, format!("Restored remote module alias: {alias}"));
    }

    // Reap orphaned module children from a previous run before the reconcile
    // loop/autostart can launch a fresh copy: a stale web-chat/web-control can
    // still hold its fixed local ports (9735/9740, 9737/9738). Conservative:
    // only processes clearly identified as our modules are killed; an unknown
    // port holder is logged and left alone.
    {
        let modules: Vec<(String, PathBuf)> = discovered_registry
            .lock()
            .unwrap()
            .iter()
            .map(|(name, m)| (name.clone(), m.directory.clone()))
            .collect();
        let known = stale_processes::known_modules_from(&modules);
        let data_root = module_paths::data_root();
        let engine_port = config_state.lock().unwrap().config.port;
        let mut log = |line: String| log_event_broadcast(&ui_state, line);
        let _ = stale_processes::reap_stale_modules(&data_root, &known, engine_port, &mut log);
    }

    // Database
    let db_config = DatabaseConfig {
        local_path: PathBuf::from(&config.timeline_database_location),
        // Apply the same legacy→home migration rule the config backfill wrote
        // to disk, so the FIRST boot after the upgrade already backs up to the
        // home directory (not just the next one).
        remote_url: Some(config::effective_timeline_backup_location(
            &config.timeline_database_backup_location,
        )),
        sync_interval_secs: config.timeline_backup_interval_secs,
        local_target_mb: config.timeline_database_target_mb,
        local_max_mb: config.timeline_database_max_mb,
        archive_path: Some(PathBuf::from(&config.timeline_archive_location)),
        archive_interval_hours: config.timeline_archive_interval_hours,
        log_min_severity: config.log_min_severity,
        integrity_check_on_open: config.timeline_integrity_check_on_open,
        integrity_check_on_backup: config.timeline_integrity_check_on_backup,
        integrity_check_min_mb: config.timeline_integrity_check_min_mb,
    };
    let db = DatabaseManager::new(db_config);
    // A missing/unusable timeline DB no longer kills the engine. It starts
    // BLOCKED: it accepts connections and serves `db_status` (which reads only
    // config, never the connection), dispatches nothing, and a retry task below
    // opens the DB and unblocks the moment the path becomes usable.
    let mut startup_block: Option<crate::pipeline::BlockedReason> = None;
    match crate::database::timeline_db_path_problem(&config.timeline_database_location) {
        Some(reason) => {
            log_event_broadcast(
                &ui_state,
                format!("Timeline DB unavailable: {} — engine BLOCKED", reason),
            );
            startup_block = Some(crate::pipeline::BlockedReason::TimelineDb);
        }
        None => match db.initialize().await {
            Ok(()) => {}
            Err(e) => {
                log_event_broadcast(
                    &ui_state,
                    format!("Timeline DB init failed: {} — engine BLOCKED", e),
                );
                startup_block = Some(crate::pipeline::BlockedReason::TimelineDb);
            }
        },
    }

    // User database client (remote-only service, engine-internal). The token is
    // a real secret — never fall back to a known constant. The TUI supervisor
    // generates one and passes it when it launches the engine.
    let user_db_host = env::var("USER_DB_HOST").unwrap_or_else(|_| "127.0.0.1".to_string());
    let user_db_port: u16 = env::var("USER_DB_PORT")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(9736);
    let user_db_token = env::var("USER_DB_TOKEN")
        .ok()
        .filter(|t| !t.trim().is_empty())
        .ok_or_else(|| {
            std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "USER_DB_TOKEN is required: set it in the environment or run the \
                 engine through the TUI supervisor (which generates and passes it). \
                 Refusing to start with a default token.",
            )
        })?;
    let user_db_client: SharedUserDbClient = Arc::new(UserDbClient::new(
        &user_db_host,
        user_db_port,
        &user_db_token,
    ));
    log_event_broadcast(
        &ui_state,
        format!(
            "UserDB client configured for {}:{}",
            user_db_host, user_db_port
        ),
    );

    // Pipeline
    let module_senders: Arc<
        tokio::sync::Mutex<HashMap<String, tokio::sync::mpsc::Sender<ContainerForModule>>>,
    > = Arc::new(tokio::sync::Mutex::new(HashMap::new()));

    // Command registry: which modules subscribe to which chat commands
    // (populated by `commands_payload` registrations). Shared with the
    // pipeline for targeted command routing.
    let cmd_registry: Arc<Mutex<CommandRegistry>> =
        Arc::new(Mutex::new(CommandRegistry::default()));

    // Persisted module -> `!` command aliases, used only for restart target
    // resolution when a crashed module's live registration is gone.
    let command_aliases = CommandAliases::load(&config_state);

    // Per-session kill switch: the probe task signals a hung module's
    // connection task to close, so the normal disconnect cleanup runs.
    let kill_map: Arc<tokio::sync::Mutex<HashMap<String, tokio::sync::watch::Sender<bool>>>> =
        Arc::new(tokio::sync::Mutex::new(HashMap::new()));

    // Liveness probing: opportunistically AuthVerify modules during dead air.
    {
        let auth_store = auth_store.clone();
        let module_senders = Arc::clone(&module_senders);
        let discovered_registry = Arc::clone(&discovered_registry);
        let db = db.clone();
        let ui_state = Arc::clone(&ui_state);
        let kill_map = Arc::clone(&kill_map);
        let default_interval = config.module_probe_interval_secs;
        let default_response = config.module_probe_response_secs;
        tokio::spawn(async move {
            loop {
                tokio::time::sleep(std::time::Duration::from_secs(2)).await;
                let now_ms = std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .unwrap_or_default()
                    .as_millis() as i64;

                // Garbage-collect sessions that were disconnected but whose
                // cleanup never finished (wedged connection task) — they would
                // otherwise linger forever and make dead modules look live.
                auth_store.sweep_shutdown_sessions(now_ms, 60_000);

                for session in auth_store.values() {
                    if session.unresponsive {
                        continue;
                    }
                    // Per-module override (manifest) falls back to config.
                    let (interval, response) = {
                        let reg = discovered_registry.lock().unwrap();
                        match reg.get(&session.module_name) {
                            Some(d) => {
                                let i = if d.manifest.unresponsive_timeout_secs > 0 {
                                    d.manifest.unresponsive_timeout_secs
                                } else {
                                    default_interval
                                };
                                let r = if d.manifest.probe_response_secs > 0 {
                                    d.manifest.probe_response_secs
                                } else {
                                    default_response
                                };
                                (i, r)
                            }
                            None => (default_interval, default_response),
                        }
                    };

                    // A pending probe whose window expired → unresponsive.
                    if session.probe_deadline_ms > 0 && now_ms >= session.probe_deadline_ms {
                        log_event_broadcast(
                            &ui_state,
                            format!(
                                "Module unresponsive: {} [{}] (no reply within {}s)",
                                session.module_name, session.instance_uuid7, response
                            ),
                        );
                        log_to_timeline(
                            &db,
                            "module_unresponsive",
                            &session.module_name,
                            &format!("no response to AuthVerify within {}s", response),
                        )
                        .await;
                        auth_store.mark_unresponsive(&session.instance_uuid7);
                        if let Some(kill) =
                            kill_map.lock().await.get(&session.instance_uuid7).cloned()
                        {
                            let _ = kill.send(true);
                        }
                        continue;
                    }

                    // Dead air ≥ interval AND ≥ interval since the last probe →
                    // ask the module to prove it's alive with its auth token.
                    let interval_ms = (interval * 1000) as i64;
                    if now_ms - session.last_activity_ms >= interval_ms
                        && now_ms - session.last_probe_at_ms >= interval_ms
                    {
                        let deadline = now_ms + (response * 1000) as i64;
                        auth_store.mark_probed(&session.instance_uuid7, now_ms, deadline);
                        // Also use this probe to refresh RTT (same AuthVerify
                        // response path), without changing liveness semantics.
                        auth_store.mark_ping_sent(&session.instance_uuid7, now_ms);
                        let probe = ContainerForModule {
                            version: 3,
                            auth_token: String::new(),
                            module_instance_uuid7: String::new(),
                            payload: Some(ModulePayload::AuthVerify(
                                cockatiel_protobuf::AuthVerify {
                                    cur_auth: String::new(),
                                },
                            )),
                        };
                        let outcome = crate::pipeline::send_to_module(
                            &module_senders,
                            &session.module_name,
                            probe,
                            "probe",
                        )
                        .await;
                        if outcome != crate::pipeline::SendOutcome::Sent {
                            auth_store.clear_ping_sent(&session.instance_uuid7, now_ms);
                        }
                    }
                }
            }
        });
    }

    // Periodic latency pings: a lightweight AuthVerify round-trip every
    // `module_ping_interval_secs` for connected authenticated sessions, feeding
    // `module_list`'s `ping_ms`. This task NEVER touches `probe_deadline_ms`, so
    // a missed ping cannot mark a module unresponsive or evict it.
    {
        let auth_store = auth_store.clone();
        let module_senders = Arc::clone(&module_senders);
        let interval_secs = config.module_ping_interval_secs.max(1);
        tokio::spawn(async move {
            let interval = std::time::Duration::from_secs(interval_secs as u64);
            loop {
                tokio::time::sleep(interval).await;
                let mut targets: HashMap<String, AuthSession> = HashMap::new();
                for session in auth_store.values() {
                    if !session.authenticated
                        || session.shutdown_at.is_some()
                        || session.unresponsive
                    {
                        continue;
                    }
                    let newer = targets
                        .get(&session.module_name)
                        .map(|cur| {
                            cur.connected_at.unwrap_or(0) <= session.connected_at.unwrap_or(0)
                        })
                        .unwrap_or(true);
                    if newer {
                        targets.insert(session.module_name.clone(), session);
                    }
                }
                for session in targets.values() {
                    let now_ms = std::time::SystemTime::now()
                        .duration_since(std::time::UNIX_EPOCH)
                        .unwrap_or_default()
                        .as_millis() as i64;
                    auth_store.mark_ping_sent(&session.instance_uuid7, now_ms);
                    let ping = ContainerForModule {
                        version: 3,
                        auth_token: String::new(),
                        module_instance_uuid7: String::new(),
                        payload: Some(ModulePayload::AuthVerify(
                            cockatiel_protobuf::AuthVerify {
                                cur_auth: String::new(),
                            },
                        )),
                    };
                    let outcome = crate::pipeline::send_to_module(
                        &module_senders,
                        &session.module_name,
                        ping,
                        "ping",
                    )
                    .await;
                    if outcome != crate::pipeline::SendOutcome::Sent {
                        auth_store.clear_ping_sent(&session.instance_uuid7, now_ms);
                    }
                }
            }
        });
    }

    // 1s engine tick: tell control surfaces how long it has been since each
    // module was last heard from. This only READS `last_activity_ms`; it never
    // updates it, so the tick itself is not contact — only inbound containers
    // reset a module's clock. The tick is sent to control surfaces only (TUI,
    // detached TUI, web-control); other modules ignore it.
    {
        let auth_store = auth_store.clone();
        let module_senders = Arc::clone(&module_senders);
        let discovered_registry = Arc::clone(&discovered_registry);
        tokio::spawn(async move {
            loop {
                tokio::time::sleep(std::time::Duration::from_secs(1)).await;
                let now_ms = std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .unwrap_or_default()
                    .as_millis() as i64;

                let sessions = auth_store.values();
                let tick = build_engine_tick(now_ms, &sessions);

                // One target per module name: prefer the newest live session so
                // an instance UUID/token that is still appearing in the session
                // table doesn't race a just-reconnected one.
                let mut targets: HashMap<String, AuthSession> = HashMap::new();
                {
                    let registry = discovered_registry.lock().unwrap();
                    for session in sessions {
                        if !session.authenticated
                            || session.auth_token.is_empty()
                            || session.shutdown_at.is_some()
                        {
                            continue;
                        }
                        if !is_engine_tick_target(&registry, &session.module_name) {
                            continue;
                        }
                        let newer = targets
                            .get(&session.module_name)
                            .is_none_or(|existing| {
                                session.connected_at.unwrap_or(0)
                                    > existing.connected_at.unwrap_or(0)
                            });
                        if newer {
                            targets.insert(session.module_name.clone(), session);
                        }
                    }
                }

                for (module_name, session) in targets {
                    let container = ContainerForModule {
                        version: 3,
                        auth_token: session.auth_token.clone(),
                        module_instance_uuid7: session.instance_uuid7.clone(),
                        payload: Some(ModulePayload::EngineTick(tick.clone())),
                    };
                    let _ = crate::pipeline::send_to_module(
                        &module_senders,
                        &module_name,
                        container,
                        "engine_tick",
                    )
                    .await;
                }
            }
        });
    }

    // Engine log broadcast: `log_event_broadcast` lines are forwarded to all
    // connected modules (UIs) as Log payloads so they surface live in the TUI.
    let (log_tx, mut log_rx) = tokio::sync::mpsc::unbounded_channel::<String>();
    {
        let mut es = ui_state.lock().unwrap();
        es.log_broadcast_tx = Some(log_tx);
    }
    {
        let module_senders = Arc::clone(&module_senders);
        // Every module's outbound channel is shared by logs AND non-log traffic
        // (query responses, routed control frames). Logs are best-effort and the
        // traffic to sacrifice: without a reserve a log storm fills the whole
        // channel and query responses — sharing it — time out and are dropped.
        // Hold back a quarter of the channel for that non-log traffic, while
        // always leaving at least one slot so a tiny configured capacity cannot
        // lock logs out entirely.
        let outbound_capacity = config.module_outbound_channel_capacity.max(1);
        let log_reserve = log_reserve_for(outbound_capacity);
        println!(
            "[Cockatiel] module outbound channel capacity: {outbound_capacity} (log reserve {log_reserve})"
        );
        tokio::spawn(async move {
            while let Some(line) = log_rx.recv().await {
                let container = ContainerForModule {
                    version: 3,
                    auth_token: String::new(),
                    module_instance_uuid7: String::new(),
                    payload: Some(ModulePayload::Log(Log {
                        log: line,
                        blob: vec![],
                    })),
                };
                let senders: Vec<_> = {
                    let senders = module_senders.lock().await;
                    senders.values().cloned().collect()
                };
                for sender in senders {
                    // Best-effort AND headroom-limited: a full module queue must
                    // never wedge the log broadcast, and a log storm must not
                    // consume the slots reserved for query responses.
                    if sender.capacity() > log_reserve {
                        let _ = sender.try_send(container.clone());
                    }
                }
            }
        });
    }

    let pipeline_config = PipelineConfig {
        pre_process_modules: config
            .preprocess_modules
            .iter()
            .map(|m| m.name.clone())
            .collect(),
        in_process_modules: config
            .inprocess_modules
            .iter()
            .map(|m| m.name.clone())
            .collect(),
        post_process_modules: config
            .postprocess_modules
            .iter()
            .map(|m| m.name.clone())
            .collect(),
        input_modules: config.inputs.iter().map(|m| m.name.clone()).collect(),
        ack_timeout_ms: config::effective_module_ack_timeout_ms(config.module_ack_timeout_ms),
        critical_modules: Vec::new(),
    };

    let mut orchestrator = PipelineOrchestrator::new(
        db.clone(),
        pipeline_config,
        module_senders.clone(),
        cmd_registry.clone(),
    );

    // Wire the module gates (authority / rank / price from the discovered
    // manifests) and the user database into the orchestrator, so a user must
    // meet the module's authority + rank and pay its price for the module to
    // run on their message.
    {
        orchestrator.auth_store = Some(auth_store.clone());
        orchestrator.set_module_gates(discovered_gates(&discovered_registry));
        orchestrator.user_db = Some(user_db_client.clone());
    }

    // Hot module discovery: keep the metadata/gates/config snapshot fresh
    // without restarting the engine. The TUI still owns launching processes;
    // the engine only refreshes what it reads for module_list, credentials,
    // gates and autostart decisions.
    spawn_module_rescan_task(
        config.module_rescan_secs,
        search_paths,
        Arc::clone(&discovered_registry),
        Arc::clone(&config_state),
        Arc::clone(&ui_state),
        orchestrator.clone(),
    );

    // Seed persisted stream streaks from the timeline DB so a returning user's
    // streak survives an engine restart.
    if let Ok(rows) = db.load_stream_streaks().await {
        orchestrator
            .stream_tracker
            .lock()
            .unwrap()
            .load_streaks(rows);
    }

    // Boot PAUSED. The engine accepts module connections, ingests messages,
    // parses commands and writes the timeline exactly as it normally would, but
    // dispatches nothing to any module until the operator resumes it — so a
    // restart (or a boot with a backlog) can never let unattended messages
    // flood the modules. Nothing is lost while paused: every message is
    // persisted as 'queued' and replayed on resume.
    //
    // Headless runs — the compliance test runner, CI — must set
    // COCKATIEL_START_PAUSED=0 (or `start_paused: false` in config.json),
    // because nothing would ever press the resume key. The state is read ONCE,
    // here: pausing is an operator action, not a setting, so the config poll
    // task below deliberately does not touch it.
    if config::start_paused(&config) {
        orchestrator.pause().await;
        log_event_broadcast(
            &ui_state,
            "Pipeline: paused at startup — messages are queued but nothing is dispatched (resume from the TUI)",
        );
    } else {
        log_event_broadcast(
            &ui_state,
            "Pipeline: running (COCKATIEL_START_PAUSED is off)",
        );
    }

    // A missing timeline DB blocks dispatch. The user-db reachability task
    // spawned below adds its own block if the user database is down.
    if let Some(reason) = startup_block {
        orchestrator.set_block(reason).await;
    }

    // DB-dependent startup steps are skipped while blocked: every one of them
    // hits the (uninitialized) timeline DB. The retry task below runs them the
    // moment the DB opens.
    if startup_block.is_none() {
        // Normalize any TEXT-stored uuid7 rows to BLOB (all keyed queries bind
        // bytes; a BLOB param never equals a TEXT column in SQLite). Do this
        // before the recovery drain so stranded rows are found and progressed.
        match db.normalize_uuid_storage().await {
            Ok(n) if n > 0 => log_event_broadcast(
                &ui_state,
                format!("Recovery: normalized {} uuid columns to BLOB", n),
            ),
            _ => {}
        }

        // Restart recovery: any 'processing' rows were mid-flight when the engine
        // died — they can never complete, so mark them failed. Stranded 'queued'
        // rows (inserted but never started) are drained by the recovery task
        // spawned below.
        match db
            .mark_all_processing_as_failed("interrupted by engine restart")
            .await
        {
            Ok(count) if count > 0 => {
                log_event_broadcast(
                    &ui_state,
                    format!("Recovery: marked {} interrupted messages failed", count),
                );
            }
            _ => {}
        }
    }

    // Timeline-DB retry: while blocked on a bad timeline path, poll until it is
    // usable, open the DB, run the deferred startup steps, and unblock. When the
    // operator had asked to resume (or auto-start had), the engine opens the gate
    // itself.
    if let Some(reason) = startup_block {
        let db = db.clone();
        let orchestrator = orchestrator.clone();
        let config_state = Arc::clone(&config_state);
        let ui_state = Arc::clone(&ui_state);
        tokio::spawn(async move {
            loop {
                tokio::time::sleep(std::time::Duration::from_secs(5)).await;
                let config = get_config(&config_state);
                if crate::database::timeline_db_path_problem(&config.timeline_database_location)
                    .is_some()
                {
                    continue;
                }
                if db.initialize().await.is_ok() {
                    match db.normalize_uuid_storage().await {
                        Ok(n) if n > 0 => log_event_broadcast(
                            &ui_state,
                            format!("Recovery: normalized {} uuid columns to BLOB", n),
                        ),
                        _ => {}
                    }
                    match db
                        .mark_all_processing_as_failed("interrupted by engine restart")
                        .await
                    {
                        Ok(count) if count > 0 => log_event_broadcast(
                            &ui_state,
                            format!("Recovery: marked {} interrupted messages failed", count),
                        ),
                        _ => {}
                    }
                    log_event_broadcast(&ui_state, "Timeline DB available — engine unblocked");
                    if orchestrator.clear_block(reason).await {
                        let outcome = orchestrator.resume().await;
                        log_event_broadcast(
                            &ui_state,
                            format!(
                                "[pipeline] resumed after unblock — releasing {} held message(s)",
                                outcome.resumed_messages
                            ),
                        );
                    }
                    break;
                }
            }
        });
    }

    // User-database reachability: a missing user DB blocks dispatch too. The TUI
    // owns building/launching the service; the engine only observes the port and
    // unblocks (resuming if a resume was requested) once it is reachable.
    {
        let orchestrator = orchestrator.clone();
        let ui_state = Arc::clone(&ui_state);
        let block_client = user_db_client.clone();
        let host = user_db_host.clone();
        let port = user_db_port;
        tokio::spawn(async move {
            let mut prev: Option<bool> = None;
            // The block cache is seeded once, the first time the user database
            // answers. Until then a failure is retried on the next tick rather
            // than latching an empty cache forever.
            let mut blocked_loaded = false;
            let mut moderation_caches_loaded = false;
            let mut last_moderation_counts: Option<(usize, usize)> = None;
            let mut last_moderation_refresh = std::time::Instant::now();
            loop {
                let up = tokio::time::timeout(
                    std::time::Duration::from_millis(500),
                    tokio::net::TcpStream::connect((host.as_str(), port)),
                )
                .await
                .map(|r| r.is_ok())
                .unwrap_or(false);
                if !up {
                    orchestrator
                        .set_block(crate::pipeline::BlockedReason::UserDb)
                        .await;
                    if prev == Some(true) {
                        log_event_broadcast(
                            &ui_state,
                            format!(
                                "User database unreachable at {}:{} — engine BLOCKED",
                                host, port
                            ),
                        );
                    }
                } else {
                    let resume = orchestrator
                        .clear_block(crate::pipeline::BlockedReason::UserDb)
                        .await;
                    if prev == Some(false) {
                        log_event_broadcast(
                            &ui_state,
                            "User database reachable — engine unblocked",
                        );
                    }
                    if resume {
                        let outcome = orchestrator.resume().await;
                        log_event_broadcast(
                            &ui_state,
                            format!(
                                "[pipeline] resumed after unblock — releasing {} held message(s)",
                                outcome.resumed_messages
                            ),
                        );
                    }
                    if !blocked_loaded {
                        match load_blocked_users(&block_client, &orchestrator).await {
                            Ok(n) => {
                                blocked_loaded = true;
                                log_event_broadcast(
                                    &ui_state,
                                    format!(
                                        "[Block] loaded {} globally-blocked user(s) into the engine cache ({} identities)",
                                        n,
                                        orchestrator.blocked_cache_len()
                                    ),
                                );
                            }
                            Err(e) => {
                                log_event_broadcast(
                                    &ui_state,
                                    format!("[Block] blocked-user cache not loaded yet: {}", e),
                                );
                            }
                        }
                    }
                    if !moderation_caches_loaded {
                        match load_banned_and_timed_out_users(&block_client, &orchestrator).await {
                            Ok((bans, timeouts)) => {
                                moderation_caches_loaded = true;
                                last_moderation_counts = Some((bans, timeouts));
                                last_moderation_refresh = std::time::Instant::now();
                                log_event_broadcast(
                                    &ui_state,
                                    format!(
                                        "[Mod] loaded {} banned user(s) and {} active timeout(s) into the engine cache",
                                        bans, timeouts
                                    ),
                                );
                            }
                            Err(e) => {
                                log_event_broadcast(
                                    &ui_state,
                                    format!("[Mod] moderation caches not loaded yet: {}", e),
                                );
                            }
                        }
                    } else if last_moderation_refresh.elapsed()
                        >= std::time::Duration::from_secs(MODERATION_CACHE_REFRESH_SECS)
                    {
                        last_moderation_refresh = std::time::Instant::now();
                        match load_banned_and_timed_out_users(&block_client, &orchestrator).await {
                            Ok((bans, timeouts)) => {
                                if last_moderation_counts != Some((bans, timeouts)) {
                                    last_moderation_counts = Some((bans, timeouts));
                                    log_event_broadcast(
                                        &ui_state,
                                        format!(
                                            "[Mod] refreshed {} banned user(s) and {} active timeout(s) into the engine cache",
                                            bans, timeouts
                                        ),
                                    );
                                }
                            }
                            Err(e) => {
                                log_event_broadcast(
                                    &ui_state,
                                    format!("[Mod] moderation cache refresh failed: {}", e),
                                );
                            }
                        }
                    }
                }
                prev = Some(up);
                tokio::time::sleep(std::time::Duration::from_secs(3)).await;
            }
        });
    }

    // Per-module bans refresh: periodically ask every chat module for the bans
    // it currently holds, so bans manually added/removed in a module's
    // `bans.json` are picked up and aggregated with the global block list. The
    // reply is a `module_bans_report` `DatabaseQuery`, handled in `queries`.
    // The first round runs shortly after boot (modules need a moment to
    // connect); the interval is config-driven and can be disabled entirely.
    {
        let orchestrator = orchestrator.clone();
        let config_state = Arc::clone(&config_state);
        let ui_state = Arc::clone(&ui_state);
        tokio::spawn(async move {
            // Let modules finish connecting before the first ask.
            tokio::time::sleep(std::time::Duration::from_secs(5)).await;
            let mut last_logged = usize::MAX;
            loop {
                let config = get_config(&config_state);
                if !config.module_bans_enabled {
                    tokio::time::sleep(std::time::Duration::from_secs(30)).await;
                    continue;
                }
                let mut names: Vec<String> = Vec::new();
                for entry in config
                    .preprocess_modules
                    .iter()
                    .chain(config.inprocess_modules.iter())
                    .chain(config.postprocess_modules.iter())
                {
                    if !names.contains(&entry.name) {
                        names.push(entry.name.clone());
                    }
                }
                let request = ContainerForModule {
                    version: 3,
                    auth_token: String::new(),
                    module_instance_uuid7: String::new(),
                    payload: Some(ModulePayload::DatabaseQueryResult(
                        cockatiel_protobuf::DatabaseQueryResult {
                            query_id: crate::pipeline::MODULE_BANS_QUERY.to_string(),
                            success: true,
                            error: String::new(),
                            result_blob: Vec::new(),
                        },
                    )),
                };
                for name in &names {
                    let _ = crate::pipeline::send_to_module(
                        &orchestrator.module_senders,
                        name,
                        request.clone(),
                        "module_bans_query",
                    )
                    .await;
                }
                let contributing = orchestrator.module_bans_len();
                if contributing != last_logged {
                    last_logged = contributing;
                    log_event_broadcast(
                        &ui_state,
                        format!(
                            "[Bans] asked {} chat module(s) for their bans; {} module(s) currently report bans",
                            names.len(),
                            contributing
                        ),
                    );
                }
                let secs = if config.module_bans_refresh_secs == 0 {
                    60
                } else {
                    config.module_bans_refresh_secs
                };
                tokio::time::sleep(std::time::Duration::from_secs(secs as u64)).await;
            }
        });
    }

    // Spawn sync + timeout task
    {
        let db = db.clone();
        let orchestrator = orchestrator.clone();
        let ui_state = ui_state.clone();
        let backup_interval_secs = config.timeline_backup_interval_secs;
        let keep_noise_rows = config.timeline_keep_noise_rows;
        let sync_interval = std::time::Duration::from_secs(backup_interval_secs as u64);
        const WAL_CHECKPOINT_MB: u64 = 5 * 1024 * 1024;
        // DB-size warning: fires once when the local file passes the 5 MB
        // floor and reaches 95% of the configured target; clears when it
        // drops back below.
        let warn_floor: u64 = 5 * 1024 * 1024;
        let mut db_warned = false;
        // Pipeline ack-timeout sweep, on its OWN tight interval.
        //
        // This used to ride along on the 15s DB-sync loop, which quantised every
        // stage that had to fall back on the timeout path to a 15s grid: measured
        // on the real timeline DB, a message spent p50 15s / p90 45s waiting for
        // `pre_process_completed_at` -> `persisted_at`, and the deltas landed on
        // exactly 15s and 30s boundaries. A module that misses its ack now waits
        // only the ack timeout plus at most one sweep tick.
        {
            let orchestrator = orchestrator.clone();
            let mut interval = tokio::time::interval(crate::pipeline::TIMEOUT_SWEEP_INTERVAL);
            interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            tokio::spawn(async move {
                loop {
                    interval.tick().await;
                    if let Err(e) = orchestrator.handle_timeout().await {
                        eprintln!("[Pipeline] Timeout check error: {}", e);
                    }
                }
            });
        }

        tokio::spawn(async move {
            // Tick once a minute: rotation (size/time) needs a responsive cadence
            // and the WAL checkpoint also wants ~1/min. The legacy full-file
            // backup (used only when NO archive is configured) still runs on its
            // own `sync_interval`.
            const ROTATION_CHECK_SECS: u64 = 60;
            let mut interval = tokio::time::interval(std::time::Duration::from_secs(
                ROTATION_CHECK_SECS,
            ));
            let mut ticks_since_checkpoint = 0u32;
            let mut backup_ok = false;
            let mut last_backup: Option<std::time::Instant> = None;
            // The rotation clock starts now so a fresh engine rotates on the
            // archive interval even if the scratch never fills.
            let mut last_rotation: Option<std::time::Instant> = Some(std::time::Instant::now());
            // Culling only trims ROWS; turso has no VACUUM, so the file cannot
            // shrink and `over` stays true once crossed. Re-cull at most hourly
            // rather than on every tick (each cull is a full noise scan + DELETE
            // under the DB lock).
            let mut last_cull: Option<std::time::Instant> = None;
            loop {
                interval.tick().await;
                // While the timeline DB is uninitialized (engine BLOCKED), every
                // sync/checkpoint call would just error. Skip the tick; the
                // retry task opens the DB and the loop resumes normally.
                if !db.is_initialized().await {
                    continue;
                }
                if db.archive_enabled() {
                    // Rotation archives the scratch into a merged read-mostly
                    // archive and mirrors the archive to the backup path, so the
                    // periodic full-file scratch copy is replaced entirely.
                    match db.rotate_if_due(last_rotation).await {
                        Ok(Some(n)) => {
                            last_rotation = Some(std::time::Instant::now());
                            log_event_broadcast(
                                &ui_state,
                                format!("timeline rotated: archived {n} rows; scratch reset"),
                            );
                        }
                        Ok(None) => {}
                        Err(e) => eprintln!("[Archive] rotation failed: {e}"),
                    }
                } else if last_backup
                    .is_none_or(|t| t.elapsed() >= sync_interval)
                {
                    // No archive configured: keep the legacy full-file backup on
                    // its own (hourly) cadence.
                    match db.sync_to_remote().await {
                        Ok(0) => {} // no backup configured
                        Ok(_) => {
                            backup_ok = true;
                        }
                        Err(e) => {
                            backup_ok = false;
                            eprintln!("[Sync] Error: {}", e);
                        }
                    }
                    last_backup = Some(std::time::Instant::now());
                }
                // Checkpoint the WAL when it exceeds ~5 MB, and also roughly
                // once a minute, so the log never grows unbounded.
                ticks_since_checkpoint += 1;
                if db.wal_size() > WAL_CHECKPOINT_MB || ticks_since_checkpoint >= 4 {
                    ticks_since_checkpoint = 0;
                    db.checkpoint_wal().await;
                }
                // Local DB size warning (5 MB floor, 95% of target).
                let size = db.db_size_bytes();
                let target = (db.target_mb() as u64) * 1024 * 1024;
                let over = size > warn_floor && size >= (target * 95) / 100;
                if over {
                    let cull_due = last_cull.map_or(true, |t| {
                        t.elapsed() >= std::time::Duration::from_secs(3600)
                    });
                    if db.backup_configured() && backup_ok && cull_due {
                        // Stamp BEFORE the attempt so a cull that FAILS (e.g. a
                        // corrupt index) still waits the full interval instead of
                        // retrying every backup tick and spamming the log.
                        last_cull = Some(std::time::Instant::now());
                        match db.cull_timeline_noise(keep_noise_rows).await {
                            Ok(n) => {
                                if n > 0 {
                                    db_warned = false;
                                    log_event_broadcast(
                                        &ui_state,
                                        format!(
                                            "timeline DB over target — culled {n} low-severity log rows (backup OK)"
                                        ),
                                    );
                                }
                            }
                            Err(e) => {
                                let msg = e.to_string();
                                if is_corruption_error(&msg) {
                                    eprintln!(
                                        "[Timeline] cull failed: the timeline database is CORRUPT ({msg}). \
                                         turso cannot repair it — run `scripts/repair-timeline-db.sh` with the \
                                         engine stopped, then restart."
                                    );
                                } else {
                                    eprintln!("[Timeline] cull failed: {msg}");
                                }
                            }
                        }
                    } else if !db_warned {
                        db_warned = true;
                        let pct = if target > 0 { (size * 100) / target } else { 0 };
                        log_event_broadcast(
                            &ui_state,
                            format!(
                                "WARNING: timeline DB is {:.1} MB ({pct}% of the {} MB target) and has no recent backup — not culling; consider purging or raising timeline_database_target_mb",
                                size as f64 / 1048576.0,
                                db.target_mb()
                            ),
                        );
                    }
                } else {
                    db_warned = false;
                }
            }
        });
    }

    // Crash recovery: drain stranded 'queued' messages (rows the pipeline
    // inserted but never broadcast — e.g. a crash between insert and start).
    // Waits `recovery_grace_secs` so a live pipeline can claim them first; the
    // get_config read happens once, before the task, not inside the loop.
    //
    // ONE PASS, deliberately. This used to loop until `get_queued_uuids` came
    // back empty, which was only safe while a started message moved its row to
    // 'processing'. Nothing writes that status any more — a message the
    // pipeline owns stays 'queued' for its whole flight, since the terminal
    // write is the only one — so the loop re-selected the row it had just
    // re-driven, `recover_one` returned early because the message was already
    // in `pipeline_states`, the row was still 'queued', and the loop spun on
    // SELECTs against the timeline DB forever. One pass drains every stranded
    // row: all of them are in the snapshot, and a row inserted after it is one
    // the live pipeline owns and drives itself.
    {
        let db = db.clone();
        let orchestrator = orchestrator.clone();
        let ui_state = ui_state.clone();
        let grace = config::get_config(&config_state).recovery_grace_secs;
        tokio::spawn(async move {
            tokio::time::sleep(std::time::Duration::from_secs(grace as u64)).await;
            // A timeline-DB block means there is nothing to drain yet; wait for
            // the retry task to open the DB rather than erroring every pass.
            while !db.is_initialized().await {
                tokio::time::sleep(std::time::Duration::from_secs(2)).await;
            }
            match orchestrator.drain_queued_once().await {
                Ok(drain) => {
                    for (uuid, error) in drain.failures {
                        log_event_broadcast(
                            &ui_state,
                            format!("Recovery failed for {}: {}", uuid, error),
                        );
                    }
                    log_event_broadcast(
                        &ui_state,
                        format!(
                            "Recovery: drained {} stranded 'queued' message(s) of {}",
                            drain.claimed, drain.considered
                        ),
                    );
                }
                Err(e) => log_event_broadcast(&ui_state, format!("Recovery error: {}", e)),
            }
        });
    }

    // Config poll task: watch config.json ordering lists and push updates to
    // the orchestrator so the message chain order can change at runtime.
    {
        let config_state = Arc::clone(&config_state);
        let orchestrator = orchestrator.clone();
        tokio::spawn(async move {
            let mut interval = tokio::time::interval(std::time::Duration::from_secs(1));
            loop {
                interval.tick().await;
                // Bypass the size gate: a TUI stage move can rewrite the
                // ordering lists to the SAME byte length, and the gate would
                // silently skip that. Force a re-read every poll so ordering
                // changes apply live without a restart.
                config::refresh_config(&config_state);
                let config = get_config(&config_state);
                if let Some(hub) = node_link::global() {
                    hub.set_placements(config.module_placements.clone());
                }
                let updated = PipelineConfig {
                    pre_process_modules: config
                        .preprocess_modules
                        .iter()
                        .map(|m| m.name.clone())
                        .collect(),
                    in_process_modules: config
                        .inprocess_modules
                        .iter()
                        .map(|m| m.name.clone())
                        .collect(),
                    post_process_modules: config
                        .postprocess_modules
                        .iter()
                        .map(|m| m.name.clone())
                        .collect(),
                    input_modules: config.inputs.iter().map(|m| m.name.clone()).collect(),
                    ack_timeout_ms: config::effective_module_ack_timeout_ms(config.module_ack_timeout_ms),
                    critical_modules: Vec::new(),
                };
                orchestrator.set_config(updated).await;
            }
        });
    }

    let bind_ip = env::var("COCKATIEL_BIND_IP").unwrap_or_else(|_| "127.0.0.1".to_string());
    let listener = TcpListener::bind(format!("{}:{}", bind_ip, config.port)).await?;

    // The engine only accepts WSS:// — every connection must complete a TLS
    // handshake against the engine's self-signed cert (generated + persisted
    // under `tls/`). A plain ws:// connection fails the handshake and is
    // dropped before any Cockatiel frame is exchanged.
    let (tls_acceptor, cert_path) = match tls::build_tls_acceptor() {
        Ok(pair) => pair,
        Err(e) => {
            log_event_broadcast(&ui_state, format!("FATAL: could not set up TLS: {}", e));
            return Err(e.into());
        }
    };
    // Do the chmod pass on the blocking pool (std-Mutex locks + file syscalls
    // must not run on an async worker — they can deadlock with background
    // tasks holding the same locks).
    {
        let config_state = Arc::clone(&config_state);
        let ui_state = ui_state.clone();
        tokio::task::spawn_blocking(move || {
            remediate_secret_file_permissions(&config_state, &ui_state);
        })
        .await
        .map_err(|e| format!("remediation task failed: {}", e))?;
    }
    // Never print the actual PIN (it lives in `.env` as COCKATIEL_PIN).
    log_event_broadcast(
        &ui_state,
        format!(
            "Listening on {}:{} (WSS) | PIN: see .env (COCKATIEL_PIN)",
            bind_ip, config.port
        ),
    );
    log_event_broadcast(
        &ui_state,
        format!("TLS certificate: {}", cert_path.display()),
    );

    // Distributed node control plane: the hub is always available (UI-initiated
    // engine→node dials need it even with no listener token). `COCKATIEL_NODE_TOKEN`
    // is optional; when set, inbound node registrations must also present it.
    let mut node_listener: Option<node_link::NodeListenerHandle> = None;
    let node_token = env::var("COCKATIEL_NODE_TOKEN")
        .unwrap_or_default()
        .trim()
        .to_string();
    let config_dir = config_state
        .lock()
        .unwrap()
        .path
        .parent()
        .unwrap_or(Path::new("."))
        .to_path_buf();
    match node_link::load_and_increment_epoch(&config_dir) {
        Ok(engine_epoch) => {
            let logger_state = Arc::clone(&ui_state);
            let logger: node_link::NodeLogFn = Arc::new(move |line: String| {
                log_event_broadcast(&logger_state, line);
            });
            let registry = node_link::NodeRegistry::load(&config_dir);
            let hub = node_link::NodeHub::new_with_registry_and_logger(
                engine_epoch,
                node_token.clone(),
                config.node_lease_timeout_secs,
                config.max_message_bytes as usize,
                config.module_placements.clone(),
                Some(logger),
                registry,
            );
            node_link::init_global(hub.clone());
            let node_bind_ip = env::var("COCKATIEL_BIND_IP")
                .unwrap_or_else(|_| "127.0.0.1".to_string());
            let fingerprints = tls::parse_fingerprint_list(
                &env::var("COCKATIEL_NODE_FINGERPRINTS").unwrap_or_default(),
            );
            let node_tls_acceptor = if fingerprints.is_empty() {
                tls_acceptor.clone()
            } else {
                match tls::build_node_tls_acceptor() {
                    Ok(acceptor) => acceptor,
                    Err(e) => {
                        log_event_broadcast(
                            &ui_state,
                            format!("[node] failed to build mTLS node acceptor: {e}"),
                        );
                        return Err(e.into());
                    }
                }
            };
            let auth_mode = if !fingerprints.is_empty() {
                format!("mTLS({} fingerprint(s)) + optional token", fingerprints.len())
            } else if node_token.is_empty() {
                "optional token (approval-gated)".to_string()
            } else {
                "token".to_string()
            };
            match node_link::spawn_listener_with_fingerprints(
                hub,
                &node_bind_ip,
                config.node_port,
                node_tls_acceptor,
                config.handshake_timeout_secs,
                fingerprints,
            )
            .await
            {
                Ok(handle) => {
                    log_event_broadcast(
                        &ui_state,
                        format!(
                            "Node link listening on {} (WSS, epoch {}, auth: {})",
                            handle.local_addr, engine_epoch, auth_mode
                        ),
                    );
                    node_listener = Some(handle);
                }
                Err(e) => {
                    log_event_broadcast(
                        &ui_state,
                        format!("[node] failed to start node listener: {e}"),
                    );
                }
            }
        }
        Err(e) => {
            log_event_broadcast(
                &ui_state,
                format!("[node] node link disabled: could not persist engine epoch: {e}"),
            );
        }
    }

    #[cfg(feature = "iroh-transport")]
    let mut iroh_handle: Option<iroh_transport::IrohTransportHandle> = None;
    #[cfg(feature = "iroh-transport")]
    {
        let iroh_env: HashMap<String, String> = env::vars().collect();
        let iroh_config_dir = config_state
            .lock()
            .unwrap()
            .path
            .parent()
            .unwrap_or(Path::new("."))
            .to_path_buf();
        match iroh_transport::IrohTransportConfig::from_env(&iroh_env, &iroh_config_dir) {
            Ok(iroh_cfg) if iroh_cfg.enabled => {
                if let Some(node_handle) = node_listener.as_ref() {
                    let logger_state = Arc::clone(&ui_state);
                    let logger: node_link::NodeLogFn = Arc::new(move |line: String| {
                        log_event_broadcast(&logger_state, line);
                    });
                    match iroh_transport::spawn_transport(
                        &iroh_cfg,
                        node_handle.local_addr,
                        logger,
                    )
                    .await
                    {
                        Ok(handle) => {
                            log_event_broadcast(
                                &ui_state,
                                format!(
                                    "[iroh] node link transport enabled (ticket {})",
                                    handle.ticket_path.display()
                                ),
                            );
                            iroh_handle = Some(handle);
                        }
                        Err(e) => {
                            log_event_broadcast(
                                &ui_state,
                                format!("[iroh] failed to start iroh transport: {e}"),
                            );
                            return Err(e.into());
                        }
                    }
                } else {
                    log_event_broadcast(
                        &ui_state,
                        "[iroh] disabled: node link is disabled (COCKATIEL_NODE_TOKEN unset)",
                    );
                }
            }
            Ok(_) => {}
            Err(e) => {
                log_event_broadcast(&ui_state, format!("[iroh] invalid config: {e}"));
                return Err(e.into());
            }
        }
    }

    let prompt_routes: SharedPromptRoutes = Arc::new(Mutex::new(HashMap::new()));

    // Per-channel viewer/member counts, fed by the platform adapters and read
    // by other modules via the `channel_viewers` virtual query.
    let channel_stats: SharedChannelStats = Arc::new(Mutex::new(HashMap::new()));

    // Latest non-blocking status notice per source, published by modules (e.g.
    // the YouTube adapter's quota banner) and relayed to every module.
    let status_notices: SharedStatusNotices = Arc::new(Mutex::new(HashMap::new()));

    // Generic live events published by modules, keyed by (module, event_id),
    // relayed to other connected modules and replayed to new connections.
    let events: SharedEvents = Arc::new(Mutex::new(EventRegistry::new()));

    // Self-reported module RAM metrics, keyed by the calling module. Modules
    // may be remote, so only they can measure this; `module_list` exposes the
    // fresh values as `ram_bytes`.
    let module_metrics: SharedModuleMetrics = Arc::new(Mutex::new(HashMap::new()));

    // Latest stream leaderboard, pushed by the `stream-leaderboard` module and
    // read by the TUI via the `stream_leaderboard` virtual query.
    let leaderboard: queries::SharedLeaderboard = Arc::new(Mutex::new(None));

    // Desired stream control (title / scheduled start / thumbnail), set by the
    // TUI via `stream_control` and polled by the adapters via `stream_schedule`.
    // Persisted next to the engine's config so a schedule survives a restart.
    let stream_schedule: queries::SharedStreamSchedule = Arc::new(Mutex::new(
        queries::StreamSchedule::load(std::path::PathBuf::from("stream_schedule.json")),
    ));

    // Latest platform-poll command + adapter reports, brokered between the
    // events module and the native platform adapters.
    let platform_polls: SharedPlatformPolls = Arc::new(Mutex::new(PlatformPollStore::new()));

    // The engine-owned process supervisor: the control surface drives module
    // lifecycle through it. Empty until the first `module_start`.
    let supervisor: SharedSupervisor = Arc::new(Mutex::new(supervision::ProcessTable::new()));

    // When an approved/trusted node comes online (e.g. it reconnects after
    // approval), immediately start modules placed on it.
    if let Some(hub) = node_link::global() {
        let config_state = Arc::clone(&config_state);
        let discovered_registry = Arc::clone(&discovered_registry);
        let ui_state = Arc::clone(&ui_state);
        let supervisor = Arc::clone(&supervisor);
        hub.set_on_node_accepted(Arc::new(move |node_id: &str| {
            let Some(hub) = node_link::global() else {
                return;
            };
            let (started, warnings) = queries::start_placed_modules_for_node(
                &hub,
                &config_state,
                &discovered_registry,
                &ui_state,
                &supervisor,
                node_id,
            );
            if !started.is_empty() {
                log_event_broadcast(
                    &ui_state,
                    format!(
                        "[node] started placed module(s) on '{node_id}': {}",
                        started.join(", ")
                    ),
                );
            }
            for warning in warnings {
                log_event_broadcast(
                    &ui_state,
                    format!("[node] start placed module on '{node_id}' failed: {warning}"),
                );
            }
        }));
    }

    // Live command-token watcher: initialize the registry with the configured
    // token, then poll config.json for changes. On change, rewrite the registry
    // and push the new token to every connected, authenticated live session as
    // a reserved `engine_command_token` `DatabaseQueryResult`.
    {
        let initial_token = current_command_token(&config_state);
        cmd_registry.lock().unwrap().set_token(&initial_token);
        let config_state = Arc::clone(&config_state);
        let cmd_registry = Arc::clone(&cmd_registry);
        let auth_store = auth_store.clone();
        let orchestrator = orchestrator.clone();
        let ui_state = Arc::clone(&ui_state);
        tokio::spawn(async move {
            let mut last_token = initial_token;
            loop {
                tokio::time::sleep(std::time::Duration::from_secs(1)).await;
                // Force a fresh read: a same-byte-length token edit can keep the
                // file size unchanged, so the size/mtime gate may miss it.
                config::refresh_config(&config_state);
                let configured = get_config(&config_state).command_token;
                let Some(token) = detect_command_token_change(&last_token, &configured) else {
                    continue;
                };
                last_token = token.clone();
                cmd_registry.lock().unwrap().set_token(&token);
                log_event_broadcast(
                    &ui_state,
                    format!("[engine] command token changed to {token}"),
                );
                push_command_token_to_sessions(
                    &orchestrator,
                    &auth_store,
                    &token,
                    &ui_state,
                )
                .await;
            }
        });
    }

    // Manual stream-liveness override (None = auto), for testing live-only
    // automation without a real stream.
    let stream_override: SharedStreamOverride = Arc::new(Mutex::new(None));

    // ── Engine-owned metrics DB (stats.db) ───────────────────────────────
    // A separate database from the timeline so metric history can be aged out
    // independently. Self-samples engine + module RSS on a cadence and prunes
    // old samples; modules can report arbitrary metrics too.
    let stats_db: crate::stats::SharedStatsDb = {
        let path = std::path::PathBuf::from(&config.stats_database_location);
        Arc::new(crate::stats::StatsDb::open(&path, config.stats_retention_hours).await?)
    };
    {
        let stats_db = Arc::clone(&stats_db);
        let supervisor = Arc::clone(&supervisor);
        let sample_secs = config.stats_sample_secs.max(5) as u64;
        tokio::spawn(async move {
            let mut tick: u64 = 0;
            loop {
                let mut pids = { supervisor.lock().unwrap().pids() };
                pids.insert("engine".to_string(), std::process::id());
                for (name, bytes) in crate::supervision::sample_process_rss(&pids) {
                    let _ = stats_db.ingest(&name, "ram", bytes as f32).await;
                }
                tick += 1;
                if tick % 120 == 0 {
                    let _ = stats_db.prune().await;
                }
                tokio::time::sleep(std::time::Duration::from_secs(sample_secs)).await;
            }
        });
    }

    // ── Engine-owned module state DB + config sync manager ──────────────
    let module_states = {
        let path = module_states::module_states_path(&remote_config_dir);
        Arc::new(module_states::ModuleStates::open(&path).await?)
    };
    let config_sync: config_sync::SharedConfigSync = Arc::new(
        config_sync::ConfigSyncManager::new(module_states),
    );

    // Control-surface shutdown signal. Parked at Idle until an accepted
    // `engine_shutdown` request moves it to Requested; the accept loop below
    // watches for that and, once the answer has reached the TUI's socket
    // (Answered), exits cleanly. The two-stage handoff is what guarantees the
    // TUI is told "yes" before the process goes away — see `queries::ShutdownSignal`.
    let shutdown = queries::ShutdownSignal::new();

    // ── Profile reconcile + control-surface safety net ───────────────────
    // The engine owns module lifecycle through profiles, so the control surface
    // can be remote or headless. A single task makes the running set match the
    // active profile (reserved not_live / currently_live auto-selected by stream
    // liveness, or a custom override) on the configured cadence.
    {
        let supervisor = Arc::clone(&supervisor);
        let config_state = Arc::clone(&config_state);
        let discovered_registry = Arc::clone(&discovered_registry);
        let channel_stats = Arc::clone(&channel_stats);
        let stream_override = Arc::clone(&stream_override);
        let ui_state = Arc::clone(&ui_state);
        let auth_store = auth_store.clone();
        let module_registry = module_registry.clone();
        let check_secs = config.stream_live_check_secs.max(1);
        tokio::spawn(async move {
            // Give the accept loop a moment to bind before launching anything.
            tokio::time::sleep(std::time::Duration::from_secs(1)).await;

            // Ensure a control surface is active. A "control" module (manifest
            // `capabilities: "control"`, a `kind: "tui"` module, or one holding
            // `surface:control`) is how an operator reaches the engine. If none
            // is running, bring up the browser control surface (web-control) so
            // the operator can always connect rather than being locked out — the
            // "no control surface active" default. The TUI is deliberately NOT
            // auto-launched (it may be the parent that started this engine).
            {
                let control: Vec<String> = {
                    let reg = discovered_registry.lock().unwrap();
                    reg.iter()
                        .filter(|(_, m)| {
                            m.manifest.capabilities == "control"
                                || m.manifest.kind == "tui"
                                || m.manifest.permissions.iter().any(|p| p == "surface:control")
                        })
                        .map(|(n, _)| n.clone())
                        .collect()
                };
                let any_running = control.iter().any(|n| queries::module_running(&supervisor, n));
                if !any_running {
                    let pick = control.iter().find(|n| n.as_str() == "web-control").cloned();
                    match pick {
                        Some(name) => {
                            log_event_broadcast(
                                &ui_state,
                                format!("[supervision] no control surface active — starting '{name}' (browser web UI) so you can connect"),
                            );
                            if let Err(e) = queries::start_module(&supervisor, &config_state, &discovered_registry, &ui_state, &name, None, false) {
                                log_event_broadcast(&ui_state, format!("[supervision] control surface '{name}' failed to start: {e}"));
                            }
                        }
                        None => log_event_broadcast(
                            &ui_state,
                            "no control surface active and no 'web-control' module is installed — add a control module to manage the engine",
                        ),
                    }
                }
            }

            let mut reconcile_state = profiles::ReconcileState::default();
            loop {
                let any_live = queries::any_stream_live(&channel_stats, &stream_override);
                profiles::reconcile_tick(
                    &supervisor,
                    &auth_store,
                    &config_state,
                    &discovered_registry,
                    &module_registry,
                    &ui_state,
                    &mut reconcile_state,
                    any_live,
                );
                tokio::time::sleep(std::time::Duration::from_secs(check_secs as u64)).await;
            }
        });
    }

    // ── Advisory standby request loop ────────────────────────────────────
    // Only runs when the node control plane is enabled (hub installed). The
    // node decides and owns the actual process stop; this task only requests
    // standby for idle, connected, placed modules.
    if node_link::global().is_some() {
        standby::spawn_task(
            Arc::clone(&config_state),
            Arc::clone(&discovered_registry),
            auth_store.clone(),
            Arc::clone(&ui_state),
        );
    }

    // Per-IP failed-PIN throttle (5 strikes -> 60s lockout).
    let pin_gate = PinGate::default();

    // Resource bounds read once from config: WS message size cap, connection
    // ceiling, and the handshake/send timeouts. (recovery_grace_secs is read
    // by the recovery task above.)
    let bounds = EngineBounds {
        max_message_bytes: config.max_message_bytes as usize,
        max_connections: config.max_connections,
        handshake_timeout_secs: config.handshake_timeout_secs,
        send_timeout_secs: config.send_timeout_secs,
        module_outbound_channel_capacity: config.module_outbound_channel_capacity.max(1),
    };
    // Connection ceiling: each spawned connection holds one permit for its
    // whole lifetime; when the ceiling is reached, new connections are dropped
    // before the (expensive) TLS handshake instead of piling up.
    let conn_sem = Arc::new(tokio::sync::Semaphore::new(bounds.max_connections));

    // A control-surface shutdown request or an OS stop signal breaks this loop.
    // `accept()` is cancel-safe and the watch receiver only resolves on a NEW
    // value, so losing the race to an incoming connection costs nothing.
    let (os_shutdown_tx, mut os_shutdown_rx) = oneshot::channel::<()>();
    tokio::spawn(async move {
        wait_for_os_shutdown().await;
        let _ = os_shutdown_tx.send(());
    });
    let mut shutdown_stage = shutdown.subscribe();
    let mut watching_shutdown = true;
    let mut shutdown_from_control_surface = false;
    loop {
        let accepted = tokio::select! {
            _ = &mut os_shutdown_rx => {
                log_event_broadcast(
                    &ui_state,
                    "[engine] OS shutdown signal received — closing the listener",
                );
                break;
            }
            changed = shutdown_stage.changed(), if watching_shutdown => {
                match changed {
                    // Any stage past Idle releases the exit.
                    Ok(()) if *shutdown_stage.borrow_and_update() != ShutdownStage::Idle => {
                        shutdown_from_control_surface = true;
                        log_event_broadcast(
                            &ui_state,
                            "[engine] shutdown requested by the control surface — closing the listener",
                        );
                        break;
                    }
                    // The signal's owner is gone, so it can never report
                    // anything again: stop watching rather than spin on the
                    // error this returns immediately and forever.
                    Err(_) => watching_shutdown = false,
                    Ok(()) => {}
                }
                continue;
            }
            accepted = listener.accept() => accepted,
        };
        let (stream, address) = accepted?;
        // Refuse above the connection ceiling — drop the socket outright.
        let permit = match conn_sem.clone().try_acquire_owned() {
            Ok(p) => p,
            Err(_) => {
                log_event_broadcast(&ui_state, "Connection limit reached");
                drop(stream);
                continue;
            }
        };
        // Capture the peer before the TLS handshake (the TlsStream doesn't
        // expose peer_addr directly).
        let peer_loopback = is_loopback_addr(&address);
        let peer_ip = address.ip();
        let tls_acceptor = tls_acceptor.clone();
        let bounds = bounds.clone();
        // Clone shared state per iteration so the async closure never moves
        // a variable still borrowed by the loop.
        let config_state = Arc::clone(&config_state);
        let modules = Arc::clone(&modules);
        let ui_state = Arc::clone(&ui_state);
        let auth_store = auth_store.clone();
        let module_registry = module_registry.clone();
        let orchestrator = orchestrator.clone();
        let db = db.clone();
        let discovered_registry = Arc::clone(&discovered_registry);
        let user_db_client = Arc::clone(&user_db_client);
        let prompt_routes = Arc::clone(&prompt_routes);
        let channel_stats = Arc::clone(&channel_stats);
        let stream_override = Arc::clone(&stream_override);
        let status_notices = Arc::clone(&status_notices);
        let events = Arc::clone(&events);
        let module_metrics = Arc::clone(&module_metrics);
        let stats_db = Arc::clone(&stats_db);
        let config_sync = Arc::clone(&config_sync);
        let leaderboard = Arc::clone(&leaderboard);
        let stream_schedule = Arc::clone(&stream_schedule);
        let platform_polls = Arc::clone(&platform_polls);
        let supervisor = Arc::clone(&supervisor);
        let kill_map = Arc::clone(&kill_map);
        let cmd_registry = Arc::clone(&cmd_registry);
        let command_aliases = command_aliases.clone();
        let pin_gate = pin_gate.clone();
        let shutdown = Arc::clone(&shutdown);
        tokio::spawn(async move {
            // The permit is held for the connection's lifetime (dropping it
            // frees a slot in the connection ceiling).
            let _permit = permit;
            // Bound the TLS handshake: a client that connects but never
            // completes it must not squat a task (and a connection slot)
            // forever.
            match tokio::time::timeout(
                Duration::from_secs(bounds.handshake_timeout_secs as u64),
                tls_acceptor.accept(stream),
            )
            .await
            {
                Ok(Ok(tls_stream)) => {
                    log_event_broadcast(&ui_state, format!("TLS connection from {}", address));
                    if let Err(error) = handle_connection(
                        tls_stream,
                        peer_loopback,
                        peer_ip,
                        pin_gate,
                        bounds,
                        config_state,
                        modules,
                        ui_state.clone(),
                        auth_store,
                        module_registry,
                        orchestrator,
                        db,
                        discovered_registry,
                        user_db_client,
                        prompt_routes,
                        channel_stats,
                        stream_override,
                        status_notices,
                        events,
                        module_metrics,
                        stats_db,
                        config_sync,
                        leaderboard,
                        stream_schedule,
                        platform_polls,
                        supervisor,
                        kill_map,
                        cmd_registry,
                        command_aliases,
                        shutdown,
                    )
                    .await
                    {
                        log_event_broadcast(
                            &ui_state,
                            format!("Connection error from {}: {}", address, error),
                        );
                    }
                }
                Ok(Err(e)) => {
                    // Plain ws:// (or a bogus handshake) lands here.
                    log_event_broadcast(
                        &ui_state,
                        format!("Rejected non-TLS connection from {}: {}", address, e),
                    );
                }
                Err(_) => {
                    log_event_broadcast(
                        &ui_state,
                        format!("TLS handshake timed out from {}", address),
                    );
                }
            }
        });
    }

    // Stop the iroh node transport and node-link listener (if enabled) before
    // draining connections.
    #[cfg(feature = "iroh-transport")]
    if let Some(handle) = iroh_handle.take() {
        handle.shutdown().await;
    }
    if let Some(handle) = node_listener.take() {
        handle.shutdown().await;
    }

    // ── Graceful exit ─────────────────────────────────────────────────────
    // The listener is closed, so nothing new can connect; the connection tasks
    // still hold their sockets. Wait for the answer to the shutdown request to
    // be confirmed on the wire before the process goes away — the 5s bound is a
    // backstop, not the plan: the answer is normally written in the very next
    // loop iteration of the connection that asked.
    if shutdown_from_control_surface
        && tokio::time::timeout(Duration::from_secs(5), shutdown.wait_answered())
            .await
            .is_err()
    {
        log_event_broadcast(
            &ui_state,
            "WARN: shutdown: the response could not be confirmed on the socket within 5s — exiting anyway",
        );
    }
    // Close any open stream so its attendance is flushed and its streak
    // persisted before the process goes away. Best-effort: a DB hiccup must not
    // turn a clean exit into a crash.
    {
        let updated = orchestrator
            .stream_tracker
            .lock()
            .unwrap()
            .close_stream(crate::stream_rewards::now_ms());
        for (user, last_stream_uuid, streak_count) in updated {
            let _ = db
                .upsert_stream_streak(&user, &last_stream_uuid, streak_count)
                .await;
        }
    }
    // Tell every connected module the engine is going away, so each can decide
    // to shut itself down gracefully instead of looping on a dead engine. The
    // module is free to honour this (exit) or ignore it — the engine only makes
    // the request (proto `Shutdown`). Best-effort; a closed sender is skipped.
    {
        let reason = "engine shutting down".to_string();
        let senders: HashMap<String, tokio::sync::mpsc::Sender<ContainerForModule>> = {
            let s = orchestrator.module_senders.lock().await;
            s.clone()
        };
        let sessions = auth_store.values();
        let mut notified = 0usize;
        for session in sessions {
            if let Some(tx) = senders.get(&session.module_name) {
                let container = ContainerForModule {
                    version: 3,
                    auth_token: session.auth_token.clone(),
                    module_instance_uuid7: session.instance_uuid7.clone(),
                    payload: Some(ModulePayload::Shutdown(cockatiel_protobuf::Shutdown {
                        reason: reason.clone(),
                    })),
                };
                if tx.try_send(container).is_ok() {
                    notified += 1;
                }
            }
        }
        if notified > 0 {
            log_event_broadcast(
                &ui_state,
                format!("[engine] asked {notified} module(s) to shut down"),
            );
        }
        // Brief grace period so modules can honour the Shutdown payload and
        // exit before we signal their process groups.
        tokio::time::sleep(Duration::from_millis(250)).await;
    }
    // Stop and reap every supervised module child: TERM its process group,
    // wait the grace period, then KILL any straggler. Without this a module
    // (notably web-chat / its avatar server) survives as an orphan holding its
    // ports after the engine exits. Connected-but-unsupervised modules (e.g.
    // terminal modules launched through an emulator wrapper) got the Shutdown
    // payload above and are also reaped on the next startup.
    {
        let stopped = {
            let mut sup = supervisor.lock().unwrap();
            let count = sup.len();
            sup.stop_all();
            count
        };
        if stopped > 0 {
            log_event_broadcast(
                &ui_state,
                format!("[engine] stopped {stopped} supervised module process(es)"),
            );
        }
    }
    // Written as an ordinary shutdown, not a crash: the TUI supervisor sees a
    // clean exit status, and its own restart policy (not this one) decides
    // whether the engine comes back.
    log_event_broadcast(
        &ui_state,
        "[engine] shutdown complete — exiting cleanly (a restart comes back paused; nothing is lost while paused)",
    );
    println!("[Cockatiel] engine shutdown: exiting cleanly");
    // `exit`, not a `return`: unwinding the runtime would tear down the turso
    // connection and every spawned task, and a panic in a Drop on the way out
    // would turn a clean exit into a non-zero one.
    std::process::exit(0);
}

/// Monotonic id identifying the socket a session is currently bound to. A
/// reconnect claims a session under a new id; a stale socket's cleanup can
/// then detect it no longer owns the session and must not evict it.
static NEXT_SOCKET_TOKEN: AtomicU32 = AtomicU32::new(1);

/// Send a WebSocket message with a bounded wait so a wedged socket can't stall
/// the connection task indefinitely. A timeout (or a send error) is treated as
/// a send failure — callers decide whether to `?`/break and let cleanup run.
async fn bounded_ws_send<S>(
    websocket: &mut WebSocketStream<S>,
    msg: WsMessage,
    timeout_secs: u32,
) -> Result<(), Box<dyn std::error::Error>>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    match tokio::time::timeout(
        Duration::from_secs(timeout_secs as u64),
        websocket.send(msg),
    )
    .await
    {
        Ok(Ok(())) => Ok(()),
        Ok(Err(e)) => Err(e.into()),
        Err(_) => Err("outbound WebSocket send timed out".into()),
    }
}

/// The same bounded send, for a `Sink` half rather than a whole
/// `WebSocketStream`. The connection loop splits its socket so a dedicated
/// writer task owns the sink and keeps draining the outbound channel while the
/// read loop is busy — a handler blocked on a slow timeline query must never be
/// able to stall the drain.
async fn bounded_sink_send<Si>(
    sink: &mut Si,
    msg: WsMessage,
    timeout_secs: u32,
) -> Result<(), Box<dyn std::error::Error>>
where
    Si: futures_util::Sink<WsMessage> + Unpin,
    Si::Error: std::error::Error + Send + Sync + 'static,
{
    match tokio::time::timeout(Duration::from_secs(timeout_secs as u64), sink.send(msg)).await {
        Ok(Ok(())) => Ok(()),
        Ok(Err(e)) => Err(Box::new(e)),
        Err(_) => Err("outbound WebSocket send timed out".into()),
    }
}

async fn handle_connection<S>(
    stream: S,
    peer_loopback: bool,
    peer_ip: std::net::IpAddr,
    pin_gate: PinGate,
    bounds: EngineBounds,
    config_state: Arc<Mutex<ConfigState>>,
    modules: Arc<Mutex<HashMap<String, ModuleInfo>>>,
    ui_state: Arc<Mutex<EngineState>>,
    auth_store: AuthStore,
    module_registry: ModuleRegistryPersistence,
    orchestrator: PipelineOrchestrator,
    db: DatabaseManager,
    discovered_registry: Arc<Mutex<ModuleRegistry>>,
    user_db_client: SharedUserDbClient,
    prompt_routes: SharedPromptRoutes,
    channel_stats: SharedChannelStats,
    stream_override: SharedStreamOverride,
    status_notices: SharedStatusNotices,
    events: SharedEvents,
    module_metrics: SharedModuleMetrics,
    stats_db: crate::stats::SharedStatsDb,
    config_sync: crate::config_sync::SharedConfigSync,
    leaderboard: queries::SharedLeaderboard,
    stream_schedule: queries::SharedStreamSchedule,
    platform_polls: SharedPlatformPolls,
    supervisor: SharedSupervisor,
    kill_map: Arc<tokio::sync::Mutex<HashMap<String, tokio::sync::watch::Sender<bool>>>>,
    cmd_registry: Arc<Mutex<CommandRegistry>>,
    command_aliases: CommandAliases,
    shutdown: SharedShutdown,
) -> Result<(), Box<dyn std::error::Error>>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
{
    let socket_token = NEXT_SOCKET_TOKEN.fetch_add(1, Ordering::Relaxed);
    let mut websocket = accept_async_with_config(
        stream,
        Some(WebSocketConfig {
            max_message_size: Some(bounds.max_message_bytes),
            max_frame_size: Some(bounds.max_message_bytes),
            ..Default::default()
        }),
    )
    .await?;
    let (tx, mut rx) =
        tokio::sync::mpsc::channel::<ContainerForModule>(bounds.module_outbound_channel_capacity);

    // Loopback status is computed from the pre-TLS peer address (passed in) —
    // a TlsStream doesn't expose peer_addr directly.

    // ── Await ConnectionRequest ─────────────────────────────────────────
    // Bound the wait for the first message: a client that connects (TLS done)
    // but never speaks must not squat the connection task (or a slot) forever.
    let first_msg = match tokio::time::timeout(
        Duration::from_secs(bounds.handshake_timeout_secs as u64),
        websocket.next(),
    )
    .await
    {
        Ok(Some(msg)) => msg,
        Ok(None) | Err(_) => return Ok(()),
    };
    let first_msg = first_msg?;
    let WsMessage::Binary(data) = first_msg else {
        log_event_broadcast(&ui_state, "Rejected: first message was not binary");
        return Ok(());
    };

    let container = ContainerForEngine::decode(data.as_ref())?;
    if container.version != cockatiel_proto::PROTOCOL_VERSION {
        log_event(
            &ui_state,
            format!(
                "Rejected: '{}' speaks protocol {}; this engine requires {}",
                container.module_name,
                container.version,
                cockatiel_proto::PROTOCOL_VERSION
            ),
        );
        return Ok(());
    }

    let Some(EnginePayload::ConnectionRequest(request)) = container.payload.as_ref() else {
        log_event(
            &ui_state,
            format!(
                "Rejected: first message from '{}' was not a ConnectionRequest",
                container.module_name
            ),
        );
        log_to_timeline(
            &db,
            "module_reject",
            &container.module_name,
            "first message was not a ConnectionRequest",
        )
        .await;
        return Ok(());
    };

    // Reject anything the module pipelined BEFORE it was authorized: the module
    // must wait for its ConnectionRequestReturn (token) before sending anything.
    // This runs BEFORE the return is sent, so a well-behaved module's first
    // payload — which it sends only after receiving the return — is never
    // discarded. (It used to run AFTER the return, which raced: a module that
    // registered commands immediately after connecting had them dropped, so the
    // engine never learned which commands it owned.)
    for _ in 0..32 {
        match tokio::time::timeout(std::time::Duration::from_millis(40), websocket.next()).await {
            Ok(Some(Ok(WsMessage::Binary(_)))) => {
                log_event_broadcast(
                    &ui_state,
                    format!(
                        "Discarded payload from '{}' sent before authorization",
                        container.module_name
                    ),
                );
                // keep draining — the module may have pipelined several.
            }
            _ => break,
        }
    }

    // ── Check if this is a reconnection (has auth_token) or new (has PIN) ──

    // These will be set by either branch. `module_name` is the name the client
    // presents (it binds the auth token); `route_name` is the name the engine
    // routes/bookkeeps under — equal to `module_name` unless a genuine clash was
    // given an incremented name (`score-messages-2`).
    let module_name;
    let assigned_uuid;
    let route_name: String;

    // A control surface (the TUI) persists its engine identity across restarts,
    // so after an engine restart its stored auth token is stale and would fail
    // `verify_token`. Rather than wedge it in a reject/reconnect loop, fall back
    // to PIN verification and treat it as a fresh connection — the PIN is the
    // durable secret. (Regular modules never replay a stored identity, so this
    // only ever triggers for the control surface.)
    let stale_control_surface = !container.auth_token.is_empty()
        && !auth_store.verify_token(
            &container.module_instance_uuid7,
            &container.auth_token,
            &container.module_name,
        )
        && is_control_surface(&effective_permissions(
            &discovered_registry.lock().unwrap(),
            &container.module_name,
        ))
        && verify_pin(request.pin, config::get_pin(&config_state));

    if !container.auth_token.is_empty() && !stale_control_surface {
        // Reconnection: verify auth token AND that the claimed module name
        // matches the name the token was issued to.
        let token_valid = auth_store.verify_token(
            &container.module_instance_uuid7,
            &container.auth_token,
            &container.module_name,
        );
        if !token_valid {
            log_event(
                &ui_state,
                format!(
                    "Rejected: invalid auth token from '{}'",
                    container.module_name
                ),
            );
            log_to_timeline(
                &db,
                "module_reject",
                &container.module_name,
                "invalid auth token",
            )
            .await;
            websocket.close(None).await?;
            return Ok(());
        }
        log_event(
            &ui_state,
            format!(
                "Reconnected: {} [{}]",
                container.module_name, container.module_instance_uuid7
            ),
        );
        module_name = container.module_name.clone();
        assigned_uuid = container.module_instance_uuid7.clone();
        // Route under the name the session was registered with (an incremented
        // `name-2` if it originally hit a clash), not the client's claimed name.
        route_name = auth_store
            .get(&assigned_uuid)
            .map(|s| s.module_name)
            .unwrap_or_else(|| container.module_name.clone());
        // Drop any dead sessions that still carry this client name so the module
        // list does not accumulate ghosts of the same module across reconnects.
        auth_store.remove_other_sessions_named(&module_name, &assigned_uuid);
        let reconnect_now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_millis() as i64;
        auth_store.update_activity(&assigned_uuid, reconnect_now);
        // A reconnect may arrive from a different interface — refresh the
        // recorded loopback status.
        auth_store.set_peer_loopback(&assigned_uuid, peer_loopback);
        // Bind the session to THIS socket: the old socket's disconnect
        // cleanup will see a mismatched socket_token and must not evict it.
        auth_store.claim_socket(&assigned_uuid, socket_token, reconnect_now);
        // If the old socket's cleanup already removed the session, rebuild it
        // as authenticated — the JWT is valid and bound to this module, and
        // position/priority ride along on the ConnectionRequest.
        if auth_store.get(&assigned_uuid).is_none() {
            let position = process_position_to_string(
                ProcessPosition::try_from(request.process_position)
                    .unwrap_or(ProcessPosition::Unspecified),
            );
            auth_store.insert(AuthSession {
                module_name: container.module_name.clone(),
                instance_uuid7: assigned_uuid.clone(),
                auth_token: container.auth_token.clone(),
                position,
                priority: request.priority as i32,
                authenticated: true,
                connected_at: Some(reconnect_now),
                shutdown_at: None,
                last_activity_ms: reconnect_now,
                last_probe_at_ms: 0,
                probe_deadline_ms: 0,
                ping_ms: 0,
                ping_sent_at_ms: 0,
                unresponsive: false,
                peer_loopback,
                socket_token,
            });
        }

        // Ack the handshake exactly like the PIN path does: a reconnecting
        // client (the TUI reconnects with its persisted token + uuid) waits for
        // a ConnectionRequestReturn before entering its read loop. Without it,
        // the TUI's handshake never completes and it reconnects forever.
        let response = ContainerForModule {
            version: 3,
            auth_token: container.auth_token.clone(),
            module_instance_uuid7: assigned_uuid.clone(),
            payload: Some(ModulePayload::ConnectionRequestReturn(
                cockatiel_protobuf::ConnectionRequestReturn {
                    new_port: 0,
                    module_instance_uuid7: assigned_uuid.clone(),
                    ..Default::default()
                },
            )),
        };
        let mut bytes = Vec::new();
        response.encode(&mut bytes)?;
        bounded_ws_send(
            &mut websocket,
            WsMessage::Binary(bytes),
            bounds.send_timeout_secs,
        )
        .await?;
    } else {
        if stale_control_surface {
            log_event(
                &ui_state,
                format!(
                    "Control surface '{}' presented a stale token — accepting via PIN",
                    container.module_name
                ),
            );
        }
        // New connection: validate PIN (throttled per (peer IP, module name) —
        // 5 consecutive failures lock that identity out for 60s). Keying by
        // identity rather than IP keeps one bad module from locking out every
        // other loopback peer (the TUI included).
        if !pin_gate.check(peer_ip, &container.module_name) {
            log_event(
                &ui_state,
                format!("PIN locked out for {} ({})", peer_ip, container.module_name),
            );
            let response = ContainerForModule {
                version: 3,
                auth_token: String::new(),
                module_instance_uuid7: String::new(),
                payload: Some(ModulePayload::ConnectionRequestReturn(
                    cockatiel_protobuf::ConnectionRequestReturn {
                        new_port: 0,
                        module_instance_uuid7: String::new(),
                        ..Default::default()
                    },
                )),
            };
            let mut bytes = Vec::new();
            response.encode(&mut bytes)?;
            bounded_ws_send(
                &mut websocket,
                WsMessage::Binary(bytes),
                bounds.send_timeout_secs,
            )
            .await?;
            websocket.close(None).await?;
            return Ok(());
        }
        if !verify_pin(request.pin, config::get_pin(&config_state)) {
            pin_gate.record_failure(peer_ip, &container.module_name);
            log_event(
                &ui_state,
                format!("Rejected: invalid PIN from '{}'", container.module_name),
            );
            log_to_timeline(&db, "module_reject", &container.module_name, "invalid PIN").await;
            let response = ContainerForModule {
                version: 3,
                auth_token: String::new(),
                module_instance_uuid7: String::new(),
                payload: Some(ModulePayload::ConnectionRequestReturn(
                    cockatiel_protobuf::ConnectionRequestReturn {
                        new_port: 0,
                        module_instance_uuid7: String::new(),
                        ..Default::default()
                    },
                )),
            };
            let mut bytes = Vec::new();
            response.encode(&mut bytes)?;
            bounded_ws_send(
                &mut websocket,
                WsMessage::Binary(bytes),
                bounds.send_timeout_secs,
            )
            .await?;
            websocket.close(None).await?;
            return Ok(());
        }
        pin_gate.record_success(peer_ip, &container.module_name);

        // Containment: reject the placeholder "unnamed_module" identity. The
        // client defaults to it when no name is configured, and if two modules
        // ever connected under it they would silently share one routing slot
        // and one JWT. The supervisor always passes --name; a module connecting
        // with a blank/placeholder name is a misconfiguration.
        let claimed = container.module_name.trim();
        if claimed.is_empty() || claimed == "unnamed_module" {
            log_event(
                &ui_state,
                format!(
                    "Rejected: module connected without a valid name ('{}'). The supervisor passes --name.",
                    container.module_name
                ),
            );
            log_to_timeline(
                &db,
                "module_reject",
                claimed,
                "blank/unnamed module identity",
            )
            .await;
            let response = ContainerForModule {
                version: 3,
                auth_token: String::new(),
                module_instance_uuid7: String::new(),
                payload: Some(ModulePayload::ConnectionRequestReturn(
                    cockatiel_protobuf::ConnectionRequestReturn {
                        new_port: 0,
                        module_instance_uuid7: String::new(),
                        ..Default::default()
                    },
                )),
            };
            let mut bytes = Vec::new();
            response.encode(&mut bytes)?;
            bounded_ws_send(
                &mut websocket,
                WsMessage::Binary(bytes),
                bounds.send_timeout_secs,
            )
            .await?;
            websocket.close(None).await?;
            return Ok(());
        }

        module_name = container.module_name.clone();
        let requested_uuid = request.module_instance_uuid7.clone();
        let mut position = process_position_to_string(
            ProcessPosition::try_from(request.process_position)
                .unwrap_or(ProcessPosition::Unspecified),
        );
        let priority = request.priority as i32;

        // Trust the NORMALIZED manifest capability over the requested
        // process_position at approval time: adapters (twitch/kick/youtube/
        // discord) declare `capabilities: "input"` in their manifests while
        // their client config requests process_position=Preprocess, which
        // would otherwise land them in preprocessModules (redundantly with
        // inputs) and spam the stage-mismatch warning on every boot. When the
        // manifest declares a known stage, that stage wins for the registration
        // (AuthSession, module_registry, config.json). Unknown/empty
        // capabilities keep the requested position.
        let requested_position = position.clone();
        let manifest_capability = discovered_registry
            .lock()
            .unwrap()
            .get(&module_name)
            .map(|m| m.manifest.capabilities.trim().to_lowercase())
            .unwrap_or_default();
        if !manifest_capability.is_empty() {
            let manifest_position = normalize_capability(&manifest_capability);
            if matches!(
                manifest_position.as_str(),
                "input" | "preprocess" | "inprocess" | "postprocess"
            ) {
                position = manifest_position;
                log_event_broadcast(
                    &ui_state,
                    format!(
                        "[{}] registered as {} (manifest capability) instead of requested {}",
                        module_name, position, requested_position
                    ),
                );
            }
        }

        assigned_uuid = {
            let mods = modules.lock().unwrap();
            if requested_uuid.is_empty() || mods.contains_key(&requested_uuid) {
                loop {
                    let id = Uuid::now_v7().to_string();
                    if !mods.contains_key(&id) {
                        break id;
                    }
                }
            } else {
                requested_uuid.clone()
            }
        };

        // Approve known/auto-authed modules outright. Two different trust
        // models apply:
        //  - Control-surface names (cockatiel-tui, -test-runner,
        //    -audit-viewer): auto-approved ONLY when the connecting module
        //    presents the exact instance uuid the engine pinned for that name
        //    (a PIN-holder must not mint a control-surface identity by name
        //    alone). EXCEPTION: the very first registration of such a name
        //    (fresh-install bootstrap) is auto-approved so the TUI can connect
        //    once and approve everyone else — after that registration the uuid
        //    is pinned.
        //  - Regular registered modules: name-only auto-approval. The client
        //    SDK connects FIRST-CONTACT with a fresh uuid and empty auth_token
        //    on every reconnect (it never replays a stored identity), so
        //    requiring the pinned uuid here would break every module reconnect.
        // Everything else goes through a Prompt routed to connected modules
        // (e.g. the TUI); if no UI is connected, fall back to an interactive
        // terminal prompt.
        // Refresh the registry first: the TUI may have registered this module
        // at runtime (e.g. a duplicated module) since the engine booted.
        module_registry.refresh();
        let registry_entry = module_registry.find(&module_name);
        let caller_permissions =
            effective_permissions(&discovered_registry.lock().unwrap(), &module_name);
        let auto_approve = if is_always_trusted(&caller_permissions) {
            // Control-surface names: only the pinned instance uuid may auto-approve
            // (a PIN-holder must not mint a control-surface identity by name alone),
            // EXCEPT on the very first registration of such a name (fresh-install
            // bootstrap so the TUI can connect once and approve everyone else).
            let uuid_matches = registry_entry
                .as_ref()
                .map(|e| e.instance_uuid7 == assigned_uuid)
                .unwrap_or(false);
            uuid_matches || registry_entry.is_none()
        } else {
            // Regular registered module: name-only auto-approval. The client SDK
            // connects first-contact with a fresh uuid on EVERY reconnect (it never
            // replays a stored identity), so requiring the pinned uuid here would
            // break every module reconnect.
            module_registry.is_known_and_auto_auth(&module_name)
        };
        let mut approval_timed_out = false;
        let approved = if auto_approve {
            log_event_broadcast(&ui_state, format!("Auto-approving {}", module_name));
            true
        } else {
            match prompt_user_to_allow(
                &module_name,
                &assigned_uuid,
                &position,
                priority as u32,
                &orchestrator.module_senders,
                &prompt_routes,
                &ui_state,
                &discovered_registry,
            )
            .await
            {
                ApprovalDecision::Approved => true,
                ApprovalDecision::Denied => false,
                ApprovalDecision::TimedOut => {
                    approval_timed_out = true;
                    false
                }
                ApprovalDecision::NoUi => {
                    let auth_info = prompts::ModuleAuthInfo {
                        name: module_name.clone(),
                        instance_uuid7: assigned_uuid.clone(),
                        position: position.clone(),
                        priority: priority as u32,
                    };
                    prompts::prompt_user_to_auth_module(&auth_info).await
                }
            }
        };

        if !approved {
            // A timeout is still a rejection (fail closed), but report it as a
            // timeout rather than blaming the operator for denying it.
            let (report, timeline_reason) =
                approval_rejection_report(&module_name, approval_timed_out);
            log_event_broadcast(&ui_state, report);
            log_to_timeline(&db, "module_reject", &module_name, timeline_reason).await;
            let response = ContainerForModule {
                version: 3,
                auth_token: String::new(),
                module_instance_uuid7: String::new(),
                payload: Some(ModulePayload::ConnectionRequestReturn(
                    cockatiel_protobuf::ConnectionRequestReturn {
                        new_port: 0,
                        module_instance_uuid7: String::new(),
                        ..Default::default()
                    },
                )),
            };
            let mut bytes = Vec::new();
            response.encode(&mut bytes)?;
            bounded_ws_send(
                &mut websocket,
                WsMessage::Binary(bytes),
                bounds.send_timeout_secs,
            )
            .await?;
            websocket.close(None).await?;
            return Ok(());
        }

        // Enforce ONE live connection per module name. A new connection whose
        // name already has a LIVE incumbent from a different instance TAKES OVER:
        // the incumbent is closed (evicted) and the newcomer owns the slot. This
        // makes module RESTART/reconnect robust — the supervisor may relaunch a
        // module whose old socket is half-open or whose old process lingers, and
        // the new process must be able to claim the name rather than be rejected
        // into a restart loop. Exactly one connection is live either way (the
        // evicted one's socket is closed now). A reconnect whose old sender is
        // already CLOSED simply reuses the name and slot.
        let live_incumbent = {
            let senders = orchestrator.module_senders.lock().await;
            let owners = orchestrator.slot_owner.lock().await;
            match senders.get(&module_name) {
                Some(s) if !s.is_closed() => owners.get(&module_name).cloned(),
                _ => None,
            }
        };
        if let Some(inc) = live_incumbent.filter(|inc| inc != &assigned_uuid) {
            // Close the incumbent socket so only this connection stays live.
            let kill = kill_map.lock().await.get(&inc).cloned();
            if let Some(kill) = kill {
                let _ = kill.send(true);
            }
            // Free the name so THIS connection takes the slot (the evicted
            // socket's async cleanup sees a different owner and leaves it).
            {
                let mut senders = orchestrator.module_senders.lock().await;
                let mut owners = orchestrator.slot_owner.lock().await;
                senders.remove(&module_name);
                owners.remove(&module_name);
            }
            log_event_broadcast(
                &ui_state,
                format!(
                    "Replacing connection for '{}' — evicting [{}] so only one instance is live",
                    module_name, inc
                ),
            );
        }
        route_name = module_name.clone();
        // The module is (re)connecting, so it is no longer suppressed: clear
        // its name from the transient removed-modules file. This is what makes
        // a TUI delete recoverable — the supervisor restarts the process, this
        // reconnect re-initialises it, and its row comes back.
        let _ = removed_modules::clear_name(
            &removed_modules::removed_modules_path(&config_state),
            &module_name,
        );
        // Drop any dead session rows still carrying this name (a previous
        // socket whose cleanup lagged) so the module list never accumulates
        // ghosts of the same module.
        auth_store.remove_other_sessions_named(&module_name, &assigned_uuid);

        let auth_token = auth_store.generate_token(&assigned_uuid, &module_name);
        let now_ms = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_millis() as i64;

        auth_store.insert(AuthSession {
            module_name: route_name.clone(),
            instance_uuid7: assigned_uuid.clone(),
            auth_token: auth_token.clone(),
            position: position.clone(),
            priority,
            authenticated: true,
            connected_at: Some(now_ms),
            shutdown_at: None,
            last_activity_ms: now_ms,
            last_probe_at_ms: 0,
            probe_deadline_ms: 0,
            ping_ms: 0,
            ping_sent_at_ms: 0,
            unresponsive: false,
            peer_loopback,
            socket_token,
        });

        module_registry.register(module_registry::RegisteredModule {
            name: route_name.clone(),
            instance_uuid7: assigned_uuid.clone(),
            position: position.clone(),
            priority,
            auto_auth: true,
            auth_token: auth_token.clone(),
        });

        config::add_module_to_config(&config_state, &module_name, &position, priority);
        warn_stage_capability_mismatch(&module_name, &discovered_registry, &ui_state);

        log_event_broadcast(
            &ui_state,
            format!("Approved: {} on {}", route_name, position),
        );
        log_to_timeline(
            &db,
            "module_connect",
            &route_name,
            &format!("approved on '{}' [{}]", position, assigned_uuid),
        )
        .await;

        let response = ContainerForModule {
            version: 3,
            auth_token: auth_token.clone(),
            module_instance_uuid7: assigned_uuid.clone(),
            payload: Some(ModulePayload::ConnectionRequestReturn(
                cockatiel_protobuf::ConnectionRequestReturn {
                    new_port: 0,
                    module_instance_uuid7: assigned_uuid.clone(),
                    ..Default::default()
                },
            )),
        };
        let mut bytes = Vec::new();
        response.encode(&mut bytes)?;
        bounded_ws_send(
            &mut websocket,
            WsMessage::Binary(bytes),
            bounds.send_timeout_secs,
        )
        .await?;
    }

    let instance_uuid7 = assigned_uuid;

    // Register module sender for pipeline routing under `route_name` (the
    // incremented name for a clash, else the client name). A genuine clash was
    // given its own name above, so this is normally a free slot; `should_shadow`
    // still guards a same-name race where a live incumbent from a DIFFERENT
    // instance holds the slot. A reconnect of the SAME instance always takes it.
    {
        let mut senders = orchestrator.module_senders.lock().await;
        let mut slot_owner = orchestrator.slot_owner.lock().await;
        let same_instance = slot_owner
            .get(&route_name)
            .map(|o| o == &instance_uuid7)
            .unwrap_or(false);
        let live_incumbent = senders
            .get(&route_name)
            .map(|s| !s.is_closed())
            .unwrap_or(false);
        if crate::pipeline::should_shadow(live_incumbent, same_instance) {
            let current_owner = slot_owner
                .get(&route_name)
                .cloned()
                .unwrap_or_else(|| "unknown".to_string());
            log_event_broadcast(
                &ui_state,
                format!(
                    "Duplicate connection for '{}' accepted as shadow — routing slot retained by [{}]",
                    route_name, current_owner
                ),
            );
        } else {
            senders.insert(route_name.clone(), tx.clone());
            slot_owner.insert(route_name.clone(), instance_uuid7.clone());
        }
    }

    // Register a kill switch so the probe task can close this connection
    // (running the normal cleanup) when the module goes unresponsive.
    let (kill_tx, mut kill_rx) = tokio::sync::watch::channel(false);
    kill_map
        .lock()
        .await
        .insert(instance_uuid7.clone(), kill_tx);

    // Split the socket so a dedicated writer task owns the sink and keeps
    // draining the outbound channel while the read loop is busy. A connection
    // handler that blocks for seconds on a slow timeline query (the timeline DB
    // is a single connection behind one mutex) otherwise cannot reach its own
    // outbound drain; the channel then fills and query responses and prompts to
    // the UI are dropped. Decoupling the write half — the same shape the TUI's
    // own ws_client uses — makes drops caused by a stalled reader impossible.
    let (mut ws_sink, mut ws_reader) = websocket.split();
    // Set once this connection has queued the answer to an accepted
    // `engine_shutdown` request. The writer checks it after each frame lands.
    let shutdown_flush = Arc::new(AtomicBool::new(false));
    let writer_flush = Arc::clone(&shutdown_flush);
    let writer_shutdown = shutdown.clone();
    let writer_timeout = bounds.send_timeout_secs;
    let writer_outbound_flushes = Arc::clone(&orchestrator.outbound_flushes);
    let (writer_done_tx, mut writer_done_rx) = tokio::sync::oneshot::channel::<()>();
    let writer = tokio::spawn(async move {
        // Dropped when this task exits, resolving `writer_done_rx` so the read
        // loop learns the socket is gone even if it is parked on a read.
        let _keep = writer_done_tx;
        while let Some(outbound) = rx.recv().await {
            // Internal flush barrier: never encode/write it. Reaching it means
            // every frame queued before it has already been written.
            if let Some(id) = crate::pipeline::flush_sentinel_id(&outbound) {
                crate::pipeline::complete_flush(&writer_outbound_flushes, id);
                continue;
            }
            let mut bytes = Vec::new();
            if outbound.encode(&mut bytes).is_err() {
                continue;
            }
            if bounded_sink_send(&mut ws_sink, WsMessage::Binary(bytes), writer_timeout)
                .await
                .is_err()
            {
                break;
            }
            // The frame landed. If this was the answer to an accepted shutdown
            // request, the caller now has it — release the process exit.
            if writer_flush.swap(false, Ordering::SeqCst) {
                writer_shutdown.mark_answered();
            }
        }
        let _ = ws_sink.close().await;
    });

    // Replay the current event registry to this newly connected module so an
    // event window sees existing events immediately. Each stored event is sent
    // as a normal EventUpdate container; the writer task is already draining
    // the channel, so up to the channel capacity can be queued without loss.
    {
        let initial_events = events.lock().unwrap().snapshot();
        let initial_auth_token = auth_store
            .get(&instance_uuid7)
            .map(|s| s.auth_token)
            .unwrap_or_default();
        for update in initial_events {
            let frame = ContainerForModule {
                version: 3,
                auth_token: initial_auth_token.clone(),
                module_instance_uuid7: instance_uuid7.clone(),
                payload: Some(ModulePayload::EventUpdate(update)),
            };
            match tokio::time::timeout(Duration::from_millis(500), tx.send(frame)).await {
                Ok(Ok(())) => {}
                _ => break,
            }
        }
    }

    // Replay any pending config-sync conflict prompts to this new connection so
    // a UI that connects after a conflict still sees it.
    for prompt in config_sync.pending_prompts() {
        let frame = ContainerForModule {
            version: 3,
            auth_token: auth_store
                .get(&instance_uuid7)
                .map(|s| s.auth_token)
                .unwrap_or_default(),
            module_instance_uuid7: instance_uuid7.clone(),
            payload: Some(ModulePayload::Prompt(prompt)),
        };
        match tokio::time::timeout(Duration::from_millis(500), tx.send(frame)).await {
            Ok(Ok(())) => {}
            _ => break,
        }
    }

    loop {
        tokio::select! {
                    incoming = ws_reader.next() => {
                        let Some(incoming) = incoming else {
                            break;
                        };

                        let message = match incoming {
                            Ok(m) => m,
                            Err(e) => {
                                log_event_broadcast(&ui_state, format!("Connection error: {}", e));
                                break;
                            }
                        };
                        let WsMessage::Binary(data) = message else {
                            continue;
                        };

                        let container = match ContainerForEngine::decode(data.as_ref()) {
                            Ok(c) => c,
                            Err(e) => {
                                log_event_broadcast(&ui_state, format!("Decode error: {}", e));
                                break;
                            }
                        };
                        if container.version != cockatiel_proto::PROTOCOL_VERSION {
                            log_event_broadcast(
                                &ui_state,
                                format!(
                                    "Severed: protocol {} from '{}' (requires {})",
                                    container.version,
                                    container.module_name,
                                    cockatiel_proto::PROTOCOL_VERSION
                                ),
                            );
                            break;
                        }

                        // Auth check on every message: the token must be valid AND
                        // bound to the name the container claims (name-trust: a valid
                        // token can't be replayed under a trusted module name), AND the
                        // session must actually be authenticated/authorized. Anything
                        // else is rejected outright — no payload is processed without
                        // valid auth.
                        if container.module_instance_uuid7 != instance_uuid7
                            || !auth_store.is_socket_owner(&instance_uuid7, socket_token)
                            || !auth_store.verify_token(
                                &container.module_instance_uuid7,
                                &container.auth_token,
                                &container.module_name,
                            )
                            || !auth_store.is_authenticated(&container.module_instance_uuid7)
                        {
                            log_event(
                                &ui_state,
                                format!(
                                    "Severed: invalid auth from '{}' ({})",
                                    container.module_name, container.module_instance_uuid7
                                ),
                            );
                            // Break (not an early return): the disconnect cleanup
                            // below aborts the writer task and unregisters this
                            // socket's slot.
                            break;
                        }

                        // Any valid container proves the module is alive (this also
                        // clears a pending probe window).
                        let activity_now = std::time::SystemTime::now()
                            .duration_since(std::time::UNIX_EPOCH)
                            .unwrap()
                            .as_millis() as i64;
                        auth_store.update_activity(&container.module_instance_uuid7, activity_now);

                        match container.payload {
                            Some(EnginePayload::ConnectionRequest(_)) => {
                                log_event_broadcast(&ui_state, "Ignoring ConnectionRequest from authenticated module");
                            }
                            Some(EnginePayload::AuthVerify(_)) => {
                                // Liveness/latency probe response. The generic
                                // per-message auth check above already verified the
                                // token and refreshed last_activity; record RTT if a
                                // latency ping was outstanding.
                                auth_store.record_ping_response(
                                    &container.module_instance_uuid7,
                                    activity_now,
                                );
                            }
                            Some(EnginePayload::ModuleConfigSync(ref req)) => {
                                let online: std::collections::HashSet<String> = {
                                    let senders = orchestrator.module_senders.lock().await;
                                    senders
                                        .iter()
                                        .filter(|(_, s)| !s.is_closed())
                                        .map(|(n, _)| n.clone())
                                        .collect()
                                };
                                let caller = if route_name.trim().is_empty() {
                                    module_name.as_str()
                                } else {
                                    route_name.as_str()
                                };
                                let (ack, prompt_opt) = config_sync
                                    .process_request(&config_state, caller, req, &online)
                                    .await;
                                if let Some(prompt) = prompt_opt {
                                    let forward = ContainerForModule {
                                        version: 3,
                                        auth_token: container.auth_token.clone(),
                                        module_instance_uuid7: container.module_instance_uuid7.clone(),
                                        payload: Some(ModulePayload::Prompt(prompt)),
                                    };
                                    let senders: Vec<tokio::sync::mpsc::Sender<ContainerForModule>> = {
                                        let senders = orchestrator.module_senders.lock().await;
                                        senders.values().cloned().collect()
                                    };
                                    for sender in senders {
                                        if sender.try_send(forward.clone()).is_err() {
                                            let _ = tokio::time::timeout(
                                                Duration::from_millis(500),
                                                sender.send(forward.clone()),
                                            )
                                            .await;
                                        }
                                    }
                                }
                                let sync_ok = ack.ok;
                                let sync_conflict = ack.conflict;
                                let sync_error = ack.error.clone();
                                let reply = ContainerForModule {
                                    version: 3,
                                    auth_token: container.auth_token.clone(),
                                    module_instance_uuid7: container.module_instance_uuid7.clone(),
                                    payload: Some(ModulePayload::ModuleConfigSyncAck(ack)),
                                };
                                let _ = tokio::time::timeout(
                                    Duration::from_millis(1000),
                                    tx.send(reply),
                                )
                                .await;
                                if sync_conflict {
                                    log_event(
                                        &ui_state,
                                        format!(
                                            "[{}] config sync conflict pending operator resolution",
                                            caller
                                        ),
                                    );
                                } else if !sync_ok {
                                    log_event(
                                        &ui_state,
                                        format!("[{}] config sync rejected: {}", caller, sync_error),
                                    );
                                }
                            }
                            Some(EnginePayload::MessagePreProcess(ref msg)) => {
                                let mut enriched = msg.clone();
                                // Ingest-only side effects (command parsing/replies,
                                // user-data fetch, donation award, messages_sent) apply
                                // ONLY to fresh adapter messages (empty uuid7). A
                                // pre-process module's echo carries the uuid7 the engine
                                // assigned; re-running ingest on those echoes makes an
                                // unknown command reply once per echoing module (triple
                                // replies with catch-all + alerting pre-process modules)
                                // and double-awards donations/message counts.
                                let mut confirmation_handled = false;
                                if msg.message_uuid7.is_empty() {
                                if let Some(chat) = enriched.raw_message.as_mut() {
                                    // Command parsing FIRST: if the raw message starts
                                    // with a registered flag, attach the parsed Command
                                    // (with flag values) so the pipeline routes it to the
                                    // owning module (+ catch-alls). Unknown commands on
                                    // an alerting flag get the apology reply; `!help`
                                    // lists every registered command. This has to
                                    // complete before the user-data fetch below, because
                                    // whether a command was attached is an input to the
                                    // decision of whether to fetch at all.
                                    let command_token = current_command_token(&config_state);
                                    let command_outcome = handle_command_on_ingest(
                                        chat,
                                        &cmd_registry,
                                        &command_aliases,
                                        &orchestrator,
                                        &ui_state,
                                        &discovered_registry,
                                        &command_token,
                                    )
                                    .await;
                                    // Then enrich the chat message with user data from
                                    // the user DB (if the adapter supplied a user
                                    // identifier) — but only when something downstream
                                    // will actually consume it, since the lookup costs
                                    // two WebSocket round-trips. A plain message that
                                    // no catch-all, command module or connected display
                                    // cares about is left with `user_data == None`.
                                    // Donations ALWAYS enrich: they need the canonical
                                    // user for the score credit and the badge.
                                    // Every guard is dropped before the enrich await:
                                    // a std MutexGuard must never be held across one.
                                    let donation = crate::pipeline::DonationInfo::parse(&chat.raw_data);
                                    let connected = connected_module_names(&orchestrator.module_senders).await;
                                    let fetch = {
                                        let cfg = orchestrator.config.lock().await;
                                        let reg = cmd_registry.lock().unwrap();
                                        should_fetch_user_data(
                                            command_outcome.needs_user_data(),
                                            &reg,
                                            &cfg,
                                            &connected,
                                        )
                                    };
                                    let mut user_data_trusted = false;
                                    if fetch || donation.is_some() {
                                        user_data_trusted = enrich_chat_user(
                                            &user_db_client,
                                            &orchestrator.stream_tracker,
                                            &orchestrator,
                                            chat,
                                        )
                                        .await;
                                    }
                                    if let Some(ref donation) = donation
                                        && let Err(e) =
                                            award_donation_score(&db, &user_db_client, chat, donation).await
                                    {
                                        log_event_broadcast(
                                            &ui_state,
                                            format!("[donation] {}", e),
                                        );
                                    }
                                    // A real user message from an adapter: count it toward
                                    // the user's `messages_sent` (a rank factor). Best-effort
                                    // and non-blocking — a failed count never stalls ingest.
                                    if !chat.user_uuid7.is_empty() {
                                        let _ = user_db_client.increment_messages_sent(&chat.user_uuid7).await;
                                    }
                                    match &command_outcome {
                                        IngestCommandOutcome::Restart { flag, target } => {
                                            crate::restart_command::handle_restart_command(
                                                chat,
                                                user_data_trusted,
                                                flag,
                                                target,
                                                &cmd_registry,
                                                &command_aliases,
                                                &discovered_registry,
                                                &orchestrator,
                                                &ui_state,
                                                &supervisor,
                                                &config_state,
                                                &auth_store,
                                            )
                                            .await;
                                        }
                                        IngestCommandOutcome::RestartConfirmation { confirm } => {
                                            let restart_consumed =
                                                crate::restart_command::handle_restart_confirmation(
                                                    chat,
                                                    user_data_trusted,
                                                    *confirm,
                                                    &discovered_registry,
                                                    &orchestrator,
                                                    &ui_state,
                                                    &supervisor,
                                                    &config_state,
                                                    &auth_store,
                                                )
                                                .await;
                                            let mod_consumed =
                                                crate::moderation::handle_mod_confirmation(
                                                    chat,
                                                    user_data_trusted,
                                                    *confirm,
                                                    &user_db_client,
                                                    &orchestrator,
                                                    &ui_state,
                                                    &discovered_registry,
                                                )
                                                .await;
                                            confirmation_handled = restart_consumed || mod_consumed;
                                        }
                                        _ => {}
                                    }
                                }
                                }
                                if !confirmation_handled {
                                    let enriched_container = ContainerForEngine {
                                        version: container.version,
                                        auth_token: container.auth_token.clone(),
                                        module_name: container.module_name.clone(),
                                        module_instance_uuid7: container.module_instance_uuid7.clone(),
                                        payload: Some(EnginePayload::MessagePreProcess(enriched)),
                                    };
                                    if let Err(e) = orchestrator.handle_message_from_module(&enriched_container).await {
                                        log_event_broadcast(&ui_state, format!("Pipeline error: {}", e));
                                    }
                                }
                            }
                            Some(EnginePayload::MessageInProcess(_))
                            | Some(EnginePayload::MessagePostProcess(_))
                            | Some(EnginePayload::MessageAck(_)) => {
                                if let Err(e) = orchestrator.handle_message_from_module(&container).await {
                                    log_event_broadcast(&ui_state, format!("Pipeline error: {}", e));
                                }
                            }
                            Some(EnginePayload::TimelineQuery(query)) => {
                                // A module requests timeline events. Build the response
                                // and ship it back on the same outbound channel.
                                let id = if query.timeline_id_uuid7.is_empty() {
                                    None
                                } else {
                                    uuid::Uuid::parse_str(&query.timeline_id_uuid7)
                                        .ok()
                                        .map(|u| u.as_bytes().to_vec())
                                };
                                let event_type = if query.event_type == 0 {
                                    None
                                } else {
                                    Some(query.event_type as i32)
                                };
                                let platform = if query.platform.is_empty() { None } else { Some(query.platform.as_str()) };
                                let user = if query.user_uuid7.is_empty() { None } else { Some(query.user_uuid7.as_str()) };
                                let kind = if query.kind.is_empty() { None } else { Some(query.kind.as_str()) };
                                let raw_prefix = if query.raw_prefix.is_empty() { None } else { Some(query.raw_prefix.as_str()) };
                                let since = if query.since_ms == 0 { None } else { Some(query.since_ms) };
                                let pipeline_status = if query.pipeline_status.is_empty() {
                                    None
                                } else {
                                    Some(query.pipeline_status.as_str())
                                };
                                let rows = db
                                    .query_timeline(
                                        id.as_deref(),
                                        event_type,
                                        platform,
                                        user,
                                        kind,
                                        None,
                                        raw_prefix,
                                        since,
                                        pipeline_status,
                                        query.limit,
                                        query.offset,
                                    )
                                    .await;
                                match rows {
                                    Ok(json) => {
                                        let events = serde_json::from_str::<Vec<serde_json::Value>>(&json)
                                            .unwrap_or_default()
                                            .into_iter()
                                            .filter_map(|row| {
                                                Some(cockatiel_protobuf::TimelineEvent {
                                                    timeline_id_uuid7: row.get("timeline_id_uuid7")?.as_str()?.to_string(),
                                                    event_type: row
                                                        .get("event_type")
                                                        .and_then(|v| v.as_i64())
                                                        .unwrap_or(0) as i32,
                                                    command_flag: row.get("command").and_then(|v| v.as_str()).unwrap_or("").to_string(),
                                                    data_blob: Vec::new(),
                                                    error_message: row.get("error_message").and_then(|v| v.as_str()).unwrap_or("").to_string(),
                                                    raw_flags: row.get("flags").and_then(|v| v.as_str()).unwrap_or("").to_string(),
                                                    message_origin: String::new(),
                                                    stream_origin: row.get("platform").and_then(|v| v.as_str()).unwrap_or("").to_string(),
                                                    raw_message: row.get("raw_message").and_then(|v| v.as_str()).unwrap_or("").to_string(),
                                                    processed_message: row.get("processed_message").and_then(|v| v.as_str()).unwrap_or("").to_string(),
                                                    user_uuid7: row.get("user_uuid7").and_then(|v| v.as_str()).unwrap_or("").to_string(),
                                                    version: 0,
                                                    pipeline_status: row.get("pipeline_status").and_then(|v| v.as_str()).unwrap_or("").to_string(),
                                                })
                                            })
                                            .collect();
                                        let result = TimelineQueryResult {
                                            events,
                                            truncated: false,
                                            request_id: query.request_id.clone(),
                                        };
                                        let reply = ContainerForModule {
                                            version: 3,
                                            auth_token: container.auth_token.clone(),
                                            module_instance_uuid7: container.module_instance_uuid7.clone(),
                                            payload: Some(ModulePayload::TimelineQueryResult(result)),
                                        };
                                        // Queue on the outbound channel (drained
                                        // by the writer task) rather than writing
                                        // the socket from the read loop.
                                        if tokio::time::timeout(
                                            Duration::from_millis(1000),
                                            tx.send(reply),
                                        )
                                        .await
                                        .is_err()
                                        {
                                            log_event_broadcast(&ui_state, "TimelineQuery reply send failed (outbound full)".to_string());
                                        }
                                    }
                                    Err(e) => {
                                        log_event_broadcast(&ui_state, format!("TimelineQuery failed: {}", e));
                                    }
                                }
                            }
                            Some(EnginePayload::Log(ref lg)) => {
                                // Stream boundaries arrive as adapter log lines:
                                // `[stream-start]` opens a stream; any end marker
                                // closes it and persists the updated streaks.
                                if lg.log.contains("[stream-start]") {
                                    orchestrator
                                        .stream_tracker
                                        .lock()
                                        .unwrap()
                                        .open_stream(crate::stream_rewards::now_ms());
                                } else if lg.log.contains("[stream-end]")
                                    || lg.log.contains("Live chat closed")
                                    || lg.log.contains("Stream ended")
                                {
                                    // Drop the guard before awaiting the DB.
                                    let updated = orchestrator
                                        .stream_tracker
                                        .lock()
                                        .unwrap()
                                        .close_stream(crate::stream_rewards::now_ms());
                                    for (user, last_stream_uuid, streak_count) in updated {
                                        let _ = db
                                            .upsert_stream_streak(
                                                &user,
                                                &last_stream_uuid,
                                                streak_count,
                                            )
                                            .await;
                                    }
                                }
                                log_event(&ui_state, format!("[{}] {}", module_name, lg.log));
                                log_to_timeline(&db, "module_log", &module_name, &lg.log).await;
                            }
                            Some(EnginePayload::Err(ref err)) => {
                                log_event(&ui_state, format!("[{}] Error: {}", module_name, err.log));
                                log_to_timeline(&db, "module_error", &module_name, &err.log).await;
                            }
                            Some(EnginePayload::DatabaseQuery(ref query)) => {
                                // The query surface, its gates and its response
                                // envelope all live in `queries`; this arm only lends
                                // it the connection's ambient state and ships the answer
                                // back on the same 1s bound it always used.
                                let was_requested = shutdown.stage() == ShutdownStage::Requested;
                                let ctx = QueryContext {
                                    db: &db,
                                    auth_store: &auth_store,
                                    orchestrator: &orchestrator,
                                    ui_state: &ui_state,
                                    user_db_client: &user_db_client,
                                    stream_tracker: &orchestrator.stream_tracker,
                                    config_state: &config_state,
                                    module_registry: &module_registry,
                                    discovered_registry: &discovered_registry,
                                    prompt_routes: &prompt_routes,
                                    channel_stats: &channel_stats,
                                    leaderboard: &leaderboard,
                                    stream_schedule: &stream_schedule,
                                    platform_polls: &platform_polls,
                                    supervisor: &supervisor,
                                    stream_override: &stream_override,
                                    module_metrics: &module_metrics,
                                    stats_db: &stats_db,
                                    config_sync: &config_sync,
                                    module_name: &module_name,
                                    instance_uuid7: &instance_uuid7,
                                    tx: &tx,
                                    shutdown: &shutdown,
                                    peer_loopback,
                                };
                                let outcome =
                                    queries::handle_query(&ctx, &query.query_id, &query.sql).await;
                                // Did THIS query raise a shutdown request? Reading the
                                // signal either side of the call is what makes the
                                // answer below unambiguous: a concurrent request on
                                // another socket cannot claim this connection's write.
                                let answered_with_shutdown =
                                    !was_requested && shutdown.stage() == ShutdownStage::Requested;
                                let queued = queries::send_query_response(
                                    &ctx,
                                    &container.auth_token,
                                    &query.query_id,
                                    outcome,
                                )
                                .await;
                                // Armed only now — AFTER the answer is on the channel.
                                // The channel is FIFO and the answer was queued before
                                // this point, so the writer task marks the exit
                                // answered as soon as it writes the frame that carries
                                // the answer; the main loop holds the exit until then.
                                shutdown_flush.store(answered_with_shutdown && queued, Ordering::SeqCst);
                                if answered_with_shutdown && !queued {
                                    // The answer could not even be queued (the outbound
                                    // channel is wedged — `send_query_response` has
                                    // already logged the drop). There is nothing to
                                    // write and nothing to wait for, so release the
                                    // exit rather than leaving the engine running after
                                    // it accepted the request.
                                    shutdown.mark_answered();
                                }
                            }
        Some(EnginePayload::QueryRequest(req)) => {
                                // The typed Phase-2 query surface: dispatch by QueryOp
                                // and reply with a QueryResponse (not the legacy
                                // DatabaseQueryResult envelope).
                                let ctx = QueryContext {
                                    db: &db,
                                    auth_store: &auth_store,
                                    orchestrator: &orchestrator,
                                    ui_state: &ui_state,
                                    user_db_client: &user_db_client,
                                    stream_tracker: &orchestrator.stream_tracker,
                                    config_state: &config_state,
                                    module_registry: &module_registry,
                                    discovered_registry: &discovered_registry,
                                    prompt_routes: &prompt_routes,
                                    channel_stats: &channel_stats,
                                    leaderboard: &leaderboard,
                                    stream_schedule: &stream_schedule,
                                    platform_polls: &platform_polls,
                                    supervisor: &supervisor,
                                    stream_override: &stream_override,
                                    module_metrics: &module_metrics,
                                    stats_db: &stats_db,
                                    config_sync: &config_sync,
                                    module_name: &module_name,
                                    instance_uuid7: &instance_uuid7,
                                    tx: &tx,
                                    shutdown: &shutdown,
                                    peer_loopback,
                                };
                                let outcome =
                                    queries::handle_query_request(&ctx, &req).await;
                                let reply = ContainerForModule {
                                    version: 3,
                                    auth_token: container.auth_token.clone(),
                                    module_instance_uuid7: container.module_instance_uuid7.clone(),
                                    payload: Some(ModulePayload::QueryResponse(
                                        cockatiel_protobuf::QueryResponse {
                                            request_id: req.request_id.clone(),
                                            operation: req.operation,
                                            success: outcome.success,
                                            error: outcome.error,
                                            result: Some(cockatiel_protobuf::QueryResult {
                                                result_blob: outcome.result_blob,
                                            }),
                                        },
                                    )),
                                };
                                // Queue on the outbound channel (drained by the
                                // writer task) rather than writing the socket
                                // from the read loop.
                                if tokio::time::timeout(Duration::from_millis(1000), tx.send(reply))
                                    .await
                                    .is_err()
                                {
                                    log_event_broadcast(&ui_state, "QueryResponse send failed (outbound full)".to_string());
                                }
                            }
                            Some(EnginePayload::SendToPlatforms(send)) => {
                                // The actor (the human who triggered the send) must be
                                // verified against the user DB before anything routes.
                                let actor_lookup = if !send.actor_uuid7.is_empty() {
                                    user_db_client.get_user(&send.actor_uuid7, "", "", "").await
                                } else {
                                    user_db_client.get_user("", &send.actor_platform, &send.actor_handle, &send.actor_handle).await
                                };
                                let (actor_ok, actor_tier) = match actor_lookup {
                                    Ok(resp) => match resp.user {
                                        Some(user) => {
                                            let tier = if user.is_owner {
                                                crate::pipeline::AUTHORITY_OWNER
                                            } else if user.is_admin {
                                                crate::pipeline::AUTHORITY_ADMIN
                                            } else if user.is_moderator {
                                                crate::pipeline::AUTHORITY_MOD
                                            } else if user.is_sponsor {
                                                crate::pipeline::AUTHORITY_SPONSOR
                                            } else {
                                                crate::pipeline::AUTHORITY_USER
                                            };
                                            (
                                                tier >= crate::pipeline::AUTHORITY_MOD,
                                                tier,
                                            )
                                        }
                                        None => (false, 0),
                                    },
                                    Err(e) => {
                                        log_event_broadcast(&ui_state, format!("[SendToPlatforms] actor lookup failed: {}", e));
                                        (false, 0)
                                    }
                                };
                                // Allowed when ANY holds: a proxied send (Discord
                                // RP — the SENDING MODULE vouches for the human);
                                // a verified mod/admin/owner actor; or a send on
                                // behalf of a user the SENDING MODULE's own
                                // authority gate admits (the operator opts a module
                                // into replying by opening its gate).
                                let module_ok = orchestrator
                                    .module_gates
                                    .lock()
                                    .unwrap()
                                    .get(container.module_name.as_str())
                                    .is_some_and(|g| g.authority == 0 || actor_tier >= g.authority);
                                if !send_to_platforms_allowed(actor_ok, send.proxy.is_some(), module_ok)
                                {
                                    let actor_where = if send.actor_platform.is_empty() { String::new() } else { format!(" on {}", send.actor_platform) };
                                    log_event(
                                        &ui_state,
                                        format!("[SendToPlatforms] denied: actor '{}{}' is not authorized", send.actor_handle, actor_where),
                                    );
                                    continue;
                                }

                                // Route an outbound message to every module whose
                                // CURRENT manifest declares the target permission:
                                // "all" -> `adapter:send`, otherwise `platform:<name>`.
                                let targets = {
                                    let registry = discovered_registry.lock().unwrap();
                                    platform_send_targets(&registry, &send.platform)
                                };
                                if targets.is_empty() {
                                    log_event(&ui_state, format!("[SendToPlatforms] unknown platform '{}' or no adapter declares the permission", send.platform));
                                }
                                let forward = ContainerForModule {
                                    version: 3,
                                    auth_token: container.auth_token.clone(),
                                    module_instance_uuid7: container.module_instance_uuid7.clone(),
                                    payload: Some(ModulePayload::SendToPlatforms(send.clone())),
                                };
                                for name in targets {
                                    let sent = crate::pipeline::send_to_module(&orchestrator.module_senders, &name, forward.clone(), "SendToPlatforms").await;
                                    if matches!(sent, SendOutcome::Sent) {
                                        log_event_broadcast(&ui_state, format!("[SendToPlatforms] '{}' -> {}", container.module_name, name));
                                    } else if matches!(sent, SendOutcome::Dropped) {
                                        log_event_broadcast(&ui_state, format!("[SendToPlatforms] adapter '{}' dropped (channel full)", name));
                                    } else {
                                        log_event_broadcast(&ui_state, format!("[SendToPlatforms] adapter '{}' not connected", name));
                                    }
                                }

                                // Timeline archival: record who sent the outbound message.
                                let flags = serde_json::json!({
                                    "actor_platform": send.actor_platform,
                                    "actor_handle": send.actor_handle,
                                    "target": send.platform,
                                }).to_string();
                                if let Err(e) = db.insert_archival_event("engine", "send_to_platforms", &send.msg, &flags).await {
                                    log_event_broadcast(&ui_state, format!("[SendToPlatforms] archival insert failed: {}", e));
                                } else {
                                    log_event_broadcast(&ui_state, format!("[SendToPlatforms] '{}' -> {} (by {})", send.msg, send.platform, send.actor_handle));
                                }
                            }
        Some(EnginePayload::ModuleControl(_)) => {
                                // Process lifecycle is owned by the TUI supervisor.
                                // The engine no longer starts/stops modules.
                                log_event_broadcast(&ui_state, "[{}] ModuleControl ignored (processes owned by TUI)".to_string());
                            }
                            Some(EnginePayload::Commands(commands)) => {
                                // Command registration: the module subscribes to these
                                // (flag, command) pairs. An EMPTY list = catch-all
                                // (receives every message). `alert_on_unknown_command`
                                // opts into the apology reply for unregistered commands
                                // under this module's flags.
                                let n = commands.commands.len();
                                let command_token = current_command_token(&config_state);
                                let collisions = {
                                    let mut reg = cmd_registry.lock().unwrap();
                                    reg.set_token(&command_token);
                                    reg.register(&module_name, commands.clone())
                                };
                                command_aliases.record_commands(
                                    &module_name,
                                    &commands,
                                    &command_token,
                                );
                                for c in &collisions {
                                    log_event_broadcast(
                                        &ui_state,
                                        format!(
                                            "WARN: '{}{}' registered by '{}' overrides existing owner '{}' (last-writer-wins) — resolve the command ownership collision",
                                            c.flag, c.name, c.new_owner, c.existing_owner
                                        ),
                                    );
                                }
                                log_event_broadcast(
                                    &ui_state,
                                    format!(
                                        "[Commands] {} registered ({} command(s), catch_all={})",
                                        module_name,
                                        n,
                                        n == 0
                                    ),
                                );
                            }
                            Some(EnginePayload::Command(command)) => {
                                // Standalone command invocation: a module/UI sends a
                                // `Command` outside of any chat message. The engine
                                // routes it to the owning module (delivered as a
                                // MessagePreProcess carrying the command, origin =
                                // the sender's module identity). Incoming flags are
                                // ignored and normalized to the global token.
                                let command_token = current_command_token(&config_state);
                                let command = normalize_standalone_command(command, &command_token);
                                let owner = {
                                    let mut registry = cmd_registry.lock().unwrap();
                                    registry.set_token(&command_token);
                                    registry.owner(&command.command_flag, &command.command_name)
                                }; // guard dropped before any await
                            if let Some(owner) = owner {
                                    let forward = ContainerForModule {
                                        version: 3,
                                        auth_token: String::new(),
                                        module_instance_uuid7: String::new(),
                                        payload: Some(ModulePayload::MessagePreProcess(
                                            cockatiel_protobuf::MessagePreProcess {
                                                message_uuid7: String::new(),
                                                raw_message: Some(cockatiel_protobuf::ChatMessage {
                                                    platform: format!("command:{}", module_name),
                                                    raw_data: vec![],
                                                    raw_message: String::new(),
                                                    user_uuid7: String::new(),
                                                    command: Some(command.clone()),
                                                    channel_id: String::new(),
                                                    user_data: None,
                                                }),
                                                audio: Vec::new(),
                                                audio_type: String::new(),
                                            },
                                        )),
                                    };
                                    let sent = crate::pipeline::send_to_module(&orchestrator.module_senders, &owner, forward, "command").await;
                                    if matches!(sent, SendOutcome::Sent) {
                                        log_event_broadcast(
                                            &ui_state,
                                            format!(
                                                "[Commands] {} invoked '{}' -> {}",
                                                module_name,
                                                command.command_name,
                                                owner
                                            ),
                                        );
                                    } else if matches!(sent, SendOutcome::Dropped) {
                                        log_event_broadcast(
                                            &ui_state,
                                            format!(
                                                "[Commands] owner '{}' of '{}' dropped (channel full)",
                                                owner, command.command_name
                                            ),
                                        );
                                    } else {
                                        log_event_broadcast(
                                            &ui_state,
                                            format!("[Commands] owner '{}' of '{}' not connected", owner, command.command_name),
                                        );
                                    }
                                } else {
                                    log_event_broadcast(
                                        &ui_state,
                                        format!(
                                            "[Commands] unregistered command '{}' invoked by {}",
                                            command.command_name, module_name
                                        ),
                                    );
                                }
                            }
                            Some(EnginePayload::Prompt(ref prompt)) => {
                                // A module is asking the user something (e.g. "allow this
                                // action?"). Forward it to every OTHER connected module so
                                // they can display it, and remember the origin so a
                                // PromptResponse can be routed back to it.
                                let prompt = prompt.clone();
                                prompt_routes.lock().unwrap().insert(
                                    prompt.prompt_id_uuid7.clone(),
                                    PromptSink::Module(module_name.clone(), tx.clone()),
                                );
                                let forward = forwarded_prompt_container(&container, prompt);
                                let senders: Vec<tokio::sync::mpsc::Sender<ContainerForModule>> = {
                                    let senders = orchestrator.module_senders.lock().await;
                                    senders
                                        .iter()
                                        .filter(|(n, _)| n.as_str() != module_name.as_str())
                                        .map(|(_, s)| s.clone())
                                        .collect()
                                };
                                for sender in senders {
                                    let _ = sender.try_send(forward.clone());
                                }
                            }
                            Some(EnginePayload::PredictionUpdate(ref update)) => {
                                // The predictions module (the brain) broadcasts a
                                // prediction bar to every connected module so they can
                                // display it. Only the brain — or the TUI control
                                // surface — may do this: a random module spoofing a bar
                                // would be indistinguishable from a real one, so the
                                // origin is gated before the forward.
                                let broadcast_permissions = effective_permissions(
                                    &discovered_registry.lock().unwrap(),
                                    &module_name,
                                );
                                if !may_broadcast(&broadcast_permissions, "broadcast:prediction") {
                                    log_event_broadcast(
                                        &ui_state,
                                        format!("[PredictionUpdate] ignored from '{}': module lacks the 'broadcast:prediction' permission", module_name),
                                    );
                                } else {
                                    let update = update.clone();
                                    let forward = ContainerForModule {
                                        version: 3,
                                        auth_token: container.auth_token.clone(),
                                        module_instance_uuid7: container.module_instance_uuid7.clone(),
                                        payload: Some(ModulePayload::PredictionUpdate(update)),
                                    };
                                    let senders: Vec<tokio::sync::mpsc::Sender<ContainerForModule>> = {
                                        let senders = orchestrator.module_senders.lock().await;
                                        senders
                                            .iter()
                                            .filter(|(n, _)| n.as_str() != module_name.as_str())
                                            .map(|(_, s)| s.clone())
                                            .collect()
                                    };
                                    for sender in senders {
                                        let _ = sender.try_send(forward.clone());
                                    }
                                }
                            }
                            Some(EnginePayload::PollUpdate(ref update)) => {
                                // Same relay contract as PredictionUpdate: the
                                // predictions module broadcasts free-vote poll state to
                                // every connected module. Origin-gated identically — a
                                // random module spoofing a poll would be
                                // indistinguishable from a real one.
                                let broadcast_permissions = effective_permissions(
                                    &discovered_registry.lock().unwrap(),
                                    &module_name,
                                );
                                if !may_broadcast(&broadcast_permissions, "broadcast:poll") {
                                    log_event_broadcast(
                                        &ui_state,
                                        format!("[PollUpdate] ignored from '{}': module lacks the 'broadcast:poll' permission", module_name),
                                    );
                                } else {
                                    let update = update.clone();
                                    let forward = ContainerForModule {
                                        version: 3,
                                        auth_token: container.auth_token.clone(),
                                        module_instance_uuid7: container.module_instance_uuid7.clone(),
                                        payload: Some(ModulePayload::PollUpdate(update)),
                                    };
                                    let senders: Vec<tokio::sync::mpsc::Sender<ContainerForModule>> = {
                                        let senders = orchestrator.module_senders.lock().await;
                                        senders
                                            .iter()
                                            .filter(|(n, _)| n.as_str() != module_name.as_str())
                                            .map(|(_, s)| s.clone())
                                            .collect()
                                    };
                                    for sender in senders {
                                        let _ = sender.try_send(forward.clone());
                                    }
                                }
                            }
                            Some(EnginePayload::TimerUpdate(ref update)) => {
                                // Same relay contract as PredictionUpdate/PollUpdate:
                                // the events module broadcasts a countdown timer to
                                // every connected module so the events-window can render
                                // it. Origin-gated identically — a random module
                                // spoofing a timer would be indistinguishable.
                                let broadcast_permissions = effective_permissions(
                                    &discovered_registry.lock().unwrap(),
                                    &module_name,
                                );
                                if !may_broadcast(&broadcast_permissions, "broadcast:timer") {
                                    log_event_broadcast(
                                        &ui_state,
                                        format!("[TimerUpdate] ignored from '{}': module lacks the 'broadcast:timer' permission", module_name),
                                    );
                                } else {
                                    let update = update.clone();
                                    let forward = ContainerForModule {
                                        version: 3,
                                        auth_token: container.auth_token.clone(),
                                        module_instance_uuid7: container.module_instance_uuid7.clone(),
                                        payload: Some(ModulePayload::TimerUpdate(update)),
                                    };
                                    let senders: Vec<tokio::sync::mpsc::Sender<ContainerForModule>> = {
                                        let senders = orchestrator.module_senders.lock().await;
                                        senders
                                            .iter()
                                            .filter(|(n, _)| n.as_str() != module_name.as_str())
                                            .map(|(_, s)| s.clone())
                                            .collect()
                                    };
                                    for sender in senders {
                                        let _ = sender.try_send(forward.clone());
                                    }
                                }
                            }
                            Some(EnginePayload::EventUpdate(ref update)) => {
                                // Generic live event: validate/stamp with the
                                // authenticated origin, store in the registry,
                                // and relay the stamped update to every OTHER
                                // connected module (same try_send relay style
                                // as Prediction/Poll/Timer updates).
                                let now_ms = std::time::SystemTime::now()
                                    .duration_since(std::time::UNIX_EPOCH)
                                    .map(|d| d.as_millis() as i64)
                                    .unwrap_or(0);
                                let outcome = {
                                    let mut registry = events.lock().unwrap();
                                    registry.apply_update(
                                        &module_name,
                                        &instance_uuid7,
                                        update,
                                        now_ms,
                                    )
                                };
                                match outcome {
                                    ApplyResult::Rejected(reason) => {
                                        log_event_validation_once(
                                            &ui_state,
                                            &module_name,
                                            reason,
                                        );
                                    }
                                    ApplyResult::Stale => {}
                                    ApplyResult::Broadcast(stamped) => {
                                        let forward = ContainerForModule {
                                            version: 3,
                                            auth_token: container.auth_token.clone(),
                                            module_instance_uuid7: container.module_instance_uuid7.clone(),
                                            payload: Some(ModulePayload::EventUpdate(stamped)),
                                        };
                                        let senders: Vec<tokio::sync::mpsc::Sender<ContainerForModule>> = {
                                            let senders = orchestrator.module_senders.lock().await;
                                            senders
                                                .iter()
                                                .filter(|(n, _)| n.as_str() != module_name.as_str())
                                                .map(|(_, s)| s.clone())
                                                .collect()
                                        };
                                        for sender in senders {
                                            let _ = sender.try_send(forward.clone());
                                        }
                                    }
                                }
                            }
                            Some(EnginePayload::EventSync(ref sync)) => {
                                // Authoritative snapshot for this module
                                // instance: replace the module's event set,
                                // relay removals for missing/old-instance
                                // events and updates for every valid event,
                                // excluding the origin module.
                                let now_ms = std::time::SystemTime::now()
                                    .duration_since(std::time::UNIX_EPOCH)
                                    .map(|d| d.as_millis() as i64)
                                    .unwrap_or(0);
                                let result = {
                                    let mut registry = events.lock().unwrap();
                                    registry.apply_sync(
                                        &module_name,
                                        &instance_uuid7,
                                        sync,
                                        now_ms,
                                    )
                                };
                                for reason in &result.rejected {
                                    log_event_validation_once(
                                        &ui_state,
                                        &module_name,
                                        reason,
                                    );
                                }
                                if !result.broadcasts.is_empty() {
                                    let senders: Vec<tokio::sync::mpsc::Sender<ContainerForModule>> = {
                                        let senders = orchestrator.module_senders.lock().await;
                                        senders
                                            .iter()
                                            .filter(|(n, _)| n.as_str() != module_name.as_str())
                                            .map(|(_, s)| s.clone())
                                            .collect()
                                    };
                                    for stamped in result.broadcasts {
                                        let forward = ContainerForModule {
                                            version: 3,
                                            auth_token: container.auth_token.clone(),
                                            module_instance_uuid7: container.module_instance_uuid7.clone(),
                                            payload: Some(ModulePayload::EventUpdate(stamped)),
                                        };
                                        for sender in &senders {
                                            let _ = sender.try_send(forward.clone());
                                        }
                                    }
                                }
                            }
                            Some(EnginePayload::StatusNotice(ref notice)) => {
                                // A module surfaces a non-blocking status for the
                                // UI (e.g. the YouTube adapter's quota banner).
                                // Store it keyed by source (an empty text clears
                                // the entry) and relay it to every OTHER
                                // connected module, mirroring the PollUpdate
                                // relay's origin filter + try_send.
                                let notice = notice.clone();
                                {
                                    let mut map = status_notices.lock().unwrap();
                                    if notice.text.is_empty() {
                                        map.remove(&notice.source);
                                    } else {
                                        map.insert(notice.source.clone(), notice.clone());
                                    }
                                }
                                let forward = ContainerForModule {
                                    version: 3,
                                    auth_token: container.auth_token.clone(),
                                    module_instance_uuid7: container.module_instance_uuid7.clone(),
                                    payload: Some(ModulePayload::StatusNotice(notice)),
                                };
                                let senders: Vec<tokio::sync::mpsc::Sender<ContainerForModule>> = {
                                    let senders = orchestrator.module_senders.lock().await;
                                    senders
                                        .iter()
                                        .filter(|(n, _)| n.as_str() != module_name.as_str())
                                        .map(|(_, s)| s.clone())
                                        .collect()
                                };
                                for sender in senders {
                                    let _ = sender.try_send(forward.clone());
                                }
                            }
                            Some(EnginePayload::ChannelStats(ref stats)) => {
                                // Adapters push their channel's current viewer/member
                                // count on each poll; the engine stores it so other
                                // modules can read it on demand via the
                                // `channel_viewers` virtual query. Origin-gated to the
                                // platform adapters — a random module spoofing counts
                                // would poison every consumer.
                                let may_publish = discovered_registry
                                    .lock()
                                    .unwrap()
                                    .has_permission(&module_name, "adapter:channel-stats");
                                if !may_publish {
                                    log_event_broadcast(
                                        &ui_state,
                                        format!("[ChannelStats] ignored from '{}': module lacks the 'adapter:channel-stats' permission", module_name),
                                    );
                                } else {
                                    let stats = stats.clone();
                                    let mut map = channel_stats.lock().unwrap();
                                    // Drop channels that have not reported recently,
                                    // so a long-running engine never accumulates an
                                    // entry per distinct channel it ever saw.
                                    let now_ms = std::time::SystemTime::now()
                                        .duration_since(std::time::UNIX_EPOCH)
                                        .map(|d| d.as_millis() as i64)
                                        .unwrap_or(0);
                                    map.retain(|_, e| {
                                        e.updated_at <= 0 || now_ms - e.updated_at < CHANNEL_STATS_TTL_MS
                                    });
                                    map.insert(
                                        format!("{}:{}", stats.platform, stats.channel),
                                        ChannelStatsEntry {
                                            platform: stats.platform,
                                            channel: stats.channel,
                                            viewers: stats.viewers,
                                            is_live: stats.is_live,
                                            title: stats.title,
                                            updated_at: stats.updated_at,
                                        },
                                    );
                                }
                            }
                            Some(EnginePayload::PromptResponse(ref resp)) => {
                                // Config-sync conflict prompts are intercepted here
                                // before the generic prompt route: Boolean yes (accepted)
                                // keeps the engine, no keeps the module.
                                if config_sync::is_config_sync_prompt_id(&resp.prompt_id_uuid7) {
                                    let keep_module = !resp.accepted;
                                    match config_sync
                                        .handle_prompt_response(
                                            &config_state,
                                            &resp.prompt_id_uuid7,
                                            keep_module,
                                        )
                                        .await
                                    {
                                        Ok(Some((target_module, ack))) => {
                                            let sender = {
                                                let senders = orchestrator.module_senders.lock().await;
                                                senders.get(&target_module).cloned()
                                            };
                                            if let Some(sender) = sender {
                                                let reply = ContainerForModule {
                                                    version: 3,
                                                    auth_token: container.auth_token.clone(),
                                                    module_instance_uuid7: container.module_instance_uuid7.clone(),
                                                    payload: Some(ModulePayload::ModuleConfigSyncAck(ack)),
                                                };
                                                let _ = tokio::time::timeout(
                                                    Duration::from_millis(1000),
                                                    sender.send(reply),
                                                )
                                                .await;
                                            }
                                            log_event(
                                                &ui_state,
                                                format!(
                                                    "[config-sync] conflict resolved for '{}' ({})",
                                                    target_module,
                                                    if keep_module { "module" } else { "engine" }
                                                ),
                                            );
                                        }
                                        Ok(None) => {}
                                        Err(e) => log_event(
                                            &ui_state,
                                            format!("[config-sync] resolve failed: {}", e),
                                        ),
                                    }
                                    continue;
                                }
                                // Route the user's answer back to whoever is waiting on
                                // this prompt_id (the engine's own connection prompt, or
                                // the module that originally raised the prompt).
                                let resp = resp.clone();
                                let sink = {
                                    let mut routes = prompt_routes.lock().unwrap();
                                    routes.remove(&resp.prompt_id_uuid7)
                                };
                                if let Some(sink) = sink {
                                    match sink {
                                        PromptSink::Engine(tx) => {
                                            // oneshot send — non-blocking by construction.
                                            let _ = tx.send(resp.accepted);
                                        }
                                        PromptSink::Module(_origin, sender) => {
                                            let forward = ContainerForModule {
                                                version: 3,
                                                auth_token: container.auth_token.clone(),
                                                module_instance_uuid7: container.module_instance_uuid7.clone(),
                                                payload: Some(ModulePayload::PromptResponse(resp)),
                                            };
                                            let _ = tokio::time::timeout(Duration::from_millis(1000), sender.send(forward)).await;
                                        }
                                    }
                                }
                            }
                            Some(EnginePayload::AuditFlag(ref flag)) => {
                                // A module flagged a message for human review (e.g. a
                                // different language). Hold it and ask a connected UI.
                                //
                                // The DB hold MUST land BEFORE the flagging module's
                                // pre-process ack is processed: start_in_process()
                                // consults is_audited() before advancing, so if the
                                // timeline row is still marked 'queued' the flagged
                                // message slips past the hold. The row update is fast
                                // and is AWAITED INLINE here. Only the prompt wait (up
                                // to the 120s prompt timeout) runs DETACHED — it must
                                // never block this module's read loop (it couldn't
                                // answer its own liveness probe and would be killed).
                                let uuid_bytes = flag.message_uuid7.as_bytes().to_vec();
                                // Already held (a prior flag is unresolved): do not
                                // re-hold or spawn a second prompt — the operator is
                                // already looking at it.
                                let newly_held = if db.is_audited(&uuid_bytes).await.unwrap_or(false) {
                                    false
                                } else {
                                    match db.mark_audit(&uuid_bytes, &flag.reason).await {
                                        Ok(()) => true,
                                        Err(_) => {
                                            log_event(
                                                &ui_state,
                                                format!("[audit] failed to hold message {}", flag.message_uuid7),
                                            );
                                            false
                                        }
                                    }
                                };
                                if newly_held {
                                    let flag = flag.clone();
                                    let audit_db = db.clone();
                                    let audit_udb = user_db_client.clone();
                                    let audit_senders = orchestrator.module_senders.clone();
                                    let audit_registry = Arc::clone(&discovered_registry);
                                    let audit_routes = prompt_routes.clone();
                                    let audit_ui = ui_state.clone();
                                    tokio::spawn(async move {
                                        handle_audit_flag(
                                            &audit_db,
                                            &audit_udb,
                                            &flag,
                                            &audit_senders,
                                            &audit_registry,
                                            &audit_routes,
                                            &audit_ui,
                                        )
                                        .await;
                                    });
                                }
                            }
                            Some(EnginePayload::ChatMessageRejected(ref rej)) => {
                                // A module rejected a message: surface it clearly (no
                                // buried log strings) and persist it as a searchable
                                // timeline record. The message itself still flows as the
                                // module chose — this is an audit record, not a stop.
                                handle_chat_message_rejected(&db, &ui_state, rej).await;
                            }
                            _ => {}
                        }
                    }

                    // The writer task owns the socket sink and drains the
                    // outbound channel. When it exits (a send failed/timed out,
                    // or the sink closed) the read loop must end too.
                    _ = &mut writer_done_rx => {
                        log_event_broadcast(&ui_state, format!(
                            "Connection to '{}' dropped: outbound send failed/timed out ({}s)",
                            module_name, bounds.send_timeout_secs
                        ));
                        break;
                    }
                    killed = kill_rx.changed() => {
                        // The probe task flagged this session as unresponsive —
                        // close it so the disconnect cleanup below runs.
                        if killed.is_ok() && *kill_rx.borrow() {
                            log_event_broadcast(&ui_state, format!(
                                "Connection to '{}' dropped: probe flagged unresponsive",
                                module_name
                            ));
                            break;
                        }
                    }
                }
    }

    // Stop the writer task: the read loop is over, so nothing will drain the
    // outbound channel any more.
    writer.abort();
    let _ = writer.await;

    // Unregister the kill switch.
    kill_map.lock().await.remove(&instance_uuid7);

    // The socket is gone with a shutdown answer still unflushed (send failure,
    // peer hang-up, …). No answer can ever reach that caller now, so the main
    // loop must not keep waiting for one: release the exit here instead.
    if shutdown_flush.swap(false, Ordering::SeqCst) {
        shutdown.mark_answered();
    }

    // Drop any prompt routes whose origin module just disconnected (their
    // outbound channel is now closed). Without this, unanswered module prompts
    // leak entries forever, retaining a dead sender.
    {
        let mut routes = prompt_routes.lock().unwrap();
        routes.retain(|_, sink| match sink {
            PromptSink::Module(_origin, tx) => !tx.is_closed(),
            PromptSink::Engine(_) => true,
        });
    }

    log_event_broadcast(
        &ui_state,
        format!("Disconnected: {} [{}]", route_name, instance_uuid7),
    );
    log_to_timeline(&db, "module_disconnect", &route_name, "disconnected").await;
    let now_ms = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_millis() as i64;
    // Only tear down the session if this socket still owns it — a reconnect
    // may have already claimed it under a new socket.
    auth_store.set_shutdown_if_socket(&instance_uuid7, now_ms, socket_token);
    let still_owned = auth_store.remove_if_socket(&instance_uuid7, socket_token);

    // Unregister the routing slot under `route_name` — but ONLY if this socket
    // still owns the auth session AND this instance owns the slot. A shadow that
    // never took the slot, or a reconnected socket that lost the session, must
    // leave the live module's sender untouched.
    {
        let mut senders = orchestrator.module_senders.lock().await;
        let mut slot_owner = orchestrator.slot_owner.lock().await;
        if still_owned && slot_owner.get(&route_name) == Some(&instance_uuid7) {
            senders.remove(&route_name);
            slot_owner.remove(&route_name);
        }
    }

    Ok(())
}

#[cfg(test)]
mod tests;
