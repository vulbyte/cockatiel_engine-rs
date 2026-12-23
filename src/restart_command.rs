//! Centralized chat-driven module restarts: `!<module-or-command> restart`.
//!
//! Only admins/owners may use it. Classification happens on ingest (before user
//! data is enriched), and the actual restart waits until after enrichment so the
//! admin/owner check reads trusted `UserData`. The reply is sent first and the
//! stop/start is deferred briefly so the reply can reach the platform adapter
//! even when that adapter is the module being restarted.

use std::collections::{BTreeSet, HashMap};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use crate::auth::AuthStore;
use crate::cockatiel_protobuf::{
    ChatMessage, ContainerForModule, Shutdown, container_for_module::Payload as ModulePayload,
};
use crate::command_aliases::CommandAliases;
use crate::command_registry::CommandRegistry;
use crate::config::ConfigState;
use crate::module_manager::ModuleRegistry;
use crate::pipeline::PipelineOrchestrator;
use crate::{EngineState, SharedSupervisor, log_event_broadcast};

/// Timings for a chat-driven module restart, snapshotted from the engine config
/// at restart time so a hot-reloaded config takes effect on the next command.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RestartTimings {
    /// Small post-flush grace before stopping/relaunching a module, letting a
    /// platform adapter drain its internal outbound queue (e.g. Twitch/Discord
    /// socket send). The engine-side WebSocket write is already guaranteed by
    /// `engine_reply_to_platform_flush`; this is only for adapter-internal buffering.
    pub grace: Duration,
    /// How long to wait for a graceful protocol `Shutdown` to disconnect a module.
    pub shutdown_timeout: Duration,
    /// Extra settle time after killing a tracked child whose socket cleanup lags.
    pub child_settle: Duration,
    /// After a non-building launch, how long to wait before reporting early exit.
    pub early_fail_settle: Duration,
    /// How long to wait for a freshly launched module to connect.
    pub direct_connect_timeout: Duration,
    /// How long to wait for a freshly rebuilt module to connect.
    pub build_connect_timeout: Duration,
    /// How long a confirmation prompt for an in-use module stays valid.
    pub confirm_timeout: Duration,
    /// How long a manual-restart hold keeps profile reconcile away from a module.
    pub hold: Duration,
}

impl RestartTimings {
    pub fn from_config(config: &crate::config::Config) -> Self {
        Self {
            grace: Duration::from_millis(config.restart_grace_ms),
            shutdown_timeout: Duration::from_secs(config.restart_shutdown_timeout_secs as u64),
            child_settle: Duration::from_secs(config.restart_child_settle_secs as u64),
            early_fail_settle: Duration::from_secs(config.restart_early_fail_settle_secs as u64),
            direct_connect_timeout: Duration::from_secs(
                config.restart_direct_timeout_secs as u64,
            ),
            build_connect_timeout: Duration::from_secs(
                config.restart_build_timeout_secs as u64,
            ),
            confirm_timeout: Duration::from_secs(config.restart_confirm_timeout_secs as u64),
            hold: Duration::from_secs(config.restart_hold_secs as u64),
        }
    }
}

impl Default for RestartTimings {
    fn default() -> Self {
        Self {
            grace: Duration::from_millis(200),
            shutdown_timeout: Duration::from_secs(2),
            child_settle: Duration::from_secs(1),
            early_fail_settle: Duration::from_secs(2),
            direct_connect_timeout: Duration::from_secs(60),
            build_connect_timeout: Duration::from_secs(600),
            confirm_timeout: Duration::from_secs(60),
            hold: Duration::from_secs(120),
        }
    }
}
/// Poll interval while waiting for connect/disconnect transitions.
const POLL: Duration = Duration::from_millis(25);
/// Cap the supervised-module listing so an unknown-target reply stays usable.
const MAX_LISTING_CHARS: usize = 1200;

/// A recognized restart invocation: the prefix flag the user typed and the
/// target token following it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RestartRequest {
    pub flag: String,
    pub target: String,
}

/// Parse `<flag><target> restart` (case-insensitive `restart`, no extra args)
/// against the known command flags, choosing the longest matching prefix.
/// `!help ...` precedence is handled by the caller.
pub fn parse_restart<S: AsRef<str>>(
    raw: &str,
    known_flags: &[S],
) -> Option<RestartRequest> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    let flag = known_flags
        .iter()
        .map(AsRef::as_ref)
        .filter(|f| !f.is_empty() && trimmed.starts_with(*f))
        .max_by_key(|f| f.len())?;
    let after = trimmed[flag.len()..].trim_start();
    if after.is_empty() {
        return None;
    }
    let mut parts = after.splitn(2, char::is_whitespace);
    let target = parts.next()?.trim();
    if target.is_empty() {
        return None;
    }
    let rest = parts.next().unwrap_or("").trim();
    if rest.eq_ignore_ascii_case("restart") {
        Some(RestartRequest {
            flag: flag.to_string(),
            target: target.to_string(),
        })
    } else {
        None
    }
}

/// Resolve a restart target: first a discovered module manifest name
/// (case-insensitive, any flag), otherwise the command word under the typed
/// `flag` resolved via the live command registry, otherwise the persisted alias
/// map (preferring that flag, with a unique word fallback). In every case the
/// resolved module must itself be discovered (supervised).
pub fn resolve_target(
    target: &str,
    flag: &str,
    discovered: &ModuleRegistry,
    registry: &CommandRegistry,
    aliases: &CommandAliases,
) -> Option<String> {
    let target = target.trim();
    if target.is_empty() {
        return None;
    }
    let mut by_name: Vec<String> = discovered
        .iter()
        .filter(|(name, module)| {
            name.eq_ignore_ascii_case(target) || module.manifest.name.eq_ignore_ascii_case(target)
        })
        .map(|(name, _)| name.clone())
        .collect();
    by_name.sort();
    if let Some(name) = by_name.into_iter().next() {
        return Some(name);
    }
    if let Some(owner) = registry.owner_case_insensitive(flag, target)
        && discovered.get(&owner).is_some()
    {
        return Some(owner);
    }
    let owner = aliases.resolve_command(target, flag)?;
    discovered.get(&owner).is_some().then_some(owner)
}

/// All discovered (supervised) module names, sorted.
pub fn supervised_module_names(discovered: &ModuleRegistry) -> Vec<String> {
    let mut names: Vec<String> = discovered.iter().map(|(name, _)| name.clone()).collect();
    names.sort();
    names
}

/// A supervised module with the sorted aliases it is known by.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SupervisedModule {
    pub name: String,
    pub aliases: Vec<String>,
}

impl SupervisedModule {
    pub fn label(&self) -> String {
        if self.aliases.is_empty() {
            self.name.clone()
        } else {
            format!("{} (aliases: {})", self.name, self.aliases.join(", "))
        }
    }
}

/// Supervised modules with aliases from both persisted and live registrations,
/// sorted by module name and alias. Every alias is rendered with the current
/// global `token`, so stale stored flags from an older prefix never leak into
/// the listing.
pub fn supervised_modules(
    discovered: &ModuleRegistry,
    registry: &CommandRegistry,
    aliases: &CommandAliases,
    token: &str,
) -> Vec<SupervisedModule> {
    let token = crate::config::normalize_command_token(token);
    let live: HashMap<String, Vec<String>> = registry
        .commands_by_module()
        .into_iter()
        .map(|(module, commands)| {
            (
                module,
                commands
                    .into_iter()
                    .map(|c| format!("{token}{}", c.command_name))
                    .collect(),
            )
        })
        .collect();
    let mut out = Vec::new();
    for name in supervised_module_names(discovered) {
        let mut set: BTreeSet<String> = BTreeSet::new();
        for alias in aliases.aliases_for(&name) {
            set.insert(format!("{token}{}", alias.name));
        }
        if let Some(live_aliases) = live.get(&name) {
            for alias in live_aliases {
                set.insert(alias.clone());
            }
        }
        out.push(SupervisedModule {
            name,
            aliases: set.into_iter().collect(),
        });
    }
    out
}

/// Concise listing, truncated with a "more" marker if it grows too large.
fn format_module_listing(modules: &[SupervisedModule]) -> String {
    let labels: Vec<String> = modules.iter().map(SupervisedModule::label).collect();
    let mut out = String::new();
    for (i, label) in labels.iter().enumerate() {
        let sep = if out.is_empty() { "" } else { ", " };
        let projected =
            out.chars().count() + sep.chars().count() + label.chars().count();
        if !out.is_empty() && projected > MAX_LISTING_CHARS {
            out.push_str(&format!(", … (+{} more)", labels.len() - i));
            break;
        }
        out.push_str(sep);
        out.push_str(label);
    }
    out
}

/// Reply for an unknown/unresolvable target, listing every supervised module
/// (with aliases) and showing the prefix the user typed.
pub fn unknown_target_reply(target: &str, flag: &str, modules: &[SupervisedModule]) -> String {
    if modules.is_empty() {
        format!(
            "No supervised module matches '{target}' — no supervised modules are currently available."
        )
    } else {
        format!(
            "No supervised module matches '{target}'. Supervised modules: {}. Use `{flag}<module-or-command> restart`.",
            format_module_listing(modules)
        )
    }
}

/// Reply when a non-admin/non-owner tries to restart a module.
pub fn denial_reply() -> &'static str {
    "Only admins and owners can restart modules."
}

/// Reply confirming a restart, sent before the stop/relaunch is scheduled.
pub fn restart_reply(module: &str) -> String {
    format!("Restarting `{module}`...")
}

/// Warning reply asking an admin to confirm restarting an in-use module.
pub fn confirmation_prompt_reply(module: &str, confirm_timeout: Duration) -> String {
    format!(
        "Module `{module}` is currently in use. Reply `y`/`yes` to confirm restart or `n`/`no` to cancel within {}s.",
        confirm_timeout.as_secs()
    )
}

/// Reply after an admin declines a pending restart confirmation.
pub fn cancelled_reply(module: &str) -> String {
    format!("Restart of `{module}` cancelled.")
}

/// Parse a chat confirmation reply (`y`/`yes` = true, `n`/`no` = false).
pub fn parse_yes_no(raw: &str) -> Option<bool> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "y" | "yes" => Some(true),
        "n" | "no" => Some(false),
        _ => None,
    }
}

/// Alias for [`parse_yes_no`].
#[allow(dead_code)]
pub fn parse_confirmation(raw: &str) -> Option<bool> {
    parse_yes_no(raw)
}

/// Whether a module is currently in use and therefore needs confirmation.
pub fn is_module_in_use(
    connected: bool,
    running: bool,
    building: bool,
    restarting: bool,
) -> bool {
    connected || running || building || restarting
}

/// Key for a pending restart confirmation: the same canonical user on the same
/// platform/channel must answer.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct PendingRestartKey {
    pub platform: String,
    pub channel_id: String,
    pub user_id: String,
}

/// A restart awaiting a `y`/`n` confirmation from an admin/owner.
#[derive(Debug, Clone)]
pub struct PendingRestart {
    pub module: String,
    pub flag: String,
    pub user_id: String,
    pub expires_at: Instant,
}

/// Shared pending-confirmation store held in `EngineState`.
#[derive(Debug, Clone, Default)]
pub struct PendingRestartStore {
    entries: HashMap<PendingRestartKey, PendingRestart>,
}

impl PendingRestartStore {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn prune_expired(&mut self, now: Instant) {
        self.entries.retain(|_, pending| pending.expires_at > now);
    }

    pub fn insert(
        &mut self,
        platform: &str,
        channel_id: &str,
        pending: PendingRestart,
        now: Instant,
    ) {
        self.prune_expired(now);
        let key = PendingRestartKey {
            platform: platform.to_string(),
            channel_id: channel_id.to_string(),
            user_id: pending.user_id.clone(),
        };
        self.entries.insert(key, pending);
    }

    pub fn take(
        &mut self,
        platform: &str,
        channel_id: &str,
        user_id: &str,
        now: Instant,
    ) -> Option<PendingRestart> {
        self.prune_expired(now);
        let key = PendingRestartKey {
            platform: platform.to_string(),
            channel_id: channel_id.to_string(),
            user_id: user_id.to_string(),
        };
        self.entries.remove(&key)
    }

    /// Whether any pending confirmation exists for this platform/channel
    /// (regardless of user), used to decide whether a `y`/`n` message needs
    /// user-data enrichment before we know the canonical user id.
    pub fn has_pending_for_chat(&mut self, platform: &str, channel_id: &str, now: Instant) -> bool {
        self.prune_expired(now);
        self.entries
            .keys()
            .any(|key| key.platform == platform && key.channel_id == channel_id)
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }
}

/// Trusted admin/owner check from the enriched `UserData`. Adapter-supplied
/// `user_data` is untrusted until a successful user-DB lookup populated it, so
/// the caller's `user_data_trusted` flag must be true as well.
pub fn is_admin_or_owner(chat: &ChatMessage, user_data_trusted: bool) -> bool {
    user_data_trusted
        && chat
            .user_data
            .as_ref()
            .map(|user| user.is_admin || user.is_owner)
            .unwrap_or(false)
}

fn failure_reply(module: &str, reason: &str) -> String {
    format!("Failed to restart `{module}`: {reason}")
}

/// Whether the feedback loop should report an early exit before the connect
/// timeout. Terminal modules are supervised differently and excluded.
pub(crate) fn should_report_early_failure(
    is_terminal: bool,
    elapsed: Duration,
    connected: bool,
    running: bool,
    building: bool,
    early_fail_settle: Duration,
) -> bool {
    !is_terminal && elapsed >= early_fail_settle && !connected && !running && !building
}

/// Connect timeout for a relaunched module, based on its live build state.
pub(crate) fn connect_timeout(building_now: bool, timings: &RestartTimings) -> Duration {
    if building_now {
        timings.build_connect_timeout
    } else {
        timings.direct_connect_timeout
    }
}

/// Message sent after the relaunched module connects.
pub fn success_reply(module: &str) -> String {
    format!("`{module}` restarted.")
}

struct RestartHoldGuard {
    supervisor: SharedSupervisor,
    module: String,
    hold: Duration,
}

impl RestartHoldGuard {
    fn new(supervisor: &SharedSupervisor, module: &str, hold: Duration) -> Self {
        let guard = Self {
            supervisor: Arc::clone(supervisor),
            module: module.to_string(),
            hold,
        };
        guard.refresh();
        guard
    }

    /// Extend the manual-restart hold from now. Called while waiting for a
    /// rebuild so long builds (up to the configured build connect timeout) stay
    /// protected; the deadline still expires if the task leaks or dies unexpectedly.
    fn refresh(&self) {
        self.supervisor
            .lock()
            .unwrap()
            .mark_restarting(&self.module, Instant::now() + self.hold);
    }
}

impl Drop for RestartHoldGuard {
    fn drop(&mut self) {
        self.supervisor
            .lock()
            .unwrap()
            .clear_restarting(&self.module);
    }
}

/// Handle a classified `Restart` command after user enrichment: gate on
/// trusted admin/owner, resolve the target, and either restart directly or ask
/// for confirmation when the module is currently in use.
#[allow(clippy::too_many_arguments)]
pub async fn handle_restart_command(
    chat: &ChatMessage,
    user_data_trusted: bool,
    flag: &str,
    target: &str,
    registry: &Arc<Mutex<CommandRegistry>>,
    aliases: &CommandAliases,
    discovered_registry: &Arc<Mutex<ModuleRegistry>>,
    orchestrator: &PipelineOrchestrator,
    ui_state: &Arc<Mutex<EngineState>>,
    supervisor: &SharedSupervisor,
    config_state: &Arc<Mutex<ConfigState>>,
    auth_store: &AuthStore,
) {
    let platform = chat.platform.clone();
    let channel_id = chat.channel_id.clone();

    if !is_admin_or_owner(chat, user_data_trusted) {
        crate::engine_reply_to_platform(
            orchestrator,
            ui_state,
            discovered_registry,
            &platform,
            &channel_id,
            denial_reply(),
        )
        .await;
        return;
    }

    let resolved = {
        let registry = registry.lock().unwrap();
        let discovered = discovered_registry.lock().unwrap();
        resolve_target(target, flag, &discovered, &registry, aliases)
    };
    let Some(module) = resolved else {
        let modules = {
            let registry = registry.lock().unwrap();
            let discovered = discovered_registry.lock().unwrap();
            supervised_modules(&discovered, &registry, aliases, flag)
        };
        let reply = unknown_target_reply(target, flag, &modules);
        crate::engine_reply_to_platform(
            orchestrator,
            ui_state,
            discovered_registry,
            &platform,
            &channel_id,
            &reply,
        )
        .await;
        return;
    };

    let timings = RestartTimings::from_config(&crate::config::get_config(config_state));

    let connected = orchestrator.is_module_connected(&module).await;
    let running = crate::queries::module_running(supervisor, &module);
    let building = crate::queries::module_building(supervisor, &module);
    let restarting = crate::queries::module_restarting(supervisor, &module);
    if is_module_in_use(connected, running, building, restarting) {
        let now = Instant::now();
        let pending = PendingRestart {
            module: module.clone(),
            flag: flag.to_string(),
            user_id: chat.user_uuid7.clone(),
            expires_at: now + timings.confirm_timeout,
        };
        ui_state.lock().unwrap().pending_restarts.insert(
            &platform,
            &channel_id,
            pending,
            now,
        );
        let reply = confirmation_prompt_reply(&module, timings.confirm_timeout);
        crate::engine_reply_to_platform(
            orchestrator,
            ui_state,
            discovered_registry,
            &platform,
            &channel_id,
            &reply,
        )
        .await;
        return;
    }

    send_restart_and_spawn(
        module,
        orchestrator,
        ui_state,
        discovered_registry,
        supervisor,
        config_state,
        auth_store,
        timings,
        platform,
        channel_id,
    )
    .await;
}

/// Handle a `y`/`yes`/`n`/`no` reply after enrichment: verify the pending entry
/// belongs to this user/platform/channel and that the user is still a trusted
/// admin/owner, then restart or cancel.
#[allow(clippy::too_many_arguments)]
pub async fn handle_restart_confirmation(
    chat: &ChatMessage,
    user_data_trusted: bool,
    confirm: bool,
    discovered_registry: &Arc<Mutex<ModuleRegistry>>,
    orchestrator: &PipelineOrchestrator,
    ui_state: &Arc<Mutex<EngineState>>,
    supervisor: &SharedSupervisor,
    config_state: &Arc<Mutex<ConfigState>>,
    auth_store: &AuthStore,
) -> bool {
    let platform = chat.platform.clone();
    let channel_id = chat.channel_id.clone();
    let pending = ui_state.lock().unwrap().pending_restarts.take(
        &platform,
        &channel_id,
        &chat.user_uuid7,
        Instant::now(),
    );
    let Some(pending) = pending else {
        return false;
    };
    if !is_admin_or_owner(chat, user_data_trusted) {
        crate::engine_reply_to_platform(
            orchestrator,
            ui_state,
            discovered_registry,
            &platform,
            &channel_id,
            denial_reply(),
        )
        .await;
        return true;
    }
    if !confirm {
        let reply = cancelled_reply(&pending.module);
        crate::engine_reply_to_platform(
            orchestrator,
            ui_state,
            discovered_registry,
            &platform,
            &channel_id,
            &reply,
        )
        .await;
        return true;
    }
    let timings = RestartTimings::from_config(&crate::config::get_config(config_state));
    send_restart_and_spawn(
        pending.module,
        orchestrator,
        ui_state,
        discovered_registry,
        supervisor,
        config_state,
        auth_store,
        timings,
        platform,
        channel_id,
    )
    .await;
    true
}

#[allow(clippy::too_many_arguments)]
async fn send_restart_and_spawn(
    module: String,
    orchestrator: &PipelineOrchestrator,
    ui_state: &Arc<Mutex<EngineState>>,
    discovered_registry: &Arc<Mutex<ModuleRegistry>>,
    supervisor: &SharedSupervisor,
    config_state: &Arc<Mutex<ConfigState>>,
    auth_store: &AuthStore,
    timings: RestartTimings,
    platform: String,
    channel_id: String,
) {
    let reply = restart_reply(&module);
    let flushed = crate::engine_reply_to_platform_flush(
        orchestrator,
        ui_state,
        discovered_registry,
        &platform,
        &channel_id,
        &reply,
    )
    .await;
    if !flushed {
        log_event_broadcast(
            ui_state,
            format!(
                "[restart] immediate reply for {module} did not flush to every adapter; continuing with grace"
            ),
        );
    }

    let supervisor = Arc::clone(supervisor);
    let config_state = Arc::clone(config_state);
    let discovered_registry = Arc::clone(discovered_registry);
    let ui_state = Arc::clone(ui_state);
    let orchestrator = orchestrator.clone();
    let auth_store = auth_store.clone();
    tokio::spawn(async move {
        tokio::time::sleep(timings.grace).await;
        run_restart(
            module,
            orchestrator,
            auth_store,
            supervisor,
            config_state,
            discovered_registry,
            ui_state,
            timings,
            platform,
            channel_id,
        )
        .await;
    });
}

#[allow(clippy::too_many_arguments)]
async fn run_restart(
    module: String,
    orchestrator: PipelineOrchestrator,
    auth_store: AuthStore,
    supervisor: SharedSupervisor,
    config_state: Arc<Mutex<ConfigState>>,
    discovered_registry: Arc<Mutex<ModuleRegistry>>,
    ui_state: Arc<Mutex<EngineState>>,
    timings: RestartTimings,
    platform: String,
    channel_id: String,
) {
    let hold = RestartHoldGuard::new(&supervisor, &module, timings.hold);

    let old_instance = orchestrator
        .slot_owner
        .lock()
        .await
        .get(&module)
        .cloned();
    let had_child = crate::queries::module_running(&supervisor, &module)
        || crate::queries::module_building(&supervisor, &module);

    // External/terminal/remote copies have no tracked child, so ask them to
    // leave gracefully through the protocol before the relaunch.
    if orchestrator.is_module_connected(&module).await {
        let session = auth_store
            .find_by_module(&module)
            .and_then(|(instance, _)| {
                auth_store
                    .get(&instance)
                    .map(|s| (instance, s.auth_token))
            });
        match session {
            Some((instance, token)) => {
                let container = ContainerForModule {
                    version: 3,
                    auth_token: token,
                    module_instance_uuid7: instance,
                    payload: Some(ModulePayload::Shutdown(Shutdown {
                        reason: "restart".to_string(),
                    })),
                };
                let sent = orchestrator
                    .send_to_module_and_flush(&module, container, "restart shutdown")
                    .await;
                log_event_broadcast(
                    &ui_state,
                    format!("[restart] sent shutdown to {module} ({sent:?})"),
                );
            }
            None => {
                log_event_broadcast(
                    &ui_state,
                    format!("[restart] no live session for {module}; skipping graceful shutdown"),
                );
            }
        }
        let deadline = Instant::now() + timings.shutdown_timeout;
        while Instant::now() < deadline && orchestrator.is_module_connected(&module).await {
            tokio::time::sleep(POLL).await;
        }
    }

    let stopped = crate::queries::stop_module(&supervisor, &module);
    let mut still_connected = orchestrator.is_module_connected(&module).await;
    if still_connected && had_child {
        // The killed child's socket cleanup may lag; give it a short settle.
        let deadline = Instant::now() + timings.child_settle;
        while Instant::now() < deadline 
            && orchestrator.is_module_connected(&module).await
        {
            tokio::time::sleep(POLL).await;
        }
        still_connected = orchestrator.is_module_connected(&module).await;
    }
    if still_connected && !had_child {
        // A module that ignored Shutdown must not get a duplicate spawn.
        let reason = "module is still connected after shutdown request";
        log_event_broadcast(&ui_state, format!("[restart] aborted {module}: {reason}"));
        let reply = failure_reply(&module, reason);
        crate::engine_reply_to_platform(
            &orchestrator,
            &ui_state,
            &discovered_registry,
            &platform,
            &channel_id,
            &reply,
        )
        .await;
        return;
    }

    let building = match crate::queries::start_module(
        &supervisor,
        &config_state,
        &discovered_registry,
        &ui_state,
        &module,
        None,
        false,
    ) {
        Ok(building) => {
            // An admin restart implies "launch and keep running": keep profile
            // reconcile from stopping it even if it is disabled in the active
            // profile or live_only while offline. This survives hold expiry.
            supervisor.lock().unwrap().mark_manual_running(&module);
            building
        }
        Err(e) => {
            log_event_broadcast(
                &ui_state,
                format!("[restart] failed to restart {module}: {e}"),
            );
            let reply = failure_reply(&module, &e);
            crate::engine_reply_to_platform(
                &orchestrator,
                &ui_state,
                &discovered_registry,
                &platform,
                &channel_id,
                &reply,
            )
            .await;
            return;
        }
    };
    log_event_broadcast(
        &ui_state,
        format!("[restart] relaunched {module} (stopped={stopped}, building={building})"),
    );

    let is_terminal = discovered_registry
        .lock()
        .unwrap()
        .get(&module)
        .map(|m| m.manifest.terminal)
        .unwrap_or(false);
    let started = Instant::now();
    loop {
        // A rebuild can legitimately take many minutes; keep the hold fresh
        // every poll rather than letting the initial deadline lapse.
        hold.refresh();
        if orchestrator.is_module_connected(&module).await {
            let owner = orchestrator.slot_owner.lock().await.get(&module).cloned();
            let new_owner = owner.as_deref() != old_instance.as_deref();
            if new_owner {
                log_event_broadcast(
                    &ui_state,
                    format!("[restart] {module} restarted and connected"),
                );
                let reply = success_reply(&module);
                crate::engine_reply_to_platform(
                    &orchestrator,
                    &ui_state,
                    &discovered_registry,
                    &platform,
                    &channel_id,
                    &reply,
                )
                .await;
                return;
            }
        }

        let now = Instant::now();
        let elapsed = now.duration_since(started);
        let currently_building = crate::queries::module_building(&supervisor, &module);

        let connected = orchestrator.is_module_connected(&module).await;
        let running = crate::queries::module_running(&supervisor, &module);
        if should_report_early_failure(
            is_terminal,
            elapsed,
            connected,
            running,
            currently_building,
            timings.early_fail_settle,
        ) {
            let reason = "module exited before connecting";
            log_event_broadcast(
                &ui_state,
                format!("[restart] failed to restart {module}: {reason}"),
            );
            let reply = failure_reply(&module, reason);
            crate::engine_reply_to_platform(
                &orchestrator,
                &ui_state,
                &discovered_registry,
                &platform,
                &channel_id,
                &reply,
            )
            .await;
            return;
        }

        let limit = connect_timeout(currently_building, &timings);
        if elapsed >= limit {
            let reason = if currently_building {
                "timed out waiting for rebuilt module to connect"
            } else {
                "timed out waiting for module to connect"
            };
            log_event_broadcast(
                &ui_state,
                format!("[restart] failed to restart {module}: {reason}"),
            );
            let reply = failure_reply(&module, reason);
            crate::engine_reply_to_platform(
                &orchestrator,
                &ui_state,
                &discovered_registry,
                &platform,
                &channel_id,
                &reply,
            )
            .await;
            return;
        }
        tokio::time::sleep(POLL).await;
    }
}
