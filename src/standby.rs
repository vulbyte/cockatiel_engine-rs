//! Engine-side advisory standby policy and request loop.
//!
//! Once per `standby_check_secs`, for every placed module whose node reports a
//! remote instance in RUNNING state and whose effective policy allows standby,
//! compare the module's engine auth-session `last_activity_ms` against
//! `standby_idle_secs` and send a `STANDBY_REQUEST`. The node owns the actual
//! process lifecycle; the engine only requests and records/tracks decisions.

use std::collections::{HashMap, HashSet};
use std::sync::{Arc, Mutex};

use crate::auth::AuthStore;
use crate::cockatiel_protobuf::{
    node_operation::Params as OpParams, NodeInstanceState, NodeOperation, NodeOpKind,
    NodeStandbyRequest,
};
use crate::config::{self, ConfigState};
use crate::module_manager::ModuleRegistry;
use crate::node_link::{self, NodeHub};
use crate::EngineState;

/// Requested cold-start timeout hint passed to the node.
pub const STANDBY_START_TIMEOUT_SECS: u32 = 30;
/// Engine-side operation timeout for the request itself.
pub const STANDBY_OP_TIMEOUT_SECS: u32 = 30;

/// Effective standby permission: engine config AND manifest opt-out.
/// Absent manifest flag (`None`) defers to the engine config.
pub fn effective_allow_standby(config_allow: bool, manifest_allow: Option<bool>) -> bool {
    config_allow && manifest_allow.unwrap_or(true)
}

/// The last standby request sent for one `(node, instance)`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StandbyAttempt {
    pub last_attempt_ms: i64,
    pub last_activity_ms: i64,
    pub instance_id: String,
    pub generation: u64,
    pub state: i32,
}

/// Local cooldown / dedupe tracking. Keyed by `"<node_id>:<instance_id>"`.
#[derive(Default, Debug)]
pub struct StandbyTracker {
    attempts: HashMap<String, StandbyAttempt>,
}

impl StandbyTracker {
    #[cfg(test)]
    pub fn attempt(&self, key: &str) -> Option<&StandbyAttempt> {
        self.attempts.get(key)
    }

    pub fn record(&mut self, key: &str, attempt: StandbyAttempt) {
        self.attempts.insert(key.to_string(), attempt);
    }

    pub fn clear(&mut self) {
        self.attempts.clear();
    }

    /// Drop tracking for instances no longer eligible (stopped, standby, no
    /// session, removed placement), so a later start gets a fresh attempt.
    pub fn retain(&mut self, active: &HashSet<String>) {
        self.attempts.retain(|key, _| active.contains(key));
    }

    /// Whether a standby request should be sent now. Pure so the timing,
    /// dedupe and cooldown rules can be unit-tested without a hub.
    #[allow(clippy::too_many_arguments)]
    pub fn should_request(
        &self,
        key: &str,
        now_ms: i64,
        idle_secs: u32,
        check_secs: u32,
        last_activity_ms: i64,
        instance_id: &str,
        generation: u64,
        state: i32,
        pending_op: bool,
    ) -> bool {
        if pending_op {
            return false;
        }
        let idle_ms = idle_secs as i64 * 1000;
        if now_ms.saturating_sub(last_activity_ms) < idle_ms {
            return false;
        }
        let Some(prev) = self.attempts.get(key) else {
            return true;
        };
        // A new instance/generation or state transition clears cooldown.
        if prev.instance_id != instance_id || prev.generation != generation || prev.state != state
        {
            return true;
        }
        // New session activity (including reconnect, which stamps
        // last_activity_ms) clears cooldown.
        if last_activity_ms > prev.last_activity_ms {
            return true;
        }
        // After a request (accepted or rejected), wait before asking again.
        let cooldown_ms = idle_secs.max(check_secs).max(1) as i64 * 1000;
        now_ms.saturating_sub(prev.last_attempt_ms) >= cooldown_ms
    }
}

/// One standby check pass. Sends at most one STANDBY_REQUEST per eligible
/// running instance; never blocks heartbeat handling.
pub fn tick(
    hub: &NodeHub,
    config_state: &Arc<Mutex<ConfigState>>,
    discovered_registry: &Arc<Mutex<ModuleRegistry>>,
    auth_store: &AuthStore,
    ui_state: &Arc<Mutex<EngineState>>,
    tracker: &mut StandbyTracker,
    now_ms: i64,
) {
    let cfg = config::get_config(config_state);
    if !cfg.allow_standby {
        tracker.clear();
        return;
    }
    let check_secs = config::effective_standby_check_secs(cfg.standby_check_secs);
    let idle_secs = cfg.standby_idle_secs;
    let mut active: HashSet<String> = HashSet::new();

    for (module, node_id) in hub.placements() {
        if !hub.is_online(&node_id) {
            continue;
        }
        let Some(snapshot) = hub.node_snapshot(&node_id) else {
            continue;
        };
        let Some(inst) = snapshot.instances.values().find(|inst| {
            inst.module_name == module
                && inst.state == NodeInstanceState::Running as i32
        }) else {
            continue;
        };
        let manifest_allow = {
            let reg = discovered_registry.lock().unwrap();
            reg.get(&module).and_then(|m| m.manifest.allow_standby)
        };
        if !effective_allow_standby(cfg.allow_standby, manifest_allow) {
            continue;
        }
        // Only standby connected modules: no live engine session -> skip.
        let Some((session_key, last_activity_ms)) = auth_store.find_by_module(&module) else {
            continue;
        };
        let connected = auth_store
            .get(&session_key)
            .map(|s| s.shutdown_at.is_none() && s.authenticated)
            .unwrap_or(false);
        if !connected {
            continue;
        }

        let key = format!("{node_id}:{}", inst.instance_id);
        active.insert(key.clone());
        let pending = hub
            .pending_operation(
                &node_id,
                &module,
                &[NodeOpKind::StandbyRequest as i32],
            )
            .is_some();
        if !tracker.should_request(
            &key,
            now_ms,
            idle_secs,
            check_secs,
            last_activity_ms,
            &inst.instance_id,
            inst.placement_generation,
            inst.state,
            pending,
        ) {
            continue;
        }

        let op_id = uuid::Uuid::now_v7().to_string();
        let op = NodeOperation {
            op_id: op_id.clone(),
            kind: NodeOpKind::StandbyRequest as i32,
            instance_id: inst.instance_id.clone(),
            module_name: module.clone(),
            node_id: node_id.clone(),
            engine_epoch: hub.engine_epoch(),
            placement_generation: inst.placement_generation,
            timeout_secs: STANDBY_OP_TIMEOUT_SECS,
            source_module_name: String::new(),
            params: Some(OpParams::StandbyRequest(NodeStandbyRequest {
                idle_secs,
                queue_cap: 0,
                start_timeout_secs: STANDBY_START_TIMEOUT_SECS,
            })),
        };
        match hub.send_operation(&node_id, op) {
            Ok(()) => {
                tracker.record(
                    &key,
                    StandbyAttempt {
                        last_attempt_ms: now_ms,
                        last_activity_ms,
                        instance_id: inst.instance_id.clone(),
                        generation: inst.placement_generation,
                        state: inst.state,
                    },
                );
                crate::log_event_broadcast(
                    ui_state,
                    format!(
                        "[standby] requested standby for {module} on {node_id} (instance {}, idle {}s, op {op_id})",
                        inst.instance_id, idle_secs
                    ),
                );
            }
            Err(e) => {
                crate::log_event_broadcast(
                    ui_state,
                    format!("[standby] request for {module} on {node_id} failed: {e}"),
                );
            }
        }
    }
    tracker.retain(&active);
}

/// Spawn the background standby request loop. Called from main only when the
/// node hub is enabled; the loop re-reads the global hub each pass.
pub fn spawn_task(
    config_state: Arc<Mutex<ConfigState>>,
    discovered_registry: Arc<Mutex<ModuleRegistry>>,
    auth_store: AuthStore,
    ui_state: Arc<Mutex<EngineState>>,
) {
    tokio::spawn(async move {
        let mut tracker = StandbyTracker::default();
        loop {
            let check_secs = config::effective_standby_check_secs(
                config::get_config(&config_state).standby_check_secs,
            );
            if let Some(hub) = node_link::global() {
                tick(
                    &hub,
                    &config_state,
                    &discovered_registry,
                    &auth_store,
                    &ui_state,
                    &mut tracker,
                    node_link::now_ms(),
                );
            }
            tokio::time::sleep(std::time::Duration::from_secs(check_secs as u64)).await;
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn effective_policy_requires_config_and_manifest_opt_in() {
        assert!(!effective_allow_standby(false, None));
        assert!(!effective_allow_standby(false, Some(true)));
        assert!(!effective_allow_standby(true, Some(false)));
        assert!(effective_allow_standby(true, None));
        assert!(effective_allow_standby(true, Some(true)));
    }

    #[test]
    fn should_request_waits_for_idle_window_and_skips_pending() {
        let tracker = StandbyTracker::default();
        let now = 1_000_000;
        // Only 5s idle, window is 30s -> no request.
        assert!(!tracker.should_request(
            "n:i",
            now,
            30,
            10,
            now - 5_000,
            "i",
            1,
            NodeInstanceState::Running as i32,
            false,
        ));
        // 30s idle reached -> request.
        assert!(tracker.should_request(
            "n:i",
            now,
            30,
            10,
            now - 30_000,
            "i",
            1,
            NodeInstanceState::Running as i32,
            false,
        ));
        // A pending request suppresses duplicates.
        assert!(!tracker.should_request(
            "n:i",
            now,
            30,
            10,
            now - 60_000,
            "i",
            1,
            NodeInstanceState::Running as i32,
            true,
        ));
    }

    #[test]
    fn cooldown_blocks_spam_until_window_or_new_activity_or_restart() {
        let mut tracker = StandbyTracker::default();
        let t0 = 2_000_000;
        let idle_secs = 30;
        let check_secs = 10;
        let activity = t0 - 30_000;
        let key = "node-1:inst-1";
        assert!(tracker.should_request(
            key,
            t0,
            idle_secs,
            check_secs,
            activity,
            "inst-1",
            1,
            NodeInstanceState::Running as i32,
            false,
        ));
        tracker.record(
            key,
            StandbyAttempt {
                last_attempt_ms: t0,
                last_activity_ms: activity,
                instance_id: "inst-1".into(),
                generation: 1,
                state: NodeInstanceState::Running as i32,
            },
        );

        // Rejected/accepted decision clears pending op, but cooldown holds.
        assert!(!tracker.should_request(
            key,
            t0 + 5_000,
            idle_secs,
            check_secs,
            activity,
            "inst-1",
            1,
            NodeInstanceState::Running as i32,
            false,
        ));
        // Retry after max(idle_secs, check_secs).
        assert!(tracker.should_request(
            key,
            t0 + 30_000,
            idle_secs,
            check_secs,
            activity,
            "inst-1",
            1,
            NodeInstanceState::Running as i32,
            false,
        ));
        // New session activity immediately allows a fresh request.
        assert!(tracker.should_request(
            key,
            t0 + 5_000,
            idle_secs,
            check_secs,
            activity + 1_000,
            "inst-1",
            1,
            NodeInstanceState::Running as i32,
            false,
        ));
        // A new placement generation also clears cooldown.
        assert!(tracker.should_request(
            key,
            t0 + 5_000,
            idle_secs,
            check_secs,
            activity,
            "inst-1",
            2,
            NodeInstanceState::Running as i32,
            false,
        ));
        // Inactivity again after cooldown no longer applies -> waits idle window.
        tracker.clear();
        assert!(!tracker.should_request(
            key,
            t0 + 5_000,
            idle_secs,
            check_secs,
            t0 + 4_000,
            "inst-1",
            1,
            NodeInstanceState::Running as i32,
            false,
        ));
    }

    #[test]
    fn retain_drops_ineligible_instances() {
        let mut tracker = StandbyTracker::default();
        let attempt = StandbyAttempt {
            last_attempt_ms: 1,
            last_activity_ms: 0,
            instance_id: "inst-1".into(),
            generation: 1,
            state: NodeInstanceState::Running as i32,
        };
        tracker.record("node:inst-1", attempt.clone());
        tracker.record("node:inst-2", attempt);
        let mut active = HashSet::new();
        active.insert("node:inst-1".to_string());
        tracker.retain(&active);
        assert!(tracker.attempt("node:inst-1").is_some());
        assert!(tracker.attempt("node:inst-2").is_none());
    }
}
