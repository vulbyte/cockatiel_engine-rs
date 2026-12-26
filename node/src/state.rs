//! Pure, spawn-free node state: instance table + idempotency journal. The
//! runtime wraps these in locks and adds process handles/log rings.

use std::collections::{HashMap, VecDeque};

use cockatiel_proto::proto::{
    NodeInstanceState, NodeOperationAck, NodeOperationResult, NodeStandbyDecision,
};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum InstanceState {
    Stopped,
    Building,
    Starting,
    Running,
    Stopping,
    Standby,
    Failed,
}

impl InstanceState {
    pub fn to_proto(self) -> i32 {
        let state = match self {
            InstanceState::Stopped => NodeInstanceState::Stopped,
            InstanceState::Building => NodeInstanceState::Building,
            InstanceState::Starting => NodeInstanceState::Starting,
            InstanceState::Running => NodeInstanceState::Running,
            InstanceState::Stopping => NodeInstanceState::Stopping,
            InstanceState::Standby => NodeInstanceState::Standby,
            InstanceState::Failed => NodeInstanceState::Failed,
        };
        state as i32
    }

    pub fn from_proto(value: i32) -> InstanceState {
        match NodeInstanceState::try_from(value) {
            Ok(NodeInstanceState::Stopped) => InstanceState::Stopped,
            Ok(NodeInstanceState::Building) => InstanceState::Building,
            Ok(NodeInstanceState::Starting) => InstanceState::Starting,
            Ok(NodeInstanceState::Running) => InstanceState::Running,
            Ok(NodeInstanceState::Stopping) => InstanceState::Stopping,
            Ok(NodeInstanceState::Standby) => InstanceState::Standby,
            Ok(NodeInstanceState::Failed) => InstanceState::Failed,
            _ => InstanceState::Stopped,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InstanceRecord {
    pub instance_id: String,
    pub module_name: String,
    pub state: InstanceState,
    pub pid: Option<u32>,
    pub started_at_ms: i64,
    pub restart_count: i32,
    pub placement_generation: u64,
    pub exit_code: Option<i32>,
}

impl InstanceRecord {
    fn new(instance_id: &str, module_name: &str) -> InstanceRecord {
        InstanceRecord {
            instance_id: instance_id.to_string(),
            module_name: module_name.to_string(),
            state: InstanceState::Stopped,
            pid: None,
            started_at_ms: 0,
            restart_count: 0,
            placement_generation: 0,
            exit_code: None,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FenceError {
    pub current_generation: u64,
    pub op_generation: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StandbyOutcome {
    Accepted(u32),
    Rejected(&'static str),
}

#[derive(Default, Debug)]
pub struct InstanceTable {
    instances: HashMap<String, InstanceRecord>,
}

impl InstanceTable {
    pub fn new() -> InstanceTable {
        InstanceTable::default()
    }

    pub fn get(&self, instance_id: &str) -> Option<&InstanceRecord> {
        self.instances.get(instance_id)
    }

    pub fn get_mut(&mut self, instance_id: &str) -> Option<&mut InstanceRecord> {
        self.instances.get_mut(instance_id)
    }

    pub fn len(&self) -> usize {
        self.instances.len()
    }

    pub fn is_empty(&self) -> bool {
        self.instances.is_empty()
    }

    pub fn instance_ids(&self) -> Vec<String> {
        let mut ids: Vec<String> = self.instances.keys().cloned().collect();
        ids.sort();
        ids
    }

    /// Snapshot sorted by instance_id for stable state reports / tests.
    pub fn snapshot(&self) -> Vec<InstanceRecord> {
        let mut records: Vec<InstanceRecord> = self.instances.values().cloned().collect();
        records.sort_by(|a, b| a.instance_id.cmp(&b.instance_id));
        records
    }

    /// Reject an operation whose generation is behind the instance's current
    /// generation. Unknown instances have no fence to trip.
    pub fn check_generation(
        &self,
        instance_id: &str,
        op_generation: u64,
    ) -> Result<(), FenceError> {
        if let Some(inst) = self.instances.get(instance_id)
            && op_generation < inst.placement_generation
        {
            return Err(FenceError {
                current_generation: inst.placement_generation,
                op_generation,
            });
        }
        Ok(())
    }

    /// Begin a start: fence, create/update the record, and update generation
    /// (max of current/op). Caller must have stopped any prior child.
    pub fn begin_start(
        &mut self,
        instance_id: &str,
        module_name: &str,
        op_generation: u64,
        now_ms: i64,
    ) -> Result<&mut InstanceRecord, FenceError> {
        self.check_generation(instance_id, op_generation)?;
        let inst = self
            .instances
            .entry(instance_id.to_string())
            .or_insert_with(|| InstanceRecord::new(instance_id, module_name));
        inst.module_name = module_name.to_string();
        inst.placement_generation = inst.placement_generation.max(op_generation);
        inst.state = InstanceState::Starting;
        inst.pid = None;
        inst.started_at_ms = now_ms;
        inst.exit_code = None;
        Ok(inst)
    }

    /// Begin an auto-build-on-START: create/track the instance as BUILDING
    /// before the build starts so STOP can find and cancel it.
    pub fn begin_build(
        &mut self,
        instance_id: &str,
        module_name: &str,
        op_generation: u64,
        now_ms: i64,
    ) -> Result<&mut InstanceRecord, FenceError> {
        self.check_generation(instance_id, op_generation)?;
        let inst = self
            .instances
            .entry(instance_id.to_string())
            .or_insert_with(|| InstanceRecord::new(instance_id, module_name));
        inst.module_name = module_name.to_string();
        inst.placement_generation = inst.placement_generation.max(op_generation);
        inst.state = InstanceState::Building;
        inst.pid = None;
        inst.started_at_ms = now_ms;
        inst.exit_code = None;
        Ok(inst)
    }

    pub fn mark_running(&mut self, instance_id: &str, pid: u32, now_ms: i64) -> bool {
        if let Some(inst) = self.instances.get_mut(instance_id) {
            inst.state = InstanceState::Running;
            inst.pid = Some(pid);
            inst.started_at_ms = now_ms;
            inst.exit_code = None;
            true
        } else {
            false
        }
    }

    pub fn mark_stopping(&mut self, instance_id: &str) -> bool {
        if let Some(inst) = self.instances.get_mut(instance_id) {
            inst.state = InstanceState::Stopping;
            true
        } else {
            false
        }
    }

    pub fn mark_stopped(&mut self, instance_id: &str, exit_code: Option<i32>) -> bool {
        if let Some(inst) = self.instances.get_mut(instance_id) {
            inst.state = InstanceState::Stopped;
            inst.pid = None;
            inst.exit_code = exit_code;
            true
        } else {
            false
        }
    }

    pub fn mark_failed(&mut self, instance_id: &str, exit_code: Option<i32>) -> bool {
        if let Some(inst) = self.instances.get_mut(instance_id) {
            inst.state = InstanceState::Failed;
            inst.pid = None;
            inst.exit_code = exit_code;
            true
        } else {
            false
        }
    }

    /// Standby is reported only after the process is fully stopped. The record
    /// (and its proc handle/start params) is kept so a later START cold-starts.
    pub fn mark_standby(&mut self, instance_id: &str, exit_code: Option<i32>) -> bool {
        if let Some(inst) = self.instances.get_mut(instance_id) {
            inst.state = InstanceState::Standby;
            inst.pid = None;
            inst.exit_code = exit_code;
            true
        } else {
            false
        }
    }

    /// Unexpected child exit: zero exit => Stopped, nonzero/signal => Failed.
    pub fn on_unexpected_exit(&mut self, instance_id: &str, exit_code: Option<i32>) -> bool {
        let next = if exit_code == Some(0) {
            InstanceState::Stopped
        } else {
            InstanceState::Failed
        };
        if let Some(inst) = self.instances.get_mut(instance_id) {
            inst.state = next;
            inst.pid = None;
            inst.exit_code = exit_code;
            true
        } else {
            false
        }
    }

    pub fn increment_restart_count(&mut self, instance_id: &str) -> bool {
        if let Some(inst) = self.instances.get_mut(instance_id) {
            inst.restart_count = inst.restart_count.saturating_add(1);
            true
        } else {
            false
        }
    }

    pub fn standby_decision(
        &self,
        instance_id: &str,
        idle_secs: u32,
        allow_standby: bool,
    ) -> StandbyOutcome {
        let Some(inst) = self.instances.get(instance_id) else {
            return StandbyOutcome::Rejected("instance_not_found");
        };
        if inst.state != InstanceState::Running {
            return StandbyOutcome::Rejected("not_running");
        }
        if !allow_standby {
            return StandbyOutcome::Rejected("policy");
        }
        StandbyOutcome::Accepted(idle_secs)
    }
}

#[derive(Clone, Debug, Default)]
pub struct OpRecord {
    pub ack: Option<NodeOperationAck>,
    pub result: Option<NodeOperationResult>,
    pub standby: Option<NodeStandbyDecision>,
    pub in_flight: bool,
}

impl OpRecord {
    pub fn has_terminal_response(&self) -> bool {
        self.result.is_some() || self.standby.is_some()
    }
}

/// Bounded op_id -> cached response journal. `begin_new` returns the cached
/// record for duplicates without letting the caller re-execute the op.
pub struct OpJournal {
    entries: HashMap<String, OpRecord>,
    order: VecDeque<String>,
    cap: usize,
}

impl OpJournal {
    pub fn new(cap: usize) -> OpJournal {
        OpJournal {
            entries: HashMap::new(),
            order: VecDeque::new(),
            cap: cap.max(1),
        }
    }

    pub fn get(&self, op_id: &str) -> Option<&OpRecord> {
        self.entries.get(op_id)
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    fn ensure_entry(&mut self, op_id: &str) -> &mut OpRecord {
        if !self.entries.contains_key(op_id) {
            while self.entries.len() >= self.cap {
                let Some(old) = self.order.pop_front() else {
                    break;
                };
                self.entries.remove(&old);
            }
            self.order.push_back(op_id.to_string());
            self.entries.insert(op_id.to_string(), OpRecord::default());
        }
        self.entries.get_mut(op_id).expect("entry inserted")
    }

    /// Register a new in-flight op, or return the cached record if `op_id` was
    /// seen before (duplicate => do not respawn).
    pub fn begin_new(&mut self, op_id: &str) -> Option<OpRecord> {
        if let Some(record) = self.entries.get(op_id) {
            return Some(record.clone());
        }
        let entry = self.ensure_entry(op_id);
        entry.in_flight = true;
        None
    }

    pub fn record_ack(&mut self, ack: NodeOperationAck) {
        let op_id = ack.op_id.clone();
        self.ensure_entry(&op_id).ack = Some(ack);
    }

    pub fn record_result(&mut self, result: NodeOperationResult) {
        let op_id = result.op_id.clone();
        self.ensure_entry(&op_id).result = Some(result);
    }

    pub fn record_standby(&mut self, decision: NodeStandbyDecision) {
        let op_id = decision.op_id.clone();
        self.ensure_entry(&op_id).standby = Some(decision);
    }

    pub fn finish(&mut self, op_id: &str) {
        if let Some(entry) = self.entries.get_mut(op_id) {
            entry.in_flight = false;
        }
    }

    /// On reconnect, drop in-flight entries that never produced a terminal
    /// response so the engine's retry can execute them; keep completed caches.
    pub fn clear_in_flight(&mut self) {
        let to_remove: Vec<String> = self
            .entries
            .iter()
            .filter(|(_, rec)| rec.in_flight && !rec.has_terminal_response())
            .map(|(id, _)| id.clone())
            .collect();
        for id in to_remove {
            self.entries.remove(&id);
        }
        self.order.retain(|id| self.entries.contains_key(id));
        for rec in self.entries.values_mut() {
            rec.in_flight = false;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use cockatiel_proto::proto::NodeOpOutcome;

    fn ack(op_id: &str, outcome: NodeOpOutcome) -> NodeOperationAck {
        NodeOperationAck {
            op_id: op_id.to_string(),
            instance_id: "i".into(),
            outcome: outcome as i32,
            reason: String::new(),
            engine_epoch: 1,
        }
    }

    fn result(op_id: &str, outcome: NodeOpOutcome) -> NodeOperationResult {
        NodeOperationResult {
            op_id: op_id.to_string(),
            outcome: outcome as i32,
            reason: String::new(),
            exit_code: 0,
            error_code: String::new(),
            detail: String::new(),
        }
    }

    #[test]
    fn generation_fence_rejects_stale_and_updates_on_start() {
        let mut table = InstanceTable::new();
        table.begin_start("inst-1", "mod", 5, 100).unwrap();
        assert_eq!(table.get("inst-1").unwrap().placement_generation, 5);

        let err = table.begin_start("inst-1", "mod", 4, 200).unwrap_err();
        assert_eq!(err.current_generation, 5);
        assert_eq!(err.op_generation, 4);
        assert_eq!(table.check_generation("inst-1", 4).unwrap_err().current_generation, 5);

        table.check_generation("inst-1", 5).unwrap();
        table.check_generation("inst-1", 6).unwrap();
        table.begin_start("inst-1", "mod", 6, 300).unwrap();
        assert_eq!(table.get("inst-1").unwrap().placement_generation, 6);

        // Unknown instance has no fence.
        table.check_generation("other", 0).unwrap();
    }

    #[test]
    fn state_transitions_and_unexpected_exit() {
        let mut table = InstanceTable::new();
        table.begin_start("a", "m", 1, 10).unwrap();
        assert_eq!(table.get("a").unwrap().state, InstanceState::Starting);
        assert!(table.mark_running("a", 42, 20));
        let rec = table.get("a").unwrap();
        assert_eq!(rec.state, InstanceState::Running);
        assert_eq!(rec.pid, Some(42));
        assert_eq!(rec.started_at_ms, 20);

        assert!(table.on_unexpected_exit("a", Some(3)));
        let rec = table.get("a").unwrap();
        assert_eq!(rec.state, InstanceState::Failed);
        assert_eq!(rec.pid, None);
        assert_eq!(rec.exit_code, Some(3));

        table.mark_running("a", 43, 30);
        assert!(table.mark_stopping("a"));
        assert_eq!(table.get("a").unwrap().state, InstanceState::Stopping);
        assert!(table.mark_stopped("a", Some(0)));
        let rec = table.get("a").unwrap();
        assert_eq!(rec.state, InstanceState::Stopped);
        assert_eq!(rec.pid, None);

        table.mark_running("a", 44, 40);
        table.on_unexpected_exit("a", Some(0));
        assert_eq!(table.get("a").unwrap().state, InstanceState::Stopped);
        assert_eq!(table.get("a").unwrap().exit_code, Some(0));
    }

    #[test]
    fn standby_accept_reject_policy_and_missing() {
        let mut table = InstanceTable::new();
        assert_eq!(
            table.standby_decision("missing", 30, true),
            StandbyOutcome::Rejected("instance_not_found")
        );
        table.begin_start("i", "m", 1, 0).unwrap();
        table.mark_running("i", 1, 0);
        assert_eq!(
            table.standby_decision("i", 30, false),
            StandbyOutcome::Rejected("policy")
        );
        assert_eq!(
            table.standby_decision("i", 30, true),
            StandbyOutcome::Accepted(30)
        );
        // Accepting a standby request schedules the stop but does not change
        // RUNNING immediately.
        assert_eq!(table.get("i").unwrap().state, InstanceState::Running);

        // Non-running instances cannot enter standby.
        assert_eq!(
            table.standby_decision("i", 30, true),
            StandbyOutcome::Accepted(30)
        );
        let mut stopped = InstanceTable::new();
        stopped.begin_start("s", "m", 1, 0).unwrap();
        assert_eq!(
            stopped.standby_decision("s", 30, true),
            StandbyOutcome::Rejected("not_running")
        );
        assert_eq!(
            stopped.standby_decision("missing", 30, true),
            StandbyOutcome::Rejected("instance_not_found")
        );
    }

    #[test]
    fn mark_standby_clears_pid_and_keeps_record() {
        let mut table = InstanceTable::new();
        table.begin_start("i", "m", 1, 0).unwrap();
        table.mark_running("i", 42, 0);
        assert!(table.mark_standby("i", Some(0)));
        let rec = table.get("i").unwrap();
        assert_eq!(rec.state, InstanceState::Standby);
        assert_eq!(rec.pid, None);
        assert_eq!(rec.exit_code, Some(0));
    }

    #[test]
    fn journal_caches_ack_and_result_idempotently() {
        let mut journal = OpJournal::new(8);
        assert!(journal.begin_new("op-1").is_none());
        assert!(journal.begin_new("op-1").unwrap().ack.is_none());

        journal.record_ack(ack("op-1", NodeOpOutcome::Accepted));
        journal.record_result(result("op-1", NodeOpOutcome::Succeeded));
        journal.finish("op-1");

        let dup = journal.begin_new("op-1").expect("duplicate op id");
        assert_eq!(dup.ack.unwrap().outcome, NodeOpOutcome::Accepted as i32);
        assert_eq!(dup.result.unwrap().outcome, NodeOpOutcome::Succeeded as i32);
        assert!(!dup.in_flight);
        assert_eq!(journal.len(), 1);
    }

    #[test]
    fn journal_evicts_oldest_and_clears_unfinished_in_flight() {
        let mut journal = OpJournal::new(2);
        journal.begin_new("a");
        journal.record_result(result("a", NodeOpOutcome::Succeeded));
        journal.finish("a");
        journal.begin_new("b");
        journal.record_result(result("b", NodeOpOutcome::Succeeded));
        journal.finish("b");
        journal.begin_new("c");
        assert_eq!(journal.len(), 2);
        assert!(journal.get("a").is_none());

        // "c" never finished -> reconnect retry must be allowed to run it.
        journal.clear_in_flight();
        assert!(journal.get("c").is_none());
        assert!(journal.get("b").is_some());
    }
}
