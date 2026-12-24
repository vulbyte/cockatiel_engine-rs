//! Runtime core: persistent node state (identity, epoch, op journal) plus the
//! live process table and outbound envelope sender.

use std::collections::HashMap;
use std::sync::atomic::{AtomicU32, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use cockatiel_proto::proto::node_envelope::Payload as NodePayload;
use cockatiel_proto::proto::{
    NodeEnvelope, NodeInstance, NodeStartParams, NodeStateReport,
};
use cockatiel_proto::NODE_PROTOCOL_VERSION;
use tokio::process::Child;
use tokio::sync::{mpsc, oneshot};
use tokio::time::sleep;

use crate::config::{Config, now_ms};
use crate::identity::{EpochStore, Identity};
use crate::manifest::DiscoveredModule;
use crate::process::{
    self, LaunchSpec, LogRing, build_launch_spec, materialize_config, spawn_child,
    spawn_log_readers,
};
use crate::state::{FenceError, InstanceState, InstanceTable, OpJournal};

pub struct NodeCore {
    pub config: Config,
    pub identity: Identity,
    pub epoch_store: tokio::sync::Mutex<EpochStore>,
    pub current_epoch: Arc<AtomicU64>,
    pub journal: Mutex<OpJournal>,
    pub runtime: tokio::sync::Mutex<RuntimeState>,
    pub report_seq: AtomicU32,
}

#[derive(Default)]
pub struct RuntimeState {
    pub table: InstanceTable,
    pub procs: HashMap<String, ProcHandle>,
}

pub struct ProcHandle {
    pub child: Option<Child>,
    pub log: Arc<Mutex<LogRing>>,
    pub last_start: Option<NodeStartParams>,
    pub module_dir: std::path::PathBuf,
    pub data_dir: std::path::PathBuf,
}

impl NodeCore {
    pub fn new(config: Config, identity: Identity, epoch_store: EpochStore) -> NodeCore {
        let highest = epoch_store.highest();
        NodeCore {
            config,
            identity,
            epoch_store: tokio::sync::Mutex::new(epoch_store),
            current_epoch: Arc::new(AtomicU64::new(highest)),
            journal: Mutex::new(OpJournal::new(4096)),
            runtime: tokio::sync::Mutex::new(RuntimeState::default()),
            report_seq: AtomicU32::new(0),
        }
    }

    pub fn epoch(&self) -> u64 {
        self.current_epoch.load(Ordering::SeqCst)
    }

    pub fn set_epoch(&self, epoch: u64) {
        self.current_epoch.store(epoch, Ordering::SeqCst);
    }

    pub fn next_report_seq(&self) -> u32 {
        self.report_seq.fetch_add(1, Ordering::SeqCst).wrapping_add(1)
    }

    pub async fn state_report(&self) -> NodeStateReport {
        let rt = self.runtime.lock().await;
        let instances = rt
            .table
            .snapshot()
            .into_iter()
            .map(|rec| {
                let rss_bytes = rt
                    .procs
                    .get(&rec.instance_id)
                    .and_then(|p| p.child.as_ref())
                    .and_then(|c| c.id())
                    .map(read_rss_bytes)
                    .unwrap_or(0);
                NodeInstance {
                    instance_id: rec.instance_id,
                    module_name: rec.module_name,
                    state: rec.state.to_proto(),
                    pid: rec.pid.map(|p| p as i32).unwrap_or(0),
                    started_at_ms: rec.started_at_ms,
                    restart_count: rec.restart_count,
                    rss_bytes,
                    pss_bytes: 0,
                    placement_generation: rec.placement_generation,
                }
            })
            .collect();
        drop(rt);
        NodeStateReport {
            seq: self.next_report_seq(),
            instances,
            generated_at_ms: now_ms(),
            engine_epoch: self.epoch(),
        }
    }

    pub async fn record_last_start(
        &self,
        instance_id: &str,
        params: NodeStartParams,
    ) {
        let mut rt = self.runtime.lock().await;
        if let Some(proc) = rt.procs.get_mut(instance_id) {
            proc.last_start = Some(params);
        }
    }

    pub async fn update_last_start_env(&self, instance_id: &str, env_json: Vec<u8>) {
        let mut rt = self.runtime.lock().await;
        if let Some(proc) = rt.procs.get_mut(instance_id) {
            if let Some(start) = proc.last_start.as_mut() {
                start.env_json = env_json;
            } else {
                proc.last_start = Some(NodeStartParams {
                    env_json,
                    ..Default::default()
                });
            }
        }
    }

    pub async fn last_start(&self, instance_id: &str) -> Option<NodeStartParams> {
        let rt = self.runtime.lock().await;
        rt.procs.get(instance_id).and_then(|p| p.last_start.clone())
    }

    pub async fn allow_standby(&self, instance_id: &str) -> bool {
        let rt = self.runtime.lock().await;
        rt.procs
            .get(instance_id)
            .and_then(|p| p.last_start.as_ref())
            .map(|s| s.allow_standby)
            .unwrap_or(false)
    }

    #[cfg(test)]
    pub async fn log_snapshot(&self, instance_id: &str) -> Option<Vec<u8>> {
        let rt = self.runtime.lock().await;
        rt.procs
            .get(instance_id)
            .map(|p| p.log.lock().map(|l| l.snapshot()).unwrap_or_default())
    }
}

fn read_rss_bytes(pid: u32) -> u64 {
    #[cfg(target_os = "linux")]
    {
        if let Ok(raw) = std::fs::read_to_string(format!("/proc/{pid}/statm")) {
            if let Some(pages) = raw.split_whitespace().nth(1).and_then(|v| v.parse::<u64>().ok()) {
                return pages.saturating_mul(4096);
            }
        }
        0
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = pid;
        0
    }
}

#[derive(Debug)]
pub enum StartError {
    Fence(FenceError),
    Config(String),
    Spawn(String),
}

/// Spawn a module process for `instance_id`, materializing config first. Fence
/// update happens at begin_start; a spawn/config failure marks the instance
/// FAILED.
pub async fn spawn_instance(
    core: &NodeCore,
    module: &DiscoveredModule,
    instance_id: &str,
    module_name: &str,
    launch: &LaunchSpec,
    params: NodeStartParams,
    generation: u64,
) -> Result<u32, StartError> {
    {
        let mut rt = core.runtime.lock().await;
        rt.table
            .begin_start(instance_id, module_name, generation, now_ms())
            .map_err(StartError::Fence)?;
    }

    if let Err(e) = materialize_config(
        &core.config.data_dir,
        module_name,
        &params.config_json,
    ) {
        let mut rt = core.runtime.lock().await;
        rt.table.mark_failed(instance_id, None);
        return Err(StartError::Config(e));
    }

    let mut child = match spawn_child(launch) {
        Ok(child) => child,
        Err(e) => {
            let mut rt = core.runtime.lock().await;
            rt.table.mark_failed(instance_id, None);
            return Err(StartError::Spawn(format!("spawn {}: {e}", launch.program)));
        }
    };
    let Some(pid) = child.id() else {
        let mut rt = core.runtime.lock().await;
        rt.table.mark_failed(instance_id, None);
        return Err(StartError::Spawn("child exited before pid was assigned".to_string()));
    };
    let log = Arc::new(Mutex::new(LogRing::new(process::LOG_RING_CAP)));
    spawn_log_readers(&mut child, log.clone(), format!("{module_name}/{instance_id}"));

    let mut rt = core.runtime.lock().await;
    rt.table.mark_running(instance_id, pid, now_ms());
    rt.procs.insert(
        instance_id.to_string(),
        ProcHandle {
            child: Some(child),
            log,
            last_start: Some(params),
            module_dir: module.dir.clone(),
            data_dir: launch.data_dir.clone(),
        },
    );
    Ok(pid)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StopOutcome {
    Stopped { exit_code: Option<i32> },
    AlreadyStopped { exit_code: Option<i32> },
}

/// Stop one instance: TERM its process group, wait `grace_secs` (default 2 when
/// graceful), then KILL. `graceful == false` goes straight to KILL.
pub async fn stop_instance(
    core: &NodeCore,
    instance_id: &str,
    graceful: bool,
    grace_secs: u32,
) -> Result<StopOutcome, String> {
    let grace = if grace_secs == 0 { 2 } else { grace_secs };

    let pid = {
        let mut rt = core.runtime.lock().await;
        let Some(record) = rt.table.get(instance_id) else {
            return Err("instance_not_found".to_string());
        };
        let existing_code = record.exit_code;
        let has_child = rt
            .procs
            .get(instance_id)
            .map(|p| p.child.is_some())
            .unwrap_or(false);
        if !has_child {
            rt.table.mark_stopped(instance_id, existing_code);
            return Ok(StopOutcome::AlreadyStopped {
                exit_code: existing_code,
            });
        }
        rt.table.mark_stopping(instance_id);
        rt.table.get(instance_id).and_then(|r| r.pid)
    };

    let Some(pid) = pid else {
        let mut rt = core.runtime.lock().await;
        if let Some(p) = rt.procs.get_mut(instance_id) {
            p.child = None;
        }
        rt.table.mark_stopped(instance_id, None);
        return Ok(StopOutcome::AlreadyStopped { exit_code: None });
    };

    if graceful {
        #[cfg(unix)]
        process::send_term(pid);
        #[cfg(not(unix))]
        {
            let mut rt = core.runtime.lock().await;
            if let Some(child) = rt.procs.get_mut(instance_id).and_then(|p| p.child.as_mut()) {
                let _ = child.start_kill();
            }
        }
        let deadline = tokio::time::Instant::now() + Duration::from_secs(grace as u64);
        loop {
            if let Some(code) = reap_once(core, instance_id).await? {
                return Ok(StopOutcome::Stopped { exit_code: code });
            }
            if tokio::time::Instant::now() >= deadline {
                break;
            }
            sleep(Duration::from_millis(50)).await;
        }
    }

    // Kill phase.
    #[cfg(unix)]
    process::send_kill(pid);
    #[cfg(not(unix))]
    {
        let mut rt = core.runtime.lock().await;
        if let Some(child) = rt.procs.get_mut(instance_id).and_then(|p| p.child.as_mut()) {
            let _ = child.kill().await;
        }
    }
    let kill_deadline = tokio::time::Instant::now() + Duration::from_secs(2);
    loop {
        if let Some(code) = reap_once(core, instance_id).await? {
            return Ok(StopOutcome::Stopped { exit_code: code });
        }
        if tokio::time::Instant::now() >= kill_deadline {
            let mut rt = core.runtime.lock().await;
            if let Some(p) = rt.procs.get_mut(instance_id) {
                p.child = None;
            }
            rt.table.mark_stopped(instance_id, None);
            return Ok(StopOutcome::Stopped { exit_code: None });
        }
        sleep(Duration::from_millis(25)).await;
    }
}

async fn reap_once(core: &NodeCore, instance_id: &str) -> Result<Option<Option<i32>>, String> {
    let mut rt = core.runtime.lock().await;
    let Some(proc) = rt.procs.get_mut(instance_id) else {
        return Ok(None);
    };
    let Some(child) = proc.child.as_mut() else {
        let code = rt.table.get(instance_id).and_then(|r| r.exit_code);
        return Ok(Some(code));
    };
    match child.try_wait() {
        Ok(Some(status)) => {
            let code = status.code();
            proc.child = None;
            rt.table.mark_stopped(instance_id, code);
            Ok(Some(code))
        }
        Ok(None) => Ok(None),
        Err(e) => Err(format!("wait for {instance_id}: {e}")),
    }
}

/// Reap unexpectedly exited children. Returns instance ids whose state changed.
pub async fn poll_children(core: &NodeCore) -> Vec<String> {
    let mut rt = core.runtime.lock().await;
    let RuntimeState { table, procs } = &mut *rt;
    let mut changed = Vec::new();
    for (instance_id, proc) in procs.iter_mut() {
        let Some(child) = proc.child.as_mut() else {
            continue;
        };
        let state = table.get(instance_id).map(|r| r.state);
        if state == Some(InstanceState::Stopping) {
            continue;
        }
        match child.try_wait() {
            Ok(Some(status)) => {
                let code = status.code();
                proc.child = None;
                if table.on_unexpected_exit(instance_id, code) {
                    changed.push(instance_id.clone());
                }
            }
            Ok(None) => {}
            Err(e) => {
                tracing::warn!(instance = %instance_id, error = %e, "child wait failed");
                proc.child = None;
                if table.mark_failed(instance_id, None) {
                    changed.push(instance_id.clone());
                }
            }
        }
    }
    changed
}

/// Stop every instance: broadcast TERM, wait grace, then broadcast KILL.
pub async fn stop_all(core: &NodeCore, graceful: bool, grace_secs: u32) {
    let grace = if grace_secs == 0 { 2 } else { grace_secs };
    let live_pids: Vec<(String, u32)> = {
        let mut rt = core.runtime.lock().await;
        let ids = rt.table.instance_ids();
        let mut pids = Vec::new();
        for id in ids {
            let has_child = rt.procs.get(&id).map(|p| p.child.is_some()).unwrap_or(false);
            if has_child {
                rt.table.mark_stopping(&id);
                if let Some(pid) = rt.table.get(&id).and_then(|r| r.pid) {
                    pids.push((id, pid));
                }
            }
        }
        pids
    };

    if graceful {
        for (_, pid) in &live_pids {
            #[cfg(unix)]
            process::send_term(*pid);
            #[cfg(not(unix))]
            {
                let _ = pid;
            }
        }
        #[cfg(not(unix))]
        {
            let mut rt = core.runtime.lock().await;
            for proc in rt.procs.values_mut() {
                if let Some(child) = proc.child.as_mut() {
                    let _ = child.start_kill();
                }
            }
        }
        let deadline = tokio::time::Instant::now() + Duration::from_secs(grace as u64);
        loop {
            if reap_all_once(core).await {
                break;
            }
            if tokio::time::Instant::now() >= deadline {
                break;
            }
            sleep(Duration::from_millis(50)).await;
        }
    }

    // Force kill anything still alive.
    let remaining: Vec<u32> = {
        let rt = core.runtime.lock().await;
        rt.procs
            .values()
            .filter(|p| p.child.is_some())
            .filter_map(|p| p.child.as_ref().and_then(|c| c.id()))
            .collect()
    };
    for pid in remaining {
        #[cfg(unix)]
        process::send_kill(pid);
        #[cfg(not(unix))]
        let _ = pid;
    }
    #[cfg(not(unix))]
    {
        let mut rt = core.runtime.lock().await;
        for proc in rt.procs.values_mut() {
            if let Some(child) = proc.child.as_mut() {
                let _ = child.kill().await;
            }
        }
    }
    let kill_deadline = tokio::time::Instant::now() + Duration::from_secs(2);
    loop {
        if reap_all_once(core).await {
            break;
        }
        if tokio::time::Instant::now() >= kill_deadline {
            break;
        }
        sleep(Duration::from_millis(25)).await;
    }

    let mut rt = core.runtime.lock().await;
    for proc in rt.procs.values_mut() {
        proc.child = None;
    }
    for rec in rt.table.snapshot() {
        if rec.state != InstanceState::Stopped {
            let code = rec.exit_code;
            rt.table.mark_stopped(&rec.instance_id, code);
        }
    }
}

async fn reap_all_once(core: &NodeCore) -> bool {
    let mut rt = core.runtime.lock().await;
    let RuntimeState { table, procs } = &mut *rt;
    let mut any_alive = false;
    for (instance_id, proc) in procs.iter_mut() {
        let Some(child) = proc.child.as_mut() else {
            continue;
        };
        match child.try_wait() {
            Ok(Some(status)) => {
                let code = status.code();
                proc.child = None;
                table.mark_stopped(instance_id, code);
            }
            Ok(None) => any_alive = true,
            Err(_) => {
                proc.child = None;
                table.mark_stopped(instance_id, None);
            }
        }
    }
    !any_alive
}

// ── Outbound ─────────────────────────────────────────────────────────

pub enum OutMsg {
    Envelope(Box<NodeEnvelope>),
    Close(oneshot::Sender<()>),
}

#[derive(Clone)]
pub struct Outbound {
    tx: mpsc::UnboundedSender<OutMsg>,
    seq: Arc<AtomicU64>,
    node_id: String,
    epoch: Arc<AtomicU64>,
}

impl Outbound {
    pub fn new(
        tx: mpsc::UnboundedSender<OutMsg>,
        node_id: String,
        epoch: Arc<AtomicU64>,
    ) -> Outbound {
        Outbound {
            tx,
            seq: Arc::new(AtomicU64::new(0)),
            node_id,
            epoch,
        }
    }

    pub fn send(&self, payload: NodePayload, correlation: Option<&str>) {
        let seq = self.seq.fetch_add(1, Ordering::SeqCst) + 1;
        let envelope = NodeEnvelope {
            version: NODE_PROTOCOL_VERSION,
            engine_epoch: self.epoch.load(Ordering::SeqCst),
            node_id: self.node_id.clone(),
            correlation_id: correlation.unwrap_or("").to_string(),
            seq,
            payload: Some(payload),
        };
        let _ = self.tx.send(OutMsg::Envelope(Box::new(envelope)));
    }

    /// Send a Close marker after all queued envelopes and wait for the writer
    /// to close the WebSocket (best-effort, 2s).
    pub async fn flush_close(&self) {
        let (tx, rx) = oneshot::channel();
        if self.tx.send(OutMsg::Close(tx)).is_ok() {
            let _ = tokio::time::timeout(Duration::from_secs(2), rx).await;
        }
    }
}

/// Convenience: plan + spawn in one call (used by tests and callers that have
/// already validated parameters).
pub async fn plan_and_spawn(
    core: &NodeCore,
    module: &DiscoveredModule,
    instance_id: &str,
    module_name: &str,
    params: NodeStartParams,
    generation: u64,
) -> Result<u32, StartError> {
    let launch = build_launch_spec(
        &core.config,
        &core.identity.node_id,
        &core.identity.node_boot_id,
        module,
        instance_id,
        module_name,
        &params,
    )
    .map_err(StartError::Config)?;
    spawn_instance(
        core,
        module,
        instance_id,
        module_name,
        &launch,
        params,
        generation,
    )
    .await
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::Config;
    use crate::identity::{EpochStore, Identity};
    use crate::manifest::resolve_module;
    use std::fs;
    use std::path::{Path, PathBuf};
    use uuid::Uuid;

    fn temp_dir(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("cockatiel-node-{tag}-{}", Uuid::now_v7()));
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn test_core(dir: &Path) -> NodeCore {
        let config = Config {
            engine_ip: "127.0.0.1".into(),
            engine_port: 9735,
            tls_cert: dir.join("cert.pem"),
            node_token: "node-token".into(),
            node_name: "node".into(),
            data_dir: dir.join("data"),
            node_id_override: None,
            module_paths: vec![dir.join("mods")],
            engine_epoch_file: dir.join("data").join("engine_epoch"),
        };
        let identity = Identity {
            node_id: "node-1".into(),
            node_boot_id: "boot-1".into(),
            name: "node".into(),
            os: std::env::consts::OS.into(),
            arch: std::env::consts::ARCH.into(),
            node_version: "0.1.0".into(),
        };
        let epoch = EpochStore::load(config.engine_epoch_file.clone());
        NodeCore::new(config, identity, epoch)
    }

    fn write_fake_module(root: &Path, name: &str, script: &str) -> DiscoveredModule {
        let dir = root.join("mods").join(name);
        fs::create_dir_all(&dir).unwrap();
        let manifest = serde_json::json!({
            "name": name,
            "version": "0.1.0",
            "launch_command": "sh",
            "command_flags": ["-c", script]
        });
        fs::write(
            dir.join("cockatiel_module_info.json"),
            serde_json::to_string(&manifest).unwrap(),
        )
        .unwrap();
        resolve_module(&[root.join("mods")], name).expect("module resolves")
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn spawns_logs_and_stops_fake_module() {
        let dir = temp_dir("proc-run");
        let core = test_core(&dir);
        let module = write_fake_module(&dir, "fake", "echo hello-from-module; sleep 30");

        let pid = plan_and_spawn(&core, &module, "inst-1", "fake", NodeStartParams::default(), 1)
            .await
            .unwrap();
        assert!(pid > 0);

        let mut seen = false;
        for _ in 0..100 {
            if let Some(log) = core.log_snapshot("inst-1").await
                && String::from_utf8_lossy(&log).contains("hello-from-module")
            {
                seen = true;
                break;
            }
            sleep(Duration::from_millis(20)).await;
        }
        assert!(seen, "expected module stdout in bounded log ring");

        {
            let rt = core.runtime.lock().await;
            let rec = rt.table.get("inst-1").unwrap();
            assert_eq!(rec.state, InstanceState::Running);
            assert_eq!(rec.pid, Some(pid));
            assert_eq!(rec.placement_generation, 1);
        }

        let report = core.state_report().await;
        assert_eq!(report.instances.len(), 1);
        assert_eq!(report.instances[0].pid, pid as i32);
        assert_eq!(report.instances[0].state, InstanceState::Running.to_proto());

        let outcome = stop_instance(&core, "inst-1", true, 1).await.unwrap();
        assert!(matches!(outcome, StopOutcome::Stopped { .. }));
        {
            let rt = core.runtime.lock().await;
            let rec = rt.table.get("inst-1").unwrap();
            assert_eq!(rec.state, InstanceState::Stopped);
            assert_eq!(rec.pid, None);
            assert!(rt.procs.get("inst-1").unwrap().child.is_none());
        }
        // Logs survive stop.
        let log = core.log_snapshot("inst-1").await.unwrap();
        assert!(String::from_utf8_lossy(&log).contains("hello-from-module"));
        // Process is actually gone.
        unsafe {
            assert_ne!(libc::kill(pid as i32, 0), 0);
        }
        // Stopping again is an idempotent success.
        let again = stop_instance(&core, "inst-1", true, 1).await.unwrap();
        assert!(matches!(again, StopOutcome::AlreadyStopped { .. }));

        let _ = fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn unexpected_exit_is_detected() {
        let dir = temp_dir("proc-exit");
        let core = test_core(&dir);
        let module = write_fake_module(&dir, "exiter", "echo bye; exit 7");
        let _pid = plan_and_spawn(&core, &module, "inst-x", "exiter", NodeStartParams::default(), 1)
            .await
            .unwrap();

        let mut changed = false;
        for _ in 0..100 {
            if !poll_children(&core).await.is_empty() {
                changed = true;
                break;
            }
            sleep(Duration::from_millis(20)).await;
        }
        assert!(changed, "child exit was not reaped");
        let rt = core.runtime.lock().await;
        let rec = rt.table.get("inst-x").unwrap();
        assert_eq!(rec.state, InstanceState::Failed);
        assert_eq!(rec.exit_code, Some(7));
        assert_eq!(rec.pid, None);

        let _ = fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn stop_all_stops_every_instance() {
        let dir = temp_dir("proc-all");
        let core = test_core(&dir);
        let module = write_fake_module(&dir, "sleeper", "sleep 30");
        plan_and_spawn(&core, &module, "a", "sleeper", NodeStartParams::default(), 1)
            .await
            .unwrap();
        plan_and_spawn(&core, &module, "b", "sleeper", NodeStartParams::default(), 1)
            .await
            .unwrap();
        stop_all(&core, true, 1).await;
        let rt = core.runtime.lock().await;
        for id in ["a", "b"] {
            assert_eq!(rt.table.get(id).unwrap().state, InstanceState::Stopped);
            assert!(rt.procs.get(id).unwrap().child.is_none());
        }
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn fence_error_type_is_used() {
        let mut table = InstanceTable::new();
        table.begin_start("i", "m", 3, 0).unwrap();
        assert!(matches!(
            table.begin_start("i", "m", 2, 0),
            Err(FenceError {
                current_generation: 3,
                op_generation: 2
            })
        ));
    }

    // Ensure NodeCore remains Send + Sync for sharing across tokio tasks.
    #[allow(dead_code)]
    fn assert_send_sync<T: Send + Sync>() {}
    #[test]
    fn core_is_send_sync() {
        assert_send_sync::<NodeCore>();
    }
}
