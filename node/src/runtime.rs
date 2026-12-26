//! Runtime core: persistent node state (identity, epoch, op journal) plus the
//! live process table and outbound envelope sender.

use std::collections::HashMap;
use std::sync::atomic::{AtomicU32, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use cockatiel_proto::proto::node_envelope::Payload as NodePayload;
use cockatiel_proto::proto::{
    NodeEnvelope, NodeInstance, NodeLogChunk, NodeStartParams, NodeStateReport,
};
use cockatiel_proto::NODE_PROTOCOL_VERSION;
use tokio::process::Child;
use tokio::sync::{mpsc, oneshot};
use tokio::time::sleep;

use crate::config::{Config, now_ms};
use crate::identity::{EpochStore, Identity};
use crate::listener::ListenerManager;
use crate::manifest::DiscoveredModule;
use crate::process::{
    self, LaunchSpec, LogChunkSink, LogRing, build_launch_spec, materialize_config, spawn_child,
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
    pub listener: ListenerManager,
    outbound: Arc<Mutex<Option<Outbound>>>,
    log_seqs: Arc<Mutex<HashMap<String, u64>>>,
    build_locks: Arc<Mutex<HashMap<String, Arc<tokio::sync::Mutex<()>>>>>,
    /// Global build chain: only one module build runs at a time on the node.
    build_chain: Arc<tokio::sync::Mutex<()>>,
    lifecycle_locks: Mutex<HashMap<String, Arc<tokio::sync::Mutex<()>>>>,
    active_builds: Arc<Mutex<HashMap<String, u32>>>,
    instance_builds: Arc<Mutex<HashMap<String, InstanceBuild>>>,
    #[cfg(feature = "iroh-transport")]
    pub iroh_endpoint: tokio::sync::OnceCell<iroh::Endpoint>,
}

/// Cloned handle used by child log readers to stream chunks to the engine.
#[derive(Clone)]
pub struct LogEmitter {
    outbound: Arc<Mutex<Option<Outbound>>>,
    seqs: Arc<Mutex<HashMap<String, u64>>>,
    instance_id: String,
}

impl LogEmitter {
    pub fn emit(&self, data: &[u8]) {
        if data.is_empty() {
            return;
        }
        let outbound = match self.outbound.lock() {
            Ok(guard) => guard.as_ref().cloned(),
            Err(_) => None,
        };
        let Some(outbound) = outbound else {
            return;
        };
        let seq = match self.seqs.lock() {
            Ok(mut seqs) => {
                let entry = seqs.entry(self.instance_id.clone()).or_insert(0);
                *entry = entry.wrapping_add(1);
                *entry
            }
            Err(_) => return,
        };
        outbound.send_log_chunk(&self.instance_id, seq, data.to_vec(), false);
    }
}

#[derive(Default)]
pub struct RuntimeState {
    pub table: InstanceTable,
    pub procs: HashMap<String, ProcHandle>,
    /// Per-instance standby timer token. Bumping/removing it cancels any
    /// pending timer; a timer only fires when its token still matches.
    pub standby_tokens: HashMap<String, u64>,
    pub next_standby_token: u64,
}

impl RuntimeState {
    pub fn cancel_standby(&mut self, instance_id: &str) {
        self.standby_tokens.remove(instance_id);
    }

    pub fn arm_standby(&mut self, instance_id: &str) -> u64 {
        self.next_standby_token = self.next_standby_token.wrapping_add(1).max(1);
        let token = self.next_standby_token;
        self.standby_tokens.insert(instance_id.to_string(), token);
        token
    }

    pub fn standby_token(&self, instance_id: &str) -> Option<u64> {
        self.standby_tokens.get(instance_id).copied()
    }
}

pub struct InstanceBuild {
    pub op_id: String,
    pub pid: Option<u32>,
    pub cancel: tokio::sync::watch::Sender<bool>,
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
        let listener = ListenerManager::new(&config);
        NodeCore {
            config,
            identity,
            epoch_store: tokio::sync::Mutex::new(epoch_store),
            current_epoch: Arc::new(AtomicU64::new(highest)),
            journal: Mutex::new(OpJournal::new(4096)),
            runtime: tokio::sync::Mutex::new(RuntimeState::default()),
            report_seq: AtomicU32::new(0),
            listener,
            outbound: Arc::new(Mutex::new(None)),
            log_seqs: Arc::new(Mutex::new(HashMap::new())),
            build_locks: Arc::new(Mutex::new(HashMap::new())),
            build_chain: Arc::new(tokio::sync::Mutex::new(())),
            lifecycle_locks: Mutex::new(HashMap::new()),
            active_builds: Arc::new(Mutex::new(HashMap::new())),
            instance_builds: Arc::new(Mutex::new(HashMap::new())),
            #[cfg(feature = "iroh-transport")]
            iroh_endpoint: tokio::sync::OnceCell::new(),
        }
    }

    pub fn set_outbound(&self, outbound: Outbound) {
        if let Ok(mut guard) = self.outbound.lock() {
            *guard = Some(outbound);
        }
    }

    pub fn log_emitter(&self, instance_id: impl Into<String>) -> LogEmitter {
        LogEmitter {
            outbound: self.outbound.clone(),
            seqs: self.log_seqs.clone(),
            instance_id: instance_id.into(),
        }
    }

    /// Serialize all module builds across the node (one cargo/build at a time).
    pub fn build_chain_lock(&self) -> Arc<tokio::sync::Mutex<()>> {
        Arc::clone(&self.build_chain)
    }

    pub fn build_lock(&self, key: &str) -> Arc<tokio::sync::Mutex<()>> {
        let mut locks = self.build_locks.lock().unwrap_or_else(|e| e.into_inner());
        locks
            .entry(key.to_string())
            .or_insert_with(|| Arc::new(tokio::sync::Mutex::new(())))
            .clone()
    }

    /// Serializes process lifecycle transitions for one instance (start/stop/
    /// restart/standby timer) so a timer cannot race a new operation.
    pub fn lifecycle_lock(&self, instance_id: &str) -> Arc<tokio::sync::Mutex<()>> {
        let mut locks = self.lifecycle_locks.lock().unwrap_or_else(|e| e.into_inner());
        locks
            .entry(instance_id.to_string())
            .or_insert_with(|| Arc::new(tokio::sync::Mutex::new(())))
            .clone()
    }

    pub async fn cancel_standby(&self, instance_id: &str) {
        self.runtime.lock().await.cancel_standby(instance_id);
    }

    pub async fn arm_standby(&self, instance_id: &str) -> u64 {
        self.runtime.lock().await.arm_standby(instance_id)
    }

    pub fn register_build_pid(&self, key: &str, pid: u32) {
        if let Ok(mut builds) = self.active_builds.lock() {
            builds.insert(key.to_string(), pid);
        }
    }

    pub fn unregister_build(&self, key: &str) {
        if let Ok(mut builds) = self.active_builds.lock() {
            builds.remove(key);
        }
    }

    pub fn register_instance_build(
        &self,
        instance_id: &str,
        op_id: &str,
        cancel: tokio::sync::watch::Sender<bool>,
    ) {
        if let Ok(mut builds) = self.instance_builds.lock() {
            builds.insert(
                instance_id.to_string(),
                InstanceBuild {
                    op_id: op_id.to_string(),
                    pid: None,
                    cancel,
                },
            );
        }
    }

    pub fn set_instance_build_pid(&self, instance_id: &str, op_id: &str, pid: u32) {
        if let Ok(mut builds) = self.instance_builds.lock()
            && let Some(build) = builds.get_mut(instance_id)
            && build.op_id == op_id
        {
            build.pid = Some(pid);
        }
    }

    /// Cancel an in-flight auto-build for `instance_id` (STOP while BUILDING):
    /// notify the build task and kill its process group. Returns true when a
    /// build was present.
    pub fn cancel_instance_build(&self, instance_id: &str) -> bool {
        let removed = match self.instance_builds.lock() {
            Ok(mut builds) => builds.remove(instance_id),
            Err(_) => None,
        };
        let Some(build) = removed else {
            return false;
        };
        let _ = build.cancel.send(true);
        if let Some(pid) = build.pid {
            #[cfg(unix)]
            process::send_kill(pid);
            #[cfg(not(unix))]
            let _ = pid;
        }
        true
    }

    pub fn finish_instance_build(&self, instance_id: &str, op_id: &str) {
        if let Ok(mut builds) = self.instance_builds.lock()
            && builds
                .get(instance_id)
                .is_some_and(|build| build.op_id == op_id)
        {
            builds.remove(instance_id);
        }
    }

    /// Kill any in-flight build process groups (best-effort, on shutdown).
    pub fn cancel_builds(&self) {
        let pids: Vec<u32> = match self.active_builds.lock() {
            Ok(builds) => builds.values().copied().collect(),
            Err(_) => Vec::new(),
        };
        for pid in pids {
            #[cfg(unix)]
            process::send_kill(pid);
            #[cfg(not(unix))]
            let _ = pid;
        }
        let instance_builds: Vec<InstanceBuild> = match self.instance_builds.lock() {
            Ok(mut builds) => builds.drain().map(|(_, b)| b).collect(),
            Err(_) => Vec::new(),
        };
        for build in instance_builds {
            let _ = build.cancel.send(true);
            if let Some(pid) = build.pid {
                #[cfg(unix)]
                process::send_kill(pid);
                #[cfg(not(unix))]
                let _ = pid;
            }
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
        rt.cancel_standby(instance_id);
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
    let emitter = core.log_emitter(instance_id.to_string());
    let sink: LogChunkSink = Arc::new(move |chunk: &[u8]| emitter.emit(chunk));
    let _ = spawn_log_readers(
        &mut child,
        log.clone(),
        format!("{module_name}/{instance_id}"),
        Some(sink),
    );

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
            // An auto-build-on-START has no child process yet: cancel the build
            // process group and land in STOPPED (explicit STOP wins).
            let had_build = core.cancel_instance_build(instance_id);
            rt.table.mark_stopped(instance_id, existing_code);
            return Ok(if had_build {
                StopOutcome::Stopped {
                    exit_code: existing_code,
                }
            } else {
                StopOutcome::AlreadyStopped {
                    exit_code: existing_code,
                }
            });
        }
        // A build may still be tracked for this instance if the process table
        // already held a child from an earlier start; cancel it too.
        let _ = core.cancel_instance_build(instance_id);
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
    let RuntimeState {
        table,
        procs,
        standby_tokens,
        ..
    } = &mut *rt;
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
                standby_tokens.remove(instance_id);
                if table.on_unexpected_exit(instance_id, code) {
                    changed.push(instance_id.clone());
                }
            }
            Ok(None) => {}
            Err(e) => {
                tracing::warn!(instance = %instance_id, error = %e, "child wait failed");
                proc.child = None;
                standby_tokens.remove(instance_id);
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
        rt.standby_tokens.clear();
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
    let RuntimeState {
        table, procs, ..
    } = &mut *rt;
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
    log_tx: Option<mpsc::Sender<Box<NodeEnvelope>>>,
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
            log_tx: None,
            seq: Arc::new(AtomicU64::new(0)),
            node_id,
            epoch,
        }
    }

    /// Like [`Outbound::new`] but routes log chunks through a bounded channel
    /// so a log flood is dropped instead of growing the control queue.
    pub fn new_with_log_channel(
        tx: mpsc::UnboundedSender<OutMsg>,
        log_tx: mpsc::Sender<Box<NodeEnvelope>>,
        node_id: String,
        epoch: Arc<AtomicU64>,
    ) -> Outbound {
        Outbound {
            tx,
            log_tx: Some(log_tx),
            seq: Arc::new(AtomicU64::new(0)),
            node_id,
            epoch,
        }
    }

    fn envelope(&self, payload: NodePayload, correlation: Option<&str>) -> NodeEnvelope {
        let seq = self.seq.fetch_add(1, Ordering::SeqCst) + 1;
        NodeEnvelope {
            version: NODE_PROTOCOL_VERSION,
            engine_epoch: self.epoch.load(Ordering::SeqCst),
            node_id: self.node_id.clone(),
            correlation_id: correlation.unwrap_or("").to_string(),
            seq,
            payload: Some(payload),
        }
    }

    pub fn send(&self, payload: NodePayload, correlation: Option<&str>) {
        let envelope = self.envelope(payload, correlation);
        let _ = self.tx.send(OutMsg::Envelope(Box::new(envelope)));
    }

    /// Send a `NodeLogChunk`. Returns false when dropped (full bounded log
    /// queue or closed channel); never blocks.
    pub fn send_log_chunk(
        &self,
        instance_id: &str,
        seq: u64,
        data: Vec<u8>,
        truncated: bool,
    ) -> bool {
        let payload = NodePayload::LogChunk(NodeLogChunk {
            instance_id: instance_id.to_string(),
            seq,
            data,
            truncated,
        });
        let envelope = Box::new(self.envelope(payload, None));
        match &self.log_tx {
            Some(tx) => tx.try_send(envelope).is_ok(),
            None => self.tx.send(OutMsg::Envelope(envelope)).is_ok(),
        }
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
            tls_cert: Some(dir.join("cert.pem")),
            node_token: Some("node-token".into()),
            node_name: "node".into(),
            data_dir: dir.join("data"),
            node_id_override: None,
            module_paths: vec![dir.join("mods")],
            engine_epoch_file: dir.join("data").join("engine_epoch"),
            transport: crate::config::TransportMode::Wss,
            iroh_engine_ticket: None,
            iroh_engine_id: None,
            iroh_engine_addrs: Vec::new(),
            iroh_relay_url: None,
            iroh_relay_ca: None,
            iroh_node_key: dir.join("data").join("iroh_node_key"),
            listen: None,
            pinned_engine_fingerprint: None,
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
        let (tx, _control_rx) = mpsc::unbounded_channel();
        let (log_tx, mut log_rx) = mpsc::channel(64);
        core.set_outbound(Outbound::new_with_log_channel(
            tx,
            log_tx,
            core.identity.node_id.clone(),
            core.current_epoch.clone(),
        ));
        let module = write_fake_module(&dir, "fake", "echo hello-from-module; sleep 30");

        let pid = plan_and_spawn(&core, &module, "inst-1", "fake", NodeStartParams::default(), 1)
            .await
            .unwrap();
        assert!(pid > 0);

        let mut seen = false;
        let mut saw_chunk = false;
        for _ in 0..100 {
            while let Ok(env) = log_rx.try_recv() {
                if let Some(NodePayload::LogChunk(chunk)) = &env.payload
                    && String::from_utf8_lossy(&chunk.data).contains("hello-from-module")
                {
                    assert_eq!(chunk.instance_id, "inst-1");
                    assert!(chunk.seq >= 1);
                    saw_chunk = true;
                }
            }
            if let Some(log) = core.log_snapshot("inst-1").await
                && String::from_utf8_lossy(&log).contains("hello-from-module")
            {
                seen = true;
            }
            if seen && saw_chunk {
                break;
            }
            sleep(Duration::from_millis(20)).await;
        }
        assert!(seen, "expected module stdout in bounded log ring");
        assert!(saw_chunk, "expected NodeLogChunk streamed via outbound");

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
