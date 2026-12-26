#![allow(dead_code)]
//! V1 distributed node control plane (engine side).
//!
//! A node (process supervisor) connects to the engine over a dedicated WSS
//! listener, authenticates with the shared `COCKATIEL_NODE_TOKEN` secret from
//! `.env`, registers its identity/boot id, heartbeats to hold a lease, reports
//! module inventory/state, and receives `NodeOperation` commands (start/stop/
//! restart/...). The module data plane still uses the existing Container
//! protocol: remote modules connect to the engine directly, so auth sessions
//! and profile reconcile work unchanged.
//!
//! Secrets never live in `config.json`: the listener is disabled unless
//! `COCKATIEL_NODE_TOKEN` is set. The engine epoch is a monotonic counter
//! persisted next to `config.json` (`node_epoch`) and incremented on every boot
//! so nodes can reject a stale engine.

use std::{
    collections::HashMap,
    net::SocketAddr,
    path::{Path, PathBuf},
    sync::{
        Arc, Mutex, OnceLock,
        atomic::{AtomicU64, Ordering},
    },
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use futures_util::{SinkExt, StreamExt};
use prost::Message;
use serde::{Deserialize, Serialize};
use tokio::{
    net::TcpListener,
    sync::{mpsc, watch},
    task::JoinHandle,
};
use tokio_rustls::TlsAcceptor;
use tokio_tungstenite::{
    accept_async_with_config, client_async,
    tungstenite::protocol::{Message as WsMessage, WebSocketConfig},
};
use uuid::Uuid;

use crate::cockatiel_protobuf::{
    node_envelope::Payload as NodePayload, NodeEnvelope,
    NodeError, NodeHeartbeat, NodeHeartbeatAck, NodeIdentity, NodeInstance, NodeInstanceState,
    NodeInventory, NodeLogChunk, NodeOpKind, NodeOperation, NodeOperationAck,
    NodeOperationProgress, NodeOperationResult, NodeRegister, NodeRegisterAck, NodeStandbyDecision,
    NodeStateReport,
};

pub const NODE_PROTOCOL_VERSION: i32 = cockatiel_proto::NODE_PROTOCOL_VERSION;
pub const DEFAULT_HEARTBEAT_INTERVAL_SECS: u32 = 10;
pub const ENGINE_EPOCH_FILE: &str = "node_epoch";
/// Engine-side persistent node registry, stored next to `config.json` (0600).
pub const NODES_FILE: &str = "nodes.json";
const REGISTRY_SOURCE_UI_DIAL: &str = "ui_dial";
const REGISTRY_SOURCE_OUTBOUND: &str = "outbound";

pub type NodeLogFn = Arc<dyn Fn(String) + Send + Sync>;

static GLOBAL_HUB: OnceLock<NodeHub> = OnceLock::new();

/// Install the process-wide hub used by lifecycle handlers.
pub fn init_global(hub: NodeHub) {
    let _ = GLOBAL_HUB.set(hub);
}

/// The process-wide hub, if the node listener is enabled.
pub fn global() -> Option<NodeHub> {
    GLOBAL_HUB.get().cloned()
}

/// Clamp a configured lease timeout to a sane range; 0 means the default.
pub fn effective_lease_timeout_secs(configured: u32) -> u32 {
    crate::config::effective_node_lease_timeout_secs(configured)
}

pub fn now_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0)
}

/// Load the persisted engine epoch from `<dir>/node_epoch`, increment it, and
/// persist the new value atomically. Missing or unparseable files start at 0,
/// so the first boot returns 1. Monotonic across restarts.
pub fn load_and_increment_epoch(dir: &Path) -> Result<u64, String> {
    std::fs::create_dir_all(dir)
        .map_err(|e| format!("create epoch directory {}: {e}", dir.display()))?;
    let path = dir.join(ENGINE_EPOCH_FILE);
    let previous = std::fs::read_to_string(&path)
        .ok()
        .and_then(|s| s.trim().parse::<u64>().ok())
        .unwrap_or(0);
    let next = previous.saturating_add(1);
    crate::config::write_atomic(&path, &format!("{next}\n"))
        .map_err(|e| format!("persist engine epoch {}: {e}", path.display()))?;
    Ok(next)
}

/// Host + port of a node's node-link listener.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NodeAddress {
    #[serde(default)]
    pub host: String,
    #[serde(default)]
    pub port: u16,
}

impl NodeAddress {
    pub fn new(host: impl Into<String>, port: u16) -> Self {
        Self {
            host: host.into(),
            port,
        }
    }

    pub fn parse(raw: &str) -> Option<Self> {
        let raw = raw.trim();
        if raw.is_empty() {
            return None;
        }
        if let Some(rest) = raw.strip_prefix('[') {
            let (host, port) = rest.split_once("]:")?;
            let port = port.parse::<u16>().ok()?;
            if host.is_empty() {
                return None;
            }
            return Some(Self::new(host.to_string(), port));
        }
        let (host, port) = raw.rsplit_once(':')?;
        let port = port.parse::<u16>().ok()?;
        if host.is_empty() {
            return None;
        }
        Some(Self::new(host.to_string(), port))
    }
}

impl std::fmt::Display for NodeAddress {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        if self.host.contains(':') && !self.host.starts_with('[') {
            write!(f, "[{}]:{}", self.host, self.port)
        } else {
            write!(f, "{}:{}", self.host, self.port)
        }
    }
}

/// One known remote node (approved or pending approval).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NodeRegistryEntry {
    pub node_id: String,
    #[serde(default)]
    pub name: String,
    /// SHA-256 hex fingerprint of the node's self-signed TLS certificate.
    #[serde(default)]
    pub fingerprint: String,
    /// Last known node-link address (host + port).
    #[serde(default)]
    pub address: Option<NodeAddress>,
    #[serde(default)]
    pub approved: bool,
    /// `ui_dial` (engine dialed the node) or `outbound` (node dialed engine).
    #[serde(default)]
    pub source: String,
    #[serde(default)]
    pub os: String,
    #[serde(default)]
    pub arch: String,
    #[serde(default)]
    pub node_version: String,
    #[serde(default)]
    pub created_at_ms: i64,
    #[serde(default)]
    pub updated_at_ms: i64,
    #[serde(default)]
    pub approved_at_ms: Option<i64>,
    #[serde(default)]
    pub last_seen_ms: Option<i64>,
    #[serde(default)]
    pub pending_since_ms: Option<i64>,
    /// Last engine epoch recorded when this node registered (diagnostic).
    #[serde(default)]
    pub last_engine_epoch: Option<u64>,
}

impl NodeRegistryEntry {
    pub fn pending(&self) -> bool {
        !self.approved
    }

    pub fn address_string(&self) -> Option<String> {
        self.address.as_ref().map(|a| a.to_string())
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
struct NodeRegistryFile {
    #[serde(default)]
    nodes: Vec<NodeRegistryEntry>,
}

struct NodeRegistryInner {
    path: Option<PathBuf>,
    nodes: Vec<NodeRegistryEntry>,
}

/// Persistent known-node registry. In-memory when constructed with
/// [`NodeRegistry::in_memory`] (tests); otherwise every mutation atomically
/// rewrites `nodes.json` owner-only (0600).
#[derive(Clone)]
pub struct NodeRegistry {
    inner: Arc<Mutex<NodeRegistryInner>>,
}

impl NodeRegistry {
    pub fn load(dir: &Path) -> Self {
        let path = crate::config::runtime_state_path(dir, NODES_FILE);
        let nodes = std::fs::read_to_string(&path)
            .ok()
            .and_then(|raw| serde_json::from_str::<NodeRegistryFile>(&raw).ok())
            .map(|file| file.nodes)
            .unwrap_or_default();
        Self {
            inner: Arc::new(Mutex::new(NodeRegistryInner {
                path: Some(path),
                nodes,
            })),
        }
    }

    pub fn in_memory() -> Self {
        Self {
            inner: Arc::new(Mutex::new(NodeRegistryInner {
                path: None,
                nodes: Vec::new(),
            })),
        }
    }

    fn persist_locked(inner: &NodeRegistryInner) {
        let Some(path) = inner.path.as_ref() else {
            return;
        };
        let file = NodeRegistryFile {
            nodes: inner.nodes.clone(),
        };
        if let Ok(json) = serde_json::to_string_pretty(&file) {
            let _ = crate::config::write_atomic(path, &json);
        }
    }

    pub fn entries(&self) -> Vec<NodeRegistryEntry> {
        let mut out = self.inner.lock().unwrap().nodes.clone();
        out.sort_by(|a, b| a.node_id.cmp(&b.node_id));
        out
    }

    pub fn get(&self, node_id: &str) -> Option<NodeRegistryEntry> {
        let inner = self.inner.lock().unwrap();
        inner
            .nodes
            .iter()
            .find(|e| e.node_id == node_id)
            .cloned()
    }

    pub fn pending(&self) -> Vec<NodeRegistryEntry> {
        let mut out: Vec<NodeRegistryEntry> = self
            .inner
            .lock()
            .unwrap()
            .nodes
            .iter()
            .filter(|e| !e.approved)
            .cloned()
            .collect();
        out.sort_by(|a, b| a.node_id.cmp(&b.node_id));
        out
    }

    pub fn find_by_address(&self, host: &str, port: u16) -> Option<NodeRegistryEntry> {
        let inner = self.inner.lock().unwrap();
        inner.nodes.iter().find(|e| {
            e.address
                .as_ref()
                .is_some_and(|a| a.host == host && a.port == port)
        }).cloned()
    }

    /// Add or update an approved node explicitly (used by UI dial/auto-trust and
    /// by tests to pre-approve a node before it dials in).
    pub fn preapprove_node(
        &self,
        node_id: &str,
        name: &str,
        fingerprint: &str,
    ) -> NodeRegistryEntry {
        let now = now_ms();
        let mut inner = self.inner.lock().unwrap();
        let entry = if let Some(existing) = inner.nodes.iter_mut().find(|e| e.node_id == node_id) {
            if !name.trim().is_empty() {
                existing.name = name.trim().to_string();
            }
            if !fingerprint.trim().is_empty() {
                existing.fingerprint = fingerprint.trim().to_ascii_lowercase();
            }
            existing.approved = true;
            existing.approved_at_ms.get_or_insert(now);
            existing.pending_since_ms = None;
            existing.updated_at_ms = now;
            existing.clone()
        } else {
            let entry = NodeRegistryEntry {
                node_id: node_id.to_string(),
                name: name.trim().to_string(),
                fingerprint: fingerprint.trim().to_ascii_lowercase(),
                address: None,
                approved: true,
                source: REGISTRY_SOURCE_UI_DIAL.to_string(),
                os: String::new(),
                arch: String::new(),
                node_version: String::new(),
                created_at_ms: now,
                updated_at_ms: now,
                approved_at_ms: Some(now),
                last_seen_ms: None,
                pending_since_ms: None,
                last_engine_epoch: None,
            };
            inner.nodes.push(entry.clone());
            entry
        };
        Self::persist_locked(&inner);
        entry
    }

    /// Record/update a pending (unapproved) node request.
    pub fn record_pending(
        &self,
        node_id: &str,
        identity: &NodeIdentity,
        fingerprint: Option<&str>,
        address: Option<NodeAddress>,
    ) -> NodeRegistryEntry {
        let now = now_ms();
        let mut inner = self.inner.lock().unwrap();
        let entry = if let Some(existing) = inner.nodes.iter_mut().find(|e| e.node_id == node_id) {
            if existing.approved {
                // Already trusted; caller should not demote it.
                return existing.clone();
            }
            if !identity.name.trim().is_empty() {
                existing.name = identity.name.trim().to_string();
            }
            existing.os = identity.os.clone();
            existing.arch = identity.arch.clone();
            existing.node_version = identity.node_version.clone();
            if let Some(fp) = fingerprint.filter(|s| !s.trim().is_empty()) {
                existing.fingerprint = fp.trim().to_ascii_lowercase();
            }
            if address.is_some() {
                existing.address = address;
            }
            existing.pending_since_ms.get_or_insert(now);
            existing.updated_at_ms = now;
            existing.clone()
        } else {
            let entry = NodeRegistryEntry {
                node_id: node_id.to_string(),
                name: identity.name.trim().to_string(),
                fingerprint: fingerprint
                    .map(|s| s.trim().to_ascii_lowercase())
                    .unwrap_or_default(),
                address,
                approved: false,
                source: REGISTRY_SOURCE_OUTBOUND.to_string(),
                os: identity.os.clone(),
                arch: identity.arch.clone(),
                node_version: identity.node_version.clone(),
                created_at_ms: now,
                updated_at_ms: now,
                approved_at_ms: None,
                last_seen_ms: None,
                pending_since_ms: Some(now),
                last_engine_epoch: None,
            };
            inner.nodes.push(entry.clone());
            entry
        };
        Self::persist_locked(&inner);
        entry
    }

    /// Auto-trust a node the operator explicitly dialed from the UI. Verifies
    /// the captured certificate fingerprint against any existing entry so a
    /// previously trusted node can never silently change identity.
    pub fn upsert_ui_trusted(
        &self,
        node_id: &str,
        name: &str,
        fingerprint: &str,
        address: NodeAddress,
    ) -> Result<NodeRegistryEntry, String> {
        let fingerprint = fingerprint.trim().to_ascii_lowercase();
        if fingerprint.is_empty() {
            return Err("node did not present a TLS certificate fingerprint".to_string());
        }
        let now = now_ms();
        let mut inner = self.inner.lock().unwrap();
        let entry = if let Some(existing) = inner.nodes.iter_mut().find(|e| e.node_id == node_id) {
            if existing.approved
                && !existing.fingerprint.trim().is_empty()
                && !existing.fingerprint.eq_ignore_ascii_case(&fingerprint)
            {
                return Err(format!(
                    "certificate fingerprint mismatch for node '{node_id}': trusted {}, got {}",
                    existing.fingerprint, fingerprint
                ));
            }
            if !name.trim().is_empty() {
                existing.name = name.trim().to_string();
            }
            existing.fingerprint = fingerprint;
            existing.address = Some(address);
            existing.approved = true;
            existing.source = REGISTRY_SOURCE_UI_DIAL.to_string();
            existing.approved_at_ms.get_or_insert(now);
            existing.last_seen_ms = Some(now);
            existing.updated_at_ms = now;
            existing.pending_since_ms = None;
            existing.clone()
        } else {
            let entry = NodeRegistryEntry {
                node_id: node_id.to_string(),
                name: name.trim().to_string(),
                fingerprint,
                address: Some(address),
                approved: true,
                source: REGISTRY_SOURCE_UI_DIAL.to_string(),
                os: String::new(),
                arch: String::new(),
                node_version: String::new(),
                created_at_ms: now,
                updated_at_ms: now,
                approved_at_ms: Some(now),
                last_seen_ms: Some(now),
                pending_since_ms: None,
                last_engine_epoch: None,
            };
            inner.nodes.push(entry.clone());
            entry
        };
        Self::persist_locked(&inner);
        Ok(entry)
    }

    /// Inbound auto-accept checks: returns the entry and updates last-seen /
    /// address / empty fingerprint. Errors if the presented certificate
    /// fingerprint conflicts with a stored one.
    pub fn touch_approved_inbound(
        &self,
        node_id: &str,
        fingerprint: Option<&str>,
        address: Option<NodeAddress>,
        identity: &NodeIdentity,
    ) -> Result<NodeRegistryEntry, String> {
        let now = now_ms();
        let mut inner = self.inner.lock().unwrap();
        let Some(entry) = inner.nodes.iter_mut().find(|e| e.node_id == node_id) else {
            return Err(format!("unknown node '{node_id}'"));
        };
        if !entry.approved {
            return Err(format!("node '{node_id}' is not approved"));
        }
        let provided = fingerprint
            .map(|s| s.trim().to_ascii_lowercase())
            .filter(|s| !s.is_empty());
        let stored = entry.fingerprint.trim().to_ascii_lowercase();
        if !stored.is_empty() {
            match provided.as_deref() {
                Some(fp) if fp == stored => {}
                Some(fp) => {
                    return Err(format!(
                        "certificate fingerprint mismatch for node '{node_id}': trusted {stored}, got {fp}"
                    ));
                }
                None => {
                    return Err(format!(
                        "node '{node_id}' did not present its trusted client certificate"
                    ));
                }
            }
        } else if let Some(fp) = provided {
            entry.fingerprint = fp;
        }
        if !identity.name.trim().is_empty() && entry.name.trim().is_empty() {
            entry.name = identity.name.trim().to_string();
        }
        entry.os = identity.os.clone();
        entry.arch = identity.arch.clone();
        entry.node_version = identity.node_version.clone();
        if address.is_some() {
            entry.address = address;
        }
        entry.last_seen_ms = Some(now);
        entry.updated_at_ms = now;
        let out = entry.clone();
        Self::persist_locked(&inner);
        Ok(out)
    }

    pub fn approve(&self, node_id: &str) -> Result<NodeRegistryEntry, String> {
        let now = now_ms();
        let mut inner = self.inner.lock().unwrap();
        let Some(entry) = inner.nodes.iter_mut().find(|e| e.node_id == node_id) else {
            return Err(format!("node '{node_id}' is not pending"));
        };
        if entry.approved {
            return Ok(entry.clone());
        }
        entry.approved = true;
        entry.approved_at_ms = Some(now);
        entry.pending_since_ms = None;
        entry.updated_at_ms = now;
        let out = entry.clone();
        Self::persist_locked(&inner);
        Ok(out)
    }

    pub fn deny_and_remove(&self, node_id: &str) -> Result<NodeRegistryEntry, String> {
        let mut inner = self.inner.lock().unwrap();
        let Some(pos) = inner.nodes.iter().position(|e| e.node_id == node_id) else {
            return Err(format!("node '{node_id}' is not pending"));
        };
        if inner.nodes[pos].approved {
            return Err(format!("node '{node_id}' is approved; unplace/remove it instead"));
        }
        let removed = inner.nodes.remove(pos);
        Self::persist_locked(&inner);
        Ok(removed)
    }

    pub fn remove(&self, node_id: &str) -> Option<NodeRegistryEntry> {
        let mut inner = self.inner.lock().unwrap();
        let pos = inner.nodes.iter().position(|e| e.node_id == node_id)?;
        let removed = inner.nodes.remove(pos);
        Self::persist_locked(&inner);
        Some(removed)
    }

    pub fn set_engine_epoch(&self, node_id: &str, epoch: u64) {
        let mut inner = self.inner.lock().unwrap();
        if let Some(entry) = inner.nodes.iter_mut().find(|e| e.node_id == node_id) {
            if entry.last_engine_epoch != Some(epoch) {
                entry.last_engine_epoch = Some(epoch);
                Self::persist_locked(&inner);
            }
        }
    }

    pub fn set_name(&self, node_id: &str, name: &str) -> bool {
        let name = name.trim();
        if name.is_empty() {
            return false;
        }
        let mut inner = self.inner.lock().unwrap();
        let Some(entry) = inner.nodes.iter_mut().find(|e| e.node_id == node_id) else {
            return false;
        };
        if entry.name == name {
            return true;
        }
        entry.name = name.to_string();
        entry.updated_at_ms = now_ms();
        Self::persist_locked(&inner);
        true
    }

    pub fn update_address(&self, node_id: &str, address: NodeAddress) -> bool {
        let mut inner = self.inner.lock().unwrap();
        let Some(entry) = inner.nodes.iter_mut().find(|e| e.node_id == node_id) else {
            return false;
        };
        if entry.address.as_ref() == Some(&address) {
            return true;
        }
        entry.address = Some(address);
        entry.updated_at_ms = now_ms();
        Self::persist_locked(&inner);
        true
    }
}

/// Constant-time-ish comparison for the shared node token.
fn token_matches(provided: &str, expected: &str) -> bool {
    if expected.is_empty() {
        return false;
    }
    let a = provided.as_bytes();
    let b = expected.as_bytes();
    let mut diff = (a.len() ^ b.len()) as u8;
    let max = a.len().max(b.len());
    for i in 0..max {
        let x = a.get(i).copied().unwrap_or(0);
        let y = b.get(i).copied().unwrap_or(0);
        diff |= x ^ y;
    }
    diff == 0
}

#[derive(Debug, Clone)]
pub struct PlacementRef {
    pub instance_id: String,
    pub generation: u64,
}

#[derive(Debug, Clone)]
pub struct OpRecord {
    pub op_id: String,
    pub kind: i32,
    pub instance_id: String,
    pub module_name: String,
    pub sent_at_ms: i64,
    pub updated_at_ms: i64,
    pub acked: bool,
    pub ack_outcome: Option<i32>,
    pub ack_reason: String,
    pub result_outcome: Option<i32>,
    pub result_reason: String,
    pub exit_code: i32,
    pub error_code: String,
    pub result_detail: String,
    pub completed: bool,
    pub last_state: Option<i32>,
    pub last_stage: String,
    pub last_percent: u32,
}

#[derive(Debug, Clone)]
pub struct NodeSnapshot {
    pub node_id: String,
    pub boot_id: String,
    pub identity: Option<NodeIdentity>,
    pub engine_epoch: u64,
    pub online: bool,
    pub last_heartbeat_ms: i64,
    pub connected_at_ms: i64,
    pub inventory: Option<NodeInventory>,
    pub instances: HashMap<String, NodeInstance>,
    pub pending_ops: Vec<OpRecord>,
}

#[derive(Clone)]
struct NodeRecord {
    identity: NodeIdentity,
    boot_id: String,
    engine_epoch: u64,
    inventory: Option<NodeInventory>,
    instances: HashMap<String, NodeInstance>,
    pending_ops: HashMap<String, OpRecord>,
    sender: mpsc::Sender<NodeEnvelope>,
    last_heartbeat_ms: i64,
    connected_at_ms: i64,
    session_id: u64,
    online: bool,
}

impl NodeRecord {
    fn snapshot(&self) -> NodeSnapshot {
        let mut pending_ops: Vec<OpRecord> = self.pending_ops.values().cloned().collect();
        pending_ops.sort_by_key(|o| o.sent_at_ms);
        NodeSnapshot {
            node_id: self.identity.node_id.clone(),
            boot_id: self.boot_id.clone(),
            identity: Some(self.identity.clone()),
            engine_epoch: self.engine_epoch,
            online: self.online,
            last_heartbeat_ms: self.last_heartbeat_ms,
            connected_at_ms: self.connected_at_ms,
            inventory: self.inventory.clone(),
            instances: self.instances.clone(),
            pending_ops,
        }
    }
}

struct NodeHubInner {
    engine_epoch: u64,
    auth_token: String,
    lease_timeout_secs: u32,
    max_message_bytes: usize,
    nodes: Mutex<HashMap<String, NodeRecord>>,
    placements: Mutex<HashMap<String, String>>,
    placement_instances: Mutex<HashMap<(String, String), PlacementRef>>,
    registry: NodeRegistry,
    on_node_accepted: Mutex<Option<Arc<dyn Fn(&str) + Send + Sync>>>,
    log: NodeLogFn,
    seq: AtomicU64,
    sessions: AtomicU64,
}

#[derive(Clone)]
pub struct NodeHub {
    inner: Arc<NodeHubInner>,
}

impl NodeHub {
    pub fn new(
        engine_epoch: u64,
        auth_token: impl Into<String>,
        lease_timeout_secs: u32,
        max_message_bytes: usize,
        placements: HashMap<String, String>,
    ) -> Self {
        Self::new_with_logger(
            engine_epoch,
            auth_token,
            lease_timeout_secs,
            max_message_bytes,
            placements,
            None,
        )
    }

    pub fn new_with_logger(
        engine_epoch: u64,
        auth_token: impl Into<String>,
        lease_timeout_secs: u32,
        max_message_bytes: usize,
        placements: HashMap<String, String>,
        log: Option<NodeLogFn>,
    ) -> Self {
        Self::new_with_registry_and_logger(
            engine_epoch,
            auth_token,
            lease_timeout_secs,
            max_message_bytes,
            placements,
            log,
            NodeRegistry::in_memory(),
        )
    }

    pub fn new_with_registry_and_logger(
        engine_epoch: u64,
        auth_token: impl Into<String>,
        lease_timeout_secs: u32,
        max_message_bytes: usize,
        placements: HashMap<String, String>,
        log: Option<NodeLogFn>,
        registry: NodeRegistry,
    ) -> Self {
        let log = log.unwrap_or_else(|| Arc::new(|line: String| eprintln!("{line}")));
        let token = auth_token.into();
        if token.trim().is_empty() {
            log("[node] node link auth token is empty; token auth is optional".into());
        }
        Self {
            inner: Arc::new(NodeHubInner {
                engine_epoch,
                auth_token: token,
                lease_timeout_secs: effective_lease_timeout_secs(lease_timeout_secs),
                max_message_bytes: max_message_bytes.max(1024),
                nodes: Mutex::new(HashMap::new()),
                placements: Mutex::new(placements),
                placement_instances: Mutex::new(HashMap::new()),
                registry,
                on_node_accepted: Mutex::new(None),
                log,
                seq: AtomicU64::new(1),
                sessions: AtomicU64::new(1),
            }),
        }
    }

    pub fn registry(&self) -> NodeRegistry {
        self.inner.registry.clone()
    }

    pub fn set_on_node_accepted(&self, cb: Arc<dyn Fn(&str) + Send + Sync>) {
        *self.inner.on_node_accepted.lock().unwrap() = Some(cb);
    }

    /// Notify the engine hook that an approved/trusted node just came online
    /// (used to immediately start placed modules on reconnect/approval).
    pub fn notify_node_accepted(&self, node_id: &str) {
        let cb = self.inner.on_node_accepted.lock().unwrap().clone();
        if let Some(cb) = cb {
            cb(node_id);
        }
    }

    pub fn next_session_id(&self) -> u64 {
        self.inner.sessions.fetch_add(1, Ordering::Relaxed)
    }

    pub fn pending_nodes(&self) -> Vec<NodeRegistryEntry> {
        self.inner.registry.pending()
    }

    pub fn approve_node(&self, node_id: &str) -> Result<NodeRegistryEntry, String> {
        let entry = self.inner.registry.approve(node_id)?;
        self.log(format!("[node] approved node '{node_id}'"));
        Ok(entry)
    }

    pub fn deny_node(&self, node_id: &str) -> Result<NodeRegistryEntry, String> {
        let entry = self.inner.registry.deny_and_remove(node_id)?;
        self.log(format!("[node] denied pending node '{node_id}'"));
        Ok(entry)
    }

    fn log(&self, line: impl Into<String>) {
        (self.inner.log)(line.into());
    }

    /// Log a line through the hub's configured logger (for callers that do not
    /// hold the UI state).
    pub fn log_fallback(&self, line: impl Into<String>) {
        self.log(line);
    }

    pub fn engine_epoch(&self) -> u64 {
        self.inner.engine_epoch
    }

    pub fn lease_timeout_secs(&self) -> u32 {
        self.inner.lease_timeout_secs
    }

    pub fn max_message_bytes(&self) -> usize {
        self.inner.max_message_bytes
    }

    fn next_seq(&self) -> u64 {
        self.inner.seq.fetch_add(1, Ordering::Relaxed)
    }

    pub fn set_placements(&self, placements: HashMap<String, String>) {
        *self.inner.placements.lock().unwrap() = placements;
    }

    pub fn placement_for(&self, module: &str) -> Option<String> {
        self.inner
            .placements
            .lock()
            .unwrap()
            .get(module)
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
    }

    /// Snapshot of all non-empty module -> node placements, sorted by module.
    pub fn placements(&self) -> Vec<(String, String)> {
        let mut out: Vec<(String, String)> = self
            .inner
            .placements
            .lock()
            .unwrap()
            .iter()
            .map(|(module, node)| (module.clone(), node.trim().to_string()))
            .filter(|(_, node)| !node.is_empty())
            .collect();
        out.sort();
        out
    }

    /// Stable placement instance id for `(node_id, module_name)`, creating one
    /// with generation 1 when absent. Used for stop/reuse.
    pub fn placement_instance(&self, node_id: &str, module: &str) -> PlacementRef {
        let mut map = self.inner.placement_instances.lock().unwrap();
        map.entry((node_id.to_string(), module.to_string()))
            .or_insert_with(|| PlacementRef {
                instance_id: Uuid::now_v7().to_string(),
                generation: 1,
            })
            .clone()
    }

    /// Stable placement instance id for a new START, incrementing the placement
    /// generation when an instance already exists (first start is generation 1).
    pub fn placement_instance_for_start(&self, node_id: &str, module: &str) -> PlacementRef {
        let mut map = self.inner.placement_instances.lock().unwrap();
        let entry = map
            .entry((node_id.to_string(), module.to_string()))
            .or_insert_with(|| PlacementRef {
                instance_id: Uuid::now_v7().to_string(),
                generation: 0,
            });
        entry.generation = entry.generation.saturating_add(1);
        entry.clone()
    }

    /// Register a node connection using the inbound (node→engine) approval
    /// policy. Kept for existing tests/helpers; connections without a known
    /// approved registry entry become pending.
    pub fn register_node(
        &self,
        session_id: u64,
        register: &NodeRegister,
        sender: mpsc::Sender<NodeEnvelope>,
    ) -> NodeRegisterAck {
        self.register_node_with_context(session_id, register, sender, None, None, false)
    }

    /// Node→engine registration: known+approved entries auto-accept (subject to
    /// optional token and stored-certificate fingerprint checks); unknown or
    /// unapproved entries are recorded as pending and rejected with
    /// `pending_approval` so the node retries.
    pub fn register_node_inbound(
        &self,
        session_id: u64,
        register: &NodeRegister,
        sender: mpsc::Sender<NodeEnvelope>,
        fingerprint: Option<&str>,
        address: Option<NodeAddress>,
    ) -> NodeRegisterAck {
        self.register_node_with_context(session_id, register, sender, fingerprint, address, false)
    }

    /// Engine→node UI-initiated registration: validates protocol/identity and
    /// pins/verifies the captured certificate fingerprint, auto-approving the
    /// node without a token or approval prompt.
    pub fn register_node_trusted(
        &self,
        session_id: u64,
        register: &NodeRegister,
        sender: mpsc::Sender<NodeEnvelope>,
        fingerprint: Option<&str>,
        address: Option<NodeAddress>,
    ) -> NodeRegisterAck {
        self.register_node_with_context(session_id, register, sender, fingerprint, address, true)
    }

    fn register_node_with_context(
        &self,
        session_id: u64,
        register: &NodeRegister,
        sender: mpsc::Sender<NodeEnvelope>,
        fingerprint: Option<&str>,
        address: Option<NodeAddress>,
        trusted_ui: bool,
    ) -> NodeRegisterAck {
        let reject = |reason: String| {
            self.log(format!("[node] rejected registration: {reason}"));
            NodeRegisterAck {
                accepted: false,
                reason,
                node_id: String::new(),
                engine_epoch: self.inner.engine_epoch,
                heartbeat_interval_secs: DEFAULT_HEARTBEAT_INTERVAL_SECS,
                lease_timeout_secs: self.inner.lease_timeout_secs,
            }
        };
        let pending = |node_id: String, reason: String| {
            self.log(format!(
                "[node] node '{node_id}' requires approval before it can register"
            ));
            NodeRegisterAck {
                accepted: false,
                reason,
                node_id,
                engine_epoch: self.inner.engine_epoch,
                heartbeat_interval_secs: DEFAULT_HEARTBEAT_INTERVAL_SECS,
                lease_timeout_secs: self.inner.lease_timeout_secs,
            }
        };

        if register.protocol_version != NODE_PROTOCOL_VERSION {
            return reject(format!(
                "unsupported node protocol version {} (requires {})",
                register.protocol_version, NODE_PROTOCOL_VERSION
            ));
        }
        if !trusted_ui
            && !self.inner.auth_token.trim().is_empty()
            && !token_matches(&register.auth_token, &self.inner.auth_token)
        {
            return reject("invalid node auth token".to_string());
        }
        if register.engine_epoch > self.inner.engine_epoch {
            return reject(format!(
                "stale engine: node expects epoch {} but engine is at {}",
                register.engine_epoch, self.inner.engine_epoch
            ));
        }
        let Some(identity) = register.identity.as_ref() else {
            return reject("missing node identity".to_string());
        };
        let node_id = identity.node_id.trim().to_string();
        let boot_id = identity.node_boot_id.trim().to_string();
        if node_id.is_empty() {
            return reject("node_id must not be empty".to_string());
        }
        if boot_id.is_empty() {
            return reject("node_boot_id must not be empty".to_string());
        }
        let mut identity = identity.clone();
        identity.node_id = node_id.clone();
        identity.node_boot_id = boot_id.clone();
        let identity_name = identity.name.clone();

        if trusted_ui {
            let fp = fingerprint.unwrap_or("");
            match self
                .inner
                .registry
                .upsert_ui_trusted(&node_id, &identity_name, fp, address.unwrap_or_else(|| NodeAddress::new("", 0)))
            {
                Ok(_) => {}
                Err(reason) => return reject(reason),
            }
        } else {
            match self.inner.registry.get(&node_id) {
                Some(entry) if entry.approved => {
                    if let Err(reason) = self.inner.registry.touch_approved_inbound(
                        &node_id,
                        fingerprint,
                        address.clone(),
                        &identity,
                    ) {
                        return reject(reason);
                    }
                    let _ = entry;
                }
                _ => {
                    let entry = self
                        .inner
                        .registry
                        .record_pending(&node_id, &identity, fingerprint, address);
                    let _ = entry;
                    return pending(node_id, "pending_approval".to_string());
                }
            }
        }

        let now = now_ms();
        let record = NodeRecord {
            identity,
            boot_id: boot_id.clone(),
            engine_epoch: register.engine_epoch,
            inventory: None,
            instances: HashMap::new(),
            pending_ops: HashMap::new(),
            sender,
            last_heartbeat_ms: now,
            connected_at_ms: now,
            session_id,
            online: true,
        };
        {
            let mut nodes = self.inner.nodes.lock().unwrap();
            if let Some(old) = nodes.remove(&node_id) {
                if old.online && old.session_id != session_id {
                    self.log(format!(
                        "[node] fenced previous connection for node '{node_id}' (old boot {}, new boot {})",
                        old.boot_id, boot_id
                    ));
                }
            }
            nodes.insert(node_id.clone(), record);
        }
        self.inner
            .registry
            .set_engine_epoch(&node_id, self.inner.engine_epoch);
        self.log(format!(
            "[node] registered node '{node_id}' boot {boot_id} (epoch {}, name '{}', source {})",
            self.inner.engine_epoch,
            identity_name,
            if trusted_ui { REGISTRY_SOURCE_UI_DIAL } else { REGISTRY_SOURCE_OUTBOUND }
        ));
        NodeRegisterAck {
            accepted: true,
            reason: String::new(),
            node_id,
            engine_epoch: self.inner.engine_epoch,
            heartbeat_interval_secs: DEFAULT_HEARTBEAT_INTERVAL_SECS,
            lease_timeout_secs: self.inner.lease_timeout_secs,
        }
    }

    fn lease_ms(&self) -> i64 {
        self.inner.lease_timeout_secs as i64 * 1000
    }

    fn lease_fresh(&self, record: &NodeRecord, now: i64) -> bool {
        record.online && now.saturating_sub(record.last_heartbeat_ms) <= self.lease_ms()
    }

    pub fn heartbeat(
        &self,
        node_id: &str,
        session_id: u64,
        heartbeat: &NodeHeartbeat,
    ) -> Result<NodeHeartbeatAck, String> {
        if heartbeat.engine_epoch > self.inner.engine_epoch {
            return Err(format!(
                "stale engine: heartbeat epoch {} > {}",
                heartbeat.engine_epoch, self.inner.engine_epoch
            ));
        }
        let now = now_ms();
        let mut nodes = self.inner.nodes.lock().unwrap();
        let Some(record) = nodes.get_mut(node_id) else {
            return Err(format!("node '{node_id}' not registered"));
        };
        if record.session_id != session_id {
            return Err(format!("node '{node_id}' session mismatch"));
        }
        record.last_heartbeat_ms = now;
        record.online = true;
        let elapsed_ms = now.saturating_sub(record.last_heartbeat_ms);
        let remaining_ms = self.lease_ms().saturating_sub(elapsed_ms).max(0);
        let remaining_secs = ((remaining_ms + 999) / 1000) as u32;
        Ok(NodeHeartbeatAck {
            engine_epoch: self.inner.engine_epoch,
            lease_remaining_secs: remaining_secs,
        })
    }

    pub fn is_online(&self, node_id: &str) -> bool {
        let now = now_ms();
        let nodes = self.inner.nodes.lock().unwrap();
        nodes
            .get(node_id)
            .map(|r| self.lease_fresh(r, now))
            .unwrap_or(false)
    }

    /// Whether `session_id` is still the active online session for `node_id`.
    pub fn session_active(&self, node_id: &str, session_id: u64) -> bool {
        let now = now_ms();
        let nodes = self.inner.nodes.lock().unwrap();
        nodes
            .get(node_id)
            .map(|r| r.session_id == session_id && self.lease_fresh(r, now))
            .unwrap_or(false)
    }

    /// Remove the record only when the closing connection still owns it.
    pub fn remove_node_if_same(&self, node_id: &str, session_id: u64) -> bool {
        let mut nodes = self.inner.nodes.lock().unwrap();
        let matches = nodes
            .get(node_id)
            .map(|r| r.session_id == session_id)
            .unwrap_or(false);
        if matches {
            nodes.remove(node_id);
            self.log(format!("[node] node '{node_id}' disconnected"));
            true
        } else {
            false
        }
    }

    /// Remove the record only when it still has `boot_id` (boot-keyed cleanup).
    pub fn remove_node_if_same_boot(&self, node_id: &str, boot_id: &str) -> bool {
        let mut nodes = self.inner.nodes.lock().unwrap();
        let matches = nodes
            .get(node_id)
            .map(|r| r.boot_id == boot_id)
            .unwrap_or(false);
        if matches {
            nodes.remove(node_id);
            true
        } else {
            false
        }
    }

    /// Mark nodes past their lease offline. Returns the expired node ids.
    pub fn expire_leases(&self, now: i64) -> Vec<String> {
        let mut expired = Vec::new();
        let mut nodes = self.inner.nodes.lock().unwrap();
        for (node_id, record) in nodes.iter_mut() {
            if record.online && now.saturating_sub(record.last_heartbeat_ms) > self.lease_ms() {
                record.online = false;
                expired.push(node_id.clone());
            }
        }
        drop(nodes);
        for node_id in &expired {
            self.log(format!(
                "[node] node '{node_id}' lease expired (no heartbeat for {}s)",
                self.inner.lease_timeout_secs
            ));
        }
        expired
    }

    pub fn node_snapshot(&self, node_id: &str) -> Option<NodeSnapshot> {
        let nodes = self.inner.nodes.lock().unwrap();
        nodes.get(node_id).map(|r| r.snapshot())
    }

    /// The last inventory reported by `node_id` (available while the node's hub
    /// record exists, including after its lease expires / it goes offline).
    pub fn node_inventory(&self, node_id: &str) -> Option<NodeInventory> {
        let nodes = self.inner.nodes.lock().unwrap();
        nodes.get(node_id).and_then(|r| r.inventory.clone())
    }

    pub fn list_nodes(&self) -> Vec<NodeSnapshot> {
        let nodes = self.inner.nodes.lock().unwrap();
        let mut out: Vec<NodeSnapshot> = nodes.values().map(|r| r.snapshot()).collect();
        out.sort_by(|a, b| a.node_id.cmp(&b.node_id));
        out
    }

    pub fn node_boot_id(&self, node_id: &str) -> Option<String> {
        let nodes = self.inner.nodes.lock().unwrap();
        nodes.get(node_id).map(|r| r.boot_id.clone())
    }

    /// The latest pending (not completed) operation of one of `kinds` for a
    /// module on a node, if any. Used to avoid duplicate start commands.
    pub fn pending_operation(&self, node_id: &str, module: &str, kinds: &[i32]) -> Option<String> {
        let nodes = self.inner.nodes.lock().unwrap();
        let record = nodes.get(node_id)?;
        record
            .pending_ops
            .values()
            .find(|o| {
                !o.completed
                    && o.result_outcome.is_none()
                    && o.module_name == module
                    && kinds.contains(&o.kind)
            })
            .map(|o| o.op_id.clone())
    }

    /// Whether a remote module has an active/pending instance on a node.
    pub fn remote_instance_active(&self, node_id: &str, module: &str) -> bool {
        let nodes = self.inner.nodes.lock().unwrap();
        let Some(record) = nodes.get(node_id) else {
            return false;
        };
        if !self.lease_fresh(record, now_ms()) {
            return false;
        }
        // STANDBY is a fully stopped process: it must not look running, so
        // explicit starts / profile reconcile cold-start it.
        record.instances.values().any(|inst| {
            inst.module_name == module
                && matches!(
                    NodeInstanceState::try_from(inst.state),
                    Ok(NodeInstanceState::Building)
                        | Ok(NodeInstanceState::Starting)
                        | Ok(NodeInstanceState::Running)
                        | Ok(NodeInstanceState::Stopping)
                )
        })
    }

    pub fn remote_instance_building(&self, node_id: &str, module: &str) -> bool {
        let nodes = self.inner.nodes.lock().unwrap();
        let Some(record) = nodes.get(node_id) else {
            return false;
        };
        const BUILDING: i32 = NodeInstanceState::Building as i32;
        if record.instances.values().any(|inst| {
            inst.module_name == module
                && matches!(
                    NodeInstanceState::try_from(inst.state),
                    Ok(NodeInstanceState::Building) | Ok(NodeInstanceState::Starting)
                )
        }) {
            return true;
        }
        // A START/RESTART op can report BUILDING progress before any instance
        // state report arrives; treat that as building too.
        record.pending_ops.values().any(|op| {
            !op.completed
                && op.result_outcome.is_none()
                && op.module_name == module
                && matches!(
                    NodeOpKind::try_from(op.kind),
                    Ok(NodeOpKind::Start) | Ok(NodeOpKind::Restart)
                )
                && (op.last_state == Some(BUILDING) || op.last_stage == "build")
        })
    }

    /// Current build percent (0-100) for a remote module, taken from the latest
    /// pending START/RESTART op's progress while it is building.
    pub fn remote_instance_build_percent(&self, node_id: &str, module: &str) -> u32 {
        let nodes = self.inner.nodes.lock().unwrap();
        let Some(record) = nodes.get(node_id) else {
            return 0;
        };
        if !self.lease_fresh(record, now_ms()) {
            return 0;
        }
        const BUILDING: i32 = NodeInstanceState::Building as i32;
        record
            .pending_ops
            .values()
            .filter(|op| {
                !op.completed
                    && op.result_outcome.is_none()
                    && op.module_name == module
                    && matches!(
                        NodeOpKind::try_from(op.kind),
                        Ok(NodeOpKind::Start) | Ok(NodeOpKind::Restart)
                    )
                    && (op.last_state == Some(BUILDING) || op.last_stage == "build")
            })
            .map(|op| op.last_percent.min(100))
            .max()
            .unwrap_or(0)
    }

    pub fn operation_record(&self, node_id: &str, op_id: &str) -> Option<OpRecord> {
        let nodes = self.inner.nodes.lock().unwrap();
        nodes.get(node_id)?.pending_ops.get(op_id).cloned()
    }

    pub fn send_operation(&self, node_id: &str, mut op: NodeOperation) -> Result<(), String> {
        if op.op_id.trim().is_empty() {
            op.op_id = Uuid::now_v7().to_string();
        }
        if op.node_id.trim().is_empty() {
            op.node_id = node_id.to_string();
        }
        op.engine_epoch = self.inner.engine_epoch;
        let op_id = op.op_id.clone();
        let now = now_ms();
        let envelope = NodeEnvelope {
            version: NODE_PROTOCOL_VERSION,
            engine_epoch: self.inner.engine_epoch,
            node_id: node_id.to_string(),
            correlation_id: op_id.clone(),
            seq: self.next_seq(),
            payload: Some(NodePayload::Operation(op.clone())),
        };

        let sender = {
            let mut nodes = self.inner.nodes.lock().unwrap();
            let Some(record) = nodes.get_mut(node_id) else {
                return Err(format!("node {node_id} offline"));
            };
            if !self.lease_fresh(record, now) {
                record.online = false;
                return Err(format!("node {node_id} offline"));
            }
            if let Some(existing) = record.pending_ops.get(&op_id) {
                self.log(format!(
                    "[node] duplicate operation {op_id} ({}) for node '{node_id}' ignored (idempotent)",
                    existing.module_name
                ));
                return Ok(());
            }
            record.pending_ops.insert(
                op_id.clone(),
                OpRecord {
                    op_id: op_id.clone(),
                    kind: op.kind,
                    instance_id: op.instance_id.clone(),
                    module_name: op.module_name.clone(),
                    sent_at_ms: now,
                    updated_at_ms: now,
                    acked: false,
                    ack_outcome: None,
                    ack_reason: String::new(),
                    result_outcome: None,
                    result_reason: String::new(),
                    exit_code: 0,
                    error_code: String::new(),
                    result_detail: String::new(),
                    completed: false,
                    last_state: None,
                    last_stage: String::new(),
                    last_percent: 0,
                },
            );
            record.sender.clone()
        };

        if let Err(e) = sender.try_send(envelope) {
            let mut nodes = self.inner.nodes.lock().unwrap();
            if let Some(record) = nodes.get_mut(node_id) {
                record.pending_ops.remove(&op_id);
                if matches!(e, mpsc::error::TrySendError::Closed(_)) {
                    record.online = false;
                }
            }
            return Err(format!("send operation {op_id} to node {node_id} failed: {e}"));
        }
        self.log(format!(
            "[node] sent {} op {op_id} for module '{}' to node '{node_id}'",
            op_kind_name(op.kind),
            op.module_name
        ));
        Ok(())
    }

    /// Handle one envelope received from an authenticated node connection.
    /// Returns an optional reply envelope (heartbeat ack) for the writer.
    pub fn handle_envelope(
        &self,
        node_id: &str,
        session_id: u64,
        envelope: NodeEnvelope,
    ) -> Result<Option<NodeEnvelope>, String> {
        if envelope.version != NODE_PROTOCOL_VERSION {
            return Err(format!(
                "unsupported node envelope version {} (requires {})",
                envelope.version, NODE_PROTOCOL_VERSION
            ));
        }
        if envelope.engine_epoch > self.inner.engine_epoch {
            return Err(format!(
                "stale engine: node envelope epoch {} > {}",
                envelope.engine_epoch, self.inner.engine_epoch
            ));
        }
        let Some(payload) = envelope.payload else {
            return Err("empty node envelope".to_string());
        };
        match payload {
            NodePayload::Heartbeat(hb) => {
                let ack = self.heartbeat(node_id, session_id, &hb)?;
                Ok(Some(NodeEnvelope {
                    version: NODE_PROTOCOL_VERSION,
                    engine_epoch: self.inner.engine_epoch,
                    node_id: node_id.to_string(),
                    correlation_id: String::new(),
                    seq: self.next_seq(),
                    payload: Some(NodePayload::HeartbeatAck(ack)),
                }))
            }
            NodePayload::Inventory(inventory) => {
                let count = inventory.modules.len();
                let mut nodes = self.inner.nodes.lock().unwrap();
                let Some(record) = nodes.get_mut(node_id) else {
                    return Err(format!("node '{node_id}' not registered"));
                };
                if record.session_id != session_id {
                    return Err(format!("node '{node_id}' session mismatch"));
                }
                record.inventory = Some(inventory);
                record.last_heartbeat_ms = now_ms();
                drop(nodes);
                self.log(format!(
                    "[node] node '{node_id}' reported inventory ({count} module(s))"
                ));
                Ok(None)
            }
            NodePayload::StateReport(report) => {
                self.record_state_report(node_id, session_id, &report)?;
                Ok(None)
            }
            NodePayload::OperationAck(ack) => {
                self.record_operation_ack(node_id, session_id, &ack)?;
                Ok(None)
            }
            NodePayload::OperationProgress(progress) => {
                self.record_operation_progress(node_id, session_id, &progress)?;
                Ok(None)
            }
            NodePayload::OperationResult(result) => {
                self.record_operation_result(node_id, session_id, &result)?;
                Ok(None)
            }
            NodePayload::StandbyDecision(decision) => {
                self.record_standby_decision(node_id, session_id, &decision)?;
                Ok(None)
            }
            NodePayload::Error(error) => {
                self.record_node_error(node_id, session_id, &error)?;
                Ok(None)
            }
            NodePayload::LogChunk(chunk) => {
                self.record_log_chunk(node_id, session_id, &chunk)?;
                Ok(None)
            }
            NodePayload::Register(_) => Err("node already registered".to_string()),
            other => Err(format!(
                "unexpected payload from node: {}",
                node_payload_name(&other)
            )),
        }
    }

    fn touch_session(
        &self,
        nodes: &mut HashMap<String, NodeRecord>,
        node_id: &str,
        session_id: u64,
    ) -> Result<(), String> {
        let Some(record) = nodes.get_mut(node_id) else {
            return Err(format!("node '{node_id}' not registered"));
        };
        if record.session_id != session_id {
            return Err(format!("node '{node_id}' session mismatch"));
        }
        record.last_heartbeat_ms = now_ms();
        record.online = true;
        Ok(())
    }

    pub fn record_state_report(
        &self,
        node_id: &str,
        session_id: u64,
        report: &NodeStateReport,
    ) -> Result<(), String> {
        let mut nodes = self.inner.nodes.lock().unwrap();
        self.touch_session(&mut nodes, node_id, session_id)?;
        let record = nodes.get_mut(node_id).unwrap();
        let mut instances = HashMap::new();
        for inst in &report.instances {
            instances.insert(inst.instance_id.clone(), inst.clone());
        }
        record.instances = instances;
        let count = report.instances.len();
        drop(nodes);
        self.log(format!(
            "[node] node '{node_id}' state report seq {} ({count} instance(s))",
            report.seq
        ));
        Ok(())
    }

    pub fn record_operation_ack(
        &self,
        node_id: &str,
        session_id: u64,
        ack: &NodeOperationAck,
    ) -> Result<(), String> {
        let mut nodes = self.inner.nodes.lock().unwrap();
        self.touch_session(&mut nodes, node_id, session_id)?;
        let record = nodes.get_mut(node_id).unwrap();
        let Some(op) = record.pending_ops.get_mut(&ack.op_id) else {
            drop(nodes);
            self.log(format!(
                "[node] node '{node_id}' ack for unknown op '{}'",
                ack.op_id
            ));
            return Ok(());
        };
        op.acked = true;
        op.ack_outcome = Some(ack.outcome);
        op.ack_reason = ack.reason.clone();
        op.updated_at_ms = now_ms();
        let outcome = outcome_name(ack.outcome);
        let reason = ack.reason.clone();
        let module = op.module_name.clone();
        drop(nodes);
        self.log(format!(
            "[node] op '{}' for '{}' on '{}': {}{}",
            ack.op_id,
            module,
            node_id,
            outcome,
            if reason.is_empty() {
                String::new()
            } else {
                format!(" ({reason})")
            }
        ));
        Ok(())
    }

    pub fn record_operation_progress(
        &self,
        node_id: &str,
        session_id: u64,
        progress: &NodeOperationProgress,
    ) -> Result<(), String> {
        let mut nodes = self.inner.nodes.lock().unwrap();
        self.touch_session(&mut nodes, node_id, session_id)?;
        let record = nodes.get_mut(node_id).unwrap();
        let Some(op) = record.pending_ops.get_mut(&progress.op_id) else {
            return Ok(());
        };
        op.last_state = Some(progress.state);
        op.last_stage = progress.stage.clone();
        op.last_percent = progress.percent;
        op.updated_at_ms = now_ms();
        let instance_id = op.instance_id.clone();
        if !instance_id.is_empty() {
            if let Some(inst) = record.instances.get_mut(&instance_id) {
                inst.state = progress.state;
            }
        }
        let stage = progress.stage.clone();
        let percent = progress.percent;
        let state = progress.state;
        drop(nodes);
        self.log(format!(
            "[node] op '{}' on '{}': {} ({}%) {}",
            progress.op_id,
            node_id,
            state_name(state),
            percent,
            stage
        ));
        Ok(())
    }

    pub fn record_operation_result(
        &self,
        node_id: &str,
        session_id: u64,
        result: &NodeOperationResult,
    ) -> Result<(), String> {
        let mut nodes = self.inner.nodes.lock().unwrap();
        self.touch_session(&mut nodes, node_id, session_id)?;
        let record = nodes.get_mut(node_id).unwrap();
        let Some(op) = record.pending_ops.get_mut(&result.op_id) else {
            drop(nodes);
            self.log(format!(
                "[node] node '{node_id}' result for unknown op '{}'",
                result.op_id
            ));
            return Ok(());
        };
        op.result_outcome = Some(result.outcome);
        op.result_reason = result.reason.clone();
        op.exit_code = result.exit_code;
        op.error_code = result.error_code.clone();
        op.result_detail = result.detail.clone();
        op.completed = true;
        op.updated_at_ms = now_ms();
        let module = op.module_name.clone();
        let kind = op.kind;
        let outcome = outcome_name(result.outcome);
        let reason = result.reason.clone();
        let error_code = result.error_code.clone();
        let detail = result.detail.clone();
        drop(nodes);
        self.log(format!(
            "[node] op '{}' for '{}' on '{}': {}{}{}{}",
            result.op_id,
            module,
            node_id,
            outcome,
            if error_code.is_empty() {
                String::new()
            } else {
                format!(" [{}]", error_code)
            },
            if reason.is_empty() {
                String::new()
            } else {
                format!(" ({reason})")
            },
            if detail.is_empty() {
                String::new()
            } else {
                format!(" — {detail}")
            }
        ));
        if kind == NodeOpKind::SetListen as i32
            && let Some(addr) = parse_listen_detail(&detail)
        {
            let existing_host = self
                .inner
                .registry
                .get(node_id)
                .and_then(|e| e.address)
                .map(|a| a.host)
                .unwrap_or_default();
            let host = if is_unspecified_host(&addr.host) && !existing_host.is_empty() {
                existing_host
            } else {
                addr.host
            };
            let updated = NodeAddress::new(host, addr.port);
            if self.inner.registry.update_address(node_id, updated.clone()) {
                self.log(format!(
                    "[node] node '{node_id}' listen address updated to {updated}"
                ));
            }
        }
        Ok(())
    }

    pub fn record_standby_decision(
        &self,
        node_id: &str,
        session_id: u64,
        decision: &NodeStandbyDecision,
    ) -> Result<(), String> {
        let mut nodes = self.inner.nodes.lock().unwrap();
        self.touch_session(&mut nodes, node_id, session_id)?;
        let record = nodes.get_mut(node_id).unwrap();
        if let Some(op) = record.pending_ops.get_mut(&decision.op_id) {
            // A standby decision is the terminal response of a STANDBY_REQUEST
            // (it replies with StandbyDecision rather than OperationResult).
            op.completed = true;
            op.updated_at_ms = now_ms();
        }
        drop(nodes);
        self.log(format!(
            "[node] node '{node_id}' standby {} for op '{}' instance '{}'{}",
            if decision.accepted { "accepted" } else { "rejected" },
            decision.op_id,
            decision.instance_id,
            if decision.reason.is_empty() {
                String::new()
            } else {
                format!(" ({})", decision.reason)
            }
        ));
        Ok(())
    }

    pub fn record_node_error(
        &self,
        node_id: &str,
        session_id: u64,
        error: &NodeError,
    ) -> Result<(), String> {
        let mut nodes = self.inner.nodes.lock().unwrap();
        self.touch_session(&mut nodes, node_id, session_id)?;
        let record = nodes.get_mut(node_id).unwrap();
        if !error.op_id.is_empty() {
            if let Some(op) = record.pending_ops.get_mut(&error.op_id) {
                op.error_code = error.error_code.clone();
                op.result_reason = error.message.clone();
                op.updated_at_ms = now_ms();
            }
        }
        drop(nodes);
        self.log(format!(
            "[node] node '{node_id}' error{}: {} {}{}",
            if error.op_id.is_empty() {
                String::new()
            } else {
                format!(" on op '{}'", error.op_id)
            },
            error.error_code,
            error.message,
            if error.retryable { " (retryable)" } else { "" }
        ));
        Ok(())
    }

    pub fn record_log_chunk(
        &self,
        node_id: &str,
        session_id: u64,
        chunk: &NodeLogChunk,
    ) -> Result<(), String> {
        const MAX_LOG_CHUNK_BYTES: usize = 4096;
        let mut nodes = self.inner.nodes.lock().unwrap();
        self.touch_session(&mut nodes, node_id, session_id)?;
        drop(nodes);
        let data_truncated = chunk.data.len() > MAX_LOG_CHUNK_BYTES;
        let raw = &chunk.data[..chunk.data.len().min(MAX_LOG_CHUNK_BYTES)];
        let sanitize = |s: &str| -> String {
            s.chars()
                .map(|c| if c.is_control() { ' ' } else { c })
                .collect()
        };
        let text = sanitize(&String::from_utf8_lossy(raw));
        let text = text.trim();
        let instance_id = sanitize(&chunk.instance_id);
        let instance_id = instance_id.trim();
        if !text.is_empty() {
            let prefix = if instance_id.is_empty() {
                format!("[node:{node_id}]")
            } else {
                format!("[node:{node_id}:{instance_id}]")
            };
            self.log(format!(
                "{prefix} {text}{}",
                if chunk.truncated || data_truncated {
                    " …"
                } else {
                    ""
                }
            ));
        }
        Ok(())
    }
}

impl Default for NodeHub {
    fn default() -> Self {
        Self::new(0, String::new(), 30, 16 * 1024 * 1024, HashMap::new())
    }
}

fn is_unspecified_host(host: &str) -> bool {
    matches!(
        host.trim().trim_matches(|c| c == '[' || c == ']'),
        "" | "0.0.0.0" | "::" | "::0"
    )
}

/// Parse a SET_LISTEN result detail such as `"listening on 0.0.0.0:12345"`.
pub fn parse_listen_detail(detail: &str) -> Option<NodeAddress> {
    let trimmed = detail.trim();
    let lower = trimmed.to_ascii_lowercase();
    let rest = if let Some(stripped) = lower.strip_prefix("listening on ") {
        &trimmed[trimmed.len() - stripped.len()..]
    } else {
        trimmed
    };
    let token = rest.split_whitespace().next()?;
    NodeAddress::parse(token)
}

pub fn op_kind_name(kind: i32) -> &'static str {
    match NodeOpKind::try_from(kind) {
        Ok(NodeOpKind::Start) => "START",
        Ok(NodeOpKind::Stop) => "STOP",
        Ok(NodeOpKind::Restart) => "RESTART",
        Ok(NodeOpKind::Shutdown) => "SHUTDOWN",
        Ok(NodeOpKind::Build) => "BUILD",
        Ok(NodeOpKind::ApplyConfig) => "APPLY_CONFIG",
        Ok(NodeOpKind::StandbyRequest) => "STANDBY_REQUEST",
        Ok(NodeOpKind::SetListen) => "SET_LISTEN",
        _ => "UNKNOWN",
    }
}

fn outcome_name(outcome: i32) -> &'static str {
    match crate::cockatiel_protobuf::NodeOpOutcome::try_from(outcome) {
        Ok(crate::cockatiel_protobuf::NodeOpOutcome::Accepted) => "accepted",
        Ok(crate::cockatiel_protobuf::NodeOpOutcome::Rejected) => "rejected",
        Ok(crate::cockatiel_protobuf::NodeOpOutcome::Succeeded) => "succeeded",
        Ok(crate::cockatiel_protobuf::NodeOpOutcome::Failed) => "failed",
        Ok(crate::cockatiel_protobuf::NodeOpOutcome::Cancelled) => "cancelled",
        _ => "unspecified",
    }
}

fn state_name(state: i32) -> &'static str {
    match NodeInstanceState::try_from(state) {
        Ok(NodeInstanceState::Stopped) => "stopped",
        Ok(NodeInstanceState::Building) => "building",
        Ok(NodeInstanceState::Starting) => "starting",
        Ok(NodeInstanceState::Running) => "running",
        Ok(NodeInstanceState::Stopping) => "stopping",
        Ok(NodeInstanceState::Standby) => "standby",
        Ok(NodeInstanceState::Failed) => "failed",
        _ => "unspecified",
    }
}

fn node_payload_name(payload: &NodePayload) -> &'static str {
    match payload {
        NodePayload::Register(_) => "register",
        NodePayload::RegisterAck(_) => "register_ack",
        NodePayload::Heartbeat(_) => "heartbeat",
        NodePayload::HeartbeatAck(_) => "heartbeat_ack",
        NodePayload::Inventory(_) => "inventory",
        NodePayload::Operation(_) => "operation",
        NodePayload::OperationAck(_) => "operation_ack",
        NodePayload::OperationProgress(_) => "operation_progress",
        NodePayload::OperationResult(_) => "operation_result",
        NodePayload::StateReport(_) => "state_report",
        NodePayload::StandbyDecision(_) => "standby_decision",
        NodePayload::LogChunk(_) => "log_chunk",
        NodePayload::Error(_) => "error",
    }
}

/// A running node-link listener. Call [`NodeListenerHandle::shutdown`] to stop
/// accepting/heartbeat-monitoring; connections are owned by their tasks.
pub struct NodeListenerHandle {
    pub local_addr: SocketAddr,
    shutdown_tx: watch::Sender<bool>,
    accept_task: Option<JoinHandle<()>>,
}

impl NodeListenerHandle {
    pub fn stop(&self) {
        let _ = self.shutdown_tx.send(true);
    }

    pub async fn shutdown(mut self) {
        let _ = self.shutdown_tx.send(true);
        if let Some(task) = self.accept_task.take() {
            let _ = task.await;
        }
    }
}

impl Drop for NodeListenerHandle {
    fn drop(&mut self) {
        let _ = self.shutdown_tx.send(true);
    }
}

/// Bind the node-link WSS listener on `bind_ip:port` (port 0 picks a free port
/// for tests) and spawn the accept loop + lease monitor. Returns the bound
/// address so callers/tests can connect.
pub async fn spawn_listener(
    hub: NodeHub,
    bind_ip: &str,
    port: u16,
    tls_acceptor: TlsAcceptor,
    handshake_timeout_secs: u32,
) -> Result<NodeListenerHandle, String> {
    spawn_listener_with_fingerprints(
        hub,
        bind_ip,
        port,
        tls_acceptor,
        handshake_timeout_secs,
        Vec::new(),
    )
    .await
}

/// Like [`spawn_listener`] but enforces an allowlist of SHA-256 client
/// certificate fingerprints (from `COCKATIEL_NODE_FINGERPRINTS`). When the
/// allowlist is non-empty the TLS acceptor must require a client certificate
/// (`tls::build_node_tls_acceptor`) and mismatching peers are dropped.
pub async fn spawn_listener_with_fingerprints(
    hub: NodeHub,
    bind_ip: &str,
    port: u16,
    tls_acceptor: TlsAcceptor,
    handshake_timeout_secs: u32,
    allowed_fingerprints: Vec<String>,
) -> Result<NodeListenerHandle, String> {
    let listener = TcpListener::bind(format!("{bind_ip}:{port}"))
        .await
        .map_err(|e| format!("bind node listener on {bind_ip}:{port}: {e}"))?;
    let local_addr = listener
        .local_addr()
        .map_err(|e| format!("node listener local_addr: {e}"))?;
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let handshake_timeout = Duration::from_secs(handshake_timeout_secs.max(1) as u64);

    {
        let hub = hub.clone();
        let mut shutdown_rx = shutdown_rx.clone();
        tokio::spawn(async move {
            let lease = hub.lease_timeout_secs().max(1) as u64;
            let tick = Duration::from_millis((lease * 1000 / 2).clamp(250, 2000));
            let mut interval = tokio::time::interval(tick);
            interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            loop {
                tokio::select! {
                    _ = shutdown_rx.changed() => {
                        if *shutdown_rx.borrow() {
                            break;
                        }
                    }
                    _ = interval.tick() => {
                        hub.expire_leases(now_ms());
                    }
                }
            }
        });
    }

    let hub_for_accept = hub.clone();
    let allowed_fingerprints = Arc::new(allowed_fingerprints);
    let accept_task = tokio::spawn(async move {
        let mut shutdown_rx = shutdown_rx;
        loop {
            let accepted = tokio::select! {
                _ = shutdown_rx.changed() => {
                    if *shutdown_rx.borrow() {
                        break;
                    }
                    continue;
                }
                accepted = listener.accept() => accepted,
            };
            let (stream, address) = match accepted {
                Ok(pair) => pair,
                Err(e) => {
                    hub_for_accept.log(format!("[node] accept error: {e}"));
                    continue;
                }
            };
            let hub = hub_for_accept.clone();
            let acceptor = tls_acceptor.clone();
            let allowed = Arc::clone(&allowed_fingerprints);
            let session_id = hub_for_accept.next_session_id();
            let mut conn_shutdown = shutdown_rx.clone();
            tokio::spawn(async move {
                tokio::select! {
                    _ = conn_shutdown.changed() => {
                        if *conn_shutdown.borrow() {
                            return;
                        }
                    }
                    result = handle_node_connection(hub.clone(), stream, acceptor, session_id, handshake_timeout, allowed) => {
                        if let Err(e) = result {
                            hub.log(format!("[node] connection from {address} ended: {e}"));
                        }
                    }
                }
            });
        }
    });

    Ok(NodeListenerHandle {
        local_addr,
        shutdown_tx,
        accept_task: Some(accept_task),
    })
}

async fn handle_node_connection(
    hub: NodeHub,
    stream: tokio::net::TcpStream,
    tls_acceptor: TlsAcceptor,
    session_id: u64,
    handshake_timeout: Duration,
    allowed_fingerprints: Arc<Vec<String>>,
) -> Result<(), String> {
    let peer_addr = stream.peer_addr().ok().map(|a| NodeAddress::new(a.ip().to_string(), a.port()));
    let tls_stream = tokio::time::timeout(handshake_timeout, tls_acceptor.accept(stream))
        .await
        .map_err(|_| "TLS handshake timed out".to_string())?
        .map_err(|e| format!("TLS handshake failed: {e}"))?;

    let fingerprint = tls_stream
        .get_ref()
        .1
        .peer_certificates()
        .and_then(|certs| certs.first())
        .map(crate::tls::fingerprint_der);
    if !allowed_fingerprints.is_empty() {
        let allowed = fingerprint
            .as_deref()
            .is_some_and(|fp| allowed_fingerprints.iter().any(|a| a == fp));
        if !allowed {
            hub.log(format!(
                "[node] rejected connection: client certificate fingerprint {} is not in COCKATIEL_NODE_FINGERPRINTS",
                fingerprint.as_deref().unwrap_or("<none>")
            ));
            return Err("client certificate fingerprint not allowed".to_string());
        }
    }
    if let Some(fp) = fingerprint.as_deref() {
        hub.log(format!("[node] client certificate fingerprint {fp}"));
    }

    let max = hub.max_message_bytes();
    let mut websocket = tokio::time::timeout(
        handshake_timeout,
        accept_async_with_config(
            tls_stream,
            Some(WebSocketConfig {
                max_message_size: Some(max),
                max_frame_size: Some(max),
                ..Default::default()
            }),
        ),
    )
    .await
    .map_err(|_| "WebSocket handshake timed out".to_string())?
    .map_err(|e| format!("WebSocket handshake failed: {e}"))?;

    let register = read_node_register(&mut websocket, max, handshake_timeout).await?;

    let (tx, rx) = mpsc::channel::<NodeEnvelope>(64);
    let ack = hub.register_node_inbound(
        session_id,
        &register,
        tx.clone(),
        fingerprint.as_deref(),
        peer_addr.clone(),
    );
    let accepted = ack.accepted;
    let node_id = ack.node_id.clone();
    let ack_envelope = NodeEnvelope {
        version: NODE_PROTOCOL_VERSION,
        engine_epoch: hub.engine_epoch(),
        node_id: node_id.clone(),
        correlation_id: String::new(),
        seq: hub.next_seq(),
        payload: Some(NodePayload::RegisterAck(ack)),
    };

    if !accepted {
        let bytes = ack_envelope.encode_to_vec();
        let _ = tokio::time::timeout(
            Duration::from_secs(5),
            websocket.send(WsMessage::Binary(bytes)),
        )
        .await;
        let _ = websocket.close(None).await;
        return Ok(());
    }

    if let Err(e) = tx.try_send(ack_envelope) {
        let _ = hub.remove_node_if_same(&node_id, session_id);
        return Err(format!("node writer closed before register ack: {e}"));
    }
    let (sink, reader) = websocket.split();
    hub.notify_node_accepted(&node_id);
    run_registered_session(hub.clone(), node_id, session_id, tx, rx, sink, reader, max).await
}

async fn read_node_register<S>(
    websocket: &mut tokio_tungstenite::WebSocketStream<S>,
    max: usize,
    timeout: Duration,
) -> Result<NodeRegister, String>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    // First frame MUST be a version-1 NodeEnvelope carrying Register.
    let first = tokio::time::timeout(timeout, websocket.next())
        .await
        .map_err(|_| "timed out waiting for node register".to_string())?
        .ok_or_else(|| "connection closed before register".to_string())?
        .map_err(|e| format!("read register frame: {e}"))?;
    let data = match first {
        WsMessage::Binary(data) => data,
        WsMessage::Close(_) => return Err("closed before register".to_string()),
        _ => return Err("first node frame must be binary".to_string()),
    };
    if data.len() > max {
        return Err(format!("register frame exceeds {} bytes", max));
    }
    let envelope = NodeEnvelope::decode(data.as_ref())
        .map_err(|e| format!("decode node register envelope: {e}"))?;
    if envelope.version != NODE_PROTOCOL_VERSION {
        return Err(format!(
            "unsupported node envelope version {} (requires {})",
            envelope.version, NODE_PROTOCOL_VERSION
        ));
    }
    match envelope.payload {
        Some(NodePayload::Register(register)) => Ok(register),
        _ => Err("first node payload must be Register".to_string()),
    }
}

/// Drive an already-registered node session: writer drains `rx`, reader handles
/// inbound envelopes via the same `NodeHub::handle_envelope` path for both
/// inbound (node→engine) and outbound (engine→node) connections.
#[allow(clippy::too_many_arguments)]
async fn run_registered_session<S>(
    hub: NodeHub,
    node_id: String,
    session_id: u64,
    tx: mpsc::Sender<NodeEnvelope>,
    mut rx: mpsc::Receiver<NodeEnvelope>,
    mut sink: futures_util::stream::SplitSink<
        tokio_tungstenite::WebSocketStream<S>,
        WsMessage,
    >,
    mut reader: futures_util::stream::SplitStream<tokio_tungstenite::WebSocketStream<S>>,
    max: usize,
) -> Result<(), String>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
{
    let writer_hub = hub.clone();
    let writer_task = tokio::spawn(async move {
        while let Some(out) = rx.recv().await {
            let bytes = out.encode_to_vec();
            if bytes.len() > writer_hub.max_message_bytes() {
                writer_hub.log(format!(
                    "[node] dropping oversized outbound envelope ({} bytes)",
                    bytes.len()
                ));
                continue;
            }
            match tokio::time::timeout(
                Duration::from_secs(5),
                sink.send(WsMessage::Binary(bytes)),
            )
            .await
            {
                Ok(Ok(())) => {}
                _ => break,
            }
        }
        let _ = sink.close().await;
    });

    let result: Result<(), String> = async {
        let mut active_check = tokio::time::interval(Duration::from_millis(500));
        active_check.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        loop {
            tokio::select! {
                _ = active_check.tick() => {
                    if !hub.session_active(&node_id, session_id) {
                        break;
                    }
                }
                incoming = reader.next() => {
                    let Some(incoming) = incoming else { break; };
                    let message = incoming.map_err(|e| format!("read error: {e}"))?;
                    let WsMessage::Binary(data) = message else {
                        if matches!(message, WsMessage::Close(_)) {
                            break;
                        }
                        continue;
                    };
                    if data.len() > max {
                        return Err(format!("node frame exceeds {} bytes", max));
                    }
                    let env = NodeEnvelope::decode(data.as_ref())
                        .map_err(|e| format!("decode node envelope: {e}"))?;
                    match hub.handle_envelope(&node_id, session_id, env) {
                        Ok(Some(reply)) => {
                            if tx.send(reply).await.is_err() {
                                break;
                            }
                        }
                        Ok(None) => {}
                        Err(e) => return Err(e),
                    }
                }
            }
        }
        Ok(())
    }
    .await;

    hub.remove_node_if_same(&node_id, session_id);
    drop(tx);
    let _ = tokio::time::timeout(Duration::from_secs(2), writer_task).await;
    result
}

#[allow(clippy::too_many_arguments)]
fn spawn_registered_session<S>(
    hub: NodeHub,
    node_id: String,
    session_id: u64,
    tx: mpsc::Sender<NodeEnvelope>,
    rx: mpsc::Receiver<NodeEnvelope>,
    sink: futures_util::stream::SplitSink<tokio_tungstenite::WebSocketStream<S>, WsMessage>,
    reader: futures_util::stream::SplitStream<tokio_tungstenite::WebSocketStream<S>>,
    max: usize,
) where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
{
    let hub_for_log = hub.clone();
    let node_for_log = node_id.clone();
    tokio::spawn(async move {
        if let Err(e) =
            run_registered_session(hub, node_id, session_id, tx, rx, sink, reader, max).await
        {
            hub_for_log.log(format!(
                "[node] session for node '{node_for_log}' ended: {e}"
            ));
        }
    });
}

/// Result of an engine→node dial + registration.
#[derive(Debug, Clone)]
pub struct DialedNode {
    pub node_id: String,
    pub fingerprint: String,
    pub address: NodeAddress,
}

/// Dial a remote node's WSS listener, present the engine's client certificate,
/// accept/pin the node's self-signed certificate (or enforce an already-trusted
/// fingerprint), then complete the NodeRegister handshake and keep the session
/// running in the background. The node sends `NodeRegister` as its first frame.
pub async fn dial_node(
    hub: &NodeHub,
    host: &str,
    port: u16,
    handshake_timeout_secs: u32,
) -> Result<DialedNode, String> {
    let host = host.trim();
    if host.is_empty() {
        return Err("node host must not be empty".to_string());
    }
    if port == 0 {
        return Err("node port must be non-zero".to_string());
    }
    let address = NodeAddress::new(host.to_string(), port);
    let expected_fingerprint = hub
        .registry()
        .find_by_address(host, port)
        .filter(|e| e.approved && !e.fingerprint.trim().is_empty())
        .map(|e| e.fingerprint);
    let timeout = Duration::from_secs(handshake_timeout_secs.max(1) as u64);
    let (connector, captured) = crate::tls::build_node_client_connector(
        expected_fingerprint.as_deref(),
    )?;
    let tcp = tokio::time::timeout(timeout, tokio::net::TcpStream::connect((host, port)))
        .await
        .map_err(|_| format!("TCP connect to {address} timed out"))?
        .map_err(|e| format!("TCP connect to {address} failed: {e}"))?;
    let server_name = tokio_rustls::rustls::pki_types::ServerName::try_from("localhost".to_string())
        .map_err(|e| format!("invalid TLS server name: {e}"))?;
    let tls = tokio::time::timeout(timeout, connector.connect(server_name, tcp))
        .await
        .map_err(|_| "TLS handshake timed out".to_string())?
        .map_err(|e| format!("TLS handshake failed: {e}"))?;

    let peer_fingerprint = tls
        .get_ref()
        .1
        .peer_certificates()
        .and_then(|certs| certs.first())
        .map(crate::tls::fingerprint_der)
        .or_else(|| captured.lock().unwrap().clone())
        .ok_or_else(|| "node did not present a TLS certificate".to_string())?;

    let max = hub.max_message_bytes();
    let (mut websocket, _response) = tokio::time::timeout(
        timeout,
        client_async(format!("wss://localhost:{port}/"), tls),
    )
    .await
    .map_err(|_| "WebSocket handshake timed out".to_string())?
    .map_err(|e| format!("WebSocket handshake failed: {e}"))?;

    let register = read_node_register(&mut websocket, max, timeout).await?;
    let (tx, rx) = mpsc::channel::<NodeEnvelope>(64);
    let session_id = hub.next_session_id();
    let ack = hub.register_node_trusted(
        session_id,
        &register,
        tx.clone(),
        Some(&peer_fingerprint),
        Some(address.clone()),
    );
    let accepted = ack.accepted;
    let node_id = ack.node_id.clone();
    let ack_envelope = NodeEnvelope {
        version: NODE_PROTOCOL_VERSION,
        engine_epoch: hub.engine_epoch(),
        node_id: node_id.clone(),
        correlation_id: String::new(),
        seq: hub.next_seq(),
        payload: Some(NodePayload::RegisterAck(ack)),
    };
    if !accepted {
        let bytes = ack_envelope.encode_to_vec();
        let _ = tokio::time::timeout(
            Duration::from_secs(5),
            websocket.send(WsMessage::Binary(bytes)),
        )
        .await;
        let _ = websocket.close(None).await;
        return Err(format!(
            "node registration rejected: {}",
            match ack_envelope.payload {
                Some(NodePayload::RegisterAck(a)) => a.reason,
                _ => String::new(),
            }
        ));
    }
    if let Err(e) = tx.try_send(ack_envelope) {
        let _ = hub.remove_node_if_same(&node_id, session_id);
        return Err(format!("node writer closed before register ack: {e}"));
    }
    let (sink, reader) = websocket.split();
    spawn_registered_session(
        hub.clone(),
        node_id.clone(),
        session_id,
        tx,
        rx,
        sink,
        reader,
        max,
    );
    hub.notify_node_accepted(&node_id);
    Ok(DialedNode {
        node_id,
        fingerprint: peer_fingerprint,
        address,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_hub(logs: Arc<Mutex<Vec<String>>>) -> NodeHub {
        let hub = NodeHub::new_with_logger(
            1,
            "token",
            30,
            1024 * 1024,
            HashMap::new(),
            Some(Arc::new(move |line| logs.lock().unwrap().push(line))),
        );
        hub.registry().preapprove_node("node-1", "node", "");
        let (tx, _rx) = mpsc::channel(8);
        let ack = hub.register_node(
            1,
            &NodeRegister {
                identity: Some(NodeIdentity {
                    node_id: "node-1".into(),
                    node_boot_id: "boot-1".into(),
                    name: "node".into(),
                    os: "linux".into(),
                    arch: "x86_64".into(),
                    node_version: "0.1.0".into(),
                }),
                protocol_version: NODE_PROTOCOL_VERSION,
                engine_epoch: 0,
                auth_token: "token".into(),
            },
            tx,
        );
        assert!(ack.accepted);
        hub
    }

    #[test]
    fn log_chunk_is_logged_sanitized_and_bounded() {
        let logs = Arc::new(Mutex::new(Vec::new()));
        let hub = test_hub(logs.clone());
        hub.record_log_chunk(
            "node-1",
            1,
            &NodeLogChunk {
                instance_id: "inst-1".into(),
                seq: 1,
                data: b"hello\nworld\x1b[31m".to_vec(),
                truncated: false,
            },
        )
        .unwrap();
        {
            let logs = logs.lock().unwrap();
            let line = logs.iter().find(|l| l.contains("hello")).unwrap();
            assert!(line.starts_with("[node:node-1:inst-1] "));
            assert!(line.contains("hello world"));
            assert!(!line.contains('\n'));
            assert!(!line.contains('\x1b'));
        }

        let big = vec![b'x'; 10_000];
        hub.record_log_chunk(
            "node-1",
            1,
            &NodeLogChunk {
                instance_id: "inst-1".into(),
                seq: 2,
                data: big,
                truncated: false,
            },
        )
        .unwrap();
        let logs = logs.lock().unwrap();
        let line = logs.iter().find(|l| l.contains("xxxx")).unwrap();
        let body = line.split_once("] ").map(|(_, b)| b).unwrap_or(line);
        assert!(body.chars().count() <= 4097 + 2);
        assert!(line.ends_with('…'));
    }
}
