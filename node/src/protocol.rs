//! V1 NodeEnvelope protocol client: pinned-TLS WebSocket session, registration,
//! heartbeats, inventory/state reports, and operation handling.

use std::collections::BTreeMap;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use cockatiel_proto::NODE_PROTOCOL_VERSION;
use cockatiel_proto::proto::node_envelope::Payload as NodePayload;
use cockatiel_proto::proto::node_operation::Params as OpParams;
use cockatiel_proto::proto::{
    NodeApplyConfigParams, NodeEnvelope, NodeHeartbeat, NodeOperation,
    NodeOperationAck, NodeOperationProgress, NodeOperationResult, NodeOpKind, NodeOpOutcome,
    NodeRegister, NodeRegisterAck, NodeStandbyDecision, NodeStandbyRequest, NodeStartParams,
    NodeStopParams,
};
use futures_util::{SinkExt, StreamExt};
use prost::Message as ProstMessage;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::TcpStream;
use tokio::sync::{mpsc, watch};
use tokio_rustls::TlsConnector;
use tokio_rustls::rustls::pki_types::ServerName;
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::tungstenite::client::IntoClientRequest;
use tokio_tungstenite::{WebSocketStream, client_async};

use crate::build_progress::{BuildProgress, package_count_from_metadata};
use crate::config::{DEFAULT_HEARTBEAT_SECS, TransportMode, now_ms};
use crate::identity::AckEpochDecision;
use crate::manifest::{DiscoveredModule, build_inventory, resolve_module};
use crate::process::{
    LaunchSpec, LogChunkSink, LogRing, build_launch_spec, materialize_config, parse_env_json,
    spawn_child, spawn_log_readers, validate_config_json,
};
use crate::runtime::{
    NodeCore, OutMsg, Outbound, StartError, StopOutcome, poll_children, spawn_instance, stop_all,
    stop_instance,
};
use crate::state::{InstanceState, StandbyOutcome};

pub trait IoStream: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> IoStream for T {}

pub type BoxedIo = Box<dyn IoStream>;
pub type WsStream = WebSocketStream<tokio_rustls::client::TlsStream<BoxedIo>>;

const INVENTORY_INTERVAL_SECS: u64 = 30;
const STATE_REPORT_INTERVAL_SECS: u64 = 10;
const MONITOR_INTERVAL_MS: u64 = 500;
const REGISTER_ACK_TIMEOUT_SECS: u64 = 15;
const CONNECT_TIMEOUT_SECS: u64 = 10;
const LOG_QUEUE_CAP: usize = 64;
const DEFAULT_BUILD_TIMEOUT_SECS: u32 = 600;
const BUILD_TAIL_CAP: usize = 8 * 1024;
const RESULT_REASON_MAX_CHARS: usize = 2048;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SessionOutcome {
    Disconnected,
    Shutdown,
}

/// Build a rustls client config that trusts exactly the engine's pinned cert
/// and presents the node's own client certificate for mTLS.
fn pinned_tls_config(
    cert_pem_path: &Path,
    client_cert_path: &Path,
    client_key_path: &Path,
) -> Result<rustls::ClientConfig, String> {
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    let cert_bytes = std::fs::read(cert_pem_path)
        .map_err(|e| format!("read TLS cert {}: {e}", cert_pem_path.display()))?;
    let certs: Vec<rustls::pki_types::CertificateDer<'static>> = rustls_pemfile::certs(
        &mut std::io::BufReader::new(cert_bytes.as_slice()),
    )
    .collect::<Result<_, _>>()
    .map_err(|e| format!("parse TLS cert: {e}"))?;
    if certs.is_empty() {
        return Err(format!("no certificate found in {}", cert_pem_path.display()));
    }
    let mut roots = rustls::RootCertStore::empty();
    for cert in certs {
        roots
            .add(cert)
            .map_err(|e| format!("pinning TLS cert failed: {e}"))?;
    }
    let client_cert_bytes = std::fs::read(client_cert_path)
        .map_err(|e| format!("read node TLS cert {}: {e}", client_cert_path.display()))?;
    let client_certs: Vec<rustls::pki_types::CertificateDer<'static>> = rustls_pemfile::certs(
        &mut std::io::BufReader::new(client_cert_bytes.as_slice()),
    )
    .collect::<Result<_, _>>()
    .map_err(|e| format!("parse node TLS cert: {e}"))?;
    if client_certs.is_empty() {
        return Err(format!("no certificate found in {}", client_cert_path.display()));
    }
    let client_key_bytes = std::fs::read(client_key_path)
        .map_err(|e| format!("read node TLS key {}: {e}", client_key_path.display()))?;
    let client_key = rustls_pemfile::private_key(&mut std::io::BufReader::new(
        client_key_bytes.as_slice(),
    ))
    .map_err(|e| format!("parse node TLS key: {e}"))?
    .ok_or_else(|| format!("no private key found in {}", client_key_path.display()))?;
    rustls::ClientConfig::builder()
        .with_root_certificates(roots)
        .with_client_auth_cert(client_certs, client_key)
        .map_err(|e| format!("build node TLS client config: {e}"))
}

/// Open the transport byte stream to the engine: direct TCP for WSS (default)
/// or a bidirectional iroh QUIC stream when configured.
async fn connect_transport(core: &NodeCore) -> Result<BoxedIo, String> {
    match core.config.transport {
        TransportMode::Wss => {
            let addr = format!("{}:{}", core.config.engine_ip, core.config.engine_port);
            let tcp = tokio::time::timeout(
                Duration::from_secs(CONNECT_TIMEOUT_SECS),
                TcpStream::connect(&addr),
            )
            .await
            .map_err(|_| format!("connect {addr} timed out"))?
            .map_err(|e| format!("connect {addr}: {e}"))?;
            Ok(Box::new(tcp))
        }
        TransportMode::Iroh => {
            #[cfg(feature = "iroh-transport")]
            {
                let endpoint = core
                    .iroh_endpoint
                    .get_or_try_init(|| async {
                        crate::iroh_transport::build_endpoint(&core.config).await
                    })
                    .await
                    .map_err(|e| e)?;
                let addr = crate::iroh_transport::load_engine_endpoint_addr(&core.config)?;
                let stream = crate::iroh_transport::connect_stream(endpoint, &addr).await?;
                Ok(Box::new(stream))
            }
            #[cfg(not(feature = "iroh-transport"))]
            {
                Err(
                    "COCKATIEL_TRANSPORT=iroh requires a build with the iroh-transport feature"
                        .to_string(),
                )
            }
        }
    }
}

/// Connect to the engine (direct TCP or iroh) but verify/SNI as `localhost`
/// (the engine cert's SAN), using a pinned custom root, then run the same WSS
/// session over it. iroh therefore layers pinned TLS + WebSocket over QUIC.
async fn connect_ws(core: &NodeCore) -> Result<WsStream, String> {
    let Some(tls_cert) = &core.config.tls_cert else {
        return Err("outbound link disabled: COCKATIEL_TLS_CERT is not configured".to_string());
    };
    let tls_cfg = pinned_tls_config(
        tls_cert,
        &crate::tls_identity::cert_path(&core.config.data_dir),
        &crate::tls_identity::key_path(&core.config.data_dir),
    )?;
    let io = connect_transport(core).await?;
    let connector = TlsConnector::from(Arc::new(tls_cfg));
    let domain = ServerName::try_from("localhost".to_string())
        .map_err(|e| format!("invalid TLS server name: {e}"))?;
    let tls = tokio::time::timeout(
        Duration::from_secs(CONNECT_TIMEOUT_SECS),
        connector.connect(domain, io),
    )
    .await
    .map_err(|_| "TLS handshake timed out".to_string())?
    .map_err(|e| format!("TLS handshake failed: {e}"))?;

    let request = format!("wss://localhost:{}/", core.config.engine_port)
        .into_client_request()
        .map_err(|e| format!("build websocket request: {e}"))?;
    let (ws, _resp) = tokio::time::timeout(
        Duration::from_secs(CONNECT_TIMEOUT_SECS),
        client_async(request, tls),
    )
    .await
    .map_err(|_| "websocket handshake timed out".to_string())?
    .map_err(|e| format!("websocket handshake failed: {e}"))?;
    Ok(ws)
}

async fn shutdown_requested(rx: &mut watch::Receiver<bool>) {
    loop {
        if *rx.borrow() {
            return;
        }
        if rx.changed().await.is_err() {
            std::future::pending::<()>().await;
        }
    }
}

async fn send_inventory(core: &NodeCore, outbound: &Outbound) {
    let paths = core.config.module_paths.clone();
    let inv = match tokio::task::spawn_blocking(move || build_inventory(&paths)).await {
        Ok(inv) => inv,
        Err(e) => {
            tracing::warn!(error = %e, "inventory scan task failed");
            return;
        }
    };
    outbound.send(NodePayload::Inventory(inv), None);
}

async fn emit_state_report(core: &NodeCore, outbound: &Outbound) {
    let report = core.state_report().await;
    outbound.send(NodePayload::StateReport(report), None);
}

/// Run one outbound connection session: dial the engine, then run the shared
/// WebSocket session state machine.
pub async fn run_session(
    core: Arc<NodeCore>,
    shutdown_rx: watch::Receiver<bool>,
) -> Result<SessionOutcome, String> {
    let ws = connect_ws(&core).await?;
    run_ws_session(core, ws, shutdown_rx).await
}

/// Run the NodeEnvelope session over any accepted WebSocket stream (outbound
/// client TLS or inbound server TLS).
pub async fn run_ws_session<S>(
    core: Arc<NodeCore>,
    ws: WebSocketStream<S>,
    mut shutdown_rx: watch::Receiver<bool>,
) -> Result<SessionOutcome, String>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let (mut sink, mut stream) = ws.split();

    let (tx, mut rx) = mpsc::unbounded_channel::<OutMsg>();
    let (log_tx, mut log_rx) = mpsc::channel::<Box<NodeEnvelope>>(LOG_QUEUE_CAP);
    let writer = tokio::spawn(async move {
        loop {
            tokio::select! {
                biased;
                msg = rx.recv() => match msg {
                    Some(OutMsg::Envelope(env)) => {
                        let mut buf = Vec::with_capacity(env.encoded_len());
                        if env.encode(&mut buf).is_err() {
                            break;
                        }
                        if sink.send(Message::Binary(buf)).await.is_err() {
                            break;
                        }
                    }
                    Some(OutMsg::Close(ack)) => {
                        let _ = sink.close().await;
                        let _ = ack.send(());
                        break;
                    }
                    None => break,
                },
                Some(env) = log_rx.recv() => {
                    let mut buf = Vec::with_capacity(env.encoded_len());
                    if env.encode(&mut buf).is_err() {
                        break;
                    }
                    if sink.send(Message::Binary(buf)).await.is_err() {
                        break;
                    }
                }
            }
        }
    });

    let outbound = Outbound::new_with_log_channel(
        tx.clone(),
        log_tx,
        core.identity.node_id.clone(),
        core.current_epoch.clone(),
    );
    core.set_outbound(outbound.clone());

    // Reconnect: let unfinished in-flight ops be retried by the engine, keep
    // completed idempotency caches, and refresh identity/epoch on register.
    if let Ok(mut journal) = core.journal.lock() {
        journal.clear_in_flight();
    }
    let stored_epoch = {
        let store = core.epoch_store.lock().await;
        store.highest()
    };
    core.set_epoch(stored_epoch);

    let register = NodeRegister {
        identity: Some(core.identity.to_proto()),
        protocol_version: NODE_PROTOCOL_VERSION,
        engine_epoch: stored_epoch,
        auth_token: core.config.node_token.clone().unwrap_or_default(),
    };
    outbound.send(NodePayload::Register(register), None);

    let ack = match wait_register_ack(&mut stream).await {
        Ok(ack) => ack,
        Err(e) => {
            writer.abort();
            return Err(e);
        }
    };

    if !ack.accepted {
        writer.abort();
        return Err(format!("register rejected: {}", ack.reason));
    }

    let accepted_epoch = {
        let mut store = core.epoch_store.lock().await;
        match store.accept_ack(ack.engine_epoch) {
            Ok(AckEpochDecision::Stale) => {
                drop(store);
                writer.abort();
                return Err(format!(
                    "stale engine epoch ack {} < stored {}",
                    ack.engine_epoch, stored_epoch
                ));
            }
            Ok(AckEpochDecision::Accepted(epoch)) => epoch,
            Err(e) => {
                drop(store);
                writer.abort();
                return Err(format!("persist engine epoch: {e}"));
            }
        }
    };
    core.set_epoch(accepted_epoch);
    tracing::info!(
        node_id = %core.identity.node_id,
        engine_epoch = accepted_epoch,
        "registered with engine"
    );

    send_inventory(&core, &outbound).await;

    let heartbeat_secs = if ack.heartbeat_interval_secs == 0 {
        DEFAULT_HEARTBEAT_SECS
    } else {
        ack.heartbeat_interval_secs
    } as u64;

    let mut heartbeat = tokio::time::interval(Duration::from_secs(heartbeat_secs.max(1)));
    heartbeat.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    heartbeat.tick().await;
    let mut inventory_ticker =
        tokio::time::interval(Duration::from_secs(INVENTORY_INTERVAL_SECS));
    inventory_ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    inventory_ticker.tick().await;
    let mut state_ticker =
        tokio::time::interval(Duration::from_secs(STATE_REPORT_INTERVAL_SECS));
    state_ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    state_ticker.tick().await;
    let mut monitor = tokio::time::interval(Duration::from_millis(MONITOR_INTERVAL_MS));
    monitor.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    monitor.tick().await;

    let mut hb_seq: u64 = 0;

    let outcome = loop {
        tokio::select! {
            _ = shutdown_requested(&mut shutdown_rx) => {
                break SessionOutcome::Disconnected;
            }
            msg = stream.next() => {
                match msg {
                    Some(Ok(Message::Binary(data))) => {
                        let env = match NodeEnvelope::decode(data.as_ref()) {
                            Ok(env) => env,
                            Err(e) => {
                                tracing::warn!(error = %e, "failed to decode NodeEnvelope");
                                continue;
                            }
                        };
                        if env.version != NODE_PROTOCOL_VERSION {
                            tracing::warn!(version = env.version, "ignoring unsupported NodeEnvelope version");
                            continue;
                        }
                        match env.payload {
                            Some(NodePayload::Operation(op)) => {
                                if process_operation(&core, &outbound, op).await == OpAction::Shutdown {
                                    outbound.flush_close().await;
                                    let _ = tokio::time::timeout(Duration::from_secs(2), writer).await;
                                    return Ok(SessionOutcome::Shutdown);
                                }
                            }
                            Some(NodePayload::HeartbeatAck(ack)) => {
                                if ack.engine_epoch < core.epoch() {
                                    tracing::warn!(ack_epoch = ack.engine_epoch, current = core.epoch(), "heartbeat ack epoch behind current");
                                }
                            }
                            Some(NodePayload::Error(err)) => {
                                tracing::warn!(op_id = %err.op_id, code = %err.error_code, message = %err.message, "engine sent NodeError");
                            }
                            _ => {}
                        }
                    }
                    Some(Ok(Message::Close(_))) => {
                        tracing::info!("engine closed node link");
                        break SessionOutcome::Disconnected;
                    }
                    Some(Ok(_)) => {}
                    Some(Err(e)) => {
                        tracing::warn!(error = %e, "node link read error");
                        break SessionOutcome::Disconnected;
                    }
                    None => {
                        tracing::warn!("node link stream ended");
                        break SessionOutcome::Disconnected;
                    }
                }
            }
            _ = heartbeat.tick() => {
                hb_seq = hb_seq.wrapping_add(1);
                let hb = NodeHeartbeat {
                    engine_epoch: core.epoch(),
                    seq: hb_seq,
                    sent_at_ms: now_ms(),
                };
                outbound.send(NodePayload::Heartbeat(hb), None);
            }
            _ = inventory_ticker.tick() => {
                send_inventory(&core, &outbound).await;
            }
            _ = state_ticker.tick() => {
                emit_state_report(&core, &outbound).await;
            }
            _ = monitor.tick() => {
                let changed = poll_children(&core).await;
                if !changed.is_empty() {
                    emit_state_report(&core, &outbound).await;
                }
            }
        }
    };

    writer.abort();
    Ok(outcome)
}

async fn wait_register_ack<S>(
    stream: &mut futures_util::stream::SplitStream<WebSocketStream<S>>,
) -> Result<NodeRegisterAck, String>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let fut = async {
        loop {
            match stream.next().await {
                Some(Ok(Message::Binary(data))) => {
                    let env = NodeEnvelope::decode(data.as_ref())
                        .map_err(|e| format!("decode register ack: {e}"))?;
                    if let Some(NodePayload::RegisterAck(ack)) = env.payload {
                        return Ok(ack);
                    }
                }
                Some(Ok(Message::Close(_))) => {
                    return Err("engine closed socket before RegisterAck".to_string());
                }
                Some(Ok(_)) => {}
                Some(Err(e)) => return Err(format!("websocket error before RegisterAck: {e}")),
                None => return Err("stream ended before RegisterAck".to_string()),
            }
        }
    };
    tokio::time::timeout(Duration::from_secs(REGISTER_ACK_TIMEOUT_SECS), fut)
        .await
        .map_err(|_| "timed out waiting for RegisterAck".to_string())?
}

// ── Operation handling ───────────────────────────────────────────────

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OpAction {
    Continue,
    Shutdown,
}

fn emit_ack(
    core: &NodeCore,
    outbound: &Outbound,
    op_id: &str,
    instance_id: &str,
    outcome: NodeOpOutcome,
    reason: &str,
) {
    let ack = NodeOperationAck {
        op_id: op_id.to_string(),
        instance_id: instance_id.to_string(),
        outcome: outcome as i32,
        reason: reason.to_string(),
        engine_epoch: core.epoch(),
    };
    if let Ok(mut journal) = core.journal.lock() {
        journal.record_ack(ack.clone());
    }
    outbound.send(NodePayload::OperationAck(ack), Some(op_id));
}

fn emit_result(
    core: &NodeCore,
    outbound: &Outbound,
    op_id: &str,
    outcome: NodeOpOutcome,
    reason: &str,
    exit_code: i32,
    error_code: &str,
) {
    emit_result_detail(
        core,
        outbound,
        op_id,
        outcome,
        reason,
        exit_code,
        error_code,
        "",
    );
}

#[allow(clippy::too_many_arguments)]
fn emit_result_detail(
    core: &NodeCore,
    outbound: &Outbound,
    op_id: &str,
    outcome: NodeOpOutcome,
    reason: &str,
    exit_code: i32,
    error_code: &str,
    detail: &str,
) {
    let result = NodeOperationResult {
        op_id: op_id.to_string(),
        outcome: outcome as i32,
        reason: reason.to_string(),
        exit_code,
        error_code: error_code.to_string(),
        detail: detail.to_string(),
    };
    if let Ok(mut journal) = core.journal.lock() {
        journal.record_result(result.clone());
    }
    outbound.send(NodePayload::OperationResult(result), Some(op_id));
}

fn emit_progress(
    outbound: &Outbound,
    op_id: &str,
    state: InstanceState,
    stage: &str,
    detail: &str,
    percent: u32,
) {
    let progress = NodeOperationProgress {
        op_id: op_id.to_string(),
        state: state.to_proto(),
        stage: stage.to_string(),
        detail: detail.to_string(),
        percent,
    };
    outbound.send(NodePayload::OperationProgress(progress), Some(op_id));
}

fn finish_op(core: &NodeCore, op_id: &str) {
    if let Ok(mut journal) = core.journal.lock() {
        journal.finish(op_id);
    }
}

fn reject_op(
    core: &NodeCore,
    outbound: &Outbound,
    op_id: &str,
    instance_id: &str,
    reason: &str,
    error_code: &str,
) {
    emit_ack(
        core,
        outbound,
        op_id,
        instance_id,
        NodeOpOutcome::Rejected,
        reason,
    );
    emit_result(
        core,
        outbound,
        op_id,
        NodeOpOutcome::Rejected,
        reason,
        0,
        error_code,
    );
    finish_op(core, op_id);
}

fn standby_reply(
    core: &NodeCore,
    outbound: &Outbound,
    op_id: &str,
    instance_id: &str,
    accepted: bool,
    reason: &str,
    granted_idle_secs: u32,
) {
    let outcome = if accepted {
        NodeOpOutcome::Accepted
    } else {
        NodeOpOutcome::Rejected
    };
    emit_ack(core, outbound, op_id, instance_id, outcome, reason);
    let decision = NodeStandbyDecision {
        op_id: op_id.to_string(),
        instance_id: instance_id.to_string(),
        accepted,
        reason: reason.to_string(),
        granted_idle_secs,
    };
    if let Ok(mut journal) = core.journal.lock() {
        journal.record_standby(decision.clone());
    }
    outbound.send(NodePayload::StandbyDecision(decision), Some(op_id));
    finish_op(core, op_id);
}

pub async fn process_operation(
    core: &Arc<NodeCore>,
    outbound: &Outbound,
    op: NodeOperation,
) -> OpAction {
    if op.op_id.trim().is_empty() {
        let ack = NodeOperationAck {
            op_id: op.op_id.clone(),
            instance_id: op.instance_id.clone(),
            outcome: NodeOpOutcome::Rejected as i32,
            reason: "invalid_request".to_string(),
            engine_epoch: core.epoch(),
        };
        outbound.send(NodePayload::OperationAck(ack), None);
        let result = NodeOperationResult {
            op_id: op.op_id.clone(),
            outcome: NodeOpOutcome::Rejected as i32,
            reason: "invalid_request".to_string(),
            exit_code: 0,
            error_code: "missing_op_id".to_string(),
            detail: String::new(),
        };
        outbound.send(NodePayload::OperationResult(result), None);
        return OpAction::Continue;
    }

    // Idempotency: duplicate op_id replays cached ack/result/decision and never
    // respawns or re-applies.
    {
        let cached = match core.journal.lock() {
            Ok(mut journal) => journal.begin_new(&op.op_id),
            Err(_) => None,
        };
        if let Some(cached) = cached {
            if let Some(ack) = cached.ack {
                outbound.send(NodePayload::OperationAck(ack), Some(&op.op_id));
            }
            if let Some(result) = cached.result {
                outbound.send(NodePayload::OperationResult(result), Some(&op.op_id));
            }
            if let Some(decision) = cached.standby {
                outbound.send(NodePayload::StandbyDecision(decision), Some(&op.op_id));
            }
            return OpAction::Continue;
        }
    }

    if !op.node_id.is_empty() && op.node_id != core.identity.node_id {
        reject_op(
            core,
            outbound,
            &op.op_id,
            &op.instance_id,
            "node_mismatch",
            "invalid_request",
        );
        return OpAction::Continue;
    }
    if op.engine_epoch != 0 && op.engine_epoch < core.epoch() {
        reject_op(
            core,
            outbound,
            &op.op_id,
            &op.instance_id,
            "stale_epoch",
            "stale_epoch",
        );
        return OpAction::Continue;
    }

    let kind = match NodeOpKind::try_from(op.kind) {
        Ok(kind) => kind,
        Err(_) => {
            reject_op(
                core,
                outbound,
                &op.op_id,
                &op.instance_id,
                "invalid_request",
                "unknown_op_kind",
            );
            return OpAction::Continue;
        }
    };

    // ANY new operation for an instance cancels a pending standby timer. A
    // later accepted STANDBY_REQUEST arms a fresh token.
    let target_instance = op.instance_id.trim();
    if !target_instance.is_empty() {
        core.cancel_standby(target_instance).await;
    }

    match kind {
        NodeOpKind::Start => {
            handle_start(core, outbound, op).await;
            OpAction::Continue
        }
        NodeOpKind::Stop => {
            handle_stop(core, outbound, op).await;
            OpAction::Continue
        }
        NodeOpKind::Restart => {
            handle_restart(core, outbound, op).await;
            OpAction::Continue
        }
        NodeOpKind::Build => {
            handle_build(core, outbound, op).await;
            OpAction::Continue
        }
        NodeOpKind::ApplyConfig => {
            handle_apply_config(core, outbound, op).await;
            OpAction::Continue
        }
        NodeOpKind::StandbyRequest => {
            handle_standby(core, outbound, op).await;
            OpAction::Continue
        }
        NodeOpKind::SetListen => {
            handle_set_listen(core, outbound, op).await;
            OpAction::Continue
        }
        NodeOpKind::Shutdown => {
            let op_id = op.op_id.clone();
            let instance_id = op.instance_id.clone();
            emit_ack(
                core,
                outbound,
                &op_id,
                &instance_id,
                NodeOpOutcome::Accepted,
                "",
            );
            core.cancel_builds();
            stop_all(core, true, 2).await;
            emit_result(
                core,
                outbound,
                &op_id,
                NodeOpOutcome::Succeeded,
                "",
                0,
                "",
            );
            emit_state_report(core, outbound).await;
            finish_op(core, &op_id);
            OpAction::Shutdown
        }
        NodeOpKind::Unspecified => {
            reject_op(
                core,
                outbound,
                &op.op_id,
                &op.instance_id,
                "invalid_request",
                "unknown_op_kind",
            );
            OpAction::Continue
        }
    }
}

async fn handle_set_listen(core: &Arc<NodeCore>, outbound: &Outbound, op: NodeOperation) {
    let op_id = op.op_id.clone();
    let instance_id = op.instance_id.trim().to_string();
    let params = match op.params {
        Some(OpParams::SetListen(params)) => params,
        Some(_) | None => {
            reject_op(
                core,
                outbound,
                &op_id,
                &instance_id,
                "invalid_request",
                "invalid_params",
            );
            return;
        }
    };
    if u32::from(u16::MAX) < params.port {
        reject_op(
            core,
            outbound,
            &op_id,
            &instance_id,
            "invalid_request",
            "invalid_port",
        );
        return;
    }
    if !params.enabled {
        emit_ack(
            core,
            outbound,
            &op_id,
            &instance_id,
            NodeOpOutcome::Accepted,
            "",
        );
        core.listener.stop().await;
        let path = crate::listener::listen_addr_path(&core.config.data_dir);
        let _ = std::fs::remove_file(&path);
        emit_result_detail(
            core,
            outbound,
            &op_id,
            NodeOpOutcome::Succeeded,
            "",
            0,
            "",
            "listener disabled",
        );
        finish_op(core, &op_id);
        return;
    }

    let ip = if params.bind_addr.trim().is_empty() {
        std::net::IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED)
    } else {
        match params.bind_addr.trim().parse::<std::net::IpAddr>() {
            Ok(ip) => ip,
            Err(e) => {
                tracing::warn!(op_id = %op_id, bind_addr = %params.bind_addr, error = %e, "set_listen invalid bind_addr");
                reject_op(
                    core,
                    outbound,
                    &op_id,
                    &instance_id,
                    "invalid_request",
                    "invalid_bind_addr",
                );
                return;
            }
        }
    };
    let requested = std::net::SocketAddr::new(ip, params.port as u16);
    emit_ack(
        core,
        outbound,
        &op_id,
        &instance_id,
        NodeOpOutcome::Accepted,
        "",
    );
    match core.listener.start(core, requested).await {
        Ok(bound) => {
            let path = crate::listener::listen_addr_path(&core.config.data_dir);
            if let Err(e) =
                crate::config::atomic_write(&path, format!("{bound}\n").as_bytes())
            {
                tracing::warn!(op_id = %op_id, error = %e, "persist listen_addr failed");
                emit_result_detail(
                    core,
                    outbound,
                    &op_id,
                    NodeOpOutcome::Failed,
                    &format!("listener started on {bound} but persist failed: {e}"),
                    0,
                    "listen_persist_failed",
                    "",
                );
            } else {
                emit_result_detail(
                    core,
                    outbound,
                    &op_id,
                    NodeOpOutcome::Succeeded,
                    "",
                    0,
                    "",
                    &format!("listening on {bound}"),
                );
            }
        }
        Err(e) => {
            tracing::warn!(op_id = %op_id, error = %e, "set_listen failed");
            emit_result_detail(
                core,
                outbound,
                &op_id,
                NodeOpOutcome::Failed,
                &e,
                0,
                "bind_failed",
                "",
            );
        }
    }
    finish_op(core, &op_id);
}

/// When the engine starts an alias, the alias carries the identity everywhere
/// while the source manifest name locates the node-local manifest/workspace.
fn source_name_for_op(op: &NodeOperation, module_name: &str) -> (String, bool) {
    let source = op.source_module_name.trim();
    if source.is_empty() {
        (module_name.to_string(), false)
    } else {
        (source.to_string(), true)
    }
}

/// Ensure the effective config.json names the alias module (only when the op is
/// an alias start/restart, so non-alias config payloads stay byte-identical).
fn rewrite_config_module_name(config_json: &[u8], alias: &str) -> Vec<u8> {
    if config_json.is_empty() {
        return Vec::new();
    }
    let Ok(mut value) = serde_json::from_slice::<serde_json::Value>(config_json) else {
        return config_json.to_vec();
    };
    let Some(obj) = value.as_object_mut() else {
        return config_json.to_vec();
    };
    obj.insert(
        "module_name".to_string(),
        serde_json::Value::String(alias.to_string()),
    );
    serde_json::to_vec(&value).unwrap_or_else(|_| config_json.to_vec())
}

async fn handle_start(core: &Arc<NodeCore>, outbound: &Outbound, op: NodeOperation) {
    let op_id = op.op_id.clone();
    let instance_id = op.instance_id.trim().to_string();
    let module_name = op.module_name.trim().to_string();
    let (source_name, is_alias) = source_name_for_op(&op, &module_name);
    if instance_id.is_empty() || module_name.is_empty() {
        reject_op(
            core,
            outbound,
            &op_id,
            &instance_id,
            "invalid_request",
            "invalid_request",
        );
        return;
    }

    let mut params = match op.params {
        Some(OpParams::Start(params)) => params,
        Some(_) => {
            reject_op(
                core,
                outbound,
                &op_id,
                &instance_id,
                "invalid_request",
                "invalid_params",
            );
            return;
        }
        None => NodeStartParams::default(),
    };

    if let Err(e) = validate_config_json(&params.config_json) {
        tracing::warn!(op_id = %op_id, error = %e, "start rejected: bad config_json");
        reject_op(
            core,
            outbound,
            &op_id,
            &instance_id,
            "invalid_request",
            "invalid_config_json",
        );
        return;
    }
    if let Err(e) = parse_env_json(&params.env_json, "env_json") {
        tracing::warn!(op_id = %op_id, error = %e, "start rejected: bad env_json");
        reject_op(
            core,
            outbound,
            &op_id,
            &instance_id,
            "invalid_request",
            "invalid_env_json",
        );
        return;
    }
    if is_alias {
        params.config_json = rewrite_config_module_name(&params.config_json, &module_name);
    }

    {
        let rt = core.runtime.lock().await;
        if rt
            .table
            .check_generation(&instance_id, op.placement_generation)
            .is_err()
        {
            drop(rt);
            reject_op(
                core,
                outbound,
                &op_id,
                &instance_id,
                "stale_generation",
                "stale_generation",
            );
            return;
        }
    }

    let Some(module) = resolve_module(&core.config.module_paths, &source_name) else {
        reject_op(
            core,
            outbound,
            &op_id,
            &instance_id,
            "instance_not_found",
            "module_not_found",
        );
        return;
    };

    let needs_build = module.binary_path.is_none() && has_build_recipe(&module);
    let launch = if needs_build {
        None
    } else {
        match build_launch_spec(
            &core.config,
            &core.identity.node_id,
            &core.identity.node_boot_id,
            &module,
            &instance_id,
            &module_name,
            &params,
        ) {
            Ok(launch) => Some(launch),
            Err(e) => {
                tracing::warn!(op_id = %op_id, error = %e, "start rejected: invalid launch");
                reject_op(
                    core,
                    outbound,
                    &op_id,
                    &instance_id,
                    "invalid_request",
                    "invalid_launch",
                );
                return;
            }
        }
    };

    let lifecycle = core.lifecycle_lock(&instance_id);
    let _lifecycle_guard = lifecycle.lock().await;

    let existing_running = {
        let rt = core.runtime.lock().await;
        rt.table.get(&instance_id).and_then(|rec| {
            let child_alive = rt
                .procs
                .get(&instance_id)
                .map(|p| p.child.is_some())
                .unwrap_or(false);
            if child_alive && rec.pid.is_some() {
                Some((
                    rec.state,
                    rec.placement_generation,
                    rec.module_name.clone(),
                ))
            } else {
                None
            }
        })
    };
    if let Some((state, cur_generation, cur_module)) = existing_running {
        if state == InstanceState::Running
            && cur_generation == op.placement_generation
            && cur_module == module_name
        {
            emit_ack(
                core,
                outbound,
                &op_id,
                &instance_id,
                NodeOpOutcome::Accepted,
                "already_running",
            );
            emit_result(
                core,
                outbound,
                &op_id,
                NodeOpOutcome::Succeeded,
                "already_running",
                0,
                "",
            );
            finish_op(core, &op_id);
            return;
        }
        let _ = stop_instance(core, &instance_id, true, 2).await;
    }
    let _ = core.cancel_instance_build(&instance_id);

    if needs_build {
        let cancel = match begin_instance_build_tracking(
            core,
            &instance_id,
            &module_name,
            &op_id,
            op.placement_generation,
        )
        .await
        {
            Ok(cancel) => cancel,
            Err(_) => {
                emit_result(
                    core,
                    outbound,
                    &op_id,
                    NodeOpOutcome::Failed,
                    "stale_generation",
                    0,
                    "stale_generation",
                );
                finish_op(core, &op_id);
                return;
            }
        };
        emit_ack(
            core,
            outbound,
            &op_id,
            &instance_id,
            NodeOpOutcome::Accepted,
            "",
        );
        emit_progress(outbound, &op_id, InstanceState::Building, "build", "", 0);
        let timeout_secs = if op.timeout_secs == 0 {
            DEFAULT_BUILD_TIMEOUT_SECS
        } else {
            op.timeout_secs.max(DEFAULT_BUILD_TIMEOUT_SECS)
        };
        let serial_key = format!("instance:{instance_id}");
        let serial = core.build_lock(&serial_key);
        spawn_auto_build_task(
            Arc::clone(core),
            outbound.clone(),
            op_id.clone(),
            instance_id.clone(),
            module_name.clone(),
            source_name.clone(),
            module.clone(),
            params,
            op.placement_generation,
            timeout_secs,
            cancel,
            serial,
        );
        emit_state_report(core, outbound).await;
        return;
    }

    emit_ack(
        core,
        outbound,
        &op_id,
        &instance_id,
        NodeOpOutcome::Accepted,
        "",
    );
    emit_progress(outbound, &op_id, InstanceState::Starting, "starting", "", 0);

    match spawn_instance(
        core,
        &module,
        &instance_id,
        &module_name,
        launch.as_ref().expect("launch resolved when no build needed"),
        params,
        op.placement_generation,
    )
    .await
    {
        Ok(_pid) => {
            emit_progress(outbound, &op_id, InstanceState::Running, "running", "", 100);
            emit_result(
                core,
                outbound,
                &op_id,
                NodeOpOutcome::Succeeded,
                "",
                0,
                "",
            );
        }
        Err(StartError::Fence(_)) => {
            emit_result(
                core,
                outbound,
                &op_id,
                NodeOpOutcome::Failed,
                "stale_generation",
                0,
                "stale_generation",
            );
        }
        Err(StartError::Config(e)) => {
            tracing::warn!(op_id = %op_id, error = %e, "start failed writing config");
            emit_result(
                core,
                outbound,
                &op_id,
                NodeOpOutcome::Failed,
                &e,
                0,
                "config_write_failed",
            );
        }
        Err(StartError::Spawn(e)) => {
            tracing::warn!(op_id = %op_id, error = %e, "start failed spawning process");
            emit_result(
                core,
                outbound,
                &op_id,
                NodeOpOutcome::Failed,
                &e,
                0,
                "spawn_failed",
            );
        }
    }
    emit_state_report(core, outbound).await;
    finish_op(core, &op_id);
}

fn truncate_tail(s: &str, max_chars: usize) -> String {
    let count = s.chars().count();
    if count <= max_chars {
        s.to_string()
    } else {
        s.chars().skip(count - max_chars).collect()
    }
}

fn build_command_spec(module: &DiscoveredModule) -> (String, Vec<String>) {
    let cmd = module.manifest.build_command.trim();
    let (program, mut args) = if cmd.is_empty() {
        ("cargo".to_string(), Vec::new())
    } else {
        let mut parts = cmd.split_whitespace();
        let program = parts.next().unwrap_or("cargo").to_string();
        (program, parts.map(String::from).collect())
    };
    if module.manifest.build_flags.is_empty() {
        if cmd.is_empty() {
            args.extend(["build".to_string(), "--release".to_string()]);
        }
    } else {
        args.extend(module.manifest.build_flags.iter().cloned());
    }
    (program, args)
}

/// Whether a module with no built binary should be auto-built on START.
/// Explicit `build_command`/`build_flags` count, as do cargo-run manifests
/// (default `cargo build --release`) and directories containing a Cargo.toml.
fn has_build_recipe(module: &DiscoveredModule) -> bool {
    if !module.manifest.build_command.trim().is_empty()
        || !module.manifest.build_flags.is_empty()
    {
        return true;
    }
    if module
        .manifest
        .launch_command
        .split_whitespace()
        .next()
        .is_some_and(is_cargo_program)
    {
        return true;
    }
    module.dir.join("Cargo.toml").is_file()
}

fn is_cargo_program(program: &str) -> bool {
    Path::new(program)
        .file_name()
        .and_then(|n| n.to_str())
        .is_some_and(|n| n == "cargo" || n == "cargo.exe")
}

async fn cargo_metadata_package_count(module_dir: &Path) -> Option<u32> {
    let fut = tokio::process::Command::new("cargo")
        .args(["metadata", "--format-version", "1"])
        .current_dir(module_dir)
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::null())
        .output();
    let output = tokio::time::timeout(Duration::from_secs(3), fut)
        .await
        .ok()?
        .ok()?;
    if !output.status.success() {
        return None;
    }
    package_count_from_metadata(&output.stdout)
}

struct BuildExecOutcome {
    outcome: NodeOpOutcome,
    reason: String,
    exit_code: i32,
    error_code: String,
}

enum BuildWait {
    Exited(std::io::Result<std::process::ExitStatus>),
    TimedOut,
    Cancelled,
}

/// Run one build process with log streaming, progress estimation, timeout and
/// optional cancellation (STOP while building). Shared by explicit BUILD ops
/// and auto-build-on-START.
#[allow(clippy::too_many_arguments)]
async fn execute_build_process(
    core: &Arc<NodeCore>,
    outbound: &Outbound,
    op_id: &str,
    module: &DiscoveredModule,
    module_name: &str,
    log_instance_id: &str,
    serial: Arc<tokio::sync::Mutex<()>>,
    timeout_secs: u32,
    mut cancel: Option<watch::Receiver<bool>>,
    instance_build_id: Option<&str>,
) -> BuildExecOutcome {
    let is_cancelled = |cancel: &Option<watch::Receiver<bool>>| {
        cancel.as_ref().is_some_and(|rx| *rx.borrow())
    };
    let cancelled_outcome = || BuildExecOutcome {
        outcome: NodeOpOutcome::Cancelled,
        reason: "cancelled".to_string(),
        exit_code: -1,
        error_code: "cancelled".to_string(),
    };

    // Global build chain: only one compile at a time on the node.
    let chain = core.build_chain_lock();
    let _chain_guard = chain.lock().await;
    if is_cancelled(&cancel) {
        return cancelled_outcome();
    }
    let _serial_guard = serial.lock().await;
    if is_cancelled(&cancel) {
        return cancelled_outcome();
    }

    let (program, args) = build_command_spec(module);
    let is_cargo = is_cargo_program(&program);
    let total_crates = if is_cargo {
        tokio::select! {
            biased;
            _ = async {
                if let Some(rx) = cancel.as_mut() {
                    if *rx.borrow() { return; }
                    let _ = rx.changed().await;
                } else {
                    std::future::pending::<()>().await;
                }
            } => None,
            count = cargo_metadata_package_count(&module.dir) => count,
        }
    } else {
        None
    };
    if is_cancelled(&cancel) {
        return cancelled_outcome();
    }

    let spec = LaunchSpec {
        program,
        args,
        cwd: module.dir.clone(),
        env: BTreeMap::new(),
        data_dir: module.dir.clone(),
    };
    let mut child = match spawn_child(&spec) {
        Ok(child) => child,
        Err(e) => {
            return BuildExecOutcome {
                outcome: NodeOpOutcome::Failed,
                reason: truncate_tail(
                    &format!("spawn {}: {e}", spec.program),
                    RESULT_REASON_MAX_CHARS,
                ),
                exit_code: 0,
                error_code: "spawn_failed".to_string(),
            };
        }
    };
    let pid = child.id();
    if let Some(pid) = pid {
        core.register_build_pid(op_id, pid);
        if let Some(instance_id) = instance_build_id {
            core.set_instance_build_pid(instance_id, op_id, pid);
        }
    }
    let ring = Arc::new(std::sync::Mutex::new(LogRing::new(BUILD_TAIL_CAP)));
    let emitter = core.log_emitter(log_instance_id.to_string());
    let estimator = Arc::new(std::sync::Mutex::new(BuildProgress::new(
        is_cargo,
        total_crates,
    )));
    let sink: LogChunkSink = {
        let outbound = outbound.clone();
        let op_id = op_id.to_string();
        let estimator = estimator.clone();
        Arc::new(move |chunk: &[u8]| {
            emitter.emit(chunk);
            let mut est = estimator.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(percent) = est.feed_bytes(chunk) {
                emit_progress(
                    &outbound,
                    &op_id,
                    InstanceState::Building,
                    "build",
                    "",
                    percent,
                );
            }
        })
    };
    let handles = spawn_log_readers(
        &mut child,
        ring.clone(),
        format!("{module_name}:build"),
        Some(sink),
    );
    if let Some(percent) = estimator
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .mark_started()
    {
        emit_progress(
            outbound,
            op_id,
            InstanceState::Building,
            "build",
            "",
            percent,
        );
    }

    let waited = {
        let wait = tokio::time::timeout(Duration::from_secs(timeout_secs as u64), child.wait());
        tokio::pin!(wait);
        if let Some(rx) = cancel.as_mut() {
            if *rx.borrow() {
                BuildWait::Cancelled
            } else {
                tokio::select! {
                    biased;
                    _ = rx.changed() => BuildWait::Cancelled,
                    result = &mut wait => match result {
                        Ok(status) => BuildWait::Exited(status),
                        Err(_) => BuildWait::TimedOut,
                    },
                }
            }
        } else {
            match wait.await {
                Ok(status) => BuildWait::Exited(status),
                Err(_) => BuildWait::TimedOut,
            }
        }
    };

    // Explicit cancellation wins even if the child happened to exit at the same
    // time as the STOP request.
    let effectively_cancelled = is_cancelled(&cancel) || matches!(waited, BuildWait::Cancelled);
    let outcome = if effectively_cancelled {
        if let Some(pid) = pid {
            #[cfg(unix)]
            crate::process::send_kill(pid);
            #[cfg(not(unix))]
            let _ = pid;
        }
        let _ = child.start_kill();
        let _ = tokio::time::timeout(Duration::from_secs(2), child.wait()).await;
        cancelled_outcome()
    } else {
        match waited {
            BuildWait::Exited(Ok(status)) => {
                let code = status.code().unwrap_or(-1);
                if code == 0 {
                    let percent = estimator
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .finish_success();
                    emit_progress(
                        outbound,
                        op_id,
                        InstanceState::Building,
                        "build",
                        "",
                        percent,
                    );
                    BuildExecOutcome {
                        outcome: NodeOpOutcome::Succeeded,
                        reason: String::new(),
                        exit_code: 0,
                        error_code: String::new(),
                    }
                } else {
                    let tail = ring
                        .lock()
                        .map(|ring| {
                            String::from_utf8_lossy(&ring.snapshot())
                                .trim()
                                .to_string()
                        })
                        .unwrap_or_default();
                    let reason = if tail.is_empty() {
                        format!("build exited with code {code}")
                    } else {
                        truncate_tail(&tail, RESULT_REASON_MAX_CHARS)
                    };
                    BuildExecOutcome {
                        outcome: NodeOpOutcome::Failed,
                        reason,
                        exit_code: code,
                        error_code: "build_failed".to_string(),
                    }
                }
            }
            BuildWait::Exited(Err(e)) => BuildExecOutcome {
                outcome: NodeOpOutcome::Failed,
                reason: truncate_tail(&format!("wait for build: {e}"), RESULT_REASON_MAX_CHARS),
                exit_code: -1,
                error_code: "internal".to_string(),
            },
            BuildWait::TimedOut => {
                if let Some(pid) = pid {
                    #[cfg(unix)]
                    crate::process::send_kill(pid);
                    #[cfg(not(unix))]
                    let _ = pid;
                }
                let _ = child.start_kill();
                let _ = tokio::time::timeout(Duration::from_secs(2), child.wait()).await;
                BuildExecOutcome {
                    outcome: NodeOpOutcome::Failed,
                    reason: format!("build timed out after {timeout_secs}s"),
                    exit_code: -1,
                    error_code: "timeout".to_string(),
                }
            }
            BuildWait::Cancelled => cancelled_outcome(),
        }
    };
    for handle in handles {
        let _ = tokio::time::timeout(Duration::from_millis(500), handle).await;
    }
    core.unregister_build(op_id);
    if let Some(instance_id) = instance_build_id {
        core.finish_instance_build(instance_id, op_id);
    }
    outcome
}

async fn begin_instance_build_tracking(
    core: &NodeCore,
    instance_id: &str,
    module_name: &str,
    op_id: &str,
    generation: u64,
) -> Result<watch::Receiver<bool>, crate::state::FenceError> {
    {
        let mut rt = core.runtime.lock().await;
        rt.cancel_standby(instance_id);
        rt.table
            .begin_build(instance_id, module_name, generation, now_ms())?;
    }
    let (tx, rx) = watch::channel(false);
    core.register_instance_build(instance_id, op_id, tx);
    Ok(rx)
}

async fn mark_building_failed_if_current(
    core: &NodeCore,
    instance_id: &str,
    generation: u64,
    exit_code: Option<i32>,
) {
    let mut rt = core.runtime.lock().await;
    let matches = rt.table.get(instance_id).is_some_and(|rec| {
        rec.placement_generation == generation && rec.state == InstanceState::Building
    });
    if matches {
        rt.table.mark_failed(instance_id, exit_code);
    }
}

async fn mark_building_stopped_if_current(core: &NodeCore, instance_id: &str, generation: u64) {
    let mut rt = core.runtime.lock().await;
    let matches = rt.table.get(instance_id).is_some_and(|rec| {
        rec.placement_generation == generation
            && matches!(rec.state, InstanceState::Building | InstanceState::Starting)
    });
    if matches {
        rt.table.mark_stopped(instance_id, None);
    }
}

#[allow(clippy::too_many_arguments)]
fn spawn_auto_build_task(
    core: Arc<NodeCore>,
    outbound: Outbound,
    op_id: String,
    instance_id: String,
    module_name: String,
    source_name: String,
    module: DiscoveredModule,
    params: NodeStartParams,
    generation: u64,
    timeout_secs: u32,
    cancel: watch::Receiver<bool>,
    serial: Arc<tokio::sync::Mutex<()>>,
) {
    tokio::spawn(async move {
        let log_instance_id = if instance_id.is_empty() {
            module_name.clone()
        } else {
            instance_id.clone()
        };
        let cancel_check = cancel.clone();
        let build = execute_build_process(
            &core,
            &outbound,
            &op_id,
            &module,
            &module_name,
            &log_instance_id,
            serial,
            timeout_secs,
            Some(cancel),
            Some(&instance_id),
        )
        .await;

        match build.outcome {
            NodeOpOutcome::Succeeded => {
                let refreshed = resolve_module(&core.config.module_paths, &source_name)
                    .unwrap_or_else(|| module.clone());
                let launch = match build_launch_spec(
                    &core.config,
                    &core.identity.node_id,
                    &core.identity.node_boot_id,
                    &refreshed,
                    &instance_id,
                    &module_name,
                    &params,
                ) {
                    Ok(launch) => launch,
                    Err(e) => {
                        mark_building_failed_if_current(&core, &instance_id, generation, None).await;
                        emit_result(
                            &core,
                            &outbound,
                            &op_id,
                            NodeOpOutcome::Failed,
                            &e,
                            0,
                            "invalid_launch",
                        );
                        emit_state_report(&core, &outbound).await;
                        finish_op(&core, &op_id);
                        return;
                    }
                };
                if *cancel_check.borrow() {
                    mark_building_stopped_if_current(&core, &instance_id, generation).await;
                    emit_progress(
                        &outbound,
                        &op_id,
                        InstanceState::Stopped,
                        "stopped",
                        "",
                        100,
                    );
                    emit_result(
                        &core,
                        &outbound,
                        &op_id,
                        NodeOpOutcome::Cancelled,
                        "cancelled",
                        -1,
                        "cancelled",
                    );
                    emit_state_report(&core, &outbound).await;
                    finish_op(&core, &op_id);
                    return;
                }
                emit_progress(
                    &outbound,
                    &op_id,
                    InstanceState::Starting,
                    "starting",
                    "",
                    100,
                );
                match spawn_instance(
                    &core,
                    &refreshed,
                    &instance_id,
                    &module_name,
                    &launch,
                    params,
                    generation,
                )
                .await
                {
                    Ok(_pid) => {
                        emit_progress(
                            &outbound,
                            &op_id,
                            InstanceState::Running,
                            "running",
                            "",
                            100,
                        );
                        emit_result(
                            &core,
                            &outbound,
                            &op_id,
                            NodeOpOutcome::Succeeded,
                            "",
                            0,
                            "",
                        );
                    }
                    Err(StartError::Fence(_)) => {
                        emit_result(
                            &core,
                            &outbound,
                            &op_id,
                            NodeOpOutcome::Failed,
                            "stale_generation",
                            0,
                            "stale_generation",
                        );
                    }
                    Err(StartError::Config(e)) => {
                        tracing::warn!(op_id = %op_id, error = %e, "start failed writing config");
                        emit_result(
                            &core,
                            &outbound,
                            &op_id,
                            NodeOpOutcome::Failed,
                            &e,
                            0,
                            "config_write_failed",
                        );
                    }
                    Err(StartError::Spawn(e)) => {
                        tracing::warn!(op_id = %op_id, error = %e, "start failed spawning process");
                        emit_result(
                            &core,
                            &outbound,
                            &op_id,
                            NodeOpOutcome::Failed,
                            &e,
                            0,
                            "spawn_failed",
                        );
                    }
                }
                emit_state_report(&core, &outbound).await;
                finish_op(&core, &op_id);
            }
            NodeOpOutcome::Cancelled => {
                mark_building_stopped_if_current(&core, &instance_id, generation).await;
                emit_progress(
                    &outbound,
                    &op_id,
                    InstanceState::Stopped,
                    "stopped",
                    "",
                    100,
                );
                emit_result(
                    &core,
                    &outbound,
                    &op_id,
                    NodeOpOutcome::Cancelled,
                    "cancelled",
                    -1,
                    "cancelled",
                );
                emit_state_report(&core, &outbound).await;
                finish_op(&core, &op_id);
            }
            _ => {
                let exit_code = build.exit_code;
                mark_building_failed_if_current(
                    &core,
                    &instance_id,
                    generation,
                    (exit_code != 0).then_some(exit_code),
                )
                .await;
                emit_progress(
                    &outbound,
                    &op_id,
                    InstanceState::Failed,
                    "failed",
                    "",
                    100,
                );
                emit_result(
                    &core,
                    &outbound,
                    &op_id,
                    NodeOpOutcome::Failed,
                    &build.reason,
                    exit_code,
                    &build.error_code,
                );
                emit_state_report(&core, &outbound).await;
                finish_op(&core, &op_id);
            }
        }
    });
}

async fn handle_build(core: &Arc<NodeCore>, outbound: &Outbound, op: NodeOperation) {
    let op_id = op.op_id.clone();
    let instance_id = op.instance_id.trim().to_string();
    let module_name = op.module_name.trim().to_string();
    let (source_name, _is_alias) = source_name_for_op(&op, &module_name);
    if module_name.is_empty() {
        reject_op(
            core,
            outbound,
            &op_id,
            &instance_id,
            "invalid_request",
            "invalid_request",
        );
        return;
    }
    if op.params.is_some() {
        reject_op(
            core,
            outbound,
            &op_id,
            &instance_id,
            "invalid_request",
            "invalid_params",
        );
        return;
    }

    let Some(module) = resolve_module(&core.config.module_paths, &source_name) else {
        reject_op(
            core,
            outbound,
            &op_id,
            &instance_id,
            "instance_not_found",
            "module_not_found",
        );
        return;
    };

    let timeout_secs = if op.timeout_secs == 0 {
        DEFAULT_BUILD_TIMEOUT_SECS
    } else {
        op.timeout_secs
    };
    let log_instance_id = if instance_id.is_empty() {
        module_name.clone()
    } else {
        instance_id.clone()
    };
    let serial_key = if instance_id.is_empty() {
        format!("module:{module_name}")
    } else {
        format!("instance:{instance_id}")
    };
    let serial = core.build_lock(&serial_key);
    let core_task = Arc::clone(core);
    let outbound_task = outbound.clone();

    emit_ack(
        core,
        outbound,
        &op_id,
        &instance_id,
        NodeOpOutcome::Accepted,
        "",
    );
    emit_progress(outbound, &op_id, InstanceState::Building, "build", "", 0);

    tokio::spawn(async move {
        let result = execute_build_process(
            &core_task,
            &outbound_task,
            &op_id,
            &module,
            &module_name,
            &log_instance_id,
            serial,
            timeout_secs,
            None,
            None,
        )
        .await;
        emit_result(
            &core_task,
            &outbound_task,
            &op_id,
            result.outcome,
            &result.reason,
            result.exit_code,
            &result.error_code,
        );
        finish_op(&core_task, &op_id);
    });
}

async fn handle_stop(core: &Arc<NodeCore>, outbound: &Outbound, op: NodeOperation) {
    let op_id = op.op_id.clone();
    let instance_id = op.instance_id.trim().to_string();
    if instance_id.is_empty() {
        reject_op(
            core,
            outbound,
            &op_id,
            &instance_id,
            "invalid_request",
            "invalid_request",
        );
        return;
    }
    let (graceful, raw_grace) = match op.params {
        Some(OpParams::Stop(NodeStopParams {
            graceful,
            grace_secs,
        })) => (graceful, grace_secs),
        Some(_) => {
            reject_op(
                core,
                outbound,
                &op_id,
                &instance_id,
                "invalid_request",
                "invalid_params",
            );
            return;
        }
        None => (true, 2),
    };
    let grace = if raw_grace == 0 { 2 } else { raw_grace };

    {
        let rt = core.runtime.lock().await;
        if rt.table.get(&instance_id).is_none() {
            drop(rt);
            reject_op(
                core,
                outbound,
                &op_id,
                &instance_id,
                "instance_not_found",
                "instance_not_found",
            );
            return;
        }
        if rt
            .table
            .check_generation(&instance_id, op.placement_generation)
            .is_err()
        {
            drop(rt);
            reject_op(
                core,
                outbound,
                &op_id,
                &instance_id,
                "stale_generation",
                "stale_generation",
            );
            return;
        }
    }

    emit_ack(
        core,
        outbound,
        &op_id,
        &instance_id,
        NodeOpOutcome::Accepted,
        "",
    );
    emit_progress(outbound, &op_id, InstanceState::Stopping, "stopping", "", 0);

    let lifecycle = core.lifecycle_lock(&instance_id);
    let _lifecycle_guard = lifecycle.lock().await;
    match stop_instance(core, &instance_id, graceful, grace).await {
        Ok(_) => {
            emit_progress(outbound, &op_id, InstanceState::Stopped, "stopped", "", 100);
            emit_result(
                core,
                outbound,
                &op_id,
                NodeOpOutcome::Succeeded,
                "",
                0,
                "",
            );
        }
        Err(e) => {
            tracing::warn!(op_id = %op_id, error = %e, "stop failed");
            emit_result(
                core,
                outbound,
                &op_id,
                NodeOpOutcome::Failed,
                &e,
                0,
                "stop_failed",
            );
        }
    }
    emit_state_report(core, outbound).await;
    finish_op(core, &op_id);
}

async fn handle_restart(core: &Arc<NodeCore>, outbound: &Outbound, op: NodeOperation) {
    let op_id = op.op_id.clone();
    let instance_id = op.instance_id.trim().to_string();
    let op_source_name = op.source_module_name.trim().to_string();
    let op_module_name = op.module_name.trim().to_string();
    if instance_id.is_empty() {
        reject_op(
            core,
            outbound,
            &op_id,
            &instance_id,
            "invalid_request",
            "invalid_request",
        );
        return;
    }

    let mut explicit_start: Option<NodeStartParams> = None;
    let mut stop_graceful = true;
    let mut stop_grace = 2u32;
    match op.params {
        Some(OpParams::Start(p)) => explicit_start = Some(p),
        Some(OpParams::Stop(s)) => {
            stop_graceful = s.graceful;
            stop_grace = if s.grace_secs == 0 { 2 } else { s.grace_secs };
        }
        Some(_) => {
            reject_op(
                core,
                outbound,
                &op_id,
                &instance_id,
                "invalid_request",
                "invalid_params",
            );
            return;
        }
        None => {}
    }

    let (module_name, existing_last) = {
        let rt = core.runtime.lock().await;
        let Some(rec) = rt.table.get(&instance_id) else {
            drop(rt);
            reject_op(
                core,
                outbound,
                &op_id,
                &instance_id,
                "instance_not_found",
                "instance_not_found",
            );
            return;
        };
        if rt
            .table
            .check_generation(&instance_id, op.placement_generation)
            .is_err()
        {
            drop(rt);
            reject_op(
                core,
                outbound,
                &op_id,
                &instance_id,
                "stale_generation",
                "stale_generation",
            );
            return;
        }
        (
            rec.module_name.clone(),
            rt.procs
                .get(&instance_id)
                .and_then(|p| p.last_start.clone()),
        )
    };
    let mut params = explicit_start.or(existing_last).unwrap_or_default();
    if !op_source_name.is_empty() {
        params.config_json = rewrite_config_module_name(&params.config_json, &module_name);
    }
    if let Err(e) = validate_config_json(&params.config_json) {
        tracing::warn!(op_id = %op_id, error = %e, "restart rejected: bad config_json");
        reject_op(
            core,
            outbound,
            &op_id,
            &instance_id,
            "invalid_request",
            "invalid_config_json",
        );
        return;
    }
    if let Err(e) = parse_env_json(&params.env_json, "env_json") {
        tracing::warn!(op_id = %op_id, error = %e, "restart rejected: bad env_json");
        reject_op(
            core,
            outbound,
            &op_id,
            &instance_id,
            "invalid_request",
            "invalid_env_json",
        );
        return;
    }
    let source_name = if !op_source_name.is_empty() {
        op_source_name.clone()
    } else if !op_module_name.is_empty() {
        op_module_name.clone()
    } else {
        module_name.clone()
    };
    let Some(module) = resolve_module(&core.config.module_paths, &source_name) else {
        reject_op(
            core,
            outbound,
            &op_id,
            &instance_id,
            "instance_not_found",
            "module_not_found",
        );
        return;
    };
    let needs_build = module.binary_path.is_none() && has_build_recipe(&module);
    let launch = if needs_build {
        None
    } else {
        match build_launch_spec(
            &core.config,
            &core.identity.node_id,
            &core.identity.node_boot_id,
            &module,
            &instance_id,
            &module_name,
            &params,
        ) {
            Ok(launch) => Some(launch),
            Err(e) => {
                tracing::warn!(op_id = %op_id, error = %e, "restart rejected: invalid launch");
                reject_op(
                    core,
                    outbound,
                    &op_id,
                    &instance_id,
                    "invalid_request",
                    "invalid_launch",
                );
                return;
            }
        }
    };

    emit_ack(
        core,
        outbound,
        &op_id,
        &instance_id,
        NodeOpOutcome::Accepted,
        "",
    );
    emit_progress(outbound, &op_id, InstanceState::Stopping, "stopping", "", 0);
    let lifecycle = core.lifecycle_lock(&instance_id);
    let _lifecycle_guard = lifecycle.lock().await;
    if let Err(e) = stop_instance(core, &instance_id, stop_graceful, stop_grace).await {
        tracing::warn!(op_id = %op_id, error = %e, "restart stop phase failed");
        emit_result(
            core,
            outbound,
            &op_id,
            NodeOpOutcome::Failed,
            &e,
            0,
            "stop_failed",
        );
        emit_state_report(core, outbound).await;
        finish_op(core, &op_id);
        return;
    }
    {
        let mut rt = core.runtime.lock().await;
        rt.table.increment_restart_count(&instance_id);
    }

    if needs_build {
        let cancel = match begin_instance_build_tracking(
            core,
            &instance_id,
            &module_name,
            &op_id,
            op.placement_generation,
        )
        .await
        {
            Ok(cancel) => cancel,
            Err(_) => {
                emit_result(
                    core,
                    outbound,
                    &op_id,
                    NodeOpOutcome::Failed,
                    "stale_generation",
                    0,
                    "stale_generation",
                );
                emit_state_report(core, outbound).await;
                finish_op(core, &op_id);
                return;
            }
        };
        emit_progress(outbound, &op_id, InstanceState::Building, "build", "", 0);
        let timeout_secs = if op.timeout_secs == 0 {
            DEFAULT_BUILD_TIMEOUT_SECS
        } else {
            op.timeout_secs.max(DEFAULT_BUILD_TIMEOUT_SECS)
        };
        let serial_key = format!("instance:{instance_id}");
        let serial = core.build_lock(&serial_key);
        spawn_auto_build_task(
            Arc::clone(core),
            outbound.clone(),
            op_id.clone(),
            instance_id.clone(),
            module_name.clone(),
            source_name.clone(),
            module.clone(),
            params,
            op.placement_generation,
            timeout_secs,
            cancel,
            serial,
        );
        emit_state_report(core, outbound).await;
        return;
    }

    emit_progress(outbound, &op_id, InstanceState::Starting, "starting", "", 50);

    match spawn_instance(
        core,
        &module,
        &instance_id,
        &module_name,
        launch.as_ref().expect("launch resolved when no build needed"),
        params,
        op.placement_generation,
    )
    .await
    {
        Ok(_pid) => {
            emit_progress(outbound, &op_id, InstanceState::Running, "running", "", 100);
            emit_result(
                core,
                outbound,
                &op_id,
                NodeOpOutcome::Succeeded,
                "",
                0,
                "",
            );
        }
        Err(StartError::Fence(_)) => {
            emit_result(
                core,
                outbound,
                &op_id,
                NodeOpOutcome::Failed,
                "stale_generation",
                0,
                "stale_generation",
            );
        }
        Err(StartError::Config(e)) => {
            tracing::warn!(op_id = %op_id, error = %e, "restart failed writing config");
            emit_result(
                core,
                outbound,
                &op_id,
                NodeOpOutcome::Failed,
                &e,
                0,
                "config_write_failed",
            );
        }
        Err(StartError::Spawn(e)) => {
            tracing::warn!(op_id = %op_id, error = %e, "restart failed spawning process");
            emit_result(
                core,
                outbound,
                &op_id,
                NodeOpOutcome::Failed,
                &e,
                0,
                "spawn_failed",
            );
        }
    }
    emit_state_report(core, outbound).await;
    finish_op(core, &op_id);
}

async fn handle_apply_config(core: &Arc<NodeCore>, outbound: &Outbound, op: NodeOperation) {
    let op_id = op.op_id.clone();
    let instance_id = op.instance_id.trim().to_string();
    if instance_id.is_empty() {
        reject_op(
            core,
            outbound,
            &op_id,
            &instance_id,
            "invalid_request",
            "invalid_request",
        );
        return;
    }

    let module_name = {
        let rt = core.runtime.lock().await;
        let Some(rec) = rt.table.get(&instance_id) else {
            drop(rt);
            reject_op(
                core,
                outbound,
                &op_id,
                &instance_id,
                "instance_not_found",
                "instance_not_found",
            );
            return;
        };
        if rt
            .table
            .check_generation(&instance_id, op.placement_generation)
            .is_err()
        {
            drop(rt);
            reject_op(
                core,
                outbound,
                &op_id,
                &instance_id,
                "stale_generation",
                "stale_generation",
            );
            return;
        }
        rec.module_name.clone()
    };

    let params: NodeApplyConfigParams = match op.params {
        Some(OpParams::ApplyConfig(params)) => params,
        Some(_) | None => {
            reject_op(
                core,
                outbound,
                &op_id,
                &instance_id,
                "invalid_request",
                "invalid_params",
            );
            return;
        }
    };
    if let Err(e) = validate_config_json(&params.config_json) {
        tracing::warn!(op_id = %op_id, error = %e, "apply_config rejected: bad config_json");
        reject_op(
            core,
            outbound,
            &op_id,
            &instance_id,
            "invalid_request",
            "invalid_config_json",
        );
        return;
    }
    if let Err(e) = parse_env_json(&params.env_json, "env_json") {
        tracing::warn!(op_id = %op_id, error = %e, "apply_config rejected: bad env_json");
        reject_op(
            core,
            outbound,
            &op_id,
            &instance_id,
            "invalid_request",
            "invalid_env_json",
        );
        return;
    }

    emit_ack(
        core,
        outbound,
        &op_id,
        &instance_id,
        NodeOpOutcome::Accepted,
        "",
    );
    match materialize_config(&core.config.data_dir, &module_name, &params.config_json) {
        Ok(_) => {
            if !params.env_json.is_empty() {
                core.update_last_start_env(&instance_id, params.env_json.clone())
                    .await;
            }
            emit_result(
                core,
                outbound,
                &op_id,
                NodeOpOutcome::Succeeded,
                "",
                0,
                "",
            );
        }
        Err(e) => {
            tracing::warn!(op_id = %op_id, error = %e, "apply_config failed");
            emit_result(
                core,
                outbound,
                &op_id,
                NodeOpOutcome::Failed,
                &e,
                0,
                "config_write_failed",
            );
        }
    }
    finish_op(core, &op_id);
}

async fn handle_standby(core: &Arc<NodeCore>, outbound: &Outbound, op: NodeOperation) {
    let op_id = op.op_id.clone();
    let instance_id = op.instance_id.trim().to_string();
    if instance_id.is_empty() {
        reject_op(
            core,
            outbound,
            &op_id,
            &instance_id,
            "invalid_request",
            "invalid_request",
        );
        return;
    }
    let request: NodeStandbyRequest = match op.params {
        Some(OpParams::StandbyRequest(req)) => req,
        Some(_) | None => {
            reject_op(
                core,
                outbound,
                &op_id,
                &instance_id,
                "invalid_request",
                "invalid_params",
            );
            return;
        }
    };

    let (decision, standby_token) = {
        let mut rt = core.runtime.lock().await;
        // Another STANDBY_REQUEST supersedes any timer already pending.
        rt.cancel_standby(&instance_id);
        let decision = if rt.table.get(&instance_id).is_none() {
            Some(Err("instance_not_found"))
        } else if rt
            .table
            .check_generation(&instance_id, op.placement_generation)
            .is_err()
        {
            Some(Err("stale_generation"))
        } else {
            let allow = rt
                .procs
                .get(&instance_id)
                .and_then(|p| p.last_start.as_ref())
                .map(|s| s.allow_standby)
                .unwrap_or(false);
            Some(Ok(rt.table.standby_decision(
                &instance_id,
                request.idle_secs,
                allow,
            )))
        };
        let token = if matches!(decision, Some(Ok(StandbyOutcome::Accepted(_)))) {
            Some(rt.arm_standby(&instance_id))
        } else {
            None
        };
        (decision, token)
    };

    match decision {
        Some(Err("stale_generation")) => reject_op(
            core,
            outbound,
            &op_id,
            &instance_id,
            "stale_generation",
            "stale_generation",
        ),
        Some(Err(reason)) => standby_reply(core, outbound, &op_id, &instance_id, false, reason, 0),
        Some(Ok(StandbyOutcome::Rejected(reason))) => {
            standby_reply(core, outbound, &op_id, &instance_id, false, reason, 0)
        }
        Some(Ok(StandbyOutcome::Accepted(granted))) => {
            standby_reply(core, outbound, &op_id, &instance_id, true, "", granted);
            if let Some(token) = standby_token {
                spawn_standby_timer(
                    Arc::clone(core),
                    outbound.clone(),
                    instance_id.clone(),
                    op_id.clone(),
                    token,
                    granted,
                );
            }
        }
        None => standby_reply(
            core,
            outbound,
            &op_id,
            &instance_id,
            false,
            "instance_not_found",
            0,
        ),
    }
}

fn spawn_standby_timer(
    core: Arc<NodeCore>,
    outbound: Outbound,
    instance_id: String,
    op_id: String,
    token: u64,
    idle_secs: u32,
) {
    tokio::spawn(async move {
        if idle_secs > 0 {
            tokio::time::sleep(Duration::from_secs(idle_secs as u64)).await;
        }
        let lifecycle = core.lifecycle_lock(&instance_id);
        let _guard = lifecycle.lock().await;
        let still_current = {
            let rt = core.runtime.lock().await;
            rt.standby_token(&instance_id) == Some(token)
                && rt
                    .table
                    .get(&instance_id)
                    .map(|rec| rec.state == InstanceState::Running)
                    .unwrap_or(false)
        };
        if !still_current {
            return;
        }
        tracing::info!(
            instance = %instance_id,
            op_id = %op_id,
            idle_secs,
            "standby idle window elapsed; stopping instance"
        );
        emit_progress(
            &outbound,
            &op_id,
            InstanceState::Standby,
            "standby",
            "process stopping for standby",
            0,
        );
        match stop_instance(&core, &instance_id, true, 2).await {
            Ok(outcome) => {
                let exit_code = match outcome {
                    StopOutcome::Stopped { exit_code }
                    | StopOutcome::AlreadyStopped { exit_code } => exit_code,
                };
                let finalized = {
                    let mut rt = core.runtime.lock().await;
                    if rt.standby_token(&instance_id) == Some(token) {
                        rt.cancel_standby(&instance_id);
                        rt.table.mark_standby(&instance_id, exit_code);
                        true
                    } else {
                        false
                    }
                };
                if finalized {
                    tracing::info!(
                        instance = %instance_id,
                        op_id = %op_id,
                        exit_code = ?exit_code,
                        "instance entered standby"
                    );
                    emit_progress(
                        &outbound,
                        &op_id,
                        InstanceState::Standby,
                        "standby",
                        "process stopped",
                        100,
                    );
                    emit_state_report(&core, &outbound).await;
                }
            }
            Err(e) => {
                tracing::warn!(
                    instance = %instance_id,
                    op_id = %op_id,
                    error = %e,
                    "standby stop failed"
                );
            }
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::Config;
    use cockatiel_proto::proto::NodeListenParams;
    use crate::identity::{EpochStore, Identity};
    use crate::runtime::ProcHandle;
    use std::fs;
    use std::path::{Path, PathBuf};
    use std::sync::Mutex;
    use uuid::Uuid;

    fn temp_dir(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("cockatiel-node-{tag}-{}", Uuid::now_v7()));
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn test_core(dir: &Path) -> Arc<NodeCore> {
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
        Arc::new(NodeCore::new(config, identity, epoch))
    }

    struct Harness {
        core: Arc<NodeCore>,
        outbound: Outbound,
        rx: mpsc::UnboundedReceiver<OutMsg>,
    }

    fn harness(dir: &Path) -> Harness {
        let core = test_core(dir);
        let (tx, rx) = mpsc::unbounded_channel();
        let outbound = Outbound::new(tx, core.identity.node_id.clone(), core.current_epoch.clone());
        core.set_outbound(outbound.clone());
        Harness {
            core,
            outbound,
            rx,
        }
    }

    impl Harness {
        fn drain(&mut self) -> Vec<NodeEnvelope> {
            let mut envelopes = Vec::new();
            while let Ok(msg) = self.rx.try_recv() {
                if let OutMsg::Envelope(env) = msg {
                    envelopes.push(*env);
                }
            }
            envelopes
        }

        async fn wait_for_state(
            &mut self,
            instance_id: &str,
            expected: InstanceState,
        ) -> Vec<NodeEnvelope> {
            let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
            let mut envelopes = Vec::new();
            loop {
                while let Ok(msg) = self.rx.try_recv() {
                    if let OutMsg::Envelope(env) = msg {
                        envelopes.push(*env);
                    }
                }
                let state = {
                    let rt = self.core.runtime.lock().await;
                    rt.table.get(instance_id).map(|r| r.state)
                };
                if state == Some(expected) {
                    return envelopes;
                }
                if tokio::time::Instant::now() >= deadline {
                    panic!(
                        "timed out waiting for instance '{instance_id}' to reach {expected:?}, got {state:?}"
                    );
                }
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        }

        async fn wait_for_result(
            &mut self,
            op_id: &str,
        ) -> (Vec<NodeEnvelope>, NodeOperationResult) {
            let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
            let mut envelopes = Vec::new();
            loop {
                while let Ok(msg) = self.rx.try_recv() {
                    if let OutMsg::Envelope(env) = msg {
                        envelopes.push(*env);
                    }
                }
                if let Some(result) = envelopes.iter().find_map(|env| match &env.payload {
                    Some(NodePayload::OperationResult(result)) if result.op_id == op_id => {
                        Some(result.clone())
                    }
                    _ => None,
                }) {
                    return (envelopes, result);
                }
                if tokio::time::Instant::now() >= deadline {
                    panic!("timed out waiting for result of op '{op_id}'");
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        }
    }

    fn write_build_module(root: &Path, name: &str, command: &str, flags: &[&str]) {
        let dir = root.join("mods").join(name);
        fs::create_dir_all(&dir).unwrap();
        let manifest = serde_json::json!({
            "name": name,
            "version": "0.1.0",
            "launch_command": "sh",
            "command_flags": ["-c", "sleep 30"],
            "build_command": command,
            "build_flags": flags
        });
        fs::write(
            dir.join("cockatiel_module_info.json"),
            serde_json::to_string(&manifest).unwrap(),
        )
        .unwrap();
    }

    fn write_fake_module(root: &Path, name: &str, script: &str) {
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
    }

    fn op(op_id: &str, kind: NodeOpKind, instance_id: &str, module_name: &str, generation: u64) -> NodeOperation {
        NodeOperation {
            op_id: op_id.into(),
            kind: kind as i32,
            instance_id: instance_id.into(),
            module_name: module_name.into(),
            node_id: "node-1".into(),
            engine_epoch: 1,
            placement_generation: generation,
            timeout_secs: 0,
            source_module_name: String::new(),
            params: None,
        }
    }

    fn outcomes(envelopes: &[NodeEnvelope]) -> Vec<NodeOpOutcome> {
        envelopes
            .iter()
            .filter_map(|env| match &env.payload {
                Some(NodePayload::OperationAck(ack)) => {
                    Some(NodeOpOutcome::try_from(ack.outcome).unwrap())
                }
                Some(NodePayload::OperationResult(res)) => {
                    Some(NodeOpOutcome::try_from(res.outcome).unwrap())
                }
                _ => None,
            })
            .collect()
    }

    fn binary_route() -> serde_json::Value {
        let mut arch = serde_json::Map::new();
        arch.insert(
            std::env::consts::ARCH.to_string(),
            serde_json::json!("target/release/m"),
        );
        let mut map = serde_json::Map::new();
        map.insert(
            std::env::consts::OS.to_string(),
            serde_json::Value::Object(arch),
        );
        serde_json::Value::Object(map)
    }

    fn write_binary_module(root: &Path, name: &str, build_script: &str) {
        let dir = root.join("mods").join(name);
        fs::create_dir_all(&dir).unwrap();
        fs::write(dir.join("build.sh"), build_script).unwrap();
        let manifest = serde_json::json!({
            "name": name,
            "version": "0.1.0",
            "binary": binary_route(),
            "build_command": "sh",
            "build_flags": ["build.sh"],
            "launch_command": "sh",
            "command_flags": ["-c", "sleep 30"]
        });
        fs::write(
            dir.join("cockatiel_module_info.json"),
            serde_json::to_string(&manifest).unwrap(),
        )
        .unwrap();
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn start_auto_builds_missing_binary_streams_progress_and_runs_binary() {
        let dir = temp_dir("proto-start-build");
        let mut h = harness(&dir);
        h.core.set_epoch(1);
        write_binary_module(
            &dir,
            "autobuild",
            "#!/bin/sh\necho compiling-out\necho compiling-err >&2\nmkdir -p target/release\nprintf '#!/bin/sh\\nexec sleep 30\\n' > target/release/m\nchmod +x target/release/m\n",
        );

        let mut start = op("op-start-build", NodeOpKind::Start, "inst-b", "autobuild", 1);
        start.params = Some(OpParams::Start(NodeStartParams {
            config_json: br#"{"hello":"build"}"#.to_vec(),
            ..Default::default()
        }));
        process_operation(&h.core, &h.outbound, start).await;
        let (envs, result) = h.wait_for_result("op-start-build").await;
        assert_eq!(result.outcome, NodeOpOutcome::Succeeded as i32, "{}", result.reason);
        assert!(envs.iter().any(|env| matches!(
            &env.payload,
            Some(NodePayload::OperationProgress(p))
                if p.state == InstanceState::Building.to_proto()
                    && p.stage == "build"
                    && p.percent <= 100
        )));
        assert!(envs.iter().any(|env| matches!(
            &env.payload,
            Some(NodePayload::LogChunk(chunk))
                if String::from_utf8_lossy(&chunk.data).contains("compiling")
        )));
        assert!(envs.iter().any(|env| matches!(
            &env.payload,
            Some(NodePayload::OperationProgress(p))
                if p.state == InstanceState::Running.to_proto() && p.percent == 100
        )));
        assert!(dir.join("mods/autobuild/target/release/m").is_file());
        assert_eq!(
            fs::read_to_string(dir.join("data/modules/autobuild/config.json")).unwrap(),
            r#"{"hello":"build"}"#
        );
        {
            let rt = h.core.runtime.lock().await;
            let rec = rt.table.get("inst-b").unwrap();
            assert_eq!(rec.state, InstanceState::Running);
            assert!(rec.pid.is_some());
        }
        let _ = crate::runtime::stop_instance(&h.core, "inst-b", false, 0).await;
        let _ = fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn start_auto_build_failure_marks_failed_and_returns_build_failed_tail() {
        let dir = temp_dir("proto-start-build-fail");
        let mut h = harness(&dir);
        h.core.set_epoch(1);
        write_binary_module(
            &dir,
            "failbuild",
            "#!/bin/sh\necho boom-tail >&2\nexit 7\n",
        );
        let start = op("op-start-fail", NodeOpKind::Start, "inst-f", "failbuild", 1);
        process_operation(&h.core, &h.outbound, start).await;
        let (_envs, result) = h.wait_for_result("op-start-fail").await;
        assert_eq!(result.outcome, NodeOpOutcome::Failed as i32);
        assert_eq!(result.error_code, "build_failed");
        assert_eq!(result.exit_code, 7);
        assert!(result.reason.contains("boom-tail"), "{}", result.reason);
        {
            let rt = h.core.runtime.lock().await;
            assert_eq!(rt.table.get("inst-f").unwrap().state, InstanceState::Failed);
        }
        let _ = fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn stop_during_auto_build_cancels_build_and_later_start_works() {
        let dir = temp_dir("proto-start-build-stop");
        let mut h = harness(&dir);
        h.core.set_epoch(1);
        write_binary_module(
            &dir,
            "slowbuild",
            "#!/bin/sh\nif [ ! -f second_run ]; then\n  touch build_started\n  sleep 5\nelse\n  mkdir -p target/release\n  printf '#!/bin/sh\\nexec sleep 30\\n' > target/release/m\n  chmod +x target/release/m\nfi\n",
        );
        let start = op("op-start-slow", NodeOpKind::Start, "inst-s", "slowbuild", 1);
        process_operation(&h.core, &h.outbound, start).await;
        for _ in 0..100 {
            if dir.join("mods/slowbuild/build_started").is_file() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert!(dir.join("mods/slowbuild/build_started").is_file());
        {
            let rt = h.core.runtime.lock().await;
            assert_eq!(rt.table.get("inst-s").unwrap().state, InstanceState::Building);
        }

        let stop = op("op-stop-build", NodeOpKind::Stop, "inst-s", "slowbuild", 1);
        process_operation(&h.core, &h.outbound, stop).await;
        let (_stop_envs, stop_result) = h.wait_for_result("op-stop-build").await;
        assert_eq!(stop_result.outcome, NodeOpOutcome::Succeeded as i32);
        {
            let rt = h.core.runtime.lock().await;
            assert_eq!(rt.table.get("inst-s").unwrap().state, InstanceState::Stopped);
        }
        // The START op reports cancellation, and the killed build must not
        // continue to completion.
        let (_envs, start_result) = h.wait_for_result("op-start-slow").await;
        assert_eq!(start_result.outcome, NodeOpOutcome::Cancelled as i32);
        assert!(!dir.join("mods/slowbuild/target/release/m").exists());

        // A later START runs a fresh build and launches.
        fs::write(dir.join("mods/slowbuild/second_run"), b"1").unwrap();
        let start2 = op("op-start-slow-2", NodeOpKind::Start, "inst-s", "slowbuild", 2);
        process_operation(&h.core, &h.outbound, start2).await;
        let (_envs, result2) = h.wait_for_result("op-start-slow-2").await;
        assert_eq!(result2.outcome, NodeOpOutcome::Succeeded as i32, "{}", result2.reason);
        {
            let rt = h.core.runtime.lock().await;
            assert_eq!(rt.table.get("inst-s").unwrap().state, InstanceState::Running);
        }
        let _ = crate::runtime::stop_instance(&h.core, "inst-s", false, 0).await;
        let _ = fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn start_uses_existing_prebuilt_binary_without_building() {
        let dir = temp_dir("proto-start-prebuilt");
        let mut h = harness(&dir);
        h.core.set_epoch(1);
        write_binary_module(
            &dir,
            "prebuilt",
            "#!/bin/sh\ntouch build_ran\nexit 1\n",
        );
        let bin_dir = dir.join("mods/prebuilt/target/release");
        fs::create_dir_all(&bin_dir).unwrap();
        let bin = bin_dir.join("m");
        fs::write(&bin, b"#!/bin/sh\nexec sleep 30\n").unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mut perms = fs::metadata(&bin).unwrap().permissions();
            perms.set_mode(0o755);
            fs::set_permissions(&bin, perms).unwrap();
        }
        let start = op("op-start-prebuilt", NodeOpKind::Start, "inst-p", "prebuilt", 1);
        process_operation(&h.core, &h.outbound, start).await;
        let (_envs, result) = h.wait_for_result("op-start-prebuilt").await;
        assert_eq!(result.outcome, NodeOpOutcome::Succeeded as i32);
        assert!(!dir.join("mods/prebuilt/build_ran").exists());
        {
            let rt = h.core.runtime.lock().await;
            assert_eq!(rt.table.get("inst-p").unwrap().state, InstanceState::Running);
        }
        let _ = crate::runtime::stop_instance(&h.core, "inst-p", false, 0).await;
        let _ = fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn build_runs_manifest_command_streams_logs_and_duplicates_replay() {
        let dir = temp_dir("proto-build-ok");
        let mut h = harness(&dir);
        h.core.set_epoch(1);
        write_build_module(
            &dir,
            "builder",
            "sh",
            &["-c", "echo built > built.txt; echo build-log-line"],
        );

        let build = op("op-build", NodeOpKind::Build, "inst", "builder", 1);
        assert_eq!(
            process_operation(&h.core, &h.outbound, build.clone()).await,
            OpAction::Continue
        );
        let (envs, result) = h.wait_for_result("op-build").await;
        assert_eq!(result.outcome, NodeOpOutcome::Succeeded as i32);
        assert_eq!(result.exit_code, 0);
        assert_eq!(
            fs::read_to_string(dir.join("mods/builder/built.txt"))
                .unwrap()
                .trim(),
            "built"
        );
        assert!(envs.iter().any(|env| matches!(
            &env.payload,
            Some(NodePayload::OperationAck(ack)) if ack.outcome == NodeOpOutcome::Accepted as i32
        )));
        assert!(envs.iter().any(|env| matches!(
            &env.payload,
            Some(NodePayload::OperationProgress(progress))
                if progress.state == InstanceState::Building.to_proto()
                    && progress.stage == "build"
        )));
        assert!(envs.iter().any(|env| matches!(
            &env.payload,
            Some(NodePayload::LogChunk(chunk))
                if String::from_utf8_lossy(&chunk.data).contains("build-log-line")
        )));
        {
            let rt = h.core.runtime.lock().await;
            assert!(rt.table.get("inst").is_none());
        }

        // Duplicate op_id replays cached ack+result without re-running.
        process_operation(&h.core, &h.outbound, build).await;
        let second = h.drain();
        assert_eq!(second.len(), 2);
        assert!(second.iter().any(|env| matches!(
            &env.payload,
            Some(NodePayload::OperationAck(ack)) if ack.outcome == NodeOpOutcome::Accepted as i32
        )));
        assert!(second.iter().any(|env| matches!(
            &env.payload,
            Some(NodePayload::OperationResult(res))
                if res.outcome == NodeOpOutcome::Succeeded as i32
        )));
        assert!(!second
            .iter()
            .any(|env| matches!(&env.payload, Some(NodePayload::LogChunk(_)))));
        assert_eq!(h.core.journal.lock().unwrap().len(), 1);

        let _ = fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn build_failure_returns_exit_code_and_output_tail() {
        let dir = temp_dir("proto-build-fail");
        let mut h = harness(&dir);
        h.core.set_epoch(1);
        write_build_module(
            &dir,
            "builder",
            "sh",
            &["-c", "echo fail-log >&2; exit 3"],
        );

        let build = op("op-build-fail", NodeOpKind::Build, "inst", "builder", 1);
        process_operation(&h.core, &h.outbound, build).await;
        let (envs, result) = h.wait_for_result("op-build-fail").await;
        assert_eq!(result.outcome, NodeOpOutcome::Failed as i32);
        assert_eq!(result.exit_code, 3);
        assert_eq!(result.error_code, "build_failed");
        assert!(result.reason.contains("fail-log"), "reason was '{}'", result.reason);
        assert!(envs.iter().any(|env| matches!(
            &env.payload,
            Some(NodePayload::LogChunk(chunk))
                if String::from_utf8_lossy(&chunk.data).contains("fail-log")
        )));

        let _ = fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn build_missing_module_is_rejected() {
        let dir = temp_dir("proto-build-missing");
        let mut h = harness(&dir);
        h.core.set_epoch(1);

        let build = op("op-build-missing", NodeOpKind::Build, "inst", "nope", 1);
        process_operation(&h.core, &h.outbound, build).await;
        let envs = h.drain();
        assert!(envs.iter().any(|env| matches!(
            &env.payload,
            Some(NodePayload::OperationAck(ack)) if ack.reason == "instance_not_found"
        )));
        assert!(envs.iter().any(|env| matches!(
            &env.payload,
            Some(NodePayload::OperationResult(res))
                if res.outcome == NodeOpOutcome::Rejected as i32
                    && res.error_code == "module_not_found"
        )));

        let _ = fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn generation_fence_rejects_stale_ops() {
        let dir = temp_dir("proto-fence");
        let mut h = harness(&dir);
        h.core.set_epoch(1);
        {
            let mut rt = h.core.runtime.lock().await;
            rt.table.begin_start("inst", "m", 5, 1).unwrap();
            rt.table.mark_running("inst", 1234, 1);
        }
        let stop = op("op-stop", NodeOpKind::Stop, "inst", "m", 4);
        process_operation(&h.core, &h.outbound, stop).await;
        let envs = h.drain();
        let ack_reason = envs.iter().find_map(|e| match &e.payload {
            Some(NodePayload::OperationAck(a)) => Some(a.reason.clone()),
            _ => None,
        });
        assert_eq!(ack_reason.as_deref(), Some("stale_generation"));
        assert_eq!(outcomes(&envs), vec![NodeOpOutcome::Rejected, NodeOpOutcome::Rejected]);

        // Unknown op kind is rejected as invalid_request.
        let bad = op("op-bad", NodeOpKind::Unspecified, "", "", 0);
        process_operation(&h.core, &h.outbound, bad).await;
        let envs = h.drain();
        assert!(envs.iter().any(|e| matches!(
            &e.payload,
            Some(NodePayload::OperationAck(a)) if a.reason == "invalid_request"
        )));
        let _ = fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn standby_accept_and_policy_reject() {
        let dir = temp_dir("proto-standby");
        let mut h = harness(&dir);
        h.core.set_epoch(1);
        {
            let mut rt = h.core.runtime.lock().await;
            rt.table.begin_start("inst", "m", 1, 1).unwrap();
            rt.table.mark_running("inst", 1, 1);
            rt.procs.insert(
                "inst".into(),
                ProcHandle {
                    child: None,
                    log: Arc::new(Mutex::new(crate::process::LogRing::default())),
                    last_start: Some(NodeStartParams {
                        allow_standby: true,
                        ..Default::default()
                    }),
                    module_dir: PathBuf::from("/tmp/m"),
                    data_dir: PathBuf::from("/tmp/d"),
                },
            );
        }
        let mut req = op("op-sb", NodeOpKind::StandbyRequest, "inst", "m", 1);
        req.params = Some(OpParams::StandbyRequest(NodeStandbyRequest {
            idle_secs: 42,
            queue_cap: 10,
            start_timeout_secs: 5,
        }));
        process_operation(&h.core, &h.outbound, req).await;
        let envs = h.drain();
        let decision = envs
            .iter()
            .find_map(|e| match &e.payload {
                Some(NodePayload::StandbyDecision(d)) => Some(d.clone()),
                _ => None,
            })
            .expect("standby decision");
        assert!(decision.accepted);
        assert_eq!(decision.granted_idle_secs, 42);
        assert!(envs.iter().any(|e| matches!(
            &e.payload,
            Some(NodePayload::OperationAck(a)) if a.outcome == NodeOpOutcome::Accepted as i32
        )));

        // Flip policy to allow_standby = false -> reason "policy".
        {
            let mut rt = h.core.runtime.lock().await;
            rt.procs.get_mut("inst").unwrap().last_start =
                Some(NodeStartParams::default());
        }
        let mut req2 = op("op-sb2", NodeOpKind::StandbyRequest, "inst", "m", 1);
        req2.params = Some(OpParams::StandbyRequest(NodeStandbyRequest {
            idle_secs: 10,
            ..Default::default()
        }));
        process_operation(&h.core, &h.outbound, req2).await;
        let envs = h.drain();
        let decision = envs
            .iter()
            .find_map(|e| match &e.payload {
                Some(NodePayload::StandbyDecision(d)) => Some(d.clone()),
                _ => None,
            })
            .unwrap();
        assert!(!decision.accepted);
        assert_eq!(decision.reason, "policy");

        // Missing instance -> rejected instance_not_found.
        let mut req3 = op("op-sb3", NodeOpKind::StandbyRequest, "missing", "m", 1);
        req3.params = Some(OpParams::StandbyRequest(NodeStandbyRequest {
            idle_secs: 10,
            ..Default::default()
        }));
        process_operation(&h.core, &h.outbound, req3).await;
        let envs = h.drain();
        let decision = envs
            .iter()
            .find_map(|e| match &e.payload {
                Some(NodePayload::StandbyDecision(d)) => Some(d.clone()),
                _ => None,
            })
            .unwrap();
        assert!(!decision.accepted);
        assert_eq!(decision.reason, "instance_not_found");

        let _ = fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn start_missing_module_rejected_and_epoch_fencing() {
        let dir = temp_dir("proto-start-missing");
        let mut h = harness(&dir);
        h.core.set_epoch(3);
        let mut start = op("op-start", NodeOpKind::Start, "inst", "nope", 1);
        start.engine_epoch = 3;
        process_operation(&h.core, &h.outbound, start).await;
        let envs = h.drain();
        assert!(envs.iter().any(|e| matches!(
            &e.payload,
            Some(NodePayload::OperationAck(a)) if a.reason == "instance_not_found"
        )));

        // Stale op epoch rejected.
        let mut stale = op("op-stale-epoch", NodeOpKind::Start, "inst", "nope", 1);
        stale.engine_epoch = 2;
        process_operation(&h.core, &h.outbound, stale).await;
        let envs = h.drain();
        assert!(envs.iter().any(|e| matches!(
            &e.payload,
            Some(NodePayload::OperationAck(a)) if a.reason == "stale_epoch"
        )));

        let _ = fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn start_stop_apply_config_and_restart_via_operations() {
        let dir = temp_dir("proto-ops");
        let mut h = harness(&dir);
        h.core.set_epoch(1);
        write_fake_module(&dir, "fake", "echo started; sleep 30");

        let mut start = op("op-start", NodeOpKind::Start, "inst-1", "fake", 1);
        start.params = Some(OpParams::Start(NodeStartParams {
            config_json: br#"{"hello":"world"}"#.to_vec(),
            env_json: br#"{"EXTRA":"yes"}"#.to_vec(),
            allow_standby: true,
            ..Default::default()
        }));
        process_operation(&h.core, &h.outbound, start.clone()).await;
        let envs = h.drain();
        let payloads: Vec<&NodePayload> = envs.iter().filter_map(|e| e.payload.as_ref()).collect();
        assert!(payloads.iter().any(|p| matches!(p, NodePayload::OperationAck(a) if a.outcome == NodeOpOutcome::Accepted as i32)));
        assert!(payloads.iter().any(|p| matches!(p, NodePayload::OperationProgress(p) if p.state == InstanceState::Starting.to_proto())));
        assert!(payloads.iter().any(|p| matches!(p, NodePayload::OperationProgress(p) if p.state == InstanceState::Running.to_proto())));
        assert!(payloads.iter().any(|p| matches!(p, NodePayload::OperationResult(r) if r.outcome == NodeOpOutcome::Succeeded as i32)));
        assert_eq!(
            fs::read_to_string(dir.join("data/modules/fake/config.json")).unwrap(),
            r#"{"hello":"world"}"#
        );
        let pid1 = {
            let rt = h.core.runtime.lock().await;
            rt.table.get("inst-1").unwrap().pid.unwrap()
        };

        // Duplicate START op_id replays cache; no respawn, pid unchanged.
        process_operation(&h.core, &h.outbound, start).await;
        let dup = h.drain();
        assert!(dup.iter().all(|e| matches!(
            e.payload,
            Some(NodePayload::OperationAck(_)) | Some(NodePayload::OperationResult(_))
        )));
        let pid_after_dup = {
            let rt = h.core.runtime.lock().await;
            rt.table.get("inst-1").unwrap().pid.unwrap()
        };
        assert_eq!(pid1, pid_after_dup);

        // APPLY_CONFIG writes config.json atomically.
        let mut apply = op("op-apply", NodeOpKind::ApplyConfig, "inst-1", "fake", 1);
        apply.params = Some(OpParams::ApplyConfig(NodeApplyConfigParams {
            config_revision: "r2".into(),
            config_json: br#"{"hello":"again"}"#.to_vec(),
            env_json: Vec::new(),
        }));
        process_operation(&h.core, &h.outbound, apply).await;
        let envs = h.drain();
        assert!(envs.iter().any(|e| matches!(
            &e.payload,
            Some(NodePayload::OperationResult(r)) if r.outcome == NodeOpOutcome::Succeeded as i32
        )));
        assert_eq!(
            fs::read_to_string(dir.join("data/modules/fake/config.json")).unwrap(),
            r#"{"hello":"again"}"#
        );

        // RESTART reuses last start params (no explicit start) and bumps count.
        let restart = op("op-restart", NodeOpKind::Restart, "inst-1", "fake", 1);
        process_operation(&h.core, &h.outbound, restart).await;
        let envs = h.drain();
        assert!(envs.iter().any(|e| matches!(
            &e.payload,
            Some(NodePayload::OperationResult(r)) if r.outcome == NodeOpOutcome::Succeeded as i32
        )));
        {
            let rt = h.core.runtime.lock().await;
            let rec = rt.table.get("inst-1").unwrap();
            assert_eq!(rec.state, InstanceState::Running);
            assert_eq!(rec.restart_count, 1);
            assert_ne!(rec.pid, Some(pid1));
        }

        // STOP with graceful stop params.
        let mut stop = op("op-stop", NodeOpKind::Stop, "inst-1", "fake", 1);
        stop.params = Some(OpParams::Stop(NodeStopParams {
            graceful: true,
            grace_secs: 1,
        }));
        process_operation(&h.core, &h.outbound, stop).await;
        let envs = h.drain();
        assert!(envs.iter().any(|e| matches!(
            &e.payload,
            Some(NodePayload::OperationResult(r)) if r.outcome == NodeOpOutcome::Succeeded as i32
        )));
        {
            let rt = h.core.runtime.lock().await;
            assert_eq!(rt.table.get("inst-1").unwrap().state, InstanceState::Stopped);
            assert_eq!(rt.table.get("inst-1").unwrap().pid, None);
        }

        let _ = fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn standby_timer_stops_process_reports_standby_and_cold_starts() {
        let dir = temp_dir("proto-standby-enforce");
        let mut h = harness(&dir);
        h.core.set_epoch(1);
        write_fake_module(&dir, "sleeper", "sleep 30");

        let start_params = NodeStartParams {
            allow_standby: true,
            ..Default::default()
        };
        let mut start = op("op-start", NodeOpKind::Start, "inst-sb", "sleeper", 1);
        start.params = Some(OpParams::Start(start_params.clone()));
        process_operation(&h.core, &h.outbound, start).await;
        let (_envs, result) = h.wait_for_result("op-start").await;
        assert_eq!(result.outcome, NodeOpOutcome::Succeeded as i32);
        let pid1 = {
            let rt = h.core.runtime.lock().await;
            let rec = rt.table.get("inst-sb").unwrap();
            assert_eq!(rec.state, InstanceState::Running);
            rec.pid.expect("running pid")
        };

        let mut standby = op(
            "op-standby",
            NodeOpKind::StandbyRequest,
            "inst-sb",
            "sleeper",
            1,
        );
        standby.params = Some(OpParams::StandbyRequest(NodeStandbyRequest {
            idle_secs: 1,
            queue_cap: 0,
            start_timeout_secs: 30,
        }));
        process_operation(&h.core, &h.outbound, standby).await;
        let envs = h.drain();
        let decision = envs
            .iter()
            .find_map(|e| match &e.payload {
                Some(NodePayload::StandbyDecision(d)) => Some(d.clone()),
                _ => None,
            })
            .expect("standby decision");
        assert!(decision.accepted);
        assert_eq!(decision.granted_idle_secs, 1);

        let envs = h.wait_for_state("inst-sb", InstanceState::Standby).await;
        {
            let rt = h.core.runtime.lock().await;
            let rec = rt.table.get("inst-sb").unwrap();
            assert_eq!(rec.state, InstanceState::Standby);
            assert_eq!(rec.pid, None);
            assert!(rt.procs.get("inst-sb").unwrap().child.is_none());
            assert!(
                rt.procs.get("inst-sb").unwrap().last_start.is_some(),
                "start params must survive standby"
            );
        }
        // Process is actually stopped.
        unsafe {
            assert_ne!(libc::kill(pid1 as i32, 0), 0);
        }
        // A state report carrying STANDBY was emitted, plus standby progress.
        assert!(envs.iter().any(|e| matches!(
            &e.payload,
            Some(NodePayload::StateReport(report)) if report.instances.iter().any(|i| {
                i.instance_id == "inst-sb"
                    && i.state == InstanceState::Standby.to_proto()
            })
        )));
        assert!(envs.iter().any(|e| matches!(
            &e.payload,
            Some(NodePayload::OperationProgress(p))
                if p.state == InstanceState::Standby.to_proto() && p.stage == "standby"
        )));

        // A subsequent START cold-starts normally.
        let mut start2 = op("op-start2", NodeOpKind::Start, "inst-sb", "sleeper", 2);
        start2.params = Some(OpParams::Start(start_params));
        process_operation(&h.core, &h.outbound, start2).await;
        let (_envs, result) = h.wait_for_result("op-start2").await;
        assert_eq!(result.outcome, NodeOpOutcome::Succeeded as i32);
        let pid2 = {
            let rt = h.core.runtime.lock().await;
            let rec = rt.table.get("inst-sb").unwrap();
            assert_eq!(rec.state, InstanceState::Running);
            rec.pid.expect("cold-start pid")
        };
        assert_ne!(pid1, pid2);
        unsafe {
            assert_eq!(libc::kill(pid2 as i32, 0), 0);
        }

        let mut stop = op("op-stop", NodeOpKind::Stop, "inst-sb", "sleeper", 2);
        stop.params = Some(OpParams::Stop(NodeStopParams {
            graceful: true,
            grace_secs: 1,
        }));
        process_operation(&h.core, &h.outbound, stop).await;
        let _ = h.wait_for_result("op-stop").await;
        let _ = fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn restart_cancels_pending_standby_timer() {
        let dir = temp_dir("proto-standby-cancel");
        let mut h = harness(&dir);
        h.core.set_epoch(1);
        write_fake_module(&dir, "sleeper", "sleep 30");

        let mut start = op("op-start", NodeOpKind::Start, "inst-c", "sleeper", 1);
        start.params = Some(OpParams::Start(NodeStartParams {
            allow_standby: true,
            ..Default::default()
        }));
        process_operation(&h.core, &h.outbound, start).await;
        let _ = h.wait_for_result("op-start").await;

        let mut standby = op(
            "op-standby",
            NodeOpKind::StandbyRequest,
            "inst-c",
            "sleeper",
            1,
        );
        standby.params = Some(OpParams::StandbyRequest(NodeStandbyRequest {
            idle_secs: 1,
            ..Default::default()
        }));
        process_operation(&h.core, &h.outbound, standby).await;
        let envs = h.drain();
        assert!(envs.iter().any(|e| matches!(
            &e.payload,
            Some(NodePayload::StandbyDecision(d)) if d.accepted
        )));

        // A RESTART before the window expires cancels the timer and runs a new
        // process.
        let restart = op("op-restart", NodeOpKind::Restart, "inst-c", "sleeper", 2);
        process_operation(&h.core, &h.outbound, restart).await;
        let (_envs, result) = h.wait_for_result("op-restart").await;
        assert_eq!(result.outcome, NodeOpOutcome::Succeeded as i32);
        let pid_after_restart = {
            let rt = h.core.runtime.lock().await;
            let rec = rt.table.get("inst-c").unwrap();
            assert_eq!(rec.state, InstanceState::Running);
            rec.pid.expect("restart pid")
        };

        tokio::time::sleep(Duration::from_millis(1400)).await;
        {
            let rt = h.core.runtime.lock().await;
            let rec = rt.table.get("inst-c").unwrap();
            assert_eq!(
                rec.state,
                InstanceState::Running,
                "stale standby timer must not stop the restarted instance"
            );
            assert_eq!(rec.pid, Some(pid_after_restart));
            assert!(rt.procs.get("inst-c").unwrap().child.is_some());
        }

        let mut stop = op("op-stop", NodeOpKind::Stop, "inst-c", "sleeper", 2);
        stop.params = Some(OpParams::Stop(NodeStopParams {
            graceful: true,
            grace_secs: 1,
        }));
        process_operation(&h.core, &h.outbound, stop).await;
        let _ = h.wait_for_result("op-stop").await;
        let _ = fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn explicit_stop_wins_over_pending_standby() {
        let dir = temp_dir("proto-standby-stop");
        let mut h = harness(&dir);
        h.core.set_epoch(1);
        write_fake_module(&dir, "sleeper", "sleep 30");

        let mut start = op("op-start", NodeOpKind::Start, "inst-s", "sleeper", 1);
        start.params = Some(OpParams::Start(NodeStartParams {
            allow_standby: true,
            ..Default::default()
        }));
        process_operation(&h.core, &h.outbound, start).await;
        let _ = h.wait_for_result("op-start").await;

        let mut standby = op(
            "op-standby",
            NodeOpKind::StandbyRequest,
            "inst-s",
            "sleeper",
            1,
        );
        standby.params = Some(OpParams::StandbyRequest(NodeStandbyRequest {
            idle_secs: 1,
            ..Default::default()
        }));
        process_operation(&h.core, &h.outbound, standby).await;
        let envs = h.drain();
        assert!(envs.iter().any(|e| matches!(
            &e.payload,
            Some(NodePayload::StandbyDecision(d)) if d.accepted
        )));

        let mut stop = op("op-stop", NodeOpKind::Stop, "inst-s", "sleeper", 1);
        stop.params = Some(OpParams::Stop(NodeStopParams {
            graceful: true,
            grace_secs: 1,
        }));
        process_operation(&h.core, &h.outbound, stop).await;
        let (_envs, result) = h.wait_for_result("op-stop").await;
        assert_eq!(result.outcome, NodeOpOutcome::Succeeded as i32);
        {
            let rt = h.core.runtime.lock().await;
            assert_eq!(rt.table.get("inst-s").unwrap().state, InstanceState::Stopped);
        }

        // Even after the standby window would have elapsed, it stays STOPPED.
        tokio::time::sleep(Duration::from_millis(1400)).await;
        {
            let rt = h.core.runtime.lock().await;
            assert_eq!(
                rt.table.get("inst-s").unwrap().state,
                InstanceState::Stopped,
                "explicit stop must win over a cancelled standby timer"
            );
        }
        let _ = fs::remove_dir_all(&dir);
    }
    #[tokio::test]
    async fn set_listen_starts_listener_persists_addr_and_disables() {
        let dir = temp_dir("proto-set-listen");
        let mut h = harness(&dir);
        h.core.set_epoch(1);

        let mut start = op("listen-1", NodeOpKind::SetListen, "", "", 0);
        start.params = Some(OpParams::SetListen(NodeListenParams {
            bind_addr: "127.0.0.1".into(),
            port: 0,
            enabled: true,
        }));
        process_operation(&h.core, &h.outbound, start).await;
        let (envs, result) = h.wait_for_result("listen-1").await;
        assert_eq!(result.outcome, NodeOpOutcome::Succeeded as i32, "{}", result.reason);
        assert!(result.detail.starts_with("listening on 127.0.0.1:"), "detail: {}", result.detail);
        assert!(outcomes(&envs).contains(&NodeOpOutcome::Accepted));
        let bound = result.detail.strip_prefix("listening on ").unwrap().to_string();
        let persisted = fs::read_to_string(
            crate::listener::listen_addr_path(&h.core.config.data_dir),
        )
        .unwrap();
        assert_eq!(persisted.trim(), bound);
        assert_eq!(
            h.core.listener.bound().await.map(|a| a.to_string()),
            Some(bound)
        );

        let mut stop = op("listen-2", NodeOpKind::SetListen, "", "", 0);
        stop.params = Some(OpParams::SetListen(NodeListenParams {
            bind_addr: String::new(),
            port: 0,
            enabled: false,
        }));
        process_operation(&h.core, &h.outbound, stop).await;
        let (envs, result) = h.wait_for_result("listen-2").await;
        assert_eq!(result.outcome, NodeOpOutcome::Succeeded as i32);
        assert_eq!(result.detail, "listener disabled");
        assert!(outcomes(&envs).contains(&NodeOpOutcome::Accepted));
        assert!(h.core.listener.bound().await.is_none());
        assert!(!crate::listener::listen_addr_path(&h.core.config.data_dir).exists());

        let _ = fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn alias_start_uses_source_manifest_but_alias_identity_data_dir_and_args() {
        let dir = temp_dir("proto-alias");
        let mut h = harness(&dir);
        h.core.set_epoch(1);
        let alias = "stream-rig-tts-rs";
        write_fake_module(
            &dir,
            "tts-rs",
            "printf '%s\\n' \"$@\" > args.txt; sleep 30",
        );

        let mut start = op("op-alias", NodeOpKind::Start, "inst-alias", alias, 1);
        start.source_module_name = "tts-rs".to_string();
        start.params = Some(OpParams::Start(NodeStartParams {
            config_json: br#"{"module_name":"tts-rs","keep":true}"#.to_vec(),
            ..Default::default()
        }));
        process_operation(&h.core, &h.outbound, start).await;
        let (_envs, result) = h.wait_for_result("op-alias").await;
        assert_eq!(
            result.outcome,
            NodeOpOutcome::Succeeded as i32,
            "reason: {}",
            result.reason
        );

        // Source manifest/workspace located by source name; data dir by alias.
        let alias_config =
            fs::read_to_string(dir.join("data/modules").join(alias).join("config.json")).unwrap();
        let alias_config: serde_json::Value = serde_json::from_str(&alias_config).unwrap();
        assert_eq!(alias_config["module_name"], alias);
        assert_eq!(alias_config["keep"], true);
        assert!(!dir.join("data/modules/tts-rs/config.json").exists());

        // Launch args carry --name <alias> (wait for the child script to write).
        let args_path = dir.join("mods/tts-rs/args.txt");
        let mut args_raw = String::new();
        for _ in 0..100 {
            if let Ok(raw) = fs::read_to_string(&args_path) {
                args_raw = raw;
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert!(!args_raw.is_empty(), "child did not write args.txt");
        let args: Vec<&str> = args_raw.lines().collect();
        let name_pos = args.iter().position(|a| *a == "--name").expect("--name arg");
        assert_eq!(args[name_pos + 1], alias);

        // Runtime/state identity is the alias.
        let report = h.core.state_report().await;
        let inst = report
            .instances
            .iter()
            .find(|i| i.instance_id == "inst-alias")
            .expect("instance reported");
        assert_eq!(inst.module_name, alias);
        {
            let rt = h.core.runtime.lock().await;
            let rec = rt.table.get("inst-alias").unwrap();
            assert_eq!(rec.module_name, alias);
            assert_eq!(
                rt.procs.get("inst-alias").unwrap().data_dir,
                dir.join("data/modules").join(alias)
            );
        }

        let mut stop = op("op-alias-stop", NodeOpKind::Stop, "inst-alias", alias, 1);
        stop.params = Some(OpParams::Stop(NodeStopParams {
            graceful: true,
            grace_secs: 1,
        }));
        process_operation(&h.core, &h.outbound, stop).await;
        let (_envs, result) = h.wait_for_result("op-alias-stop").await;
        assert_eq!(result.outcome, NodeOpOutcome::Succeeded as i32);
        let _ = fs::remove_dir_all(&dir);
    }

}
