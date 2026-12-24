//! V1 NodeEnvelope protocol client: pinned-TLS WebSocket session, registration,
//! heartbeats, inventory/state reports, and operation handling.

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
use tokio::net::TcpStream;
use tokio::sync::{mpsc, watch};
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::tungstenite::client::IntoClientRequest;
use tokio_tungstenite::{Connector, MaybeTlsStream, WebSocketStream, client_async_tls_with_config};

use crate::config::{DEFAULT_HEARTBEAT_SECS, now_ms};
use crate::identity::AckEpochDecision;
use crate::manifest::{build_inventory, resolve_module};
use crate::process::{build_launch_spec, materialize_config, parse_env_json, validate_config_json};
use crate::runtime::{
    NodeCore, OutMsg, Outbound, StartError, poll_children, spawn_instance, stop_all,
    stop_instance,
};
use crate::state::{InstanceState, StandbyOutcome};

pub type WsStream = WebSocketStream<MaybeTlsStream<TcpStream>>;

const INVENTORY_INTERVAL_SECS: u64 = 30;
const STATE_REPORT_INTERVAL_SECS: u64 = 10;
const MONITOR_INTERVAL_MS: u64 = 500;
const REGISTER_ACK_TIMEOUT_SECS: u64 = 15;
const CONNECT_TIMEOUT_SECS: u64 = 10;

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
    Ok(rustls::ClientConfig::builder()
        .with_root_certificates(roots)
        .with_client_auth_cert(client_certs, client_key)
        .map_err(|e| format!("build node TLS client config: {e}"))?)
}

/// Connect TCP to `engine_ip:engine_port` but verify/SNI as `localhost` (the
/// engine cert's SAN), using a pinned custom root.
async fn connect_ws(core: &NodeCore) -> Result<WsStream, String> {
    let tls_cfg = pinned_tls_config(
        &core.config.tls_cert,
        &crate::tls_identity::cert_path(&core.config.data_dir),
        &crate::tls_identity::key_path(&core.config.data_dir),
    )?;
    let addr = format!("{}:{}", core.config.engine_ip, core.config.engine_port);
    let tcp = tokio::time::timeout(
        Duration::from_secs(CONNECT_TIMEOUT_SECS),
        TcpStream::connect(&addr),
    )
    .await
    .map_err(|_| format!("connect {addr} timed out"))?
    .map_err(|e| format!("connect {addr}: {e}"))?;

    let request = format!("wss://localhost:{}/", core.config.engine_port)
        .into_client_request()
        .map_err(|e| format!("build websocket request: {e}"))?;
    let connector = Connector::Rustls(Arc::new(tls_cfg));
    let (ws, _resp) = tokio::time::timeout(
        Duration::from_secs(CONNECT_TIMEOUT_SECS),
        client_async_tls_with_config(request, tcp, None, Some(connector)),
    )
    .await
    .map_err(|_| "TLS websocket handshake timed out".to_string())?
    .map_err(|e| format!("TLS websocket handshake failed: {e}"))?;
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

/// Run one connection session: register, heartbeat/report, process operations.
pub async fn run_session(
    core: Arc<NodeCore>,
    mut shutdown_rx: watch::Receiver<bool>,
) -> Result<SessionOutcome, String> {
    let ws = connect_ws(&core).await?;
    let (mut sink, mut stream) = ws.split();

    let (tx, mut rx) = mpsc::unbounded_channel::<OutMsg>();
    let writer = tokio::spawn(async move {
        while let Some(msg) = rx.recv().await {
            match msg {
                OutMsg::Envelope(env) => {
                    let mut buf = Vec::with_capacity(env.encoded_len());
                    if env.encode(&mut buf).is_err() {
                        break;
                    }
                    if sink.send(Message::Binary(buf)).await.is_err() {
                        break;
                    }
                }
                OutMsg::Close(ack) => {
                    let _ = sink.close().await;
                    let _ = ack.send(());
                    break;
                }
            }
        }
    });

    let outbound = Outbound::new(
        tx.clone(),
        core.identity.node_id.clone(),
        core.current_epoch.clone(),
    );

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
        auth_token: core.config.node_token.clone(),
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

async fn wait_register_ack(
    stream: &mut futures_util::stream::SplitStream<
        WebSocketStream<MaybeTlsStream<TcpStream>>,
    >,
) -> Result<NodeRegisterAck, String> {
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
    let result = NodeOperationResult {
        op_id: op_id.to_string(),
        outcome: outcome as i32,
        reason: reason.to_string(),
        exit_code,
        error_code: error_code.to_string(),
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
            let op_id = op.op_id.clone();
            let instance_id = op.instance_id.clone();
            reject_op(
                core,
                outbound,
                &op_id,
                &instance_id,
                "not_implemented",
                "not_implemented",
            );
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

async fn handle_start(core: &Arc<NodeCore>, outbound: &Outbound, op: NodeOperation) {
    let op_id = op.op_id.clone();
    let instance_id = op.instance_id.trim().to_string();
    let module_name = op.module_name.trim().to_string();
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

    let params = match op.params {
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

    let Some(module) = resolve_module(&core.config.module_paths, &module_name) else {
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

    let launch = match build_launch_spec(
        &core.config,
        &core.identity.node_id,
        &core.identity.node_boot_id,
        &module,
        &instance_id,
        &module_name,
        &params,
    ) {
        Ok(launch) => launch,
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
    };

    let existing_running = {
        let rt = core.runtime.lock().await;
        rt.table.get(&instance_id).and_then(|rec| {
            let child_alive = rt
                .procs
                .get(&instance_id)
                .map(|p| p.child.is_some())
                .unwrap_or(false);
            if rec.state == InstanceState::Running && rec.pid.is_some() && child_alive {
                Some((rec.placement_generation, rec.module_name.clone()))
            } else {
                None
            }
        })
    };
    if let Some((cur_generation, cur_module)) = existing_running {
        if cur_generation == op.placement_generation && cur_module == module_name {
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
        &launch,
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
    let params = explicit_start.or(existing_last).unwrap_or_default();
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
    let Some(module) = resolve_module(&core.config.module_paths, &module_name) else {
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
    let launch = match build_launch_spec(
        &core.config,
        &core.identity.node_id,
        &core.identity.node_boot_id,
        &module,
        &instance_id,
        &module_name,
        &params,
    ) {
        Ok(launch) => launch,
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
    emit_progress(outbound, &op_id, InstanceState::Starting, "starting", "", 50);

    match spawn_instance(
        core,
        &module,
        &instance_id,
        &module_name,
        &launch,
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

    let decision = {
        let rt = core.runtime.lock().await;
        if rt.table.get(&instance_id).is_none() {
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
        }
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
            standby_reply(core, outbound, &op_id, &instance_id, true, "", granted)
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::Config;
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

    #[tokio::test]
    async fn build_reports_not_implemented_and_duplicates_replay() {
        let dir = temp_dir("proto-build");
        let mut h = harness(&dir);
        h.core.set_epoch(1);

        let build = op("op-build", NodeOpKind::Build, "inst", "m", 1);
        assert_eq!(
            process_operation(&h.core, &h.outbound, build.clone()).await,
            OpAction::Continue
        );
        let first = h.drain();
        assert_eq!(first.len(), 2);
        let acks: Vec<_> = first
            .iter()
            .filter_map(|e| match &e.payload {
                Some(NodePayload::OperationAck(a)) => Some(a.clone()),
                _ => None,
            })
            .collect();
        assert_eq!(acks[0].outcome, NodeOpOutcome::Rejected as i32);
        assert_eq!(acks[0].reason, "not_implemented");
        assert_eq!(outcomes(&first), vec![NodeOpOutcome::Rejected, NodeOpOutcome::Rejected]);

        // Duplicate op_id replays cached ack+result without re-running.
        process_operation(&h.core, &h.outbound, build).await;
        let second = h.drain();
        assert_eq!(second.len(), 2);
        assert_eq!(h.core.journal.lock().unwrap().len(), 1);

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
}
