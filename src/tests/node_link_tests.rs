//! Engine-side node-link control plane tests: hub registration/auth/lease/op
//! tracking/epoch persistence plus one WSS end-to-end test with a fake node.

use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;

use futures_util::{SinkExt, StreamExt};
use prost::Message;
use tokio_tungstenite::tungstenite::protocol::Message as WsMessage;

use crate::cockatiel_protobuf::{
    node_envelope::Payload, node_operation::Params, NodeEnvelope, NodeHeartbeat, NodeIdentity,
    NodeInstance, NodeInstanceState, NodeOpKind, NodeOpOutcome, NodeOperation, NodeOperationAck,
    NodeOperationProgress, NodeOperationResult, NodeRegister, NodeStandbyDecision,
    NodeStandbyRequest, NodeStartParams, NodeStateReport,
};
use crate::node_link::{
    load_and_increment_epoch, NodeHub, NODE_PROTOCOL_VERSION,
};

const TOKEN: &str = "node-secret-token";

fn silent_hub(epoch: u64, lease_secs: u32, placements: HashMap<String, String>) -> NodeHub {
    NodeHub::new_with_logger(
        epoch,
        TOKEN,
        lease_secs,
        4 * 1024 * 1024,
        placements,
        Some(Arc::new(|_| {})),
    )
}

fn register_msg(
    node_id: &str,
    boot_id: &str,
    token: &str,
    protocol_version: i32,
    engine_epoch: u64,
) -> NodeRegister {
    NodeRegister {
        identity: Some(NodeIdentity {
            node_id: node_id.to_string(),
            node_boot_id: boot_id.to_string(),
            name: "rig".to_string(),
            os: "linux".to_string(),
            arch: "x86_64".to_string(),
            node_version: "0.1.0".to_string(),
        }),
        protocol_version,
        engine_epoch,
        auth_token: token.to_string(),
    }
}

fn register_valid(
    hub: &NodeHub,
    session: u64,
    node_id: &str,
    boot_id: &str,
) -> (crate::cockatiel_protobuf::NodeRegisterAck, tokio::sync::mpsc::Receiver<NodeEnvelope>) {
    register_valid_with(hub, session, node_id, boot_id, TOKEN, NODE_PROTOCOL_VERSION, hub.engine_epoch())
}

fn register_valid_with(
    hub: &NodeHub,
    session: u64,
    node_id: &str,
    boot_id: &str,
    token: &str,
    protocol_version: i32,
    engine_epoch: u64,
) -> (crate::cockatiel_protobuf::NodeRegisterAck, tokio::sync::mpsc::Receiver<NodeEnvelope>) {
    let (tx, rx) = tokio::sync::mpsc::channel(16);
    let msg = register_msg(node_id, boot_id, token, protocol_version, engine_epoch);
    let ack = hub.register_node(session, &msg, tx);
    (ack, rx)
}

fn envelope(payload: Payload) -> NodeEnvelope {
    NodeEnvelope {
        version: NODE_PROTOCOL_VERSION,
        engine_epoch: 1,
        node_id: "node-1".to_string(),
        correlation_id: String::new(),
        seq: 1,
        payload: Some(payload),
    }
}

#[test]
fn config_node_defaults_are_sane_and_lease_clamps() {
    let cfg: crate::config::Config = serde_json::from_str(
        r#"{
            "timeline_database_location": "./test.db",
            "timeline_database_backup_location": "./test-backup.db",
            "port": 9734
        }"#,
    )
    .unwrap();
    assert_eq!(cfg.node_port, 9735);
    assert!(cfg.module_placements.is_empty());
    assert_eq!(cfg.node_lease_timeout_secs, 30);
    assert_eq!(cfg.node_advertise_ip, "127.0.0.1");
    assert_eq!(crate::config::effective_node_lease_timeout_secs(0), 30);
    assert_eq!(crate::config::effective_node_lease_timeout_secs(30), 30);
    assert_eq!(crate::config::effective_node_lease_timeout_secs(9999), 600);
}

#[test]
fn hub_register_rejects_bad_auth_protocol_stale_epoch_and_empty_identity() {
    let hub = silent_hub(5, 30, HashMap::new());

    let (bad_auth, _) = register_valid_with(&hub, 1, "node-1", "boot-1", "wrong", 1, 5);
    assert!(!bad_auth.accepted);
    assert!(bad_auth.reason.contains("auth"), "reason: {}", bad_auth.reason);

    let (bad_proto, _) = register_valid_with(&hub, 2, "node-1", "boot-1", TOKEN, 2, 5);
    assert!(!bad_proto.accepted);
    assert!(bad_proto.reason.contains("protocol"), "reason: {}", bad_proto.reason);

    let (stale, _) = register_valid_with(&hub, 3, "node-1", "boot-1", TOKEN, 1, 6);
    assert!(!stale.accepted);
    assert!(stale.reason.contains("epoch"), "reason: {}", stale.reason);

    let (empty_node, _) = register_valid_with(&hub, 4, "  ", "boot-1", TOKEN, 1, 5);
    assert!(!empty_node.accepted);
    assert!(empty_node.reason.contains("node_id"));

    let (empty_boot, _) = register_valid_with(&hub, 5, "node-1", "", TOKEN, 1, 5);
    assert!(!empty_boot.accepted);
    assert!(empty_boot.reason.contains("node_boot_id"));

    assert!(hub.list_nodes().is_empty());
    assert!(!hub.is_online("node-1"));
}

#[test]
fn hub_accepts_valid_register_and_fences_old_session() {
    let hub = silent_hub(5, 30, HashMap::new());
    let (ack, _rx1) = register_valid(&hub, 1, "node-1", "boot-1");
    assert!(ack.accepted, "reason: {}", ack.reason);
    assert_eq!(ack.node_id, "node-1");
    assert_eq!(ack.engine_epoch, 5);
    assert_eq!(ack.lease_timeout_secs, 30);
    assert!(hub.is_online("node-1"));
    assert!(hub.session_active("node-1", 1));
    let snap = hub.node_snapshot("node-1").unwrap();
    assert_eq!(snap.boot_id, "boot-1");
    assert!(snap.online);
    assert_eq!(hub.node_boot_id("node-1").as_deref(), Some("boot-1"));

    // Reconnect with a new boot/session replaces the old record; the old
    // connection's cleanup must not evict the new session.
    let (ack2, _rx2) = register_valid(&hub, 2, "node-1", "boot-2");
    assert!(ack2.accepted);
    assert_eq!(hub.node_snapshot("node-1").unwrap().boot_id, "boot-2");
    assert!(hub.session_active("node-1", 2));
    assert!(!hub.remove_node_if_same("node-1", 1));
    assert!(hub.is_online("node-1"));
    assert!(hub.remove_node_if_same("node-1", 2));
    assert!(!hub.is_online("node-1"));
    assert!(hub.list_nodes().is_empty());
}

#[test]
fn heartbeat_acknowledges_and_lease_expiry_marks_offline() {
    let hub = silent_hub(3, 1, HashMap::new());
    let (ack, _rx) = register_valid(&hub, 1, "node-1", "boot-1");
    assert!(ack.accepted);

    let hb = NodeHeartbeat {
        engine_epoch: 3,
        seq: 1,
        sent_at_ms: 0,
    };
    let hb_ack = hub.heartbeat("node-1", 1, &hb).unwrap();
    assert_eq!(hb_ack.engine_epoch, 3);
    assert!(hb_ack.lease_remaining_secs > 0 && hb_ack.lease_remaining_secs <= 1);

    // Stale engine epoch in heartbeat is rejected.
    let stale = NodeHeartbeat {
        engine_epoch: 4,
        seq: 2,
        sent_at_ms: 0,
    };
    assert!(hub.heartbeat("node-1", 1, &stale).is_err());

    // Session mismatch is rejected.
    assert!(hub.heartbeat("node-1", 99, &hb).is_err());

    let now = crate::node_link::now_ms();
    assert!(hub.expire_leases(now).is_empty());
    assert!(hub.is_online("node-1"));
    let expired = hub.expire_leases(now + 5_000);
    assert_eq!(expired, vec!["node-1".to_string()]);
    assert!(!hub.is_online("node-1"));
    assert!(!hub.session_active("node-1", 1));
    // Still listed (with preserved instances/inventory), but offline.
    assert!(!hub.node_snapshot("node-1").unwrap().online);
}

#[test]
fn placement_lookup_and_stable_instance_generation() {
    let mut placements = HashMap::new();
    placements.insert("tts".to_string(), "node-a".to_string());
    placements.insert("blank".to_string(), "   ".to_string());
    let hub = silent_hub(1, 30, placements);
    assert_eq!(hub.placement_for("tts").as_deref(), Some("node-a"));
    assert_eq!(hub.placement_for("blank"), None);
    assert_eq!(hub.placement_for("local"), None);

    let first = hub.placement_instance("node-a", "tts");
    let again = hub.placement_instance("node-a", "tts");
    assert_eq!(first.instance_id, again.instance_id);
    assert_eq!(first.generation, 1);

    let start1 = hub.placement_instance_for_start("node-b", "speak");
    let start2 = hub.placement_instance_for_start("node-b", "speak");
    assert_eq!(start1.instance_id, start2.instance_id);
    assert_eq!(start1.generation, 1);
    assert_eq!(start2.generation, 2);

    let mut next = HashMap::new();
    next.insert("tts".to_string(), "node-z".to_string());
    hub.set_placements(next);
    assert_eq!(hub.placement_for("tts").as_deref(), Some("node-z"));
}

#[tokio::test]
async fn send_operation_offline_errors_and_tracks_ack_progress_result_idempotently() {
    let hub = silent_hub(7, 30, HashMap::new());
    let op = NodeOperation {
        op_id: String::new(),
        kind: NodeOpKind::Start as i32,
        instance_id: "inst-1".to_string(),
        module_name: "tts".to_string(),
        node_id: String::new(),
        engine_epoch: 0,
        placement_generation: 1,
        timeout_secs: 60,
        params: Some(Params::Start(NodeStartParams::default())),
    };
    let err = hub.send_operation("node-1", op.clone()).unwrap_err();
    assert!(err.contains("offline"), "err: {err}");

    let (ack, mut rx) = register_valid(&hub, 11, "node-1", "boot-1");
    assert!(ack.accepted);
    let mut op = op;
    op.op_id = "op-1".to_string();
    hub.send_operation("node-1", op.clone()).unwrap();
    let sent = rx.try_recv().expect("operation envelope sent");
    assert_eq!(sent.version, NODE_PROTOCOL_VERSION);
    assert_eq!(sent.engine_epoch, 7);
    assert_eq!(sent.correlation_id, "op-1");
    let Some(Payload::Operation(sent_op)) = sent.payload else {
        panic!("expected operation payload");
    };
    assert_eq!(sent_op.op_id, "op-1");
    assert_eq!(sent_op.node_id, "node-1");
    assert_eq!(sent_op.engine_epoch, 7);
    assert_eq!(sent_op.kind, NodeOpKind::Start as i32);

    // Re-sending the same op id is idempotent (no duplicate wire frame).
    hub.send_operation("node-1", op.clone()).unwrap();
    assert!(rx.try_recv().is_err(), "duplicate operation must not be resent");
    assert_eq!(hub.node_snapshot("node-1").unwrap().pending_ops.len(), 1);

    let op_ack = NodeOperationAck {
        op_id: "op-1".to_string(),
        instance_id: "inst-1".to_string(),
        outcome: NodeOpOutcome::Accepted as i32,
        reason: String::new(),
        engine_epoch: 7,
    };
    let reply = hub
        .handle_envelope(
            "node-1",
            11,
            envelope(Payload::OperationAck(op_ack)),
        )
        .unwrap();
    assert!(reply.is_none());
    let rec = hub.operation_record("node-1", "op-1").unwrap();
    assert!(rec.acked);
    assert_eq!(rec.ack_outcome, Some(NodeOpOutcome::Accepted as i32));
    assert!(!rec.completed);

    let progress = NodeOperationProgress {
        op_id: "op-1".to_string(),
        state: crate::cockatiel_protobuf::NodeInstanceState::Starting as i32,
        stage: "connect".to_string(),
        detail: String::new(),
        percent: 40,
    };
    hub.handle_envelope(
        "node-1",
        11,
        envelope(Payload::OperationProgress(progress)),
    )
    .unwrap();
    let rec = hub.operation_record("node-1", "op-1").unwrap();
    assert_eq!(rec.last_percent, 40);
    assert_eq!(rec.last_stage, "connect");

    let result = NodeOperationResult {
        op_id: "op-1".to_string(),
        outcome: NodeOpOutcome::Succeeded as i32,
        reason: "started".to_string(),
        exit_code: 0,
        error_code: String::new(),
    };
    hub.handle_envelope(
        "node-1",
        11,
        envelope(Payload::OperationResult(result)),
    )
    .unwrap();
    let rec = hub.operation_record("node-1", "op-1").unwrap();
    assert!(rec.completed);
    assert_eq!(rec.result_outcome, Some(NodeOpOutcome::Succeeded as i32));
    assert_eq!(rec.result_reason, "started");

    // After lease expiry, new operations are rejected offline.
    let expired = hub.expire_leases(crate::node_link::now_ms() + 60_000);
    assert_eq!(expired, vec!["node-1".to_string()]);
    let err = hub.send_operation("node-1", op).unwrap_err();
    assert!(err.contains("offline"), "err: {err}");
}

#[test]
fn standby_state_is_not_active_and_standby_decision_completes_pending_op() {
    let hub = silent_hub(1, 30, HashMap::new());
    let (ack, _rx) = register_valid(&hub, 1, "node-1", "boot-1");
    assert!(ack.accepted);

    let instance = |state: NodeInstanceState| NodeInstance {
        instance_id: "inst-1".into(),
        module_name: "mod".into(),
        state: state as i32,
        pid: 123,
        started_at_ms: 0,
        restart_count: 0,
        rss_bytes: 0,
        pss_bytes: 0,
        placement_generation: 1,
    };
    hub.record_state_report(
        "node-1",
        1,
        &NodeStateReport {
            seq: 1,
            instances: vec![instance(NodeInstanceState::Running)],
            generated_at_ms: 0,
            engine_epoch: 1,
        },
    )
    .unwrap();
    assert!(hub.remote_instance_active("node-1", "mod"));

    hub.send_operation(
        "node-1",
        NodeOperation {
            op_id: "op-sb".into(),
            kind: NodeOpKind::StandbyRequest as i32,
            instance_id: "inst-1".into(),
            module_name: "mod".into(),
            node_id: "node-1".into(),
            engine_epoch: 1,
            placement_generation: 1,
            timeout_secs: 30,
            params: Some(Params::StandbyRequest(NodeStandbyRequest {
                idle_secs: 10,
                queue_cap: 0,
                start_timeout_secs: 30,
            })),
        },
    )
    .unwrap();
    assert!(
        hub.pending_operation("node-1", "mod", &[NodeOpKind::StandbyRequest as i32])
            .is_some()
    );
    hub.record_standby_decision(
        "node-1",
        1,
        &NodeStandbyDecision {
            op_id: "op-sb".into(),
            instance_id: "inst-1".into(),
            accepted: true,
            reason: String::new(),
            granted_idle_secs: 10,
        },
    )
    .unwrap();
    assert!(
        hub.pending_operation("node-1", "mod", &[NodeOpKind::StandbyRequest as i32])
            .is_none(),
        "a standby decision is terminal and clears the pending request"
    );

    // Once the node reports STANDBY, the remote instance no longer looks
    // running/active to start_module / profile reconcile.
    hub.record_state_report(
        "node-1",
        1,
        &NodeStateReport {
            seq: 2,
            instances: vec![instance(NodeInstanceState::Standby)],
            generated_at_ms: 0,
            engine_epoch: 1,
        },
    )
    .unwrap();
    assert!(!hub.remote_instance_active("node-1", "mod"));
}

#[test]
fn engine_epoch_persists_and_increments_monotonically_across_hubs() {
    let dir = std::env::temp_dir().join(format!("cockatiel-node-epoch-{}", uuid::Uuid::now_v7()));
    std::fs::create_dir_all(&dir).unwrap();
    let e1 = load_and_increment_epoch(&dir).unwrap();
    let e2 = load_and_increment_epoch(&dir).unwrap();
    assert_eq!(e1, 1);
    assert_eq!(e2, 2);
    let hub1 = silent_hub(e1, 30, HashMap::new());
    let hub2 = silent_hub(e2, 30, HashMap::new());
    assert_eq!(hub1.engine_epoch(), 1);
    assert_eq!(hub2.engine_epoch(), 2);
    assert!(hub2.engine_epoch() > hub1.engine_epoch());

    std::fs::write(dir.join(crate::node_link::ENGINE_EPOCH_FILE), "41\n").unwrap();
    assert_eq!(load_and_increment_epoch(&dir).unwrap(), 42);
    assert_eq!(
        std::fs::read_to_string(dir.join(crate::node_link::ENGINE_EPOCH_FILE))
            .unwrap()
            .trim(),
        "42"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

fn client_register_envelope(register: NodeRegister) -> NodeEnvelope {
    NodeEnvelope {
        version: NODE_PROTOCOL_VERSION,
        engine_epoch: 0,
        node_id: String::new(),
        correlation_id: String::new(),
        seq: 1,
        payload: Some(Payload::Register(register)),
    }
}

async fn ws_send(ws: &mut tokio_tungstenite::WebSocketStream<tokio_rustls::client::TlsStream<tokio::net::TcpStream>>, env: &NodeEnvelope) {
    ws.send(WsMessage::Binary(env.encode_to_vec()))
        .await
        .unwrap();
}

async fn ws_recv(ws: &mut tokio_tungstenite::WebSocketStream<tokio_rustls::client::TlsStream<tokio::net::TcpStream>>) -> NodeEnvelope {
    loop {
        let msg = tokio::time::timeout(Duration::from_secs(5), ws.next())
            .await
            .expect("timed out waiting for node frame")
            .expect("connection closed")
            .expect("websocket read error");
        if let WsMessage::Binary(data) = msg {
            return NodeEnvelope::decode(data.as_ref()).expect("decode envelope");
        }
    }
}

async fn connect_fake_node(
    addr: std::net::SocketAddr,
) -> tokio_tungstenite::WebSocketStream<tokio_rustls::client::TlsStream<tokio::net::TcpStream>> {
    use tokio_rustls::rustls::{self, pki_types::ServerName};
    let cert_bytes = std::fs::read(crate::tls::cert_path()).expect("engine tls cert");
    let mut reader = std::io::BufReader::new(cert_bytes.as_slice());
    let cert = rustls_pemfile::certs(&mut reader)
        .next()
        .expect("cert entry")
        .expect("valid cert");
    let mut roots = rustls::RootCertStore::empty();
    roots.add(cert).unwrap();
    let client_config = rustls::ClientConfig::builder()
        .with_root_certificates(roots)
        .with_no_client_auth();
    let connector = tokio_rustls::TlsConnector::from(Arc::new(client_config));
    let tcp = tokio::net::TcpStream::connect(addr).await.unwrap();
    let domain = ServerName::try_from("localhost".to_string()).unwrap();
    let tls = connector.connect(domain, tcp).await.unwrap();
    let url = format!("wss://localhost:{}/", addr.port());
    let (ws, _) = tokio_tungstenite::client_async(url, tls).await.unwrap();
    ws
}

#[tokio::test]
async fn wss_listener_register_auth_failure_heartbeat_and_operation_delivery() {
    let (acceptor, _) = crate::tls::build_tls_acceptor().expect("tls acceptor");
    let hub = silent_hub(9, 30, HashMap::new());
    let handle = crate::node_link::spawn_listener(
        hub.clone(),
        "127.0.0.1",
        0,
        acceptor,
        5,
    )
    .await
    .expect("spawn node listener");
    let addr = handle.local_addr;

    // Rejected auth: ack accepted=false, connection closed, hub stays offline.
    {
        let mut ws = connect_fake_node(addr).await;
        let bad = NodeRegister {
            protocol_version: NODE_PROTOCOL_VERSION,
            ..register_msg("node-1", "boot-1", "wrong-token", 1, 0)
        };
        ws_send(&mut ws, &client_register_envelope(bad)).await;
        let reply = ws_recv(&mut ws).await;
        let Some(Payload::RegisterAck(ack)) = reply.payload else {
            panic!("expected RegisterAck");
        };
        assert!(!ack.accepted);
        assert!(ack.reason.contains("auth"), "reason: {}", ack.reason);
        assert!(!hub.is_online("node-1"));
    }

    // Valid register, heartbeat ack, then an operation pushed by the hub.
    let mut ws = connect_fake_node(addr).await;
    let reg = register_msg("node-1", "boot-wss", TOKEN, NODE_PROTOCOL_VERSION, 0);
    ws_send(&mut ws, &client_register_envelope(reg)).await;
    let ack_env = ws_recv(&mut ws).await;
    assert_eq!(ack_env.version, NODE_PROTOCOL_VERSION);
    assert_eq!(ack_env.engine_epoch, 9);
    let Some(Payload::RegisterAck(ack)) = ack_env.payload else {
        panic!("expected RegisterAck");
    };
    assert!(ack.accepted, "reason: {}", ack.reason);
    assert_eq!(ack.engine_epoch, 9);
    assert_eq!(ack.lease_timeout_secs, 30);
    assert!(hub.is_online("node-1"));

    let hb = NodeEnvelope {
        version: NODE_PROTOCOL_VERSION,
        engine_epoch: 9,
        node_id: "node-1".to_string(),
        correlation_id: String::new(),
        seq: 2,
        payload: Some(Payload::Heartbeat(NodeHeartbeat {
            engine_epoch: 9,
            seq: 1,
            sent_at_ms: crate::node_link::now_ms(),
        })),
    };
    ws_send(&mut ws, &hb).await;
    let hb_ack = ws_recv(&mut ws).await;
    assert_eq!(hb_ack.engine_epoch, 9);
    let Some(Payload::HeartbeatAck(hba)) = hb_ack.payload else {
        panic!("expected HeartbeatAck");
    };
    assert!(hba.lease_remaining_secs > 0);

    hub.send_operation(
        "node-1",
        NodeOperation {
            op_id: "op-wss".to_string(),
            kind: NodeOpKind::Start as i32,
            instance_id: "inst-wss".to_string(),
            module_name: "tts".to_string(),
            node_id: "node-1".to_string(),
            engine_epoch: 9,
            placement_generation: 1,
            timeout_secs: 60,
            params: Some(Params::Start(NodeStartParams {
                config_revision: "r1".to_string(),
                config_json: b"{\"ip\":\"127.0.0.1\"}".to_vec(),
                env_json: b"{\"COCKATIEL_SECRET\":\"jwt\"}".to_vec(),
                artifact_hash: String::new(),
                force_rebuild: false,
                allow_standby: false,
                standby_idle_secs: 0,
            })),
        },
    )
    .unwrap();
    let op_env = ws_recv(&mut ws).await;
    let Some(Payload::Operation(op)) = op_env.payload else {
        panic!("expected Operation");
    };
    assert_eq!(op.op_id, "op-wss");
    assert_eq!(op.module_name, "tts");
    assert_eq!(op.kind, NodeOpKind::Start as i32);
    assert_eq!(op.engine_epoch, 9);

    let _ = ws.close(None).await;
    handle.shutdown().await;
}

async fn connect_node_mtls(
    addr: std::net::SocketAddr,
    client_der: tokio_rustls::rustls::pki_types::CertificateDer<'static>,
    client_key: tokio_rustls::rustls::pki_types::PrivateKeyDer<'static>,
) -> Result<
    tokio_tungstenite::WebSocketStream<tokio_rustls::client::TlsStream<tokio::net::TcpStream>>,
    String,
> {
    use tokio_rustls::rustls::{self, pki_types::ServerName};
    let cert_bytes = std::fs::read(crate::tls::cert_path()).expect("engine tls cert");
    let mut reader = std::io::BufReader::new(cert_bytes.as_slice());
    let cert = rustls_pemfile::certs(&mut reader)
        .next()
        .expect("cert entry")
        .expect("valid cert");
    let mut roots = rustls::RootCertStore::empty();
    roots.add(cert).unwrap();
    let client_config = rustls::ClientConfig::builder()
        .with_root_certificates(roots)
        .with_client_auth_cert(vec![client_der], client_key)
        .map_err(|e| format!("client tls config: {e}"))?;
    let connector = tokio_rustls::TlsConnector::from(Arc::new(client_config));
    let tcp = tokio::net::TcpStream::connect(addr)
        .await
        .map_err(|e| format!("tcp: {e}"))?;
    let domain = ServerName::try_from("localhost".to_string()).unwrap();
    let tls = connector
        .connect(domain, tcp)
        .await
        .map_err(|e| format!("tls handshake: {e}"))?;
    let url = format!("wss://localhost:{}/", addr.port());
    let (ws, _) = tokio_tungstenite::client_async(url, tls)
        .await
        .map_err(|e| format!("ws: {e}"))?;
    Ok(ws)
}

#[tokio::test]
async fn mtls_listener_accepts_only_allowlisted_fingerprint() {
    use tokio_rustls::rustls::pki_types::PrivatePkcs8KeyDer;
    let acceptor = crate::tls::build_node_tls_acceptor().expect("node tls acceptor");
    let hub = silent_hub(11, 30, HashMap::new());
    let certified = rcgen::generate_simple_self_signed(vec!["node-1".to_string()]).unwrap();
    let good_der = certified.cert.der().clone();
    let good_key: tokio_rustls::rustls::pki_types::PrivateKeyDer<'static> =
        tokio_rustls::rustls::pki_types::PrivatePkcs8KeyDer::from(certified.key_pair.serialize_der()).into();
    let good_fp = crate::tls::fingerprint_der(&good_der);
    let handle = crate::node_link::spawn_listener_with_fingerprints(
        hub.clone(),
        "127.0.0.1",
        0,
        acceptor,
        5,
        vec![good_fp.clone()],
    )
    .await
    .expect("spawn mtls node listener");
    let addr = handle.local_addr;

    // A client cert whose fingerprint is NOT allowlisted is rejected.
    let bad = rcgen::generate_simple_self_signed(vec!["intruder".to_string()]).unwrap();
    let bad_der = bad.cert.der().clone();
    let bad_key: tokio_rustls::rustls::pki_types::PrivateKeyDer<'static> =
        tokio_rustls::rustls::pki_types::PrivatePkcs8KeyDer::from(bad.key_pair.serialize_der()).into();
    match connect_node_mtls(addr, bad_der, bad_key).await {
        Err(_) => {}
        Ok(mut ws) => {
            let reg = register_msg("node-1", "boot-bad", TOKEN, NODE_PROTOCOL_VERSION, 0);
            let sent = ws_send(&mut ws, &client_register_envelope(reg)).await;
            let _ = sent;
            let closed = tokio::time::timeout(Duration::from_secs(2), ws.next()).await;
            assert!(
                matches!(closed, Ok(None) | Ok(Some(Err(_))) | Err(_)),
                "disallowed fingerprint must not establish a node session"
            );
            assert!(!hub.is_online("node-1"));
        }
    }

    // The allowlisted identity registers and is accepted.
    let mut ws = connect_node_mtls(addr, good_der, good_key)
        .await
        .expect("allowlisted mTLS client");
    let reg = register_msg("node-1", "boot-good", TOKEN, NODE_PROTOCOL_VERSION, 0);
    ws_send(&mut ws, &client_register_envelope(reg)).await;
    let ack_env = ws_recv(&mut ws).await;
    let Some(Payload::RegisterAck(ack)) = ack_env.payload else {
        panic!("expected RegisterAck");
    };
    assert!(ack.accepted, "reason: {}", ack.reason);
    assert!(hub.is_online("node-1"));
    let _ = ws.close(None).await;
    handle.shutdown().await;
}
