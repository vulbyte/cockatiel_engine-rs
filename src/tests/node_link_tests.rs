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
    load_and_increment_epoch, NodeAddress, NodeHub, NODES_FILE,
    NODE_PROTOCOL_VERSION,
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
    hub.registry().preapprove_node(node_id, "rig", "");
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
        source_module_name: String::new(),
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
        detail: String::new(),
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

#[tokio::test]
async fn remote_build_progress_and_building_recognize_start_op_in_building_state() {
    let hub = silent_hub(7, 30, HashMap::new());
    let (ack, _rx) = register_valid(&hub, 1, "node-1", "boot-1");
    assert!(ack.accepted);
    let op = NodeOperation {
        op_id: "op-build-start".into(),
        kind: NodeOpKind::Start as i32,
        instance_id: "inst-b".into(),
        module_name: "mod".into(),
        node_id: "node-1".into(),
        engine_epoch: 7,
        placement_generation: 1,
        timeout_secs: 60,
        source_module_name: String::new(),
        params: Some(Params::Start(NodeStartParams::default())),
    };
    hub.send_operation("node-1", op).unwrap();
    // No instance state report yet; START progress BUILDING is enough.
    assert!(!hub.remote_instance_building("node-1", "mod"));
    assert_eq!(hub.remote_instance_build_percent("node-1", "mod"), 0);

    for (percent, expected) in [(25u32, 25u32), (64, 64)] {
        hub.handle_envelope(
            "node-1",
            1,
            envelope(Payload::OperationProgress(NodeOperationProgress {
                op_id: "op-build-start".into(),
                state: NodeInstanceState::Building as i32,
                stage: "build".into(),
                detail: String::new(),
                percent,
            })),
        )
        .unwrap();
        assert!(hub.remote_instance_building("node-1", "mod"));
        assert_eq!(hub.remote_instance_build_percent("node-1", "mod"), expected);
    }

    // Once the build finishes and the instance state report says running, the
    // build percent drops to 0 and building turns false.
    hub.handle_envelope(
        "node-1",
        1,
        envelope(Payload::OperationProgress(NodeOperationProgress {
            op_id: "op-build-start".into(),
            state: NodeInstanceState::Running as i32,
            stage: "running".into(),
            detail: String::new(),
            percent: 100,
        })),
    )
    .unwrap();
    assert!(!hub.remote_instance_building("node-1", "mod"));
    assert_eq!(hub.remote_instance_build_percent("node-1", "mod"), 0);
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
            source_module_name: String::new(),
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
    hub.registry().preapprove_node("node-1", "rig", "");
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
            source_module_name: String::new(),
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
    let acceptor = crate::tls::build_node_tls_acceptor().expect("node tls acceptor");
    let hub = silent_hub(11, 30, HashMap::new());
    hub.registry().preapprove_node("node-1", "rig", "");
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


// ── Remote-node connect/approval/placement tests ─────────────────────────

fn node_identity(node_id: &str, name: &str) -> NodeIdentity {
    NodeIdentity {
        node_id: node_id.to_string(),
        node_boot_id: "boot-1".to_string(),
        name: name.to_string(),
        os: "linux".to_string(),
        arch: "x86_64".to_string(),
        node_version: "0.1.0".to_string(),
    }
}

#[test]
fn registry_persists_owner_only_and_reloads_entries() {
    use crate::node_link::NodeRegistry as Reg;
    let dir = std::env::temp_dir().join(format!("cockatiel-nodes-reg-{}", uuid::Uuid::now_v7()));
    std::fs::create_dir_all(&dir).unwrap();
    let registry = Reg::load(&dir);
    let fp = "ab".repeat(32);
    let identity = node_identity("node-p", "rig");
    registry.record_pending(
        "node-p",
        &identity,
        Some(&fp),
        Some(NodeAddress::new("10.0.0.2", 9735)),
    );
    let path = dir.join(NODES_FILE);
    assert!(path.exists(), "nodes.json should be persisted next to config");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600, "nodes.json must be owner-only");
    }
    let reloaded = Reg::load(&dir);
    let entry = reloaded.get("node-p").expect("pending entry reloaded");
    assert!(!entry.approved);
    assert_eq!(entry.fingerprint, fp);
    assert_eq!(entry.address, Some(NodeAddress::new("10.0.0.2", 9735)));
    assert!(entry.pending_since_ms.is_some());
    assert_eq!(reloaded.pending().len(), 1);

    reloaded.approve("node-p").unwrap();
    let reloaded2 = Reg::load(&dir);
    let approved = reloaded2.get("node-p").unwrap();
    assert!(approved.approved);
    assert!(approved.approved_at_ms.is_some());
    assert!(reloaded2.pending().is_empty());

    reloaded2
        .record_pending("node-d", &node_identity("node-d", "deny"), Some(("cd".repeat(32)).as_str()), None);
    reloaded2.deny_and_remove("node-d").unwrap();
    assert!(Reg::load(&dir).get("node-d").is_none());
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn unknown_node_is_pending_then_approved_auto_accepts_with_fingerprint_and_token_checks() {
    let hub = silent_hub(4, 30, HashMap::new());
    let fp = "aa".repeat(32);
    let reg = register_msg("node-new", "boot-1", TOKEN, NODE_PROTOCOL_VERSION, 0);
    let (tx, _rx) = tokio::sync::mpsc::channel(8);
    let ack = hub.register_node_inbound(
        1,
        &reg,
        tx.clone(),
        Some(&fp),
        Some(NodeAddress::new("10.0.0.9", 9735)),
    );
    assert!(!ack.accepted);
    assert_eq!(ack.reason, "pending_approval");
    assert!(!hub.is_online("node-new"));
    let pending = hub.pending_nodes();
    assert_eq!(pending.len(), 1);
    assert_eq!(pending[0].node_id, "node-new");
    assert_eq!(pending[0].fingerprint, fp);
    assert_eq!(pending[0].address, Some(NodeAddress::new("10.0.0.9", 9735)));
    assert!(pending[0].pending_since_ms.is_some());

    let approved = hub.approve_node("node-new").unwrap();
    assert!(approved.approved);
    assert!(hub.pending_nodes().is_empty());

    // Approved but a different certificate fingerprint is still rejected.
    let bad_fp = hub.register_node_inbound(
        2,
        &reg,
        tx.clone(),
        Some(&"bb".repeat(32)),
        Some(NodeAddress::new("10.0.0.9", 9735)),
    );
    assert!(!bad_fp.accepted);
    assert!(bad_fp.reason.contains("fingerprint"), "reason: {}", bad_fp.reason);
    assert!(!hub.is_online("node-new"));

    // Approved + matching fingerprint auto-accepts without re-approval.
    let good = hub.register_node_inbound(
        3,
        &reg,
        tx.clone(),
        Some(&fp),
        Some(NodeAddress::new("10.0.0.9", 9735)),
    );
    assert!(good.accepted, "reason: {}", good.reason);
    assert!(hub.is_online("node-new"));

    // Token still enforced when configured, even for an approved node.
    let mut bad_token = reg.clone();
    bad_token.auth_token = "wrong-token".to_string();
    let rejected = hub.register_node_inbound(4, &bad_token, tx, Some(&fp), None);
    assert!(!rejected.accepted);
    assert!(rejected.reason.contains("auth"), "reason: {}", rejected.reason);
}

#[test]
fn token_is_optional_when_not_configured() {
    let hub = NodeHub::new_with_logger(1, "", 30, 1024 * 1024, HashMap::new(), Some(Arc::new(|_| {})));
    hub.registry().preapprove_node("node-open", "rig", "");
    let (tx, _rx) = tokio::sync::mpsc::channel(8);
    let reg = register_msg("node-open", "boot-1", "", NODE_PROTOCOL_VERSION, 0);
    let ack = hub.register_node_inbound(1, &reg, tx, None, None);
    assert!(ack.accepted, "reason: {}", ack.reason);
    assert!(hub.is_online("node-open"));
}

#[tokio::test]
async fn approve_and_start_placed_modules_sends_start_and_marks_manual_running() {
    let dir = std::env::temp_dir().join(format!("cockatiel-node-start-{}", uuid::Uuid::now_v7()));
    std::fs::create_dir_all(&dir).unwrap();
    let content = r#"{
        "timeline_database_location": "./test.db",
        "timeline_database_backup_location": "./test-backup.db",
        "port": 9734,
        "module_placements": {"tts": "node-1"}
    }"#;
    let config_path = dir.join("config.json");
    std::fs::write(&config_path, content).unwrap();
    let config: crate::config::Config = serde_json::from_str(content).unwrap();
    let config_state = Arc::new(std::sync::Mutex::new(crate::config::ConfigState {
        path: config_path.clone(),
        last_size: content.len() as u32,
        last_modified: None,
        config: config.clone(),
        pin: 0,
        jwt_secret: "test-secret".to_string(),
    }));
    let hub = silent_hub(2, 30, config.module_placements.clone());
    let (ack, mut rx) = register_valid(&hub, 1, "node-1", "boot-1");
    assert!(ack.accepted, "reason: {}", ack.reason);
    let discovered = Arc::new(std::sync::Mutex::new(crate::module_manager::ModuleRegistry::new()));
    let ui_state = Arc::new(std::sync::Mutex::new(crate::EngineState::new()));
    let supervisor: crate::SharedSupervisor =
        Arc::new(std::sync::Mutex::new(crate::supervision::ProcessTable::new()));
    let (started, warnings) = crate::queries::start_placed_modules_for_node(
        &hub,
        &config_state,
        &discovered,
        &ui_state,
        &supervisor,
        "node-1",
    );
    assert_eq!(started, vec!["tts".to_string()]);
    assert!(warnings.is_empty(), "warnings: {warnings:?}");
    assert!(supervisor.lock().unwrap().is_manual_running("tts"));
    let sent = rx.try_recv().expect("START operation sent");
    let Some(Payload::Operation(op)) = sent.payload else {
        panic!("expected operation envelope");
    };
    assert_eq!(op.kind, NodeOpKind::Start as i32);
    assert_eq!(op.module_name, "tts");
    assert_eq!(op.node_id, "node-1");
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn node_list_json_reports_nodes_instances_placements_and_pending() {
    let mut placements = HashMap::new();
    placements.insert("tts".to_string(), "node-a".to_string());
    let hub = silent_hub(2, 30, placements);
    let (ack, _rx) = register_valid(&hub, 1, "node-a", "boot-1");
    assert!(ack.accepted, "reason: {}", ack.reason);
    hub.registry()
        .update_address("node-a", NodeAddress::new("127.0.0.1", 9735));
    hub.record_state_report(
        "node-a",
        1,
        &NodeStateReport {
            seq: 1,
            instances: vec![NodeInstance {
                instance_id: "inst-1".into(),
                module_name: "tts".into(),
                state: NodeInstanceState::Running as i32,
                pid: 123,
                started_at_ms: 0,
                restart_count: 0,
                rss_bytes: 0,
                pss_bytes: 0,
                placement_generation: 1,
            }],
            generated_at_ms: 0,
            engine_epoch: 2,
        },
    )
    .unwrap();
    hub.registry().record_pending(
        "node-p",
        &node_identity("node-p", "pending-rig"),
        Some(&"aa".repeat(32)),
        Some(NodeAddress::new("10.0.0.3", 9735)),
    );
    let config: crate::config::Config = serde_json::from_str(
        r#"{
            "timeline_database_location": "./test.db",
            "timeline_database_backup_location": "./test-backup.db",
            "port": 9734,
            "module_placements": {"tts": "node-a"}
        }"#,
    )
    .unwrap();
    let json = crate::queries::node_list_json(&hub, &config);
    let nodes = json["nodes"].as_array().unwrap();
    let pending = json["pending"].as_array().unwrap();
    assert_eq!(nodes.len(), 2);
    assert_eq!(pending.len(), 1);
    let node_a = nodes.iter().find(|n| n["node_id"] == "node-a").unwrap();
    assert_eq!(node_a["online"], true);
    assert_eq!(node_a["approved"], true);
    assert_eq!(node_a["pending"], false);
    assert_eq!(node_a["address"], "127.0.0.1:9735");
    assert_eq!(node_a["placements"], serde_json::json!(["tts"]));
    assert_eq!(node_a["instances"][0]["instance_id"], "inst-1");
    assert_eq!(node_a["instances"][0]["state"], "running");
    assert_eq!(pending[0]["node_id"], "node-p");
    assert_eq!(pending[0]["pending"], true);
    assert_eq!(pending[0]["fingerprint"], "aa".repeat(32));
}

#[tokio::test]
async fn set_listen_operation_is_sent_and_result_detail_updates_registry_address() {
    let hub = silent_hub(6, 30, HashMap::new());
    hub.registry().preapprove_node("node-1", "rig", "");
    hub.registry()
        .update_address("node-1", NodeAddress::new("10.0.0.5", 9735));
    let (ack, mut rx) = register_valid(&hub, 1, "node-1", "boot-1");
    assert!(ack.accepted, "reason: {}", ack.reason);
    let op_id = "op-listen".to_string();
    hub.send_operation(
        "node-1",
        NodeOperation {
            op_id: op_id.clone(),
            kind: NodeOpKind::SetListen as i32,
            instance_id: String::new(),
            module_name: String::new(),
            node_id: "node-1".to_string(),
            engine_epoch: 6,
            placement_generation: 0,
            timeout_secs: 15,
            source_module_name: String::new(),
            params: Some(Params::SetListen(
                crate::cockatiel_protobuf::NodeListenParams {
                    bind_addr: "0.0.0.0".to_string(),
                    port: 12345,
                    enabled: true,
                },
            )),
        },
    )
    .unwrap();
    let sent = rx.try_recv().expect("SET_LISTEN operation sent");
    let Some(Payload::Operation(op)) = sent.payload else {
        panic!("expected operation envelope");
    };
    assert_eq!(op.kind, NodeOpKind::SetListen as i32);
    match op.params {
        Some(Params::SetListen(p)) => {
            assert_eq!(p.bind_addr, "0.0.0.0");
            assert_eq!(p.port, 12345);
            assert!(p.enabled);
        }
        other => panic!("expected SetListen params, got {other:?}"),
    }

    let result = NodeOperationResult {
        op_id,
        outcome: NodeOpOutcome::Succeeded as i32,
        reason: "listening".to_string(),
        exit_code: 0,
        error_code: String::new(),
        detail: "listening on 0.0.0.0:12345".to_string(),
    };
    hub.handle_envelope(
        "node-1",
        1,
        NodeEnvelope {
            version: NODE_PROTOCOL_VERSION,
            engine_epoch: 6,
            node_id: "node-1".to_string(),
            correlation_id: String::new(),
            seq: 2,
            payload: Some(Payload::OperationResult(result)),
        },
    )
    .unwrap();
    let addr = hub.registry().get("node-1").unwrap().address.unwrap();
    assert_eq!(addr.host, "10.0.0.5", "unspecified bind host keeps known host");
    assert_eq!(addr.port, 12345);
    assert_eq!(
        crate::node_link::parse_listen_detail("listening on [::1]:4444"),
        Some(NodeAddress::new("::1", 4444))
    );
}

fn mock_node_tls_acceptor() -> (tokio_rustls::TlsAcceptor, String) {
    let certified = rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();
    let cert_der = certified.cert.der().clone();
    let fingerprint = crate::tls::fingerprint_der(&cert_der);
    let key: tokio_rustls::rustls::pki_types::PrivateKeyDer<'static> =
        tokio_rustls::rustls::pki_types::PrivatePkcs8KeyDer::from(
            certified.key_pair.serialize_der(),
        )
        .into();
    let provider = Arc::new(
        tokio_rustls::rustls::crypto::aws_lc_rs::default_provider(),
    );
    let config = tokio_rustls::rustls::ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![cert_der], key)
        .unwrap();
    (
        tokio_rustls::TlsAcceptor::from(Arc::new(config)),
        fingerprint,
    )
}

struct MockNode {
    addr: std::net::SocketAddr,
    ack_rx: tokio::sync::oneshot::Receiver<crate::cockatiel_protobuf::NodeRegisterAck>,
    close_tx: tokio::sync::oneshot::Sender<()>,
    task: tokio::task::JoinHandle<()>,
}

async fn spawn_mock_node(node_id: &str, acceptor: tokio_rustls::TlsAcceptor) -> MockNode {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let node_id = node_id.to_string();
    let (ack_tx, ack_rx) = tokio::sync::oneshot::channel();
    let (close_tx, close_rx) = tokio::sync::oneshot::channel();
    let task = tokio::spawn(async move {
        let (stream, _) = listener.accept().await.expect("accept");
        let tls = acceptor.accept(stream).await.expect("node tls accept");
        let mut ws = tokio_tungstenite::accept_async(tls).await.expect("ws accept");
        let reg = NodeEnvelope {
            version: NODE_PROTOCOL_VERSION,
            engine_epoch: 0,
            node_id: String::new(),
            correlation_id: String::new(),
            seq: 1,
            payload: Some(Payload::Register(NodeRegister {
                identity: Some(node_identity(&node_id, "mock-rig")),
                protocol_version: NODE_PROTOCOL_VERSION,
                engine_epoch: 0,
                auth_token: String::new(),
            })),
        };
        ws.send(WsMessage::Binary(reg.encode_to_vec())).await.unwrap();
        let ack = tokio::time::timeout(Duration::from_secs(5), async {
            loop {
                match ws.next().await {
                    Some(Ok(WsMessage::Binary(data))) => {
                        let env = NodeEnvelope::decode(data.as_ref()).expect("decode ack");
                        if let Some(Payload::RegisterAck(ack)) = env.payload {
                            return ack;
                        }
                    }
                    Some(Ok(_)) => {}
                    _ => panic!("mock node closed before RegisterAck"),
                }
            }
        })
        .await
        .expect("ack timeout");
        let _ = ack_tx.send(ack);
        let _ = close_rx.await;
        let _ = ws.close(None).await;
    });
    MockNode {
        addr,
        ack_rx,
        close_tx,
        task,
    }
}

#[tokio::test]
async fn dial_node_auto_trusts_pins_cert_and_registers() {
    let hub = silent_hub(3, 30, HashMap::new());
    let (acceptor, fp) = mock_node_tls_acceptor();
    let mock = spawn_mock_node("dial-node", acceptor).await;
    let dialed = crate::node_link::dial_node(&hub, "127.0.0.1", mock.addr.port(), 5)
        .await
        .expect("dial node");
    assert_eq!(dialed.node_id, "dial-node");
    assert_eq!(dialed.fingerprint, fp);
    assert_eq!(dialed.address.port, mock.addr.port());
    let ack = tokio::time::timeout(Duration::from_secs(5), mock.ack_rx)
        .await
        .expect("ack timeout")
        .expect("ack channel");
    assert!(ack.accepted, "reason: {}", ack.reason);
    assert_eq!(ack.node_id, "dial-node");
    assert_eq!(ack.engine_epoch, 3);
    assert!(hub.is_online("dial-node"));
    let entry = hub.registry().get("dial-node").expect("registry entry");
    assert!(entry.approved);
    assert_eq!(entry.fingerprint, fp);
    assert_eq!(entry.source, "ui_dial");
    assert_eq!(entry.address.unwrap().port, mock.addr.port());
    let _ = mock.close_tx.send(());
    let _ = tokio::time::timeout(Duration::from_secs(2), mock.task).await;
}

#[tokio::test]
async fn dial_node_rejects_changed_certificate_for_already_trusted_node() {
    let hub = silent_hub(3, 30, HashMap::new());
    let (acceptor_a, fp_a) = mock_node_tls_acceptor();
    let mock_a = spawn_mock_node("dial-node", acceptor_a).await;
    let dialed = crate::node_link::dial_node(&hub, "127.0.0.1", mock_a.addr.port(), 5)
        .await
        .expect("first dial");
    assert_eq!(dialed.fingerprint, fp_a);
    let _ = tokio::time::timeout(Duration::from_secs(5), mock_a.ack_rx).await;
    let _ = mock_a.close_tx.send(());
    let _ = tokio::time::timeout(Duration::from_secs(2), mock_a.task).await;

    let (acceptor_b, fp_b) = mock_node_tls_acceptor();
    assert_ne!(fp_a, fp_b);
    let mock_b = spawn_mock_node("dial-node", acceptor_b).await;
    let err = crate::node_link::dial_node(&hub, "127.0.0.1", mock_b.addr.port(), 5)
        .await
        .expect_err("changed cert must be rejected");
    assert!(err.contains("fingerprint mismatch"), "err: {err}");
    let stored = hub.registry().get("dial-node").unwrap();
    assert_eq!(stored.fingerprint, fp_a, "trusted pin must not be overwritten");
    let ack = tokio::time::timeout(Duration::from_secs(5), mock_b.ack_rx)
        .await
        .expect("ack timeout")
        .expect("ack channel");
    assert!(!ack.accepted);
    assert!(ack.reason.contains("fingerprint mismatch"), "reason: {}", ack.reason);
    let _ = mock_b.close_tx.send(());
    let _ = tokio::time::timeout(Duration::from_secs(2), mock_b.task).await;
}

// ── Remote alias / node inventory tests ──────────────────────────────────

fn inventory_module(name: &str, capabilities: &str, manifest: serde_json::Value) -> crate::cockatiel_protobuf::NodeModuleInventory {
    crate::cockatiel_protobuf::NodeModuleInventory {
        module_name: name.to_string(),
        description: format!("{name} module"),
        version: "1.2.3".to_string(),
        capabilities: capabilities.to_string(),
        manifest_json: manifest.to_string(),
        artifact_hash: "sha256:abc".to_string(),
        has_binary: true,
    }
}

fn tts_inventory_module() -> crate::cockatiel_protobuf::NodeModuleInventory {
    inventory_module(
        "tts-rs",
        "inprocess",
        serde_json::json!({
            "name": "tts-rs",
            "description": "TTS module",
            "version": "1.2.3",
            "capabilities": "inprocess",
            "kind": "module",
            "launch_command": "cargo",
            "command_flags": ["run", "--release"],
            "binary": {"linux": {"x86_64": "target/release/tts-rs"}},
            "autostart": true,
            "permissions": ["adapter:send"]
        }),
    )
}

fn report_inventory(
    hub: &NodeHub,
    node_id: &str,
    session: u64,
    epoch: u64,
    modules: Vec<crate::cockatiel_protobuf::NodeModuleInventory>,
) {
    hub.handle_envelope(
        node_id,
        session,
        NodeEnvelope {
            version: NODE_PROTOCOL_VERSION,
            engine_epoch: epoch,
            node_id: node_id.to_string(),
            correlation_id: String::new(),
            seq: 1,
            payload: Some(Payload::Inventory(
                crate::cockatiel_protobuf::NodeInventory {
                    modules,
                    cpu_cores: 4,
                    ram_bytes: 8 * 1024 * 1024 * 1024,
                    labels: Vec::new(),
                },
            )),
        },
    )
    .expect("inventory accepted");
}

fn temp_alias_state() -> (
    std::path::PathBuf,
    Arc<std::sync::Mutex<crate::config::ConfigState>>,
    crate::module_registry::ModuleRegistryPersistence,
) {
    let dir = std::env::temp_dir().join(format!("cockatiel-alias-{}", uuid::Uuid::now_v7()));
    std::fs::create_dir_all(&dir).unwrap();
    let content = r#"{
        "timeline_database_location": "./test.db",
        "timeline_database_backup_location": "./test-backup.db",
        "port": 9734
    }"#;
    let config_path = dir.join("config.json");
    std::fs::write(&config_path, content).unwrap();
    let config: crate::config::Config = serde_json::from_str(content).unwrap();
    let config_state = Arc::new(std::sync::Mutex::new(crate::config::ConfigState {
        path: config_path,
        last_size: content.len() as u32,
        last_modified: None,
        config,
        pin: 0,
        jwt_secret: "test-secret".to_string(),
    }));
    let module_registry = crate::module_registry::ModuleRegistryPersistence::load(&config_state);
    (dir, config_state, module_registry)
}

#[test]
fn node_add_modules_creates_alias_manifest_config_registry_and_start_op() {
    let (dir, config_state, module_registry) = temp_alias_state();
    let hub = silent_hub(2, 30, HashMap::new());
    let (ack, mut rx) = register_valid(&hub, 1, "node-1", "boot-1");
    assert!(ack.accepted, "reason: {}", ack.reason);
    hub.registry().set_name("node-1", "stream-rig");
    hub.registry()
        .update_address("node-1", NodeAddress::new("101.102.103.104", 9735));
    report_inventory(&hub, "node-1", 1, 2, vec![tts_inventory_module()]);
    let discovered = Arc::new(std::sync::Mutex::new(
        crate::module_manager::ModuleRegistry::new(),
    ));
    let ui_state = Arc::new(std::sync::Mutex::new(crate::EngineState::new()));
    let supervisor: crate::SharedSupervisor =
        Arc::new(std::sync::Mutex::new(crate::supervision::ProcessTable::new()));

    let outcome = crate::queries::add_node_modules(
        &hub,
        &config_state,
        &module_registry,
        &discovered,
        &ui_state,
        &supervisor,
        "node-1",
        None,
        &["tts-rs".to_string()],
        &Default::default(),
        true,
    )
    .expect("add modules succeeds");
    assert_eq!(outcome.system_name, "stream-rig");
    assert_eq!(outcome.added, vec!["stream-rig-tts-rs".to_string()]);
    assert_eq!(outcome.started, vec!["stream-rig-tts-rs".to_string()]);
    assert!(outcome.skipped.is_empty(), "skipped: {:?}", outcome.skipped);
    assert!(outcome.warnings.is_empty(), "warnings: {:?}", outcome.warnings);

    let alias = "stream-rig-tts-rs";
    // Synthetic manifest on disk.
    let manifest_path = dir
        .join(crate::remote_modules::REMOTE_MODULES_DIR)
        .join(alias)
        .join("cockatiel_module_info.json");
    let manifest: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&manifest_path).unwrap()).unwrap();
    assert_eq!(manifest["name"], alias);
    assert_eq!(manifest["kind"], "module");
    assert_eq!(manifest["capabilities"], "inprocess");
    assert_eq!(manifest["launch_command"], "");
    assert!(manifest["binary"].is_null());
    assert_eq!(manifest["permissions"], serde_json::json!(["adapter:send"]));
    assert_eq!(manifest["color"], "#7dff81");

    // Discovered first-class module + auto-approved in modules.json.
    assert!(discovered.lock().unwrap().get(alias).is_some());
    let reg_entry = module_registry.find(alias).expect("modules.json entry");
    assert!(reg_entry.auto_auth);
    assert_eq!(reg_entry.position, "inprocess");
    assert_eq!(reg_entry.priority, 100);

    // Config placement, pipeline list and profile membership.
    let cfg = crate::config::get_config(&config_state);
    assert_eq!(cfg.module_placements.get(alias).map(String::as_str), Some("node-1"));
    assert!(cfg.inprocess_modules.iter().any(|m| m.name == alias && m.priority == 100));
    assert!(cfg.profiles.not_live.modules.iter().any(|m| m == alias));
    assert!(cfg.profiles.currently_live.modules.iter().any(|m| m == alias));

    // remote_modules.json persisted owner-only and maps alias -> source.
    let mapping_path = dir.join(crate::remote_modules::REMOTE_MODULES_FILE);
    let mapping: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&mapping_path).unwrap()).unwrap();
    assert_eq!(mapping[alias]["node_id"], "node-1");
    assert_eq!(mapping[alias]["source_module_name"], "tts-rs");
    assert_eq!(mapping[alias]["system_name"], "stream-rig");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(&mapping_path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600, "remote_modules.json must be owner-only");
    }

    // START operation carries alias identity + original source manifest name.
    let sent = rx.try_recv().expect("START operation sent");
    let Some(Payload::Operation(op)) = sent.payload else {
        panic!("expected operation envelope");
    };
    assert_eq!(op.kind, NodeOpKind::Start as i32);
    assert_eq!(op.module_name, alias);
    assert_eq!(op.source_module_name, "tts-rs");
    assert!(supervisor.lock().unwrap().is_manual_running(alias));

    // Simulated restart: remove the synthetic manifest dir, then restore from
    // remote_modules.json into a fresh discovered registry.
    std::fs::remove_dir_all(dir.join(crate::remote_modules::REMOTE_MODULES_DIR).join(alias)).unwrap();
    let fresh_discovered = Arc::new(std::sync::Mutex::new(
        crate::module_manager::ModuleRegistry::new(),
    ));
    let fresh_persist = crate::module_registry::ModuleRegistryPersistence::load(&config_state);
    let restored = crate::remote_modules::restore_on_startup(
        &dir,
        &config_state,
        &fresh_discovered,
        &fresh_persist,
    );
    assert_eq!(restored, vec![alias.to_string()]);
    assert!(manifest_path.is_file(), "manifest restored");
    assert!(fresh_discovered.lock().unwrap().get(alias).is_some());
    assert!(fresh_persist.find(alias).map(|m| m.auto_auth).unwrap_or(false));
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn node_add_modules_sanitizes_system_name_and_dedups_aliases() {
    let (dir, config_state, module_registry) = temp_alias_state();
    let hub = silent_hub(2, 30, HashMap::new());
    let (ack, _rx) = register_valid(&hub, 1, "node-1", "boot-1");
    assert!(ack.accepted);
    report_inventory(&hub, "node-1", 1, 2, vec![tts_inventory_module()]);
    let discovered = Arc::new(std::sync::Mutex::new(
        crate::module_manager::ModuleRegistry::new(),
    ));
    let ui_state = Arc::new(std::sync::Mutex::new(crate::EngineState::new()));
    let supervisor: crate::SharedSupervisor =
        Arc::new(std::sync::Mutex::new(crate::supervision::ProcessTable::new()));

    let first = crate::queries::add_node_modules(
        &hub,
        &config_state,
        &module_registry,
        &discovered,
        &ui_state,
        &supervisor,
        "node-1",
        Some("  Stream Rig / 01  "),
        &["tts-rs".to_string()],
        &Default::default(),
        false,
    )
    .unwrap();
    assert_eq!(first.system_name, "stream-rig-01");
    assert_eq!(first.added, vec!["stream-rig-01-tts-rs".to_string()]);
    assert!(first.started.is_empty());

    let second = crate::queries::add_node_modules(
        &hub,
        &config_state,
        &module_registry,
        &discovered,
        &ui_state,
        &supervisor,
        "node-1",
        Some("  Stream Rig / 01  "),
        &[
            "tts-rs".to_string(),
            "../escape".to_string(),
            "missing-module".to_string(),
        ],
        &Default::default(),
        false,
    )
    .unwrap();
    assert!(second.added.is_empty());
    assert!(
        second.skipped.iter().any(|s| s.contains("already added")),
        "skipped: {:?}",
        second.skipped
    );
    assert!(second.skipped.iter().any(|s| s.contains("invalid source")));
    assert!(second.skipped.iter().any(|s| s.contains("not in node inventory")));

    // A system name that sanitizes to nothing is rejected.
    let err = crate::queries::add_node_modules(
        &hub,
        &config_state,
        &module_registry,
        &discovered,
        &ui_state,
        &supervisor,
        "node-1",
        Some("../.."),
        &["tts-rs".to_string()],
        &Default::default(),
        false,
    )
    .err()
    .expect("invalid system name rejected");
    assert!(err.contains("invalid system_name"));
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn node_add_modules_offline_persists_alias_and_warns_start_skipped() {
    let (dir, config_state, module_registry) = temp_alias_state();
    let hub = silent_hub(2, 30, HashMap::new());
    let (ack, _rx) = register_valid(&hub, 1, "node-1", "boot-1");
    assert!(ack.accepted);
    hub.registry().set_name("node-1", "rig");
    report_inventory(&hub, "node-1", 1, 2, vec![tts_inventory_module()]);
    // Expire the lease while keeping the hub record (and cached inventory).
    hub.expire_leases(crate::node_link::now_ms() + 60_000);
    assert!(!hub.is_online("node-1"));
    let discovered = Arc::new(std::sync::Mutex::new(
        crate::module_manager::ModuleRegistry::new(),
    ));
    let ui_state = Arc::new(std::sync::Mutex::new(crate::EngineState::new()));
    let supervisor: crate::SharedSupervisor =
        Arc::new(std::sync::Mutex::new(crate::supervision::ProcessTable::new()));

    let outcome = crate::queries::add_node_modules(
        &hub,
        &config_state,
        &module_registry,
        &discovered,
        &ui_state,
        &supervisor,
        "node-1",
        None,
        &["tts-rs".to_string()],
        &Default::default(),
        true,
    )
    .unwrap();
    assert_eq!(outcome.added, vec!["rig-tts-rs".to_string()]);
    assert!(outcome.started.is_empty());
    assert!(outcome.warnings.iter().any(|w| w.contains("offline")));
    assert!(crate::config::get_config(&config_state)
        .module_placements
        .contains_key("rig-tts-rs"));
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn node_connect_response_and_node_list_expose_node_inventory() {
    let hub = silent_hub(2, 30, HashMap::new());
    let (ack, _rx) = register_valid(&hub, 1, "node-1", "boot-1");
    assert!(ack.accepted);
    hub.registry().set_name("node-1", "stream-rig");
    report_inventory(&hub, "node-1", 1, 2, vec![tts_inventory_module()]);

    let connect = crate::queries::node_connect_response_json(
        &hub,
        "node-1",
        "127.0.0.1:9735",
        "fp",
        Vec::new(),
        Vec::new(),
        Vec::new(),
        Vec::new(),
        Vec::new(),
    );
    assert_eq!(connect["node_id"], "node-1");
    assert_eq!(connect["name"], "stream-rig");
    assert_eq!(connect["online"], true);
    assert_eq!(connect["modules"][0]["name"], "tts-rs");
    assert_eq!(connect["modules"][0]["module_name"], "tts-rs");
    assert_eq!(connect["modules"][0]["version"], "1.2.3");
    assert_eq!(connect["modules"][0]["capabilities"], "inprocess");
    assert_eq!(connect["modules"][0]["has_binary"], true);

    let config: crate::config::Config = serde_json::from_str(
        r#"{
            "timeline_database_location": "./test.db",
            "timeline_database_backup_location": "./test-backup.db",
            "port": 9734
        }"#,
    )
    .unwrap();
    let list = crate::queries::node_list_json(&hub, &config);
    let node = &list["nodes"][0];
    assert_eq!(node["modules"][0]["name"], "tts-rs");
    assert_eq!(node["available_modules"][0]["module_name"], "tts-rs");
    assert_eq!(node["available_modules"][0]["has_binary"], true);
}

#[test]
fn cleanup_remote_alias_removes_mapping_manifest_discovered_and_config_lists() {
    let (dir, config_state, module_registry) = temp_alias_state();
    let hub = silent_hub(2, 30, HashMap::new());
    let (ack, _rx) = register_valid(&hub, 1, "node-1", "boot-1");
    assert!(ack.accepted);
    report_inventory(&hub, "node-1", 1, 2, vec![tts_inventory_module()]);
    let discovered = Arc::new(std::sync::Mutex::new(
        crate::module_manager::ModuleRegistry::new(),
    ));
    let ui_state = Arc::new(std::sync::Mutex::new(crate::EngineState::new()));
    let supervisor: crate::SharedSupervisor =
        Arc::new(std::sync::Mutex::new(crate::supervision::ProcessTable::new()));
    crate::queries::add_node_modules(
        &hub,
        &config_state,
        &module_registry,
        &discovered,
        &ui_state,
        &supervisor,
        "node-1",
        Some("rig"),
        &["tts-rs".to_string()],
        &Default::default(),
        false,
    )
    .unwrap();
    let alias = "rig-tts-rs";
    let removed = crate::queries::cleanup_remote_alias(
        &dir,
        alias,
        &config_state,
        &discovered,
        &module_registry,
    );
    assert!(removed.is_some());
    assert!(discovered.lock().unwrap().get(alias).is_none());
    assert!(module_registry.find(alias).is_none());
    assert!(!dir.join(crate::remote_modules::REMOTE_MODULES_DIR).join(alias).exists());
    let cfg = crate::config::get_config(&config_state);
    assert!(!cfg.module_placements.contains_key(alias));
    assert!(!cfg.inprocess_modules.iter().any(|m| m.name == alias));
    assert!(!cfg.profiles.not_live.modules.iter().any(|m| m == alias));
    assert!(!cfg.profiles.currently_live.modules.iter().any(|m| m == alias));
    let _ = std::fs::remove_dir_all(&dir);
}

fn seed_local_source_in_config(
    config_state: &Arc<std::sync::Mutex<crate::config::ConfigState>>,
    source: &str,
) {
    crate::config::update_config(config_state, |cfg| {
        for list in [
            &mut cfg.inputs,
            &mut cfg.preprocess_modules,
            &mut cfg.inprocess_modules,
            &mut cfg.postprocess_modules,
        ] {
            if !list.iter().any(|e| e.name == source) {
                list.push(crate::ModuleEntry {
                    name: source.to_string(),
                    priority: 50,
                });
            }
        }
        cfg.profiles.not_live.modules.push(source.to_string());
        cfg.profiles.currently_live.modules.push(source.to_string());
        let mut custom = crate::config::ProfileDef::default();
        custom.modules.push(source.to_string());
        cfg.profiles.custom.insert("custom".to_string(), custom);
    });
}

#[test]
fn node_add_modules_suppresses_local_source_in_pipeline_and_profiles() {
    let (dir, config_state, module_registry) = temp_alias_state();
    let source = "tts-rs";
    let alias = "rig-tts-rs";
    let local_manifest_dir = dir.join("modules").join(source);
    std::fs::create_dir_all(&local_manifest_dir).unwrap();
    std::fs::write(
        local_manifest_dir.join("cockatiel_module_info.json"),
        r#"{"name":"tts-rs","capabilities":"inprocess"}"#,
    )
    .unwrap();
    seed_local_source_in_config(&config_state, source);
    let hub = silent_hub(2, 30, HashMap::new());
    let (ack, _rx) = register_valid(&hub, 1, "node-1", "boot-1");
    assert!(ack.accepted);
    report_inventory(&hub, "node-1", 1, 2, vec![tts_inventory_module()]);
    let discovered = Arc::new(std::sync::Mutex::new(
        crate::module_manager::ModuleRegistry::new(),
    ));
    let ui_state = Arc::new(std::sync::Mutex::new(crate::EngineState::new()));
    let supervisor: crate::SharedSupervisor =
        Arc::new(std::sync::Mutex::new(crate::supervision::ProcessTable::new()));
    supervisor.lock().unwrap().mark_manual_running(source);

    let outcome = crate::queries::add_node_modules(
        &hub,
        &config_state,
        &module_registry,
        &discovered,
        &ui_state,
        &supervisor,
        "node-1",
        Some("rig"),
        &[source.to_string()],
        &Default::default(),
        false,
    )
    .expect("add modules succeeds");
    assert_eq!(outcome.added, vec![alias.to_string()]);

    let cfg = crate::config::get_config(&config_state);
    for list in [
        &cfg.inputs,
        &cfg.preprocess_modules,
        &cfg.inprocess_modules,
        &cfg.postprocess_modules,
    ] {
        assert!(!list.iter().any(|e| e.name == source), "source removed from ordering");
    }
    assert!(!cfg.profiles.not_live.modules.iter().any(|m| m == source));
    assert!(!cfg.profiles.currently_live.modules.iter().any(|m| m == source));
    assert!(!cfg
        .profiles
        .custom
        .values()
        .any(|d| d.modules.iter().any(|m| m == source)));

    // The alias itself is untouched (present in its stage/profile).
    assert!(cfg.inprocess_modules.iter().any(|e| e.name == alias));
    assert!(cfg.profiles.not_live.modules.iter().any(|m| m == alias));
    assert!(cfg.profiles.currently_live.modules.iter().any(|m| m == alias));
    assert_eq!(
        cfg.module_placements.get(alias).map(String::as_str),
        Some("node-1")
    );
    assert!(!supervisor.lock().unwrap().is_manual_running(source));
    assert!(
        local_manifest_dir
            .join("cockatiel_module_info.json")
            .is_file(),
        "the local source manifest must stay on disk"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn node_add_modules_does_not_suppress_source_placed_remotely() {
    let (dir, config_state, module_registry) = temp_alias_state();
    let source = "tts-rs";
    seed_local_source_in_config(&config_state, source);
    crate::config::update_config(&config_state, |cfg| {
        cfg.module_placements
            .insert(source.to_string(), "legacy-node".to_string());
    });
    let hub = silent_hub(2, 30, HashMap::new());
    let (ack, _rx) = register_valid(&hub, 1, "node-1", "boot-1");
    assert!(ack.accepted);
    report_inventory(&hub, "node-1", 1, 2, vec![tts_inventory_module()]);
    let discovered = Arc::new(std::sync::Mutex::new(
        crate::module_manager::ModuleRegistry::new(),
    ));
    let ui_state = Arc::new(std::sync::Mutex::new(crate::EngineState::new()));
    let supervisor: crate::SharedSupervisor =
        Arc::new(std::sync::Mutex::new(crate::supervision::ProcessTable::new()));

    crate::queries::add_node_modules(
        &hub,
        &config_state,
        &module_registry,
        &discovered,
        &ui_state,
        &supervisor,
        "node-1",
        Some("rig"),
        &[source.to_string()],
        &Default::default(),
        false,
    )
    .expect("add modules succeeds");

    let cfg = crate::config::get_config(&config_state);
    assert!(cfg.inprocess_modules.iter().any(|e| e.name == source));
    assert!(cfg.profiles.not_live.modules.iter().any(|m| m == source));
    assert!(cfg.profiles.currently_live.modules.iter().any(|m| m == source));
    assert!(cfg
        .profiles
        .custom
        .values()
        .any(|d| d.modules.iter().any(|m| m == source)));
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn restore_on_startup_suppresses_local_source_for_restored_alias() {
    let (dir, config_state, module_registry) = temp_alias_state();
    let source = "tts-rs";
    let alias = "rig-tts-rs";
    let hub = silent_hub(2, 30, HashMap::new());
    let (ack, _rx) = register_valid(&hub, 1, "node-1", "boot-1");
    assert!(ack.accepted);
    report_inventory(&hub, "node-1", 1, 2, vec![tts_inventory_module()]);
    let discovered = Arc::new(std::sync::Mutex::new(
        crate::module_manager::ModuleRegistry::new(),
    ));
    let ui_state = Arc::new(std::sync::Mutex::new(crate::EngineState::new()));
    let supervisor: crate::SharedSupervisor =
        Arc::new(std::sync::Mutex::new(crate::supervision::ProcessTable::new()));
    crate::queries::add_node_modules(
        &hub,
        &config_state,
        &module_registry,
        &discovered,
        &ui_state,
        &supervisor,
        "node-1",
        Some("rig"),
        &[source.to_string()],
        &Default::default(),
        false,
    )
    .unwrap();
    // Simulate a pre-fix config that still lists the local source.
    seed_local_source_in_config(&config_state, source);

    let fresh_discovered = Arc::new(std::sync::Mutex::new(
        crate::module_manager::ModuleRegistry::new(),
    ));
    let fresh_persist = crate::module_registry::ModuleRegistryPersistence::load(&config_state);
    let restored = crate::remote_modules::restore_on_startup(
        &dir,
        &config_state,
        &fresh_discovered,
        &fresh_persist,
    );
    assert_eq!(restored, vec![alias.to_string()]);

    let cfg = crate::config::get_config(&config_state);
    for list in [
        &cfg.inputs,
        &cfg.preprocess_modules,
        &cfg.inprocess_modules,
        &cfg.postprocess_modules,
    ] {
        assert!(!list.iter().any(|e| e.name == source));
    }
    assert!(cfg.inprocess_modules.iter().any(|e| e.name == alias));
    assert!(cfg.profiles.not_live.modules.iter().any(|m| m == alias));
    assert!(cfg.profiles.currently_live.modules.iter().any(|m| m == alias));
    assert!(!cfg.profiles.not_live.modules.iter().any(|m| m == source));
    assert!(!cfg.profiles.currently_live.modules.iter().any(|m| m == source));
    assert!(!cfg
        .profiles
        .custom
        .values()
        .any(|d| d.modules.iter().any(|m| m == source)));
    let _ = std::fs::remove_dir_all(&dir);
}


#[test]
fn node_add_modules_re_add_same_alias_is_fully_idempotent() {
    let (dir, config_state, module_registry) = temp_alias_state();
    let hub = silent_hub(2, 30, HashMap::new());
    let (ack, _rx) = register_valid(&hub, 1, "node-1", "boot-1");
    assert!(ack.accepted);
    hub.registry().set_name("node-1", "rig");
    report_inventory(&hub, "node-1", 1, 2, vec![tts_inventory_module()]);
    let discovered = Arc::new(std::sync::Mutex::new(
        crate::module_manager::ModuleRegistry::new(),
    ));
    let ui_state = Arc::new(std::sync::Mutex::new(crate::EngineState::new()));
    let supervisor: crate::SharedSupervisor =
        Arc::new(std::sync::Mutex::new(crate::supervision::ProcessTable::new()));

    let first = crate::queries::add_node_modules(
        &hub,
        &config_state,
        &module_registry,
        &discovered,
        &ui_state,
        &supervisor,
        "node-1",
        None,
        &["tts-rs".to_string()],
        &Default::default(),
        false,
    )
    .unwrap();
    assert_eq!(first.added, vec!["rig-tts-rs".to_string()]);
    for _ in 0..2 {
        let repeat = crate::queries::add_node_modules(
            &hub,
            &config_state,
            &module_registry,
            &discovered,
            &ui_state,
            &supervisor,
            "node-1",
            None,
            &["tts-rs".to_string()],
        &Default::default(),
            false,
        )
        .unwrap();
        assert!(repeat.added.is_empty());
        assert!(
            repeat
                .skipped
                .iter()
                .any(|s| s == "rig-tts-rs: already added"),
            "skipped: {:?}",
            repeat.skipped
        );
    }

    let alias = "rig-tts-rs";
    let map = crate::remote_modules::load(&dir);
    assert_eq!(map.len(), 1);
    assert!(map.contains_key(alias));
    let cfg = crate::config::get_config(&config_state);
    let total_alias_entries: usize = [
        &cfg.inputs,
        &cfg.preprocess_modules,
        &cfg.inprocess_modules,
        &cfg.postprocess_modules,
    ]
    .iter()
    .map(|list| list.iter().filter(|m| m.name == alias).count())
    .sum();
    assert_eq!(total_alias_entries, 1);
    assert_eq!(cfg.module_placements.len(), 1);
    assert_eq!(
        cfg.profiles
            .not_live
            .modules
            .iter()
            .filter(|m| m.as_str() == alias)
            .count(),
        1
    );
    assert_eq!(
        cfg.profiles
            .currently_live
            .modules
            .iter()
            .filter(|m| m.as_str() == alias)
            .count(),
        1
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn node_add_modules_reports_existing_alias_for_changed_system_name_or_node() {
    let (dir, config_state, module_registry) = temp_alias_state();
    let hub = silent_hub(2, 30, HashMap::new());
    let (ack, _rx) = register_valid(&hub, 1, "node-1", "boot-1");
    assert!(ack.accepted);
    let (ack2, _rx2) = register_valid(&hub, 2, "node-2", "boot-2");
    assert!(ack2.accepted);
    report_inventory(&hub, "node-1", 1, 2, vec![tts_inventory_module()]);
    report_inventory(&hub, "node-2", 2, 2, vec![tts_inventory_module()]);
    let discovered = Arc::new(std::sync::Mutex::new(
        crate::module_manager::ModuleRegistry::new(),
    ));
    let ui_state = Arc::new(std::sync::Mutex::new(crate::EngineState::new()));
    let supervisor: crate::SharedSupervisor =
        Arc::new(std::sync::Mutex::new(crate::supervision::ProcessTable::new()));

    let first = crate::queries::add_node_modules(
        &hub,
        &config_state,
        &module_registry,
        &discovered,
        &ui_state,
        &supervisor,
        "node-1",
        Some("rig"),
        &["tts-rs".to_string()],
        &Default::default(),
        false,
    )
    .unwrap();
    assert_eq!(first.added, vec!["rig-tts-rs".to_string()]);

    // Same node, changed system name → must not create a second alias.
    let renamed = crate::queries::add_node_modules(
        &hub,
        &config_state,
        &module_registry,
        &discovered,
        &ui_state,
        &supervisor,
        "node-1",
        Some("other"),
        &["tts-rs".to_string()],
        &Default::default(),
        false,
    )
    .unwrap();
    assert!(renamed.added.is_empty());
    assert!(
        renamed
            .skipped
            .iter()
            .any(|s| s == "other-tts-rs: already added as rig-tts-rs"),
        "skipped: {:?}",
        renamed.skipped
    );

    // Different node, same source → also skipped with the existing alias.
    let other_node = crate::queries::add_node_modules(
        &hub,
        &config_state,
        &module_registry,
        &discovered,
        &ui_state,
        &supervisor,
        "node-2",
        Some("rig2"),
        &["tts-rs".to_string()],
        &Default::default(),
        false,
    )
    .unwrap();
    assert!(other_node.added.is_empty());
    assert!(
        other_node
            .skipped
            .iter()
            .any(|s| s == "rig2-tts-rs: already added as rig-tts-rs"),
        "skipped: {:?}",
        other_node.skipped
    );

    let map = crate::remote_modules::load(&dir);
    assert_eq!(map.len(), 1);
    assert!(map.contains_key("rig-tts-rs"));
    assert_eq!(
        map["rig-tts-rs"].source_module_name, "tts-rs",
        "existing mapping untouched"
    );
    assert_eq!(map["rig-tts-rs"].node_id, "node-1");
    let cfg = crate::config::get_config(&config_state);
    assert!(!cfg.module_placements.contains_key("other-tts-rs"));
    assert!(!cfg.module_placements.contains_key("rig2-tts-rs"));
    assert!(!cfg.inprocess_modules.iter().any(|m| m.name == "other-tts-rs"));
    assert!(!cfg.inprocess_modules.iter().any(|m| m.name == "rig2-tts-rs"));
    assert_eq!(cfg.module_placements.len(), 1);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn restore_on_startup_skips_duplicate_alias_for_same_source() {
    let (dir, config_state, module_registry) = temp_alias_state();
    let hub = silent_hub(2, 30, HashMap::new());
    let (ack, _rx) = register_valid(&hub, 1, "node-1", "boot-1");
    assert!(ack.accepted);
    report_inventory(&hub, "node-1", 1, 2, vec![tts_inventory_module()]);
    let discovered = Arc::new(std::sync::Mutex::new(
        crate::module_manager::ModuleRegistry::new(),
    ));
    let ui_state = Arc::new(std::sync::Mutex::new(crate::EngineState::new()));
    let supervisor: crate::SharedSupervisor =
        Arc::new(std::sync::Mutex::new(crate::supervision::ProcessTable::new()));
    crate::queries::add_node_modules(
        &hub,
        &config_state,
        &module_registry,
        &discovered,
        &ui_state,
        &supervisor,
        "node-1",
        Some("rig"),
        &["tts-rs".to_string()],
        &Default::default(),
        false,
    )
    .unwrap();
    // Simulate a legacy duplicate mapping for the same source under another alias.
    let mut map = crate::remote_modules::load(&dir);
    let mut dup = map["rig-tts-rs"].clone();
    dup.system_name = "old".to_string();
    if let Some(obj) = dup.manifest.as_object_mut() {
        obj.insert("name".to_string(), serde_json::json!("old-tts-rs"));
    }
    map.insert("old-tts-rs".to_string(), dup);
    crate::remote_modules::save(&dir, &map).unwrap();

    let fresh_discovered = Arc::new(std::sync::Mutex::new(
        crate::module_manager::ModuleRegistry::new(),
    ));
    let fresh_persist = crate::module_registry::ModuleRegistryPersistence::load(&config_state);
    let restored = crate::remote_modules::restore_on_startup(
        &dir,
        &config_state,
        &fresh_discovered,
        &fresh_persist,
    );
    assert_eq!(restored, vec!["rig-tts-rs".to_string()]);
    assert!(fresh_discovered.lock().unwrap().get("rig-tts-rs").is_some());
    assert!(fresh_discovered.lock().unwrap().get("old-tts-rs").is_none());
    assert!(!dir
        .join(crate::remote_modules::REMOTE_MODULES_DIR)
        .join("old-tts-rs")
        .exists());
    // The duplicate mapping is not deleted automatically.
    assert!(crate::remote_modules::load(&dir).contains_key("old-tts-rs"));

    let cfg = crate::config::get_config(&config_state);
    assert_eq!(
        cfg.inprocess_modules
            .iter()
            .filter(|m| m.name == "rig-tts-rs")
            .count(),
        1
    );
    assert_eq!(
        cfg.profiles
            .not_live
            .modules
            .iter()
            .filter(|m| m.as_str() == "rig-tts-rs")
            .count(),
        1
    );
    let _ = std::fs::remove_dir_all(&dir);
}
