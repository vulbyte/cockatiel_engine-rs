//! End-to-end test for the optional iroh node transport: two local endpoints
//! with `RelayMode::Disabled` (no n0 DNS/relay), one bi-stream tunnelled into
//! the normal node-link WSS listener, carrying real NodeEnvelope frames.

use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;

use futures_util::{SinkExt, StreamExt};
use iroh::{Endpoint, EndpointAddr, RelayMode, SecretKey, endpoint::presets};
use prost::Message;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio_rustls::TlsConnector;
use tokio_rustls::rustls::pki_types::ServerName;
use tokio_tungstenite::tungstenite::Message as WsMessage;
use tokio_tungstenite::tungstenite::client::IntoClientRequest;
use tokio_tungstenite::{WebSocketStream, client_async};

use crate::cockatiel_protobuf::{
    node_envelope::Payload, node_operation::Params, NodeEnvelope, NodeHeartbeat, NodeIdentity,
    NodeOpKind, NodeOperation, NodeOperationAck, NodeOpOutcome, NodeRegister, NodeStartParams,
};
use crate::node_link::{NodeHub, NODE_PROTOCOL_VERSION};
use crate::iroh_transport::{ALPN, IrohTransportConfig, spawn_transport};

const TOKEN: &str = "iroh-node-secret-token";

fn silent_hub(epoch: u64) -> NodeHub {
    NodeHub::new_with_logger(
        epoch,
        TOKEN,
        30,
        4 * 1024 * 1024,
        HashMap::new(),
        Some(Arc::new(|_| {})),
    )
}

async fn ws_send<S>(ws: &mut WebSocketStream<S>, env: &NodeEnvelope)
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    ws.send(WsMessage::Binary(env.encode_to_vec()))
        .await
        .unwrap();
}

async fn ws_recv<S>(ws: &mut WebSocketStream<S>) -> NodeEnvelope
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    loop {
        let msg = tokio::time::timeout(Duration::from_secs(10), ws.next())
            .await
            .expect("timed out waiting for node frame")
            .expect("connection closed")
            .expect("websocket read error");
        if let WsMessage::Binary(data) = msg {
            return NodeEnvelope::decode(data.as_ref()).expect("decode envelope");
        }
    }
}

#[tokio::test]
async fn iroh_tunnel_carries_register_heartbeat_and_operation() {
    let (acceptor, _) = crate::tls::build_tls_acceptor().expect("tls acceptor");
    let hub = silent_hub(17);
    hub.registry().preapprove_node("node-iroh", "rig", "");
    let listener = crate::node_link::spawn_listener(
        hub.clone(),
        "127.0.0.1",
        0,
        acceptor,
        5,
    )
    .await
    .expect("spawn node listener");
    let node_port = listener.local_addr.port();

    let dir = std::env::temp_dir().join(format!(
        "cockatiel-iroh-transport-{}",
        uuid::Uuid::now_v7()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    let cfg = IrohTransportConfig {
        enabled: true,
        key_path: dir.join("iroh_engine_key"),
        ticket_path: dir.join("iroh_engine_ticket"),
        bind_addr: Some("127.0.0.1:0".parse().unwrap()),
        relay_url: None,
        relay_ca: None,
        relay_bind: None,
        relay_http_bind: None,
        relay_tls_cert: None,
        relay_tls_key: None,
        relay_allowed_endpoints: Vec::new(),
    };
    let transport = spawn_transport(
        &cfg,
        listener.local_addr,
        Arc::new(|_| {}),
    )
    .await
    .expect("spawn iroh transport");

    let ticket_raw = std::fs::read_to_string(&transport.ticket_path).expect("ticket file");
    let ticket: EndpointAddr = serde_json::from_str(&ticket_raw).expect("ticket json");
    assert_eq!(ticket.id, transport.endpoint_addr.id);
    assert!(ticket.ip_addrs().next().is_some(), "ticket has direct addr");

    // Node-side endpoint: presets::Minimal + RelayMode::Disabled => no n0 DNS.
    let node_ep = Endpoint::builder(presets::Minimal)
        .secret_key(SecretKey::generate())
        .alpns(vec![ALPN.to_vec()])
        .relay_mode(RelayMode::Disabled)
        .bind()
        .await
        .expect("bind node iroh endpoint");
    let conn = tokio::time::timeout(
        Duration::from_secs(10),
        node_ep.connect(ticket, ALPN),
    )
    .await
    .expect("iroh connect timed out")
    .expect("iroh connect failed");
    let (send, recv) = conn.open_bi().await.expect("open bi");
    let io = tokio::io::join(recv, send);

    // Existing pinned-TLS WSS session over the iroh byte tunnel.
    let cert_bytes = std::fs::read(crate::tls::cert_path()).expect("engine tls cert");
    let mut reader = std::io::BufReader::new(cert_bytes.as_slice());
    let cert = rustls_pemfile::certs(&mut reader)
        .next()
        .expect("cert entry")
        .expect("valid cert");
    let mut roots = tokio_rustls::rustls::RootCertStore::empty();
    roots.add(cert).unwrap();
    let client_config = tokio_rustls::rustls::ClientConfig::builder()
        .with_root_certificates(roots)
        .with_no_client_auth();
    let connector = TlsConnector::from(Arc::new(client_config));
    let tls = tokio::time::timeout(
        Duration::from_secs(10),
        connector.connect(ServerName::try_from("localhost".to_string()).unwrap(), io),
    )
    .await
    .expect("tls handshake timeout")
    .expect("tls handshake");
    let request = format!("wss://localhost:{node_port}/")
        .into_client_request()
        .unwrap();
    let (mut ws, _) = client_async(request, tls).await.expect("ws handshake");

    let register = NodeRegister {
        identity: Some(NodeIdentity {
            node_id: "node-iroh".to_string(),
            node_boot_id: "boot-iroh".to_string(),
            name: "rig".to_string(),
            os: "linux".to_string(),
            arch: "x86_64".to_string(),
            node_version: "0.1.0".to_string(),
        }),
        protocol_version: NODE_PROTOCOL_VERSION,
        engine_epoch: 0,
        auth_token: TOKEN.to_string(),
    };
    ws_send(
        &mut ws,
        &NodeEnvelope {
            version: NODE_PROTOCOL_VERSION,
            engine_epoch: 0,
            node_id: String::new(),
            correlation_id: String::new(),
            seq: 1,
            payload: Some(Payload::Register(register)),
        },
    )
    .await;
    let ack_env = ws_recv(&mut ws).await;
    let Some(Payload::RegisterAck(ack)) = ack_env.payload else {
        panic!("expected RegisterAck");
    };
    assert!(ack.accepted, "reason: {}", ack.reason);
    assert_eq!(ack.engine_epoch, 17);
    assert!(hub.is_online("node-iroh"));

    let hb = NodeEnvelope {
        version: NODE_PROTOCOL_VERSION,
        engine_epoch: 17,
        node_id: "node-iroh".to_string(),
        correlation_id: String::new(),
        seq: 2,
        payload: Some(Payload::Heartbeat(NodeHeartbeat {
            engine_epoch: 17,
            seq: 1,
            sent_at_ms: crate::node_link::now_ms(),
        })),
    };
    ws_send(&mut ws, &hb).await;
    let hb_ack = ws_recv(&mut ws).await;
    let Some(Payload::HeartbeatAck(ack)) = hb_ack.payload else {
        panic!("expected HeartbeatAck");
    };
    assert_eq!(ack.engine_epoch, 17);
    assert!(ack.lease_remaining_secs > 0);

    hub.send_operation(
        "node-iroh",
        NodeOperation {
            op_id: "op-iroh".to_string(),
            kind: NodeOpKind::Start as i32,
            instance_id: "inst-iroh".to_string(),
            module_name: "tts".to_string(),
            node_id: "node-iroh".to_string(),
            engine_epoch: 17,
            placement_generation: 1,
            timeout_secs: 60,
            source_module_name: String::new(),
            params: Some(Params::Start(NodeStartParams {
                config_revision: "r1".to_string(),
                config_json: b"{\"ip\":\"127.0.0.1\"}".to_vec(),
                env_json: b"{}".to_vec(),
                artifact_hash: String::new(),
                force_rebuild: false,
                allow_standby: false,
                standby_idle_secs: 0,
            })),
        },
    )
    .expect("send operation");
    let op_env = ws_recv(&mut ws).await;
    let Some(Payload::Operation(op)) = op_env.payload else {
        panic!("expected Operation");
    };
    assert_eq!(op.op_id, "op-iroh");
    assert_eq!(op.kind, NodeOpKind::Start as i32);
    assert_eq!(op.engine_epoch, 17);

    ws_send(
        &mut ws,
        &NodeEnvelope {
            version: NODE_PROTOCOL_VERSION,
            engine_epoch: 17,
            node_id: "node-iroh".to_string(),
            correlation_id: "op-iroh".to_string(),
            seq: 3,
            payload: Some(Payload::OperationAck(NodeOperationAck {
                op_id: "op-iroh".to_string(),
                instance_id: "inst-iroh".to_string(),
                outcome: NodeOpOutcome::Accepted as i32,
                reason: String::new(),
                engine_epoch: 17,
            })),
        },
    )
    .await;
    // Give the hub a moment to process the ack, then verify it was recorded.
    let mut acked = false;
    for _ in 0..50 {
        if let Some(record) = hub.operation_record("node-iroh", "op-iroh") {
            if record.acked {
                acked = true;
                break;
            }
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert!(acked, "operation ack over iroh tunnel was recorded");

    let _ = ws.close(None).await;
    node_ep.close().await;
    transport.shutdown().await;
    listener.shutdown().await;
    let _ = std::fs::remove_dir_all(&dir);
}

#[cfg(feature = "iroh-relay")]
#[tokio::test]
async fn embedded_relay_connects_without_direct_addresses() {
    use iroh::{RelayConfig, RelayMap, tls::CaTlsConfig};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    crate::tls::install_crypto_provider();
    crate::tls::ensure_cert_files().expect("engine cert files");

    let listener = TcpListener::bind("127.0.0.1:0").await.expect("echo listener");
    let local_addr = listener.local_addr().expect("echo addr");
    let echo = tokio::spawn(async move {
        let (mut tcp, _) = listener.accept().await.expect("echo accept");
        let mut buf = [0u8; 4];
        tcp.read_exact(&mut buf).await.expect("echo read");
        tcp.write_all(&buf).await.expect("echo write");
    });

    let dir = std::env::temp_dir().join(format!(
        "cockatiel-iroh-relay-{}",
        uuid::Uuid::now_v7()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    let cfg = IrohTransportConfig {
        enabled: true,
        key_path: dir.join("iroh_engine_key"),
        ticket_path: dir.join("iroh_engine_ticket"),
        bind_addr: Some("127.0.0.1:0".parse().unwrap()),
        relay_url: None,
        relay_ca: None,
        relay_bind: Some("127.0.0.1:0".parse().unwrap()),
        relay_http_bind: Some("127.0.0.1:0".parse().unwrap()),
        relay_tls_cert: None,
        relay_tls_key: None,
        relay_allowed_endpoints: Vec::new(),
    };
    let transport = spawn_transport(&cfg, local_addr, Arc::new(|_| {}))
        .await
        .expect("spawn embedded relay transport");
    let ticket_raw = std::fs::read_to_string(&transport.ticket_path).expect("ticket file");
    let ticket: EndpointAddr = serde_json::from_str(&ticket_raw).expect("ticket json");
    let relay = ticket
        .relay_urls()
        .next()
        .expect("ticket carries embedded relay url")
        .clone();

    let cert_bytes = std::fs::read(crate::tls::cert_path()).expect("engine tls cert");
    let mut reader = std::io::BufReader::new(cert_bytes.as_slice());
    let cert = rustls_pemfile::certs(&mut reader)
        .next()
        .expect("cert entry")
        .expect("valid cert");
    let map = RelayMap::empty();
    map.insert(relay.clone(), Arc::new(RelayConfig::new(relay.clone(), None)));
    let node_ep = Endpoint::builder(presets::Minimal)
        .secret_key(SecretKey::generate())
        .alpns(vec![ALPN.to_vec()])
        .relay_mode(RelayMode::Custom(map))
        .ca_tls_config(CaTlsConfig::custom_roots([cert]))
        .bind()
        .await
        .expect("bind node iroh endpoint");

    // Relay-only address: no IP addrs, so the connection must go via the relay.
    let relay_only = EndpointAddr::new(ticket.id).with_relay_url(relay);
    let conn = tokio::time::timeout(
        Duration::from_secs(20),
        node_ep.connect(relay_only, ALPN),
    )
    .await
    .expect("relay connect timed out")
    .expect("relay connect failed");
    let (mut send, mut recv) = conn.open_bi().await.expect("open bi");
    send.write_all(b"ping").await.expect("write ping");
    let mut buf = [0u8; 4];
    tokio::time::timeout(Duration::from_secs(10), recv.read_exact(&mut buf))
        .await
        .expect("echo timed out")
        .expect("read echo");
    assert_eq!(&buf, b"ping");

    let _ = echo.await;
    node_ep.close().await;
    transport.shutdown().await;
    let _ = std::fs::remove_dir_all(&dir);
}
