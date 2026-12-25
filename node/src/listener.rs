//! Inbound WSS listener: the engine dials the node, presents a client
//! certificate, and runs the same NodeEnvelope session as outbound mode.

use std::fs;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::future::Future;
use std::pin::Pin;
use std::time::Duration;

use rustls::DistinguishedName;
use rustls::pki_types::CertificateDer;
use rustls::server::danger::{ClientCertVerified, ClientCertVerifier};
use rustls::{DigitallySignedStruct, Error as TlsError, SignatureScheme};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::watch;
use tokio::task::JoinHandle;
use tokio_rustls::TlsAcceptor;
use tokio_rustls::rustls::ServerConfig;
use tokio_tungstenite::accept_async_with_config;
use tokio_tungstenite::tungstenite::protocol::WebSocketConfig;

use crate::config::{atomic_write, normalize_fingerprint_hex};
use crate::protocol::run_ws_session;
use crate::runtime::NodeCore;
use crate::tls_identity::{TlsIdentity, fingerprint_der};

const TLS_HANDSHAKE_TIMEOUT_SECS: u64 = 10;
const WS_HANDSHAKE_TIMEOUT_SECS: u64 = 10;
const MAX_MESSAGE_BYTES: usize = 16 * 1024 * 1024;

pub fn pinned_fingerprint_path(data_dir: &std::path::Path) -> PathBuf {
    data_dir.join("pinned_engine_fingerprint")
}

pub fn listen_addr_path(data_dir: &std::path::Path) -> PathBuf {
    data_dir.join("listen_addr")
}

/// TOFU pin for the engine's client certificate. Env override pre-seeds and
/// overrides the persisted file; otherwise the first accepted peer is pinned.
pub struct PinnedEngine {
    path: PathBuf,
    env_override: Option<String>,
    pinned: Mutex<Option<String>>,
}

impl PinnedEngine {
    pub fn load(data_dir: &std::path::Path, env_override: Option<String>) -> PinnedEngine {
        let path = pinned_fingerprint_path(data_dir);
        let env_override = env_override
            .map(|v| normalize_fingerprint_hex(&v))
            .filter(|v| !v.is_empty());
        let mut persisted = fs::read_to_string(&path)
            .ok()
            .map(|v| normalize_fingerprint_hex(&v))
            .filter(|v| !v.is_empty());
        if let Some(fp) = &env_override {
            if persisted.as_deref() != Some(fp.as_str()) {
                let _ = atomic_write(&path, format!("{fp}\n").as_bytes());
            }
            persisted = Some(fp.clone());
        }
        PinnedEngine {
            path,
            env_override,
            pinned: Mutex::new(persisted),
        }
    }

    pub fn path(&self) -> &std::path::Path {
        &self.path
    }

    /// Accept `peer_fp` if it matches the pin, or pin it on first use.
    pub fn check_and_pin(&self, peer_fp: &str) -> Result<(), String> {
        let peer_fp = normalize_fingerprint_hex(peer_fp);
        if let Some(expected) = &self.env_override {
            if *expected == peer_fp {
                return Ok(());
            }
            return Err(format!(
                "engine fingerprint mismatch (pinned via env {expected}, peer {peer_fp})"
            ));
        }
        let mut guard = self.pinned.lock().unwrap_or_else(|e| e.into_inner());
        match guard.as_deref() {
            Some(expected) if expected == peer_fp => Ok(()),
            Some(expected) => Err(format!(
                "engine fingerprint mismatch (pinned {expected}, peer {peer_fp})"
            )),
            None => {
                atomic_write(&self.path, format!("{peer_fp}\n").as_bytes())
                    .map_err(|e| format!("persist engine fingerprint: {e}"))?;
                *guard = Some(peer_fp);
                Ok(())
            }
        }
    }
}

/// Accepts any client certificate during the TLS handshake; the actual
/// identity check is the pinned SHA-256 fingerprint at the application layer.
#[derive(Debug)]
struct AcceptAnyClientCert {
    schemes: Vec<SignatureScheme>,
}

impl AcceptAnyClientCert {
    fn new() -> Self {
        let provider = rustls::crypto::aws_lc_rs::default_provider();
        AcceptAnyClientCert {
            schemes: provider
                .signature_verification_algorithms
                .supported_schemes(),
        }
    }
}

impl ClientCertVerifier for AcceptAnyClientCert {
    fn root_hint_subjects(&self) -> &[DistinguishedName] {
        &[]
    }

    fn verify_client_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _now: rustls::pki_types::UnixTime,
    ) -> Result<ClientCertVerified, TlsError> {
        Ok(ClientCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, TlsError> {
        rustls::crypto::verify_tls12_signature(
            message,
            cert,
            dss,
            &rustls::crypto::aws_lc_rs::default_provider().signature_verification_algorithms,
        )
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, TlsError> {
        rustls::crypto::verify_tls13_signature(
            message,
            cert,
            dss,
            &rustls::crypto::aws_lc_rs::default_provider().signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.schemes.clone()
    }
}

fn server_tls_config(cert_path: &std::path::Path, key_path: &std::path::Path) -> Result<ServerConfig, String> {
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    let cert_bytes = fs::read(cert_path)
        .map_err(|e| format!("read node TLS cert {}: {e}", cert_path.display()))?;
    let certs: Vec<CertificateDer<'static>> =
        rustls_pemfile::certs(&mut std::io::BufReader::new(cert_bytes.as_slice()))
            .collect::<Result<_, _>>()
            .map_err(|e| format!("parse node TLS cert: {e}"))?;
    if certs.is_empty() {
        return Err(format!("no certificate found in {}", cert_path.display()));
    }
    let key_bytes = fs::read(key_path)
        .map_err(|e| format!("read node TLS key {}: {e}", key_path.display()))?;
    let key = rustls_pemfile::private_key(&mut std::io::BufReader::new(key_bytes.as_slice()))
        .map_err(|e| format!("parse node TLS key: {e}"))?
        .ok_or_else(|| format!("no private key found in {}", key_path.display()))?;
    ServerConfig::builder()
        .with_client_cert_verifier(Arc::new(AcceptAnyClientCert::new()))
        .with_single_cert(certs, key)
        .map_err(|e| format!("build node TLS server config: {e}"))
}

struct ActiveListener {
    bound: SocketAddr,
    shutdown_tx: watch::Sender<bool>,
    task: JoinHandle<()>,
}

pub struct ListenerManager {
    pinned: Arc<PinnedEngine>,
    active: tokio::sync::Mutex<Option<ActiveListener>>,
}

impl ListenerManager {
    pub fn new(config: &crate::config::Config) -> ListenerManager {
        ListenerManager {
            pinned: Arc::new(PinnedEngine::load(
                &config.data_dir,
                config.pinned_engine_fingerprint.clone(),
            )),
            active: tokio::sync::Mutex::new(None),
        }
    }

    pub fn pinned(&self) -> &Arc<PinnedEngine> {
        &self.pinned
    }

    pub async fn bound(&self) -> Option<SocketAddr> {
        self.active
            .lock()
            .await
            .as_ref()
            .map(|active| active.bound)
    }

    /// Start (or replace) the listener. Returns the effective bound address.
    /// Boxed future breaks the async type cycle through SET_LISTEN handling.
    pub fn start<'a>(
        &'a self,
        core: &'a Arc<NodeCore>,
        addr: SocketAddr,
    ) -> Pin<Box<dyn Future<Output = Result<SocketAddr, String>> + Send + 'a>> {
        Box::pin(async move {
            let mut active = self.active.lock().await;
            if let Some(existing) = active.as_ref()
                && existing.bound == addr
            {
                return Ok(addr);
            }
            if let Some(old) = active.take() {
                stop_active(old).await;
            }

            let tls_identity =
                TlsIdentity::load_or_create(&core.config.data_dir, &core.identity.node_id)?;
            let tls_cfg = server_tls_config(&tls_identity.cert_path, &tls_identity.key_path)?;
            let acceptor = TlsAcceptor::from(Arc::new(tls_cfg));
            let listener = TcpListener::bind(addr)
                .await
                .map_err(|e| format!("bind node listener {addr}: {e}"))?;
            let bound = listener
                .local_addr()
                .map_err(|e| format!("node listener local addr: {e}"))?;
            let (shutdown_tx, shutdown_rx) = watch::channel(false);
            let task = tokio::spawn(accept_loop(
                core.clone(),
                listener,
                acceptor,
                self.pinned.clone(),
                shutdown_rx,
            ));
            *active = Some(ActiveListener {
                bound,
                shutdown_tx,
                task,
            });
            Ok(bound)
        })
    }

    pub async fn stop(&self) {
        let old = self.active.lock().await.take();
        if let Some(old) = old {
            stop_active(old).await;
        }
    }
}

async fn stop_active(active: ActiveListener) {
    let _ = active.shutdown_tx.send(true);
    let _ = active.task.await;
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

async fn accept_loop(
    core: Arc<NodeCore>,
    listener: TcpListener,
    acceptor: TlsAcceptor,
    pinned: Arc<PinnedEngine>,
    mut shutdown_rx: watch::Receiver<bool>,
) {
    loop {
        tokio::select! {
            _ = shutdown_requested(&mut shutdown_rx) => break,
            res = listener.accept() => {
                match res {
                    Ok((tcp, peer)) => {
                        let core = core.clone();
                        let acceptor = acceptor.clone();
                        let pinned = pinned.clone();
                        let session_shutdown = shutdown_rx.clone();
                        tokio::spawn(async move {
                            handle_connection(core, tcp, peer, acceptor, pinned, session_shutdown).await;
                        });
                    }
                    Err(e) => {
                        tracing::warn!(error = %e, "node listener accept failed");
                        tokio::time::sleep(Duration::from_millis(100)).await;
                    }
                }
            }
        }
    }
}

async fn handle_connection(
    core: Arc<NodeCore>,
    tcp: TcpStream,
    peer: SocketAddr,
    acceptor: TlsAcceptor,
    pinned: Arc<PinnedEngine>,
    shutdown_rx: watch::Receiver<bool>,
) {
    let tls = match tokio::time::timeout(
        Duration::from_secs(TLS_HANDSHAKE_TIMEOUT_SECS),
        acceptor.accept(tcp),
    )
    .await
    {
        Ok(Ok(tls)) => tls,
        Ok(Err(e)) => {
            tracing::warn!(peer = %peer, error = %e, "inbound TLS handshake failed");
            return;
        }
        Err(_) => {
            tracing::warn!(peer = %peer, "inbound TLS handshake timed out");
            return;
        }
    };

    let Some(peer_cert) = tls
        .get_ref()
        .1
        .peer_certificates()
        .and_then(|certs| certs.first())
    else {
        tracing::warn!(peer = %peer, "inbound connection missing client certificate");
        return;
    };
    let peer_fp = fingerprint_der(peer_cert.as_ref());
    if let Err(e) = pinned.check_and_pin(&peer_fp) {
        tracing::warn!(peer = %peer, error = %e, "rejecting inbound engine connection");
        return;
    }
    if let Err(e) = crate::tls_identity::write_engine_cert_der(&core.config.data_dir, peer_cert.as_ref()) {
        tracing::warn!(peer = %peer, error = %e, "failed to persist engine cert for module launches");
    }
    tracing::info!(peer = %peer, engine_fingerprint = %peer_fp, "accepted inbound TLS connection");

    let ws_cfg = WebSocketConfig {
        max_message_size: Some(MAX_MESSAGE_BYTES),
        max_frame_size: Some(MAX_MESSAGE_BYTES),
        ..WebSocketConfig::default()
    };
    let ws = match tokio::time::timeout(
        Duration::from_secs(WS_HANDSHAKE_TIMEOUT_SECS),
        accept_async_with_config(tls, Some(ws_cfg)),
    )
    .await
    {
        Ok(Ok(ws)) => ws,
        Ok(Err(e)) => {
            tracing::warn!(peer = %peer, error = %e, "inbound websocket handshake failed");
            return;
        }
        Err(_) => {
            tracing::warn!(peer = %peer, "inbound websocket handshake timed out");
            return;
        }
    };

    match run_ws_session(core, ws, shutdown_rx).await {
        Ok(outcome) => tracing::info!(peer = %peer, ?outcome, "inbound engine session ended"),
        Err(e) => tracing::warn!(peer = %peer, error = %e, "inbound engine session failed"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{Config, TransportMode};
    use crate::identity::{EpochStore, Identity};
    use cockatiel_proto::NODE_PROTOCOL_VERSION;
    use cockatiel_proto::proto::node_envelope::Payload as NodePayload;
    use cockatiel_proto::proto::{NodeEnvelope, NodeRegisterAck};
    use futures_util::{SinkExt, StreamExt};
    use prost::Message as ProstMessage;
    use rustls::pki_types::ServerName;
    use tokio_rustls::TlsConnector;
    use tokio_tungstenite::tungstenite::Message;
    use tokio_tungstenite::tungstenite::client::IntoClientRequest;
    use uuid::Uuid;

    fn temp_dir(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("cockatiel-node-{tag}-{}", Uuid::now_v7()));
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn test_core(dir: &std::path::Path, pinned: Option<String>) -> Arc<NodeCore> {
        let data_dir = dir.join("data");
        let config = Config {
            engine_ip: "127.0.0.1".into(),
            engine_port: 9735,
            tls_cert: None,
            node_token: None,
            node_name: "node".into(),
            data_dir: data_dir.clone(),
            node_id_override: None,
            module_paths: vec![],
            engine_epoch_file: data_dir.join("engine_epoch"),
            transport: TransportMode::Wss,
            iroh_engine_ticket: None,
            iroh_engine_id: None,
            iroh_engine_addrs: Vec::new(),
            iroh_relay_url: None,
            iroh_relay_ca: None,
            iroh_node_key: data_dir.join("iroh_node_key"),
            listen: None,
            pinned_engine_fingerprint: pinned,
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

    struct EngineIdentity {
        cert_der: Vec<u8>,
        cert_path: PathBuf,
        key_path: PathBuf,
        fingerprint: String,
    }

    fn engine_identity(dir: &std::path::Path) -> EngineIdentity {
        let cert = rcgen::generate_simple_self_signed(vec!["engine".into()]).unwrap();
        let cert_der = cert.cert.der().as_ref().to_vec();
        let cert_path = dir.join("engine-cert.pem");
        let key_path = dir.join("engine-key.pem");
        fs::write(&cert_path, cert.cert.pem()).unwrap();
        fs::write(&key_path, cert.key_pair.serialize_pem()).unwrap();
        EngineIdentity {
            fingerprint: fingerprint_der(&cert_der),
            cert_der,
            cert_path,
            key_path,
        }
    }

    async fn connect_engine(
        addr: SocketAddr,
        node_cert_path: &std::path::Path,
        engine: &EngineIdentity,
    ) -> Result<
        tokio_tungstenite::WebSocketStream<
            tokio_rustls::client::TlsStream<tokio::net::TcpStream>,
        >,
        String,
    > {
        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
        let node_pem = fs::read(node_cert_path).unwrap();
        let node_certs: Vec<CertificateDer<'static>> =
            rustls_pemfile::certs(&mut std::io::BufReader::new(node_pem.as_slice()))
                .collect::<Result<_, _>>()
                .unwrap();
        let mut roots = rustls::RootCertStore::empty();
        for cert in node_certs {
            roots.add(cert).unwrap();
        }
        let engine_cert_pem = fs::read(&engine.cert_path).unwrap();
        let engine_certs: Vec<CertificateDer<'static>> =
            rustls_pemfile::certs(&mut std::io::BufReader::new(engine_cert_pem.as_slice()))
                .collect::<Result<_, _>>()
                .unwrap();
        let engine_key_pem = fs::read(&engine.key_path).unwrap();
        let engine_key =
            rustls_pemfile::private_key(&mut std::io::BufReader::new(engine_key_pem.as_slice()))
                .unwrap()
                .unwrap();
        let tls_cfg = rustls::ClientConfig::builder()
            .with_root_certificates(roots)
            .with_client_auth_cert(engine_certs, engine_key)
            .unwrap();
        let tcp = TcpStream::connect(addr).await.map_err(|e| e.to_string())?;
        let connector = TlsConnector::from(Arc::new(tls_cfg));
        let domain = ServerName::try_from("localhost".to_string()).unwrap();
        let tls = connector
            .connect(domain, tcp)
            .await
            .map_err(|e| format!("tls: {e}"))?;
        let request = "wss://localhost/"
            .into_client_request()
            .map_err(|e| e.to_string())?;
        let (ws, _) = tokio_tungstenite::client_async(request, tls)
            .await
            .map_err(|e| format!("ws: {e}"))?;
        Ok(ws)
    }

    #[tokio::test]
    async fn inbound_tls_wss_session_registers_heartbeats_and_pins_engine() {
        let dir = temp_dir("listener-session");
        let core = test_core(&dir, None);
        let bound = core
            .listener
            .start(&core, "127.0.0.1:0".parse().unwrap())
            .await
            .unwrap();
        let engine = engine_identity(&dir);
        let node_cert = crate::tls_identity::cert_path(&core.config.data_dir);
        let mut ws = connect_engine(bound, &node_cert, &engine).await.unwrap();

        let register = tokio::time::timeout(Duration::from_secs(5), async {
            loop {
                let msg = ws.next().await.unwrap().unwrap();
                if let Message::Binary(data) = msg {
                    let env = NodeEnvelope::decode(data.as_ref()).unwrap();
                    assert_eq!(env.version, NODE_PROTOCOL_VERSION);
                    if let Some(NodePayload::Register(register)) = env.payload {
                        return register;
                    }
                }
            }
        })
        .await
        .expect("register envelope");
        assert_eq!(register.protocol_version, NODE_PROTOCOL_VERSION);
        assert_eq!(register.auth_token, "");
        assert_eq!(register.identity.unwrap().node_id, "node-1");

        let pinned = fs::read_to_string(pinned_fingerprint_path(&core.config.data_dir)).unwrap();
        assert_eq!(pinned.trim(), engine.fingerprint);

        let ack = NodeEnvelope {
            version: NODE_PROTOCOL_VERSION,
            engine_epoch: 1,
            node_id: "node-1".into(),
            correlation_id: String::new(),
            seq: 1,
            payload: Some(NodePayload::RegisterAck(NodeRegisterAck {
                accepted: true,
                reason: String::new(),
                node_id: "node-1".into(),
                engine_epoch: 1,
                heartbeat_interval_secs: 1,
                lease_timeout_secs: 15,
            })),
        };
        let mut buf = Vec::new();
        ack.encode(&mut buf).unwrap();
        ws.send(Message::Binary(buf)).await.unwrap();

        let mut saw_inventory = false;
        let mut saw_heartbeat = false;
        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        while tokio::time::Instant::now() < deadline && !(saw_inventory && saw_heartbeat) {
            let msg = tokio::time::timeout(Duration::from_secs(2), ws.next()).await;
            let Ok(Some(Ok(Message::Binary(data)))) = msg else {
                continue;
            };
            let env = NodeEnvelope::decode(data.as_ref()).unwrap();
            match env.payload {
                Some(NodePayload::Inventory(_)) => saw_inventory = true,
                Some(NodePayload::Heartbeat(_)) => saw_heartbeat = true,
                _ => {}
            }
        }
        assert!(saw_inventory, "expected inventory after register ack");
        assert!(saw_heartbeat, "expected heartbeat");

        core.listener.stop().await;
        let _ = fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn inbound_rejects_mismatched_engine_fingerprint() {
        let dir = temp_dir("listener-mismatch");
        let wrong = "00".repeat(32);
        fs::create_dir_all(dir.join("data")).unwrap();
        fs::write(pinned_fingerprint_path(&dir.join("data")), format!("{wrong}\n")).unwrap();
        let core = test_core(&dir, None);
        let bound = core
            .listener
            .start(&core, "127.0.0.1:0".parse().unwrap())
            .await
            .unwrap();
        let engine = engine_identity(&dir);
        let node_cert = crate::tls_identity::cert_path(&core.config.data_dir);
        let res = connect_engine(bound, &node_cert, &engine).await;
        assert!(res.is_err(), "mismatched engine fingerprint must be dropped");
        let on_disk = fs::read_to_string(pinned_fingerprint_path(&core.config.data_dir)).unwrap();
        assert_eq!(on_disk.trim(), wrong);
        assert_ne!(engine.fingerprint, wrong);
        let _ = engine.cert_der;
        core.listener.stop().await;
        let _ = fs::remove_dir_all(&dir);
    }
}
