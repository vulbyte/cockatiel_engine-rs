//! Optional iroh QUIC transport for the node control plane.
//!
//! The engine starts an iroh [`Endpoint`] with `presets::Minimal` (no n0 DNS,
//! no n0 relays unless a custom relay is configured) and persists its
//! [`EndpointAddr`] as JSON in a ticket file so nodes can be provisioned.
//! Incoming iroh connections open one bidirectional QUIC stream which is
//! tunnelled byte-for-byte to the engine's own loopback node-link WSS listener.
//! The existing NodeEnvelope protocol, pinned engine TLS, mTLS client cert
//! fingerprints, auth token, epoch fencing and leases are unchanged.
//!
//! With the `iroh-relay` feature, an iroh-relay server can be embedded in the
//! engine process (`COCKATIEL_IROH_RELAY_BIND`) using the engine cert/key in
//! `CertConfig::Manual` mode. Otherwise `COCKATIEL_IROH_RELAY_URL` points at an
//! operator-hosted relay and `COCKATIEL_IROH_RELAY_CA` pins its TLS root.

use std::{
    collections::HashMap,
    net::SocketAddr,
    path::{Path, PathBuf},
    sync::Arc,
    time::Duration,
};

use iroh::{
    Endpoint, EndpointAddr, RelayConfig, RelayMap, RelayMode, RelayUrl, SecretKey,
    endpoint::presets,
    tls::CaTlsConfig,
};
use tokio::{net::TcpStream, sync::watch, task::JoinHandle};
use tokio_rustls::rustls::pki_types::CertificateDer;

use crate::node_link::NodeLogFn;

pub const ALPN: &[u8] = b"cockatiel/node/1";
pub const ENGINE_KEY_FILE: &str = "iroh_engine_key";
pub const ENGINE_TICKET_FILE: &str = "iroh_engine_ticket";

#[allow(dead_code)]
#[derive(Debug, Clone)]
pub struct IrohTransportConfig {
    pub enabled: bool,
    pub key_path: PathBuf,
    pub ticket_path: PathBuf,
    pub bind_addr: Option<SocketAddr>,
    pub relay_url: Option<String>,
    pub relay_ca: Option<PathBuf>,
    pub relay_bind: Option<SocketAddr>,
    pub relay_http_bind: Option<SocketAddr>,
    pub relay_tls_cert: Option<PathBuf>,
    pub relay_tls_key: Option<PathBuf>,
    pub relay_allowed_endpoints: Vec<String>,
}

impl IrohTransportConfig {
    pub fn from_env(env: &HashMap<String, String>, config_dir: &Path) -> Result<Self, String> {
        let enabled = env
            .get("COCKATIEL_IROH_ENABLE")
            .map(|v| is_truthy(v))
            .unwrap_or(false);
        let key_path = env
            .get("COCKATIEL_IROH_ENGINE_KEY")
            .map(|s| s.trim())
            .filter(|s| !s.is_empty())
            .map(PathBuf::from)
            .unwrap_or_else(|| config_dir.join(ENGINE_KEY_FILE));
        let ticket_path = env
            .get("COCKATIEL_IROH_ENGINE_ID_FILE")
            .or_else(|| env.get("COCKATIEL_IROH_ENGINE_TICKET_FILE"))
            .map(|s| s.trim())
            .filter(|s| !s.is_empty())
            .map(PathBuf::from)
            .unwrap_or_else(|| config_dir.join(ENGINE_TICKET_FILE));
        let bind_addr = parse_optional_socket(env, "COCKATIEL_IROH_BIND")?;
        let relay_url = env
            .get("COCKATIEL_IROH_RELAY_URL")
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());
        let relay_ca = env
            .get("COCKATIEL_IROH_RELAY_CA")
            .map(|s| s.trim())
            .filter(|s| !s.is_empty())
            .map(PathBuf::from);
        let relay_bind = parse_optional_socket(env, "COCKATIEL_IROH_RELAY_BIND")?;
        let relay_http_bind = parse_optional_socket(env, "COCKATIEL_IROH_RELAY_HTTP_BIND")?;
        let relay_tls_cert = env
            .get("COCKATIEL_IROH_RELAY_TLS_CERT")
            .map(|s| s.trim())
            .filter(|s| !s.is_empty())
            .map(PathBuf::from);
        let relay_tls_key = env
            .get("COCKATIEL_IROH_RELAY_TLS_KEY")
            .map(|s| s.trim())
            .filter(|s| !s.is_empty())
            .map(PathBuf::from);
        let relay_allowed_endpoints = env
            .get("COCKATIEL_IROH_RELAY_ALLOW_ENDPOINTS")
            .map(|s| {
                s.split(|c: char| c == ',' || c.is_whitespace())
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(str::to_string)
                    .collect()
            })
            .unwrap_or_default();
        Ok(Self {
            enabled,
            key_path,
            ticket_path,
            bind_addr,
            relay_url,
            relay_ca,
            relay_bind,
            relay_http_bind,
            relay_tls_cert,
            relay_tls_key,
            relay_allowed_endpoints,
        })
    }
}

fn is_truthy(raw: &str) -> bool {
    matches!(
        raw.trim().to_ascii_lowercase().as_str(),
        "1" | "true" | "yes" | "on"
    )
}

fn parse_optional_socket(
    env: &HashMap<String, String>,
    key: &str,
) -> Result<Option<SocketAddr>, String> {
    match env.get(key).map(|s| s.trim()).filter(|s| !s.is_empty()) {
        Some(v) => v
            .parse::<SocketAddr>()
            .map(Some)
            .map_err(|e| format!("invalid {key} '{v}': {e}")),
        None => Ok(None),
    }
}

pub fn load_or_create_secret_key(path: &Path) -> Result<SecretKey, String> {
    if let Ok(bytes) = std::fs::read(path) {
        if bytes.len() == 32 {
            let mut raw = [0u8; 32];
            raw.copy_from_slice(&bytes);
            return Ok(SecretKey::from_bytes(&raw));
        }
        if let Ok(text) = std::str::from_utf8(&bytes) {
            if let Ok(key) = text.trim().parse::<SecretKey>() {
                return Ok(key);
            }
        }
        return Err(format!("invalid iroh key file {}", path.display()));
    }
    let key = SecretKey::generate();
    if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
        std::fs::create_dir_all(parent)
            .map_err(|e| format!("create iroh key dir {}: {e}", parent.display()))?;
    }
    crate::config::atomic_write_owner_only(path, &key.to_bytes())
        .map_err(|e| format!("write iroh key {}: {e}", path.display()))?;
    Ok(key)
}

fn load_custom_roots(path: &Path) -> Result<Vec<CertificateDer<'static>>, String> {
    let bytes =
        std::fs::read(path).map_err(|e| format!("read relay CA {}: {e}", path.display()))?;
    let mut reader = std::io::BufReader::new(bytes.as_slice());
    let certs: Vec<CertificateDer<'static>> = rustls_pemfile::certs(&mut reader)
        .collect::<Result<_, _>>()
        .map_err(|e| format!("parse relay CA {}: {e}", path.display()))?;
    if certs.is_empty() {
        return Err(format!("no certificate in relay CA {}", path.display()));
    }
    Ok(certs)
}

fn relay_mode_and_ca(
    relay_url: Option<&RelayUrl>,
    relay_ca: Option<&Path>,
) -> Result<(RelayMode, CaTlsConfig), String> {
    let ca = match relay_ca {
        Some(path) => CaTlsConfig::custom_roots(load_custom_roots(path)?),
        None => CaTlsConfig::default(),
    };
    let mode = match relay_url {
        Some(url) => {
            let map = RelayMap::empty();
            // No QAD/QUIC relay config: we only speak the relay websocket.
            map.insert(
                url.clone(),
                Arc::new(RelayConfig::new(url.clone(), None)),
            );
            RelayMode::Custom(map)
        }
        None => RelayMode::Disabled,
    };
    Ok((mode, ca))
}

#[allow(dead_code)]
pub struct IrohTransportHandle {
    pub endpoint_addr: EndpointAddr,
    pub ticket_path: PathBuf,
    endpoint: Endpoint,
    shutdown_tx: watch::Sender<bool>,
    accept_task: Option<JoinHandle<()>>,
    #[cfg(feature = "iroh-relay")]
    relay: Option<iroh_relay::server::Server>,
    log: NodeLogFn,
}

impl IrohTransportHandle {
    pub async fn shutdown(mut self) {
        let _ = self.shutdown_tx.send(true);
        if let Some(task) = self.accept_task.take() {
            let _ = task.await;
        }
        self.endpoint.close().await;
        #[cfg(feature = "iroh-relay")]
        if let Some(relay) = self.relay.take() {
            if let Err(e) = relay.shutdown().await {
                (self.log)(format!("[iroh] embedded relay shutdown error: {e}"));
            }
        }
    }
}

impl Drop for IrohTransportHandle {
    fn drop(&mut self) {
        let _ = self.shutdown_tx.send(true);
    }
}

pub async fn spawn_transport(
    cfg: &IrohTransportConfig,
    node_local_addr: SocketAddr,
    log: NodeLogFn,
) -> Result<IrohTransportHandle, String> {
    crate::tls::install_crypto_provider();
    let mut relay_url: Option<RelayUrl> = match cfg.relay_url.as_deref() {
        Some(raw) => Some(
            raw.parse::<RelayUrl>()
                .map_err(|e| format!("invalid COCKATIEL_IROH_RELAY_URL '{raw}': {e}"))?,
        ),
        None => None,
    };
    #[cfg(feature = "iroh-relay")]
    let mut embedded_relay: Option<iroh_relay::server::Server> = None;
    #[cfg(feature = "iroh-relay")]
    let mut embedded_relay_ca: Option<PathBuf> = None;

    #[cfg(feature = "iroh-relay")]
    if let Some(bind) = cfg.relay_bind {
        let (server, url) = start_embedded_relay(cfg, bind, &log).await?;
        (log)(format!(
            "[iroh] embedded relay listening (https {}, http {}) url {}",
            server
                .https_addr()
                .map(|a| a.to_string())
                .unwrap_or_else(|| "<none>".into()),
            server
                .http_addr()
                .map(|a| a.to_string())
                .unwrap_or_else(|| "<none>".into()),
            url
        ));
        relay_url = Some(url);
        embedded_relay = Some(server);
        if cfg.relay_ca.is_none() {
            embedded_relay_ca = Some(
                cfg.relay_tls_cert
                    .clone()
                    .unwrap_or_else(crate::tls::cert_path),
            );
        }
    }
    #[cfg(not(feature = "iroh-relay"))]
    if let Some(bind) = cfg.relay_bind {
        return Err(format!(
            "COCKATIEL_IROH_RELAY_BIND={bind} requires building the engine with --features iroh-relay; alternatively run an external relay and set COCKATIEL_IROH_RELAY_URL"
        ));
    }

    let key = load_or_create_secret_key(&cfg.key_path)?;
    #[cfg(feature = "iroh-relay")]
    let relay_ca_path = cfg.relay_ca.as_deref().or(embedded_relay_ca.as_deref());
    #[cfg(not(feature = "iroh-relay"))]
    let relay_ca_path = cfg.relay_ca.as_deref();
    let (relay_mode, ca) = relay_mode_and_ca(relay_url.as_ref(), relay_ca_path)?;

    let mut builder = Endpoint::builder(presets::Minimal)
        .secret_key(key)
        .alpns(vec![ALPN.to_vec()])
        .relay_mode(relay_mode)
        .ca_tls_config(ca);
    if let Some(bind) = cfg.bind_addr {
        builder = builder
            .bind_addr(bind)
            .map_err(|e| format!("invalid COCKATIEL_IROH_BIND {bind}: {e}"))?;
    }
    let endpoint = builder
        .bind()
        .await
        .map_err(|e| format!("bind iroh endpoint: {e}"))?;

    let mut addr = endpoint.addr();
    if let Some(url) = relay_url.clone() {
        addr = addr.with_relay_url(url);
    }
    let ticket = serde_json::to_string_pretty(&addr)
        .map_err(|e| format!("serialize iroh ticket: {e}"))?;
    if let Some(parent) = cfg
        .ticket_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
    {
        std::fs::create_dir_all(parent)
            .map_err(|e| format!("create iroh ticket dir {}: {e}", parent.display()))?;
    }
    crate::config::atomic_write_owner_only(&cfg.ticket_path, ticket.as_bytes())
        .map_err(|e| format!("write iroh ticket {}: {e}", cfg.ticket_path.display()))?;

    let ip_addrs: Vec<String> = addr.ip_addrs().map(|a| a.to_string()).collect();
    (log)(format!(
        "[iroh] engine endpoint id {} ticket {} addrs [{}] relay {}",
        addr.id,
        cfg.ticket_path.display(),
        ip_addrs.join(", "),
        relay_url
            .as_ref()
            .map(|u| u.to_string())
            .unwrap_or_else(|| "disabled".to_string())
    ));

    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let accept_task = tokio::spawn(run_accept_loop(
        endpoint.clone(),
        node_local_addr,
        log.clone(),
        shutdown_rx,
    ));

    Ok(IrohTransportHandle {
        endpoint_addr: addr,
        ticket_path: cfg.ticket_path.clone(),
        endpoint,
        shutdown_tx,
        accept_task: Some(accept_task),
        #[cfg(feature = "iroh-relay")]
        relay: embedded_relay,
        log,
    })
}

async fn run_accept_loop(
    endpoint: Endpoint,
    node_local_addr: SocketAddr,
    log: NodeLogFn,
    mut shutdown_rx: watch::Receiver<bool>,
) {
    loop {
        let incoming = tokio::select! {
            _ = shutdown_rx.changed() => {
                if *shutdown_rx.borrow() {
                    break;
                }
                continue;
            }
            incoming = endpoint.accept() => match incoming {
                Some(incoming) => incoming,
                None => break,
            },
        };
        let log = log.clone();
        tokio::spawn(async move {
            let mut accepting = match incoming.accept() {
                Ok(accepting) => accepting,
                Err(e) => {
                    (log)(format!("[iroh] rejected incoming connection: {e}"));
                    return;
                }
            };
            if let Err(e) = accepting.alpn().await {
                (log)(format!("[iroh] ALPN negotiation failed: {e}"));
                return;
            }
            let conn = match accepting.await {
                Ok(conn) => conn,
                Err(e) => {
                    (log)(format!("[iroh] connection handshake failed: {e}"));
                    return;
                }
            };
            let remote = conn.remote_id();
            let (send, recv) = match tokio::time::timeout(
                Duration::from_secs(10),
                conn.accept_bi(),
            )
            .await
            {
                Ok(Ok(pair)) => pair,
                Ok(Err(e)) => {
                    (log)(format!("[iroh] stream accept from {remote} failed: {e}"));
                    return;
                }
                Err(_) => {
                    (log)(format!("[iroh] stream accept from {remote} timed out"));
                    return;
                }
            };
            let mut tcp = match TcpStream::connect(node_local_addr).await {
                Ok(tcp) => tcp,
                Err(e) => {
                    (log)(format!(
                        "[iroh] connect local node listener {node_local_addr}: {e}"
                    ));
                    conn.close(0u32.into(), b"local connect failed");
                    return;
                }
            };
            let mut tunnel = tokio::io::join(recv, send);
            if let Err(e) = tokio::io::copy_bidirectional(&mut tunnel, &mut tcp).await {
                if e.kind() != std::io::ErrorKind::ConnectionReset
                    && e.kind() != std::io::ErrorKind::BrokenPipe
                {
                    (log)(format!("[iroh] tunnel from {remote} ended: {e}"));
                }
            }
            conn.close(0u32.into(), b"node link closed");
        });
    }
}

#[cfg(feature = "iroh-relay")]
async fn start_embedded_relay(
    cfg: &IrohTransportConfig,
    https_bind: SocketAddr,
    log: &NodeLogFn,
) -> Result<(iroh_relay::server::Server, RelayUrl), String> {
    use iroh_relay::server::{
        CertConfig, RelayConfig as ServerRelayConfig, RelayUrls, Server, ServerConfig, TlsConfig,
    };
    use tokio_rustls::rustls;

    crate::tls::ensure_cert_files()?;
    let cert_path = cfg
        .relay_tls_cert
        .clone()
        .unwrap_or_else(crate::tls::cert_path);
    let key_path = cfg
        .relay_tls_key
        .clone()
        .unwrap_or_else(crate::tls::key_path);
    let (certs, key) = crate::tls::load_cert_and_key(&cert_path, &key_path)?;
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let server_config = rustls::ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| format!("relay TLS versions: {e}"))?
        .with_no_client_auth()
        .with_single_cert(certs, key)
        .map_err(|e| format!("relay TLS config: {e}"))?;

    let https_listener = std::net::TcpListener::bind(https_bind)
        .map_err(|e| format!("bind embedded relay HTTPS {https_bind}: {e}"))?;
    https_listener
        .set_nonblocking(true)
        .map_err(|e| format!("nonblocking relay HTTPS listener: {e}"))?;
    let actual_https = https_listener
        .local_addr()
        .map_err(|e| format!("relay HTTPS local_addr: {e}"))?;

    let http_bind = cfg
        .relay_http_bind
        .unwrap_or_else(|| SocketAddr::from(([127, 0, 0, 1], 0)));
    let http_listener = std::net::TcpListener::bind(http_bind)
        .map_err(|e| format!("bind embedded relay HTTP {http_bind}: {e}"))?;
    http_listener
        .set_nonblocking(true)
        .map_err(|e| format!("nonblocking relay HTTP listener: {e}"))?;

    let relay_url_raw = cfg
        .relay_url
        .clone()
        .unwrap_or_else(|| format!("https://{actual_https}"));
    let relay_url: RelayUrl = relay_url_raw
        .parse()
        .map_err(|e| format!("invalid relay URL '{relay_url_raw}': {e}"))?;

    let tls = TlsConfig::from_https_listener(
        https_listener,
        CertConfig::Manual { server_config },
    )
    .map_err(|e| format!("relay TLS listener: {e}"))?;
    let mut relay = ServerRelayConfig::from_http_listener(http_listener)
        .map_err(|e| format!("relay HTTP listener: {e}"))?;
    relay.tls = Some(tls);
    relay.key_cache_capacity = Some(1024);
    relay.relay_urls = Some(
        RelayUrls::new([relay_url.clone()])
            .map_err(|e| format!("relay URLs: {e}"))?,
    );

    if !cfg.relay_allowed_endpoints.is_empty() {
        let allowed: Vec<iroh::EndpointId> = cfg
            .relay_allowed_endpoints
            .iter()
            .map(|raw| {
                raw.parse::<iroh::EndpointId>()
                    .map_err(|e| format!("invalid relay allowlist endpoint '{raw}': {e}"))
            })
            .collect::<Result<_, _>>()?;
        (log)(format!(
            "[iroh] embedded relay allowlist: {} endpoint(s)",
            allowed.len()
        ));
        relay.access = Arc::new(EndpointAllowList { allowed });
    }

    let mut server_cfg = ServerConfig::default();
    server_cfg.relay = Some(relay);
    server_cfg.quic = None;
    let server = Server::spawn(server_cfg)
        .await
        .map_err(|e| format!("spawn embedded iroh relay: {e}"))?;
    Ok((server, relay_url))
}

#[cfg(feature = "iroh-relay")]
#[derive(Debug)]
struct EndpointAllowList {
    allowed: Vec<iroh::EndpointId>,
}

#[cfg(feature = "iroh-relay")]
impl iroh_relay::server::AccessControl for EndpointAllowList {
    async fn on_connect(
        &self,
        request: &iroh_relay::server::ClientRequest,
    ) -> iroh_relay::server::Access {
        let id = request.endpoint_id();
        if self.allowed.iter().any(|allowed| *allowed == id) {
            iroh_relay::server::Access::Allow
        } else {
            iroh_relay::server::Access::Deny {
                reason: Some("endpoint not in relay allowlist".to_string()),
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn env(pairs: &[(&str, &str)]) -> HashMap<String, String> {
        pairs
            .iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect()
    }

    #[test]
    fn parses_env_config_and_defaults() {
        let dir = Path::new("/tmp/cfg");
        let cfg = IrohTransportConfig::from_env(&env(&[]), dir).unwrap();
        assert!(!cfg.enabled);
        assert_eq!(cfg.key_path, dir.join(ENGINE_KEY_FILE));
        assert_eq!(cfg.ticket_path, dir.join(ENGINE_TICKET_FILE));
        assert!(cfg.relay_url.is_none());
        assert!(cfg.relay_bind.is_none());

        let cfg = IrohTransportConfig::from_env(
            &env(&[
                ("COCKATIEL_IROH_ENABLE", "1"),
                ("COCKATIEL_IROH_BIND", "127.0.0.1:0"),
                ("COCKATIEL_IROH_RELAY_URL", "https://relay.local:3340/"),
                ("COCKATIEL_IROH_RELAY_CA", "/etc/cockatiel/relay-ca.pem"),
                ("COCKATIEL_IROH_RELAY_BIND", "127.0.0.1:3340"),
                ("COCKATIEL_IROH_RELAY_ALLOW_ENDPOINTS", "a, b"),
            ]),
            dir,
        )
        .unwrap();
        assert!(cfg.enabled);
        assert_eq!(cfg.bind_addr, Some("127.0.0.1:0".parse().unwrap()));
        assert_eq!(cfg.relay_url.as_deref(), Some("https://relay.local:3340/"));
        assert_eq!(
            cfg.relay_ca.as_deref(),
            Some(Path::new("/etc/cockatiel/relay-ca.pem"))
        );
        assert_eq!(cfg.relay_bind, Some("127.0.0.1:3340".parse().unwrap()));
        assert_eq!(cfg.relay_allowed_endpoints, vec!["a", "b"]);
    }

    #[test]
    fn socket_env_errors_are_clear() {
        let err = IrohTransportConfig::from_env(
            &env(&[("COCKATIEL_IROH_BIND", "not-a-socket")]),
            Path::new("/tmp"),
        )
        .unwrap_err();
        assert!(err.contains("COCKATIEL_IROH_BIND"), "{err}");
    }

    #[test]
    fn relay_mode_disabled_and_custom() {
        let (mode, _ca) = relay_mode_and_ca(None, None).unwrap();
        assert!(matches!(mode, RelayMode::Disabled));
        let url: RelayUrl = "https://relay.example:3340/".parse().unwrap();
        let (mode, _ca) = relay_mode_and_ca(Some(&url), None).unwrap();
        match mode {
            RelayMode::Custom(map) => {
                assert!(map.contains(&url));
                assert!(map.get(&url).unwrap().quic.is_none());
            }
            other => panic!("expected custom relay mode, got {other:?}"),
        }
    }
}
