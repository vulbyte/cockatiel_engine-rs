//! Optional iroh QUIC tunnel for the node <-> engine control link.
//!
//! The node binds its own iroh endpoint (`presets::Minimal`, no n0 DNS, relay
//! disabled or custom), opens one bidirectional QUIC stream to the engine, and
//! exposes it as an `AsyncRead + AsyncWrite` stream. The existing pinned-TLS
//! WebSocket session (NodeEnvelope, mTLS client cert + auth token) runs over
//! that stream unchanged, so protocol behavior matches direct WSS.

use std::{
    io,
    path::{Path, PathBuf},
    pin::Pin,
    sync::Arc,
    task::{Context, Poll},
    time::Duration,
};

use iroh::{
    Endpoint, EndpointAddr, EndpointId, RelayConfig, RelayMap, RelayMode, RelayUrl, SecretKey,
    endpoint::{Connection, RecvStream, SendStream, presets},
    tls::CaTlsConfig,
};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio_rustls::rustls::pki_types::CertificateDer;

use crate::config::{Config, atomic_write};

pub const ALPN: &[u8] = b"cockatiel/node/1";

const CONNECT_TIMEOUT_SECS: u64 = 15;

/// A bidirectional iroh QUIC stream plus its owning connection handle.
pub struct IrohDuplex {
    connection: Connection,
    recv: RecvStream,
    send: SendStream,
}

impl IrohDuplex {
    pub fn close(&self, reason: &[u8]) {
        self.connection.close(0u32.into(), reason);
    }
}

impl AsyncRead for IrohDuplex {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        AsyncRead::poll_read(Pin::new(&mut self.recv), cx, buf)
    }
}

impl AsyncWrite for IrohDuplex {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        AsyncWrite::poll_write(Pin::new(&mut self.send), cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        AsyncWrite::poll_flush(Pin::new(&mut self.send), cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        AsyncWrite::poll_shutdown(Pin::new(&mut self.send), cx)
    }
}

impl Drop for IrohDuplex {
    fn drop(&mut self) {
        self.connection.close(0u32.into(), b"node session ended");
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
        return Err(format!("invalid iroh node key file {}", path.display()));
    }
    let key = SecretKey::generate();
    atomic_write(path, &key.to_bytes())
        .map_err(|e| format!("write iroh node key {}: {e}", path.display()))?;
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

fn parse_relay_url(raw: &str) -> Result<RelayUrl, String> {
    raw.parse::<RelayUrl>()
        .map_err(|e| format!("invalid COCKATIEL_IROH_RELAY_URL '{raw}': {e}"))
}

fn addr_from_id(config: &Config, id: EndpointId) -> Result<EndpointAddr, String> {
    let mut addr = EndpointAddr::new(id);
    for ip in &config.iroh_engine_addrs {
        addr = addr.with_ip_addr(*ip);
    }
    if let Some(raw) = &config.iroh_relay_url {
        addr = addr.with_relay_url(parse_relay_url(raw)?);
    }
    Ok(addr)
}

/// Resolve the engine endpoint address from either the persisted ticket
/// (JSON string or file path) or explicit id + addresses.
pub fn load_engine_endpoint_addr(config: &Config) -> Result<EndpointAddr, String> {
    if let Some(ticket) = &config.iroh_engine_ticket {
        let trimmed = ticket.trim();
        let raw_json = if trimmed.starts_with('{') {
            Some(trimmed.to_string())
        } else {
            let path = PathBuf::from(trimmed);
            if path.exists() {
                Some(
                    std::fs::read_to_string(&path)
                        .map_err(|e| format!("read iroh ticket {}: {e}", path.display()))?,
                )
            } else {
                None
            }
        };
        if let Some(raw) = raw_json {
            let parsed: EndpointAddr = serde_json::from_str(&raw)
                .map_err(|e| format!("parse iroh ticket: {e}"))?;
            return Ok(augment_ticket_addr(parsed, config)?);
        }
        if let Ok(id) = trimmed.parse::<EndpointId>() {
            return addr_from_id(config, id);
        }
        return Err(format!(
            "COCKATIEL_IROH_ENGINE_TICKET '{}' is neither a ticket file, JSON ticket, nor endpoint id",
            trimmed
        ));
    }
    let id_raw = config
        .iroh_engine_id
        .as_deref()
        .ok_or_else(|| "missing COCKATIEL_IROH_ENGINE_TICKET / COCKATIEL_IROH_ENGINE_ID".to_string())?;
    let id: EndpointId = id_raw
        .trim()
        .parse()
        .map_err(|e| format!("invalid iroh engine endpoint id '{id_raw}': {e}"))?;
    addr_from_id(config, id)
}

fn augment_ticket_addr(mut addr: EndpointAddr, config: &Config) -> Result<EndpointAddr, String> {
    if addr.relay_urls().next().is_none() {
        if let Some(raw) = &config.iroh_relay_url {
            addr = addr.with_relay_url(parse_relay_url(raw)?);
        }
    }
    for ip in &config.iroh_engine_addrs {
        addr = addr.with_ip_addr(*ip);
    }
    Ok(addr)
}

fn relay_url_for(config: &Config) -> Result<Option<RelayUrl>, String> {
    if let Some(raw) = &config.iroh_relay_url {
        return Ok(Some(parse_relay_url(raw)?));
    }
    // A ticket produced by the engine carries the configured custom relay URL.
    if let Ok(addr) = load_engine_endpoint_addr(config) {
        if let Some(url) = addr.relay_urls().next() {
            return Ok(Some(url.clone()));
        }
    }
    Ok(None)
}

pub async fn build_endpoint(config: &Config) -> Result<Endpoint, String> {
    let key = load_or_create_secret_key(&config.iroh_node_key)?;
    let relay_url = relay_url_for(config)?;
    let ca = match &config.iroh_relay_ca {
        Some(path) => CaTlsConfig::custom_roots(load_custom_roots(path)?),
        None if relay_url.is_some() => {
            let mut ca = CaTlsConfig::default();
            if let Some(path) = &config.tls_cert
                && let Ok(roots) = load_custom_roots(path)
            {
                ca = ca.with_extra_roots(roots);
            }
            ca
        }
        None => CaTlsConfig::default(),
    };
    let relay_mode = match relay_url {
        Some(url) => {
            let map = RelayMap::empty();
            map.insert(url.clone(), Arc::new(RelayConfig::new(url, None)));
            RelayMode::Custom(map)
        }
        None => RelayMode::Disabled,
    };
    Endpoint::builder(presets::Minimal)
        .secret_key(key)
        .alpns(vec![ALPN.to_vec()])
        .relay_mode(relay_mode)
        .ca_tls_config(ca)
        .bind()
        .await
        .map_err(|e| format!("bind node iroh endpoint: {e}"))
}

pub async fn connect_stream(
    endpoint: &Endpoint,
    addr: &EndpointAddr,
) -> Result<IrohDuplex, String> {
    let fut = async {
        let connection = endpoint
            .connect(addr.clone(), ALPN)
            .await
            .map_err(|e| format!("iroh connect to engine: {e}"))?;
        let (send, recv) = connection
            .open_bi()
            .await
            .map_err(|e| format!("iroh open bidirectional stream: {e}"))?;
        Ok(IrohDuplex {
            connection,
            recv,
            send,
        })
    };
    tokio::time::timeout(Duration::from_secs(CONNECT_TIMEOUT_SECS), fut)
        .await
        .map_err(|_| "iroh connect timed out".to_string())?
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::TransportMode;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use uuid::Uuid;

    fn temp_config(tag: &str) -> (Config, PathBuf) {
        let dir = std::env::temp_dir().join(format!("cockatiel-node-iroh-{tag}-{}", Uuid::now_v7()));
        std::fs::create_dir_all(&dir).unwrap();
        let config = Config {
            engine_ip: "127.0.0.1".into(),
            engine_port: 9735,
            tls_cert: Some(dir.join("cert.pem")),
            node_token: Some("tok".into()),
            node_name: "node".into(),
            data_dir: dir.clone(),
            node_id_override: None,
            module_paths: vec![],
            engine_epoch_file: dir.join("engine_epoch"),
            transport: TransportMode::Iroh,
            iroh_engine_ticket: None,
            iroh_engine_id: None,
            iroh_engine_addrs: vec![],
            iroh_relay_url: None,
            iroh_relay_ca: None,
            iroh_node_key: dir.join("iroh_node_key"),
            listen: None,
            pinned_engine_fingerprint: None,
        };
        (config, dir)
    }

    #[test]
    fn key_is_persisted_owner_only() {
        let (config, dir) = temp_config("key");
        let first = load_or_create_secret_key(&config.iroh_node_key).unwrap();
        let second = load_or_create_secret_key(&config.iroh_node_key).unwrap();
        assert_eq!(first.public(), second.public());
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&config.iroh_node_key)
                .unwrap()
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(mode, 0o600);
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn ticket_and_id_parse_to_endpoint_addr() {
        let (mut config, dir) = temp_config("addr");
        let secret = SecretKey::generate();
        let id = secret.public();
        let relay: RelayUrl = "https://relay.local:3340/".parse().unwrap();
        let addr = EndpointAddr::new(id)
            .with_ip_addr("127.0.0.1:4444".parse().unwrap())
            .with_relay_url(relay.clone());
        let ticket_path = dir.join("iroh_engine_ticket");
        std::fs::write(&ticket_path, serde_json::to_string(&addr).unwrap()).unwrap();
        config.iroh_engine_ticket = Some(ticket_path.to_string_lossy().to_string());
        let parsed = load_engine_endpoint_addr(&config).unwrap();
        assert_eq!(parsed.id, id);
        assert!(parsed.ip_addrs().any(|a| a.port() == 4444));
        assert!(parsed.relay_urls().any(|u| *u == relay));

        config.iroh_engine_ticket = None;
        config.iroh_engine_id = Some(id.to_string());
        config.iroh_engine_addrs = vec!["127.0.0.1:4444".parse().unwrap()];
        let parsed = load_engine_endpoint_addr(&config).unwrap();
        assert_eq!(parsed.id, id);
        assert!(parsed.ip_addrs().any(|a| a.port() == 4444));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn two_local_endpoints_round_trip_bytes_without_n0() {
        let (config_a, dir_a) = temp_config("a");
        let (config_b, dir_b) = temp_config("b");
        let endpoint_a = build_endpoint(&config_a).await.unwrap();
        let endpoint_b = build_endpoint(&config_b).await.unwrap();
        let addr_a = endpoint_a.addr();

        let accept_endpoint = endpoint_a.clone();
        let accept = tokio::spawn(async move {
            let incoming = accept_endpoint.accept().await.expect("incoming");
            let mut accepting = incoming.accept().expect("accepting");
            accepting.alpn().await.expect("alpn");
            let conn = accepting.await.expect("conn");
            let (mut send, mut recv) = conn.accept_bi().await.expect("bi");
            let data = recv.read_to_end(1024).await.expect("read");
            send.write_all(&data).await.expect("write echo");
            send.finish().expect("finish");
            tokio::time::sleep(Duration::from_millis(50)).await;
            conn.closed().await;
        });

        let mut stream = tokio::time::timeout(
            Duration::from_secs(20),
            connect_stream(&endpoint_b, &addr_a),
        )
        .await
        .expect("connect timed out")
        .unwrap();
        stream.write_all(b"cockatiel-over-iroh").await.unwrap();
        stream.shutdown().await.unwrap();
        let mut buf = Vec::new();
        tokio::time::timeout(Duration::from_secs(10), stream.read_to_end(&mut buf))
            .await
            .expect("read timed out")
            .unwrap();
        assert_eq!(buf, b"cockatiel-over-iroh");
        drop(stream);

        tokio::time::timeout(Duration::from_secs(10), accept)
            .await
            .expect("accept task timed out")
            .unwrap();
        endpoint_a.close().await;
        endpoint_b.close().await;
        let _ = std::fs::remove_dir_all(&dir_a);
        let _ = std::fs::remove_dir_all(&dir_b);
    }
}
