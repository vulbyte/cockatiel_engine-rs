//! TLS for the engine's WebSocket listener. The engine only accepts WSS://
//! connections: every client must complete a TLS handshake against the engine's
//! self-signed certificate before any Cockatiel frame is exchanged.
//!
//! A self-signed cert + key are generated once and persisted under the engine's
//! `tls/` directory so restarts reuse them (clients pin this exact cert via the
//! `COCKATIEL_TLS_CERT` env var the supervisor sets; if the engine regenerated
//! a fresh cert every boot, every client would have to re-fetch it).

use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use tokio_rustls::rustls;
use tokio_rustls::rustls::pki_types::{CertificateDer, PrivateKeyDer};
use tokio_rustls::{TlsAcceptor, TlsConnector};

/// Install the aws-lc-rs rustls CryptoProvider once per process. Needed when
/// dependency features enable both ring and aws-lc-rs (e.g. iroh-relay), where
/// `ClientConfig::builder()` can no longer auto-select a provider.
pub fn install_crypto_provider() {
    let _ = tokio_rustls::rustls::crypto::aws_lc_rs::default_provider().install_default();
}

/// Directory (relative to the engine's cwd) holding the generated cert/key.
pub fn tls_dir() -> PathBuf {
    PathBuf::from("tls")
}

pub fn cert_path() -> PathBuf {
    tls_dir().join("cockatiel-cert.pem")
}

pub fn key_path() -> PathBuf {
    tls_dir().join("cockatiel-key.pem")
}

/// Load (or, on first run, generate and persist) the self-signed certificate +
/// key, then build a TLS acceptor from them. Returns the acceptor and the cert
/// path (so callers can surface it in logs).
pub fn build_tls_acceptor() -> Result<(TlsAcceptor, PathBuf), String> {
    install_crypto_provider();
    let (cert_der, key_der) = ensure_cert()?;
    let provider = Arc::new(tokio_rustls::rustls::crypto::aws_lc_rs::default_provider());
    let config = rustls::ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| format!("failed to build TLS server config: {}", e))?
        // Optional client certificates: existing module clients without one keep
        // working, while node clients can present their self-signed cert so the
        // node listener can capture its fingerprint during registration.
        .with_client_cert_verifier(Arc::new(AcceptAnyClientCert { mandatory: false }))
        .with_single_cert(vec![cert_der], key_der)
        .map_err(|e| format!("failed to build TLS server config: {}", e))?;
    Ok((TlsAcceptor::from(Arc::new(config)), cert_path()))
}

/// Ensure the persisted engine self-signed cert/key exist (generating on first
/// run). Used by optional transports (e.g. the embedded iroh relay) that need
/// the same certificate material.
#[cfg_attr(not(feature = "iroh-relay"), allow(dead_code))]
pub fn ensure_cert_files() -> Result<(), String> {
    ensure_cert().map(|_| ())
}

/// Load a PEM certificate chain + private key from explicit paths. The first
/// certificate is returned as the chain head.
#[cfg_attr(not(feature = "iroh-relay"), allow(dead_code))]
pub fn load_cert_and_key(
    cert_path: &Path,
    key_path: &Path,
) -> Result<(Vec<CertificateDer<'static>>, PrivateKeyDer<'static>), String> {
    let bytes =
        std::fs::read(cert_path).map_err(|e| format!("read cert {}: {}", cert_path.display(), e))?;
    let mut reader = std::io::BufReader::new(bytes.as_slice());
    let certs: Vec<CertificateDer<'static>> = rustls_pemfile::certs(&mut reader)
        .collect::<Result<_, _>>()
        .map_err(|e| format!("parse cert {}: {}", cert_path.display(), e))?;
    if certs.is_empty() {
        return Err(format!("no certificate in {}", cert_path.display()));
    }
    let key_der = load_key(key_path)?;
    Ok((certs, key_der))
}

fn ensure_cert() -> Result<(CertificateDer<'static>, PrivateKeyDer<'static>), String> {
    let cert_path = cert_path();
    let key_path = key_path();

    if cert_path.exists() && key_path.exists() {
        // One-time remediation: a key written before perms were tightened may
        // still be world-readable. Best-effort — a failure to chmod is not
        // fatal, the key still loads.
        let _ = crate::config::chmod_owner_only(&key_path);
        let cert_der = load_cert(&cert_path)?;
        let key_der = load_key(&key_path)?;
        return Ok((cert_der, key_der));
    }

    // Generate a self-signed cert valid for the loopback names/IPs every
    // client uses. IP SANs are required — rustls verifies the hostname against
    // the cert, and an IP SAN is distinct from a DNS SAN.
    let mut params =
        rcgen::CertificateParams::new(vec![]).map_err(|e| format!("cert params: {}", e))?;
    params.subject_alt_names = vec![
        rcgen::SanType::DnsName(
            rcgen::Ia5String::try_from("localhost").map_err(|e| format!("san: {}", e))?,
        ),
        rcgen::SanType::IpAddress(std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST)),
        rcgen::SanType::IpAddress(std::net::IpAddr::V6(std::net::Ipv6Addr::LOCALHOST)),
    ];
    let key_pair =
        rcgen::KeyPair::generate().map_err(|e| format!("key generation failed: {}", e))?;
    let certified = params
        .self_signed(&key_pair)
        .map_err(|e| format!("cert generation failed: {}", e))?;
    let cert_pem = certified.pem();
    let key_pem = key_pair.serialize_pem();

    std::fs::create_dir_all(tls_dir()).map_err(|e| format!("tls dir: {}", e))?;
    std::fs::write(&cert_path, &cert_pem).map_err(|e| format!("write cert: {}", e))?;
    std::fs::write(&key_path, &key_pem).map_err(|e| format!("write key: {}", e))?;
    // The private key must be owner-only (the cert stays 0644 — clients must
    // read it to pin the self-signed identity).
    crate::config::chmod_owner_only(&key_path).map_err(|e| format!("chmod key: {}", e))?;

    let cert_der = load_cert(&cert_path)?;
    let key_der = load_key(&key_path)?;
    Ok((cert_der, key_der))
}

fn load_cert(path: &Path) -> Result<CertificateDer<'static>, String> {
    let bytes = std::fs::read(path).map_err(|e| format!("read cert {}: {}", path.display(), e))?;
    let mut reader = std::io::BufReader::new(bytes.as_slice());
    rustls_pemfile::certs(&mut reader)
        .next()
        .ok_or_else(|| format!("no certificate in {}", path.display()))?
        .map_err(|e| format!("parse cert {}: {}", path.display(), e))
}

fn load_key(path: &Path) -> Result<PrivateKeyDer<'static>, String> {
    let bytes = std::fs::read(path).map_err(|e| format!("read key {}: {}", path.display(), e))?;
    let mut reader = std::io::BufReader::new(bytes.as_slice());
    rustls_pemfile::private_key(&mut reader)
        .map_err(|e| format!("parse key {}: {}", path.display(), e))?
        .ok_or_else(|| format!("no private key in {}", path.display()))
}

/// SHA-256 hex fingerprint of a DER certificate (lowercase, no separators).
/// This is the identity pasted into the peer's `.env` allowlist.
pub fn fingerprint_der(cert: &CertificateDer<'_>) -> String {
    use sha2::{Digest, Sha256};
    let digest = Sha256::digest(cert.as_ref());
    let mut out = String::with_capacity(digest.len() * 2);
    for b in digest {
        use std::fmt::Write as _;
        let _ = write!(&mut out, "{:02x}", b);
    }
    out
}

/// Normalize a user-pasted SHA-256 fingerprint (`sha256:AB:CD...` → `abcd...`).
pub fn normalize_fingerprint(raw: &str) -> Option<String> {
    let mut s = raw.trim().to_ascii_lowercase();
    if let Some(rest) = s.strip_prefix("sha256:") {
        s = rest.trim().to_string();
    }
    let cleaned: String = s
        .chars()
        .filter(|c| !matches!(c, ':' | ' ' | '\t' | '\n' | '\r'))
        .collect();
    if cleaned.len() == 64 && cleaned.chars().all(|c| c.is_ascii_hexdigit()) {
        Some(cleaned)
    } else {
        None
    }
}

/// Parse `COCKATIEL_NODE_FINGERPRINTS`: comma/whitespace/newline separated
/// SHA-256 fingerprints (invalid entries are ignored).
pub fn parse_fingerprint_list(raw: &str) -> Vec<String> {
    raw.split(|c: char| c == ',' || c.is_whitespace())
        .filter_map(normalize_fingerprint)
        .collect()
}

#[derive(Debug)]
struct AcceptAnyClientCert {
    mandatory: bool,
}

impl tokio_rustls::rustls::server::danger::ClientCertVerifier for AcceptAnyClientCert {
    fn offer_client_auth(&self) -> bool {
        true
    }

    fn client_auth_mandatory(&self) -> bool {
        self.mandatory
    }

    fn root_hint_subjects(&self) -> &[tokio_rustls::rustls::DistinguishedName] {
        &[]
    }

    fn verify_client_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _now: tokio_rustls::rustls::pki_types::UnixTime,
    ) -> Result<
        tokio_rustls::rustls::server::danger::ClientCertVerified,
        tokio_rustls::rustls::Error,
    > {
        // Chain validation is intentionally not PKI-based: self-signed node
        // certs are authenticated by exact SHA-256 fingerprint in the node
        // registry/listener. Signature verification below still proves
        // possession of the certificate's private key.
        Ok(tokio_rustls::rustls::server::danger::ClientCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &tokio_rustls::rustls::DigitallySignedStruct,
    ) -> Result<
        tokio_rustls::rustls::client::danger::HandshakeSignatureValid,
        tokio_rustls::rustls::Error,
    > {
        tokio_rustls::rustls::crypto::verify_tls12_signature(
            message,
            cert,
            dss,
            &tokio_rustls::rustls::crypto::aws_lc_rs::default_provider()
                .signature_verification_algorithms,
        )
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &tokio_rustls::rustls::DigitallySignedStruct,
    ) -> Result<
        tokio_rustls::rustls::client::danger::HandshakeSignatureValid,
        tokio_rustls::rustls::Error,
    > {
        tokio_rustls::rustls::crypto::verify_tls13_signature(
            message,
            cert,
            dss,
            &tokio_rustls::rustls::crypto::aws_lc_rs::default_provider()
                .signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<tokio_rustls::rustls::SignatureScheme> {
        tokio_rustls::rustls::crypto::aws_lc_rs::default_provider()
            .signature_verification_algorithms
            .supported_schemes()
    }
}

/// A node-link TLS acceptor that REQUIRES a client certificate. The cert's
/// SHA-256 fingerprint is checked against the engine's allowlist by the node
/// listener before any protocol frame is processed.
pub fn build_node_tls_acceptor() -> Result<TlsAcceptor, String> {
    install_crypto_provider();
    let (cert_der, key_der) = ensure_cert()?;
    let provider = Arc::new(tokio_rustls::rustls::crypto::aws_lc_rs::default_provider());
    let config = tokio_rustls::rustls::ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| format!("failed to build TLS server config: {}", e))?
        .with_client_cert_verifier(Arc::new(AcceptAnyClientCert { mandatory: true }))
        .with_single_cert(vec![cert_der], key_der)
        .map_err(|e| format!("failed to build TLS server config: {}", e))?;
    Ok(TlsAcceptor::from(Arc::new(config)))
}

/// A client certificate verifier for dialing nodes: accepts the node's
/// self-signed certificate on first contact (capturing its exact DER SHA-256
/// fingerprint), or requires the exact pinned fingerprint when one is known.
/// Still verifies TLS 1.2/1.3 handshake signatures so the peer proves
/// possession of the certificate's private key.
#[derive(Debug)]
struct CaptureServerCertVerifier {
    expected_fingerprint: Option<String>,
    captured: Arc<Mutex<Option<String>>>,
}

impl tokio_rustls::rustls::client::danger::ServerCertVerifier for CaptureServerCertVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &tokio_rustls::rustls::pki_types::ServerName<'_>,
        _ocsp_response: &[u8],
        _now: tokio_rustls::rustls::pki_types::UnixTime,
    ) -> Result<
        tokio_rustls::rustls::client::danger::ServerCertVerified,
        tokio_rustls::rustls::Error,
    > {
        let fingerprint = fingerprint_der(end_entity);
        if let Some(expected) = self.expected_fingerprint.as_deref()
            && !expected.is_empty()
            && !fingerprint.eq_ignore_ascii_case(expected)
        {
            return Err(tokio_rustls::rustls::Error::General(format!(
                "node certificate fingerprint mismatch: expected {expected}, got {fingerprint}"
            )));
        }
        *self.captured.lock().unwrap() = Some(fingerprint);
        Ok(tokio_rustls::rustls::client::danger::ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &tokio_rustls::rustls::DigitallySignedStruct,
    ) -> Result<
        tokio_rustls::rustls::client::danger::HandshakeSignatureValid,
        tokio_rustls::rustls::Error,
    > {
        tokio_rustls::rustls::crypto::verify_tls12_signature(
            message,
            cert,
            dss,
            &tokio_rustls::rustls::crypto::aws_lc_rs::default_provider()
                .signature_verification_algorithms,
        )
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &tokio_rustls::rustls::DigitallySignedStruct,
    ) -> Result<
        tokio_rustls::rustls::client::danger::HandshakeSignatureValid,
        tokio_rustls::rustls::Error,
    > {
        tokio_rustls::rustls::crypto::verify_tls13_signature(
            message,
            cert,
            dss,
            &tokio_rustls::rustls::crypto::aws_lc_rs::default_provider()
                .signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<tokio_rustls::rustls::SignatureScheme> {
        tokio_rustls::rustls::crypto::aws_lc_rs::default_provider()
            .signature_verification_algorithms
            .supported_schemes()
    }
}

/// Build a TLS connector that presents the engine's certificate as its client
/// certificate and captures/verifies the node's server certificate fingerprint.
pub fn build_node_client_connector(
    expected_fingerprint: Option<&str>,
) -> Result<(TlsConnector, Arc<Mutex<Option<String>>>), String> {
    install_crypto_provider();
    ensure_cert_files()?;
    let (certs, key) = load_cert_and_key(&cert_path(), &key_path())?;
    let expected = expected_fingerprint
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty());
    let captured = Arc::new(Mutex::new(None));
    let verifier = CaptureServerCertVerifier {
        expected_fingerprint: expected,
        captured: Arc::clone(&captured),
    };
    let provider = Arc::new(tokio_rustls::rustls::crypto::aws_lc_rs::default_provider());
    let config = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| format!("failed to build TLS client config: {}", e))?
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(verifier))
        .with_client_auth_cert(certs, key)
        .map_err(|e| format!("failed to build TLS client config: {}", e))?;
    Ok((TlsConnector::from(Arc::new(config)), captured))
}

#[cfg(test)]
mod fingerprint_tests {
    use super::*;

    #[test]
    fn parses_pasted_fingerprints() {
        let hex = "AB".repeat(32);
        assert_eq!(
            normalize_fingerprint(&format!("sha256:{}", hex.to_lowercase())),
            Some(hex.to_lowercase())
        );
        assert_eq!(
            normalize_fingerprint(&format!("SHA256:{}", hex)),
            Some(hex.to_lowercase())
        );
        let colon = hex
            .as_bytes()
            .chunks(2)
            .map(|c| std::str::from_utf8(c).unwrap())
            .collect::<Vec<_>>()
            .join(":");
        assert_eq!(normalize_fingerprint(&colon), Some(hex.to_lowercase()));
        assert_eq!(normalize_fingerprint("not-a-fingerprint"), None);
        let list = parse_fingerprint_list(&format!(
            "sha256:{}, \n  {}  bad",
            hex.to_lowercase(),
            hex.to_lowercase()
        ));
        assert_eq!(list.len(), 2);
        assert_eq!(list[0], hex.to_lowercase());
    }
}
