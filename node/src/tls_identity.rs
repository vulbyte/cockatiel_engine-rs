//! Per-node self-signed TLS identity. The node generates its own key/cert on
//! first run; the operator pastes the printed SHA-256 fingerprint into the
//! engine's `.env` (`COCKATIEL_NODE_FINGERPRINTS`) as the mTLS allowlist.

use std::fs;
use std::path::{Path, PathBuf};

use sha2::{Digest, Sha256};

use crate::config::atomic_write;

#[derive(Clone, Debug)]
pub struct TlsIdentity {
    pub cert_path: PathBuf,
    pub key_path: PathBuf,
    pub fingerprint_hex: String,
}

pub fn cert_path(data_dir: &Path) -> PathBuf {
    data_dir.join("tls").join("node-cert.pem")
}

pub fn key_path(data_dir: &Path) -> PathBuf {
    data_dir.join("tls").join("node-key.pem")
}

/// Node-local copy of the engine's TLS cert, captured from the engine's client
/// certificate during an inbound (listen-mode) mTLS handshake. Modules launched
/// by a listen-only node get this path as `COCKATIEL_TLS_CERT`.
pub fn engine_cert_path(data_dir: &Path) -> PathBuf {
    data_dir.join("engine-cert.pem")
}

pub fn write_engine_cert_der(data_dir: &Path, der: &[u8]) -> Result<(), String> {
    use base64::Engine as _;
    let encoded = base64::engine::general_purpose::STANDARD.encode(der);
    let mut pem = String::from("-----BEGIN CERTIFICATE-----\n");
    for chunk in encoded.as_bytes().chunks(64) {
        pem.push_str(std::str::from_utf8(chunk).map_err(|e| e.to_string())?);
        pem.push('\n');
    }
    pem.push_str("-----END CERTIFICATE-----\n");
    let path = engine_cert_path(data_dir);
    if fs::read_to_string(&path).ok().as_deref() != Some(pem.as_str()) {
        atomic_write(&path, pem.as_bytes()).map_err(|e| format!("write {}: {e}", path.display()))?;
    }
    Ok(())
}

pub fn fingerprint_der(der: &[u8]) -> String {
    let digest = Sha256::digest(der);
    let mut out = String::with_capacity(digest.len() * 2);
    for b in digest {
        use std::fmt::Write as _;
        let _ = write!(&mut out, "{:02x}", b);
    }
    out
}

fn fingerprint_pem(pem: &[u8]) -> Result<String, String> {
    let mut reader = std::io::BufReader::new(pem);
    let cert = rustls_pemfile::certs(&mut reader)
        .next()
        .ok_or_else(|| "node certificate PEM contains no certificate".to_string())?
        .map_err(|e| format!("parse node certificate: {e}"))?;
    Ok(fingerprint_der(cert.as_ref()))
}

impl TlsIdentity {
    /// Load the persisted node cert/key, or generate and persist a new
    /// self-signed identity for `node_id`.
    pub fn load_or_create(data_dir: &Path, node_id: &str) -> Result<TlsIdentity, String> {
        let cp = cert_path(data_dir);
        let kp = key_path(data_dir);
        if cp.exists() && kp.exists() {
            let pem = fs::read(&cp).map_err(|e| format!("read {}: {e}", cp.display()))?;
            let fingerprint_hex = fingerprint_pem(&pem)?;
            return Ok(TlsIdentity {
                cert_path: cp,
                key_path: kp,
                fingerprint_hex,
            });
        }
        let certified = rcgen::generate_simple_self_signed(vec![
            node_id.to_string(),
            "localhost".to_string(),
        ])
        .map_err(|e| format!("generate node TLS identity: {e}"))?;
        let cert_pem = certified.cert.pem();
        let key_pem = certified.key_pair.serialize_pem();
        atomic_write(&cp, cert_pem.as_bytes())
            .map_err(|e| format!("write {}: {e}", cp.display()))?;
        atomic_write(&kp, key_pem.as_bytes())
            .map_err(|e| format!("write {}: {e}", kp.display()))?;
        let fingerprint_hex = fingerprint_der(certified.cert.der().as_ref());
        Ok(TlsIdentity {
            cert_path: cp,
            key_path: kp,
            fingerprint_hex,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use uuid::Uuid;

    #[test]
    fn generates_persists_and_reloads_identity() {
        let dir = std::env::temp_dir().join(format!("cockatiel-node-tls-{}", Uuid::now_v7()));
        let first = TlsIdentity::load_or_create(&dir, "node-1").unwrap();
        assert_eq!(first.fingerprint_hex.len(), 64);
        assert!(first.fingerprint_hex.chars().all(|c| c.is_ascii_hexdigit()));
        let second = TlsIdentity::load_or_create(&dir, "node-1").unwrap();
        assert_eq!(first.fingerprint_hex, second.fingerprint_hex);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(&first.key_path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }
        let _ = fs::remove_dir_all(&dir);
    }
}
