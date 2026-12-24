//! Node identity (persisted node_id + per-boot id) and engine epoch fencing.

use std::fs;
use std::io;
use std::path::{Path, PathBuf};

use cockatiel_proto::proto::NodeIdentity;
use uuid::Uuid;

use crate::config::atomic_write;

#[derive(Clone, Debug)]
pub struct Identity {
    pub node_id: String,
    pub node_boot_id: String,
    pub name: String,
    pub os: String,
    pub arch: String,
    pub node_version: String,
}

impl Identity {
    pub fn load(
        data_dir: &Path,
        override_id: Option<&str>,
        name: &str,
    ) -> io::Result<Identity> {
        let node_id = load_or_create_node_id(data_dir, override_id)?;
        Ok(Identity {
            node_id,
            node_boot_id: Uuid::now_v7().to_string(),
            name: name.to_string(),
            os: std::env::consts::OS.to_string(),
            arch: std::env::consts::ARCH.to_string(),
            node_version: env!("CARGO_PKG_VERSION").to_string(),
        })
    }

    pub fn to_proto(&self) -> NodeIdentity {
        NodeIdentity {
            node_id: self.node_id.clone(),
            node_boot_id: self.node_boot_id.clone(),
            name: self.name.clone(),
            os: self.os.clone(),
            arch: self.arch.clone(),
            node_version: self.node_version.clone(),
        }
    }
}

/// Use the explicit override when present, else read `<data_dir>/node_id`, else
/// generate a UUID7 and persist it owner-only.
pub fn load_or_create_node_id(data_dir: &Path, override_id: Option<&str>) -> io::Result<String> {
    if let Some(id) = override_id.map(str::trim).filter(|s| !s.is_empty()) {
        return Ok(id.to_string());
    }
    let path = data_dir.join("node_id");
    if let Ok(raw) = fs::read_to_string(&path) {
        let id = raw.trim();
        if !id.is_empty() {
            return Ok(id.to_string());
        }
    }
    fs::create_dir_all(data_dir)?;
    let id = Uuid::now_v7().to_string();
    atomic_write(&path, format!("{id}\n").as_bytes())?;
    Ok(id)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AckEpochDecision {
    Accepted(u64),
    Stale,
}

/// Pure fencing rule: an ack below the highest stored engine epoch is stale;
/// otherwise the highest accepted epoch is `max(stored, ack)`.
pub fn decide_ack_epoch(stored: u64, ack_epoch: u64) -> AckEpochDecision {
    if ack_epoch < stored {
        AckEpochDecision::Stale
    } else {
        AckEpochDecision::Accepted(stored.max(ack_epoch))
    }
}

pub struct EpochStore {
    path: PathBuf,
    highest: u64,
}

impl EpochStore {
    pub fn load(path: PathBuf) -> EpochStore {
        let highest = fs::read_to_string(&path)
            .ok()
            .and_then(|s| s.trim().parse::<u64>().ok())
            .unwrap_or(0);
        EpochStore { path, highest }
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn highest(&self) -> u64 {
        self.highest
    }

    /// Apply a RegisterAck epoch. Stale acks are rejected without modifying
    /// disk; accepted acks persist the new maximum.
    pub fn accept_ack(&mut self, ack_epoch: u64) -> io::Result<AckEpochDecision> {
        match decide_ack_epoch(self.highest, ack_epoch) {
            AckEpochDecision::Stale => Ok(AckEpochDecision::Stale),
            AckEpochDecision::Accepted(next) => {
                if next != self.highest || !self.path.exists() {
                    atomic_write(&self.path, format!("{next}\n").as_bytes())?;
                }
                self.highest = next;
                Ok(AckEpochDecision::Accepted(next))
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_dir(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("cockatiel-node-{tag}-{}", Uuid::now_v7()));
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn node_id_is_generated_and_persisted() {
        let dir = temp_dir("id");
        let first = load_or_create_node_id(&dir, None).unwrap();
        assert!(!first.is_empty());
        let second = load_or_create_node_id(&dir, None).unwrap();
        assert_eq!(first, second);
        let on_disk = fs::read_to_string(dir.join("node_id")).unwrap();
        assert_eq!(on_disk.trim(), first);
        assert_eq!(load_or_create_node_id(&dir, Some("override")).unwrap(), "override");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn epoch_persists_and_rejects_stale_ack() {
        let dir = temp_dir("epoch");
        let path = dir.join("engine_epoch");
        let mut store = EpochStore::load(path.clone());
        assert_eq!(store.highest(), 0);

        assert_eq!(store.accept_ack(5).unwrap(), AckEpochDecision::Accepted(5));
        assert_eq!(store.highest(), 5);
        assert_eq!(fs::read_to_string(&path).unwrap().trim(), "5");

        assert_eq!(store.accept_ack(4).unwrap(), AckEpochDecision::Stale);
        assert_eq!(store.highest(), 5);
        assert_eq!(fs::read_to_string(&path).unwrap().trim(), "5");

        assert_eq!(store.accept_ack(5).unwrap(), AckEpochDecision::Accepted(5));
        assert_eq!(store.accept_ack(9).unwrap(), AckEpochDecision::Accepted(9));

        let reloaded = EpochStore::load(path.clone());
        assert_eq!(reloaded.highest(), 9);
        assert_eq!(reloaded.highest(), 9);
        assert_eq!(decide_ack_epoch(9, 3), AckEpochDecision::Stale);
        assert_eq!(decide_ack_epoch(9, 12), AckEpochDecision::Accepted(12));

        let _ = fs::remove_dir_all(&dir);
    }
}
