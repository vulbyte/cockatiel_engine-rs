//! Engine-side broker for native platform polls.
//!
//! The events module writes one latest poll command (`platform_poll_command`);
//! platform adapters poll it (`platform_poll_control`) and report their native
//! poll state back (`platform_poll_report`); the events module reads the latest
//! reports per poll (`platform_poll_status`). The store is pure in-memory state
//! so revision assignment, report upsert/prune and status filtering are unit
//! tested without a socket.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use serde::{Deserialize, Serialize};

/// Maximum number of distinct local poll ids whose reports are retained.
pub(crate) const MAX_POLL_IDS: usize = 256;

/// The single active platform-poll command. `revision` is engine-assigned and
/// `updated_at_ms` is stamped when accepted; the caller's revision is ignored.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub(crate) struct PlatformPollCommand {
    #[serde(default)]
    pub revision: u64,
    #[serde(default)]
    pub poll_id: String,
    #[serde(default)]
    pub action: String,
    #[serde(default)]
    pub title: String,
    #[serde(default)]
    pub options: Vec<String>,
    #[serde(default)]
    pub duration_secs: u32,
    #[serde(default)]
    pub multiple: bool,
    #[serde(default)]
    pub platforms: Vec<String>,
    #[serde(default)]
    pub updated_at_ms: i64,
}

/// One adapter's latest report for a `(platform, poll_id)`.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub(crate) struct PlatformPollReport {
    #[serde(default)]
    pub platform: String,
    #[serde(default)]
    pub poll_id: String,
    #[serde(default)]
    pub revision: u64,
    #[serde(default)]
    pub ok: bool,
    #[serde(default)]
    pub error: String,
    #[serde(default)]
    pub status: String,
    #[serde(default)]
    pub platform_poll_id: String,
    #[serde(default)]
    pub title: String,
    #[serde(default)]
    pub options: Vec<String>,
    #[serde(default)]
    pub counts: Vec<i32>,
    #[serde(default)]
    pub multiple: bool,
    #[serde(default)]
    pub updated_at_ms: i64,
}

/// Shared platform-poll broker state.
#[derive(Debug, Default)]
pub(crate) struct PlatformPollStore {
    revision: u64,
    command: Option<PlatformPollCommand>,
    reports: Vec<PlatformPollReport>,
    next_order: u64,
    /// Recency of each local poll id, used to prune the oldest poll ids.
    poll_id_order: HashMap<String, u64>,
}

pub(crate) type SharedPlatformPolls = Arc<Mutex<PlatformPollStore>>;

impl PlatformPollStore {
    pub(crate) fn new() -> Self {
        Self::default()
    }

    /// Replace the latest command and assign the next engine revision.
    pub(crate) fn apply_command(&mut self, payload: &str, now_ms: i64) -> Result<u64, String> {
        let mut command: PlatformPollCommand = serde_json::from_str(payload)
            .map_err(|e| format!("invalid JSON: {e}"))?;
        if !matches!(command.action.as_str(), "create" | "end" | "delete") {
            return Err(format!("invalid 'action': {:?}", command.action));
        }
        if command.poll_id.trim().is_empty() {
            return Err("missing 'poll_id'".to_string());
        }
        self.revision = self.revision.wrapping_add(1);
        command.revision = self.revision;
        command.updated_at_ms = now_ms;
        self.command = Some(command);
        Ok(self.revision)
    }

    /// The latest command JSON the adapters poll, or the empty sentinel.
    pub(crate) fn control_json(&self) -> serde_json::Value {
        match &self.command {
            Some(command) => serde_json::to_value(command).unwrap_or_default(),
            None => serde_json::json!({ "revision": 0, "action": "" }),
        }
    }

    /// Upsert one adapter report keyed by `(platform, poll_id)` and prune the
    /// oldest poll ids beyond [`MAX_POLL_IDS`].
    pub(crate) fn apply_report(&mut self, payload: &str) -> Result<(), String> {
        let report: PlatformPollReport =
            serde_json::from_str(payload).map_err(|e| format!("invalid JSON: {e}"))?;
        if report.platform.trim().is_empty() {
            return Err("missing 'platform'".to_string());
        }
        if report.poll_id.trim().is_empty() {
            return Err("missing 'poll_id'".to_string());
        }
        self.next_order = self.next_order.wrapping_add(1);
        let order = self.next_order;
        self.poll_id_order.insert(report.poll_id.clone(), order);
        if let Some(existing) = self.reports.iter_mut().find(|existing| {
            existing.platform == report.platform && existing.poll_id == report.poll_id
        }) {
            *existing = report;
        } else {
            self.reports.push(report);
        }
        self.prune_poll_ids();
        Ok(())
    }

    fn prune_poll_ids(&mut self) {
        while self.poll_id_order.len() > MAX_POLL_IDS {
            let Some(oldest) = self
                .poll_id_order
                .iter()
                .min_by_key(|(_, order)| **order)
                .map(|(poll_id, _)| poll_id.clone())
            else {
                break;
            };
            self.poll_id_order.remove(&oldest);
            self.reports.retain(|report| report.poll_id != oldest);
        }
    }

    /// The stored reports, optionally filtered by local poll id, in stable
    /// insertion order (an upserted report keeps its original position).
    pub(crate) fn status_json(&self, poll_id: Option<&str>) -> serde_json::Value {
        let reports: Vec<&PlatformPollReport> = self
            .reports
            .iter()
            .filter(|report| match poll_id {
                Some(id) if !id.is_empty() => report.poll_id == id,
                _ => true,
            })
            .collect();
        serde_json::json!({ "reports": reports })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn empty_control_returns_the_zero_sentinel() {
        let store = PlatformPollStore::new();
        assert_eq!(
            store.control_json(),
            serde_json::json!({ "revision": 0, "action": "" })
        );
    }

    #[test]
    fn commands_replace_the_previous_one_with_monotonic_engine_revisions() {
        let mut store = PlatformPollStore::new();

        // Caller revision 99 is ignored; engine assigns 1 and stamps updated_at.
        let rev = store
            .apply_command(
                r#"{
                    "revision": 99,
                    "poll_id": "p1",
                    "action": "create",
                    "title": "Best mineral?",
                    "options": ["Coal", "Opal"],
                    "duration_secs": 300,
                    "multiple": true,
                    "platforms": ["twitch", "discord"]
                }"#,
                1_000,
            )
            .unwrap();
        assert_eq!(rev, 1);
        let json = store.control_json();
        assert_eq!(json["revision"], 1);
        assert_eq!(json["poll_id"], "p1");
        assert_eq!(json["action"], "create");
        assert_eq!(json["title"], "Best mineral?");
        assert_eq!(json["options"], serde_json::json!(["Coal", "Opal"]));
        assert_eq!(json["duration_secs"], 300);
        assert_eq!(json["multiple"], true);
        assert_eq!(json["platforms"], serde_json::json!(["twitch", "discord"]));
        assert_eq!(json["updated_at_ms"], 1_000);

        // A second command replaces the latest one; revision keeps increasing
        // even when the caller sends a bogus or absent revision.
        let rev = store
            .apply_command(
                r#"{"revision": 0, "poll_id": "p1", "action": "end", "platforms": []}"#,
                2_000,
            )
            .unwrap();
        assert_eq!(rev, 2);
        let json = store.control_json();
        assert_eq!(json["revision"], 2);
        assert_eq!(json["action"], "end");
        assert_eq!(json["title"], "");
        assert_eq!(json["updated_at_ms"], 2_000);

        // Malformed payloads and invalid actions/poll ids are rejected without
        // bumping the revision or clobbering the latest command.
        assert!(store.apply_command("not-json", 3_000).is_err());
        assert!(
            store
                .apply_command(r#"{"action":"bogus","poll_id":"p1"}"#, 3_000)
                .is_err()
        );
        assert!(
            store
                .apply_command(r#"{"action":"create","poll_id":""}"#, 3_000)
                .is_err()
        );
        assert_eq!(store.control_json()["revision"], 2);
    }

    #[test]
    fn reports_upsert_by_platform_and_poll_id_and_filter_by_poll_id() {
        let mut store = PlatformPollStore::new();

        let first = serde_json::json!({
            "platform": "twitch",
            "poll_id": "p1",
            "revision": 1,
            "ok": true,
            "error": "",
            "status": "active",
            "platform_poll_id": "tw-1",
            "title": "Best mineral?",
            "options": ["Coal", "Opal"],
            "counts": [3, 5],
            "multiple": false,
            "updated_at_ms": 100,
        });
        store.apply_report(&first.to_string()).unwrap();

        // Same (platform, poll_id) replaces in place and preserves insertion
        // order ahead of a newly inserted poll.
        let second = serde_json::json!({
            "platform": "twitch",
            "poll_id": "p1",
            "revision": 1,
            "ok": true,
            "status": "closed",
            "platform_poll_id": "tw-1",
            "title": "Best mineral?",
            "options": ["Coal", "Opal"],
            "counts": [4, 6],
            "updated_at_ms": 200,
        });
        store.apply_report(&second.to_string()).unwrap();
        let other = serde_json::json!({
            "platform": "discord",
            "poll_id": "p2",
            "status": "active",
            "updated_at_ms": 300,
        });
        store.apply_report(&other.to_string()).unwrap();

        let all = store.status_json(None);
        let reports = all["reports"].as_array().unwrap();
        assert_eq!(reports.len(), 2);
        assert_eq!(reports[0]["platform"], "twitch");
        assert_eq!(reports[0]["status"], "closed");
        assert_eq!(reports[0]["counts"], serde_json::json!([4, 6]));
        assert_eq!(reports[1]["platform"], "discord");
        assert_eq!(reports[1]["poll_id"], "p2");

        // Empty filter = all; nonempty filter = only that local poll id.
        assert_eq!(store.status_json(Some(""))["reports"].as_array().unwrap().len(), 2);
        let p1 = store.status_json(Some("p1"));
        let p1 = p1["reports"].as_array().unwrap();
        assert_eq!(p1.len(), 1);
        assert_eq!(p1[0]["platform"], "twitch");
        assert_eq!(store.status_json(Some("p2"))["reports"].as_array().unwrap().len(), 1);
        assert!(store.status_json(Some("missing"))["reports"].as_array().unwrap().is_empty());

        // Invalid payloads are refused and do not touch stored reports.
        assert!(store.apply_report("not-json").is_err());
        assert!(store.apply_report(r#"{"poll_id":"p1"}"#).is_err());
        assert!(store.apply_report(r#"{"platform":"twitch"}"#).is_err());
        assert_eq!(store.status_json(None)["reports"].as_array().unwrap().len(), 2);
    }

    #[test]
    fn report_pruning_keeps_the_newest_poll_ids() {
        let mut store = PlatformPollStore::new();
        for i in 0..=MAX_POLL_IDS {
            let report = serde_json::json!({
                "platform": "twitch",
                "poll_id": format!("p{i}"),
                "status": "active",
                "updated_at_ms": i as i64,
            });
            store.apply_report(&report.to_string()).unwrap();
        }
        let json = store.status_json(None);
        let reports = json["reports"].as_array().unwrap();
        assert_eq!(reports.len(), MAX_POLL_IDS);
        assert_eq!(reports[0]["poll_id"], "p1");
        assert_eq!(reports[MAX_POLL_IDS - 1]["poll_id"], format!("p{MAX_POLL_IDS}"));

        // Re-updating an existing poll id makes it recent; inserting a new one
        // prunes the next-oldest poll id.
        let refresher = serde_json::json!({
            "platform": "twitch",
            "poll_id": "p1",
            "status": "active",
            "updated_at_ms": 9_999,
        });
        store.apply_report(&refresher.to_string()).unwrap();
        let newer = serde_json::json!({
            "platform": "twitch",
            "poll_id": "p-new",
            "status": "active",
        });
        store.apply_report(&newer.to_string()).unwrap();
        let json = store.status_json(None);
        let reports = json["reports"].as_array().unwrap();
        assert_eq!(reports.len(), MAX_POLL_IDS);
        assert!(reports.iter().any(|r| r["poll_id"] == "p1"));
        assert!(reports.iter().any(|r| r["poll_id"] == "p-new"));
        assert!(!reports.iter().any(|r| r["poll_id"] == "p2"));
    }
}
