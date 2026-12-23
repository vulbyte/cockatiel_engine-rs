//! Generic engine event broker.
//!
//! Modules publish `EventUpdate`s and authoritative `EventSync` snapshots; the
//! engine validates/stamps them, keys them by `(module_name, event_id)`, and
//! relays the stamped updates to every other connected module. The registry is
//! pure in-memory state so the validation/merge/revision/sync rules are unit
//! tested here without a socket.

use std::collections::{HashMap, HashSet};
use std::sync::{Arc, Mutex};

use crate::cockatiel_protobuf::{EventState, EventSync, EventUpdate};

/// A stored event: the engine-stamped update plus when it was received.
#[derive(Debug, Clone, PartialEq)]
pub(crate) struct StoredEvent {
    pub update: EventUpdate,
    pub received_ms: i64,
}

/// The engine's event registry keyed by `(module_name, event_id)`.
#[derive(Debug, Default)]
pub(crate) struct EventRegistry {
    events: HashMap<(String, String), StoredEvent>,
}

pub(crate) type SharedEvents = Arc<Mutex<EventRegistry>>;

/// Outcome of applying a single `EventUpdate`.
#[derive(Debug, Clone, PartialEq)]
pub(crate) enum ApplyResult {
    /// The stamped update to relay to every other connected module.
    Broadcast(EventUpdate),
    /// A stale revision from the same module instance; ignored.
    Stale,
    /// Invalid input; nothing was stored or relayed.
    Rejected(&'static str),
}

/// Result of applying an authoritative `EventSync`.
#[derive(Debug, Clone, Default, PartialEq)]
pub(crate) struct SyncResult {
    /// Stamped updates/removals to relay to every other connected module.
    pub broadcasts: Vec<EventUpdate>,
    /// Validation rejection reasons (input events skipped).
    pub rejected: Vec<&'static str>,
}

/// Validate an incoming update. Empty event ids and unspecified/unknown states
/// are rejected; all other values are module-managed.
pub(crate) fn validate_update(update: &EventUpdate) -> Result<EventState, &'static str> {
    if update.event_id.trim().is_empty() {
        return Err("empty event_id");
    }
    let state = EventState::try_from(update.state).map_err(|_| "invalid EventState")?;
    if state == EventState::Unspecified {
        return Err("unspecified EventState");
    }
    Ok(state)
}

/// Copy an update and overwrite the trusted origin fields with the engine's
/// authenticated values. Anything the module put in `source` or
/// `source_instance_uuid7` is discarded.
pub(crate) fn stamp_update(
    update: &EventUpdate,
    module_name: &str,
    instance_uuid7: &str,
) -> EventUpdate {
    let mut stamped = update.clone();
    stamped.source = module_name.to_string();
    stamped.source_instance_uuid7 = instance_uuid7.to_string();
    stamped
}

impl EventRegistry {
    pub(crate) fn new() -> Self {
        Self::default()
    }

    /// Apply one module `EventUpdate`. Removals delete the keyed entry and are
    /// always stamped and relayed. Non-removed updates are ignored when a
    /// same-instance entry has a newer revision; otherwise they replace it.
    pub(crate) fn apply_update(
        &mut self,
        module_name: &str,
        instance_uuid7: &str,
        update: &EventUpdate,
        now_ms: i64,
    ) -> ApplyResult {
        if let Err(reason) = validate_update(update) {
            return ApplyResult::Rejected(reason);
        }
        let key = (module_name.to_string(), update.event_id.clone());
        if update.removed {
            self.events.remove(&key);
            let mut stamped = stamp_update(update, module_name, instance_uuid7);
            stamped.removed = true;
            return ApplyResult::Broadcast(stamped);
        }
        if let Some(existing) = self.events.get(&key)
            && existing.update.source_instance_uuid7 == instance_uuid7
            && update.revision < existing.update.revision
        {
            return ApplyResult::Stale;
        }
        let mut stamped = stamp_update(update, module_name, instance_uuid7);
        stamped.removed = false;
        self.events.insert(
            key,
            StoredEvent {
                update: stamped.clone(),
                received_ms: now_ms,
            },
        );
        ApplyResult::Broadcast(stamped)
    }

    /// Apply an authoritative snapshot for `(module_name, instance_uuid7)`.
    /// Every previously stored event for this module whose id is missing from
    /// the snapshot OR whose stored instance differs is removed and relayed as
    /// a stamped removal. Valid snapshot events are stamped/inserted and
    /// relayed as updates. An empty snapshot clears the module's events.
    pub(crate) fn apply_sync(
        &mut self,
        module_name: &str,
        instance_uuid7: &str,
        sync: &EventSync,
        now_ms: i64,
    ) -> SyncResult {
        let mut result = SyncResult::default();
        let mut valid: Vec<EventUpdate> = Vec::new();
        let mut incoming_ids: HashSet<String> = HashSet::new();
        for update in &sync.events {
            match validate_update(update) {
                Ok(_) => {
                    incoming_ids.insert(update.event_id.clone());
                    valid.push(update.clone());
                }
                Err(reason) => result.rejected.push(reason),
            }
        }

        let stale_keys: Vec<(String, String)> = self
            .events
            .iter()
            .filter(|((module, event_id), stored)| {
                module == module_name
                    && (!incoming_ids.contains(event_id)
                        || stored.update.source_instance_uuid7 != instance_uuid7)
            })
            .map(|(key, _)| key.clone())
            .collect();
        let mut stale_keys = stale_keys;
        stale_keys.sort();
        for key in stale_keys {
            if let Some(stored) = self.events.remove(&key) {
                let mut removed = stored.update;
                removed.source = module_name.to_string();
                removed.source_instance_uuid7 = instance_uuid7.to_string();
                removed.removed = true;
                result.broadcasts.push(removed);
            }
        }

        for raw in valid {
            let key = (module_name.to_string(), raw.event_id.clone());
            if raw.removed {
                self.events.remove(&key);
                let mut stamped = stamp_update(&raw, module_name, instance_uuid7);
                stamped.removed = true;
                result.broadcasts.push(stamped);
            } else {
                let mut stamped = stamp_update(&raw, module_name, instance_uuid7);
                stamped.removed = false;
                self.events.insert(
                    key,
                    StoredEvent {
                        update: stamped.clone(),
                        received_ms: now_ms,
                    },
                );
                result.broadcasts.push(stamped);
            }
        }
        result
    }

    /// Snapshot of all currently stored events (deterministically ordered),
    /// used to seed newly connected modules.
    pub(crate) fn snapshot(&self) -> Vec<EventUpdate> {
        let mut keys: Vec<&(String, String)> = self.events.keys().collect();
        keys.sort();
        keys.into_iter()
            .filter_map(|k| self.events.get(k).map(|e| e.update.clone()))
            .collect()
    }

    #[cfg(test)]
    pub(crate) fn len(&self) -> usize {
        self.events.len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn update(id: &str, revision: u32, state: EventState) -> EventUpdate {
        EventUpdate {
            event_id: id.to_string(),
            source: "spoofed".to_string(),
            source_instance_uuid7: "spoofed-instance".to_string(),
            revision,
            state: state as i32,
            priority: 5,
            title: "Title".to_string(),
            markdown: "body".to_string(),
            blocks_json: "[]".to_string(),
            schema_version: 1,
            removed: false,
        }
    }

    #[test]
    fn validation_rejects_empty_id_and_unspecified_or_unknown_state() {
        let mut empty = update("", 1, EventState::Active);
        assert_eq!(validate_update(&empty), Err("empty event_id"));
        empty.event_id = "   ".to_string();
        assert_eq!(validate_update(&empty), Err("empty event_id"));

        let mut unspecified = update("e1", 1, EventState::Active);
        unspecified.state = EventState::Unspecified as i32;
        assert_eq!(validate_update(&unspecified), Err("unspecified EventState"));

        let mut unknown = update("e1", 1, EventState::Active);
        unknown.state = 99;
        assert_eq!(validate_update(&unknown), Err("invalid EventState"));

        for state in [
            EventState::Active,
            EventState::Paused,
            EventState::Closed,
            EventState::Resolved,
            EventState::Cancelled,
            EventState::Expired,
            EventState::Error,
        ] {
            assert_eq!(validate_update(&update("e1", 1, state)), Ok(state));
        }
    }

    #[test]
    fn update_is_stamped_and_replaces_on_new_revision() {
        let mut reg = EventRegistry::new();
        let first = reg.apply_update("events", "inst-1", &update("e1", 1, EventState::Active), 100);
        let ApplyResult::Broadcast(first) = first else {
            panic!("expected broadcast");
        };
        assert_eq!(first.source, "events");
        assert_eq!(first.source_instance_uuid7, "inst-1");
        assert_eq!(first.revision, 1);
        assert_eq!(reg.len(), 1);

        let second = reg.apply_update("events", "inst-1", &update("e1", 2, EventState::Closed), 200);
        let ApplyResult::Broadcast(second) = second else {
            panic!("expected broadcast");
        };
        assert_eq!(second.revision, 2);
        assert_eq!(second.state, EventState::Closed as i32);
        assert_eq!(reg.snapshot()[0].revision, 2);
    }

    #[test]
    fn stale_revision_from_same_instance_is_ignored_but_new_instance_replaces() {
        let mut reg = EventRegistry::new();
        reg.apply_update("events", "inst-1", &update("e1", 5, EventState::Active), 100);
        assert_eq!(
            reg.apply_update("events", "inst-1", &update("e1", 4, EventState::Active), 200),
            ApplyResult::Stale
        );
        assert_eq!(reg.snapshot()[0].revision, 5);

        // Same revision is accepted (only strictly older is stale).
        assert!(matches!(
            reg.apply_update("events", "inst-1", &update("e1", 5, EventState::Paused), 200),
            ApplyResult::Broadcast(_)
        ));
        // A new authenticated instance replaces regardless of revision.
        let res = reg.apply_update("events", "inst-2", &update("e1", 1, EventState::Paused), 300);
        let ApplyResult::Broadcast(upd) = res else {
            panic!("expected replace from new instance");
        };
        assert_eq!(upd.source_instance_uuid7, "inst-2");
        assert_eq!(upd.revision, 1);
    }

    #[test]
    fn invalid_update_is_rejected_without_mutating_registry() {
        let mut reg = EventRegistry::new();
        let mut bad = update("e1", 1, EventState::Active);
        bad.state = 0;
        assert_eq!(
            reg.apply_update("events", "inst-1", &bad, 100),
            ApplyResult::Rejected("unspecified EventState")
        );
        let mut bad_id = update("", 1, EventState::Active);
        bad_id.event_id = String::new();
        assert_eq!(
            reg.apply_update("events", "inst-1", &bad_id, 100),
            ApplyResult::Rejected("empty event_id")
        );
        assert_eq!(reg.len(), 0);
    }

    #[test]
    fn removal_removes_key_and_is_stamped() {
        let mut reg = EventRegistry::new();
        reg.apply_update("events", "inst-1", &update("e1", 1, EventState::Active), 100);
        let mut removal = update("e1", 2, EventState::Cancelled);
        removal.removed = true;
        let res = reg.apply_update("events", "inst-2", &removal, 200);
        let ApplyResult::Broadcast(removed) = res else {
            panic!("expected broadcast removal");
        };
        assert!(removed.removed);
        assert_eq!(removed.source, "events");
        assert_eq!(removed.source_instance_uuid7, "inst-2");
        assert_eq!(reg.len(), 0);
    }

    #[test]
    fn sync_replaces_module_set_and_removes_missing_or_old_instance() {
        let mut reg = EventRegistry::new();
        reg.apply_update("events", "inst-1", &update("keep", 1, EventState::Active), 100);
        reg.apply_update("events", "inst-1", &update("drop", 1, EventState::Active), 100);
        reg.apply_update("other", "inst-x", &update("other-1", 1, EventState::Active), 100);

        let sync = EventSync {
            events: vec![
                update("keep", 1, EventState::Active),
                update("new", 1, EventState::Active),
            ],
        };
        let res = reg.apply_sync("events", "inst-1", &sync, 200);
        assert!(res.rejected.is_empty());
        let removed: Vec<_> = res.broadcasts.iter().filter(|u| u.removed).collect();
        let updated: Vec<_> = res.broadcasts.iter().filter(|u| !u.removed).collect();
        assert_eq!(removed.len(), 1);
        assert_eq!(removed[0].event_id, "drop");
        assert_eq!(removed[0].source_instance_uuid7, "inst-1");
        assert_eq!(updated.len(), 2);
        assert_eq!(reg.len(), 3); // keep, new, other-1

        // A new instance's sync removes the previous instance's same-id events.
        let next = EventSync {
            events: vec![update("new", 1, EventState::Active)],
        };
        let res = reg.apply_sync("events", "inst-2", &next, 300);
        let removed_ids: Vec<_> = res
            .broadcasts
            .iter()
            .filter(|u| u.removed)
            .map(|u| u.event_id.clone())
            .collect();
        assert!(removed_ids.contains(&"keep".to_string()));
        assert!(removed_ids.contains(&"new".to_string()));
        let upd = res
            .broadcasts
            .iter()
            .find(|u| !u.removed)
            .expect("update broadcast");
        assert_eq!(upd.source_instance_uuid7, "inst-2");
        // `other-1` is untouched.
        assert_eq!(reg.len(), 2);
    }

    #[test]
    fn empty_sync_clears_module_events_only() {
        let mut reg = EventRegistry::new();
        reg.apply_update("events", "inst-1", &update("e1", 1, EventState::Active), 100);
        reg.apply_update("events", "inst-1", &update("e2", 1, EventState::Active), 100);
        reg.apply_update("other", "inst-x", &update("o1", 1, EventState::Active), 100);

        let res = reg.apply_sync("events", "inst-1", &EventSync::default(), 200);
        assert_eq!(res.broadcasts.len(), 2);
        assert!(res.broadcasts.iter().all(|u| u.removed));
        assert_eq!(reg.len(), 1);
        assert_eq!(reg.snapshot()[0].event_id, "o1");
    }

    #[test]
    fn sync_rejects_invalid_events_and_still_processes_valid_ones() {
        let mut reg = EventRegistry::new();
        reg.apply_update("events", "inst-1", &update("old", 1, EventState::Active), 100);
        let mut bad = update("bad", 1, EventState::Active);
        bad.state = 0;
        let sync = EventSync {
            events: vec![bad, update("good", 1, EventState::Active)],
        };
        let res = reg.apply_sync("events", "inst-1", &sync, 200);
        assert_eq!(res.rejected, vec!["unspecified EventState"]);
        assert_eq!(res.broadcasts.len(), 2); // remove old + add good
        assert_eq!(reg.len(), 1);
        assert_eq!(reg.snapshot()[0].event_id, "good");
    }
}
