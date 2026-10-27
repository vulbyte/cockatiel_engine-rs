//! Hot module discovery: only the names that actually changed may produce a
//! notification, so a steady 5s poll stays silent.

use crate::module_manager::DiscoveryDelta;
use crate::{RescanOutcome, notify_rescan_changes};

fn outcome(delta: DiscoveryDelta) -> RescanOutcome {
    RescanOutcome {
        delta,
        auto_log: vec!["[auto-config] new: registered".to_string()],
        errors: vec![],
    }
}

#[test]
fn hot_scan_is_silent_when_nothing_changed() {
    let mut lines = Vec::new();
    notify_rescan_changes(&RescanOutcome::default(), |line| lines.push(line));
    assert!(lines.is_empty(), "an unchanged poll must not log anything");
}

#[test]
fn hot_scan_notifies_added_removed_and_changed_names() {
    let delta = DiscoveryDelta {
        added: vec!["new-module".to_string()],
        removed: vec!["old-module".to_string()],
        changed: vec!["edited-module".to_string()],
    };
    let mut lines = Vec::new();
    notify_rescan_changes(&outcome(delta), |line| lines.push(line));

    assert_eq!(lines.len(), 2, "auto-config line + one registry summary");
    assert_eq!(lines[0], "[auto-config] new: registered");
    assert!(lines[1].contains("new-module"));
    assert!(lines[1].contains("old-module"));
    assert!(lines[1].contains("edited-module"));
}
