//! Structural guards for the generic EventUpdate/EventSync relay in `main.rs`.
//!
//! The receive loop arms run in the per-connection task against a live
//! WebSocket, so (like `prediction_tests.rs`) these assert the source shape:
//! both arms exist, stamp via the registry, filter out the origin module, and
//! relay with non-blocking `try_send`. The pure validation/merge/revision/sync
//! rules are unit-tested in `events.rs`.

fn event_update_arm(src: &str) -> &str {
    let start = src
        .find("Some(EnginePayload::EventUpdate(ref update)) => {")
        .expect("the receive loop must have an EventUpdate arm");
    let end = src[start..]
        .find("Some(EnginePayload::EventSync(ref sync)) => {")
        .expect("EventUpdate arm must end where the EventSync arm begins")
        + start;
    &src[start..end]
}

fn event_sync_arm(src: &str) -> &str {
    let start = src
        .find("Some(EnginePayload::EventSync(ref sync)) => {")
        .expect("the receive loop must have an EventSync arm");
    let end = src[start..]
        .find("Some(EnginePayload::StatusNotice(ref notice)) => {")
        .expect("EventSync arm must end where the StatusNotice arm begins")
        + start;
    &src[start..end]
}

#[test]
fn event_update_arm_validates_stamps_stores_and_relays() {
    let src = include_str!("../main.rs");
    let arm = event_update_arm(src);

    assert!(arm.contains("events.lock()"), "must use the shared registry");
    assert!(
        arm.contains("registry.apply_update(")
            && arm.contains("&module_name")
            && arm.contains("&instance_uuid7"),
        "must stamp with the authenticated module name and instance"
    );
    assert!(
        arm.contains("ApplyResult::Rejected(reason)")
            && arm.contains("log_event_validation_once"),
        "invalid updates must be rejected and logged"
    );
    assert!(
        arm.contains("ApplyResult::Stale"),
        "stale revisions must be ignored"
    );
    assert!(
        arm.contains("let forward = ContainerForModule {")
            && arm.contains("version: 3,")
            && arm.contains("payload: Some(ModulePayload::EventUpdate(stamped)),"),
        "must build a fresh ContainerForModule carrying the stamped update"
    );
    assert!(
        arm.contains("filter(|(n, _)| n.as_str() != module_name.as_str())"),
        "must not relay the update back to the origin module"
    );
    assert!(
        arm.contains("sender.try_send(forward.clone())"),
        "must relay with non-blocking try_send"
    );
}

#[test]
fn event_sync_arm_replaces_snapshot_and_relays_to_others() {
    let src = include_str!("../main.rs");
    let arm = event_sync_arm(src);

    assert!(
        arm.contains("registry.apply_sync(")
            && arm.contains("&module_name")
            && arm.contains("&instance_uuid7"),
        "sync must be applied against the authenticated module instance"
    );
    assert!(
        arm.contains("for reason in &result.rejected")
            && arm.contains("log_event_validation_once"),
        "invalid sync events must be logged"
    );
    assert!(
        arm.contains("for stamped in result.broadcasts")
            && arm.contains("payload: Some(ModulePayload::EventUpdate(stamped)),"),
        "sync must broadcast stamped updates/removals"
    );
    assert!(
        arm.contains("filter(|(n, _)| n.as_str() != module_name.as_str())"),
        "must not relay sync updates back to the origin module"
    );
    assert!(
        arm.contains("sender.try_send(forward.clone())"),
        "must relay with non-blocking try_send"
    );
}

#[test]
fn new_connections_receive_the_current_event_snapshot() {
    let src = include_str!("../main.rs");
    let start = src
        .find("// Replay the current event registry to this newly connected module")
        .expect("must replay the registry to new connections");
    let end = src[start..]
        .find("    loop {")
        .expect("snapshot replay must sit before the read loop")
        + start;
    let replay = &src[start..end];
    assert!(replay.contains("events.lock().unwrap().snapshot()"));
    assert!(replay.contains("payload: Some(ModulePayload::EventUpdate(update)),"));
    assert!(replay.contains("tx.send(frame)"));
}
