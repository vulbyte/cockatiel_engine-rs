//! Structural guards for the PredictionUpdate relay in `main.rs`.
//!
//! The receive loop's arms run in the connection task against a live
//! WebSocket, so they are asserted in the source — the same way the boot-pause
//! gate (`pause_tests.rs`) and the shutdown flush (`shutdown_tests.rs`) are.
//! What the assertions pin is that the relay arm exists, mirrors the Prompt
//! forward shape, filters the origin module out of the broadcast, and gates the
//! origin to the events module / control surface.

/// Extract the PredictionUpdate arm from the receive loop's `match
/// container.payload`, between its own head and the following PromptResponse
/// arm.
fn prediction_arm(src: &str) -> &str {
    let start = src
        .find("Some(EnginePayload::PredictionUpdate(ref update)) => {")
        .expect("the receive loop must have a PredictionUpdate relay arm");
    let end = src[start..]
        .find("Some(EnginePayload::PromptResponse(ref resp)) => {")
        .expect("the PredictionUpdate arm must end where the PromptResponse arm begins")
        + start;
    &src[start..end]
}

/// The arm exists and mirrors the Prompt forward: a fresh Container carrying
/// the same header fields, the cloned payload, and a non-blocking try_send to
/// every connected module except the sender.
#[test]
fn the_prediction_update_arm_exists_and_mirrors_the_prompt_forward() {
    let src = include_str!("../main.rs");
    let arm = prediction_arm(src);

    // The forward is a fresh ContainerForModule with the same header fields as
    // the Prompt arm, carrying the cloned PredictionUpdate.
    assert!(
        arm.contains("let forward = ContainerForModule {"),
        "the arm must build a fresh container"
    );
    assert!(
        arm.contains("version: 3,"),
        "the forward must carry the protocol version"
    );
    assert!(
        arm.contains("auth_token: container.auth_token.clone()"),
        "the forward must carry the auth token"
    );
    assert!(
        arm.contains("module_instance_uuid7: container.module_instance_uuid7.clone()"),
        "the forward must carry the instance uuid"
    );
    assert!(
        arm.contains("payload: Some(ModulePayload::PredictionUpdate(update)),"),
        "the forward must carry the cloned prediction update"
    );

    // The broadcast shape matches Prompt: every module except the sender, via
    // non-blocking try_send.
    assert!(
        arm.contains("filter(|(n, _)| n.as_str() != module_name.as_str())"),
        "the forward must exclude the origin module"
    );
    assert!(
        arm.contains("sender.try_send(forward.clone())"),
        "the forward must be a non-blocking try_send"
    );
}

/// Only a module declaring `broadcast:prediction` (the events brain) or the
/// control surface may broadcast a prediction bar; any other module is ignored
/// with a log line that names it. A random module spoofing a bar would be
/// indistinguishable from a real one, so the origin is gated before the forward.
#[test]
fn the_prediction_update_relay_gates_the_origin() {
    let src = include_str!("../main.rs");
    let arm = prediction_arm(src);

    assert!(
        arm.contains("may_broadcast")
            && arm.contains("broadcast:prediction")
            && arm.contains("effective_permissions"),
        "only the permission holder or the control surface may broadcast"
    );
    assert!(
        arm.contains("log_event_broadcast"),
        "an unauthorised broadcaster must be called out"
    );
    assert!(
        arm.contains("lacks the 'broadcast:prediction' permission"),
        "the log line must name the rule that was violated"
    );
}

/// Extract the PollUpdate arm from the receive loop's `match container.payload`,
/// between its own head and the following PromptResponse arm.
fn poll_arm(src: &str) -> &str {
    let start = src
        .find("Some(EnginePayload::PollUpdate(ref update)) => {")
        .expect("the receive loop must have a PollUpdate relay arm");
    let end = src[start..]
        .find("Some(EnginePayload::PromptResponse(ref resp)) => {")
        .expect("the PollUpdate arm must end where the PromptResponse arm begins")
        + start;
    &src[start..end]
}

/// The PollUpdate arm mirrors the PredictionUpdate arm: same relay shape, same
/// origin gate, same broadcast semantics. Polls are free votes, but the wire
/// relay is identical.
#[test]
fn the_poll_update_arm_exists_and_mirrors_the_prediction_forward() {
    let src = include_str!("../main.rs");
    let arm = poll_arm(src);

    assert!(
        arm.contains("let forward = ContainerForModule {"),
        "the arm must build a fresh container"
    );
    assert!(
        arm.contains("version: 3,"),
        "the forward must carry the protocol version"
    );
    assert!(
        arm.contains("payload: Some(ModulePayload::PollUpdate(update)),"),
        "the forward must carry the cloned poll update"
    );
    assert!(
        arm.contains("filter(|(n, _)| n.as_str() != module_name.as_str())"),
        "the forward must exclude the origin module"
    );
    assert!(
        arm.contains("sender.try_send(forward.clone())"),
        "the forward must be a non-blocking try_send"
    );
}

#[test]
fn the_poll_update_relay_gates_the_origin() {
    let src = include_str!("../main.rs");
    let arm = poll_arm(src);

    assert!(
        arm.contains("may_broadcast")
            && arm.contains("broadcast:poll")
            && arm.contains("effective_permissions"),
        "only the permission holder or the control surface may broadcast"
    );
    assert!(
        arm.contains("log_event_broadcast"),
        "an unauthorised broadcaster must be called out"
    );
    assert!(
        arm.contains("lacks the 'broadcast:poll' permission"),
        "the log line must name the rule that was violated"
    );
}

/// Extract the TimerUpdate arm from the receive loop's `match
/// container.payload`, between its own head and the following PromptResponse
/// arm.
fn timer_arm(src: &str) -> &str {
    let start = src
        .find("Some(EnginePayload::TimerUpdate(ref update)) => {")
        .expect("the receive loop must have a TimerUpdate relay arm");
    let end = src[start..]
        .find("Some(EnginePayload::PromptResponse(ref resp)) => {")
        .expect("the TimerUpdate arm must end where the PromptResponse arm begins")
        + start;
    &src[start..end]
}

#[test]
fn the_timer_update_relay_gates_the_origin() {
    let src = include_str!("../main.rs");
    let arm = timer_arm(src);

    assert!(
        arm.contains("may_broadcast")
            && arm.contains("broadcast:timer")
            && arm.contains("effective_permissions"),
        "only the permission holder or the control surface may broadcast"
    );
    assert!(
        arm.contains("log_event_broadcast"),
        "an unauthorised broadcaster must be called out"
    );
    assert!(
        arm.contains("lacks the 'broadcast:timer' permission"),
        "the log line must name the rule that was violated"
    );
}
