//! Authentication / authorization tests: loopback owner perms, identity gates
//! (control surface / test runner / credential read), and JWT name-trust.

use crate::auth::{AuthSession, AuthStore, generate_auth_token};
use crate::{
    build_engine_tick, compose_rejection_broadcast, compose_rejection_record, is_always_trusted,
    is_control_surface, is_loopback_addr, is_test_runner, may_broadcast,
    may_read_other_credentials, may_write_identity, may_write_sponsor, userdb_actor_perm,
};

fn session(module_name: &str, token: &str, authenticated: bool, last_activity_ms: i64) -> AuthSession {
    AuthSession {
        module_name: module_name.to_string(),
        instance_uuid7: format!("{module_name}-uuid"),
        auth_token: token.to_string(),
        position: "input".to_string(),
        priority: 1,
        authenticated,
        connected_at: Some(last_activity_ms),
        shutdown_at: None,
        last_activity_ms,
        last_probe_at_ms: 0,
        probe_deadline_ms: 0,
        ping_ms: 0,
        ping_sent_at_ms: 0,
        unresponsive: false,
        peer_loopback: true,
        socket_token: 1,
    }
}

#[test]
fn engine_tick_includes_only_live_authenticated_sessions() {
    let sessions = vec![
        session("cockatiel-tui", "tok", true, 1_000),
        session("dead", "", true, 2_000),
        session("unauthed", "tok", false, 3_000),
    ];
    let mut shutdown = session("gone", "tok", true, 4_000);
    shutdown.shutdown_at = Some(4_100);
    let mut sessions = sessions;
    sessions.push(shutdown);

    let tick = build_engine_tick(9_999, &sessions);
    assert_eq!(tick.now_ms, 9_999);
    assert_eq!(tick.modules.len(), 1);
    assert_eq!(tick.modules[0].module_name, "cockatiel-tui");
    assert_eq!(tick.modules[0].last_seen_ms, 1_000);
}

#[test]
fn engine_tick_dedupes_by_name_and_keeps_newest_activity() {
    let sessions = vec![
        session("web-control", "tok-a", true, 5_000),
        session("cockatiel-tui", "tok-b", true, 7_000),
        session("web-control", "tok-c", true, 9_000),
    ];
    let tick = build_engine_tick(10_000, &sessions);
    assert_eq!(tick.modules.len(), 2);
    // Sorted by module name; duplicate collapsed to the max timestamp.
    assert_eq!(tick.modules[0].module_name, "cockatiel-tui");
    assert_eq!(tick.modules[0].last_seen_ms, 7_000);
    assert_eq!(tick.modules[1].module_name, "web-control");
    assert_eq!(tick.modules[1].last_seen_ms, 9_000);
}

#[test]
fn loopback_grants_owner_perm() {
    // A loopback TUI connection may act with owner perms even when the
    // payload supplies no actor.
    assert_eq!(userdb_actor_perm(true, "user"), "owner");
    assert_eq!(userdb_actor_perm(true, ""), "owner");
    // Non-loopback connections keep the supplied actor (remote TUI-login
    // is deferred); the engine/user DB still enforce it.
    assert_eq!(userdb_actor_perm(false, "user"), "user");
    assert_eq!(userdb_actor_perm(false, "admin"), "admin");
    assert_eq!(userdb_actor_perm(false, ""), "");
}

#[test]
fn loopback_addr_detection() {
    assert!(is_loopback_addr(
        &"127.0.0.1:1111".parse::<std::net::SocketAddr>().unwrap()
    ));
    assert!(is_loopback_addr(
        &"[::1]:1111".parse::<std::net::SocketAddr>().unwrap()
    ));
    assert!(!is_loopback_addr(
        &"192.168.1.10:1111".parse::<std::net::SocketAddr>().unwrap()
    ));
    assert!(!is_loopback_addr(
        &"10.0.0.5:1111".parse::<std::net::SocketAddr>().unwrap()
    ));
}

/// A2 — identity gates key off manifest permissions, not module names: a
/// renamed/forked control surface or test runner is admitted, and a module with
/// the familiar name but no permission is refused.
#[test]
fn control_surface_and_trusted_roles() {
    assert!(is_control_surface(&["surface:control".to_string()]));
    assert!(is_control_surface(&["surface:control-child".to_string()]));
    assert!(!is_control_surface(&[]));
    assert!(!is_control_surface(&["platform:twitch".to_string()]));

    assert!(is_always_trusted(&["surface:control".to_string()]));
    assert!(is_always_trusted(&["surface:test-runner".to_string()]));
    // audit-viewer is NOT always-trusted: it uses the client SDK (fresh uuid
    // per connect), so it auto-approves by name like any registered module
    // instead of needing the pinned control-surface uuid.
    assert!(!is_always_trusted(&[]));
    assert!(!is_always_trusted(&["adapter:send".to_string()]));

    assert!(is_test_runner(&["surface:test-runner".to_string()]));
    assert!(!is_test_runner(&["surface:control".to_string()]));

    // A forked/renamed module is admitted by permission alone.
    assert!(is_control_surface(&["surface:control".to_string()]));
    assert!(is_test_runner(&["surface:test-runner".to_string()]));
}

/// Core components are skipped by launchable-module discovery (`kind` is
/// `tui`/`test-runner`), so their runtime identity gets the compatibility
/// permissions their manifests declare.
#[test]
fn core_component_fallback_mirrors_manifest_permissions() {
    let registry = crate::module_manager::ModuleRegistry::new();
    let tui = crate::effective_permissions(&registry, "cockatiel-tui");
    assert!(is_control_surface(&tui));
    let child = crate::effective_permissions(&registry, "cockatiel-tui-child");
    assert!(is_control_surface(&child));
    let runner = crate::effective_permissions(&registry, "cockatiel-test-runner");
    assert!(is_test_runner(&runner));
    assert!(crate::has_permission(&runner, "test:archive"));
    assert!(crate::effective_permissions(&registry, "twitch-adapter").is_empty());
}

/// A2 — credential reads: only the control surface and modules declaring
/// `credentials:read-others` (term-chat's OAuth login) may read other modules'
/// secrets.
#[test]
fn credential_read_gate() {
    assert!(may_read_other_credentials(&["surface:control".to_string()]));
    assert!(may_read_other_credentials(&[
        "identity:write".to_string(),
        "credentials:read-others".to_string()
    ]));
    assert!(!may_read_other_credentials(&["platform:twitch".to_string()]));
    assert!(!may_read_other_credentials(&["chat:demerit".to_string()]));
}

/// Identity writes and event broadcasts are permission-gated; the control
/// surface keeps both powers.
#[test]
fn identity_write_and_broadcast_permissions() {
    assert!(may_write_identity(&["identity:write".to_string()]));
    assert!(!may_write_identity(&["surface:control".to_string()]));
    assert!(!may_write_identity(&[]));
    // Sponsor-only writes use a narrower permission than identity:write.
    assert!(may_write_sponsor(&["sponsor:write".to_string()]));
    assert!(!may_write_sponsor(&["identity:write".to_string()]));
    assert!(!may_write_sponsor(&[]));

    assert!(may_broadcast(
        &["broadcast:prediction".to_string()],
        "broadcast:prediction"
    ));
    assert!(may_broadcast(
        &["broadcast:poll".to_string()],
        "broadcast:poll"
    ));
    assert!(may_broadcast(
        &["broadcast:timer".to_string()],
        "broadcast:timer"
    ));
    // A broadcast permission does not grant a DIFFERENT broadcast.
    assert!(!may_broadcast(
        &["broadcast:prediction".to_string()],
        "broadcast:poll"
    ));
    assert!(may_broadcast(
        &["surface:control".to_string()],
        "broadcast:prediction"
    ));
    assert!(may_broadcast(
        &["surface:control-child".to_string()],
        "broadcast:poll"
    ));
    assert!(!may_broadcast(&[], "broadcast:timer"));
}

/// A3 — JWT name-trust: a valid token bound to its module name passes; the
/// same token under a different name, a different uuid, or a forged token is
/// rejected.
#[test]
fn jwt_name_trust_binding() {
    let store = AuthStore::new("test-secret".to_string());
    let token = store.generate_token("uuid-1", "module-a");

    assert!(store.verify_token("uuid-1", &token, "module-a"));

    // Replay the token under a trusted name -> the name claim mismatches.
    assert!(!store.verify_token("uuid-1", &token, "cockatiel-tui"));
    // Replay under a different uuid.
    assert!(!store.verify_token("uuid-2", &token, "module-a"));
    // Wrong secret -> forged token.
    let forged = generate_auth_token("other-secret", "uuid-1", "module-a");
    assert!(!store.verify_token("uuid-1", &forged, "module-a"));
    // Empty/garbage token.
    assert!(!store.verify_token("uuid-1", "not.a.jwt", "module-a"));
}

/// ChatMessageRejected: the broadcast + persisted record are clear and carry
/// the reason, the original raw message, and what it became (no obscurity).
#[test]
fn rejection_record_contains_reason_raw_and_processed() {
    let b = compose_rejection_broadcast(
        "banned-words",
        "uuid-9",
        "banned word 'x' via leet",
        "b4dx",
        "b*d*",
    );
    assert_eq!(
        b,
        "[banned-words] rejected uuid-9: banned word 'x' via leet (\"b4dx\" -> \"b*d*\")"
    );

    let r = compose_rejection_record(
        "banned-words",
        "LLM risk 0.92 >= 0.5",
        "toxic stuff",
        "t**** **ff",
    );
    assert_eq!(
        r,
        "[rejected by banned-words] LLM risk 0.92 >= 0.5 : \"toxic stuff\" -> \"t**** **ff\""
    );
}

#[test]
fn socket_ownership_tracks_reconnect_takeover() {
    let store = AuthStore::new("secret".to_string());
    let mut s = session("mod", "tok-1", true, 1_000);
    s.socket_token = 10;
    store.insert(s);
    assert!(store.is_socket_owner("mod-uuid", 10));
    // A reconnect re-claims the session under a new socket token; the old
    // socket must no longer be allowed to send.
    store.claim_socket("mod-uuid", 11, 2_000);
    assert!(!store.is_socket_owner("mod-uuid", 10));
    assert!(store.is_socket_owner("mod-uuid", 11));
    assert!(!store.remove_if_socket("mod-uuid", 10));
    assert!(store.is_socket_owner("mod-uuid", 11));
    assert!(store.remove_if_socket("mod-uuid", 11));
    assert!(!store.is_socket_owner("mod-uuid", 11));
}

#[test]
fn ping_rtt_updates_without_touching_liveness_probe_and_resets_on_reconnect() {
    let store = AuthStore::new("secret".to_string());
    let mut s = session("mod", "tok", true, 1_000);
    s.last_probe_at_ms = 900;
    s.probe_deadline_ms = 5_000;
    store.insert(s);

    store.mark_ping_sent("mod-uuid", 2_000);
    assert_eq!(store.record_ping_response("mod-uuid", 2_042), Some(42));
    let got = store.get("mod-uuid").unwrap();
    assert_eq!(got.ping_ms, 42);
    assert_eq!(got.ping_sent_at_ms, 0);
    // Liveness probe state is untouched by the latency ping/response.
    assert_eq!(got.probe_deadline_ms, 5_000);
    assert_eq!(got.last_probe_at_ms, 900);

    // A response with no ping outstanding leaves the last measurement alone.
    assert_eq!(store.record_ping_response("mod-uuid", 3_000), None);
    assert_eq!(store.get("mod-uuid").unwrap().ping_ms, 42);

    // A failed send clears the pending timestamp but keeps the last RTT.
    store.mark_ping_sent("mod-uuid", 3_500);
    store.clear_ping_sent("mod-uuid", 3_500);
    assert_eq!(store.record_ping_response("mod-uuid", 3_600), None);
    assert_eq!(store.get("mod-uuid").unwrap().ping_ms, 42);

    // Reconnect resets the measurement.
    store.mark_ping_sent("mod-uuid", 4_000);
    store.claim_socket("mod-uuid", 2, 4_100);
    let got = store.get("mod-uuid").unwrap();
    assert_eq!(got.ping_ms, 0);
    assert_eq!(got.ping_sent_at_ms, 0);
    assert_eq!(store.record_ping_response("mod-uuid", 4_200), None);
}
