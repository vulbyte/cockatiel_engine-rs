//! Authentication / authorization tests: loopback owner perms, identity gates
//! (control surface / test runner / credential read), and JWT name-trust.

use crate::auth::{AuthStore, generate_auth_token};
use crate::{
    compose_rejection_broadcast, compose_rejection_record, is_always_trusted, is_control_surface,
    is_loopback_addr, is_test_runner, may_broadcast, may_read_other_credentials,
    may_write_identity, userdb_actor_perm,
};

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
    assert!(!may_read_other_credentials(&["chat:reprimand".to_string()]));
}

/// Identity writes and event broadcasts are permission-gated; the control
/// surface keeps both powers.
#[test]
fn identity_write_and_broadcast_permissions() {
    assert!(may_write_identity(&["identity:write".to_string()]));
    assert!(!may_write_identity(&["surface:control".to_string()]));
    assert!(!may_write_identity(&[]));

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
