//! Manifest-permission routing.
//!
//! The engine used to route to hardcoded adapter names. These tests pin the
//! replacement: routing is resolved from the CURRENT discovered manifests, an
//! unknown platform or an undeclared capability yields no targets (fail
//! closed), and `"all"` means exactly the modules declaring `adapter:send`.

use crate::module_manager::ModuleRegistry;
use crate::platform_send_targets;
use std::fs;
use std::path::PathBuf;

fn registry_with(entries: &[(&str, &[&str])]) -> (ModuleRegistry, PathBuf) {
    let root = std::env::temp_dir().join(format!(
        "cockatiel-permission-routing-{}",
        uuid::Uuid::now_v7()
    ));
    fs::create_dir_all(&root).unwrap();
    for (name, permissions) in entries {
        let dir = root.join(name);
        fs::create_dir_all(&dir).unwrap();
        let manifest = serde_json::json!({
            "name": name,
            "kind": "module",
            "permissions": permissions,
        });
        fs::write(
            dir.join("cockatiel_module_info.json"),
            serde_json::to_vec(&manifest).unwrap(),
        )
        .unwrap();
    }
    let mut registry = ModuleRegistry::new();
    registry
        .discover(std::slice::from_ref(&root))
        .expect("test manifests discover");
    (registry, root)
}

#[test]
fn all_routes_to_every_adapter_send_module() {
    let (registry, root) = registry_with(&[
        (
            "twitch-adapter",
            &["platform:twitch", "adapter:send", "adapter:channel-stats"],
        ),
        ("kick-adapter", &["platform:kick", "adapter:send"]),
        ("chat-relay", &["adapter:send"]),
        ("not-an-adapter", &["postprocess"]),
    ]);

    assert_eq!(
        platform_send_targets(&registry, "all"),
        vec![
            "chat-relay".to_string(),
            "kick-adapter".to_string(),
            "twitch-adapter".to_string(),
        ],
        "\"all\" must include every adapter:send module and nothing else"
    );

    let _ = fs::remove_dir_all(root);
}

#[test]
fn specific_platforms_route_by_platform_permission() {
    let (registry, root) = registry_with(&[
        ("twitch-adapter", &["platform:twitch", "adapter:send"]),
        ("kick-adapter", &["platform:kick", "adapter:send"]),
        ("chat-relay", &["adapter:send"]),
    ]);

    assert_eq!(
        platform_send_targets(&registry, "twitch"),
        vec!["twitch-adapter".to_string()]
    );
    assert_eq!(
        platform_send_targets(&registry, "kick"),
        vec!["kick-adapter".to_string()]
    );
    // A module with adapter:send but no platform permission is not a target of
    // a per-platform send.
    assert!(platform_send_targets(&registry, "discord").is_empty());
    assert!(platform_send_targets(&registry, "not-a-platform").is_empty());
    assert!(platform_send_targets(&registry, "").is_empty());

    let _ = fs::remove_dir_all(root);
}

#[test]
fn channel_stats_and_stream_control_are_permission_gated() {
    let (registry, root) = registry_with(&[
        (
            "twitch-adapter",
            &[
                "platform:twitch",
                "adapter:channel-stats",
                "adapter:stream-control",
            ],
        ),
        ("chat-relay", &["adapter:send"]),
    ]);

    assert!(registry.has_permission("twitch-adapter", "adapter:channel-stats"));
    assert!(!registry.has_permission("chat-relay", "adapter:channel-stats"));
    assert!(!registry.has_permission("unknown-module", "adapter:channel-stats"));

    assert!(registry.has_permission("twitch-adapter", "adapter:stream-control"));
    assert!(!registry.has_permission("chat-relay", "adapter:stream-control"));
    assert!(!registry.has_permission("unknown-module", "adapter:stream-control"));

    let _ = fs::remove_dir_all(root);
}
