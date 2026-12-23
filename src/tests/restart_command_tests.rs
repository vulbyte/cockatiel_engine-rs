//! Centralized `<flag><module-or-command> restart` parsing, classification,
//! target resolution, admin gating, confirmation flow and module-list replies.

use std::path::PathBuf;
use std::time::{Duration, Instant};

use crate::cockatiel_protobuf::{Command, Commands, UserData};
use crate::command_aliases::CommandAliases;
use crate::command_registry::CommandRegistry;
use crate::module_manager::ModuleRegistry;
use crate::restart_command::{
    PendingRestart, PendingRestartStore, RestartTimings, cancelled_reply,
    confirmation_prompt_reply, connect_timeout, denial_reply, is_admin_or_owner,
    is_module_in_use, parse_confirmation, parse_restart, parse_yes_no, resolve_target,
    should_report_early_failure, supervised_module_names, supervised_modules, success_reply,
    unknown_target_reply,
};
use crate::{CommandAction, classify_command};

fn registry() -> CommandRegistry {
    let mut r = CommandRegistry::default();
    let cmd = |name: &str| Command {
        command_name: name.to_string(),
        command_flag: "!".to_string(),
        command_description: String::new(),
        command_flags: vec![],
        raw_args: String::new(),
    };
    r.register(
        "fish-service",
        Commands {
            commands: vec![cmd("fish")],
            alert_on_unknown_command: true,
        },
    );
    r.register(
        "events",
        Commands {
            commands: vec![cmd("trivia")],
            alert_on_unknown_command: false,
        },
    );
    r.register(
        "tts-service",
        Commands {
            commands: vec![cmd("tts")],
            alert_on_unknown_command: false,
        },
    );
    r.register(
        "ghost-module",
        Commands {
            commands: vec![cmd("ghost")],
            alert_on_unknown_command: false,
        },
    );
    r
}

fn discovered_with(names: &[&str]) -> (ModuleRegistry, PathBuf) {
    let root = std::env::temp_dir().join(format!("ckt-restart-{}", uuid::Uuid::now_v7()));
    for name in names {
        let dir = root.join(name);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(
            dir.join("cockatiel_module_info.json"),
            serde_json::json!({ "name": name }).to_string(),
        )
        .unwrap();
    }
    let mut registry = ModuleRegistry::new();
    registry.discover(std::slice::from_ref(&root)).unwrap();
    (registry, root)
}

fn empty_aliases(tag: &str) -> (CommandAliases, PathBuf) {
    let dir = std::env::temp_dir().join(format!(
        "ckt-restart-alias-{tag}-{}",
        uuid::Uuid::now_v7()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("config.json");
    let content = r#"{"timeline_database_location":"./x.db","timeline_database_backup_location":"./y.db","port":9734}"#;
    std::fs::write(&path, content).unwrap();
    let cfg: crate::config::Config = serde_json::from_str(content).unwrap();
    let state = std::sync::Arc::new(std::sync::Mutex::new(crate::config::ConfigState {
        path,
        last_size: 0,
        last_modified: None,
        config: cfg,
        pin: 0,
        jwt_secret: String::new(),
    }));
    (CommandAliases::load(&state), dir)
}

fn command(flag: &str, name: &str) -> Command {
    Command {
        command_name: name.to_string(),
        command_flag: flag.to_string(),
        command_description: String::new(),
        command_flags: vec![],
        raw_args: String::new(),
    }
}

fn chat_with(user_data: Option<UserData>) -> crate::cockatiel_protobuf::ChatMessage {
    crate::cockatiel_protobuf::ChatMessage {
        platform: "twitch".to_string(),
        raw_data: vec![],
        raw_message: String::new(),
        user_uuid7: "some_chatter".to_string(),
        command: None,
        user_data,
        channel_id: "chan-1".to_string(),
    }
}

#[test]
fn parses_only_exact_restart_requests() {
    let flags = ["!"];
    assert_eq!(
        parse_restart("!fish restart", &flags),
        Some(crate::restart_command::RestartRequest {
            flag: "!".to_string(),
            target: "fish".to_string()
        })
    );
    assert_eq!(
        parse_restart("  !Fish   RESTART  ", &flags),
        Some(crate::restart_command::RestartRequest {
            flag: "!".to_string(),
            target: "Fish".to_string()
        })
    );
    assert_eq!(
        parse_restart("!fish Restart", &flags).map(|r| r.target),
        Some("fish".to_string())
    );
    assert_eq!(parse_restart("!fish", &flags), None);
    assert_eq!(parse_restart("!fish restart now", &flags), None);
    assert_eq!(parse_restart("!fish restart please", &flags), None);
    assert_eq!(parse_restart("!fish start", &flags), None);
    assert_eq!(parse_restart("! restart", &flags), None);
    assert_eq!(parse_restart("fish restart", &flags), None);
    assert_eq!(parse_restart("", &flags), None);
}

#[test]
fn custom_prefix_and_longest_flag_matching() {
    let flags = ["!", "?", "!!"];
    assert_eq!(
        parse_restart("?fish restart", &flags),
        Some(crate::restart_command::RestartRequest {
            flag: "?".to_string(),
            target: "fish".to_string()
        })
    );
    // Longest matching known flag wins.
    assert_eq!(
        parse_restart("!!fish restart", &flags),
        Some(crate::restart_command::RestartRequest {
            flag: "!!".to_string(),
            target: "fish".to_string()
        })
    );
    // An unregistered prefix is not a restart request.
    assert_eq!(parse_restart("#fish restart", &flags), None);
}

#[test]
fn classify_handles_restart_and_keeps_help_precedence() {
    let r = registry();
    assert!(matches!(
        classify_command("!fish restart", &r, "!"),
        CommandAction::Restart { flag, target } if flag == "!" && target == "fish"
    ));
    assert!(matches!(
        classify_command("!FISH RESTART", &r, "!"),
        CommandAction::Restart { flag, target } if flag == "!" && target == "FISH"
    ));
    // `!help ...` keeps precedence over restart detection.
    assert!(matches!(
        classify_command("!help fish restart", &r, "!"),
        CommandAction::Help(Some(arg)) if arg == "fish restart"
    ));
    assert!(matches!(
        classify_command("!help restart", &r, "!"),
        CommandAction::Help(Some(arg)) if arg == "restart"
    ));
    // Extra args are not a restart — the normal command path still handles it.
    assert!(matches!(
        classify_command("!fish restart extra", &r, "!"),
        CommandAction::Attach(cmd) if cmd.command_name == "fish"
    ));
    // Unknown command with extra args still goes to the alerting path.
    assert!(matches!(
        classify_command("!bogus restart extra", &r, "!"),
        CommandAction::Alert { flag, name } if flag == "!" && name == "bogus"
    ));
}

#[test]
fn classify_carries_custom_registered_flag() {
    let mut r = CommandRegistry::default();
    r.set_token("?");
    r.register(
        "fish-service",
        Commands {
            commands: vec![command("!", "fish")],
            alert_on_unknown_command: false,
        },
    );
    assert!(matches!(
        classify_command("?fish restart", &r, "?"),
        CommandAction::Restart { flag, target } if flag == "?" && target == "fish"
    ));
    // `!` is no longer a command prefix once the global token is `?`.
    assert!(matches!(
        classify_command("!fish restart", &r, "?"),
        CommandAction::None
    ));
}

#[test]
fn multi_char_token_allows_immediate_restart_and_help() {
    let r = registry();
    assert!(matches!(
        crate::restart_command::parse_restart("botfish restart", &["bot"]),
        Some(crate::restart_command::RestartRequest { flag, target }) if flag == "bot" && target == "fish"
    ));
    assert!(matches!(
        classify_command("botfish restart", &r, "bot"),
        CommandAction::Restart { flag, target } if flag == "bot" && target == "fish"
    ));
    assert!(matches!(
        classify_command("bothelp", &r, "bot"),
        CommandAction::Help(None)
    ));
    assert!(matches!(
        classify_command("bothelp fish", &r, "bot"),
        CommandAction::Help(Some(arg)) if arg == "fish"
    ));
}

#[test]
fn resolves_target_by_module_name_then_by_command_owner() {
    let (discovered, root) = discovered_with(&["fish-service", "events", "tts", "tts-service"]);
    let r = registry();
    let (aliases, alias_dir) = empty_aliases("resolve");

    // Manifest/module name, case-insensitive.
    assert_eq!(
        resolve_target("FISH-SERVICE", "!", &discovered, &r, &aliases),
        Some("fish-service".to_string())
    );
    // Command word `!trivia` is owned by module `events`.
    assert_eq!(
        resolve_target("TRIVIA", "!", &discovered, &r, &aliases),
        Some("events".to_string())
    );
    // A module name wins over a command word that maps to a different module.
    assert_eq!(
        resolve_target("tts", "!", &discovered, &r, &aliases),
        Some("tts".to_string())
    );
    // Unknown command/module.
    assert_eq!(
        resolve_target("nope", "!", &discovered, &r, &aliases),
        None
    );
    // Command owner that is not a discovered/supervised module is unresolved.
    assert_eq!(
        resolve_target("ghost", "!", &discovered, &r, &aliases),
        None
    );

    let _ = std::fs::remove_dir_all(&root);
    let _ = std::fs::remove_dir_all(&alias_dir);
}

#[test]
fn resolves_custom_prefix_live_and_persisted_aliases_per_flag() {
    let (discovered, root) = discovered_with(&["fish-service", "banned-words"]);
    let mut r = CommandRegistry::default();
    r.set_token("?");
    r.register(
        "fish-service",
        Commands {
            commands: vec![command("?", "fish")],
            alert_on_unknown_command: false,
        },
    );
    let (aliases, alias_dir) = empty_aliases("custom-prefix");

    // Live registry owner under typed flag `?`.
    assert_eq!(
        resolve_target("fish", "?", &discovered, &r, &aliases),
        Some("fish-service".to_string())
    );
    // Same word under a different flag does not match the live owner.
    assert_eq!(
        resolve_target("fish", "!", &discovered, &r, &aliases),
        None
    );

    // Persisted alias under the current global token, no live registration.
    aliases.record_commands(
        "banned-words",
        &Commands {
            commands: vec![command("!", "bannedwords")],
            alert_on_unknown_command: false,
        },
        "?",
    );
    assert_eq!(
        resolve_target("BANNEDWORDS", "?", &discovered, &r, &aliases),
        Some("banned-words".to_string())
    );
    // Wrong flag: unique word fallback still finds it.
    assert_eq!(
        resolve_target("bannedwords", "!", &discovered, &r, &aliases),
        Some("banned-words".to_string())
    );

    let _ = std::fs::remove_dir_all(&root);
    let _ = std::fs::remove_dir_all(&alias_dir);
}

#[test]
fn resolves_crashed_module_via_persisted_alias_without_live_registration() {
    let (discovered, root) = discovered_with(&["banned-words", "alpha", "beta"]);
    // Live registry has NO registration for banned-words (module crashed).
    let r = CommandRegistry::default();
    let (aliases, alias_dir) = empty_aliases("crashed");
    aliases.record_commands(
        "banned-words",
        &Commands {
            commands: vec![command("!", "bannedwords")],
            alert_on_unknown_command: false,
        },
        "!",
    );
    assert_eq!(
        resolve_target("BANNEDWORDS", "!", &discovered, &r, &aliases),
        Some("banned-words".to_string())
    );
    // Ambiguous aliases resolve to None.
    aliases.record_commands(
        "alpha",
        &Commands {
            commands: vec![command("!", "shared")],
            alert_on_unknown_command: false,
        },
        "!",
    );
    aliases.record_commands(
        "beta",
        &Commands {
            commands: vec![command("!", "shared")],
            alert_on_unknown_command: false,
        },
        "!",
    );
    assert_eq!(
        resolve_target("shared", "!", &discovered, &r, &aliases),
        None
    );
    // Alias target not in discovery is unresolved.
    aliases.record_commands(
        "ghost-module",
        &Commands {
            commands: vec![command("!", "ghostword")],
            alert_on_unknown_command: false,
        },
        "!",
    );
    assert_eq!(
        resolve_target("ghostword", "!", &discovered, &r, &aliases),
        None
    );
    let _ = std::fs::remove_dir_all(&root);
    let _ = std::fs::remove_dir_all(&alias_dir);
}

#[test]
fn unknown_target_reply_lists_all_supervised_modules_sorted() {
    let (discovered, root) = discovered_with(&["zeta", "alpha", "mid"]);
    let names = supervised_module_names(&discovered);
    assert_eq!(
        names,
        vec!["alpha".to_string(), "mid".to_string(), "zeta".to_string()]
    );
    let (aliases, alias_dir) = empty_aliases("unknown");
    let r = registry();
    let modules = supervised_modules(&discovered, &r, &aliases, "!");
    let reply = unknown_target_reply("bogus", "!", &modules);
    assert!(reply.contains("bogus"), "{reply}");
    assert!(reply.contains("alpha, mid, zeta"), "{reply}");
    assert!(reply.contains("`!<module-or-command> restart`"), "{reply}");

    // Typed flag appears in the usage instruction.
    let reply = unknown_target_reply("bogus", "?", &modules);
    assert!(reply.contains("`?<module-or-command> restart`"), "{reply}");

    let _ = std::fs::remove_dir_all(&root);
    let _ = std::fs::remove_dir_all(&alias_dir);
}

#[test]
fn supervised_module_listing_includes_sorted_aliases() {
    let (discovered, root) = discovered_with(&["fish-service", "events"]);
    let r = registry();
    let (aliases, alias_dir) = empty_aliases("listing");
    aliases.record_commands(
        "fish-service",
        &Commands {
            commands: vec![command("!", "fish"), command("?", "fishword")],
            alert_on_unknown_command: false,
        },
        "!",
    );
    let modules = supervised_modules(&discovered, &r, &aliases, "!");
    assert_eq!(
        modules[0].label(),
        "events (aliases: !trivia)"
    );
    assert_eq!(
        modules[1].label(),
        "fish-service (aliases: !fish, !fishword)"
    );
    let _ = std::fs::remove_dir_all(&root);
    let _ = std::fs::remove_dir_all(&alias_dir);
}

#[test]
fn supervised_module_listing_renders_aliases_with_current_global_token() {
    let (discovered, root) = discovered_with(&["fish-service", "events"]);
    let r = registry();
    let (aliases, alias_dir) = empty_aliases("listing-token");
    // Old persisted flags are ignored for display; the current global token
    // prefixes every alias.
    aliases.record_commands(
        "fish-service",
        &Commands {
            commands: vec![command("!", "fish"), command("?", "fishword")],
            alert_on_unknown_command: false,
        },
        "!",
    );
    let modules = supervised_modules(&discovered, &r, &aliases, "?");
    assert_eq!(
        modules[0].label(),
        "events (aliases: ?trivia)"
    );
    assert_eq!(
        modules[1].label(),
        "fish-service (aliases: ?fish, ?fishword)"
    );
    let _ = std::fs::remove_dir_all(&root);
    let _ = std::fs::remove_dir_all(&alias_dir);
}

#[test]
fn admin_and_owner_gate_is_trusted_user_data_only() {
    assert!(!is_admin_or_owner(&chat_with(None), false));
    assert!(!is_admin_or_owner(&chat_with(Some(UserData::default())), false));
    // Adapter-supplied flags without a successful user-db enrichment fail closed.
    assert!(!is_admin_or_owner(
        &chat_with(Some(UserData {
            is_owner: true,
            is_admin: true,
            ..Default::default()
        })),
        false
    ));
    assert!(!is_admin_or_owner(&chat_with(Some(UserData::default())), true));
    assert!(is_admin_or_owner(
        &chat_with(Some(UserData {
            is_admin: true,
            ..Default::default()
        })),
        true
    ));
    assert!(is_admin_or_owner(
        &chat_with(Some(UserData {
            is_owner: true,
            ..Default::default()
        })),
        true
    ));
    assert_eq!(success_reply("fish"), "`fish` restarted.");
    assert!(denial_reply().to_lowercase().contains("admin"));
    assert!(denial_reply().to_lowercase().contains("owner"));
}

#[test]
fn early_failure_and_timeout_use_live_state() {
    let timings = RestartTimings::default();
    let settle = timings.early_fail_settle;
    let after = settle + std::time::Duration::from_millis(1);
    // Not yet settled: never report early failure.
    assert!(!should_report_early_failure(
        false,
        settle - std::time::Duration::from_millis(1),
        false,
        false,
        false,
        settle
    ));
    // Settled, dead and not building: report.
    assert!(should_report_early_failure(
        false, after, false, false, false, settle
    ));
    // Connected, running or still building: no early failure.
    assert!(!should_report_early_failure(
        false, after, true, false, false, settle
    ));
    assert!(!should_report_early_failure(
        false, after, false, true, false, settle
    ));
    assert!(!should_report_early_failure(
        false, after, false, false, true, settle
    ));
    // Terminal modules keep the exception.
    assert!(!should_report_early_failure(
        true, after, false, false, false, settle
    ));

    // Timeout follows the live build state (not the initial start result).
    assert_eq!(
        connect_timeout(true, &timings),
        timings.build_connect_timeout
    );
    assert_eq!(
        connect_timeout(false, &timings),
        timings.direct_connect_timeout
    );
}

#[test]
fn registry_owner_lookup_is_case_insensitive() {
    let r = registry();
    assert_eq!(
        r.owner_case_insensitive("!", "FISH"),
        Some("fish-service".to_string())
    );
    assert_eq!(r.owner_case_insensitive("!", "missing"), None);
    assert_eq!(r.flags(), vec!["!".to_string()]);
}

#[test]
fn parses_yes_no_replies() {
    for yes in ["y", "Y", "yes", " YES ", "\tyes\n"] {
        assert_eq!(parse_yes_no(yes), Some(true), "{yes:?}");
        assert_eq!(parse_confirmation(yes), Some(true), "{yes:?}");
    }
    for no in ["n", "N", "no", " No "] {
        assert_eq!(parse_yes_no(no), Some(false), "{no:?}");
    }
    for other in ["", "yep", "yes please", "no!", "maybe"] {
        assert_eq!(parse_yes_no(other), None, "{other:?}");
    }
}

#[test]
fn in_use_decision_requires_any_active_state() {
    assert!(!is_module_in_use(false, false, false, false));
    assert!(is_module_in_use(true, false, false, false));
    assert!(is_module_in_use(false, true, false, false));
    assert!(is_module_in_use(false, false, true, false));
    assert!(is_module_in_use(false, false, false, true));
}

#[test]
fn pending_store_scopes_by_user_platform_channel_and_expires() {
    let now = Instant::now();
    let mut store = PendingRestartStore::new();
    let pending = |user: &str, expires_at: Instant| PendingRestart {
        module: "fish".to_string(),
        flag: "?".to_string(),
        user_id: user.to_string(),
        expires_at,
    };
    store.insert(
        "twitch",
        "chan-1",
        pending("user-a", now + RestartTimings::default().confirm_timeout),
        now,
    );
    assert!(store.has_pending_for_chat("twitch", "chan-1", now));
    assert!(!store.has_pending_for_chat("twitch", "chan-2", now));
    assert!(!store.has_pending_for_chat("discord", "chan-1", now));

    // Wrong user or wrong channel does not consume it.
    assert!(store.take("twitch", "chan-1", "user-b", now).is_none());
    assert!(store.take("twitch", "chan-2", "user-a", now).is_none());
    assert_eq!(store.len(), 1);

    let taken = store.take("twitch", "chan-1", "user-a", now).unwrap();
    assert_eq!(taken.module, "fish");
    assert_eq!(taken.flag, "?");
    assert_eq!(taken.user_id, "user-a");
    assert!(store.is_empty());

    // Expired entries are pruned and ignored.
    store.insert(
        "twitch",
        "chan-1",
        pending("user-a", now + Duration::from_millis(1)),
        now,
    );
    let later = now + Duration::from_secs(2);
    assert!(!store.has_pending_for_chat("twitch", "chan-1", later));
    assert!(store.take("twitch", "chan-1", "user-a", later).is_none());
    assert!(store.is_empty());
}

#[test]
fn confirmation_replies_name_module() {
    let prompt = confirmation_prompt_reply("fish", Duration::from_secs(60));
    assert!(prompt.contains("fish"), "{prompt}");
    assert!(prompt.to_lowercase().contains("in use"), "{prompt}");
    assert!(prompt.contains("`y`"), "{prompt}");
    assert!(prompt.contains("`n`"), "{prompt}");
    assert!(prompt.contains("60s"), "{prompt}");
    assert!(cancelled_reply("fish").contains("fish"));
}

#[test]
fn timings_are_derived_from_engine_config() {
    let config: crate::config::Config = serde_json::from_str(
        r#"{
            "timeline_database_location": "./x.db",
            "timeline_database_backup_location": "./y.db",
            "port": 9734,
            "restart_grace_ms": 750,
            "restart_shutdown_timeout_secs": 9,
            "restart_child_settle_secs": 8,
            "restart_early_fail_settle_secs": 7,
            "restart_direct_timeout_secs": 6,
            "restart_build_timeout_secs": 5,
            "restart_confirm_timeout_secs": 4,
            "restart_hold_secs": 3
        }"#,
    )
    .unwrap();
    let timings = RestartTimings::from_config(&config);
    assert_eq!(timings.grace, Duration::from_millis(750));
    assert_eq!(timings.shutdown_timeout, Duration::from_secs(9));
    assert_eq!(timings.child_settle, Duration::from_secs(8));
    assert_eq!(timings.early_fail_settle, Duration::from_secs(7));
    assert_eq!(timings.direct_connect_timeout, Duration::from_secs(6));
    assert_eq!(timings.build_connect_timeout, Duration::from_secs(5));
    assert_eq!(timings.confirm_timeout, Duration::from_secs(4));
    assert_eq!(timings.hold, Duration::from_secs(3));

    // The confirmation prompt shows the configured confirmation window.
    let prompt = confirmation_prompt_reply("fish", timings.confirm_timeout);
    assert!(prompt.contains("4s"), "{prompt}");

    // The code-default config matches the struct's fallback defaults.
    let default_config: crate::config::Config = serde_json::from_str(
        r#"{
            "timeline_database_location": "./x.db",
            "timeline_database_backup_location": "./y.db",
            "port": 9734
        }"#,
    )
    .unwrap();
    assert_eq!(RestartTimings::from_config(&default_config), RestartTimings::default());
}
