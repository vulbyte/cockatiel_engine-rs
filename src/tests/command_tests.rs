//! Command system tests: classification (help / attach / alert / none) +
//! parser fuzzing — adversarial inputs must never panic and must classify
//! consistently.

use crate::cockatiel_protobuf::{Command, Commands};
use crate::command_registry::{CommandRegistry, parse_command};
use crate::{CommandAction, classify_command};

fn reg_with_commands() -> CommandRegistry {
    let mut r = CommandRegistry::default();
    r.register(
        "demerit",
        Commands {
            commands: vec![Command {
                command_name: "demerit".into(),
                command_flag: "!".into(),
                command_description: "demerit".into(),
                command_flags: vec![],
                raw_args: String::new(),
            }],
            alert_on_unknown_command: false,
        },
    );
    // An alerting module also owns `!`.
    let flag = |name: &str| crate::cockatiel_protobuf::Flag {
        flag_name: name.to_string(),
        flag_description: String::new(),
        limiting_type: 0,
        min_val: 0.0,
        max_val: 0.0,
        options: vec![],
        value: String::new(),
    };
    r.register(
        "tts-service",
        Commands {
            commands: vec![Command {
                command_name: "tts".into(),
                command_flag: "!".into(),
                command_description: "tts".into(),
                command_flags: vec![flag("p"), flag("r")],
                raw_args: String::new(),
            }],
            alert_on_unknown_command: true,
        },
    );
    r
}

#[test]
fn help_classifies_to_help() {
    let r = reg_with_commands();
    assert!(matches!(
        classify_command("!help", &r, "!"),
        CommandAction::Help(None)
    ));
    assert!(matches!(
        classify_command("!help what can I do", &r, "!"),
        CommandAction::Help(Some(_))
    ));
    // The module argument is captured for the detail view.
    match classify_command("!help tts", &r, "!") {
        CommandAction::Help(Some(m)) => assert_eq!(m, "tts"),
        other => panic!("expected Help(Some(tts)), got {other:?}"),
    }
}

#[test]
fn known_command_attaches() {
    let r = reg_with_commands();
    match classify_command("!demerit @user reason", &r, "!") {
        CommandAction::Attach(c) => {
            assert_eq!(c.command_name, "demerit");
            assert_eq!(c.command_flag, "!");
        }
        other => panic!("expected Attach, got {:?}", std::mem::discriminant(&other)),
    }
}

#[test]
fn unknown_on_alerting_flag_alerts() {
    let r = reg_with_commands();
    match classify_command("!bogus whatever", &r, "!") {
        CommandAction::Alert { flag, name } => {
            assert_eq!(flag, "!");
            assert_eq!(name, "bogus");
        }
        other => panic!("expected Alert, got {other:?}"),
    }
}

#[test]
fn plain_message_is_none() {
    let r = reg_with_commands();
    assert!(matches!(
        classify_command("just chatting", &r, "!"),
        CommandAction::None
    ));
}

#[test]
fn alerting_module_wants_plain_messages_pure_owner_does_not() {
    let r = reg_with_commands();
    // A module that opted into alerts also keeps seeing plain chat.
    assert!(r.wants_plain_messages("tts-service"));
    assert!(r.is_command_scoped("tts-service"));
    // A pure command owner does not.
    assert!(!r.wants_plain_messages("demerit"));
}

#[test]
fn closest_command_suggests_near_misses_only() {
    let r = reg_with_commands();
    assert_eq!(
        crate::closest_command(&r, "!", "demeritd").as_deref(),
        Some("demerit")
    );
    assert_eq!(
        crate::closest_command(&r, "!", "ts").as_deref(),
        Some("tts")
    );
    // nothing close → no suggestion
    assert_eq!(crate::closest_command(&r, "!", "bogusxyz"), None);
}

#[test]
fn edit_distance_basic() {
    assert_eq!(crate::edit_distance("roll", "roll"), 0);
    assert_eq!(crate::edit_distance("rolll", "roll"), 1);
    assert_eq!(crate::edit_distance("", "abc"), 3);
}

/// A4 — parser fuzzing: adversarial inputs never panic.
#[test]
fn parser_never_panics_on_adversarial_input() {
    let r = reg_with_commands();
    let inputs = [
        "!",
        "!!",
        "!   ",
        "!tts -p -p -p",
        "!tts -",
        "!tts -p:",
        "!tts -p :",
        "!tts -p 2 -r 1.4 -v 88 hey!",
        "!tts -p:2 -r:1.4 -v:88 hey!",
        "!demerit @user",
        "!demerit    ",
        "!💥💥",
        "!tts 🎉",
        "!tts -p 2",
        &"!tts -x ".repeat(500), // huge flag list
        "!tts \"quoted value\" more",
        "!tts -p\n2",
        "!tts\t-p\t2",
    ];
    for input in inputs {
        // parse must not panic; classify must not panic.
        let parsed = parse_command(input, &r);
        let _ = classify_command(input, &r, "!");
        // If it parsed, it produced a non-empty command name — never panics.
        if let Some(p) = &parsed {
            assert!(!p.command.command_name.is_empty());
        }
    }
}

#[test]
fn parser_flag_values_round_trip() {
    let r = reg_with_commands();
    let p = parse_command("!tts -p 2 -r:1.4 hey", &r).unwrap();
    assert_eq!(p.args, "hey");
    let vals: Vec<(String, String)> = p
        .command
        .command_flags
        .iter()
        .map(|f| (f.flag_name.clone(), f.value.clone()))
        .collect();
    assert_eq!(
        vals,
        vec![
            ("p".to_string(), "2".to_string()),
            ("r".to_string(), "1.4".to_string())
        ]
    );
}


#[test]
fn global_token_overrides_module_flag_and_routes_custom_prefix() {
    let mut r = CommandRegistry::default();
    r.set_token("?");
    r.register(
        "fish-service",
        Commands {
            commands: vec![Command {
                command_name: "fish".into(),
                // A module-provided flag is ignored and normalized.
                command_flag: "!".into(),
                command_description: "fish".into(),
                command_flags: vec![],
                raw_args: String::new(),
            }],
            alert_on_unknown_command: true,
        },
    );
    assert_eq!(r.flags(), vec!["?".to_string()]);
    assert_eq!(r.owner("?", "fish"), Some("fish-service".to_string()));
    assert_eq!(r.owner("!", "fish"), None);
    assert_eq!(
        r.all_commands()[0].command_flag,
        "?",
        "stored commands must carry the global token"
    );

    match classify_command("?fish hi", &r, "?") {
        CommandAction::Attach(c) => {
            assert_eq!(c.command_name, "fish");
            assert_eq!(c.command_flag, "?");
        }
        other => panic!("expected Attach, got {other:?}"),
    }
    // The old `!` prefix is plain chat / not a command once the token changes.
    assert!(matches!(
        classify_command("!fish hi", &r, "?"),
        CommandAction::None
    ));
    assert!(matches!(
        classify_command("?help", &r, "?"),
        CommandAction::Help(None)
    ));
    assert!(matches!(
        classify_command("?HELP fish", &r, "?"),
        CommandAction::Help(Some(arg)) if arg == "fish"
    ));
    assert!(matches!(
        classify_command("?bogus", &r, "?"),
        CommandAction::Alert { flag, name } if flag == "?" && name == "bogus"
    ));
}

#[test]
fn hot_token_change_rewrites_registered_commands() {
    let mut r = CommandRegistry::default();
    r.register(
        "mod",
        Commands {
            commands: vec![Command {
                command_name: "ping".into(),
                command_flag: "!".into(),
                command_description: "ping".into(),
                command_flags: vec![],
                raw_args: String::new(),
            }],
            alert_on_unknown_command: false,
        },
    );
    assert_eq!(r.owner("!", "ping"), Some("mod".to_string()));
    assert!(parse_command("?ping", &r).is_none());

    r.set_token("?");
    assert_eq!(r.token(), "?");
    assert_eq!(r.flags(), vec!["?".to_string()]);
    assert_eq!(r.owner("?", "ping"), Some("mod".to_string()));
    assert_eq!(r.owner("!", "ping"), None);
    assert!(parse_command("!ping", &r).is_none());
    let parsed = parse_command("?ping", &r).unwrap();
    assert_eq!(parsed.command.command_name, "ping");
    assert_eq!(parsed.command.command_flag, "?");
    assert_eq!(r.command_description("?", "ping").as_deref(), Some("ping"));

    // Changing back rewrites again.
    r.set_token("!");
    assert!(r.owner("!", "ping").is_some());
    assert!(r.owner("?", "ping").is_none());
}


#[test]
fn standalone_command_flag_is_normalized_to_global_token() {
    let mut r = CommandRegistry::default();
    r.set_token("?");
    r.register(
        "fish-service",
        Commands {
            commands: vec![Command {
                command_name: "fish".into(),
                command_flag: "!".into(),
                command_description: String::new(),
                command_flags: vec![],
                raw_args: String::new(),
            }],
            alert_on_unknown_command: false,
        },
    );
    let incoming = Command {
        command_name: "fish".into(),
        command_flag: "!".into(),
        command_description: String::new(),
        command_flags: vec![],
        raw_args: "cast".into(),
    };
    let normalized = crate::normalize_standalone_command(incoming, "?");
    assert_eq!(normalized.command_flag, "?");
    assert_eq!(normalized.raw_args, "cast");
    assert_eq!(r.owner(&normalized.command_flag, &normalized.command_name), Some("fish-service".to_string()));
    let invalid = crate::normalize_standalone_command(
        Command {
            command_name: "fish".into(),
            command_flag: "?".into(),
            command_description: String::new(),
            command_flags: vec![],
            raw_args: String::new(),
        },
        "a b",
    );
    assert_eq!(invalid.command_flag, "!");
}

#[test]
fn command_token_update_builder_uses_reserved_query_id_and_normalized_token() {
    use crate::cockatiel_protobuf::container_for_module::Payload as ModulePayload;

    let c = crate::build_command_token_update("jwt-token", "instance-uuid", "?");
    assert_eq!(c.version, 3);
    assert_eq!(c.auth_token, "jwt-token");
    assert_eq!(c.module_instance_uuid7, "instance-uuid");
    let Some(ModulePayload::DatabaseQueryResult(r)) = c.payload else {
        panic!("expected DatabaseQueryResult payload");
    };
    assert_eq!(r.query_id, "engine_command_token");
    assert_eq!(r.query_id, crate::command_registry::COMMAND_TOKEN_QUERY);
    assert!(r.success);
    assert!(r.error.is_empty());
    let blob: serde_json::Value = serde_json::from_slice(&r.result_blob).unwrap();
    assert_eq!(blob["command_token"], "?");

    // Invalid tokens normalize to the fallback "!".
    let bad = crate::build_command_token_update("t", "u", "has space");
    let Some(ModulePayload::DatabaseQueryResult(r)) = bad.payload else {
        panic!("expected DatabaseQueryResult payload");
    };
    let blob: serde_json::Value = serde_json::from_slice(&r.result_blob).unwrap();
    assert_eq!(blob["command_token"], "!");
}

#[test]
fn command_token_change_detection_normalizes() {
    assert_eq!(crate::detect_command_token_change("!", "?"), Some("?".to_string()));
    assert_eq!(crate::detect_command_token_change("!", "!"), None);
    // Whitespace-invalid tokens normalize to "!", so no change from "!".
    assert_eq!(crate::detect_command_token_change("!", "bad token"), None);
    assert_eq!(crate::detect_command_token_change("?", "bad token"), Some("!".to_string()));
}
