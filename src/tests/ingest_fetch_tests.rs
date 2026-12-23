//! Ingest-side user-data fetch gating.
//!
//! The engine used to run `enrich_chat_user` (two WebSocket round-trips to the
//! user database) on EVERY inbound chat message, even though almost no chat
//! traffic reads the result. It is now fetched only when something downstream
//! will consume it.
//!
//! These tests pin the decision matrix against the real
//! [`should_fetch_user_data`], the ordering invariant that the decision depends
//! on the command having been classified first, and the fact that a skipped
//! fetch does not stop the message being routed onward.

use crate::cockatiel_protobuf::container_for_engine::Payload as EnginePayload;
use crate::cockatiel_protobuf::container_for_module::Payload as ModulePayload;
use crate::cockatiel_protobuf::{
    ChatMessage, Command, Commands, ContainerForEngine, ContainerForModule, MessagePreProcess,
};
use crate::command_aliases::CommandAliases;
use crate::command_registry::CommandRegistry;
use crate::database::{DatabaseConfig, DatabaseManager};
use crate::module_manager::ModuleRegistry;
use crate::pipeline::{PipelineConfig, PipelineOrchestrator};
use crate::{EngineState, IngestCommandOutcome, handle_command_on_ingest, should_fetch_user_data};
use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};

fn flag(name: &str) -> crate::cockatiel_protobuf::Flag {
    crate::cockatiel_protobuf::Flag {
        flag_name: name.to_string(),
        flag_description: String::new(),
        limiting_type: 0,
        min_val: 0.0,
        max_val: 0.0,
        options: vec![],
        value: String::new(),
    }
}

/// A registry with one alerting command module (`!tts`) and no catch-all.
fn registry_with_commands() -> CommandRegistry {
    let mut r = CommandRegistry::default();
    r.register(
        "tts-service",
        Commands {
            commands: vec![Command {
                command_name: "tts".into(),
                command_flag: "!".into(),
                command_description: "read chat out loud".into(),
                command_flags: vec![flag("p")],
                raw_args: String::new(),
            }],
            alert_on_unknown_command: true,
        },
    );
    r
}

/// The same registry plus a catch-all module (registered an EMPTY command list).
fn registry_with_catch_all() -> CommandRegistry {
    let mut r = registry_with_commands();
    r.register(
        "catch-all-mod",
        Commands {
            commands: vec![],
            alert_on_unknown_command: false,
        },
    );
    r
}

fn names(list: &[&str]) -> Vec<String> {
    list.iter().map(|s| s.to_string()).collect()
}

fn empty_command_aliases() -> CommandAliases {
    let dir = std::env::temp_dir().join(format!("ckt-ingest-alias-{}", uuid::Uuid::now_v7()));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("config.json");
    let content = r#"{"timeline_database_location":"./x.db","timeline_database_backup_location":"./y.db","port":9734}"#;
    std::fs::write(&path, content).unwrap();
    let cfg: crate::config::Config = serde_json::from_str(content).unwrap();
    let state = Arc::new(Mutex::new(crate::config::ConfigState {
        path,
        last_size: 0,
        last_modified: None,
        config: cfg,
        pin: 0,
        jwt_secret: String::new(),
    }));
    CommandAliases::load(&state)
}

/// A pipeline config with the given post-process (output display) modules.
fn cfg_with_post_process(post: &[&str]) -> PipelineConfig {
    PipelineConfig {
        post_process_modules: names(post),
        ..PipelineConfig::default()
    }
}

fn chat(raw: &str) -> ChatMessage {
    ChatMessage {
        platform: "twitch".to_string(),
        raw_data: vec![],
        raw_message: raw.to_string(),
        // What an adapter actually sends: a platform handle, never a uuid7.
        user_uuid7: "some_chatter".to_string(),
        command: None,
        user_data: None,
        channel_id: "chan-1".to_string(),
    }
}

/// A fresh in-memory timeline DB.
async fn test_db() -> DatabaseManager {
    let db = DatabaseManager::new(DatabaseConfig {
        local_path: PathBuf::from(":memory:"),
        remote_url: None,
        sync_interval_secs: 15,
        local_target_mb: 50,
        local_max_mb: 0,
        archive_path: None,
        archive_interval_hours: 0,
        log_min_severity: 0.3,
        integrity_check_on_open: false,
        integrity_check_on_backup: false,
        integrity_check_min_mb: 0,
    });
    db.initialize().await.unwrap();
    db
}

/// The orchestrator shares the command registry with the ingest path, exactly
/// as `main` wires it — targeted command routing reads the same registry the
/// ingest classification wrote to.
async fn test_orchestrator(
    db: DatabaseManager,
    cfg: PipelineConfig,
    registry: &Arc<Mutex<CommandRegistry>>,
) -> PipelineOrchestrator {
    PipelineOrchestrator::new(
        db,
        cfg,
        Arc::new(tokio::sync::Mutex::new(HashMap::new())),
        Arc::clone(registry),
    )
}

/// No manifests are needed for these parse/fetch tests; an empty discovery
/// snapshot is the fail-closed routing input.
fn empty_discovered_registry() -> Arc<Mutex<ModuleRegistry>> {
    Arc::new(Mutex::new(ModuleRegistry::new()))
}

// ─────────────────────────── the decision matrix ───────────────────────────

/// All eight combinations of the three conditions, asserted against the real
/// function. Fetch is expected when ANY condition holds and only then.
#[test]
fn fetch_decision_matrix_is_the_full_truth_table() {
    let empty = CommandRegistry::default();
    let with_catch_all = registry_with_catch_all();
    let no_display = cfg_with_post_process(&[]);
    let with_display = cfg_with_post_process(&["term-chat"]);
    let connected = names(&["term-chat"]);

    for command_attached in [false, true] {
        for catch_all in [false, true] {
            for display in [false, true] {
                let registry = if catch_all { &with_catch_all } else { &empty };
                let cfg = if display { &with_display } else { &no_display };
                let expected = command_attached || catch_all || display;

                let got = should_fetch_user_data(command_attached, registry, cfg, &connected);
                assert_eq!(
                    got, expected,
                    "command_attached={} catch_all={} display={} -> expected fetch={}",
                    command_attached, catch_all, display, expected
                );
            }
        }
    }
}

/// The shape the loop above iterates over, spelled out, so a reader can see the
/// whole table rather than trust the nesting.
#[test]
fn fetch_decision_matrix_rows_are_pinned() {
    let empty = CommandRegistry::default();
    let with_catch_all = registry_with_catch_all();
    let no_display = cfg_with_post_process(&[]);
    let with_display = cfg_with_post_process(&["term-chat"]);
    let connected = names(&["term-chat"]);

    // (command_attached, catch_all, display) -> fetch
    let table: [(bool, bool, bool, bool); 8] = [
        (false, false, false, false),
        (false, false, true, true),
        (false, true, false, true),
        (false, true, true, true),
        (true, false, false, true),
        (true, false, true, true),
        (true, true, false, true),
        (true, true, true, true),
    ];
    for (command_attached, catch_all, display, expected) in table {
        let registry = if catch_all { &with_catch_all } else { &empty };
        let cfg = if display { &with_display } else { &no_display };
        assert_eq!(
            should_fetch_user_data(command_attached, registry, cfg, &connected),
            expected,
            "({command_attached}, {catch_all}, {display}) != {expected}"
        );
    }
}

/// Each condition is individually NECESSARY (without all three and nothing
/// else, a plain message is skipped) and individually SUFFICIENT (any one of
/// them alone flips the result to fetch).
#[test]
fn each_condition_is_individually_necessary_and_sufficient() {
    let connected = names(&["term-chat"]);
    let none = CommandRegistry::default();
    let no_display = cfg_with_post_process(&[]);

    // Necessary: all three absent -> no fetch. This is the common plain-chat
    // case and the only reason this whole change exists.
    assert!(!should_fetch_user_data(
        false,
        &none,
        &no_display,
        &connected
    ));

    // Sufficient, one at a time.
    assert!(should_fetch_user_data(true, &none, &no_display, &connected));
    assert!(should_fetch_user_data(
        false,
        &registry_with_catch_all(),
        &no_display,
        &connected
    ));
    assert!(should_fetch_user_data(
        false,
        &none,
        &cfg_with_post_process(&["term-chat"]),
        &connected
    ));
}

/// Condition 3 is the CONFIGURED list intersected with LIVE connections, not
/// the configured list alone: a display in the config that is not connected
/// consumes nothing, so it must not hold the hot path open. A connected module
/// that is not a post-process display does not count either.
#[test]
fn condition_three_uses_liveness_not_just_configuration() {
    let empty = CommandRegistry::default();
    let cfg = cfg_with_post_process(&["term-chat", "cockatiel-audit-viewer"]);

    // Configured but nothing connected -> skip.
    assert!(!should_fetch_user_data(false, &empty, &cfg, &[]));

    // Connected, but not one of the configured post-process modules.
    assert!(!should_fetch_user_data(
        false,
        &empty,
        &cfg,
        &names(&["twitch-adapter", "banned-words"])
    ));

    // One of the configured displays live -> fetch.
    assert!(should_fetch_user_data(
        false,
        &empty,
        &cfg,
        &names(&["twitch-adapter", "cockatiel-audit-viewer"])
    ));
}

/// A registry whose only module is a command module is NOT a catch-all, so
/// condition 2 must not fire for it. This is the subtle one: `catch_alls()`
/// only returns modules that registered an EMPTY `Commands` list.
#[test]
fn a_command_module_alone_is_not_a_catch_all() {
    let registry = registry_with_commands();
    assert!(registry.catch_alls().is_empty());
    assert!(!should_fetch_user_data(
        false,
        &registry,
        &cfg_with_post_process(&[]),
        &[]
    ));
}

// ─────────────────────────── ordering regression ────────────────────────────

/// THE ordering invariant: the command is classified BEFORE the fetch decision
/// is taken, so a message that IS a registered command still gets its user
/// data. If the ingest path decided the fetch first, `chat.command` would
/// still be `None` at decision time and this would skip the lookup for a
/// command whose whole point is the user data.
///
/// This drives the real first step of the ingest sequence
/// (`handle_command_on_ingest` — the step the receive loop runs before
/// `should_fetch_user_data`) and then the real decision function. No user-db
/// WebSocket is involved, and none is needed: the invariant is about the parse
/// result, not about the fetch succeeding.
#[tokio::test]
async fn command_is_parsed_before_the_fetch_decision() {
    let db = test_db().await;
    let registry = Arc::new(Mutex::new(registry_with_commands()));
    let orchestrator = test_orchestrator(db, PipelineConfig::default(), &registry).await;
    let ui_state = Arc::new(Mutex::new(EngineState::new()));

    // Nothing consumes user data except the command path: no catch-all, no
    // display. So the ONLY reason to fetch here is the attached command.
    let cfg = cfg_with_post_process(&[]);

    let mut c = chat("!tts -p 2 hello everyone");
    // The decision made from the message state BEFORE any parsing: no command
    // is attached yet, so the decision would be "skip".
    assert!(!should_fetch_user_data(
        c.command.is_some(),
        &registry.lock().unwrap(),
        &cfg,
        &[]
    ));

    // Step 1 of the ingest path: classify + act.
    let outcome = handle_command_on_ingest(
        &mut c,
        &registry,
        &empty_command_aliases(),
        &orchestrator,
        &ui_state,
        &empty_discovered_registry(),
        "!",
    )
    .await;
    assert_eq!(outcome, IngestCommandOutcome::Attached);
    assert!(outcome.command_attached());
    assert_eq!(c.command.as_ref().unwrap().command_name, "tts");

    // Step 2: the same decision, now that the parse has happened -> fetch.
    assert!(should_fetch_user_data(
        c.command.is_some(),
        &registry.lock().unwrap(),
        &cfg,
        &[]
    ));
}

/// The mirror image: a plain message attaches no command, so the same registry
/// and config skip the fetch. This is what makes the command case above a real
/// regression test rather than a tautology.
#[tokio::test]
async fn plain_message_attaches_nothing_and_skips_the_fetch() {
    let db = test_db().await;
    let registry = Arc::new(Mutex::new(registry_with_commands()));
    let orchestrator = test_orchestrator(db, PipelineConfig::default(), &registry).await;
    let ui_state = Arc::new(Mutex::new(EngineState::new()));
    let cfg = cfg_with_post_process(&[]);

    let mut c = chat("just chatting");
    let outcome = handle_command_on_ingest(
        &mut c,
        &registry,
        &empty_command_aliases(),
        &orchestrator,
        &ui_state,
        &empty_discovered_registry(),
        "!",
    )
    .await;
    assert_eq!(outcome, IngestCommandOutcome::EngineHandled);
    assert!(!outcome.command_attached());
    assert!(c.command.is_none());
    assert!(!should_fetch_user_data(
        outcome.command_attached(),
        &registry.lock().unwrap(),
        &cfg,
        &[]
    ));
}

/// The engine-handled cases are reported as `EngineHandled`, NOT `Attached`,
/// even though both consume the message. Neither forwards the message to a
/// module and neither reads `user_data`, so neither earns a user-db round-trip.
/// This test is the reason the distinction in `IngestCommandOutcome` exists.
#[tokio::test]
async fn help_and_apology_are_engine_handled_not_attached() {
    let db = test_db().await;
    let registry = Arc::new(Mutex::new(registry_with_commands()));
    // No modules connected: the help list and the apology are both routed
    // through the same `send_to_module` the real path uses, and with an empty
    // sender map they are cheap no-ops.
    let orchestrator = test_orchestrator(db, PipelineConfig::default(), &registry).await;
    let ui_state = Arc::new(Mutex::new(EngineState::new()));
    let cfg = cfg_with_post_process(&[]);

    // `!help` is handled by the engine.
    let mut help = chat("!help");
    let help_outcome = handle_command_on_ingest(
        &mut help,
        &registry,
        &empty_command_aliases(),
        &orchestrator,
        &ui_state,
        &empty_discovered_registry(),
        "!",
    )
    .await;
    assert_eq!(help_outcome, IngestCommandOutcome::EngineHandled);
    assert!(!help_outcome.command_attached());
    assert!(help.command.is_none());
    assert!(!should_fetch_user_data(
        help_outcome.command_attached(),
        &registry.lock().unwrap(),
        &cfg,
        &[]
    ));

    // An unregistered command under the alerting `!` flag gets the apology.
    let mut bogus = chat("!bogus whatever");
    let bogus_outcome = handle_command_on_ingest(
        &mut bogus,
        &registry,
        &empty_command_aliases(),
        &orchestrator,
        &ui_state,
        &empty_discovered_registry(),
        "!",
    )
    .await;
    assert_eq!(bogus_outcome, IngestCommandOutcome::EngineHandled);
    assert!(!bogus_outcome.command_attached());
    assert!(bogus.command.is_none());
    assert!(!should_fetch_user_data(
        bogus_outcome.command_attached(),
        &registry.lock().unwrap(),
        &cfg,
        &[]
    ));
}

/// A `!<target> restart` is classified as a pending engine-handled restart: it
/// attaches no command, and it DOES need user-data enrichment so the admin/owner
/// gate later reads trusted `UserData`.
#[tokio::test]
async fn restart_is_pending_engine_handled_and_needs_user_data() {
    let db = test_db().await;
    let registry = Arc::new(Mutex::new(registry_with_commands()));
    let orchestrator = test_orchestrator(db, PipelineConfig::default(), &registry).await;
    let ui_state = Arc::new(Mutex::new(EngineState::new()));
    let cfg = cfg_with_post_process(&[]);

    let mut c = chat("!tts restart");
    let outcome = handle_command_on_ingest(
        &mut c,
        &registry,
        &empty_command_aliases(),
        &orchestrator,
        &ui_state,
        &empty_discovered_registry(),
        "!",
    )
    .await;
    assert_eq!(
        outcome,
        IngestCommandOutcome::Restart {
            flag: "!".to_string(),
            target: "tts".to_string()
        }
    );
    assert!(!outcome.command_attached());
    assert!(outcome.needs_user_data());
    assert!(c.command.is_none());
    assert!(should_fetch_user_data(
        outcome.needs_user_data(),
        &registry.lock().unwrap(),
        &cfg,
        &[]
    ));
    // Engine-handled non-command messages still skip the fetch.
    assert!(!IngestCommandOutcome::EngineHandled.needs_user_data());
}

/// A pending restart confirmation makes an exact y/n reply engine-handled and
/// enrichment-worthy, while ordinary y/n chat without a pending entry is not.
#[tokio::test]
async fn pending_confirmation_yes_no_needs_user_data_only_when_pending() {
    use crate::restart_command::PendingRestart;

    let db = test_db().await;
    let registry = Arc::new(Mutex::new(registry_with_commands()));
    let orchestrator = test_orchestrator(db, PipelineConfig::default(), &registry).await;
    let ui_state = Arc::new(Mutex::new(EngineState::new()));

    // No pending entry: `y` is ordinary chat, not a confirmation.
    let mut ordinary = chat("y");
    let outcome = handle_command_on_ingest(
        &mut ordinary,
        &registry,
        &empty_command_aliases(),
        &orchestrator,
        &ui_state,
        &empty_discovered_registry(),
        "!",
    )
    .await;
    assert_eq!(outcome, IngestCommandOutcome::EngineHandled);
    assert!(!outcome.needs_user_data());

    // With a pending entry on this platform/channel, `y` is a confirmation.
    let now = std::time::Instant::now();
    ui_state
        .lock()
        .unwrap()
        .pending_restarts
        .insert(
            "twitch",
            "chan-1",
            PendingRestart {
                module: "tts-service".to_string(),
                flag: "!".to_string(),
                user_id: "some_chatter".to_string(),
                expires_at: now + std::time::Duration::from_secs(60),
            },
            now,
        );
    let mut confirm = chat("YES");
    let outcome = handle_command_on_ingest(
        &mut confirm,
        &registry,
        &empty_command_aliases(),
        &orchestrator,
        &ui_state,
        &empty_discovered_registry(),
        "!",
    )
    .await;
    assert_eq!(
        outcome,
        IngestCommandOutcome::RestartConfirmation { confirm: true }
    );
    assert!(!outcome.command_attached());
    assert!(outcome.needs_user_data());
    assert!(confirm.command.is_none());

    // A different channel is not affected by the pending entry.
    let mut other_channel = chat("n");
    other_channel.channel_id = "chan-2".to_string();
    let outcome = handle_command_on_ingest(
        &mut other_channel,
        &registry,
        &empty_command_aliases(),
        &orchestrator,
        &ui_state,
        &empty_discovered_registry(),
        "!",
    )
    .await;
    assert_eq!(outcome, IngestCommandOutcome::EngineHandled);
}

// ───────────────────── a skipped fetch does not stop routing ─────────────────

/// Receive one broadcast, failing fast rather than hanging forever if the
/// message was never routed.
async fn recv_broadcast(
    rx: &mut tokio::sync::mpsc::Receiver<ContainerForModule>,
) -> ContainerForModule {
    tokio::time::timeout(std::time::Duration::from_secs(5), rx.recv())
        .await
        .expect("timed out: the message was not routed to the pre-process stage")
        .expect("the pre-process channel closed")
}

/// Connect a stand-in pre-process module and return the receiver it is fed by,
/// so a test can observe what the pipeline actually routed onward.
async fn connect_pre_process(
    orchestrator: &PipelineOrchestrator,
    name: &str,
) -> tokio::sync::mpsc::Receiver<ContainerForModule> {
    let (tx, rx) = tokio::sync::mpsc::channel::<ContainerForModule>(8);
    orchestrator
        .module_senders
        .lock()
        .await
        .insert(name.to_string(), tx);
    // A connected test module receives messages: if it hasn't registered
    // specific commands, make it a CATCH-ALL (empty Commands = receives every
    // message). A module that already registered commands (e.g. !tts) keeps
    // its registration — command routing would otherwise never reach it for a
    // plain message.
    let mut registry = orchestrator.command_registry.lock().unwrap();
    if !registry.has_registration(name) {
        registry.register(
            name,
            crate::cockatiel_protobuf::Commands {
                commands: vec![],
                alert_on_unknown_command: false,
            },
        );
    }
    rx
}

/// The adapter's inbound container: an empty `message_uuid7` is a brand new
/// message, which is what an input-stage adapter sends.
fn adapter_container(chat: ChatMessage) -> ContainerForEngine {
    ContainerForEngine {
        version: 3,
        auth_token: String::new(),
        module_name: "twitch-adapter".to_string(),
        module_instance_uuid7: "0198aabb-0000-7000-8000-0000000000aa".to_string(),
        payload: Some(EnginePayload::MessagePreProcess(MessagePreProcess {
            message_uuid7: String::new(),
            raw_message: Some(chat),
            audio: Vec::new(),
            audio_type: String::new(),
        })),
    }
}

/// A plain message (no command) reaches a module only when that module is a
/// catch-all — command routing now scopes to catch-alls for non-command
/// messages. A catch-all does trigger the user-db fetch, so the message is
/// enriched; the point here is that routing + the pipeline still complete, and
/// the module sees the adapter's identifier unchanged.
#[tokio::test]
async fn plain_message_reaches_a_catch_all_and_completes() {
    let db = test_db().await;
    let cfg = PipelineConfig {
        pre_process_modules: names(&["watcher"]),
        ..PipelineConfig::default()
    };
    let registry = Arc::new(Mutex::new(registry_with_commands()));
    // "watcher" is a catch-all (empty Commands), so a plain message routes to it.
    registry.lock().unwrap().register(
        "watcher",
        Commands {
            commands: vec![],
            alert_on_unknown_command: false,
        },
    );
    let orchestrator = test_orchestrator(db.clone(), cfg.clone(), &registry).await;
    let ui_state = Arc::new(Mutex::new(EngineState::new()));
    let mut rx = connect_pre_process(&orchestrator, "watcher").await;

    let mut c = chat("hello everyone");
    let outcome = handle_command_on_ingest(
        &mut c,
        &registry,
        &empty_command_aliases(),
        &orchestrator,
        &ui_state,
        &empty_discovered_registry(),
        "!",
    )
    .await;
    // The catch-all means the fetch is NOT skipped — the message is enriched.
    assert!(should_fetch_user_data(
        outcome.command_attached(),
        &registry.lock().unwrap(),
        &cfg,
        &names(&["watcher"])
    ));

    assert!(
        orchestrator
            .handle_message_from_module(&adapter_container(c))
            .await
            .unwrap()
    );

    // The downstream module really did receive it.
    let broadcast = recv_broadcast(&mut rx).await;
    let Some(ModulePayload::MessagePreProcess(bcast)) = broadcast.payload else {
        panic!("expected a pre-process broadcast");
    };
    let seen = bcast
        .raw_message
        .clone()
        .expect("broadcast carried no chat message");
    assert_eq!(seen.raw_message, "hello everyone");
    assert!(!bcast.message_uuid7.is_empty());
    // The identifier is still exactly what the adapter sent.
    assert_eq!(seen.user_uuid7, "some_chatter");

    // And the message still runs the rest of the pipeline to completion.
    let uuid = bcast.message_uuid7.clone();
    let ack = ContainerForEngine {
        version: 3,
        auth_token: String::new(),
        module_name: "watcher".to_string(),
        module_instance_uuid7: "0198aabb-0000-7000-8000-0000000000dd".to_string(),
        payload: Some(EnginePayload::MessagePreProcess(MessagePreProcess {
            message_uuid7: uuid.clone(),
            raw_message: bcast.raw_message,
            audio: Vec::new(),
            audio_type: String::new(),
        })),
    };
    assert!(orchestrator.handle_message_from_module(&ack).await.unwrap());

    let json = db
        .get_event_as_json(uuid.as_bytes())
        .await
        .unwrap()
        .unwrap();
    let v: serde_json::Value = serde_json::from_str(&json).unwrap();
    assert_eq!(v["pipeline_status"], "complete");
    assert_eq!(v["processed_message"], "hello everyone");
    assert_eq!(v["user_uuid7"], "some_chatter");
}

/// A command message is still routed onward WITH its command attached, so the
/// owning module receives the parsed command it needs.
#[tokio::test]
async fn attached_command_still_routes_with_the_command_attached() {
    let db = test_db().await;
    let cfg = PipelineConfig {
        pre_process_modules: names(&["tts-service"]),
        ..PipelineConfig::default()
    };
    let registry = Arc::new(Mutex::new(registry_with_commands()));
    let orchestrator = test_orchestrator(db.clone(), cfg, &registry).await;
    let ui_state = Arc::new(Mutex::new(EngineState::new()));
    let mut rx = connect_pre_process(&orchestrator, "tts-service").await;

    let mut c = chat("!tts -p 2 hello everyone");
    assert_eq!(
        handle_command_on_ingest(
            &mut c,
            &registry,
            &empty_command_aliases(),
            &orchestrator,
            &ui_state,
            &empty_discovered_registry(),
            "!",
        )
        .await,
        IngestCommandOutcome::Attached
    );
    assert!(
        orchestrator
            .handle_message_from_module(&adapter_container(c))
            .await
            .unwrap()
    );

    let broadcast = recv_broadcast(&mut rx).await;
    let Some(ModulePayload::MessagePreProcess(bcast)) = broadcast.payload else {
        panic!("expected a pre-process broadcast");
    };
    let seen = bcast
        .raw_message
        .clone()
        .expect("broadcast carried no chat message");
    let cmd = seen
        .command
        .expect("the parsed command did not survive routing");
    assert_eq!(cmd.command_name, "tts");
    assert_eq!(cmd.command_flag, "!");
    assert_eq!(cmd.command_flags[0].value, "2");

    // Ack it so the row completes rather than waiting on the timeout sweep.
    let uuid = bcast.message_uuid7.clone();
    let ack = ContainerForEngine {
        version: 3,
        auth_token: String::new(),
        module_name: "tts-service".to_string(),
        module_instance_uuid7: "0198aabb-0000-7000-8000-0000000000ee".to_string(),
        payload: Some(EnginePayload::MessagePreProcess(MessagePreProcess {
            message_uuid7: uuid.clone(),
            raw_message: bcast.raw_message,
            audio: Vec::new(),
            audio_type: String::new(),
        })),
    };
    assert!(orchestrator.handle_message_from_module(&ack).await.unwrap());

    let json = db
        .get_event_as_json(uuid.as_bytes())
        .await
        .unwrap()
        .unwrap();
    let v: serde_json::Value = serde_json::from_str(&json).unwrap();
    assert_eq!(v["pipeline_status"], "complete");
}

// ───────────────────────── global block enforcement ─────────────────────────

/// A chat message whose enriched `user_data` carries one active ban, and
/// optionally a parsed command.
fn banned_chat(raw: &str, command_name: Option<&str>) -> ChatMessage {
    let mut c = chat(raw);
    c.user_data = Some(crate::cockatiel_protobuf::UserData {
        uuid: "u-1".to_string(),
        username: "blocked_user".to_string(),
        bans: vec![crate::cockatiel_protobuf::Ban {
            giver_uuid7: "mod-1".to_string(),
            recipient_uuid7: "u-1".to_string(),
            unbanned: false,
            reason: "spam".to_string(),
            raw_message: String::new(),
            appeals: Vec::new(),
        }],
        ..Default::default()
    });
    c.command = command_name.map(|n| Command {
        command_name: n.to_string(),
        command_flag: "!".to_string(),
        command_description: String::new(),
        command_flags: vec![],
        raw_args: String::new(),
    });
    c
}

/// An orchestrator with a connected catch-all `watcher` so a message that is
/// NOT dropped would be broadcast to it.
async fn enforcement_orchestrator() -> (
    PipelineOrchestrator,
    tokio::sync::mpsc::Receiver<ContainerForModule>,
) {
    let db = test_db().await;
    let cfg = PipelineConfig {
        pre_process_modules: names(&["watcher"]),
        ..PipelineConfig::default()
    };
    let registry = Arc::new(Mutex::new(registry_with_commands()));
    registry.lock().unwrap().register(
        "watcher",
        Commands {
            commands: vec![],
            alert_on_unknown_command: false,
        },
    );
    let orchestrator = test_orchestrator(db, cfg, &registry).await;
    let rx = connect_pre_process(&orchestrator, "watcher").await;
    (orchestrator, rx)
}

/// A blocked user's (non-appeal) message is dropped: it never reaches the
/// pipeline or any module.
#[tokio::test]
async fn blocked_user_message_is_dropped_before_the_pipeline() {
    let (orchestrator, mut rx) = enforcement_orchestrator().await;
    assert!(
        orchestrator
            .handle_message_from_module(&adapter_container(banned_chat("hello", None)))
            .await
            .unwrap()
    );
    assert!(
        rx.try_recv().is_err(),
        "a blocked user's message must not be broadcast to any module"
    );
}

/// A blocked user's `!appeal` is allowed through (the block module owns it).
#[tokio::test]
async fn blocked_user_appeal_is_allowed_through() {
    let (orchestrator, mut rx) = enforcement_orchestrator().await;
    assert!(
        orchestrator
            .handle_message_from_module(&adapter_container(banned_chat(
                "!appeal sorry",
                Some("appeal")
            )))
            .await
            .unwrap()
    );
    let broadcast = recv_broadcast(&mut rx).await;
    let Some(ModulePayload::MessagePreProcess(bcast)) = broadcast.payload else {
        panic!("expected a pre-process broadcast");
    };
    let seen = bcast
        .raw_message
        .expect("the appeal must be routed onward with its command");
    assert_eq!(seen.command.unwrap().command_name, "appeal");
}

/// A ban entry marked `unbanned` does not block the user.
#[tokio::test]
async fn unbanned_entry_does_not_block_the_message() {
    let (orchestrator, mut rx) = enforcement_orchestrator().await;
    let mut c = banned_chat("hello", None);
    c.user_data.as_mut().unwrap().bans[0].unbanned = true;
    assert!(
        orchestrator
            .handle_message_from_module(&adapter_container(c))
            .await
            .unwrap()
    );
    // Not dropped: the catch-all receives it.
    let _ = recv_broadcast(&mut rx).await;
}

/// `bans_from_flags` turns a `"blocked"` flag into one active ban and ignores
/// everything else.
#[test]
fn bans_from_flags_reads_the_blocked_key() {
    let flags = r#"{"theme":"dark","blocked":{"reason":"spam","at":1,"by":{"uuid7":"mod-1","handle":"mod"}}}"#;
    let bans = crate::bans_from_flags("u-1", flags);
    assert_eq!(bans.len(), 1);
    assert!(!bans[0].unbanned);
    assert_eq!(bans[0].recipient_uuid7, "u-1");
    assert_eq!(bans[0].giver_uuid7, "mod-1");
    assert_eq!(bans[0].reason, "spam");

    assert!(crate::bans_from_flags("u-1", "{}").is_empty());
    assert!(crate::bans_from_flags("u-1", "not json").is_empty());
    assert!(crate::bans_from_flags("u-1", "[1,2,3]").is_empty());

    // A bare-string actor is used as-is.
    let bans = crate::bans_from_flags("u-1", r#"{"blocked":{"reason":"r","by":"mod-2"}}"#);
    assert_eq!(bans[0].giver_uuid7, "mod-2");
}

// ─────────────── the engine-side cache closes the un-enriched gap ───────────

/// One of a blocked user's platform channels, used to seed the cache.
fn blocked_channel() -> crate::cockatiel_protobuf::ChannelRef {
    crate::cockatiel_protobuf::ChannelRef {
        platform: "twitch".to_string(),
        channel_id: "some_chatter".to_string(),
        handle: "some_chatter".to_string(),
    }
}

/// THE gap this cache exists for: a plain message from a blocked user is
/// dropped even when it was never enriched (`user_data == None`), because the
/// message carries only the raw adapter identity. The check matches the cached
/// `platform`+identifier alias, not just a uuid7.
#[tokio::test]
async fn cached_blocked_user_plain_message_is_dropped_without_enrichment() {
    let (orchestrator, mut rx) = enforcement_orchestrator().await;
    orchestrator.mark_user_blocked("0198aabb-0000-7000-8000-0000000000bb", &[blocked_channel()]);

    // `chat()` sends a platform handle, and `user_data` is None (no enrich).
    let mut c = chat("hello");
    c.user_data = None;
    assert!(
        orchestrator
            .handle_message_from_module(&adapter_container(c))
            .await
            .unwrap()
    );
    assert!(
        rx.try_recv().is_err(),
        "a cached-blocked user's un-enriched message must not be broadcast"
    );
}

/// A cached-blocked user's `!appeal` still reaches the block module.
#[tokio::test]
async fn cached_blocked_user_appeal_is_allowed_through() {
    let (orchestrator, mut rx) = enforcement_orchestrator().await;
    orchestrator.mark_user_blocked("0198aabb-0000-7000-8000-0000000000bb", &[blocked_channel()]);

    let mut c = chat("!appeal sorry");
    c.user_data = None;
    c.command = Some(Command {
        command_name: "appeal".to_string(),
        command_flag: "!".to_string(),
        command_description: String::new(),
        command_flags: vec![],
        raw_args: String::new(),
    });
    assert!(
        orchestrator
            .handle_message_from_module(&adapter_container(c))
            .await
            .unwrap()
    );
    let broadcast = recv_broadcast(&mut rx).await;
    let Some(ModulePayload::MessagePreProcess(bcast)) = broadcast.payload else {
        panic!("expected a pre-process broadcast");
    };
    assert_eq!(
        bcast.raw_message.unwrap().command.unwrap().command_name,
        "appeal"
    );
}

/// A user banned by a MODULE (not globally) is dropped at entry. The module-ban
/// cache is aggregated separately from the global block cache, so a global
/// unblock can never clear it, and an empty report clears only that module.
#[tokio::test]
async fn module_banned_user_message_is_dropped() {
    let (orchestrator, mut rx) = enforcement_orchestrator().await;
    let mut keys = std::collections::HashSet::new();
    keys.insert("some_chatter".to_string());
    orchestrator.replace_module_bans("rp", keys);

    // The gate matches the raw adapter identity, so an UN-ENRICHED message is
    // dropped (user_data == None).
    let mut c = chat("hello");
    c.user_data = None;
    assert!(
        orchestrator
            .handle_message_from_module(&adapter_container(c))
            .await
            .unwrap()
    );
    assert!(
        rx.try_recv().is_err(),
        "a module-banned user's message must not be broadcast"
    );

    // It is a MODULE ban, not a global one: the global cache is still empty.
    assert!(orchestrator.is_identifier_blocked("twitch", "some_chatter"));
    assert_eq!(orchestrator.module_bans_len(), 1);
    assert_eq!(orchestrator.blocked_cache_len(), 0);

    // A module reporting no bans clears its own contribution again.
    orchestrator.replace_module_bans("rp", std::collections::HashSet::new());
    assert!(!orchestrator.is_identifier_blocked("twitch", "some_chatter"));
    assert_eq!(orchestrator.module_bans_len(), 0);
}

/// A module ban is also surfaced on the enrich path: `has_module_ban_for`
/// matches the canonical uuid7 or any of the user's platform channels, so an
/// enriched message is marked via `UserData.bans` even when the module reported
/// a handle rather than the uuid7.
#[tokio::test]
async fn module_ban_matches_the_users_channels() {
    let db = test_db().await;
    let registry = Arc::new(Mutex::new(CommandRegistry::default()));
    let orchestrator = test_orchestrator(db, PipelineConfig::default(), &registry).await;

    let mut keys = std::collections::HashSet::new();
    keys.insert("some_chatter".to_string());
    orchestrator.replace_module_bans("rp", keys);

    assert!(orchestrator.has_module_ban_for("canonical-uuid", &[blocked_channel()]));
    assert!(!orchestrator.has_module_ban_for("someone_else", &[]));
}

/// Unblocking removes the user's identities from the cache, so their plain
/// message flows again.
#[tokio::test]
async fn unblocking_lets_the_message_through_again() {
    let (orchestrator, mut rx) = enforcement_orchestrator().await;
    let uuid = "0198aabb-0000-7000-8000-0000000000bb";
    orchestrator.mark_user_blocked(uuid, &[blocked_channel()]);
    orchestrator.mark_user_unblocked(uuid, &[blocked_channel()]);

    let mut c = chat("hello");
    c.user_data = None;
    assert!(
        orchestrator
            .handle_message_from_module(&adapter_container(c))
            .await
            .unwrap()
    );
    // Not dropped: the catch-all receives it.
    let _ = recv_broadcast(&mut rx).await;
}

/// An empty identifier (a system/adapter message with no user identity) is
/// never blocked, and an unknown identity does not match.
#[tokio::test]
async fn empty_and_unknown_identifiers_are_not_blocked() {
    let db = test_db().await;
    let registry = Arc::new(Mutex::new(CommandRegistry::default()));
    let orchestrator = test_orchestrator(db, PipelineConfig::default(), &registry).await;
    orchestrator.mark_user_blocked("blocked-uuid", &[blocked_channel()]);

    assert!(!orchestrator.is_identifier_blocked("twitch", ""));
    assert!(!orchestrator.is_identifier_blocked("twitch", "   "));
    assert!(!orchestrator.is_identifier_blocked("twitch", "someone_else"));
    // The cached uuid7 and the cached channel alias both match; a DIFFERENT
    // platform with the same handle does not.
    assert!(orchestrator.is_identifier_blocked("twitch", "blocked-uuid"));
    assert!(orchestrator.is_identifier_blocked("twitch", "some_chatter"));
    assert!(!orchestrator.is_identifier_blocked("kick", "some_chatter"));
}
