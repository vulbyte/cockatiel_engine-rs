//! Config tests: the startup backfill writes newly-added keys into config.json
//! with their code defaults (house convention) without disturbing existing keys,
//! and the engine's boot pause state resolves the way the operator asked for.

use crate::config::{
    Config, ConfigState, add_module_to_config, backfill_config_defaults, get_config,
    normalize_command_token, resolve_start_paused, start_paused, update_config,
};
use std::sync::{Arc, Mutex};

/// A ConfigState pointed at a throwaway temp config.json, parsed from the given
/// content (missing keys fall back to serde defaults — same as engine startup).
fn temp_state(
    dir: &std::path::Path,
    content: &str,
) -> (Arc<Mutex<ConfigState>>, std::path::PathBuf) {
    std::fs::create_dir_all(dir).unwrap();
    let path = dir.join("config.json");
    std::fs::write(&path, content).unwrap();
    let config: Config = serde_json::from_str(content).unwrap();
    let state = Arc::new(Mutex::new(ConfigState {
        path: path.clone(),
        last_size: content.len() as u32,
        last_modified: None,
        config,
        pin: 0,
        jwt_secret: String::new(),
    }));
    (state, path)
}

/// The log-broadcast headroom is a quarter of the channel, clamped so it can
/// never consume the whole buffer: logs must stay reachable even at the smallest
/// configured capacity, or a small `module_outbound_channel_capacity` would
/// silently disable log delivery entirely.
#[test]
fn log_reserve_leaves_headroom_but_never_locks_out_logs() {
    assert_eq!(crate::log_reserve_for(256), 64);
    assert_eq!(crate::log_reserve_for(8), 2);
    assert_eq!(crate::log_reserve_for(4), 1);
    assert_eq!(crate::log_reserve_for(1), 0);
    assert_eq!(crate::log_reserve_for(0), 0);
    // Always strictly less than the effective capacity (>= 1), so at least one
    // slot is ever reachable for a log.
    for cap in 0..512usize {
        assert!(crate::log_reserve_for(cap) < cap.max(1), "cap={cap}");
    }
}

#[test]
fn backfill_writes_missing_keys_and_preserves_existing() {
    let dir = std::env::temp_dir().join(format!("cockatiel-backfill-{}", uuid::Uuid::new_v4()));
    let original = r#"{
        "timeline_database_location": "./test.db",
        "timeline_database_backup_location": "./test-backup.db",
        "port": 9734,
        "module_approval_policy": "auto-allow"
    }"#;
    let (state, path) = temp_state(&dir, original);

    backfill_config_defaults(&state);

    let content = std::fs::read_to_string(&path).unwrap();
    let v: serde_json::Value = serde_json::from_str(&content).unwrap();

    // Existing keys are preserved untouched.
    assert_eq!(v["timeline_database_location"], "./test.db");
    assert_eq!(v["timeline_database_backup_location"], "./test-backup.db");
    assert_eq!(v["port"], 9734);
    assert_eq!(v["module_approval_policy"], "auto-allow");

    // The eleven new keys were written at the TOP level with their defaults.
    assert_eq!(v["max_message_bytes"], 16 * 1024 * 1024);
    assert_eq!(v["max_connections"], 128);
    assert_eq!(v["handshake_timeout_secs"], 10);
    assert_eq!(v["send_timeout_secs"], 5);
    assert_eq!(v["recovery_grace_secs"], 10);
    assert_eq!(
        v["start_paused"], true,
        "a fresh config must be explicit about booting paused"
    );
    assert_eq!(
        v["shutdown_on_request"], false,
        "a fresh config must say the engine is NOT shuttable over the wire"
    );
    assert_eq!(
        v["prediction_creator_role"], "mod",
        "a fresh config must say who may create a prediction"
    );
    assert_eq!(
        v["timeline_integrity_check_on_open"], true,
        "a fresh config must verify the timeline DB before opening it"
    );
    assert_eq!(
        v["timeline_integrity_check_on_backup"], false,
        "a fresh config must NOT re-scan every snapshot (deep check runs at startup only)"
    );
    assert_eq!(
        v["timeline_integrity_check_min_mb"], 5,
        "the startup check is gated by the size-warning floor"
    );

    std::fs::remove_dir_all(&dir).ok();
}

#[test]
fn backfill_is_a_noop_when_all_keys_present() {
    let dir = std::env::temp_dir().join(format!("cockatiel-backfill-{}", uuid::Uuid::new_v4()));
    let original = r#"{
        "timeline_database_location": "./test.db",
        "timeline_database_backup_location": "./test-backup.db",
        "port": 9734,
        "max_message_bytes": 1,
        "max_connections": 2,
        "handshake_timeout_secs": 3,
        "send_timeout_secs": 4,
        "recovery_grace_secs": 5,
        "start_paused": false,
        "shutdown_on_request": false,
        "prediction_creator_role": "owner",
        "timeline_integrity_check_on_open": false,
        "timeline_integrity_check_on_backup": false,
        "timeline_integrity_check_min_mb": 0,
        "module_approval_policy": "auto-allow"
    }"#;
    let (state, path) = temp_state(&dir, original);

    backfill_config_defaults(&state);

    let content = std::fs::read_to_string(&path).unwrap();
    let v: serde_json::Value = serde_json::from_str(&content).unwrap();

    // Nothing rewritten — the operator's values survive verbatim.
    assert_eq!(v["max_message_bytes"], 1);
    assert_eq!(v["max_connections"], 2);
    assert_eq!(v["handshake_timeout_secs"], 3);
    assert_eq!(v["send_timeout_secs"], 4);
    assert_eq!(v["recovery_grace_secs"], 5);
    assert_eq!(
        v["start_paused"], false,
        "an explicit choice is never overwritten by a default"
    );
    assert_eq!(v["shutdown_on_request"], false);
    assert_eq!(
        v["prediction_creator_role"], "owner",
        "an explicit choice is never overwritten by a default"
    );

    std::fs::remove_dir_all(&dir).ok();
}

#[test]
fn backfill_migrates_the_old_backup_cadence_defaults() {
    // A config written before the write-amplification fix still carries the old
    // defaults: a 300s interval and a per-snapshot quick_check. Both must be
    // upgraded — the interval to hourly, and the per-snapshot check off — so a
    // grown timeline DB stops being re-copied + page-walked every five minutes.
    let dir = std::env::temp_dir().join(format!("cockatiel-backup-migrate-{}", uuid::Uuid::new_v4()));
    let original = r#"{
        "timeline_database_location": "./test.db",
        "timeline_database_backup_location": "./test-backup.db",
        "port": 9734,
        "timeline_backup_interval_secs": 300,
        "timeline_integrity_check_on_backup": true
    }"#;
    let (state, path) = temp_state(&dir, original);

    backfill_config_defaults(&state);

    let v: serde_json::Value = serde_json::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
    assert_eq!(v["timeline_backup_interval_secs"], 3600);
    assert_eq!(v["timeline_integrity_check_on_backup"], false);

    std::fs::remove_dir_all(&dir).ok();
}

#[test]
fn backfill_leaves_explicit_backup_settings_alone() {
    // An operator who set a non-default interval, or who already opted out of
    // the per-snapshot check, is left exactly as they were — the migration must
    // never overwrite a deliberate choice.
    let dir = std::env::temp_dir().join(format!("cockatiel-backup-keep-{}", uuid::Uuid::new_v4()));
    let original = r#"{
        "timeline_database_location": "./test.db",
        "timeline_database_backup_location": "./test-backup.db",
        "port": 9734,
        "timeline_backup_interval_secs": 600,
        "timeline_integrity_check_on_backup": false
    }"#;
    let (state, path) = temp_state(&dir, original);

    backfill_config_defaults(&state);

    let v: serde_json::Value = serde_json::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
    assert_eq!(v["timeline_backup_interval_secs"], 600);
    assert_eq!(v["timeline_integrity_check_on_backup"], false);

    std::fs::remove_dir_all(&dir).ok();
}

#[test]
fn backup_migration_helpers_are_pinned() {
    use crate::config::{migrated_backup_interval, migrated_backup_integrity_check};
    // The old defaults migrate…
    assert_eq!(migrated_backup_interval(Some(300)), Some(3600));
    assert!(migrated_backup_integrity_check(Some(true)));
    // …and nothing else does.
    assert_eq!(migrated_backup_interval(Some(3600)), None);
    assert_eq!(migrated_backup_interval(Some(600)), None);
    assert_eq!(migrated_backup_interval(None), None);
    assert!(!migrated_backup_integrity_check(Some(false)));
    assert!(!migrated_backup_integrity_check(None));
}

#[test]
fn backfill_writes_the_archive_defaults() {
    let dir = std::env::temp_dir().join(format!("cockatiel-archive-{}", uuid::Uuid::new_v4()));
    let (state, path) = temp_state(&dir, MINIMAL);

    backfill_config_defaults(&state);

    let v: serde_json::Value = serde_json::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
    assert_eq!(v["timeline_database_max_mb"], 100);
    assert_eq!(v["timeline_archive_location"], "./archive/cockatiel_archive.db");
    assert_eq!(v["timeline_archive_interval_hours"], 24);

    // The in-memory Config resolves them to the same defaults.
    let c: Config = serde_json::from_str(MINIMAL).unwrap();
    assert_eq!(c.timeline_database_max_mb, 100);
    assert_eq!(c.timeline_archive_location, "./archive/cockatiel_archive.db");
    assert_eq!(c.timeline_archive_interval_hours, 24);

    std::fs::remove_dir_all(&dir).ok();
}

// ── The boot pause ─────────────────────────────────────────────────────

/// A config with only the required keys — what an old config.json on disk looks
/// like before the backfill has run.
const MINIMAL: &str = r#"{
    "timeline_database_location": "./test.db",
    "timeline_database_backup_location": "./test-backup.db",
    "port": 9734
}"#;

/// The engine boots PAUSED, and the only thing that stops it is an explicit
/// ask. The safe direction to be wrong in is paused: a backlog of unattended
/// messages must never be dispatched to live modules unasked.
#[test]
fn the_engine_boots_paused_by_default() {
    let absent: Config = serde_json::from_str(MINIMAL).unwrap();
    assert!(
        absent.start_paused,
        "a missing key must resolve to paused, not to running"
    );
    assert!(resolve_start_paused(&absent, None));

    let explicit: Config =
        serde_json::from_str(&MINIMAL.replace('}', ",\"start_paused\": true}")).unwrap();
    assert!(resolve_start_paused(&explicit, None));

    // An operator who wants it running on every boot says so in the file.
    let unpaused: Config =
        serde_json::from_str(&MINIMAL.replace('}', ",\"start_paused\": false}")).unwrap();
    assert!(!unpaused.start_paused);
    assert!(!resolve_start_paused(&unpaused, None));

    // A freshly generated config says so on disk, not just in code.
    let template = include_str!("../config.rs");
    assert!(
        template.contains("\"start_paused\": true"),
        "the generated config.json must boot paused too"
    );
}

/// `COCKATIEL_START_PAUSED` is the headless / CI escape hatch: the compliance
/// test runner and any headless run set it to 0, because nothing would ever
/// press the resume key. A real environment variable wins over the file (the
/// same precedence every other override in the engine uses), and a junk value
/// falls back to the file rather than guessing in either direction.
#[test]
fn the_auto_resume_escape_hatch_flips_the_boot_state() {
    let paused: Config = serde_json::from_str(MINIMAL).unwrap();
    let running: Config =
        serde_json::from_str(&MINIMAL.replace('}', ",\"start_paused\": false}")).unwrap();

    for off in ["0", "false", "no", "off", "FALSE", " off ", "0\n"] {
        assert!(
            !resolve_start_paused(&paused, Some(off)),
            "COCKATIEL_START_PAUSED={off:?} must boot running"
        );
        assert!(!resolve_start_paused(&running, Some(off)));
    }
    for on in ["1", "true", "yes", "on", "TRUE"] {
        assert!(
            resolve_start_paused(&running, Some(on)),
            "COCKATIEL_START_PAUSED={on:?} must boot paused even against the file"
        );
        assert!(resolve_start_paused(&paused, Some(on)));
    }

    // Nothing set, or set to something meaningless, is the file's answer.
    for junk in [None, Some(""), Some("   "), Some("maybe"), Some("2")] {
        assert!(
            resolve_start_paused(&paused, junk),
            "an unusable value must not silently start the engine"
        );
        assert!(!resolve_start_paused(&running, junk));
    }

    // The live entry point reads the real environment and delegates here.
    assert_eq!(
        start_paused(&paused),
        resolve_start_paused(
            &paused,
            std::env::var("COCKATIEL_START_PAUSED").ok().as_deref()
        )
    );
}

// ── The shutdown gate ────────────────────────────────────────────────

/// A shutdown request from the wire is refused unless the operator has said yes
/// in config.json. False is the default, and it is the only safe default: a
/// caller that merely holds a socket — or a module that has been compromised —
/// must not be able to take the engine down, and an engine that predates the
/// flag has to refuse.
#[test]
fn engine_shutdown_is_disabled_unless_the_operator_opts_in() {
    // Absent from an existing config.json — the state almost every deployment
    // is in — the key backfills to false.
    let absent: Config = serde_json::from_str(MINIMAL).unwrap();
    assert!(
        !absent.shutdown_on_request,
        "a missing key must resolve to disabled, not to killable"
    );

    // An explicit opt-in is honoured, and survives a serde round trip in both
    // directions (the engine rewrites config.json through `update_config`, so a
    // flag that could not be serialised back would silently reset on the first
    // write).
    let enabled: Config =
        serde_json::from_str(&MINIMAL.replace('}', ",\"shutdown_on_request\": true}")).unwrap();
    assert!(enabled.shutdown_on_request);

    let disabled: Config =
        serde_json::from_str(&MINIMAL.replace('}', ",\"shutdown_on_request\": false}")).unwrap();
    assert!(!disabled.shutdown_on_request);

    for config in [&absent, &enabled, &disabled] {
        let json = serde_json::to_string(config).unwrap();
        let back: Config = serde_json::from_str(&json).unwrap();
        assert_eq!(
            back.shutdown_on_request, config.shutdown_on_request,
            "the flag must survive a serde round trip"
        );
        assert!(
            json.contains("shutdown_on_request"),
            "the flag must be serialised under its own key, not skipped"
        );
    }

    // A freshly generated config says so on disk, not just in code.
    let template = include_str!("../config.rs");
    assert!(
        template.contains("\"shutdown_on_request\": false"),
        "the generated config.json must refuse shutdown-on-request by default too"
    );
}

// ── The prediction creator role ────────────────────────────────────────

/// The minimum role required to create/resolve a prediction. Defaults to "mod".
#[test]
fn the_prediction_creator_role_defaults_to_mod_and_round_trips() {
    // Absent from an existing config.json the key resolves to the default.
    let absent: Config = serde_json::from_str(MINIMAL).unwrap();
    assert_eq!(
        absent.prediction_creator_role, "mod",
        "a missing key must resolve to the mod default"
    );

    // An explicit role is honoured and survives a serde round trip (the engine
    // rewrites config.json through `update_config`, so a field that could not be
    // serialised back would silently reset on the first write).
    for role in ["owner", "admin", "mod", "user"] {
        let configured: Config = serde_json::from_str(
            &MINIMAL.replace('}', &format!(",\"prediction_creator_role\": \"{role}\"}}")),
        )
        .unwrap();
        assert_eq!(configured.prediction_creator_role, role);

        let json = serde_json::to_string(&configured).unwrap();
        assert!(
            json.contains("prediction_creator_role"),
            "the role must be serialised under its own key, not skipped"
        );
        let back: Config = serde_json::from_str(&json).unwrap();
        assert_eq!(
            back.prediction_creator_role, role,
            "the role must survive a serde round trip"
        );
    }

    // A freshly generated config says so on disk, not just in code.
    let template = include_str!("../config.rs");
    assert!(
        template.contains("\"prediction_creator_role\": \"mod\""),
        "the generated config.json must default the creator role to mod too"
    );
}
#[test]
fn get_config_picks_up_a_same_size_rewrite_by_mtime() {
    // The old size gate skipped a rewrite landing on the SAME byte length — a
    // TUI stage move can swap two names of equal length. The mtime alongside
    // the size now catches it without an explicit refresh.
    let dir = std::env::temp_dir().join(format!("cockatiel-refresh-{}", uuid::Uuid::new_v4()));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("config.json");
    let original = r#"{"timeline_database_location":"./t.db","timeline_database_backup_location":"./t-backup.db","port":9734,"preprocessModules":[{"name":"aaa","priority":100}],"inprocessModules":[{"name":"bbb","priority":100}]}"#;
    std::fs::write(&path, original).unwrap();
    let config: Config = serde_json::from_str(original).unwrap();
    let state = Arc::new(Mutex::new(ConfigState {
        path: path.clone(),
        last_size: original.len() as u32,
        last_modified: None,
        config,
        pin: 0,
        jwt_secret: String::new(),
    }));

    use crate::config::get_config;
    let c1 = get_config(&state);
    assert_eq!(c1.preprocess_modules[0].name, "aaa");

    let swapped = r#"{"timeline_database_location":"./t.db","timeline_database_backup_location":"./t-backup.db","port":9734,"preprocessModules":[{"name":"bbb","priority":100}],"inprocessModules":[{"name":"aaa","priority":100}]}"#;
    assert_eq!(
        original.len(),
        swapped.len(),
        "the swap must not change file size"
    );
    std::fs::write(&path, swapped).unwrap();
    // Pin a distinct mtime so the test is deterministic even on a filesystem
    // with coarse timestamp resolution.
    let f = std::fs::OpenOptions::new().write(true).open(&path).unwrap();
    f.set_modified(std::time::SystemTime::now() + std::time::Duration::from_secs(2))
        .unwrap();

    let c2 = get_config(&state);
    assert_eq!(
        c2.preprocess_modules[0].name, "bbb",
        "a same-size rewrite must be noticed via mtime"
    );

    // refresh_config still forces a re-read even when metadata is unchanged.
    crate::config::refresh_config(&state);
    assert_eq!(
        get_config(&state).preprocess_modules[0].name,
        "bbb"
    );

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn add_module_to_config_does_not_revert_an_operator_stage_move() {
    // A stage move (the TUI's Shift+up/down) puts a module in its NEW list.
    // `add_module_to_config` runs on EVERY module connect, and it used to force
    // the module back to the position it happened to CONNECT with — so a module
    // that reconnected (blip, engine restart, TUI relaunch) silently reverted
    // the operator's move. The operator's placement is authoritative: reconnecting
    // must refresh priority only, never move the module back.
    let dir = std::env::temp_dir().join(format!("cockatiel-move-{}", uuid::Uuid::new_v4()));
    let original = r#"{
        "timeline_database_location": "./test.db",
        "timeline_database_backup_location": "./test-backup.db",
        "port": 9734,
        "preprocessModules": [{"name":"clip","priority":100}],
        "inprocessModules": []
    }"#;
    let (state, path) = temp_state(&dir, original);

    // The operator moves `clip` pre -> in (Shift+down). The TUI's
    // `move_module_by_direction` rewrites config.json on disk, so the engine's
    // next read sees clip in inprocessModules only. Write the moved config to
    // the file exactly as the TUI would.
    let moved = r#"{
        "timeline_database_location": "./test.db",
        "timeline_database_backup_location": "./test-backup.db",
        "port": 9734,
        "preprocessModules": [],
        "inprocessModules": [{"name":"clip","priority":100}],
        "module_probe_interval_secs": 30
    }"#;
    std::fs::write(&path, moved).unwrap();
    // Size changed, so the size gate re-reads it.
    assert_eq!(
        get_config(&state)
            .inprocess_modules
            .iter()
            .map(|m| m.name.as_str())
            .collect::<Vec<_>>(),
        vec!["clip"],
        "move must put clip in in-process"
    );

    // The module now reconnects, announcing its manifest/connect position is
    // pre-process. This must NOT move it back — and the engine's own config
    // write (via add_module_to_config -> update_config) must not clobber the
    // on-disk move with a stale in-memory snapshot either.
    add_module_to_config(&state, "clip", "preprocess", 100);
    assert_eq!(
        get_config(&state)
            .inprocess_modules
            .iter()
            .map(|m| m.name.as_str())
            .collect::<Vec<_>>(),
        vec!["clip"],
        "a reconnect must not revert the operator's stage move"
    );
    assert_eq!(
        get_config(&state)
            .preprocess_modules
            .iter()
            .map(|m| m.name.as_str())
            .collect::<Vec<_>>(),
        Vec::<&str>::new(),
        "a reconnect must not re-add the module to its connect-time stage"
    );
    // And the file on disk must still hold the move after the engine's write.
    let on_disk: Config = serde_json::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
    assert_eq!(
        on_disk
            .inprocess_modules
            .iter()
            .map(|m| m.name.as_str())
            .collect::<Vec<_>>(),
        vec!["clip"],
        "the engine's config write must preserve the on-disk move"
    );

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn update_config_re_reads_disk_so_it_never_clobbers_an_external_move() {
    // The engine's in-memory ConfigState snapshot goes stale until the next
    // config-poll re-reads it. `update_config` (used by add_module_to_config on
    // every module connect) used to write that stale snapshot back to disk,
    // wiping an operator stage move the TUI had just written to config.json —
    // the "moved a module and it snapped back within seconds" bug. It must
    // re-read the on-disk state before applying its own change.
    let dir = std::env::temp_dir().join(format!("cockatiel-upd-{}", uuid::Uuid::new_v4()));
    let original = r#"{
        "timeline_database_location": "./test.db",
        "timeline_database_backup_location": "./test-backup.db",
        "port": 9734,
        "preprocessModules": [{"name":"clip","priority":100}],
        "inprocessModules": []
    }"#;
    let (state, path) = temp_state(&dir, original);

    // The operator moves clip pre -> in on disk (the TUI writes config.json).
    let moved = r#"{
        "timeline_database_location": "./test.db",
        "timeline_database_backup_location": "./test-backup.db",
        "port": 9734,
        "preprocessModules": [],
        "inprocessModules": [{"name":"clip","priority":100}],
        "module_probe_interval_secs": 30
    }"#;
    std::fs::write(&path, moved).unwrap();

    // The engine's in-memory snapshot is STILL the original (size-gate). A
    // module connects now; update_config must read the on-disk moved config,
    // apply its change on top, and write it back WITHOUT reverting the move.
    update_config(&state, |config| {
        if let Some(m) = config
            .inprocess_modules
            .iter_mut()
            .find(|m| m.name == "clip")
        {
            m.priority = 50;
        }
    });

    let on_disk: Config = serde_json::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
    assert_eq!(
        on_disk
            .inprocess_modules
            .iter()
            .map(|m| m.name.as_str())
            .collect::<Vec<_>>(),
        vec!["clip"],
        "update_config must preserve the operator's move on disk"
    );
    assert_eq!(
        on_disk
            .preprocess_modules
            .iter()
            .map(|m| m.name.as_str())
            .collect::<Vec<_>>(),
        Vec::<&str>::new(),
        "update_config must not resurrect clip in pre-process"
    );
    assert_eq!(
        on_disk.inprocess_modules[0].priority, 50,
        "update_config's own change must still apply on top of the move"
    );

    let _ = std::fs::remove_dir_all(&dir);
}

// ── Hot module discovery ─────────────────────────────────────────────

#[test]
fn module_rescan_secs_defaults_to_five_and_zero_disables() {
    let absent: Config = serde_json::from_str(MINIMAL).unwrap();
    assert_eq!(
        absent.module_rescan_secs, 5,
        "a missing key must poll every 5s"
    );

    let disabled: Config =
        serde_json::from_str(&MINIMAL.replace('}', ",\"module_rescan_secs\": 0}")).unwrap();
    assert_eq!(
        disabled.module_rescan_secs, 0,
        "0 must survive as the explicit disable value"
    );

    let template = include_str!("../config.rs");
    assert!(
        template.contains("\"module_rescan_secs\": 5"),
        "the generated config.json must include hot discovery"
    );
}

#[test]
fn backfill_writes_module_rescan_secs_default() {
    let dir = std::env::temp_dir().join(format!("cockatiel-rescan-{}", uuid::Uuid::new_v4()));
    let (state, path) = temp_state(&dir, MINIMAL);

    backfill_config_defaults(&state);

    let v: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
    assert_eq!(v["module_rescan_secs"], 5);

    std::fs::remove_dir_all(&dir).ok();
}

#[test]
fn restart_timeout_config_defaults_and_backfill() {
    let absent: Config = serde_json::from_str(MINIMAL).unwrap();
    assert_eq!(absent.restart_grace_ms, 200);
    assert_eq!(absent.restart_shutdown_timeout_secs, 2);
    assert_eq!(absent.restart_child_settle_secs, 1);
    assert_eq!(absent.restart_early_fail_settle_secs, 2);
    assert_eq!(absent.restart_direct_timeout_secs, 60);
    assert_eq!(absent.restart_build_timeout_secs, 600);
    assert_eq!(absent.restart_confirm_timeout_secs, 60);
    assert_eq!(absent.restart_hold_secs, 120);

    let dir = std::env::temp_dir().join(format!("cockatiel-restart-cfg-{}", uuid::Uuid::new_v4()));
    let (state, path) = temp_state(&dir, MINIMAL);
    backfill_config_defaults(&state);
    let v: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
    assert_eq!(v["restart_grace_ms"], 200);
    assert_eq!(v["restart_shutdown_timeout_secs"], 2);
    assert_eq!(v["restart_child_settle_secs"], 1);
    assert_eq!(v["restart_early_fail_settle_secs"], 2);
    assert_eq!(v["restart_direct_timeout_secs"], 60);
    assert_eq!(v["restart_build_timeout_secs"], 600);
    assert_eq!(v["restart_confirm_timeout_secs"], 60);
    assert_eq!(v["restart_hold_secs"], 120);

    // Explicit operator values survive backfill untouched.
    let dir2 = std::env::temp_dir().join(format!("cockatiel-restart-cfg2-{}", uuid::Uuid::new_v4()));
    let custom = r#"{
        "timeline_database_location": "./test.db",
        "timeline_database_backup_location": "./test-backup.db",
        "port": 9734,
        "restart_grace_ms": 0,
        "restart_confirm_timeout_secs": 15
    }"#;
    let (state2, path2) = temp_state(&dir2, custom);
    backfill_config_defaults(&state2);
    let v2: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&path2).unwrap()).unwrap();
    assert_eq!(v2["restart_grace_ms"], 0);
    assert_eq!(v2["restart_confirm_timeout_secs"], 15);

    let template = include_str!("../config.rs");
    assert!(template.contains("\"restart_confirm_timeout_secs\": 60"));

    std::fs::remove_dir_all(&dir).ok();
    std::fs::remove_dir_all(&dir2).ok();
}


// ── Global command token ───────────────────────────────────────────────

#[test]
fn command_token_defaults_to_bang_and_round_trips() {
    let absent: Config = serde_json::from_str(MINIMAL).unwrap();
    assert_eq!(absent.command_token, "!", "a missing key must default to `!`");

    let custom: Config =
        serde_json::from_str(&MINIMAL.replace('}', ",\"command_token\": \"?\"}")).unwrap();
    assert_eq!(custom.command_token, "?");
    let json = serde_json::to_string(&custom).unwrap();
    assert!(json.contains("\"command_token\":\"?\""));
    let back: Config = serde_json::from_str(&json).unwrap();
    assert_eq!(back.command_token, "?");

    let template = include_str!("../config.rs");
    assert!(
        template.contains("\"command_token\": \"!\""),
        "the generated config.json must include the global command token"
    );
    let default_json: Config =
        serde_json::from_str(include_str!("../../default-config.json")).unwrap();
    assert_eq!(default_json.command_token, "!");
}

#[test]
fn command_token_backfills_and_preserves_explicit_value() {
    let dir = std::env::temp_dir().join(format!("cockatiel-token-{}", uuid::Uuid::new_v4()));
    let (state, path) = temp_state(&dir, MINIMAL);
    backfill_config_defaults(&state);
    let v: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
    assert_eq!(v["command_token"], "!");

    let dir2 = std::env::temp_dir().join(format!("cockatiel-token2-{}", uuid::Uuid::new_v4()));
    let custom = r#"{
        "timeline_database_location": "./test.db",
        "timeline_database_backup_location": "./test-backup.db",
        "port": 9734,
        "command_token": "bot"
    }"#;
    let (state2, path2) = temp_state(&dir2, custom);
    backfill_config_defaults(&state2);
    let v2: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&path2).unwrap()).unwrap();
    assert_eq!(v2["command_token"], "bot");

    std::fs::remove_dir_all(&dir).ok();
    std::fs::remove_dir_all(&dir2).ok();
}

#[test]
fn standby_config_defaults_backfill_and_clamp() {
    use crate::config::effective_standby_check_secs;

    let absent: Config = serde_json::from_str(MINIMAL).unwrap();
    assert!(!absent.allow_standby, "standby must be opt-in");
    assert_eq!(absent.standby_idle_secs, 300);
    assert_eq!(absent.standby_check_secs, 30);
    assert_eq!(effective_standby_check_secs(0), 1);
    assert_eq!(effective_standby_check_secs(30), 30);

    let dir = std::env::temp_dir().join(format!("cockatiel-standby-cfg-{}", uuid::Uuid::new_v4()));
    let (state, path) = temp_state(&dir, MINIMAL);
    backfill_config_defaults(&state);
    let v: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
    assert_eq!(v["allow_standby"], false);
    assert_eq!(v["standby_idle_secs"], 300);
    assert_eq!(v["standby_check_secs"], 30);

    // Explicit values survive backfill untouched.
    let dir2 = std::env::temp_dir().join(format!("cockatiel-standby-cfg2-{}", uuid::Uuid::new_v4()));
    let custom = r#"{
        "timeline_database_location": "./test.db",
        "timeline_database_backup_location": "./test-backup.db",
        "port": 9734,
        "allow_standby": true,
        "standby_idle_secs": 42,
        "standby_check_secs": 5
    }"#;
    let (state2, path2) = temp_state(&dir2, custom);
    backfill_config_defaults(&state2);
    let v2: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&path2).unwrap()).unwrap();
    assert_eq!(v2["allow_standby"], true);
    assert_eq!(v2["standby_idle_secs"], 42);
    assert_eq!(v2["standby_check_secs"], 5);

    let template = include_str!("../config.rs");
    assert!(template.contains("\"allow_standby\": false"));
    assert!(template.contains("\"standby_idle_secs\": 300"));
    assert!(template.contains("\"standby_check_secs\": 30"));

    std::fs::remove_dir_all(&dir).ok();
    std::fs::remove_dir_all(&dir2).ok();
}

#[test]
fn normalize_command_token_rejects_whitespace_control_and_empty() {
    assert_eq!(normalize_command_token("!"), "!");
    assert_eq!(normalize_command_token("?"), "?");
    assert_eq!(normalize_command_token("bot"), "bot");
    assert_eq!(normalize_command_token("bot!"), "bot!");
    // Non-ASCII is accepted (unofficial support).
    assert_eq!(normalize_command_token("§"), "§");
    // Empty, whitespace (including surrounding), and control chars fall back.
    for invalid in ["", " ", "! ", " !", "a b", "a\tb", "a\nb", "\u{0007}"] {
        assert_eq!(
            normalize_command_token(invalid),
            "!",
            "{invalid:?} must fall back to `!`"
        );
    }
}

#[test]
fn module_ack_timeout_defaults_backfills_and_clamps() {
    use crate::config::effective_module_ack_timeout_ms;

    let absent: Config = serde_json::from_str(MINIMAL).unwrap();
    assert_eq!(absent.module_ack_timeout_ms, 15000);
    assert_eq!(effective_module_ack_timeout_ms(0), 250);
    assert_eq!(effective_module_ack_timeout_ms(1), 250);
    assert_eq!(effective_module_ack_timeout_ms(250), 250);
    assert_eq!(effective_module_ack_timeout_ms(15000), 15000);
    assert_eq!(effective_module_ack_timeout_ms(120_000), 120_000);
    assert_eq!(effective_module_ack_timeout_ms(999_999), 120_000);

    let dir = std::env::temp_dir().join(format!("cockatiel-ack-cfg-{}", uuid::Uuid::new_v4()));
    let (state, path) = temp_state(&dir, MINIMAL);
    backfill_config_defaults(&state);
    let v: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
    assert_eq!(v["module_ack_timeout_ms"], 15000);

    let dir2 = std::env::temp_dir().join(format!("cockatiel-ack-cfg2-{}", uuid::Uuid::new_v4()));
    let custom = r#"{
        "timeline_database_location": "./test.db",
        "timeline_database_backup_location": "./test-backup.db",
        "port": 9734,
        "module_ack_timeout_ms": 42000
    }"#;
    let (state2, path2) = temp_state(&dir2, custom);
    backfill_config_defaults(&state2);
    let v2: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&path2).unwrap()).unwrap();
    assert_eq!(v2["module_ack_timeout_ms"], 42000);

    let template = include_str!("../config.rs");
    assert!(template.contains("\"module_ack_timeout_ms\": 15000"));
    let default_json: Config =
        serde_json::from_str(include_str!("../../default-config.json")).unwrap();
    assert_eq!(default_json.module_ack_timeout_ms, 15000);

    std::fs::remove_dir_all(&dir).ok();
    std::fs::remove_dir_all(&dir2).ok();
}
