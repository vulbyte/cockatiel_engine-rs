//! Database semantics tests for crash recovery: marking mid-flight rows failed,
//! listing queued uuids, and loading a queued row's content. Also the
//! consolidated terminal write — the one statement that ends a message — and the
//! guarantee that it lands exactly the row the per-stage writes used to land.
//! Uses an in-memory timeline DB (`:memory:`).

use crate::database::{DatabaseConfig, DatabaseManager, PipelineOutcome, PipelineResult};
use std::path::PathBuf;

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
    // Setup counts its own round-trip; every test below measures from zero.
    db.take_round_trips();
    db
}

/// The row as the timeline API reports it (every column except uuid7 / raw_data
/// / data_blob).
async fn row(db: &DatabaseManager, uuid7: &[u8]) -> serde_json::Map<String, serde_json::Value> {
    let json = db.get_event_as_json(uuid7).await.unwrap().unwrap();
    serde_json::from_str::<serde_json::Value>(&json)
        .unwrap()
        .as_object()
        .unwrap()
        .clone()
}

#[tokio::test]
async fn mark_processing_failed_and_get_queued_uuids_semantics() {
    let db = test_db().await;
    let u1 = b"u1-uuid-bytes-0000000001".to_vec();
    let u2 = b"u2-uuid-bytes-0000000002".to_vec();
    let u3 = b"u3-uuid-bytes-0000000003".to_vec();
    db.insert_event(&u1, 1, "twitch", &[], "hello one", "", "{}")
        .await
        .unwrap();
    db.insert_event(&u2, 1, "kick", &[], "hello two", "", "{}")
        .await
        .unwrap();
    db.insert_event(&u3, 1, "youtube", &[], "hello three", "", "{}")
        .await
        .unwrap();

    // u1 + u3 are mid-flight; u2 never started.
    db.set_pipeline_status(&u1, "processing").await.unwrap();
    db.set_pipeline_status(&u3, "processing").await.unwrap();

    // Only u2 is still queued.
    assert_eq!(
        db.get_queued_uuids().await.unwrap(),
        vec![String::from_utf8(u2.clone()).unwrap()]
    );

    // Marking the mid-flight rows failed leaves the queued set untouched.
    // (The exact count turso reports is a scan counter, not strictly the number
    // of modified rows — the real contract is the resulting row state below.)
    let n = db
        .mark_all_processing_as_failed("interrupted by engine restart")
        .await
        .unwrap();
    assert!(n >= 2);
    assert_eq!(
        db.get_queued_uuids().await.unwrap(),
        vec![String::from_utf8(u2.clone()).unwrap()]
    );

    // The failed rows carry the reason; the queued row still loads normally.
    let json = db.get_event_as_json(&u1).await.unwrap().unwrap();
    let v: serde_json::Value = serde_json::from_str(&json).unwrap();
    assert_eq!(v["pipeline_status"], "failed");
    assert_eq!(v["error_message"], "interrupted by engine restart");
    assert!(db.load_queued_message(&u1).await.unwrap().is_none());
    assert!(db.load_queued_message(&u3).await.unwrap().is_none());

    let q = db.load_queued_message(&u2).await.unwrap().unwrap();
    assert_eq!(q.event_type, 1);
    assert_eq!(q.platform, "kick");
    assert_eq!(q.raw_message, "hello two");
    assert_eq!(q.command, "");
    assert_eq!(q.flags, "{}");
    assert_eq!(q.user_uuid7, "");
}

#[tokio::test]
async fn get_queued_uuids_is_ordered_ascending() {
    let db = test_db().await;
    // "a-..." < "b-..." byte-wise → the earlier-uuid row sorts first.
    let a = b"a-queued-row".to_vec();
    let b = b"b-queued-row".to_vec();
    db.insert_event(&b, 1, "twitch", &[], "bee", "", "{}")
        .await
        .unwrap();
    db.insert_event(&a, 1, "twitch", &[], "aye", "", "{}")
        .await
        .unwrap();
    assert_eq!(
        db.get_queued_uuids().await.unwrap(),
        vec![String::from_utf8(a).unwrap(), String::from_utf8(b).unwrap()]
    );
}

/// sync_to_remote must produce a portable backup file that survives repeated
/// calls, and the backup must contain the inserted event when re-opened as a
/// fresh DatabaseManager. Also guards the destroy-then-rename regression: a
/// second sync over an existing backup must not clobber it.
#[tokio::test]
async fn sync_to_remote_writes_a_consistent_reusable_backup() {
    let dir = std::env::temp_dir().join(format!("cockatiel-backup-{}", uuid::Uuid::new_v4()));
    std::fs::create_dir_all(&dir).unwrap();
    let local_path = dir.join("cockatiel_data_test.db");
    let backup_path = dir.join("cockatiel_backup_test.db");

    let db = DatabaseManager::new(DatabaseConfig {
        local_path: local_path.clone(),
        remote_url: Some(backup_path.to_string_lossy().into_owned()),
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

    let uuid = b"sync-backup-uuid-000001".to_vec();
    db.insert_event(&uuid, 1, "twitch", &[], "backup me", "!test", "{}")
        .await
        .unwrap();

    // First sync creates the backup; a second sync over it must succeed and
    // leave the file present (no destroy-then-rename window).
    assert_eq!(db.sync_to_remote().await.unwrap(), 1);
    assert!(
        backup_path.exists(),
        "backup file must exist after first sync"
    );
    assert_eq!(db.sync_to_remote().await.unwrap(), 1);
    assert!(
        backup_path.exists(),
        "backup file must survive a second sync"
    );

    // The backup is a real DB: re-open it as a fresh manager and find the event.
    let restored = DatabaseManager::new(DatabaseConfig {
        local_path: backup_path.clone(),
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
    restored.initialize().await.unwrap();
    let json = restored
        .get_event_as_json(&uuid)
        .await
        .unwrap()
        .expect("backup must contain the synced event");
    let v: serde_json::Value = serde_json::from_str(&json).unwrap();
    assert_eq!(v["raw_message"], "backup me");
    assert_eq!(v["command"], "!test");

    std::fs::remove_dir_all(&dir).ok();
}

/// A backup path whose parent directory does not exist yet — the home-default
/// case (`~/.cockatiel/backups/…`) — must have the directory created by
/// `sync_to_remote`, not fail the snapshot. Also pins the owner-only file mode.
#[tokio::test]
async fn sync_to_remote_creates_a_missing_backup_directory() {
    let dir = std::env::temp_dir().join(format!("cockatiel-backup-{}", uuid::Uuid::new_v4()));
    std::fs::create_dir_all(&dir).unwrap();
    let local_path = dir.join("data.db");
    // Nested dirs that do not exist yet.
    let backup_path = dir
        .join(".cockatiel")
        .join("backups")
        .join("cockatiel_backup.db");

    let db = DatabaseManager::new(DatabaseConfig {
        local_path,
        remote_url: Some(backup_path.to_string_lossy().into_owned()),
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
    let uuid = b"backup-dir-uuid-00000001".to_vec();
    db.insert_event(&uuid, 1, "twitch", &[], "hi", "", "{}")
        .await
        .unwrap();

    assert_eq!(db.sync_to_remote().await.unwrap(), 1);
    assert!(
        backup_path.exists(),
        "backup written into the created directory"
    );

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(&backup_path)
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o600, "backup must be owner-only, got {mode:o}");
    }

    std::fs::remove_dir_all(&dir).ok();
}

// ── The consolidated terminal write ─────────────────────────────────────
//
// The engine used to rewrite the same row over and over while a message moved
// down the chain: `set_pipeline_status('processing')` at the start, then
// `set_processed_message` / `set_audio` / `update_stage_completed` per stage,
// then a completion tail. These tests pin the replacement — ONE write at the end
// — to the row the old sequence produced, column for column.

/// The per-stage writes, exactly as the pipeline issued them for one message
/// that renders audio at pre-process and again at in-process. Returns the
/// statements it cost, so the reduction is measured with the same instrument
/// that measures the new path.
async fn run_the_old_per_stage_writes(db: &DatabaseManager, uuid7: &[u8]) -> usize {
    let before = db.take_round_trips();
    // ingest
    db.insert_event(uuid7, 1, "twitch", &[], "raw text", "", "{}")
        .await
        .unwrap();
    db.set_user_uuid(uuid7, "user-1").await.unwrap();
    // the pipeline starts
    db.set_pipeline_status(uuid7, "processing").await.unwrap();
    // pre-process: module rewrote the text and rendered audio
    db.set_processed_message(uuid7, "pre text").await.unwrap();
    db.set_audio(uuid7, "audio/mpeg", b"PRE-AUDIO")
        .await
        .unwrap();
    db.update_stage_completed(uuid7, "pre_process")
        .await
        .unwrap();
    // in-process: another module rewrote the text and re-rendered as wav
    db.set_processed_message(uuid7, "in text").await.unwrap();
    db.set_audio(uuid7, "audio/wav", b"IN-AUDIO").await.unwrap();
    db.update_stage_completed(uuid7, "in_process")
        .await
        .unwrap();
    // post-process, then the completion tail
    db.set_processed_message(uuid7, "final text").await.unwrap();
    db.set_processed_message(uuid7, "final text").await.unwrap();
    db.update_stage_completed(uuid7, "post_process")
        .await
        .unwrap();
    db.update_stage_completed(uuid7, "persisted").await.unwrap();
    db.set_pipeline_status(uuid7, "complete").await.unwrap();
    db.take_round_trips() - before
}

/// The replacement: the same message, with the per-stage writes' effects
/// accumulated in memory and emitted once. Returns the statements it cost.
async fn run_the_consolidated_write(db: &DatabaseManager, uuid7: &[u8]) -> usize {
    let before = db.take_round_trips();
    db.insert_event(uuid7, 1, "twitch", &[], "raw text", "", "{}")
        .await
        .unwrap();
    db.set_user_uuid(uuid7, "user-1").await.unwrap();
    db.write_terminal_outcome(
        uuid7,
        &PipelineOutcome::Complete,
        &PipelineResult {
            processed_message: Some("final text".to_string()),
            // captured in memory as each stage's last module acked
            pre_process_completed_at: Some(1_000),
            in_process_completed_at: Some(2_000),
            // the LAST audio rendered, plus every content-type marker the
            // per-stage set_audio calls appended to `flags`
            audio: Some(("audio/wav".to_string(), b"IN-AUDIO".to_vec())),
            audio_type_markers: vec![
                "audio_type=audio/mpeg".to_string(),
                "audio_type=audio/wav".to_string(),
            ],
        },
    )
    .await
    .unwrap();
    db.take_round_trips() - before
}

/// The load-bearing invariant: after a message completes, the row must contain
/// the data it contains today. Run the old sequence and the consolidated write
/// against two rows and diff every column.
#[tokio::test]
async fn the_consolidated_write_lands_the_row_the_per_stage_writes_landed() {
    let db = test_db().await;
    let old_uuid = b"consolidated-old-path-0001".to_vec();
    let new_uuid = b"consolidated-new-path-0001".to_vec();

    run_the_old_per_stage_writes(&db, &old_uuid).await;
    run_the_consolidated_write(&db, &new_uuid).await;

    let old = row(&db, &old_uuid).await;
    let new = row(&db, &new_uuid).await;

    // Everything except the four stage timestamps, which are wall-clock values
    // taken at different moments by construction: compare them for "populated
    // and in pipeline order" below instead of for equality.
    for column in [
        "schema_version",
        "event_type",
        "platform",
        "raw_message",
        "command",
        "flags",
        "user_uuid7",
        "processed_message",
        "error_message",
        "pipeline_status",
        "synced_at",
    ] {
        assert_eq!(
            old[column], new[column],
            "column '{}' differs between the per-stage writes and the consolidated write",
            column
        );
    }

    // The values that matter, spelled out — a green diff above must not be the
    // result of both sides being empty.
    assert_eq!(old["pipeline_status"], "complete");
    assert_eq!(new["pipeline_status"], "complete");
    assert_eq!(old["processed_message"], "final text");
    assert_eq!(new["processed_message"], "final text");
    assert_eq!(old["user_uuid7"], "user-1");
    assert_eq!(new["user_uuid7"], "user-1");
    // Audio content type rides in `flags`; two stages rendered audio, so the
    // string carries BOTH markers, in the order they were appended.
    assert_eq!(
        old["flags"],
        "{},audio_type=audio/mpeg,audio_type=audio/wav"
    );
    assert_eq!(new["flags"], old["flags"]);
    assert!(old["error_message"].is_null() && new["error_message"].is_null());

    // Every stage column is populated on both, in order.
    for (r, label) in [(&old, "per-stage writes"), (&new, "consolidated write")] {
        let pre = r["pre_process_completed_at"]
            .as_i64()
            .expect("pre_process_completed_at");
        let inp = r["in_process_completed_at"]
            .as_i64()
            .expect("in_process_completed_at");
        let post = r["post_process_completed_at"]
            .as_i64()
            .expect("post_process_completed_at");
        let persisted = r["persisted_at"].as_i64().expect("persisted_at");
        assert!(
            pre <= inp && inp <= post && post <= persisted,
            "{}: stage timestamps are out of pipeline order",
            label
        );
    }
    // The two in-memory stamps must survive the write as captured, not be
    // replaced by the write's own clock.
    assert_eq!(new["pre_process_completed_at"], 1_000);
    assert_eq!(new["in_process_completed_at"], 2_000);

    // The audio bytes live in `data_blob`, which `get_event_as_json` does not
    // project — read it back the way the web UI does. Note the content type is
    // the FIRST marker and the bytes are the LAST write: that mismatch is the
    // per-stage model's, and the consolidation reproduces it rather than
    // "fixing" it, because the point of this test is that the row is unchanged.
    assert_eq!(
        db.get_audio(&old_uuid).await.unwrap(),
        db.get_audio(&new_uuid).await.unwrap()
    );
    assert_eq!(
        db.get_audio(&new_uuid).await.unwrap(),
        Some(("audio/mpeg".to_string(), b"IN-AUDIO".to_vec()))
    );
}

/// The point of the exercise, measured rather than asserted: the same message
/// costs 14 database calls (16 SQL statements — each `set_audio` is a SELECT to
/// read the flags back plus an UPDATE) under the per-stage writes, and 3 calls /
/// 3 statements now.
#[tokio::test]
async fn the_consolidated_write_replaces_fourteen_database_calls_with_three() {
    const OLD_CALLS: usize = 14;
    const NEW_CALLS: usize = 3;

    let db = test_db().await;
    let old_calls = run_the_old_per_stage_writes(&db, b"count-old-path-000001".as_ref()).await;
    let new_calls = run_the_consolidated_write(&db, b"count-new-path-000001".as_ref()).await;

    assert_eq!(
        old_calls, OLD_CALLS,
        "the per-stage write sequence changed shape"
    );
    assert_eq!(
        new_calls, NEW_CALLS,
        "the consolidated path must be the ingest writes plus ONE terminal write"
    );
    assert!(
        new_calls * 4 < old_calls,
        "expected a large reduction, got {} -> {}",
        old_calls,
        new_calls
    );
}

/// A write with no audio must not wipe the audio the row already has: the
/// terminal write only ever sets the columns the run actually produced.
#[tokio::test]
async fn a_final_write_with_no_audio_leaves_existing_audio_intact() {
    let db = test_db().await;
    let uuid = b"no-clobber-audio-0000001".to_vec();
    db.insert_event(&uuid, 1, "twitch", &[], "raw", "", "{}")
        .await
        .unwrap();
    db.set_audio(&uuid, "audio/wav", b"KEEP-ME").await.unwrap();

    db.write_terminal_outcome(
        &uuid,
        &PipelineOutcome::Complete,
        &PipelineResult {
            processed_message: Some("no audio in this run".to_string()),
            ..PipelineResult::default()
        },
    )
    .await
    .unwrap();

    assert_eq!(
        db.get_audio(&uuid).await.unwrap(),
        Some(("audio/wav".to_string(), b"KEEP-ME".to_vec()))
    );
    let r = row(&db, &uuid).await;
    assert_eq!(
        r["flags"], "{},audio_type=audio/wav",
        "the audio marker must not be rewritten either"
    );
    assert_eq!(r["processed_message"], "no audio in this run");

    // Same for a row whose flags column is empty: the marker is appended with no
    // leading separator, exactly as `set_audio` did.
    let bare = b"no-clobber-bare-000000001".to_vec();
    db.insert_event(&bare, 1, "twitch", &[], "raw", "", "")
        .await
        .unwrap();
    db.write_terminal_outcome(
        &bare,
        &PipelineOutcome::Complete,
        &PipelineResult {
            audio: Some(("audio/mpeg".to_string(), b"BYTES".to_vec())),
            audio_type_markers: vec!["audio_type=audio/mpeg".to_string()],
            ..PipelineResult::default()
        },
    )
    .await
    .unwrap();
    assert_eq!(row(&db, &bare).await["flags"], "audio_type=audio/mpeg");
    assert_eq!(
        db.get_audio(&bare).await.unwrap(),
        Some(("audio/mpeg".to_string(), b"BYTES".to_vec()))
    );
}

/// Every terminal outcome lands its own status — and only a completed message
/// gets the "the whole pipeline ran" columns.
#[tokio::test]
async fn each_terminal_outcome_lands_its_own_status() {
    let db = test_db().await;
    let cases: Vec<(&str, PipelineOutcome)> = vec![
        ("outcome-complete-000001", PipelineOutcome::Complete),
        (
            "outcome-failed-0000001",
            PipelineOutcome::Failed("message errored".to_string()),
        ),
        (
            "outcome-dropped-000001",
            PipelineOutcome::Dropped("abandoned by module 'mid'".to_string()),
        ),
        (
            "outcome-audit-0000001",
            PipelineOutcome::Audit("wrong language".to_string()),
        ),
        ("outcome-held-00000001", PipelineOutcome::AuditHeld),
    ];

    for (uuid, outcome) in cases {
        let uuid = uuid.as_bytes().to_vec();
        db.insert_event(&uuid, 1, "twitch", &[], "raw", "", "{}")
            .await
            .unwrap();
        // Hold first for the AuditHeld case: a row that is already held stays
        // held, and the accumulated result still lands on it.
        if matches!(outcome, PipelineOutcome::AuditHeld) {
            db.mark_audit(&uuid, "wrong language").await.unwrap();
        }
        db.write_terminal_outcome(
            &uuid,
            &outcome,
            &PipelineResult {
                processed_message: Some("ran".to_string()),
                pre_process_completed_at: Some(1),
                in_process_completed_at: Some(2),
                ..PipelineResult::default()
            },
        )
        .await
        .unwrap();

        let r = row(&db, &uuid).await;
        let completed = matches!(outcome, PipelineOutcome::Complete);
        // `AuditHeld` writes no status at all: the row keeps the hold it already
        // has, which `mark_audit` put there.
        let expected_status = match &outcome {
            PipelineOutcome::AuditHeld => "audit",
            other => other.status().unwrap(),
        };
        assert_eq!(r["pipeline_status"], expected_status, "{:?}", outcome);
        if completed {
            assert!(
                r["post_process_completed_at"].is_number(),
                "a completed message must record post_process_completed_at"
            );
            assert!(
                r["persisted_at"].is_number(),
                "a completed message must record persisted_at"
            );
        } else {
            assert!(
                r["post_process_completed_at"].is_null() && r["persisted_at"].is_null(),
                "{:?}: a message that never completed must not claim it was persisted",
                outcome
            );
        }
        // What the run produced lands on EVERY outcome — that is what the
        // per-stage writes had already mirrored by the time a failure was
        // recorded.
        assert_eq!(r["processed_message"], "ran", "{:?}", outcome);
        assert_eq!(r["pre_process_completed_at"], 1, "{:?}", outcome);
        assert_eq!(r["in_process_completed_at"], 2, "{:?}", outcome);
        match &outcome {
            PipelineOutcome::Failed(e) | PipelineOutcome::Dropped(e) => {
                assert_eq!(r["error_message"], *e)
            }
            _ => assert!(r["error_message"].is_null(), "{:?}", outcome),
        }
        if let PipelineOutcome::Audit(reason) = &outcome {
            assert_eq!(r["flags"], *reason, "a hold stores its reason in flags");
        }
    }
}

/// The hold is the operator's queue item: a pipeline that finishes a held
/// message must not publish it, and must not eat the reason either.
#[tokio::test]
async fn an_audit_held_row_is_never_flipped_to_complete() {
    let db = test_db().await;
    let uuid = b"audit-not-completed-001".to_vec();
    db.insert_event(&uuid, 1, "twitch", &[], "raw", "", "{}")
        .await
        .unwrap();
    db.mark_audit(&uuid, "needs a moderator").await.unwrap();

    // The pipeline finishing the message tries to complete it.
    db.write_terminal_outcome(
        &uuid,
        &PipelineOutcome::Complete,
        &PipelineResult {
            processed_message: Some("finished anyway".to_string()),
            pre_process_completed_at: Some(7),
            ..PipelineResult::default()
        },
    )
    .await
    .unwrap();

    let r = row(&db, &uuid).await;
    assert_eq!(
        r["pipeline_status"], "audit",
        "a held message must not be completed behind the operator's back"
    );
    assert_eq!(
        r["flags"], "needs a moderator",
        "the hold reason must survive"
    );
    assert!(
        r["persisted_at"].is_null(),
        "a held message is not persisted until a moderator releases it"
    );

    // The path the pipeline actually takes for an already-held row: land the
    // accumulated result, leave the hold (status AND reason) alone.
    db.write_terminal_outcome(
        &uuid,
        &PipelineOutcome::AuditHeld,
        &PipelineResult {
            processed_message: Some("what the run produced".to_string()),
            pre_process_completed_at: Some(7),
            in_process_completed_at: Some(8),
            ..PipelineResult::default()
        },
    )
    .await
    .unwrap();

    let r = row(&db, &uuid).await;
    assert_eq!(r["pipeline_status"], "audit");
    assert_eq!(r["flags"], "needs a moderator");
    assert_eq!(r["processed_message"], "what the run produced");
    assert_eq!(r["pre_process_completed_at"], 7);
    assert_eq!(r["in_process_completed_at"], 8);
    assert!(r["post_process_completed_at"].is_null() && r["persisted_at"].is_null());
    // ...and it is still an operator-queued item.
    assert_eq!(db.list_audit(10, 0).await.unwrap().len(), 1);
}

/// The startup sweep, under the consolidated model. Nothing the engine writes is
/// 'processing' any more, so the sweep must be inert for its own rows and only
/// act on rows stranded by an older build.
#[tokio::test]
async fn the_processing_sweep_cannot_touch_a_row_the_pipeline_owns() {
    let db = test_db().await;
    let live = b"sweep-live-row-000000001".to_vec();
    let legacy = b"sweep-legacy-row-00000001".to_vec();
    db.insert_event(&live, 1, "twitch", &[], "in flight", "", "{}")
        .await
        .unwrap();
    db.insert_event(
        &legacy,
        1,
        "twitch",
        &[],
        "stranded by an old build",
        "",
        "{}",
    )
    .await
    .unwrap();
    // An in-flight message is 'queued' now (the pipeline writes no intermediate
    // status); only an older engine build could leave a row 'processing'.
    db.set_pipeline_status(&legacy, "processing").await.unwrap();

    let n = db
        .mark_all_processing_as_failed("interrupted by engine restart")
        .await
        .unwrap();
    assert!(n >= 1);

    // The stranded row is failed, with the reason.
    let r = row(&db, &legacy).await;
    assert_eq!(r["pipeline_status"], "failed");
    assert_eq!(r["error_message"], "interrupted by engine restart");

    // The row the current pipeline owns is untouched — and still drainable.
    let r = row(&db, &live).await;
    assert_eq!(
        r["pipeline_status"], "queued",
        "the sweep must not fail a message the pipeline can still finish"
    );
    assert!(r["error_message"].is_null());
    assert_eq!(
        db.get_queued_uuids().await.unwrap(),
        vec![String::from_utf8(live.clone()).unwrap()]
    );
    assert!(db.load_queued_message(&live).await.unwrap().is_some());
}

/// A terminal write with nothing to say must be a no-op, not a malformed
/// statement: `AuditHeld` on a row with no accumulated result writes no column
/// at all (the hold is already in place).
#[tokio::test]
async fn a_terminal_write_with_nothing_to_say_is_a_no_op() {
    let db = test_db().await;
    let uuid = b"empty-terminal-write-00001".to_vec();
    db.insert_event(&uuid, 1, "twitch", &[], "raw", "", "{}")
        .await
        .unwrap();
    db.mark_audit(&uuid, "held").await.unwrap();

    db.write_terminal_outcome(
        &uuid,
        &PipelineOutcome::AuditHeld,
        &PipelineResult::default(),
    )
    .await
    .unwrap();

    let r = row(&db, &uuid).await;
    assert_eq!(r["pipeline_status"], "audit");
    assert_eq!(r["flags"], "held");
    assert!(r["processed_message"].is_null());
}

#[tokio::test]
async fn a_rejected_audit_is_not_a_platform_error() {
    let db = test_db().await;

    // A genuine pipeline failure: failed with a real reason.
    let failed = b"genuine-failure-row-00001".to_vec();
    db.insert_event(&failed, 1, "twitch", &[], "boom", "", "{}")
        .await
        .unwrap();
    db.set_error(&failed, "adapter disconnected").await.unwrap();

    // A moderator rejecting a held message: failed, but tagged as a rejection.
    let rejected = b"rejected-audit-row-000001".to_vec();
    db.insert_event(&rejected, 1, "youtube", &[], "held", "", "{}")
        .await
        .unwrap();
    db.mark_audit(&rejected, "out-of-language").await.unwrap();
    db.release_audit(&rejected, false).await.unwrap();

    let r = row(&db, &rejected).await;
    assert_eq!(r["pipeline_status"], "failed");
    assert_eq!(r["error_message"], crate::database::AUDIT_REJECTED_ERROR);
    assert_eq!(r["flags"], "out-of-language", "the hold reason survives");

    let errors = db
        .fanout_group_counts(&crate::queries::platform_errors_sql(), "platform")
        .await
        .unwrap();
    assert_eq!(errors, vec![("twitch".to_string(), 1)]);

    let rejections = db
        .fanout_group_counts(&crate::queries::audit_rejections_sql(), "platform")
        .await
        .unwrap();
    assert_eq!(rejections, vec![("youtube".to_string(), 1)]);
}

#[tokio::test]
async fn query_timeline_filters_by_prefix() {
    let db = test_db().await;
    for i in 0..5 {
        let u = format!("q-uuid-{:026}", i).into_bytes();
        db.insert_event(
            &u,
            1,
            "test",
            &[],
            &format!("screening-flood-x {}", i),
            "",
            "{}",
        )
        .await
        .unwrap();
    }
    let json = db
        .query_timeline(
            None,
            Some(1),
            Some("test"),
            None,
            None,
            None,
            Some("screening-flood-x"),
            None,
            None,
            500,
            0,
        )
        .await
        .unwrap();
    let v: serde_json::Value = serde_json::from_str(&json).unwrap();
    assert_eq!(v.as_array().unwrap().len(), 5);
}

/// turso 0.1.5's WAL panics ("cannot start a new read tx without ending an
/// existing one") when two read transactions overlap. The engine issues reads
/// from many tasks at once, so `execute_query`/`checkpoint_wal` MUST serialize
/// on the single connection. Before that, concurrent reads panicked the WAL; the
/// leaked read transaction then made EVERY later read panic and the engine went
/// unusable — the TUI's reconnect loop and the "Rejected non-TLS ...
/// DecryptError" log spam were downstream of that. This pins the serialization.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn concurrent_reads_and_writes_do_not_panic_the_wal() {
    let dir = std::env::temp_dir().join(format!("ckt-wal-{}", uuid::Uuid::now_v7()));
    std::fs::create_dir_all(&dir).unwrap();
    let db = DatabaseManager::new(DatabaseConfig {
        local_path: dir.join("timeline.db"),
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

    let seed = uuid::Uuid::now_v7().as_bytes().to_vec();
    db.insert_event(&seed, 1, "twitch", &[], "seed", "", "{}")
        .await
        .unwrap();

    let mut handles = Vec::new();
    for _ in 0..16u32 {
        let db = db.clone();
        let seed = seed.clone();
        handles.push(tokio::spawn(async move {
            for _ in 0..25u32 {
                // The exact operations the engine runs from SEPARATE tasks: the
                // stats read path, a timeline read, a write, and the WAL
                // checkpoint — all on the one shared connection.
                db.execute_query("SELECT COUNT(*) AS n FROM timeline_events")
                    .await
                    .unwrap();
                db.get_event_as_json(&seed).await.unwrap();
                let u = uuid::Uuid::now_v7().as_bytes().to_vec();
                db.insert_event(&u, 1, "twitch", &[], "hi", "", "{}")
                    .await
                    .unwrap();
                db.checkpoint_wal().await;
            }
        }));
    }
    for h in handles {
        h.await.expect("a concurrent DB read panicked the WAL");
    }

    let _ = std::fs::remove_dir_all(&dir);
}

/// A `SELECT` that is stepped once and abandoned leaks turso's single WAL read
/// transaction; the next read then panics with "cannot start a new read tx
/// without ending an existing one" and the connection stays wedged forever.
/// Every partial-read method now drains its `Rows` to `Done`; this hammers them
/// (plus the two checkpoint drains) interleaved with writes on a real file DB
/// and asserts nothing panics across many iterations.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn partial_reads_are_drained_and_do_not_wedge_the_wal() {
    let dir = std::env::temp_dir().join(format!("ckt-drain-{}", uuid::Uuid::now_v7()));
    std::fs::create_dir_all(&dir).unwrap();
    let db = DatabaseManager::new(DatabaseConfig {
        local_path: dir.join("timeline.db"),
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

    let seed = uuid::Uuid::now_v7().as_bytes().to_vec();
    db.insert_event(&seed, 1, "twitch", &[], "seed", "", "{}")
        .await
        .unwrap();
    db.set_audio(&seed, "audio/mpeg", b"AUDIO").await.unwrap();
    db.mark_audit(&seed, "held").await.unwrap();

    for _ in 0..200u32 {
        // The methods that used to step once and leave the read tx open.
        db.is_audited(&seed).await.unwrap();
        db.get_event_as_json(&seed).await.unwrap();
        db.get_audio(&seed).await.unwrap();
        db.get_next_queued().await.unwrap();
        db.get_unsynced_count().await.unwrap();
        db.load_queued_message(&seed).await.unwrap();
        db.get_audit_entry(&seed).await.unwrap();
        // Interleaved write and the WAL checkpoint, both of which must not
        // collide with an open read tx.
        let u = uuid::Uuid::now_v7().as_bytes().to_vec();
        db.insert_event(&u, 1, "twitch", &[], "hi", "", "{}")
            .await
            .unwrap();
        db.checkpoint_wal().await;
    }

    let _ = std::fs::remove_dir_all(&dir);
}

/// A turso panic used to leave the shared connection internally inconsistent,
/// and because a tokio Mutex is not poisoned the same broken connection was
/// reused — so EVERY later read panicked (the 8,920-message cascade). A panic
/// while holding the lock must mark the connection for replacement; the next
/// operation opens a fresh connection and works, with the committed rows intact.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_panicking_operation_reopens_the_connection() {
    let dir = std::env::temp_dir().join(format!("ckt-reopen-{}", uuid::Uuid::now_v7()));
    std::fs::create_dir_all(&dir).unwrap();
    let db = DatabaseManager::new(DatabaseConfig {
        local_path: dir.join("timeline.db"),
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

    let uuid = uuid::Uuid::now_v7().as_bytes().to_vec();
    db.insert_event(&uuid, 1, "twitch", &[], "survives", "!cmd", "{}")
        .await
        .unwrap();

    // Simulate a turso panic mid-query: panic while holding the DB lock.
    let panicking = db.clone();
    let join = tokio::spawn(async move { panicking.force_panic_while_locked().await }).await;
    assert!(join.is_err(), "the spawned operation was expected to panic");

    // The next operation must reopen a fresh connection rather than reuse the
    // poisoned one, and the committed row must still be there.
    let json = db
        .get_event_as_json(&uuid)
        .await
        .unwrap()
        .expect("the row must survive a reopen");
    let v: serde_json::Value = serde_json::from_str(&json).unwrap();
    assert_eq!(v["raw_message"], "survives");
    assert_eq!(v["command"], "!cmd");

    // Writes work again too.
    let u2 = uuid::Uuid::now_v7().as_bytes().to_vec();
    db.insert_event(&u2, 1, "twitch", &[], "after", "", "{}")
        .await
        .unwrap();
    assert!(db.get_event_as_json(&u2).await.unwrap().is_some());

    let _ = std::fs::remove_dir_all(&dir);
}

/// `reopen_local` itself must leave a working connection behind: it is the
/// recovery hook the panic path calls, and it must not drop the DB contents.
#[tokio::test]
async fn reopen_local_produces_a_working_connection() {
    let dir = std::env::temp_dir().join(format!("ckt-reopenlocal-{}", uuid::Uuid::now_v7()));
    std::fs::create_dir_all(&dir).unwrap();
    let db = DatabaseManager::new(DatabaseConfig {
        local_path: dir.join("timeline.db"),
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

    let uuid = uuid::Uuid::now_v7().as_bytes().to_vec();
    db.insert_event(&uuid, 1, "twitch", &[], "kept", "", "{}")
        .await
        .unwrap();

    db.reopen_local().await.unwrap();
    assert!(db.is_initialized().await);
    let json = db
        .get_event_as_json(&uuid)
        .await
        .unwrap()
        .expect("the row must survive a reopen");
    let v: serde_json::Value = serde_json::from_str(&json).unwrap();
    assert_eq!(v["raw_message"], "kept");

    let _ = std::fs::remove_dir_all(&dir);
}

/// `stream_streaks` round-trips: a first upsert inserts, a second replaces the
/// same user's row (no duplicate), and `load_stream_streaks` reads them back.
#[tokio::test]
async fn stream_streaks_upsert_and_load_round_trip() {
    let db = test_db().await;

    db.upsert_stream_streak("alice", "stream-a", 1)
        .await
        .unwrap();
    db.upsert_stream_streak("bob", "stream-a", 3).await.unwrap();
    // Same user again: replaces rather than duplicating.
    db.upsert_stream_streak("alice", "stream-b", 2)
        .await
        .unwrap();

    let mut rows = db.load_stream_streaks().await.unwrap();
    rows.sort();
    assert_eq!(
        rows,
        vec![
            ("alice".to_string(), "stream-b".to_string(), 2),
            ("bob".to_string(), "stream-a".to_string(), 3),
        ]
    );
}

/// The noise predicate `cull_timeline_noise` deletes by, so the test and the
/// method agree on what counts as low-value lifecycle noise.
const NOISE: &str = "event_type = 5 AND command = 'module_lifecycle' AND (flags LIKE '%\"kind\":\"module_log\"%' OR flags LIKE '%\"kind\":\"module_connect\"%' OR flags LIKE '%\"kind\":\"module_disconnect\"%')";

async fn count(db: &DatabaseManager, sql: &str) -> i64 {
    let json = db.execute_query(sql).await.unwrap();
    let v: serde_json::Value = serde_json::from_str(&json).unwrap();
    v[0]["n"].as_i64().unwrap()
}

/// `cull_timeline_noise` keeps only the newest `keep` connect/disconnect/log
/// rows and leaves chat and higher-severity lifecycle rows (module_error) alone.
/// Also proves turso runs the cutoff DELETE and tolerates the best-effort
/// `VACUUM`.
#[tokio::test]
async fn cull_timeline_noise_keeps_newest_and_spares_non_noise() {
    let db = test_db().await;

    for i in 0..5 {
        let kind = match i % 3 {
            0 => "module_log",
            1 => "module_connect",
            _ => "module_disconnect",
        };
        let flags = serde_json::json!({ "source": "engine", "kind": kind }).to_string();
        db.insert_archival_event("engine", "module_lifecycle", &format!("noise {i}"), &flags)
            .await
            .unwrap();
    }
    // A chat row and a high-severity lifecycle row must both survive.
    let chat = uuid::Uuid::now_v7().as_bytes().to_vec();
    db.insert_event(&chat, 1, "twitch", &[], "hello", "", "{}")
        .await
        .unwrap();
    let err_flags = serde_json::json!({ "source": "engine", "kind": "module_error" }).to_string();
    db.insert_archival_event("engine", "module_lifecycle", "boom", &err_flags)
        .await
        .unwrap();

    let deleted = db.cull_timeline_noise(2).await.unwrap();
    assert_eq!(deleted, 3, "5 noise rows with keep=2 leaves 2, deletes 3");

    assert_eq!(
        count(
            &db,
            &format!("SELECT COUNT(*) AS n FROM timeline_events WHERE {NOISE}")
        )
        .await,
        2
    );
    assert_eq!(
        count(&db, "SELECT COUNT(*) AS n FROM timeline_events").await,
        4
    );
    assert_eq!(
        count(
            &db,
            "SELECT COUNT(*) AS n FROM timeline_events WHERE flags LIKE '%\"kind\":\"module_error\"%'"
        )
        .await,
        1
    );
    // The two survivors are the NEWEST noise rows (uuid7 DESC), i.e. 3 and 4.
    let json = db
        .execute_query(&format!(
            "SELECT raw_message FROM timeline_events WHERE {NOISE} ORDER BY uuid7 DESC"
        ))
        .await
        .unwrap();
    let v: serde_json::Value = serde_json::from_str(&json).unwrap();
    let kept: Vec<&str> = v
        .as_array()
        .unwrap()
        .iter()
        .map(|r| r["raw_message"].as_str().unwrap())
        .collect();
    assert_eq!(kept, vec!["noise 4", "noise 3"]);
}

/// `keep == 0` deletes every noise row but still spares chat and higher-severity
/// lifecycle rows.
#[tokio::test]
async fn cull_timeline_noise_with_zero_keep_drops_all_noise() {
    let db = test_db().await;

    for i in 0..4 {
        let flags = serde_json::json!({ "source": "engine", "kind": "module_connect" }).to_string();
        db.insert_archival_event("engine", "module_lifecycle", &format!("noise {i}"), &flags)
            .await
            .unwrap();
    }
    let chat = uuid::Uuid::now_v7().as_bytes().to_vec();
    db.insert_event(&chat, 1, "twitch", &[], "hello", "", "{}")
        .await
        .unwrap();
    let err_flags = serde_json::json!({ "source": "engine", "kind": "module_error" }).to_string();
    db.insert_archival_event("engine", "module_lifecycle", "boom", &err_flags)
        .await
        .unwrap();

    let deleted = db.cull_timeline_noise(0).await.unwrap();
    assert_eq!(deleted, 4);
    assert_eq!(
        count(
            &db,
            &format!("SELECT COUNT(*) AS n FROM timeline_events WHERE {NOISE}")
        )
        .await,
        0
    );
    assert_eq!(
        count(&db, "SELECT COUNT(*) AS n FROM timeline_events").await,
        2
    );
}

/// `insert_score_event` archives a `command='score'` row with a `user_uuid7` and
/// `persisted_at`, and `user_activity_rows` returns it for that user.
#[tokio::test]
async fn score_events_are_archived_and_queried_by_user() {
    let db = test_db().await;
    let user = "user-uuid-1234";
    db.insert_score_event("twitch", user, "message", 25, "scoring")
        .await
        .unwrap();

    let rows = db.user_activity_rows(user, 0, i64::MAX).await.unwrap();
    assert_eq!(rows.len(), 1);
    let (ts, event_type, command, flags) = &rows[0];
    assert_eq!(*event_type, 5);
    assert_eq!(command, "score");
    let f: serde_json::Value = serde_json::from_str(flags).unwrap();
    assert_eq!(f["kind"], "message");
    assert_eq!(f["delta"], 25);
    assert!(*ts > 0, "score events must carry a persisted_at timestamp");

    // A different user sees nothing.
    assert!(db.user_activity_rows("someone-else", 0, i64::MAX).await.unwrap().is_empty());
}

/// `delete_timeline_before` removes only rows matching the predicate older than
/// the cutoff and returns the count. `delete_audit` rows never match the
/// deletable predicates (their command is not `module_lifecycle`), so the audit
/// trail is structurally protected even before the trigger.
#[tokio::test]
async fn delete_timeline_before_scopes_to_cutoff_and_spares_audit_rows() {
    let db = test_db().await;
    let log_flags = serde_json::json!({ "source": "engine", "kind": "module_log" }).to_string();
    db.insert_archival_event("engine", "module_lifecycle", "log line", &log_flags)
        .await
        .unwrap();
    let audit_flags = serde_json::json!({ "kind": "delete_audit", "deleted": 1 }).to_string();
    db.insert_archival_event("engine", "delete_audit", "cleanup", &audit_flags)
        .await
        .unwrap();

    let pred = "event_type = 5 AND command = 'module_lifecycle'";
    let deleted = db.delete_timeline_before(i64::MAX, pred).await.unwrap();
    assert_eq!(deleted, 1, "the lifecycle row is deleted");

    // The delete_audit row survives.
    let audits = db
        .query_timeline(None, None, None, None, None, Some("delete_audit"), None, None, None, 10, 0)
        .await
        .unwrap();
    let v: serde_json::Value = serde_json::from_str(&audits).unwrap();
    assert_eq!(v.as_array().unwrap().len(), 1);
}

/// A file-backed timeline DB (WAL semantics actually apply), plus its temp dir.
async fn file_db(prefix: &str) -> (DatabaseManager, PathBuf) {
    let dir = std::env::temp_dir().join(format!("{}-{}", prefix, uuid::Uuid::now_v7()));
    std::fs::create_dir_all(&dir).unwrap();
    let db = DatabaseManager::new(DatabaseConfig {
        local_path: dir.join("timeline.db"),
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
    db.take_round_trips();
    (db, dir)
}

/// A turso panic on a public read path (now run inside `contained`) must be
/// caught and returned as an error, not unwind the caller. The next read must
/// reopen the poisoned connection and still see the committed row.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_panic_on_a_contained_read_is_caught_and_reopened() {
    let (db, dir) = file_db("ckt-contained").await;
    let uuid = uuid::Uuid::now_v7().as_bytes().to_vec();
    db.insert_event(&uuid, 1, "twitch", &[], "contained", "", "{}")
        .await
        .unwrap();

    let err = db.force_panic_in_contained_read().await;
    assert!(err.is_err(), "containment must return an error, not unwind");

    let json = db
        .get_event_as_json(&uuid)
        .await
        .unwrap()
        .expect("the row must survive the reopen");
    let v: serde_json::Value = serde_json::from_str(&json).unwrap();
    assert_eq!(v["raw_message"], "contained");

    let _ = std::fs::remove_dir_all(&dir);
}

/// A read that errors mid-decode must drain its `Rows` before returning, or it
/// leaks turso's single WAL read transaction and every later read fails. Seed a
/// queued row whose uuid7 is an INTEGER (the strict `get::<Vec<u8>>` in
/// `get_incomplete` cannot decode it), then prove the next reads still work.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_mid_decode_error_does_not_wedge_the_next_read() {
    let (db, dir) = file_db("ckt-decode").await;
    db.exec_raw(
        "INSERT INTO timeline_events (uuid7, raw_message, pipeline_status) \
         VALUES (12345, 'bad', 'queued')",
    )
    .await
    .unwrap();

    assert!(
        db.get_incomplete().await.is_err(),
        "the INTEGER uuid7 row must fail the BLOB decode"
    );

    // If the aborted read had left the read tx open, these would fail/panic.
    let uuid = uuid::Uuid::now_v7().as_bytes().to_vec();
    db.insert_event(&uuid, 1, "twitch", &[], "after", "", "{}")
        .await
        .unwrap();
    assert!(db.get_event_as_json(&uuid).await.unwrap().is_some());
    let timeline = db
        .query_timeline(None, Some(1), Some("twitch"), None, None, None, None, None, None, 10, 0)
        .await
        .unwrap();
    let v: serde_json::Value = serde_json::from_str(&timeline).unwrap();
    assert_eq!(v.as_array().unwrap().len(), 1);

    let _ = std::fs::remove_dir_all(&dir);
}
