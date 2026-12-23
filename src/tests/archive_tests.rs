//! Scratch → archive rotation. These tests pin the data-safety contract of the
//! rotation model: terminal rows move to the merged archive, in-flight/held rows
//! survive in the fresh scratch, and the archive is mirrored to the backup path.

use crate::database::{DatabaseConfig, DatabaseManager};
use std::path::PathBuf;

fn temp_dir() -> PathBuf {
    let dir = std::env::temp_dir().join(format!("cockatiel-archive-{}", uuid::Uuid::now_v7()));
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn cleanup(dir: &PathBuf) {
    let _ = std::fs::remove_dir_all(dir);
}

fn file_config(local: PathBuf, archive: PathBuf, backup: Option<PathBuf>) -> DatabaseConfig {
    DatabaseConfig {
        local_path: local,
        remote_url: backup.map(|p| p.to_string_lossy().into_owned()),
        sync_interval_secs: 15,
        local_target_mb: 50,
        local_max_mb: 10,
        archive_path: Some(archive),
        archive_interval_hours: 24,
        log_min_severity: 0.3,
        integrity_check_on_open: false,
        integrity_check_on_backup: false,
        integrity_check_min_mb: 0,
    }
}

/// Insert a terminal ('complete') row via the score-event path (which stamps
/// `persisted_at` and `pipeline_status='complete'`), and a 'queued' in-flight row.
async fn seed(db: &DatabaseManager) {
    // Two terminal rows.
    db.insert_score_event("twitch", "user-a", "chat", 10, "test").await.unwrap();
    db.insert_score_event("youtube", "user-b", "chat", 20, "test").await.unwrap();
    // One in-flight row.
    let uuid7 = uuid::Uuid::now_v7().as_bytes().to_vec();
    db.insert_event(&uuid7, 1, "twitch", &[], "hello", "", "{}").await.unwrap();
    db.checkpoint_wal().await;
}

#[tokio::test]
async fn first_boot_adopts_existing_scratch_as_archive() {
    let dir = temp_dir();
    let local = dir.join("cockatiel_data.db");
    let archive = dir.join("archive.db");

    // First, create a scratch with history but NO archive configured.
    let no_archive = DatabaseConfig {
        archive_path: None,
        ..file_config(local.clone(), archive.clone(), None)
    };
    let db = DatabaseManager::new(no_archive);
    db.initialize().await.unwrap();
    db.insert_score_event("twitch", "user-a", "chat", 5, "t").await.unwrap();
    db.checkpoint_wal().await;
    drop(db);

    // Now boot WITH an archive configured: the existing scratch should be
    // adopted as the archive and the scratch should start fresh.
    let db = DatabaseManager::new(file_config(local.clone(), archive.clone(), None));
    db.initialize().await.unwrap();

    assert!(archive.is_file(), "existing scratch must be adopted as the archive");
    let scratch_count = db
        .fanout_sum("SELECT COUNT(*) AS n FROM timeline_events")
        .await
        .unwrap();
    // The archived history is still counted (fan-out sees both partitions).
    assert_eq!(scratch_count, 1);
    cleanup(&dir);
}

#[tokio::test]
async fn rotation_archives_terminal_and_preserves_inflight() {
    let dir = temp_dir();
    let local = dir.join("cockatiel_data.db");
    let archive = dir.join("archive.db");
    let backup = dir.join("backup.db");

    let db = DatabaseManager::new(file_config(local.clone(), archive.clone(), Some(backup.clone())));
    db.initialize().await.unwrap();
    seed(&db).await;

    let archived = db.rotate_to_archive().await.unwrap();
    assert_eq!(archived, 2, "the two terminal rows should be archived");

    // The scratch now holds only the in-flight row.
    let scratch_remaining = db
        .execute_query("SELECT COUNT(*) AS n FROM timeline_events")
        .await
        .unwrap();
    let v: serde_json::Value = serde_json::from_str(&scratch_remaining).unwrap();
    assert_eq!(v[0]["n"], 1, "only the in-flight row survives in the scratch");

    // The archive holds the two terminal rows.
    let archive_count = db
        .execute_query_archive("SELECT COUNT(*) AS n FROM timeline_events")
        .await
        .unwrap();
    let v: serde_json::Value = serde_json::from_str(&archive_count).unwrap();
    assert_eq!(v[0]["n"], 2);

    // The archive was mirrored to the backup path.
    assert!(backup.is_file(), "rotation must mirror the archive to the backup");
    cleanup(&dir);
}

#[tokio::test]
async fn fanout_sum_counts_across_scratch_and_archive() {
    let dir = temp_dir();
    let local = dir.join("cockatiel_data.db");
    let archive = dir.join("archive.db");

    let db = DatabaseManager::new(file_config(local.clone(), archive.clone(), None));
    db.initialize().await.unwrap();
    seed(&db).await;
    db.rotate_to_archive().await.unwrap();

    // total messages = 2 archived + 1 in-flight = 3 across both partitions.
    let total = db
        .fanout_sum("SELECT COUNT(*) AS n FROM timeline_events WHERE pipeline_status != 'audit'")
        .await
        .unwrap();
    assert_eq!(total, 3);
    cleanup(&dir);
}

#[test]
fn should_rotate_respects_size_threshold() {
    let dir = temp_dir();
    let local = dir.join("cockatiel_data.db");
    let archive = dir.join("archive.db");
    let cfg = file_config(local, archive, None);
    let db = DatabaseManager::new(cfg);
    // cap = 10 MB, 80% = 8 MB. db_size_bytes() reads the file (absent → 0), so
    // with no file and no elapsed time, no rotation is due.
    assert!(!db.should_rotate(None));
    assert!(!db.should_rotate(Some(std::time::Instant::now())));
    cleanup(&dir);
}
