//! Engine-owned module state database (`module_states.db`).
//!
//! Modules keep their durable state locally; config sync mirrors it to the
//! engine so the engine remains the source of truth when a module is offline
//! or reconnects with stale state. Three tables:
//!
//! * `module_state` — row-level JSON-object state keyed by
//!   `(module_name, file_key, entry_key)`, so a sync only touches changed keys.
//! * `module_state_files` — opaque/non-object files (raw blob, no compression
//!   dependency) plus file metadata and internal base snapshots.
//! * `module_sync_meta` — last synced sha256/mtime per module + file key.
//!
//! The database lives next to `config.json` (dev-prefixed via
//! [`crate::config::runtime_state_path`]).

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use serde_json::{Value, json};
use tokio::sync::Mutex;

pub type SharedModuleStates = Arc<ModuleStates>;

const CREATE_MODULE_STATE: &str = "
CREATE TABLE IF NOT EXISTS module_state (
    module_name TEXT NOT NULL,
    file_key TEXT NOT NULL,
    entry_key TEXT NOT NULL,
    value_json TEXT NOT NULL,
    mtime_ms INTEGER NOT NULL DEFAULT 0,
    updated_at_ms INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (module_name, file_key, entry_key)
)";

const CREATE_MODULE_STATE_FILES: &str = "
CREATE TABLE IF NOT EXISTS module_state_files (
    module_name TEXT NOT NULL,
    file_key TEXT NOT NULL,
    path TEXT NOT NULL DEFAULT '',
    mtime_ms INTEGER NOT NULL DEFAULT 0,
    sha256 TEXT NOT NULL DEFAULT '',
    content_blob BLOB,
    updated_at_ms INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (module_name, file_key)
)";

const CREATE_MODULE_SYNC_META: &str = "
CREATE TABLE IF NOT EXISTS module_sync_meta (
    module_name TEXT NOT NULL,
    file_key TEXT NOT NULL,
    sha256 TEXT NOT NULL DEFAULT '',
    mtime_ms INTEGER NOT NULL DEFAULT 0,
    updated_at_ms INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (module_name, file_key)
)";

/// Internal file_key prefix for base snapshots used for 3-way merges. Hidden
/// from `module_state_get` listings.
pub const BASE_SNAPSHOT_PREFIX: &str = "@base:";

pub fn now_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as i64
}

/// `module_states.db` path in the engine config directory (dev-prefixed).
pub fn module_states_path(config_dir: &Path) -> PathBuf {
    crate::config::runtime_state_path(config_dir, "module_states.db")
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SyncMeta {
    pub sha256: String,
    pub mtime_ms: u64,
}

#[allow(dead_code)]
#[derive(Debug, Clone)]
pub struct StoredFile {
    pub module_name: String,
    pub file_key: String,
    pub path: String,
    pub mtime_ms: u64,
    pub sha256: String,
    pub content: Vec<u8>,
    pub updated_at_ms: i64,
}

pub struct ModuleStates {
    conn: Mutex<turso::Connection>,
    #[allow(dead_code)]
    path: PathBuf,
}

fn text_col(row: &turso::Row, idx: usize) -> String {
    match row.get_value(idx) {
        Ok(turso::Value::Text(s)) => s,
        Ok(turso::Value::Blob(b)) => String::from_utf8_lossy(&b).to_string(),
        _ => String::new(),
    }
}

fn int_col(row: &turso::Row, idx: usize) -> i64 {
    match row.get_value(idx) {
        Ok(turso::Value::Integer(i)) => i,
        Ok(turso::Value::Real(r)) => r as i64,
        Ok(turso::Value::Text(s)) => s.parse().unwrap_or(0),
        _ => 0,
    }
}

fn blob_col(row: &turso::Row, idx: usize) -> Vec<u8> {
    match row.get_value(idx) {
        Ok(turso::Value::Blob(b)) => b,
        Ok(turso::Value::Text(s)) => s.into_bytes(),
        _ => Vec::new(),
    }
}

impl ModuleStates {
    pub async fn open(path: &Path) -> Result<Self, String> {
        if let Some(parent) = path.parent() {
            let _ = std::fs::create_dir_all(parent);
        }
        let db = turso::Builder::new_local(path.to_string_lossy().as_ref())
            .build()
            .await
            .map_err(|e| e.to_string())?;
        let conn = db.connect().map_err(|e| e.to_string())?;
        for sql in [
            CREATE_MODULE_STATE,
            CREATE_MODULE_STATE_FILES,
            CREATE_MODULE_SYNC_META,
        ] {
            conn.execute(sql, ())
                .await
                .map_err(|e| format!("module_states schema: {e}"))?;
        }
        Ok(Self {
            conn: Mutex::new(conn),
            path: path.to_path_buf(),
        })
    }

    #[allow(dead_code)]
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Read all row-level entries for one `(module_name, file_key)` as a JSON
    /// object map. Values that no longer parse are skipped defensively.
    pub async fn get_state_rows(
        &self,
        module_name: &str,
        file_key: &str,
    ) -> Result<BTreeMap<String, Value>, String> {
        let conn = self.conn.lock().await;
        let mut stmt = conn
            .prepare(
                "SELECT entry_key, value_json FROM module_state WHERE module_name = ? AND file_key = ?",
            )
            .await
            .map_err(|e| e.to_string())?;
        let mut rows = stmt
            .query(turso::params![module_name, file_key])
            .await
            .map_err(|e| e.to_string())?;
        let mut out = BTreeMap::new();
        while let Some(row) = rows.next().await.map_err(|e| e.to_string())? {
            let key = text_col(&row, 0);
            let raw = text_col(&row, 1);
            if key.is_empty() {
                continue;
            }
            let value = serde_json::from_str::<Value>(&raw).unwrap_or(Value::Null);
            out.insert(key, value);
        }
        Ok(out)
    }

    /// Row-level diff write: only upsert entries whose value changed and delete
    /// entries absent from `desired`. Returns whether anything was written.
    pub async fn apply_state_rows(
        &self,
        module_name: &str,
        file_key: &str,
        desired: &BTreeMap<String, Value>,
        mtime_ms: u64,
        updated_at_ms: i64,
    ) -> Result<bool, String> {
        let existing = self.get_state_rows(module_name, file_key).await?;
        let mut upserts: Vec<(String, Value)> = Vec::new();
        for (key, value) in desired {
            if existing.get(key) != Some(value) {
                upserts.push((key.clone(), value.clone()));
            }
        }
        let deletes: Vec<String> = existing
            .keys()
            .filter(|k| !desired.contains_key(*k))
            .cloned()
            .collect();
        if upserts.is_empty() && deletes.is_empty() {
            return Ok(false);
        }
        let conn = self.conn.lock().await;
        for (key, value) in &upserts {
            let value_json = serde_json::to_string(value).unwrap_or_else(|_| "null".to_string());
            conn.execute(
                "DELETE FROM module_state WHERE module_name = ? AND file_key = ? AND entry_key = ?",
                turso::params![module_name, file_key, key.as_str()],
            )
            .await
            .map_err(|e| e.to_string())?;
            conn.execute(
                "INSERT INTO module_state \
                 (module_name, file_key, entry_key, value_json, mtime_ms, updated_at_ms) \
                 VALUES (?, ?, ?, ?, ?, ?)",
                turso::params![
                    module_name,
                    file_key,
                    key.as_str(),
                    value_json,
                    mtime_ms as i64,
                    updated_at_ms
                ],
            )
            .await
            .map_err(|e| e.to_string())?;
        }
        for key in &deletes {
            conn.execute(
                "DELETE FROM module_state WHERE module_name = ? AND file_key = ? AND entry_key = ?",
                turso::params![module_name, file_key, key.as_str()],
            )
            .await
            .map_err(|e| e.to_string())?;
        }
        Ok(true)
    }

    /// Apply an explicit row-level diff (used by conflict resolution).
    #[allow(dead_code)]
    pub async fn apply_state_diff(
        &self,
        module_name: &str,
        file_key: &str,
        upserts: &BTreeMap<String, Value>,
        deletes: &[String],
        mtime_ms: u64,
        updated_at_ms: i64,
    ) -> Result<bool, String> {
        if upserts.is_empty() && deletes.is_empty() {
            return Ok(false);
        }
        let conn = self.conn.lock().await;
        for (key, value) in upserts {
            let value_json = serde_json::to_string(value).unwrap_or_else(|_| "null".to_string());
            conn.execute(
                "DELETE FROM module_state WHERE module_name = ? AND file_key = ? AND entry_key = ?",
                turso::params![module_name, file_key, key.as_str()],
            )
            .await
            .map_err(|e| e.to_string())?;
            conn.execute(
                "INSERT INTO module_state \
                 (module_name, file_key, entry_key, value_json, mtime_ms, updated_at_ms) \
                 VALUES (?, ?, ?, ?, ?, ?)",
                turso::params![
                    module_name,
                    file_key,
                    key.as_str(),
                    value_json,
                    mtime_ms as i64,
                    updated_at_ms
                ],
            )
            .await
            .map_err(|e| e.to_string())?;
        }
        for key in deletes {
            conn.execute(
                "DELETE FROM module_state WHERE module_name = ? AND file_key = ? AND entry_key = ?",
                turso::params![module_name, file_key, key.as_str()],
            )
            .await
            .map_err(|e| e.to_string())?;
        }
        Ok(true)
    }

    /// Upsert opaque file content (or internal base snapshot). Skips the write
    /// when sha256 + mtime are unchanged.
    #[allow(clippy::too_many_arguments)]
    pub async fn put_file(
        &self,
        module_name: &str,
        file_key: &str,
        path: &str,
        mtime_ms: u64,
        sha256: &str,
        content: &[u8],
        updated_at_ms: i64,
    ) -> Result<bool, String> {
        if let Some(existing) = self.get_file(module_name, file_key).await?
            && existing.sha256 == sha256
            && existing.mtime_ms == mtime_ms
        {
            return Ok(false);
        }
        let conn = self.conn.lock().await;
        conn.execute(
            "DELETE FROM module_state_files WHERE module_name = ? AND file_key = ?",
            turso::params![module_name, file_key],
        )
        .await
        .map_err(|e| e.to_string())?;
        conn.execute(
            "INSERT INTO module_state_files \
             (module_name, file_key, path, mtime_ms, sha256, content_blob, updated_at_ms) \
             VALUES (?, ?, ?, ?, ?, ?, ?)",
            turso::params![
                module_name,
                file_key,
                path,
                mtime_ms as i64,
                sha256,
                content.to_vec(),
                updated_at_ms
            ],
        )
        .await
        .map_err(|e| e.to_string())?;
        Ok(true)
    }

    pub async fn get_file(
        &self,
        module_name: &str,
        file_key: &str,
    ) -> Result<Option<StoredFile>, String> {
        let conn = self.conn.lock().await;
        let mut stmt = conn
            .prepare(
                "SELECT path, mtime_ms, sha256, content_blob, updated_at_ms \
                 FROM module_state_files WHERE module_name = ? AND file_key = ?",
            )
            .await
            .map_err(|e| e.to_string())?;
        let mut rows = stmt
            .query(turso::params![module_name, file_key])
            .await
            .map_err(|e| e.to_string())?;
        if let Some(row) = rows.next().await.map_err(|e| e.to_string())? {
            Ok(Some(StoredFile {
                module_name: module_name.to_string(),
                file_key: file_key.to_string(),
                path: text_col(&row, 0),
                mtime_ms: int_col(&row, 1).max(0) as u64,
                sha256: text_col(&row, 2),
                content: blob_col(&row, 3),
                updated_at_ms: int_col(&row, 4),
            }))
        } else {
            Ok(None)
        }
    }

    pub async fn get_sync_meta(
        &self,
        module_name: &str,
        file_key: &str,
    ) -> Result<Option<SyncMeta>, String> {
        let conn = self.conn.lock().await;
        let mut stmt = conn
            .prepare(
                "SELECT sha256, mtime_ms FROM module_sync_meta \
                 WHERE module_name = ? AND file_key = ?",
            )
            .await
            .map_err(|e| e.to_string())?;
        let mut rows = stmt
            .query(turso::params![module_name, file_key])
            .await
            .map_err(|e| e.to_string())?;
        if let Some(row) = rows.next().await.map_err(|e| e.to_string())? {
            Ok(Some(SyncMeta {
                sha256: text_col(&row, 0),
                mtime_ms: int_col(&row, 1).max(0) as u64,
            }))
        } else {
            Ok(None)
        }
    }

    /// Store last-synced metadata, skipping the write when sha256 + mtime are
    /// already identical.
    pub async fn set_sync_meta(
        &self,
        module_name: &str,
        file_key: &str,
        sha256: &str,
        mtime_ms: u64,
        updated_at_ms: i64,
    ) -> Result<bool, String> {
        if let Some(existing) = self.get_sync_meta(module_name, file_key).await?
            && existing.sha256 == sha256
            && existing.mtime_ms == mtime_ms
        {
            return Ok(false);
        }
        let conn = self.conn.lock().await;
        conn.execute(
            "DELETE FROM module_sync_meta WHERE module_name = ? AND file_key = ?",
            turso::params![module_name, file_key],
        )
        .await
        .map_err(|e| e.to_string())?;
        conn.execute(
            "INSERT INTO module_sync_meta \
             (module_name, file_key, sha256, mtime_ms, updated_at_ms) VALUES (?, ?, ?, ?, ?)",
            turso::params![
                module_name,
                file_key,
                sha256,
                mtime_ms as i64,
                updated_at_ms
            ],
        )
        .await
        .map_err(|e| e.to_string())?;
        Ok(true)
    }

    /// Snapshot one module's stored state for `state_get` / offline viewing.
    /// Object rows are grouped into `entries`; opaque files expose their raw
    /// content. Internal `@base:` snapshots are hidden.
    pub async fn state_view(
        &self,
        module_name: &str,
        file_key_filter: Option<&str>,
    ) -> Result<Value, String> {
        let mut files: BTreeMap<String, Value> = BTreeMap::new();
        {
            let conn = self.conn.lock().await;
            let mut stmt = conn
                .prepare(
                    "SELECT file_key, entry_key, value_json, mtime_ms, updated_at_ms \
                     FROM module_state WHERE module_name = ?",
                )
                .await
                .map_err(|e| e.to_string())?;
            let mut rows = stmt
                .query(turso::params![module_name])
                .await
                .map_err(|e| e.to_string())?;
            while let Some(row) = rows.next().await.map_err(|e| e.to_string())? {
                let key = text_col(&row, 0);
                if let Some(f) = file_key_filter
                    && key != f
                {
                    continue;
                }
                let entry = text_col(&row, 1);
                let raw = text_col(&row, 2);
                let value = serde_json::from_str::<Value>(&raw).unwrap_or(Value::Null);
                let mtime = int_col(&row, 3).max(0);
                let updated = int_col(&row, 4);
                let entry_obj = files.entry(key.clone()).or_insert_with(|| {
                    json!({
                        "file_key": key,
                        "kind": "object",
                        "entries": {},
                        "mtime_ms": mtime,
                        "updated_at_ms": updated,
                    })
                });
                if let Some(entries) = entry_obj
                    .get_mut("entries")
                    .and_then(|v| v.as_object_mut())
                {
                    entries.insert(entry, value);
                }
                entry_obj["mtime_ms"] = json!(mtime);
                entry_obj["updated_at_ms"] = json!(updated);
            }
        }
        {
            let conn = self.conn.lock().await;
            let mut stmt = conn
                .prepare(
                    "SELECT file_key, path, mtime_ms, sha256, content_blob, updated_at_ms \
                     FROM module_state_files WHERE module_name = ?",
                )
                .await
                .map_err(|e| e.to_string())?;
            let mut rows = stmt
                .query(turso::params![module_name])
                .await
                .map_err(|e| e.to_string())?;
            while let Some(row) = rows.next().await.map_err(|e| e.to_string())? {
                let key = text_col(&row, 0);
                if key.starts_with(BASE_SNAPSHOT_PREFIX) {
                    continue;
                }
                if let Some(f) = file_key_filter
                    && key != f
                {
                    continue;
                }
                let path = text_col(&row, 1);
                let mtime = int_col(&row, 2).max(0);
                let sha = text_col(&row, 3);
                let content = blob_col(&row, 4);
                let updated = int_col(&row, 5);
                let content_json = String::from_utf8_lossy(&content).to_string();
                let entry_obj = files.entry(key.clone()).or_insert_with(|| {
                    json!({
                        "file_key": key,
                        "kind": "file",
                        "path": path,
                        "mtime_ms": mtime,
                        "sha256": sha,
                        "content_json": content_json,
                        "updated_at_ms": updated,
                    })
                });
                // Metadata-only row for an object file: keep kind=object but
                // attach path/sha/mtime.
                entry_obj["path"] = json!(path);
                entry_obj["sha256"] = json!(sha);
                entry_obj["mtime_ms"] = json!(mtime);
                if entry_obj.get("kind").and_then(|v| v.as_str()) == Some("file") {
                    entry_obj["content_json"] = json!(content_json);
                }
                entry_obj["updated_at_ms"] = json!(updated);
            }
        }
        let values: Vec<Value> = files.into_values().collect();
        Ok(json!({
            "module_name": module_name,
            "files": values,
        }))
    }

    /// All stored keys for a module's object rows, used by sync base snapshots.
    #[allow(dead_code)]
    pub async fn row_keys(&self, module_name: &str, file_key: &str) -> Result<BTreeSet<String>, String> {
        Ok(self
            .get_state_rows(module_name, file_key)
            .await?
            .into_keys()
            .collect())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn persistence_and_restart() {
        let dir = std::env::temp_dir().join(format!("ckt-ms-{}", uuid::Uuid::now_v7()));
        let path = dir.join("module_states.db");
        {
            let db = ModuleStates::open(&path).await.unwrap();
            let mut desired = BTreeMap::new();
            desired.insert("u1".to_string(), json!({"score": 1}));
            desired.insert("u2".to_string(), json!({"score": 2}));
            assert!(db
                .apply_state_rows("fish", "state", &desired, 100, 1000)
                .await
                .unwrap());
            // Unchanged write is skipped.
            assert!(!db
                .apply_state_rows("fish", "state", &desired, 100, 2000)
                .await
                .unwrap());
            let mut next = desired.clone();
            next.insert("u2".to_string(), json!({"score": 3}));
            next.remove("u1");
            assert!(db
                .apply_state_rows("fish", "state", &next, 200, 3000)
                .await
                .unwrap());
            db.put_file("fish", "blob", "blob.json", 5, "abc", b"[]", 10)
                .await
                .unwrap();
            assert!(!db
                .put_file("fish", "blob", "blob.json", 5, "abc", b"[]", 11)
                .await
                .unwrap());
            assert!(db
                .set_sync_meta("fish", "settings", "h1", 10, 100)
                .await
                .unwrap());
            assert!(!db
                .set_sync_meta("fish", "settings", "h1", 10, 101)
                .await
                .unwrap());
            assert!(db
                .set_sync_meta("fish", "settings", "h2", 11, 102)
                .await
                .unwrap());
        }
        let db = ModuleStates::open(&path).await.unwrap();
        let rows = db.get_state_rows("fish", "state").await.unwrap();
        assert_eq!(rows.len(), 1);
        assert_eq!(rows.get("u2"), Some(&json!({"score": 3})));
        let file = db.get_file("fish", "blob").await.unwrap().unwrap();
        assert_eq!(file.content, b"[]");
        assert_eq!(file.mtime_ms, 5);
        let meta = db.get_sync_meta("fish", "settings").await.unwrap().unwrap();
        assert_eq!(meta.sha256, "h2");
        let view = db.state_view("fish", None).await.unwrap();
        let files = view["files"].as_array().unwrap();
        assert_eq!(files.len(), 2);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
