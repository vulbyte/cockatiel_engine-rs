//! Control-surface config file access for the web UI.
//!
//! The TUI edits config by touching the host filesystem directly. The browser
//! cannot, so the engine (which already owns these paths) exposes a small,
//! control-surface-gated read/write surface:
//!
//! - `config_targets` lists the editable targets (the engine itself and every
//!   discovered module): each has a `config.json` and a `.env`.
//! - `config_read` returns the raw `config.json` text, or the `.env` KEYS only
//!   (values are secrets and are never sent to the browser).
//! - `config_write` validates then atomically writes the JSON text, or merges
//!   `.env` set/remove operations so untouched secrets are preserved.

use std::path::PathBuf;

use serde_json::json;

use crate::config::{self, ConfigState};
use crate::module_manager::ModuleRegistry;

fn engine_json(state: &ConfigState) -> PathBuf {
    state.path.clone()
}

fn engine_env(state: &ConfigState) -> PathBuf {
    let dir = state
        .path
        .parent()
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("."));
    config::env_path(&dir)
}

/// Locate the user-db component's directory. The engine has no single runtime
/// path helper for it, so probe the known layouts: the legacy monorepo checkout
/// next to the engine config, an installed `<root>/user-db` sibling, and the
/// data dir fallback. The first existing candidate wins; when none exist yet
/// the first candidate is used so a write can create it.
fn user_db_dir(state: &ConfigState) -> PathBuf {
    let base = state
        .path
        .parent()
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("."));
    let sibling_modules = base
        .parent()
        .map(|parent| parent.join("modules").join("cockatiel_user_database-rs"))
        .unwrap_or_else(|| base.join("..").join("modules").join("cockatiel_user_database-rs"));
    let sibling_user_db = base
        .parent()
        .map(|parent| parent.join("user-db"))
        .unwrap_or_else(|| base.join("..").join("user-db"));
    let candidates = [
        base.join("modules").join("cockatiel_user_database-rs"),
        sibling_modules,
        base.join("cockatiel_engine-rs")
            .join("modules")
            .join("cockatiel_user_database-rs"),
        base.join("user-db"),
        sibling_user_db,
        crate::module_paths::data_root().join("user-db"),
    ];
    candidates
        .iter()
        .find(|dir| dir.join("config.json").exists() || dir.is_dir())
        .cloned()
        .unwrap_or_else(|| candidates[0].clone())
}

/// The shared TUI config directory: the same data root the TUI uses.
fn tui_dir() -> PathBuf {
    crate::module_paths::data_root()
}

fn resolve(
    state: &ConfigState,
    discovered: &ModuleRegistry,
    target: &str,
) -> Option<(PathBuf, PathBuf)> {
    if target == "engine" {
        return Some((engine_json(state), engine_env(state)));
    }
    if target == "user-db" {
        let dir = user_db_dir(state);
        return Some((dir.join("config.json"), dir.join(".env")));
    }
    if target == "tui" {
        let dir = tui_dir();
        return Some((dir.join("config.json"), dir.join(".env")));
    }
    let name = target.strip_prefix("module:")?;
    if discovered.get(name).is_none() {
        return None;
    }
    Some((
        crate::module_paths::module_config_path(name),
        crate::module_paths::module_env_path(name),
    ))
}

/// The editable config targets: the engine first, every discovered module, then
/// the user-db component and the shared TUI config (both in the shared data
/// root). The engine owns these paths; the browser never sees the filesystem.
pub fn targets(_state: &ConfigState, discovered: &ModuleRegistry) -> serde_json::Value {
    let mut out = vec![json!({
        "id": "engine",
        "label": "engine",
        "kind": "engine",
    })];
    let mut names: Vec<&String> = discovered.iter().map(|(n, _)| n).collect();
    names.sort();
    for name in names {
        out.push(json!({
            "id": format!("module:{name}"),
            "label": name,
            "kind": "module",
        }));
    }
    out.push(json!({
        "id": "user-db",
        "label": "user-db",
        "kind": "user-db",
    }));
    out.push(json!({
        "id": "tui",
        "label": "tui",
        "kind": "tui",
    }));
    serde_json::Value::Array(out)
}

/// Read one source of a target. `source` is `"json"` or `"env"`.
pub fn read(
    state: &ConfigState,
    discovered: &ModuleRegistry,
    target: &str,
    source: &str,
) -> Result<serde_json::Value, String> {
    let (json_path, env_path) = resolve(state, discovered, target)
        .ok_or_else(|| format!("unknown config target: {target}"))?;
    match source {
        "json" => {
            let text = std::fs::read_to_string(&json_path).unwrap_or_default();
            Ok(json!({ "target": target, "source": "json", "text": text }))
        }
        "env" => {
            // Never send values: `.env` holds secrets. Only the key names are
            // returned so the editor can add/replace/remove without leaking.
            let mut keys: Vec<String> = std::fs::read_to_string(&env_path)
                .unwrap_or_default()
                .lines()
                .filter_map(|line| {
                    let line = line.trim();
                    if line.is_empty() || line.starts_with('#') {
                        return None;
                    }
                    line.split_once('=').map(|(k, _)| k.trim().to_string())
                })
                .filter(|k| !k.is_empty())
                .collect();
            keys.sort();
            keys.dedup();
            Ok(json!({ "target": target, "source": "env", "keys": keys }))
        }
        _ => Err(format!("unknown config source: {source}")),
    }
}

fn valid_env_key(key: &str) -> bool {
    let mut chars = key.chars();
    match chars.next() {
        Some(c) if c.is_ascii_alphabetic() || c == '_' => {}
        _ => return false,
    }
    chars.all(|c| c.is_ascii_alphanumeric() || c == '_')
}

/// Write one source. For `json` the payload carries `text` (validated then
/// written). For `env` the payload carries `set` (key -> value, replacing or
/// adding) and `remove` (keys to delete); every other existing entry is kept.
pub fn write(
    state: &ConfigState,
    discovered: &ModuleRegistry,
    target: &str,
    source: &str,
    payload: &serde_json::Value,
) -> Result<(), String> {
    let (json_path, env_path) = resolve(state, discovered, target)
        .ok_or_else(|| format!("unknown config target: {target}"))?;
    match source {
        "json" => {
            let text = payload
                .get("text")
                .and_then(|v| v.as_str())
                .ok_or("config_write json requires `text`")?;
            serde_json::from_str::<serde_json::Value>(text)
                .map_err(|e| format!("invalid JSON: {e}"))?;
            if let Some(parent) = json_path.parent() {
                std::fs::create_dir_all(parent).map_err(|e| e.to_string())?;
            }
            config::write_atomic(&json_path, text).map_err(|e| e.to_string())
        }
        "env" => {
            let mut entries: Vec<(String, String)> = std::fs::read_to_string(&env_path)
                .unwrap_or_default()
                .lines()
                .filter_map(|line| {
                    let line = line.trim();
                    if line.is_empty() || line.starts_with('#') {
                        return None;
                    }
                    line.split_once('=')
                        .map(|(k, v)| (k.trim().to_string(), v.trim().to_string()))
                        .filter(|(k, _)| !k.is_empty())
                })
                .collect();

            if let Some(set) = payload.get("set").and_then(|v| v.as_object()) {
                for (key, value) in set {
                    let key = key.trim();
                    if !valid_env_key(key) {
                        return Err(format!("invalid env key: {key}"));
                    }
                    let value = value.as_str().unwrap_or_default().to_string();
                    if value.contains('\n') || value.contains('\r') {
                        return Err(format!("env value for {key} may not contain newlines"));
                    }
                    if let Some(slot) = entries.iter_mut().find(|(k, _)| k == key) {
                        slot.1 = value;
                    } else {
                        entries.push((key.to_string(), value));
                    }
                }
            }
            if let Some(remove) = payload.get("remove").and_then(|v| v.as_array()) {
                let remove: Vec<String> = remove
                    .iter()
                    .filter_map(|v| v.as_str().map(str::to_string))
                    .collect();
                entries.retain(|(k, _)| !remove.iter().any(|r| r == k));
            }

            let mut text = String::new();
            for (k, v) in entries {
                text.push_str(&k);
                text.push('=');
                text.push_str(&v);
                text.push('\n');
            }
            if let Some(parent) = env_path.parent() {
                std::fs::create_dir_all(parent).map_err(|e| e.to_string())?;
            }
            config::write_atomic(&env_path, &text).map_err(|e| e.to_string())?;
            config::chmod_owner_only(&env_path).map_err(|e| e.to_string())
        }
        _ => Err(format!("unknown config source: {source}")),
    }
}

/// Empty a module's `.env` values and `config.json` leaf values while keeping
/// keys/structure (the TUI's clear-config action, moved onto the control
/// surface). Reads the data-dir copy, falling back to the install directory
/// like the TUI, and always writes the data dir so installs stay replaceable.
pub fn clear_module_config(discovered: &ModuleRegistry, name: &str) -> Result<(), String> {
    let module = discovered
        .get(name)
        .ok_or_else(|| format!("unknown module: {name}"))?;
    let data_dir = crate::module_paths::module_data_dir(name);
    let data_env = data_dir.join(".env");
    let data_json = data_dir.join("config.json");
    let env_read = if data_env.exists() {
        data_env.clone()
    } else {
        module.directory.join(".env")
    };
    let json_read = if data_json.exists() {
        data_json.clone()
    } else {
        module.directory.join("config.json")
    };
    clear_config_files(&env_read, &data_env, &json_read, &data_json).map_err(|e| e.to_string())
}

fn clear_config_files(
    env_read: &std::path::Path,
    env_write: &std::path::Path,
    json_read: &std::path::Path,
    json_write: &std::path::Path,
) -> std::io::Result<()> {
    if let Ok(content) = std::fs::read_to_string(env_read) {
        if let Some(parent) = env_write.parent() {
            std::fs::create_dir_all(parent)?;
        }
        let mut out = String::new();
        for line in content.lines() {
            let trimmed = line.trim();
            if trimmed.is_empty() || trimmed.starts_with('#') {
                out.push_str(line);
                out.push('\n');
            } else if let Some((k, _)) = trimmed.split_once('=') {
                out.push_str(&format!("{}={}\n", k.trim(), ""));
            } else {
                out.push_str(&format!("{}={}\n", trimmed, ""));
            }
        }
        config::write_atomic(&env_write.to_path_buf(), &out)?;
        config::chmod_owner_only(env_write)?;
    }
    if let Ok(content) = std::fs::read_to_string(json_read) {
        let mut root: serde_json::Value =
            serde_json::from_str(&content).map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;
        clear_json_values(&mut root);
        let pretty = serde_json::to_string_pretty(&root)
            .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;
        if let Some(parent) = json_write.parent() {
            std::fs::create_dir_all(parent)?;
        }
        config::write_atomic(&json_write.to_path_buf(), &pretty)?;
        config::chmod_owner_only(json_write)?;
    }
    Ok(())
}

fn clear_json_values(v: &mut serde_json::Value) {
    match v {
        serde_json::Value::Object(map) => {
            for (_k, val) in map.iter_mut() {
                clear_json_values(val);
            }
        }
        serde_json::Value::Array(arr) => arr.clear(),
        other => *other = serde_json::Value::String(String::new()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::Config;
    fn state(dir: &std::path::Path) -> ConfigState {
        let path = dir.join("config.json");
        let content = r#"{"timeline_database_location":"./x.db","timeline_database_backup_location":"./y.db","port":9734}"#;
        std::fs::write(&path, content).unwrap();
        let cfg: Config = serde_json::from_str(content).unwrap();
        ConfigState { path, last_size: 0, last_modified: None, config: cfg, pin: 0, jwt_secret: String::new() }
    }

    fn tmp() -> std::path::PathBuf {
        let d = std::env::temp_dir().join(format!("ckt-cfgio-{}", uuid::Uuid::now_v7()));
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    #[test]
    fn json_write_validates_and_writes() {
        let dir = tmp();
        let st = state(&dir);
        let reg = ModuleRegistry::new();
        let bad = json!({ "target": "engine", "source": "json", "text": "{ not json" });
        assert!(write(&st, &reg, "engine", "json", &bad).is_err());
        let good = json!({ "target": "engine", "source": "json", "text": "{\"port\": 1234}" });
        write(&st, &reg, "engine", "json", &good).unwrap();
        let text = std::fs::read_to_string(&st.path).unwrap();
        assert!(text.contains("1234"));
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn env_write_merges_and_preserves_other_secrets() {
        let dir = tmp();
        let st = state(&dir);
        let reg = ModuleRegistry::new();
        let env = engine_env(&st);
        std::fs::write(&env, "TOKEN=secret\nPORT=1\n").unwrap();
        let payload = json!({
            "target": "engine",
            "source": "env",
            "set": { "PORT": "2", "NEW_KEY": "x" },
            "remove": ["TOKEN"],
        });
        write(&st, &reg, "engine", "env", &payload).unwrap();
        let text = std::fs::read_to_string(&env).unwrap();
        assert!(text.contains("PORT=2"));
        assert!(text.contains("NEW_KEY=x"));
        assert!(!text.contains("TOKEN"), "removed key must be gone");
        // Read exposes keys only, never values.
        let v = read(&st, &reg, "engine", "env").unwrap();
        let keys = v.get("keys").unwrap().as_array().unwrap();
        assert!(keys.iter().any(|k| k == "PORT"));
        assert!(v.get("TOKEN").is_none());
        // Invalid env key is rejected.
        let bad = json!({ "target": "engine", "source": "env", "set": { "bad key": "v" } });
        assert!(write(&st, &reg, "engine", "env", &bad).is_err());
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn targets_include_user_db_and_shared_tui_config() {
        let dir = tmp();
        let st = state(&dir);
        let user_db = dir.join("modules").join("cockatiel_user_database-rs");
        std::fs::create_dir_all(&user_db).unwrap();
        std::fs::write(user_db.join("config.json"), r#"{"score_divisor":1}"#).unwrap();
        let reg = ModuleRegistry::new();
        let list = targets(&st, &reg);
        let ids: Vec<&str> = list
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|t| t.get("id").and_then(|v| v.as_str()))
            .collect();
        assert!(ids.contains(&"engine"));
        assert!(ids.contains(&"user-db"));
        assert!(ids.contains(&"tui"));

        // user-db resolves to the discovered component directory.
        let (json_path, env_path) = resolve(&st, &reg, "user-db").unwrap();
        assert_eq!(json_path, user_db.join("config.json"));
        assert_eq!(env_path, user_db.join(".env"));
        let read_back = read(&st, &reg, "user-db", "json").unwrap();
        assert!(read_back["text"].as_str().unwrap().contains("score_divisor"));

        // The shared tui target resolves into the data root.
        let (tui_json, tui_env) = resolve(&st, &reg, "tui").unwrap();
        assert_eq!(tui_json, crate::module_paths::data_root().join("config.json"));
        assert_eq!(tui_env, crate::module_paths::data_root().join(".env"));
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn user_db_resolves_sibling_modules_layout() {
        // Repo layout: engine config lives in cockatiel_engine-rs/, the user-db
        // module is a sibling under ../modules/cockatiel_user_database-rs.
        let root = tmp();
        let engine = root.join("cockatiel_engine-rs");
        let user_db = root.join("modules").join("cockatiel_user_database-rs");
        std::fs::create_dir_all(&engine).unwrap();
        std::fs::create_dir_all(&user_db).unwrap();
        std::fs::write(user_db.join("config.json"), r#"{"score_divisor":2}"#).unwrap();
        let st = state(&engine);
        let reg = ModuleRegistry::new();
        let (json_path, env_path) = resolve(&st, &reg, "user-db").unwrap();
        assert_eq!(json_path, user_db.join("config.json"));
        assert_eq!(env_path, user_db.join(".env"));
        let _ = std::fs::remove_dir_all(root);
    }

    #[test]
    fn clear_module_config_empties_values_but_keeps_keys() {
        let dir = tmp();
        let env = dir.join(".env");
        let json_path = dir.join("config.json");
        std::fs::write(&env, "# comment\nTOKEN=secret\nPORT=1\n").unwrap();
        std::fs::write(
            &json_path,
            r#"{"name":"keep","nested":{"key":"value"},"list":["a","b"],"number":7}"#,
        )
        .unwrap();
        clear_config_files(&env, &env, &json_path, &json_path).unwrap();
        let env_text = std::fs::read_to_string(&env).unwrap();
        assert!(env_text.contains("# comment"));
        assert!(env_text.contains("TOKEN="));
        assert!(env_text.contains("PORT="));
        assert!(!env_text.contains("secret"));
        let root: serde_json::Value =
            serde_json::from_str(&std::fs::read_to_string(&json_path).unwrap()).unwrap();
        assert_eq!(root["name"], "");
        assert_eq!(root["nested"]["key"], "");
        assert_eq!(root["list"].as_array().unwrap().len(), 0);
        assert_eq!(root["number"], "");
        let _ = std::fs::remove_dir_all(dir);
    }
}
