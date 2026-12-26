//! Engine-managed remote module aliases.
//!
//! When an operator picks a module from a node's reported inventory, the engine
//! registers a first-class local alias named `<system-name>-<source-module>`.
//! The alias has a synthetic manifest under `<config_dir>/remote_modules/<alias>`
//! (so discovery, the module manager, the config editor and profiles all treat
//! it like any other module) while `remote_modules.json` remembers which node
//! and source manifest it came from. Starting the alias sends a `NodeOperation`
//! with `module_name = alias` and `source_module_name = <source>`.

use std::{
    collections::BTreeMap,
    fs,
    path::{Path, PathBuf},
    sync::{Arc, Mutex},
};

use serde::{Deserialize, Serialize};

use crate::config::{Config, ConfigState};
use crate::module_manager::{ModuleManifest, ModuleRegistry};
use crate::module_registry::{ModuleRegistryPersistence, RegisteredModule};

pub const REMOTE_MODULES_FILE: &str = "remote_modules.json";
pub const REMOTE_MODULES_DIR: &str = "remote_modules";

/// One persisted remote alias mapping (`alias -> record` in the JSON file).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RemoteModuleRecord {
    #[serde(default)]
    pub node_id: String,
    #[serde(default)]
    pub source_module_name: String,
    #[serde(default)]
    pub system_name: String,
    #[serde(default)]
    pub autostart: bool,
    /// The synthetic manifest written for the alias (also used to restore the
    /// manifest directory on startup if it was removed).
    #[serde(default)]
    pub manifest: serde_json::Value,
    /// When this alias shares settings/state with a local/base module, the base
    /// module's name (empty for standalone aliases).
    #[serde(default)]
    pub derived_from: String,
}

pub type RemoteModuleMap = BTreeMap<String, RemoteModuleRecord>;

pub fn file_path(config_dir: &Path) -> PathBuf {
    crate::config::runtime_state_path(config_dir, REMOTE_MODULES_FILE)
}

pub fn modules_root(config_dir: &Path) -> PathBuf {
    crate::config::runtime_state_path(config_dir, REMOTE_MODULES_DIR)
}

pub fn manifest_dir(config_dir: &Path, alias: &str) -> PathBuf {
    modules_root(config_dir).join(alias)
}

/// True when `name` is a safe single path component (no separators, traversal
/// or leading/trailing whitespace).
pub fn valid_alias_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 160
        && name.trim() == name
        && name != "."
        && name != ".."
        && !name.contains("..")
        && !name.contains('/')
        && !name.contains('\\')
        && !name.contains('\0')
        && !name.chars().any(|c| c.is_control())
}

/// Make a user-visible system name into a filesystem-safe component: trim,
/// lowercase, replace whitespace / separators / punctuation with `-`, collapse
/// repeated `-`, and strip leading/trailing `-`. Dots are removed (replaced by
/// `-`), so no `..`/traversal can survive.
pub fn sanitize_system_name(raw: &str) -> String {
    let mut out = String::new();
    for ch in raw.trim().chars() {
        let c = ch.to_ascii_lowercase();
        if c.is_ascii_alphanumeric() || c == '_' {
            out.push(c);
        } else if !out.is_empty() && !out.ends_with('-') {
            out.push('-');
        }
    }
    out.trim_matches('-').to_string()
}

/// Join the sanitized system name and the source manifest name into an alias,
/// avoiding a doubled dash when the system name already ends with `-`.
pub fn alias_for(system_name: &str, source_module_name: &str) -> String {
    if system_name.ends_with('-') {
        format!("{system_name}{source_module_name}")
    } else {
        format!("{system_name}-{source_module_name}")
    }
}

/// Validate a source module name from a node inventory before putting it in a
/// filesystem path or re-sending it to the node.
pub fn valid_source_name(name: &str) -> bool {
    valid_alias_name(name)
}

/// Pipeline stage implied by a manifest `capabilities` string (matches the
/// engine's existing capability normalization).
pub fn stage_for_capabilities(capabilities: &str) -> &'static str {
    match capabilities.trim().to_lowercase().as_str() {
        "input" | "inputs" | "connection" => "input",
        "inprocess" | "process" => "inprocess",
        "postprocess" | "output" | "outputs" | "display" | "post" => "postprocess",
        _ => "preprocess",
    }
}

/// Build the alias manifest from a node inventory entry's raw source manifest.
/// `name` becomes the alias, `kind` falls back to `"module"`, capabilities and
/// other metadata are preserved, and local launch fields are cleared so the
/// engine never tries to launch it on its own host.
pub fn synthetic_manifest_json(
    alias: &str,
    module_name: &str,
    description: &str,
    version: &str,
    capabilities: &str,
    manifest_json: &str,
) -> serde_json::Value {
    let mut obj = serde_json::from_str::<serde_json::Value>(manifest_json)
        .ok()
        .and_then(|v| v.as_object().cloned())
        .unwrap_or_default();

    obj.insert("name".to_string(), serde_json::json!(alias));
    let kind_empty = obj
        .get("kind")
        .and_then(|v| v.as_str())
        .map(|s| s.trim().is_empty())
        .unwrap_or(true);
    if kind_empty {
        obj.insert("kind".to_string(), serde_json::json!("module"));
    }
    if obj
        .get("description")
        .and_then(|v| v.as_str())
        .map(|s| s.is_empty())
        .unwrap_or(true)
    {
        obj.insert("description".to_string(), serde_json::json!(description));
    }
    if obj
        .get("version")
        .and_then(|v| v.as_str())
        .map(|s| s.is_empty())
        .unwrap_or(true)
    {
        obj.insert("version".to_string(), serde_json::json!(version));
    }
    if obj
        .get("capabilities")
        .and_then(|v| v.as_str())
        .map(|s| s.is_empty())
        .unwrap_or(true)
    {
        obj.insert("capabilities".to_string(), serde_json::json!(capabilities));
    }
    // Keep the source name available for diagnostics without changing identity.
    obj.insert(
        "remote_source_module_name".to_string(),
        serde_json::json!(module_name),
    );
    obj.insert("launch_command".to_string(), serde_json::json!(""));
    obj.insert("command_flags".to_string(), serde_json::json!([]));
    obj.insert("binary".to_string(), serde_json::Value::Null);
    obj.insert("build_command".to_string(), serde_json::json!(""));
    obj.insert("build_flags".to_string(), serde_json::json!([]));
    obj.insert("root_file".to_string(), serde_json::json!(""));
    serde_json::Value::Object(obj)
}

pub fn write_alias_manifest(
    config_dir: &Path,
    alias: &str,
    manifest: &serde_json::Value,
) -> Result<PathBuf, String> {
    if !valid_alias_name(alias) {
        return Err(format!("invalid remote module alias '{alias}'"));
    }
    let dir = manifest_dir(config_dir, alias);
    fs::create_dir_all(&dir)
        .map_err(|e| format!("create remote module dir {}: {e}", dir.display()))?;
    let path = dir.join("cockatiel_module_info.json");
    let content =
        serde_json::to_string_pretty(manifest).map_err(|e| format!("serialize manifest: {e}"))?;
    crate::config::write_atomic(&path, &content)
        .map_err(|e| format!("write {}: {e}", path.display()))?;
    Ok(dir)
}

pub fn load(config_dir: &Path) -> RemoteModuleMap {
    let path = file_path(config_dir);
    fs::read_to_string(&path)
        .ok()
        .and_then(|raw| serde_json::from_str::<RemoteModuleMap>(&raw).ok())
        .unwrap_or_default()
}

pub fn save(config_dir: &Path, map: &RemoteModuleMap) -> Result<(), String> {
    let path = file_path(config_dir);
    let content =
        serde_json::to_string_pretty(map).map_err(|e| format!("serialize remote modules: {e}"))?;
    crate::config::write_atomic(&path, &content)
        .map_err(|e| format!("write {}: {e}", path.display()))
}

/// Persist one alias record (creating/overwriting its entry).
pub fn put_record(
    config_dir: &Path,
    alias: &str,
    record: RemoteModuleRecord,
) -> Result<(), String> {
    if !valid_alias_name(alias) {
        return Err(format!("invalid remote module alias '{alias}'"));
    }
    let mut map = load(config_dir);
    map.insert(alias.to_string(), record);
    save(config_dir, &map)
}

/// The source manifest name for a remote alias, if `alias` is a remote alias.
pub fn source_for_alias(config_dir: &Path, alias: &str) -> Option<String> {
    load(config_dir)
        .get(alias)
        .map(|r| r.source_module_name.clone())
        .filter(|s| !s.trim().is_empty())
}

/// The shared base module for a derived/linked alias, if configured.
pub fn derived_from_for_alias(config_dir: &Path, alias: &str) -> Option<String> {
    load(config_dir)
        .get(alias)
        .map(|r| r.derived_from.trim().to_string())
        .filter(|s| !s.is_empty())
}

/// True when `base` names a known module (remote alias, discovered manifest,
/// registered module, or present in the engine's pipeline/placement config).
pub fn base_module_exists(
    config_dir: &Path,
    config: &Config,
    discovered: &ModuleRegistry,
    module_registry: &ModuleRegistryPersistence,
    base: &str,
) -> bool {
    let base = base.trim();
    if base.is_empty() {
        return false;
    }
    let map = load(config_dir);
    if map.contains_key(base) {
        return true;
    }
    if discovered.get(base).is_some() {
        return true;
    }
    if module_registry.find(base).is_some() {
        return true;
    }
    [
        &config.inputs,
        &config.preprocess_modules,
        &config.inprocess_modules,
        &config.postprocess_modules,
    ]
    .iter()
    .any(|list| list.iter().any(|e| e.name == base))
        || config.module_placements.contains_key(base)
        || config.profiles.not_live.modules.iter().any(|m| m == base)
        || config.profiles.currently_live.modules.iter().any(|m| m == base)
        || config
            .profiles
            .custom
            .values()
            .any(|d| d.modules.iter().any(|m| m == base))
}

/// Remove one alias mapping + its synthetic manifest directory. Returns the
/// removed record when it existed.
pub fn remove_alias(config_dir: &Path, alias: &str) -> Option<RemoteModuleRecord> {
    let mut map = load(config_dir);
    let removed = map.remove(alias);
    if removed.is_some() {
        let _ = save(config_dir, &map);
        if valid_alias_name(alias) {
            let _ = fs::remove_dir_all(manifest_dir(config_dir, alias));
        }
    }
    removed
}

fn manifest_from_record(alias: &str, record: &RemoteModuleRecord) -> serde_json::Value {
    if record.manifest.is_object() {
        return record.manifest.clone();
    }
    serde_json::json!({
        "name": alias,
        "kind": "module",
        "capabilities": "",
        "launch_command": "",
        "binary": null,
    })
}

/// Local source module names currently superseded by remote aliases: each
/// alias's `source_module_name` unless that source is itself placed on a node
/// through legacy `module_placements`.
pub fn superseded_local_sources(
    config_dir: &Path,
    config: &Config,
) -> std::collections::HashSet<String> {
    let map = load(config_dir);
    let mut out = std::collections::HashSet::new();
    for record in map.values() {
        let source = record.source_module_name.trim();
        if source.is_empty() || !valid_source_name(source) {
            continue;
        }
        if config.module_placements.contains_key(source) {
            continue;
        }
        out.insert(source.to_string());
    }
    out
}

fn local_source_present(cfg: &Config, source: &str) -> bool {
    let in_ordering = [
        &cfg.inputs,
        &cfg.preprocess_modules,
        &cfg.inprocess_modules,
        &cfg.postprocess_modules,
    ]
    .iter()
    .any(|list| list.iter().any(|e| e.name == source));
    let in_profiles = cfg.profiles.not_live.modules.iter().any(|m| m == source)
        || cfg.profiles.currently_live.modules.iter().any(|m| m == source)
        || cfg
            .profiles
            .custom
            .values()
            .any(|def| def.modules.iter().any(|m| m == source));
    in_ordering || in_profiles
}

/// Remove a superseded local source module from every pipeline ordering list
/// and profile list. Returns false (no-op) when the source is itself placed on
/// a node via legacy `module_placements` — only local profile/pipeline use is
/// suppressed. Never touches the module manifest or registry.
pub fn suppress_local_source_in_config(cfg: &mut Config, source: &str) -> bool {
    let source = source.trim();
    if source.is_empty() || cfg.module_placements.contains_key(source) {
        return false;
    }
    let mut changed = false;
    for list in [
        &mut cfg.inputs,
        &mut cfg.preprocess_modules,
        &mut cfg.inprocess_modules,
        &mut cfg.postprocess_modules,
    ] {
        let before = list.len();
        list.retain(|e| e.name != source);
        changed |= list.len() != before;
    }
    for list in [
        &mut cfg.profiles.not_live.modules,
        &mut cfg.profiles.currently_live.modules,
    ] {
        let before = list.len();
        list.retain(|m| m != source);
        changed |= list.len() != before;
    }
    for def in cfg.profiles.custom.values_mut() {
        let before = def.modules.len();
        def.modules.retain(|m| m != source);
        changed |= def.modules.len() != before;
    }
    changed
}

/// Apply [`suppress_local_source_in_config`] through `update_config`. Returns
/// whether anything was actually removed.
pub fn suppress_local_source(config_state: &Arc<Mutex<ConfigState>>, source: &str) -> bool {
    let source = source.trim().to_string();
    if source.is_empty() {
        return false;
    }
    let cfg = crate::config::get_config(config_state);
    if cfg.module_placements.contains_key(&source) || !local_source_present(&cfg, &source) {
        return false;
    }
    let mut changed = false;
    crate::config::update_config(config_state, |cfg| {
        changed = suppress_local_source_in_config(cfg, &source);
    });
    changed
}

/// Restore alias manifests, discovered entries and `modules.json` approval
/// entries from `remote_modules.json`. Idempotent; called on engine startup
/// after config/module registry load (nodes may be offline). Returns aliases
/// restored.
pub fn restore_on_startup(
    config_dir: &Path,
    config_state: &Arc<Mutex<ConfigState>>,
    discovered_registry: &Arc<Mutex<ModuleRegistry>>,
    module_registry: &ModuleRegistryPersistence,
) -> Vec<String> {
    let map = load(config_dir);
    // Guard against duplicate mappings for the same source module (an older
    // bug could import the same source under two aliases). Pick one winner per
    // source (the canonical `<system>-<source>` alias when present, otherwise
    // the first) and skip the rest; mappings are left on disk untouched.
    let mut preferred_for_source: std::collections::HashMap<String, String> =
        std::collections::HashMap::new();
    for (alias, record) in &map {
        let source = record.source_module_name.trim();
        if source.is_empty() {
            continue;
        }
        let canonical = {
            let sys = sanitize_system_name(&record.system_name);
            if sys.is_empty() {
                String::new()
            } else {
                alias_for(&sys, source)
            }
        };
        match preferred_for_source.get(source).cloned() {
            None => {
                preferred_for_source.insert(source.to_string(), alias.clone());
            }
            Some(current) if current != canonical && alias == &canonical => {
                preferred_for_source.insert(source.to_string(), alias.clone());
            }
            Some(_) => {}
        }
    }
    let mut restored = Vec::new();
    for (alias, record) in map {
        if !valid_alias_name(&alias) {
            continue;
        }
        let source = record.source_module_name.trim();
        if !source.is_empty()
            && preferred_for_source.get(source).map(String::as_str) != Some(alias.as_str())
        {
            continue;
        }
        let manifest_json = manifest_from_record(&alias, &record);
        if write_alias_manifest(config_dir, &alias, &manifest_json).is_err() {
            continue;
        }
        let Ok(manifest) = serde_json::from_value::<ModuleManifest>(manifest_json) else {
            continue;
        };
        let capabilities = manifest.capabilities.clone();
        let dir = manifest_dir(config_dir, &alias);
        {
            let mut reg = discovered_registry.lock().unwrap();
            if reg.get(&alias).is_none() {
                reg.insert_discovered(manifest, dir);
            }
        }
        let stage = stage_for_capabilities(&capabilities);
        if module_registry
            .find(&alias)
            .map(|m| !m.auto_auth)
            .unwrap_or(true)
        {
            module_registry.register(RegisteredModule {
                name: alias.clone(),
                instance_uuid7: uuid::Uuid::now_v7().to_string(),
                position: stage.to_string(),
                priority: 100,
                auto_auth: true,
                auth_token: String::new(),
            });
        }
        if let Some(source) = source_for_alias(config_dir, &alias) {
            suppress_local_source(config_state, &source);
        }
        restored.push(alias);
    }
    restored
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sanitizes_system_names_and_joins_aliases() {
        assert_eq!(sanitize_system_name("  Stream Rig  "), "stream-rig");
        assert_eq!(sanitize_system_name("rig/../etc"), "rig-etc");
        assert_eq!(sanitize_system_name("a  b\tc"), "a-b-c");
        assert_eq!(sanitize_system_name("already-"), "already");
        assert_eq!(alias_for("stream-rig", "tts-rs"), "stream-rig-tts-rs");
        assert_eq!(alias_for("stream-", "tts-rs"), "stream-tts-rs");
        assert_eq!(sanitize_system_name("../.."), "");
        assert!(valid_alias_name("stream-rig-tts-rs"));
        assert!(!valid_alias_name("../escape"));
        assert!(!valid_alias_name("a/b"));
        assert!(!valid_alias_name(".."));
    }

    #[test]
    fn derived_from_defaults_empty_and_roundtrips() {
        let legacy = r#"{"node_id":"n1","source_module_name":"tts-rs","system_name":"rig"}"#;
        let rec: RemoteModuleRecord = serde_json::from_str(legacy).unwrap();
        assert_eq!(rec.derived_from, "");
        let with = RemoteModuleRecord {
            derived_from: "base-fish".to_string(),
            ..rec
        };
        let raw = serde_json::to_string(&with).unwrap();
        let back: RemoteModuleRecord = serde_json::from_str(&raw).unwrap();
        assert_eq!(back.derived_from, "base-fish");
    }

    #[test]
    fn synthetic_manifest_clears_local_launch_and_preserves_capabilities() {
        let source = serde_json::json!({
            "name": "tts-rs",
            "description": "TTS",
            "version": "1.2.3",
            "capabilities": "inprocess",
            "kind": "",
            "launch_command": "cargo",
            "command_flags": ["run"],
            "binary": {"linux": "target/release/tts"},
            "permissions": ["adapter:send"]
        });
        let alias = synthetic_manifest_json(
            "rig-tts-rs",
            "tts-rs",
            "TTS",
            "1.2.3",
            "inprocess",
            &source.to_string(),
        );
        assert_eq!(alias["name"], "rig-tts-rs");
        assert_eq!(alias["kind"], "module");
        assert_eq!(alias["capabilities"], "inprocess");
        assert_eq!(alias["launch_command"], "");
        assert!(alias["binary"].is_null());
        assert_eq!(alias["permissions"], serde_json::json!(["adapter:send"]));
        assert_eq!(alias["remote_source_module_name"], "tts-rs");
    }
}
