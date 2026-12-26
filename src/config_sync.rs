//! Engine-side CONFIG-SYNC-01: periodic module↔engine settings/state sync.
//!
//! Modules upload settings (`ConfigSyncFile`) and state files in a
//! `ModuleConfigSyncRequest`; the engine merges them into the top-level
//! module-settings section of `config.json` and into `module_states.db`, and
//! replies with an authoritative `ModuleConfigSyncAck`. Genuine conflicts are
//! stored as pending and surfaced through the normal `Prompt` pipeline
//! (`config-sync:<request_id-or-module>:settings`).

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::path::Path;
use std::sync::{Arc, Mutex as StdMutex};

use serde_json::{Map, Value, json};
use sha2::{Digest, Sha256};

use crate::cockatiel_protobuf::{
    ConfigSyncFile, ModuleConfigSyncAck, ModuleConfigSyncRequest, Prompt, PromptType,
};
use crate::config::{self, ConfigState};
use crate::module_states::{BASE_SNAPSHOT_PREFIX, SharedModuleStates, now_ms};

pub type SharedConfigSync = Arc<ConfigSyncManager>;

/// Settings keys that are connection/secrets metadata and must never be backed
/// up into the engine's module settings section. `module_specific` and all
/// module-owned keys are kept.
const EXCLUDED_SETTING_KEYS: &[&str] = &[
    "ip",
    "port",
    "pin",
    "module_name",
    "position",
    "priority",
    "engine_ip",
    "engine_port",
    "command_flag",
    "paring_pin",
    "jwt_secret",
];

/// Top-level engine config keys that a module may not claim as its settings
/// section (writing there would corrupt engine config).
const RESERVED_ENGINE_KEYS: &[&str] = &[
    "timeline_database_location",
    "timeline_database_backup_location",
    "timeline_database_target_mb",
    "timeline_database_max_mb",
    "timeline_archive_location",
    "timeline_archive_interval_hours",
    "port",
    "command_token",
    "inputs",
    "preprocessModules",
    "preprocess_modules",
    "inprocessModules",
    "inprocess_modules",
    "postprocessModules",
    "postprocess_modules",
    "module_probe_interval_secs",
    "module_probe_response_secs",
    "module_ping_interval_secs",
    "module_ack_timeout_ms",
    "module_approval_policy",
    "max_message_bytes",
    "max_connections",
    "handshake_timeout_secs",
    "send_timeout_secs",
    "recovery_grace_secs",
    "start_paused",
    "shutdown_on_request",
    "prediction_creator_role",
    "timeline_backup_interval_secs",
    "timeline_integrity_check_on_open",
    "timeline_integrity_check_on_backup",
    "timeline_integrity_check_min_mb",
    "log_min_severity",
    "timeline_keep_noise_rows",
    "module_outbound_channel_capacity",
    "module_bans_enabled",
    "module_bans_refresh_secs",
    "module_rescan_secs",
    "currency_rates_path",
    "currency_rates_url",
    "currency_rates_refresh_secs",
    "donation_score_basis",
    "stream_live_check_secs",
    "stats_database_location",
    "stats_retention_hours",
    "stats_sample_secs",
    "restart_grace_ms",
    "restart_shutdown_timeout_secs",
    "restart_child_settle_secs",
    "restart_early_fail_settle_secs",
    "restart_direct_timeout_secs",
    "restart_build_timeout_secs",
    "restart_confirm_timeout_secs",
    "restart_hold_secs",
    "profiles",
    "node_port",
    "module_placements",
    "node_lease_timeout_secs",
    "node_advertise_ip",
    "allow_standby",
    "standby_idle_secs",
    "standby_check_secs",
    "config_sync_interval_secs",
    "paring_pin",
    "jwt_secret",
];

// ── Pure JSON Merge Patch (RFC 7396) ────────────────────────────────────

/// Apply an RFC 7396 JSON Merge Patch to `target`.
pub fn merge_patch(target: &Value, patch: &Value) -> Value {
    match patch {
        Value::Object(patch_map) => {
            let mut out = match target {
                Value::Object(m) => m.clone(),
                _ => Map::new(),
            };
            for (key, value) in patch_map {
                if value.is_null() {
                    out.remove(key);
                } else {
                    let existing = out.get(key).cloned().unwrap_or(Value::Null);
                    out.insert(key.clone(), merge_patch(&existing, value));
                }
            }
            Value::Object(out)
        }
        other => other.clone(),
    }
}

/// Compute a merge patch that transforms `base` into `current`.
#[allow(dead_code)]
pub fn diff_merge_patch(base: &Value, current: &Value) -> Value {
    match (base, current) {
        (Value::Object(base_map), Value::Object(cur_map)) => {
            let mut patch = Map::new();
            for key in base_map.keys() {
                if !cur_map.contains_key(key) {
                    patch.insert(key.clone(), Value::Null);
                }
            }
            for (key, cur_val) in cur_map {
                match base_map.get(key) {
                    Some(base_val) => {
                        let sub = diff_value(base_val, cur_val);
                        if let Some(v) = sub {
                            patch.insert(key.clone(), v);
                        }
                    }
                    None => {
                        patch.insert(key.clone(), cur_val.clone());
                    }
                }
            }
            Value::Object(patch)
        }
        _ => {
            if base == current {
                Value::Object(Map::new())
            } else {
                current.clone()
            }
        }
    }
}

fn diff_value(base: &Value, current: &Value) -> Option<Value> {
    if base == current {
        return None;
    }
    match (base, current) {
        (Value::Object(_), Value::Object(_)) => Some(diff_merge_patch(base, current)),
        _ => Some(current.clone()),
    }
}

pub fn sha256_hex(bytes: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    let out = hasher.finalize();
    let mut s = String::with_capacity(out.len() * 2);
    for b in out {
        use std::fmt::Write;
        let _ = write!(&mut s, "{b:02x}");
    }
    s
}

fn canonical_json(value: &Value) -> Vec<u8> {
    serde_json::to_vec(value).unwrap_or_else(|_| b"null".to_vec())
}

fn sha_value(value: &Value) -> String {
    sha256_hex(&canonical_json(value))
}

/// True when a merge patch is empty / absent (so `content_json` should be used).
pub fn patch_is_empty(bytes: &[u8]) -> bool {
    if bytes.is_empty() {
        return true;
    }
    match serde_json::from_slice::<Value>(bytes) {
        Ok(Value::Object(map)) => map.is_empty(),
        Ok(Value::Null) => true,
        _ => false,
    }
}

fn parse_json_bytes(bytes: &[u8]) -> Option<Value> {
    if bytes.is_empty() {
        return None;
    }
    serde_json::from_slice::<Value>(bytes).ok()
}

// ── Settings sanitization / key resolution ──────────────────────────────

/// Strip connection keys/secrets from a module settings object (top-level only,
/// so `module_specific` and nested module-owned keys survive intact).
pub fn sanitize_settings(settings: &Value) -> Value {
    match settings {
        Value::Object(map) => {
            let mut out = Map::new();
            for (key, value) in map {
                if EXCLUDED_SETTING_KEYS.contains(&key.as_str()) {
                    continue;
                }
                out.insert(key.clone(), value.clone());
            }
            Value::Object(out)
        }
        other => other.clone(),
    }
}

/// A valid module settings section key: safe single component, non-reserved.
pub fn valid_settings_key(key: &str) -> bool {
    let key = key.trim();
    !key.is_empty()
        && key.len() <= 128
        && key != "."
        && key != ".."
        && !key.contains("..")
        && !key.contains('/')
        && !key.contains('\\')
        && !key.chars().any(|c| c.is_control() || c.is_whitespace())
        && key
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-' || c == '.')
        && !RESERVED_ENGINE_KEYS.contains(&key)
}

/// Resolve the settings section key: derived modules always use their base;
/// standalone modules use a valid requested key, else their own name.
pub fn resolve_settings_key(derived_from: Option<&str>, requested: &str, module_name: &str) -> String {
    if let Some(base) = derived_from.map(str::trim).filter(|s| !s.is_empty())
        && valid_settings_key(base)
    {
        return base.to_string();
    }
    let req = requested.trim();
    if valid_settings_key(req) {
        return req.to_string();
    }
    let module_name = module_name.trim();
    if valid_settings_key(module_name) {
        module_name.to_string()
    } else {
        let cleaned: String = module_name
            .chars()
            .map(|c| if c.is_ascii_alphanumeric() || c == '_' || c == '-' { c } else { '_' })
            .collect();
        if cleaned.is_empty() { "module".to_string() } else { cleaned }
    }
}

/// State rows / files for a derived alias share the base module's key.
pub fn state_module_key(derived_from: Option<&str>, module_name: &str) -> String {
    derived_from
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(module_name)
        .to_string()
}

// ── Prompt-id helpers ───────────────────────────────────────────────────

pub fn config_sync_prompt_id(request_id: &str, module_name: &str, kind: &str) -> String {
    let id = if request_id.trim().is_empty() {
        module_name.trim()
    } else {
        request_id.trim()
    };
    format!("config-sync:{id}:{kind}")
}

pub fn is_config_sync_prompt_id(prompt_id: &str) -> bool {
    prompt_id.starts_with("config-sync:")
}

#[allow(dead_code)]
pub fn parse_config_sync_prompt_id(prompt_id: &str) -> Option<(&str, &str)> {
    let rest = prompt_id.strip_prefix("config-sync:")?;
    let (id, kind) = rest.rsplit_once(':')?;
    if id.is_empty() || kind.is_empty() {
        return None;
    }
    Some((id, kind))
}

// ── Internal state content ──────────────────────────────────────────────

#[derive(Clone, Debug, PartialEq)]
enum StateData {
    Object(BTreeMap<String, Value>),
    Opaque(Vec<u8>),
}

impl StateData {
    fn bytes(&self) -> Vec<u8> {
        match self {
            StateData::Object(map) => {
                let val = Value::Object(map.iter().map(|(k, v)| (k.clone(), v.clone())).collect());
                canonical_json(&val)
            }
            StateData::Opaque(bytes) => bytes.clone(),
        }
    }
    fn sha(&self) -> String {
        sha256_hex(&self.bytes())
    }
    fn json_value(&self) -> Value {
        match self {
            StateData::Object(map) => {
                Value::Object(map.iter().map(|(k, v)| (k.clone(), v.clone())).collect())
            }
            StateData::Opaque(bytes) => parse_json_bytes(bytes).unwrap_or(Value::Null),
        }
    }
    fn same(&self, other: &StateData) -> bool {
        match (self, other) {
            (StateData::Object(a), StateData::Object(b)) => a == b,
            (StateData::Opaque(a), StateData::Opaque(b)) => a == b,
            _ => self.bytes() == other.bytes(),
        }
    }
}

fn parse_state_file(file: &ConfigSyncFile) -> StateData {
    match parse_json_bytes(&file.content_json) {
        Some(Value::Object(map)) => {
            StateData::Object(map.into_iter().collect::<BTreeMap<_, _>>())
        }
        _ => StateData::Opaque(file.content_json.clone()),
    }
}

fn state_data_from_bytes(bytes: &[u8], object: bool) -> StateData {
    if object {
        match parse_json_bytes(bytes) {
            Some(Value::Object(map)) => StateData::Object(map.into_iter().collect()),
            _ => StateData::Object(BTreeMap::new()),
        }
    } else {
        StateData::Opaque(bytes.to_vec())
    }
}

fn state_file_key(file: &ConfigSyncFile) -> String {
    let key = file.key.trim();
    if !key.is_empty() {
        key.to_string()
    } else if !file.path.trim().is_empty() {
        file.path.trim().to_string()
    } else {
        "state".to_string()
    }
}

fn state_meta_key(file_key: &str) -> String {
    format!("state:{file_key}")
}

fn state_base_key(file_key: &str) -> String {
    format!("{BASE_SNAPSHOT_PREFIX}state:{file_key}")
}

fn settings_base_key() -> String {
    format!("{BASE_SNAPSHOT_PREFIX}settings")
}

// ── Engine config section helpers ───────────────────────────────────────

fn config_dir_of(config_state: &Arc<StdMutex<ConfigState>>) -> std::path::PathBuf {
    config_state
        .lock()
        .unwrap()
        .path
        .parent()
        .unwrap_or_else(|| Path::new("."))
        .to_path_buf()
}

fn config_file_mtime_ms(config_state: &Arc<StdMutex<ConfigState>>) -> u64 {
    let path = config_state.lock().unwrap().path.clone();
    std::fs::metadata(&path)
        .ok()
        .and_then(|m| m.modified().ok())
        .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

fn read_engine_section(config_state: &Arc<StdMutex<ConfigState>>, key: &str) -> Option<Value> {
    config::refresh_config(config_state);
    let cfg = config::get_config(config_state);
    cfg.extra.get(key).cloned()
}

fn write_engine_section(
    config_state: &Arc<StdMutex<ConfigState>>,
    key: &str,
    value: Value,
) -> Result<u64, String> {
    let key_owned = key.to_string();
    let val = value.clone();
    config::update_config(config_state, move |cfg| {
        cfg.extra.insert(key_owned, val);
    });
    // Verify the write landed; update_config is best-effort otherwise.
    let after = read_engine_section(config_state, key);
    if after.as_ref() != Some(&value) {
        return Err(format!("failed to persist engine config section '{key}'"));
    }
    Ok(config::get_config(config_state)
        .extra
        .get(key)
        .map(|_| config_file_mtime_ms(config_state).max(now_ms() as u64))
        .unwrap_or_else(|| now_ms() as u64))
}

// ── Pending conflict model ──────────────────────────────────────────────

#[derive(Clone, Debug)]
struct SettingsConflict {
    base: Value,
    engine: Value,
    module: Value,
    engine_mtime_ms: u64,
    module_mtime_ms: u64,
    conflict_keys: Vec<String>,
}

#[derive(Clone, Debug)]
struct StateConflict {
    file_key: String,
    path: String,
    module_key: String,
    base: StateData,
    engine: StateData,
    module: StateData,
    engine_mtime_ms: u64,
    module_mtime_ms: u64,
    conflict_keys: Vec<String>,
}

#[derive(Clone, Debug)]
struct PendingConflict {
    prompt_id: String,
    module_name: String,
    request_id: String,
    settings_key: String,
    derived: bool,
    settings: Option<SettingsConflict>,
    states: Vec<StateConflict>,
    conflict_keys: Vec<String>,
    created_at_ms: i64,
}

pub struct ConfigSyncManager {
    states: SharedModuleStates,
    pending: StdMutex<HashMap<String, PendingConflict>>,
}

impl ConfigSyncManager {
    pub fn new(states: SharedModuleStates) -> Self {
        Self {
            states,
            pending: StdMutex::new(HashMap::new()),
        }
    }

    // ── Settings ────────────────────────────────────────────────────────

    /// Process the settings part of a request. Returns authoritative settings
    /// info or records a pending conflict.
    #[allow(clippy::too_many_arguments)]
    async fn sync_settings(
        &self,
        config_state: &Arc<StdMutex<ConfigState>>,
        caller: &str,
        request: &ModuleConfigSyncRequest,
        settings_key: &str,
        derived: bool,
        base_online: bool,
        interval_secs: u32,
        pending_conflict: &mut Option<SettingsConflict>,
    ) -> Result<(Value, String, u64), String> {
        let file = request
            .settings
            .clone()
            .unwrap_or_default();
        let meta_key = "settings";
        let state_key = settings_key;

        let module_base = file.base_sha256.trim().to_string();
        let patch_nonempty = !patch_is_empty(&file.merge_patch_json);
        let module_content_raw = parse_json_bytes(&file.content_json).unwrap_or(Value::Object(Map::new()));
        let module_content = sanitize_settings(&module_content_raw);

        let prior_meta = self.states.get_sync_meta(state_key, meta_key).await?;
        let prior_base = self
            .states
            .get_file(state_key, &settings_base_key())
            .await?
            .and_then(|f| parse_json_bytes(&f.content));
        let engine_section = read_engine_section(config_state, settings_key);
        let engine_exists = engine_section.is_some();
        let engine_current = engine_section.clone().unwrap_or(Value::Object(Map::new()));
        let engine_sha = sha_value(&engine_current);
        let no_backup = prior_meta.is_none() && !engine_exists;

        let cfg_mtime = config_file_mtime_ms(config_state);
        let stored_meta_sha = prior_meta.as_ref().map(|m| m.sha256.clone()).unwrap_or_default();
        let meta_mtime = prior_meta.as_ref().map(|m| m.mtime_ms).unwrap_or(0);

        let module_sha = sha_value(&module_content);
        let module_changed = if no_backup {
            true
        } else {
            patch_nonempty
                || (!module_base.is_empty() && module_base != module_sha)
                || (module_base != stored_meta_sha)
                || (module_base.is_empty() && !stored_meta_sha.is_empty())
        };
        let engine_changed = if let Some(base) = &prior_base {
            engine_current != *base
        } else if prior_meta.is_some() {
            engine_sha != stored_meta_sha
                || (!module_base.is_empty() && module_base != stored_meta_sha)
        } else {
            false
        };
        let engine_mtime = if engine_changed {
            cfg_mtime.max(meta_mtime)
        } else {
            meta_mtime.max(if prior_meta.is_none() { cfg_mtime } else { 0 })
        };

        // No prior backup: accept the module's full content as the initial state.
        if no_backup {
            let desired = module_content.clone();
            let new_sha = sha_value(&desired);
            let now = now_ms() as u64;
            write_engine_section(config_state, settings_key, desired.clone())?;
            self.save_settings_base(state_key, &desired, &new_sha, now).await?;
            return Ok((desired, new_sha, now));
        }

        // Linked/derived alias while its base module is online: the base/local
        // shared section is authoritative. If the derived alias disagrees,
        // acknowledge the engine/base snapshot instead of overwriting it.
        if derived && base_online && module_changed && (module_sha != engine_sha || patch_nonempty) {
            if prior_base.is_none() || prior_meta.is_none() {
                self.save_settings_base(state_key, &engine_current, &engine_sha, engine_mtime)
                    .await?;
            }
            return Ok((engine_current, engine_sha, engine_mtime));
        }

        // Fast path: sender base matches stored last hash and engine unchanged.
        if module_base == stored_meta_sha && engine_sha == stored_meta_sha {
            if module_changed || patch_nonempty {
                let desired = if patch_nonempty {
                    match parse_json_bytes(&file.merge_patch_json) {
                        Some(patch) => sanitize_settings(&merge_patch(&engine_current, &patch)),
                        None => module_content.clone(),
                    }
                } else {
                    module_content.clone()
                };
                let new_sha = sha_value(&desired);
                if new_sha != engine_sha {
                    let now = now_ms() as u64;
                    write_engine_section(config_state, settings_key, desired.clone())?;
                    self.save_settings_base(state_key, &desired, &new_sha, now).await?;
                    return Ok((desired, new_sha, now));
                }
            }
            // No change: refresh base snapshot only if missing.
            if prior_base.is_none() {
                self.save_settings_base(state_key, &engine_current, &engine_sha, engine_mtime)
                    .await?;
            }
            return Ok((engine_current, engine_sha, engine_mtime));
        }

        // Engine changed but module did not: engine wins.
        if !module_changed {
            self.save_settings_base(state_key, &engine_current, &engine_sha, engine_mtime)
                .await?;
            if prior_meta.as_ref().map(|m| m.sha256.as_str()) != Some(engine_sha.as_str()) {
                let _ = self
                    .states
                    .set_sync_meta(state_key, meta_key, &engine_sha, engine_mtime, now_ms())
                    .await;
            }
            return Ok((engine_current, engine_sha, engine_mtime));
        }

        // Module changed but engine did not: apply module changes.
        if !engine_changed {
            let desired = module_content.clone();
            let new_sha = sha_value(&desired);
            let now = now_ms() as u64;
            if new_sha != engine_sha {
                write_engine_section(config_state, settings_key, desired.clone())?;
            }
            self.save_settings_base(state_key, &desired, &new_sha, now).await?;
            return Ok((desired, new_sha, now));
        }

        // Both changed: 3-way diff from the common base.
        let base = prior_base.unwrap_or(Value::Object(Map::new()));
        let base_obj = base.as_object().cloned().unwrap_or_default();
        let engine_obj = engine_current.as_object().cloned().unwrap_or_default();
        let module_obj = module_content.as_object().cloned().unwrap_or_default();

        let mut conflict_keys: Vec<String> = Vec::new();
        let mut module_changed_keys: BTreeSet<String> = BTreeSet::new();
        let mut engine_changed_keys: BTreeSet<String> = BTreeSet::new();

        let all_keys: BTreeSet<String> = base_obj
            .keys()
            .chain(engine_obj.keys())
            .chain(module_obj.keys())
            .cloned()
            .collect();
        for key in &all_keys {
            let b = base_obj.get(key);
            let e = engine_obj.get(key);
            let m = module_obj.get(key);
            let e_changed = e != b;
            let m_changed = m != b;
            if e_changed {
                engine_changed_keys.insert(key.clone());
            }
            if m_changed {
                module_changed_keys.insert(key.clone());
            }
            if e_changed && m_changed && e != m {
                conflict_keys.push(key.clone());
            }
        }
        // Non-object settings values (unusual) conflict as a whole.
        if base_obj.is_empty()
            && (!engine_current.is_object() || !module_content.is_object())
            && engine_current != module_content
            && !conflict_keys.iter().any(|k| k == "settings")
        {
            conflict_keys.push("settings".to_string());
        }

        if conflict_keys.is_empty() {
            // Disjoint changes auto-merge: module keys win over base, engine
            // keeps its own disjoint edits.
            let mut merged = engine_obj.clone();
            for key in &module_changed_keys {
                if engine_changed_keys.contains(key) {
                    // Same key changed on both sides but same effective value.
                    continue;
                }
                match module_obj.get(key) {
                    Some(v) => {
                        merged.insert(key.clone(), v.clone());
                    }
                    None => {
                        merged.remove(key);
                    }
                }
            }
            let merged_val = Value::Object(merged);
            let new_sha = sha_value(&merged_val);
            let now = now_ms() as u64;
            if new_sha != engine_sha {
                write_engine_section(config_state, settings_key, merged_val.clone())?;
            }
            self.save_settings_base(state_key, &merged_val, &new_sha, now).await?;
            return Ok((merged_val, new_sha, now));
        }

        // Derived alias while base is online: base/local snapshot wins without
        // prompting.
        if derived && base_online {
            self.save_settings_base(state_key, &engine_current, &engine_sha, engine_mtime)
                .await?;
            return Ok((engine_current, engine_sha, engine_mtime));
        }

        // Tolerance: mtime delta within 1.5 intervals -> newer content wins.
        let tolerance_ms = (interval_secs as u64).saturating_mul(1500);
        let module_mtime = file.mtime_ms;
        let delta = module_mtime.abs_diff(engine_mtime);
        if delta <= tolerance_ms {
            if module_mtime > engine_mtime {
                let desired = module_content.clone();
                let new_sha = sha_value(&desired);
                let now = now_ms() as u64;
                if new_sha != engine_sha {
                    write_engine_section(config_state, settings_key, desired.clone())?;
                }
                self.save_settings_base(state_key, &desired, &new_sha, now).await?;
                return Ok((desired, new_sha, now));
            }
            self.save_settings_base(state_key, &engine_current, &engine_sha, engine_mtime)
                .await?;
            return Ok((engine_current, engine_sha, engine_mtime));
        }

        // Genuine conflict beyond tolerance: flag for the operator.
        let base_val = Value::Object(base_obj);
        *pending_conflict = Some(SettingsConflict {
            base: base_val,
            engine: engine_current.clone(),
            module: module_content.clone(),
            engine_mtime_ms: engine_mtime,
            module_mtime_ms: module_mtime,
            conflict_keys: conflict_keys.clone(),
        });
        let _ = caller;
        Ok((engine_current, engine_sha, engine_mtime))
    }

    async fn save_settings_base(
        &self,
        settings_key: &str,
        value: &Value,
        sha: &str,
        mtime_ms: u64,
    ) -> Result<(), String> {
        let bytes = canonical_json(value);
        let now = now_ms();
        self.states
            .put_file(
                settings_key,
                &settings_base_key(),
                "settings.base.json",
                mtime_ms,
                sha,
                &bytes,
                now,
            )
            .await?;
        let meta_key = "settings";
        let _ = self
            .states
            .set_sync_meta(settings_key, meta_key, sha, mtime_ms, now)
            .await?;
        Ok(())
    }

    // ── State files ─────────────────────────────────────────────────────

    async fn load_engine_state(
        &self,
        module_key: &str,
        file_key: &str,
        object: bool,
    ) -> Result<StateData, String> {
        if object {
            let rows = self.states.get_state_rows(module_key, file_key).await?;
            Ok(StateData::Object(rows))
        } else {
            let content = self
                .states
                .get_file(module_key, file_key)
                .await?
                .map(|f| f.content)
                .unwrap_or_default();
            Ok(StateData::Opaque(content))
        }
    }

    async fn load_state_base(
        &self,
        module_key: &str,
        file_key: &str,
        object: bool,
    ) -> Result<Option<StateData>, String> {
        let Some(f) = self
            .states
            .get_file(module_key, &state_base_key(file_key))
            .await?
        else {
            return Ok(None);
        };
        Ok(Some(state_data_from_bytes(&f.content, object)))
    }

    async fn save_state_authoritative(
        &self,
        module_key: &str,
        file_key: &str,
        path: &str,
        data: &StateData,
        mtime_ms: u64,
    ) -> Result<(), String> {
        let now = now_ms();
        let sha = data.sha();
        match data {
            StateData::Object(map) => {
                self.states
                    .apply_state_rows(module_key, file_key, map, mtime_ms, now)
                    .await?;
                let bytes = data.bytes();
                let _ = self
                    .states
                    .put_file(module_key, file_key, path, mtime_ms, &sha, &bytes, now)
                    .await?;
            }
            StateData::Opaque(bytes) => {
                let _ = self
                    .states
                    .put_file(module_key, file_key, path, mtime_ms, &sha, bytes, now)
                    .await?;
            }
        }
        let _ = self
            .states
            .put_file(
                module_key,
                &state_base_key(file_key),
                "state.base.json",
                mtime_ms,
                &sha,
                &data.bytes(),
                now,
            )
            .await?;
        let _ = self
            .states
            .set_sync_meta(module_key, &state_meta_key(file_key), &sha, mtime_ms, now)
            .await?;
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    async fn sync_one_state(
        &self,
        caller: &str,
        state_module_key: &str,
        file: &ConfigSyncFile,
        derived: bool,
        base_online: bool,
        interval_secs: u32,
        pending_conflict: &mut Option<StateConflict>,
    ) -> Result<ConfigSyncFile, String> {
        let file_key = state_file_key(file);
        let meta_key = state_meta_key(&file_key);
        let module_base = file.base_sha256.trim().to_string();
        let patch_nonempty = !patch_is_empty(&file.merge_patch_json);
        let parsed = parse_state_file(file);
        let is_object = matches!(parsed, StateData::Object(_));

        let prior_meta = self.states.get_sync_meta(state_module_key, &meta_key).await?;
        let prior_base = self
            .load_state_base(state_module_key, &file_key, is_object)
            .await?;
        let engine_data = self
            .load_engine_state(state_module_key, &file_key, is_object)
            .await?;
        let engine_has_rows = match &engine_data {
            StateData::Object(m) => !m.is_empty(),
            StateData::Opaque(b) => !b.is_empty(),
        };
        let no_backup = prior_meta.is_none() && !engine_has_rows;

        let stored_meta_sha = prior_meta.as_ref().map(|m| m.sha256.clone()).unwrap_or_default();
        let meta_mtime = prior_meta.as_ref().map(|m| m.mtime_ms).unwrap_or(0);
        let engine_sha = engine_data.sha();
        let module_sha = parsed.sha();

        let module_changed = if no_backup {
            true
        } else {
            patch_nonempty
                || (!module_base.is_empty() && module_base != module_sha)
                || (module_base != stored_meta_sha)
                || (module_base.is_empty() && !stored_meta_sha.is_empty())
        };
        let engine_changed = if let Some(base) = &prior_base {
            !engine_data.same(base)
        } else if prior_meta.is_some() {
            engine_sha != stored_meta_sha
                || (!module_base.is_empty() && module_base != stored_meta_sha)
        } else {
            false
        };
        let engine_mtime = meta_mtime;

        let mut authoritative = engine_data.clone();
        let mut authoritative_mtime = engine_mtime;
        let mut conflict: Option<StateConflict> = None;

        if no_backup {
            authoritative = parsed.clone();
            authoritative_mtime = now_ms() as u64;
            self.save_state_authoritative(
                state_module_key,
                &file_key,
                &file.path,
                &authoritative,
                authoritative_mtime,
            )
            .await?;
        } else if derived
            && base_online
            && module_changed
            && (!parsed.same(&engine_data) || patch_nonempty)
        {
            // Base module is online: its shared state snapshot is authoritative.
            if prior_base.is_none() {
                self.save_state_authoritative(
                    state_module_key,
                    &file_key,
                    &file.path,
                    &engine_data,
                    engine_mtime,
                )
                .await?;
            }
        } else if module_base == stored_meta_sha && engine_sha == stored_meta_sha {
            // Fast path: engine unchanged since module's base.
            if module_changed || patch_nonempty {
                authoritative = parsed.clone();
                authoritative_mtime = now_ms() as u64;
                if !authoritative.same(&engine_data) || prior_base.is_none() {
                    self.save_state_authoritative(
                        state_module_key,
                        &file_key,
                        &file.path,
                        &authoritative,
                        authoritative_mtime,
                    )
                    .await?;
                }
            } else if prior_base.is_none() {
                self.save_state_authoritative(
                    state_module_key,
                    &file_key,
                    &file.path,
                    &engine_data,
                    engine_mtime,
                )
                .await?;
            }
        } else if !module_changed {
            // Engine changed, module did not: engine authoritative.
            self.save_state_authoritative(
                state_module_key,
                &file_key,
                &file.path,
                &engine_data,
                engine_mtime,
            )
            .await?;
        } else if !engine_changed {
            authoritative = parsed.clone();
            authoritative_mtime = now_ms() as u64;
            if !authoritative.same(&engine_data) {
                self.save_state_authoritative(
                    state_module_key,
                    &file_key,
                    &file.path,
                    &authoritative,
                    authoritative_mtime,
                )
                .await?;
            }
        } else {
            // Both changed: 3-way diff from common base.
            let base = prior_base.clone().unwrap_or(match parsed.clone() {
                StateData::Object(_) => StateData::Object(BTreeMap::new()),
                StateData::Opaque(_) => StateData::Opaque(Vec::new()),
            });
            match (&base, &engine_data, &parsed) {
                (
                    StateData::Object(base_map),
                    StateData::Object(engine_map),
                    StateData::Object(module_map),
                ) => {
                    let all_keys: BTreeSet<String> = base_map
                        .keys()
                        .chain(engine_map.keys())
                        .chain(module_map.keys())
                        .cloned()
                        .collect();
                    let mut conflict_keys = Vec::new();
                    let mut module_changed_keys = BTreeSet::new();
                    let mut engine_changed_keys = BTreeSet::new();
                    for key in &all_keys {
                        let b = base_map.get(key);
                        let e = engine_map.get(key);
                        let m = module_map.get(key);
                        if e != b {
                            engine_changed_keys.insert(key.clone());
                        }
                        if m != b {
                            module_changed_keys.insert(key.clone());
                        }
                        if e != b && m != b && e != m {
                            conflict_keys.push(key.clone());
                        }
                    }
                    if conflict_keys.is_empty() {
                        let mut merged = engine_map.clone();
                        for key in &module_changed_keys {
                            if engine_changed_keys.contains(key) {
                                continue;
                            }
                            match module_map.get(key) {
                                Some(v) => {
                                    merged.insert(key.clone(), v.clone());
                                }
                                None => {
                                    merged.remove(key);
                                }
                            }
                        }
                        authoritative = StateData::Object(merged);
                        authoritative_mtime = now_ms() as u64;
                        self.save_state_authoritative(
                            state_module_key,
                            &file_key,
                            &file.path,
                            &authoritative,
                            authoritative_mtime,
                        )
                        .await?;
                    } else if derived && base_online {
                        self.save_state_authoritative(
                            state_module_key,
                            &file_key,
                            &file.path,
                            &engine_data,
                            engine_mtime,
                        )
                        .await?;
                    } else {
                        let tolerance_ms = (interval_secs as u64).saturating_mul(1500);
                        let delta = file.mtime_ms.abs_diff(engine_mtime);
                        if delta <= tolerance_ms {
                            if file.mtime_ms > engine_mtime {
                                authoritative = parsed.clone();
                                authoritative_mtime = now_ms() as u64;
                                self.save_state_authoritative(
                                    state_module_key,
                                    &file_key,
                                    &file.path,
                                    &authoritative,
                                    authoritative_mtime,
                                )
                                .await?;
                            } else {
                                self.save_state_authoritative(
                                    state_module_key,
                                    &file_key,
                                    &file.path,
                                    &engine_data,
                                    engine_mtime,
                                )
                                .await?;
                            }
                        } else {
                            // conflict
                            let conflict_keys: Vec<String> = conflict_keys
                                .into_iter()
                                .map(|k| format!("state:{file_key}:{k}"))
                                .collect();
                            conflict = Some(StateConflict {
                                file_key: file_key.clone(),
                                path: file.path.clone(),
                                module_key: state_module_key.to_string(),
                                base: base.clone(),
                                engine: engine_data.clone(),
                                module: parsed.clone(),
                                engine_mtime_ms: engine_mtime,
                                module_mtime_ms: file.mtime_ms,
                                conflict_keys: conflict_keys.clone(),
                            });
                        }
                    }
                }
                _ => {
                    // Opaque content: both changed and differing => conflict
                    // unless within tolerance / base priority.
                    if derived && base_online {
                        self.save_state_authoritative(
                            state_module_key,
                            &file_key,
                            &file.path,
                            &engine_data,
                            engine_mtime,
                        )
                        .await?;
                    } else {
                        let tolerance_ms = (interval_secs as u64).saturating_mul(1500);
                        let delta = file.mtime_ms.abs_diff(engine_mtime);
                        if delta <= tolerance_ms {
                            if file.mtime_ms > engine_mtime {
                                authoritative = parsed.clone();
                                authoritative_mtime = now_ms() as u64;
                                self.save_state_authoritative(
                                    state_module_key,
                                    &file_key,
                                    &file.path,
                                    &authoritative,
                                    authoritative_mtime,
                                )
                                .await?;
                            } else {
                                self.save_state_authoritative(
                                    state_module_key,
                                    &file_key,
                                    &file.path,
                                    &engine_data,
                                    engine_mtime,
                                )
                                .await?;
                            }
                        } else {
                            let keys = vec![format!("state:{file_key}")];
                            conflict = Some(StateConflict {
                                file_key: file_key.clone(),
                                path: file.path.clone(),
                                module_key: state_module_key.to_string(),
                                base: base.clone(),
                                engine: engine_data.clone(),
                                module: parsed.clone(),
                                engine_mtime_ms: engine_mtime,
                                module_mtime_ms: file.mtime_ms,
                                conflict_keys: keys,
                            });
                        }
                    }
                }
            }
        }

        if let Some(c) = conflict {
            *pending_conflict = Some(c);
        }

        let (final_data, final_mtime, final_sha) = if pending_conflict.is_some() {
            let c = pending_conflict.as_ref().unwrap();
            (c.engine.clone(), c.engine_mtime_ms, c.engine.sha())
        } else {
            let data = authoritative;
            let sha = data.sha();
            (data, authoritative_mtime, sha)
        };
        let content_json = match &final_data {
            StateData::Object(map) => {
                let v = Value::Object(map.iter().map(|(k, v)| (k.clone(), v.clone())).collect());
                canonical_json(&v)
            }
            StateData::Opaque(b) => b.clone(),
        };
        let _ = caller;
        Ok(ConfigSyncFile {
            key: file_key,
            path: file.path.clone(),
            mtime_ms: final_mtime,
            base_sha256: final_sha,
            merge_patch_json: Vec::new(),
            content_json,
        })
    }

    // ── Request entry point ─────────────────────────────────────────────

    pub async fn process_request(
        &self,
        config_state: &Arc<StdMutex<ConfigState>>,
        caller_module: &str,
        request: &ModuleConfigSyncRequest,
        online: &HashSet<String>,
    ) -> (ModuleConfigSyncAck, Option<Prompt>) {
        if !request.module_name.trim().is_empty()
            && request.module_name.trim() != caller_module
        {
            return (
                ModuleConfigSyncAck {
                    request_id: request.request_id.clone(),
                    ok: false,
                    error: format!(
                        "module_name '{}' does not match connection '{caller_module}'",
                        request.module_name
                    ),
                    ..Default::default()
                },
                None,
            );
        }

        let config_dir = config_dir_of(config_state);
        let derived_from = crate::remote_modules::derived_from_for_alias(&config_dir, caller_module);
        let derived = derived_from.is_some();
        let settings_key =
            resolve_settings_key(derived_from.as_deref(), &request.settings_key, caller_module);
        let state_module_key = state_module_key(derived_from.as_deref(), caller_module);
        let interval_secs = config::effective_config_sync_interval_secs(
            config::get_config(config_state).config_sync_interval_secs,
        );
        let base_online = derived
            && (online.contains(&settings_key)
                || online.contains(&state_module_key)
                || online.contains(derived_from.as_deref().unwrap_or("")));

        let mut settings_conflict: Option<SettingsConflict> = None;
        let (auth_settings, auth_sha, auth_mtime) = if request.settings.is_some() {
            let settings_result = self
                .sync_settings(
                    config_state,
                    caller_module,
                    request,
                    &settings_key,
                    derived,
                    base_online,
                    interval_secs,
                    &mut settings_conflict,
                )
                .await;
            match settings_result {
                Ok(v) => v,
                Err(e) => {
                    return (
                        ModuleConfigSyncAck {
                            request_id: request.request_id.clone(),
                            ok: false,
                            error: e,
                            settings_key,
                            ..Default::default()
                        },
                        None,
                    );
                }
            }
        } else {
            // State-only sync: report the current authoritative settings
            // without touching or conflicting the settings section.
            let current = read_engine_section(config_state, &settings_key)
                .unwrap_or(Value::Object(Map::new()));
            let sha = sha_value(&current);
            let mtime = self
                .states
                .get_sync_meta(&settings_key, "settings")
                .await
                .ok()
                .flatten()
                .map(|m| m.mtime_ms)
                .unwrap_or_else(|| config_file_mtime_ms(config_state));
            (current, sha, mtime)
        };

        let mut state_conflicts: Vec<StateConflict> = Vec::new();
        let mut ack_states: Vec<ConfigSyncFile> = Vec::new();
        for file in &request.states {
            let mut conflict = None;
            match self
                .sync_one_state(
                    caller_module,
                    &state_module_key,
                    file,
                    derived,
                    base_online,
                    interval_secs,
                    &mut conflict,
                )
                .await
            {
                Ok(ack_file) => {
                    if let Some(c) = conflict {
                        state_conflicts.push(c);
                    }
                    ack_states.push(ack_file);
                }
                Err(e) => {
                    return (
                        ModuleConfigSyncAck {
                            request_id: request.request_id.clone(),
                            ok: false,
                            error: e,
                            settings_key,
                            ..Default::default()
                        },
                        None,
                    );
                }
            }
        }

        let mut conflict_keys: Vec<String> = Vec::new();
        if let Some(sc) = &settings_conflict {
            conflict_keys.extend(sc.conflict_keys.clone());
        }
        for c in &state_conflicts {
            conflict_keys.extend(c.conflict_keys.clone());
        }

        if !conflict_keys.is_empty() {
            let kind = if settings_conflict.is_some() {
                "settings"
            } else {
                "state"
            };
            let prompt_id =
                config_sync_prompt_id(&request.request_id, caller_module, kind);
            let pending = PendingConflict {
                prompt_id: prompt_id.clone(),
                module_name: caller_module.to_string(),
                request_id: request.request_id.clone(),
                settings_key: settings_key.clone(),
                derived,
                settings: settings_conflict,
                states: state_conflicts,
                conflict_keys: conflict_keys.clone(),
                created_at_ms: now_ms(),
            };
            let prompt = build_conflict_prompt(&pending);
            self.pending.lock().unwrap().insert(prompt_id, pending);
            let ack = ModuleConfigSyncAck {
                request_id: request.request_id.clone(),
                ok: true,
                error: String::new(),
                conflict: true,
                settings_key,
                settings_sha256: auth_sha,
                settings_mtime_ms: auth_mtime,
                settings_json: canonical_json(&auth_settings),
                states: ack_states,
                conflict_keys,
            };
            return (ack, Some(prompt));
        }

        let ack = ModuleConfigSyncAck {
            request_id: request.request_id.clone(),
            ok: true,
            error: String::new(),
            conflict: false,
            settings_key,
            settings_sha256: auth_sha,
            settings_mtime_ms: auth_mtime,
            settings_json: canonical_json(&auth_settings),
            states: ack_states,
            conflict_keys: Vec::new(),
        };
        (ack, None)
    }

    // ── Conflict resolution ─────────────────────────────────────────────

    fn take_pending(&self, prompt_id: &str) -> Option<PendingConflict> {
        self.pending.lock().unwrap().remove(prompt_id)
    }

    async fn resolve_pending(
        &self,
        config_state: &Arc<StdMutex<ConfigState>>,
        pending: PendingConflict,
        keep_module: bool,
    ) -> Result<ModuleConfigSyncAck, String> {
        let settings_key = pending.settings_key.clone();
        let mut ack_states: Vec<ConfigSyncFile> = Vec::new();
        let derived_from = if pending.derived {
            Some(settings_key.clone())
        } else {
            None
        };
        let state_module_key =
            state_module_key(derived_from.as_deref(), &pending.module_name);

        if let Some(sc) = &pending.settings {
            let (authoritative, mtime) = if keep_module {
                let now = now_ms() as u64;
                write_engine_section(config_state, &settings_key, sc.module.clone())?;
                self.save_settings_base(&settings_key, &sc.module, &sha_value(&sc.module), now)
                    .await?;
                (sc.module.clone(), now)
            } else {
                let mtime = sc.engine_mtime_ms;
                let sha = sha_value(&sc.engine);
                self.save_settings_base(&settings_key, &sc.engine, &sha, mtime)
                    .await?;
                (sc.engine.clone(), mtime)
            };
            for state_conflict in &pending.states {
                let (data, mtime) = if keep_module {
                    let now = now_ms() as u64;
                    self.save_state_authoritative(
                        &state_module_key,
                        &state_conflict.file_key,
                        &state_conflict.path,
                        &state_conflict.module,
                        now,
                    )
                    .await?;
                    (state_conflict.module.clone(), now)
                } else {
                    let mtime = state_conflict.engine_mtime_ms;
                    self.save_state_authoritative(
                        &state_module_key,
                        &state_conflict.file_key,
                        &state_conflict.path,
                        &state_conflict.engine,
                        mtime,
                    )
                    .await?;
                    (state_conflict.engine.clone(), mtime)
                };
                ack_states.push(state_file_from_data(
                    &state_conflict.file_key,
                    &state_conflict.path,
                    &data,
                    mtime,
                ));
            }
            let sha = sha_value(&authoritative);
            return Ok(ModuleConfigSyncAck {
                request_id: pending.request_id.clone(),
                ok: true,
                error: String::new(),
                conflict: false,
                settings_key,
                settings_sha256: sha,
                settings_mtime_ms: mtime,
                settings_json: canonical_json(&authoritative),
                states: ack_states,
                conflict_keys: Vec::new(),
            });
        }

        // State-only conflict.
        for state_conflict in &pending.states {
            let (data, mtime) = if keep_module {
                let now = now_ms() as u64;
                self.save_state_authoritative(
                    &state_module_key,
                    &state_conflict.file_key,
                    &state_conflict.path,
                    &state_conflict.module,
                    now,
                )
                .await?;
                (state_conflict.module.clone(), now)
            } else {
                let mtime = state_conflict.engine_mtime_ms;
                self.save_state_authoritative(
                    &state_module_key,
                    &state_conflict.file_key,
                    &state_conflict.path,
                    &state_conflict.engine,
                    mtime,
                )
                .await?;
                (state_conflict.engine.clone(), mtime)
            };
            ack_states.push(state_file_from_data(
                &state_conflict.file_key,
                &state_conflict.path,
                &data,
                mtime,
            ));
        }

        let engine_current = read_engine_section(config_state, &settings_key)
            .unwrap_or(Value::Object(Map::new()));
        let meta = self
            .states
            .get_sync_meta(&settings_key, "settings")
            .await?
            .map(|m| m.mtime_ms)
            .unwrap_or_else(|| config_file_mtime_ms(config_state));
        let sha = sha_value(&engine_current);
        Ok(ModuleConfigSyncAck {
            request_id: pending.request_id.clone(),
            ok: true,
            error: String::new(),
            conflict: false,
            settings_key,
            settings_sha256: sha,
            settings_mtime_ms: meta,
            settings_json: canonical_json(&engine_current),
            states: ack_states,
            conflict_keys: Vec::new(),
        })
    }

    /// Resolve a pending conflict from a `PromptResponse`. Returns the module
    /// name and ack to push when a pending conflict matched.
    pub async fn handle_prompt_response(
        &self,
        config_state: &Arc<StdMutex<ConfigState>>,
        prompt_id: &str,
        keep_module: bool,
    ) -> Result<Option<(String, ModuleConfigSyncAck)>, String> {
        let Some(pending) = self.take_pending(prompt_id) else {
            return Ok(None);
        };
        let module = pending.module_name.clone();
        let ack = self.resolve_pending(config_state, pending, keep_module).await?;
        Ok(Some((module, ack)))
    }

    /// Resolve via the control-surface query
    /// `config_sync_resolve {module_name, request_id?, keep}`.
    pub async fn resolve_by_query(
        &self,
        config_state: &Arc<StdMutex<ConfigState>>,
        module_name: &str,
        request_id: Option<&str>,
        keep_module: bool,
    ) -> Result<Option<(String, ModuleConfigSyncAck)>, String> {
        let key = {
            let pending = self.pending.lock().unwrap();
            pending
                .iter()
                .filter(|(_, p)| {
                    p.module_name == module_name
                        && request_id
                            .map(|rid| rid.trim().is_empty() || p.request_id == rid.trim())
                            .unwrap_or(true)
                })
                .max_by_key(|(_, p)| p.created_at_ms)
                .map(|(k, _)| k.clone())
        };
        let Some(key) = key else {
            return Ok(None);
        };
        self.handle_prompt_response(config_state, &key, keep_module)
            .await
    }

    /// Pending conflicts as JSON for `config_sync_conflicts`.
    pub fn list_pending(&self) -> Vec<Value> {
        let pending = self.pending.lock().unwrap();
        let mut out: Vec<Value> = pending
            .values()
            .map(|p| {
                json!({
                    "prompt_id": p.prompt_id,
                    "module_name": p.module_name,
                    "request_id": p.request_id,
                    "settings_key": p.settings_key,
                    "derived": p.derived,
                    "conflict_keys": p.conflict_keys,
                    "created_at_ms": p.created_at_ms,
                    "base_settings": p.settings.as_ref().map(|s| s.base.clone()),
                    "engine_settings": p.settings.as_ref().map(|s| s.engine.clone()),
                    "module_settings": p.settings.as_ref().map(|s| s.module.clone()),
                    "engine_mtime_ms": p.settings.as_ref().map(|s| s.engine_mtime_ms),
                    "module_mtime_ms": p.settings.as_ref().map(|s| s.module_mtime_ms),
                    "states": p.states.iter().map(|s| json!({
                        "file_key": s.file_key,
                        "module_key": s.module_key,
                        "path": s.path,
                        "base": s.base.json_value(),
                        "conflict_keys": s.conflict_keys,
                        "engine": s.engine.json_value(),
                        "module": s.module.json_value(),
                        "engine_mtime_ms": s.engine_mtime_ms,
                        "module_mtime_ms": s.module_mtime_ms,
                    })).collect::<Vec<_>>(),
                })
            })
            .collect();
        out.sort_by_key(|v| v.get("created_at_ms").and_then(|c| c.as_i64()).unwrap_or(0));
        out
    }

    /// Prompts for every pending conflict, replayed to newly connected UIs.
    pub fn pending_prompts(&self) -> Vec<Prompt> {
        self.pending
            .lock()
            .unwrap()
            .values()
            .map(build_conflict_prompt)
            .collect()
    }

    /// Control-surface `module_state_get`: stored state JSON/files metadata.
    pub async fn state_get(
        &self,
        config_state: &Arc<StdMutex<ConfigState>>,
        module_name: &str,
        file_key: Option<&str>,
    ) -> Result<Value, String> {
        let config_dir = config_dir_of(config_state);
        let derived_from = crate::remote_modules::derived_from_for_alias(&config_dir, module_name);
        let state_key = state_module_key(derived_from.as_deref(), module_name);
        let mut view = self.states.state_view(&state_key, file_key).await?;
        view["module_name"] = json!(module_name);
        view["state_module_key"] = json!(state_key);
        Ok(view)
    }
}

fn state_file_from_data(key: &str, path: &str, data: &StateData, mtime_ms: u64) -> ConfigSyncFile {
    ConfigSyncFile {
        key: key.to_string(),
        path: path.to_string(),
        mtime_ms,
        base_sha256: data.sha(),
        merge_patch_json: Vec::new(),
        content_json: data.bytes(),
    }
}

fn build_conflict_prompt(pending: &PendingConflict) -> Prompt {
    let mut details = format!(
        "Module '{}' and the engine both changed the shared config for '{}' (beyond the sync tolerance).\n\nConflicting keys:\n",
        pending.module_name, pending.settings_key
    );
    if let Some(sc) = &pending.settings {
        for key in &sc.conflict_keys {
            let engine_val = sc.engine.get(key).cloned().unwrap_or(Value::Null);
            let module_val = sc.module.get(key).cloned().unwrap_or(Value::Null);
            details.push_str(&format!(
                "  - {key}\n      engine: {}\n      module: {}\n",
                serde_json::to_string(&engine_val).unwrap_or_default(),
                serde_json::to_string(&module_val).unwrap_or_default(),
            ));
        }
    }
    for sc in &pending.states {
        for key in &sc.conflict_keys {
            details.push_str(&format!(
                "  - {key}\n      engine: {}\n      module: {}\n",
                serde_json::to_string(&sc.engine.json_value()).unwrap_or_default(),
                serde_json::to_string(&sc.module.json_value()).unwrap_or_default(),
            ));
        }
    }
    Prompt {
        prompt_id_uuid7: pending.prompt_id.clone(),
        prompt: format!(
            "Config sync conflict for '{}' ({})",
            pending.module_name, pending.settings_key
        ),
        details,
        yes_dialog: "Keep engine".to_string(),
        no_dialog: "Keep module".to_string(),
        timeout: 0,
        origin: "engine".to_string(),
        origin_uuid7: String::new(),
        instructions: "Choose which side should win. 'Keep engine' keeps the engine's authoritative settings/state; 'Keep module' applies the module's version.".to_string(),
        link: String::new(),
        input_label: String::new(),
        prompt_type: PromptType::Boolean as i32,
        fields: Vec::new(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn merge_patch_rfc7396_cases() {
        let target = json!({"a": "b", "c": {"d": "e", "f": "g"}});
        let patch = json!({"a": "z", "c": {"f": null}});
        assert_eq!(merge_patch(&target, &patch), json!({"a": "z", "c": {"d": "e"}}));
        assert_eq!(merge_patch(&json!({"a": "b"}), &json!({"a": null})), json!({}));
        // Non-object patch replaces.
        assert_eq!(merge_patch(&json!({"a": 1}), &json!([1, 2])), json!([1, 2]));
        assert_eq!(merge_patch(&json!({"a": 1}), &json!("x")), json!("x"));
    }

    #[test]
    fn diff_merge_patch_round_trips_apply() {
        let base = json!({"a": 1, "b": {"x": 1, "y": 2}, "gone": true});
        let current = json!({"a": 1, "b": {"x": 2, "z": 3}});
        let patch = diff_merge_patch(&base, &current);
        assert_eq!(merge_patch(&base, &patch), current);
        assert_eq!(diff_merge_patch(&base, &base), json!({}));
        assert_eq!(
            merge_patch(&json!({"a": 1}), &diff_merge_patch(&json!({"a": 1}), &json!({"a": 2}))),
            json!({"a": 2})
        );
    }

    #[test]
    fn sanitize_strips_connection_keys_but_keeps_module_specific() {
        let raw = json!({
            "ip": "1.2.3.4",
            "port": 1234,
            "pin": 999,
            "module_name": "fish",
            "position": "inprocess",
            "priority": 100,
            "engine_ip": "x",
            "engine_port": 1,
            "module_specific": {"token": "keep", "port": 1},
            "enabled": true,
        });
        let clean = sanitize_settings(&raw);
        assert_eq!(
            clean,
            json!({"module_specific": {"token": "keep", "port": 1}, "enabled": true})
        );
    }

    #[test]
    fn resolve_settings_key_prefers_derived_then_requested_then_name() {
        assert_eq!(resolve_settings_key(Some("fish"), "other", "rig-fish"), "fish");
        assert_eq!(resolve_settings_key(None, "shared-fish", "rig-fish"), "shared-fish");
        assert_eq!(resolve_settings_key(None, "port", "fish"), "fish");
        assert_eq!(resolve_settings_key(None, "bad/key", "fish"), "fish");
        assert!(!valid_settings_key("profiles"));
        assert!(valid_settings_key("engine"));
    }

    #[test]
    fn prompt_ids_helpers() {
        assert_eq!(
            config_sync_prompt_id("", "fish", "settings"),
            "config-sync:fish:settings"
        );
        assert_eq!(
            config_sync_prompt_id("req1", "fish", "settings"),
            "config-sync:req1:settings"
        );
        assert!(is_config_sync_prompt_id(&config_sync_prompt_id("r", "m", "state")));
        assert_eq!(
            parse_config_sync_prompt_id("config-sync:req1:settings"),
            Some(("req1", "settings"))
        );
        assert!(!is_config_sync_prompt_id("prompt-1"));
    }

    #[test]
    fn effective_interval_defaults_to_300() {
        assert_eq!(crate::config::effective_config_sync_interval_secs(0), 300);
        assert_eq!(crate::config::effective_config_sync_interval_secs(42), 42);
    }

    #[test]
    fn patch_is_empty_detects_blank_and_empty_object() {
        assert!(patch_is_empty(b""));
        assert!(patch_is_empty(b"{}"));
        assert!(patch_is_empty(b"null"));
        assert!(!patch_is_empty(br#"{"a":1}"#));
        assert!(!patch_is_empty(br#"{"a":null}"#));
    }


    // ── Integration-style tests using a temp config + real state DB ─────

    use crate::config::{Config, ConfigState, backfill_config_defaults, get_config, update_config};
    use crate::module_states::ModuleStates;

    async fn temp_env() -> (
        std::path::PathBuf,
        Arc<StdMutex<ConfigState>>,
        SharedConfigSync,
    ) {
        let dir = std::env::temp_dir().join(format!("ckt-csync-{}", uuid::Uuid::now_v7()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("config.json");
        let content = r#"{"timeline_database_location":"./t.db","timeline_database_backup_location":"./b.db","port":9734}"#;
        std::fs::write(&path, content).unwrap();
        let cfg: Config = serde_json::from_str(content).unwrap();
        let state = Arc::new(StdMutex::new(ConfigState {
            path,
            last_size: content.len() as u32,
            last_modified: None,
            config: cfg,
            pin: 0,
            jwt_secret: String::new(),
        }));
        let db_path = dir.join("module_states.db");
        let states = ModuleStates::open(&db_path).await.unwrap();
        let manager = Arc::new(ConfigSyncManager::new(Arc::new(states)));
        (dir, state, manager)
    }

    fn settings_req(
        caller: &str,
        request_id: &str,
        base_sha: &str,
        patch: Option<Value>,
        content: Value,
        mtime_ms: u64,
    ) -> ModuleConfigSyncRequest {
        ModuleConfigSyncRequest {
            request_id: request_id.to_string(),
            module_name: caller.to_string(),
            settings_key: String::new(),
            settings: Some(ConfigSyncFile {
                key: "settings".to_string(),
                path: "config.json".to_string(),
                mtime_ms,
                base_sha256: base_sha.to_string(),
                merge_patch_json: patch
                    .map(|p| serde_json::to_vec(&p).unwrap())
                    .unwrap_or_default(),
                content_json: serde_json::to_vec(&content).unwrap(),
            }),
            states: Vec::new(),
        }
    }

    fn state_req(
        caller: &str,
        request_id: &str,
        states: Vec<ConfigSyncFile>,
    ) -> ModuleConfigSyncRequest {
        ModuleConfigSyncRequest {
            request_id: request_id.to_string(),
            module_name: caller.to_string(),
            settings_key: String::new(),
            settings: None,
            states,
        }
    }

    fn state_file(key: &str, base_sha: &str, content: Value, mtime_ms: u64) -> ConfigSyncFile {
        ConfigSyncFile {
            key: key.to_string(),
            path: format!("{key}.json"),
            mtime_ms,
            base_sha256: base_sha.to_string(),
            merge_patch_json: Vec::new(),
            content_json: serde_json::to_vec(&content).unwrap(),
        }
    }

    async fn open_manager(dir: &std::path::Path) -> Arc<ConfigSyncManager> {
        let states = ModuleStates::open(&dir.join("module_states.db")).await.unwrap();
        Arc::new(ConfigSyncManager::new(Arc::new(states)))
    }

    #[test]
    fn config_extra_sections_survive_backfill_and_update() {
        let dir = std::env::temp_dir().join(format!("ckt-extra-{}", uuid::Uuid::now_v7()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("config.json");
        let content = r#"{
            "timeline_database_location":"./t.db",
            "timeline_database_backup_location":"./b.db",
            "port":9734,
            "fish":{"enabled":true},
            "unknown_section":{"x":1}
        }"#;
        std::fs::write(&path, content).unwrap();
        let cfg: Config = serde_json::from_str(content).unwrap();
        let state = Arc::new(StdMutex::new(ConfigState {
            path: path.clone(),
            last_size: content.len() as u32,
            last_modified: None,
            config: cfg,
            pin: 0,
            jwt_secret: String::new(),
        }));
        backfill_config_defaults(&state);
        update_config(&state, |cfg| {
            cfg.command_token = "?".to_string();
        });
        let raw: Value = serde_json::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
        assert_eq!(raw["fish"], json!({"enabled": true}));
        assert_eq!(raw["unknown_section"], json!({"x": 1}));
        assert_eq!(raw["config_sync_interval_secs"], 300);
        assert_eq!(raw["command_token"], "?");
        let cfg = get_config(&state);
        assert_eq!(cfg.extra.get("fish"), Some(&json!({"enabled": true})));
        assert_eq!(cfg.config_sync_interval_secs, 300);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn settings_initial_incremental_and_no_change() {
        let (dir, state, mgr) = temp_env().await;
        let online = HashSet::new();
        let req = settings_req(
            "fish",
            "r1",
            "",
            None,
            json!({"enabled": true, "ip": "1.2.3.4", "module_specific": {"a": 1}}),
            100,
        );
        let (ack1, prompt) = mgr.process_request(&state, "fish", &req, &online).await;
        assert!(ack1.ok && !ack1.conflict, "err={}", ack1.error);
        assert!(prompt.is_none());
        assert_eq!(ack1.settings_key, "fish");
        assert_eq!(
            get_config(&state).extra.get("fish"),
            Some(&json!({"enabled": true, "module_specific": {"a": 1}}))
        );

        let req2 = settings_req(
            "fish",
            "r2",
            &ack1.settings_sha256,
            Some(json!({"enabled": false, "added": 2})),
            json!({"enabled": false, "added": 2, "module_specific": {"a": 1}}),
            200,
        );
        let (ack2, prompt) = mgr.process_request(&state, "fish", &req2, &online).await;
        assert!(ack2.ok && !ack2.conflict, "err={}", ack2.error);
        assert!(prompt.is_none());
        assert_ne!(ack2.settings_sha256, ack1.settings_sha256);
        let current: Value = serde_json::from_slice(&ack2.settings_json).unwrap();
        assert_eq!(
            current,
            json!({"enabled": false, "added": 2, "module_specific": {"a": 1}})
        );
        assert_eq!(get_config(&state).extra.get("fish"), Some(&current));

        let req3 = settings_req(
            "fish",
            "r3",
            &ack2.settings_sha256,
            Some(json!({})),
            current.clone(),
            300,
        );
        let (ack3, prompt) = mgr.process_request(&state, "fish", &req3, &online).await;
        assert!(ack3.ok && !ack3.conflict);
        assert!(prompt.is_none());
        assert_eq!(ack3.settings_sha256, ack2.settings_sha256);
        assert_eq!(ack3.settings_mtime_ms, ack2.settings_mtime_ms);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn settings_conflict_prompt_and_resolution_keep_module_or_engine() {
        let (dir, state, mgr) = temp_env().await;
        let online = HashSet::new();
        let req = settings_req("fish", "r1", "", None, json!({"a": 1}), 100);
        let (ack1, _) = mgr.process_request(&state, "fish", &req, &online).await;
        assert!(ack1.ok);

        // Engine section changes externally.
        update_config(&state, |cfg| {
            cfg.extra.insert("fish".to_string(), json!({"a": 2}));
        });
        // Module also changes same key with an old mtime (beyond tolerance).
        let req2 = settings_req(
            "fish",
            "conflict-req",
            &ack1.settings_sha256,
            Some(json!({"a": 3})),
            json!({"a": 3}),
            1,
        );
        let (ack2, prompt) = mgr.process_request(&state, "fish", &req2, &online).await;
        assert!(ack2.ok && ack2.conflict);
        assert_eq!(ack2.conflict_keys, vec!["a".to_string()]);
        let prompt = prompt.expect("conflict must emit a prompt");
        assert_eq!(prompt.prompt_id_uuid7, "config-sync:conflict-req:settings");
        assert_eq!(prompt.origin, "engine");
        assert_eq!(prompt.yes_dialog, "Keep engine");
        assert_eq!(prompt.no_dialog, "Keep module");
        assert!(prompt.details.contains("engine") && prompt.details.contains("module"));
        assert_eq!(get_config(&state).extra.get("fish"), Some(&json!({"a": 2})));
        assert_eq!(mgr.list_pending().len(), 1);

        // Keep module => module value becomes authoritative.
        let resolved = mgr
            .handle_prompt_response(&state, &prompt.prompt_id_uuid7, true)
            .await
            .unwrap()
            .expect("pending matched");
        assert_eq!(resolved.0, "fish");
        assert!(!resolved.1.conflict && resolved.1.ok);
        assert_eq!(
            serde_json::from_slice::<Value>(&resolved.1.settings_json).unwrap(),
            json!({"a": 3})
        );
        assert_eq!(get_config(&state).extra.get("fish"), Some(&json!({"a": 3})));
        assert!(mgr.list_pending().is_empty());

        // Another conflict, keep engine.
        update_config(&state, |cfg| {
            cfg.extra.insert("fish".to_string(), json!({"a": 4}));
        });
        let req3 = settings_req("fish", "conflict-req2", &resolved.1.settings_sha256, Some(json!({"a": 5})), json!({"a": 5}), 1);
        let (ack3, prompt3) = mgr.process_request(&state, "fish", &req3, &online).await;
        assert!(ack3.conflict);
        let prompt3 = prompt3.unwrap();
        let resolved3 = mgr
            .handle_prompt_response(&state, &prompt3.prompt_id_uuid7, false)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            serde_json::from_slice::<Value>(&resolved3.1.settings_json).unwrap(),
            json!({"a": 4})
        );
        assert_eq!(get_config(&state).extra.get("fish"), Some(&json!({"a": 4})));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn settings_tolerance_newer_module_wins_without_prompt() {
        let (dir, state, mgr) = temp_env().await;
        let online = HashSet::new();
        let req = settings_req("fish", "r1", "", None, json!({"a": 1}), 100);
        let (ack1, _) = mgr.process_request(&state, "fish", &req, &online).await;
        update_config(&state, |cfg| {
            cfg.extra.insert("fish".to_string(), json!({"a": 2}));
        });
        let future = now_ms() as u64 + 60_000;
        let req2 = settings_req(
            "fish",
            "r2",
            &ack1.settings_sha256,
            Some(json!({"a": 3})),
            json!({"a": 3}),
            future,
        );
        let (ack2, prompt) = mgr.process_request(&state, "fish", &req2, &online).await;
        assert!(ack2.ok && !ack2.conflict);
        assert!(prompt.is_none());
        assert_eq!(
            serde_json::from_slice::<Value>(&ack2.settings_json).unwrap(),
            json!({"a": 3})
        );
        assert_eq!(get_config(&state).extra.get("fish"), Some(&json!({"a": 3})));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn derived_alias_uses_base_settings_and_state_keys_with_base_priority() {
        let (dir, state, mgr) = temp_env().await;
        crate::remote_modules::put_record(
            &dir,
            "rig-fish",
            crate::remote_modules::RemoteModuleRecord {
                node_id: "node-1".to_string(),
                source_module_name: "fish".to_string(),
                system_name: "rig".to_string(),
                autostart: false,
                manifest: json!({}),
                derived_from: "fish".to_string(),
            },
        )
        .unwrap();
        let online = HashSet::new();
        let req = settings_req("fish", "r1", "", None, json!({"a": 1}), 100);
        let (ack1, _) = mgr.process_request(&state, "fish", &req, &online).await;
        assert!(ack1.ok);
        // Derived alias requests a different settings_key; base wins.
        let mut req_alias = settings_req(
            "rig-fish",
            "r2",
            &ack1.settings_sha256,
            Some(json!({"a": 9})),
            json!({"a": 9}),
            100,
        );
        req_alias.settings_key = "other".to_string();
        // Engine changed externally; base module is online => base snapshot wins.
        update_config(&state, |cfg| {
            cfg.extra.insert("fish".to_string(), json!({"a": 2}));
        });
        let mut online_with_base = HashSet::new();
        online_with_base.insert("fish".to_string());
        let (ack2, prompt) = mgr
            .process_request(&state, "rig-fish", &req_alias, &online_with_base)
            .await;
        assert!(ack2.ok && !ack2.conflict);
        assert!(prompt.is_none());
        assert_eq!(ack2.settings_key, "fish");
        assert_eq!(
            serde_json::from_slice::<Value>(&ack2.settings_json).unwrap(),
            json!({"a": 2})
        );
        // Shared state from the derived alias is stored under the base key.
        let req_state = state_req(
            "rig-fish",
            "r3",
            vec![state_file("state", "", json!({"u": 1}), 100)],
        );
        let (ack3, _) = mgr.process_request(&state, "rig-fish", &req_state, &online).await;
        assert!(ack3.ok);
        let rows = mgr.states.get_state_rows("fish", "state").await.unwrap();
        assert_eq!(rows.get("u"), Some(&json!(1)));
        let view = mgr.state_get(&state, "rig-fish", None).await.unwrap();
        assert_eq!(view["state_module_key"], "fish");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn state_row_level_sync_opaque_and_reconnect_authoritative() {
        let (dir, state, mgr) = temp_env().await;
        let online = HashSet::new();
        let req = state_req(
            "fish",
            "s1",
            vec![state_file(
                "state",
                "",
                json!({"u1": {"score": 1}, "u2": {"score": 2}}),
                100,
            )],
        );
        let (ack1, _) = mgr.process_request(&state, "fish", &req, &online).await;
        assert!(ack1.ok);
        let mut rows = mgr.states.get_state_rows("fish", "state").await.unwrap();
        assert_eq!(rows.len(), 2);
        let base1 = ack1.states[0].base_sha256.clone();

        // Incremental: u1 deleted, u2 updated, u3 added.
        let mut f2 = state_file(
            "state",
            &base1,
            json!({"u2": {"score": 9}, "u3": {"score": 3}}),
            200,
        );
        f2.merge_patch_json = serde_json::to_vec(&json!({"u1": null, "u2": {"score": 9}, "u3": {"score": 3}})).unwrap();
        let req2 = state_req("fish", "s2", vec![f2]);
        let (ack2, _) = mgr.process_request(&state, "fish", &req2, &online).await;
        assert!(ack2.ok && !ack2.conflict);
        rows = mgr.states.get_state_rows("fish", "state").await.unwrap();
        assert!(!rows.contains_key("u1"));
        assert_eq!(rows.get("u2"), Some(&json!({"score": 9})));
        assert_eq!(rows.get("u3"), Some(&json!({"score": 3})));
        let base2 = ack2.states[0].base_sha256.clone();

        // Opaque file stored raw in module_state_files.
        let mut opaque = state_file("blob", "", json!([1, 2, 3]), 50);
        // state_file serialises JSON; the stored bytes are canonical JSON bytes.
        opaque.content_json = b"[1,2,3]".to_vec();
        let req_opaque = state_req("fish", "s3", vec![opaque]);
        let (ack_opaque, _) = mgr.process_request(&state, "fish", &req_opaque, &online).await;
        assert!(ack_opaque.ok);
        let stored = mgr.states.get_file("fish", "blob").await.unwrap().unwrap();
        assert_eq!(stored.content, b"[1,2,3]");

        // Engine rows changed externally; module reconnects with old base/content.
        let mut external = rows.clone();
        external.insert("u9".to_string(), json!({"score": 99}));
        mgr.states
            .apply_state_rows("fish", "state", &external, 999, now_ms())
            .await
            .unwrap();
        let req_reconnect = state_req(
            "fish",
            "s4",
            vec![state_file(
                "state",
                &base2,
                json!({"u2": {"score": 9}, "u3": {"score": 3}}),
                200,
            )],
        );
        let (ack_reconnect, prompt) = mgr
            .process_request(&state, "fish", &req_reconnect, &online)
            .await;
        assert!(ack_reconnect.ok && !ack_reconnect.conflict);
        assert!(prompt.is_none());
        let authoritative: Value = serde_json::from_slice(&ack_reconnect.states[0].content_json).unwrap();
        assert_eq!(authoritative.get("u9"), Some(&json!({"score": 99})));

        // Both changed the same entry key beyond tolerance -> conflict.
        let cur_base = ack_reconnect.states[0].base_sha256.clone();
        let mut external2 = external.clone();
        external2.insert("u2".to_string(), json!({"score": 88}));
        mgr.states
            .apply_state_rows("fish", "state", &external2, 1000, now_ms())
            .await
            .unwrap();
        let mut conflict_file = state_file(
            "state",
            &cur_base,
            json!({"u2": {"score": 77}, "u3": {"score": 3}, "u9": {"score": 99}}),
            1,
        );
        conflict_file.merge_patch_json = serde_json::to_vec(&json!({"u2": {"score": 77}})).unwrap();
        let req_conflict = state_req("fish", "s5", vec![conflict_file]);
        let (ack_conflict, prompt) = mgr
            .process_request(&state, "fish", &req_conflict, &online)
            .await;
        assert!(ack_conflict.conflict);
        assert!(ack_conflict
            .conflict_keys
            .iter()
            .any(|k| k == "state:state:u2"));
        let prompt = prompt.unwrap();
        assert_eq!(prompt.prompt_id_uuid7, "config-sync:s5:state");
        let resolved = mgr
            .handle_prompt_response(&state, &prompt.prompt_id_uuid7, true)
            .await
            .unwrap()
            .unwrap();
        assert!(resolved.1.states[0].content_json.windows(2).count() > 0);
        let rows = mgr.states.get_state_rows("fish", "state").await.unwrap();
        assert_eq!(rows.get("u2"), Some(&json!({"score": 77})));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn manager_state_db_persists_across_restart() {
        let dir = std::env::temp_dir().join(format!("ckt-csync-restart-{}", uuid::Uuid::now_v7()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("config.json");
        let content = r#"{"timeline_database_location":"./t.db","timeline_database_backup_location":"./b.db","port":9734}"#;
        std::fs::write(&path, content).unwrap();
        let cfg: Config = serde_json::from_str(content).unwrap();
        let state = Arc::new(StdMutex::new(ConfigState {
            path: path.clone(),
            last_size: content.len() as u32,
            last_modified: None,
            config: cfg,
            pin: 0,
            jwt_secret: String::new(),
        }));
        let online = HashSet::new();
        {
            let mgr = open_manager(&dir).await;
            let req = state_req(
                "fish",
                "p1",
                vec![state_file("state", "", json!({"u1": {"v": 1}}), 10)],
            );
            let (ack, _) = mgr.process_request(&state, "fish", &req, &online).await;
            assert!(ack.ok);
        }
        let mgr2 = open_manager(&dir).await;
        let rows = mgr2.states.get_state_rows("fish", "state").await.unwrap();
        assert_eq!(rows.get("u1"), Some(&json!({"v": 1})));
        let req2 = state_req(
            "fish",
            "p2",
            vec![state_file("state", "", json!({"u1": {"v": 1}}), 10)],
        );
        let (ack2, _) = mgr2.process_request(&state, "fish", &req2, &online).await;
        assert!(ack2.ok);
        assert_eq!(
            serde_json::from_slice::<Value>(&ack2.states[0].content_json).unwrap(),
            json!({"u1": {"v": 1}})
        );
        let _ = std::fs::remove_dir_all(&dir);
    }
}
