//! Engine-owned module profiles.
//!
//! A profile is a named set of modules. Once per `stream_live_check_secs`, the
//! reconcile loop makes the running set match the active profile: modules in the
//! profile that are not running are started, and modules running that are not in
//! it are stopped. Control surfaces are never stopped here, so the operator can
//! never lock themselves out. `not_live` / `currently_live` are reserved and
//! auto-selected by stream liveness; custom profiles are a manual override. See
//! [`crate::config::ProfilesConfig`] for the persisted shape.

use std::collections::HashSet;
use std::sync::{Arc, Mutex};

use crate::auth::AuthStore;
use crate::config::{self, ConfigState, ProfilesConfig};
use crate::module_manager::ModuleRegistry;
use crate::module_registry::ModuleRegistryPersistence;
use crate::queries;
use crate::{EngineState, SharedSupervisor};

/// One reconcile pass. Reads/prunes/seeds the profiles in config.json, then
/// starts/stops discovered modules to match the active profile. Persists only
/// when a migration (seed/prune/active reset) actually changed something.
/// Per-module start backoff, persisted across reconcile ticks so a module that
/// keeps failing to come up (crashes, or a port conflict like a stale web-chat)
/// is retried with exponential backoff instead of every tick. This also stops
/// the terminal-window spam that re-opening term-chat caused.
#[derive(Default)]
pub struct ReconcileState {
    /// name -> (last start attempt, consecutive failed attempts)
    attempts: std::collections::HashMap<String, (std::time::Instant, u32)>,
    /// Effective active profile name from the previous tick; used to detect
    /// profile switches and clear manual-running overrides.
    last_active_profile: Option<String>,
}

const RETRY_BASE_SECS: u64 = 15;
const RETRY_MAX_SECS: u64 = 300;

fn retry_cooldown_secs(fails: u32) -> u64 {
    RETRY_BASE_SECS
        .saturating_mul(1u64 << fails.min(5))
        .min(RETRY_MAX_SECS)
}

/// Module names known to the engine beyond filesystem discovery: modules
/// registered in `modules.json` and modules with live sessions. Child modules
/// such as `event-display` live here because their parent launches them rather
/// than the engine discovering their manifest.
fn extra_known_names(
    module_registry: &ModuleRegistryPersistence,
    auth_store: &AuthStore,
) -> HashSet<String> {
    let mut known: HashSet<String> = module_registry
        .values()
        .into_iter()
        .map(|m| m.name)
        .collect();
    known.extend(auth_store.values().into_iter().map(|s| s.module_name));
    known
}

fn builtin_control(name: &str) -> bool {
    crate::builtin_core_permissions(name)
        .iter()
        .any(|p| *p == crate::PERM_SURFACE_CONTROL)
}

pub fn reconcile_tick(
    supervisor: &SharedSupervisor,
    auth_store: &AuthStore,
    config_state: &Arc<Mutex<ConfigState>>,
    discovered_registry: &Arc<Mutex<ModuleRegistry>>,
    module_registry: &ModuleRegistryPersistence,
    ui_state: &Arc<Mutex<EngineState>>,
    state: &mut ReconcileState,
    any_live: bool,
) {
    let config_dir = {
        let state = config_state.lock().unwrap();
        state
            .path
            .parent()
            .unwrap_or(std::path::Path::new("."))
            .to_path_buf()
    };
    let cfg_snapshot = config::get_config(config_state);
    let suppressed =
        crate::remote_modules::superseded_local_sources(&config_dir, &cfg_snapshot);

    // Snapshot discovery (name, autostart, live_only, is_control) once; never
    // hold the registry lock while spawning, since start_module re-locks it.
    let (modules, known): (Vec<(String, bool, bool, bool, bool, bool)>, HashSet<String>) = {
        let reg = discovered_registry.lock().unwrap();
        let mut modules = Vec::new();
        let mut known = HashSet::new();
        for (name, m) in reg.iter() {
            if suppressed.contains(name) {
                continue;
            }
            known.insert(name.clone());
            let control = m.manifest.capabilities == "control"
                || m.manifest.kind == "tui"
                || m.manifest.permissions.iter().any(|p| p == "surface:control");
            let adapter = m.manifest.is_adapter();
            modules.push((
                name.clone(),
                m.manifest.autostart,
                m.manifest.live_only,
                control,
                adapter,
                m.manifest.terminal,
            ));
        }
        known.extend(extra_known_names(module_registry, auth_store));
        for name in &suppressed {
            known.remove(name);
        }
        (modules, known)
    };

    // Control surfaces and interactive terminal modules cannot be managed by
    // profiles. Adapters CAN be (an operator may omit one platform).
    let mut locked: HashSet<String> = modules
        .iter()
        .filter(|(_, _, _, control, _adapter, terminal)| *control || *terminal)
        .map(|(n, _, _, _, _, _)| n.clone())
        .collect();
    locked.extend(known.iter().filter(|n| builtin_control(n)).cloned());
    // Adapters are profile-managed now; collect them so the one-time migration
    // can re-add them to the reserved profiles (they used to be force-run).
    let adapters: HashSet<String> = modules
        .iter()
        .filter(|(_, _, _, _, adapter, _)| *adapter)
        .map(|(n, _, _, _, _, _)| n.clone())
        .collect();
    let seed_tuples: Vec<(String, bool, bool)> = modules
        .iter()
        .filter(|(_, _, _, control, _adapter, terminal)| !(*control || *terminal))
        .map(|(n, a, l, _, _, _)| (n.clone(), *a, *l))
        .collect();

    // Apply migrations on a fresh read; persist only when they change anything.
    let mut cfg = config::get_config(config_state);
    let mut changed = cfg.profiles.prune_unknown(&known);
    changed |= cfg.profiles.exclude_modules(&locked);
    changed |= cfg.profiles.seed_if_needed(&seed_tuples);
    changed |= cfg.profiles.restore_adapters_once(&adapters);
    changed |= cfg.profiles.normalize_styles();
    if cfg.profiles.active != "auto" && !cfg.profiles.custom.contains_key(&cfg.profiles.active) {
        cfg.profiles.active = "auto".to_string();
        changed = true;
    }
    if changed {
        let known = known.clone();
        let seed_tuples = seed_tuples.clone();
        let locked = locked.clone();
        let adapters = adapters.clone();
        config::update_config(config_state, move |c| {
            c.profiles.prune_unknown(&known);
            c.profiles.exclude_modules(&locked);
            c.profiles.seed_if_needed(&seed_tuples);
            c.profiles.restore_adapters_once(&adapters);
            c.profiles.normalize_styles();
            if c.profiles.active != "auto" && !c.profiles.custom.contains_key(&c.profiles.active) {
                c.profiles.active = "auto".to_string();
            }
        });
        cfg = config::get_config(config_state);
    }

    let active = cfg.profiles.active_name(any_live);
    if let Some(prev) = state.last_active_profile.as_deref()
        && prev != active
    {
        supervisor.lock().unwrap().clear_all_manual_running();
    }
    state.last_active_profile = Some(active.clone());
    let desired = cfg.profiles.desired_modules(any_live);

    // A module counts as "running" if the engine owns a live child OR it already
    // holds a live authenticated session. Terminal-launched modules (term-chat)
    // and modules left over from a previous engine instance stay connected
    // without a tracked child; spawning another copy would create a duplicate
    // that fights the existing connection in an eviction/reconnect loop.
    let connected: HashSet<String> = auth_store
        .values()
        .into_iter()
        .filter(|s| s.shutdown_at.is_none())
        .map(|s| s.module_name)
        .collect();

    for (name, _, _, control, _adapter, terminal) in modules {
        // Control surfaces are how the operator reaches the engine; interactive
        // TERMINAL modules (term-chat) are user-launched. Never auto-start or
        // stop either from the reconcile loop — re-opening term-chat stole focus
        // from the operator, and stopping a control surface locks them out.
        if control || terminal {
            continue;
        }
        // A manual restart owns this module's lifecycle right now; do not
        // race it by starting or stopping during stop/rebuild/relaunch.
        if queries::module_restarting(supervisor, &name) {
            continue;
        }
        let running = queries::module_running(supervisor, &name)
            || queries::module_building(supervisor, &name)
            || connected.contains(&name);
        // A manual restart implies "launch and keep running": treat it as
        // wanted even if the active profile/live_only state says otherwise.
        let want = desired.contains(&name) || queries::module_manually_running(supervisor, &name);
        if running {
            // It came up: clear any backoff so a future exit starts fresh.
            state.attempts.remove(&name);
            if !want {
                queries::stop_module(supervisor, &name);
                crate::log_event_broadcast(
                    ui_state,
                    format!("[profiles] {active}: stopped {name}"),
                );
            }
            continue;
        }
        if !want {
            continue;
        }
        // Not running but desired: start, subject to the per-module backoff so a
        // module that keeps failing is not respawned every tick.
        let now = std::time::Instant::now();
        let fails = state.attempts.get(&name).map(|(_, f)| *f).unwrap_or(0);
        if let Some((last, f)) = state.attempts.get(&name).copied() {
            if now.duration_since(last) < std::time::Duration::from_secs(retry_cooldown_secs(f)) {
                continue;
            }
        }
        let result = queries::start_module(
            supervisor,
            config_state,
            discovered_registry,
            ui_state,
            &name,
            None,
            false,
        );
        match result {
            Ok(_) => crate::log_event_broadcast(
                ui_state,
                format!("[profiles] {active}: started {name}"),
            ),
            Err(e) => crate::log_event_broadcast(
                ui_state,
                format!("[profiles] start {name} failed: {e}"),
            ),
        }
        state
            .attempts
            .insert(name.clone(), (now, fails.saturating_add(1)));
    }
}

fn success(value: serde_json::Value) -> queries::QueryOutcome {
    queries::QueryOutcome {
        success: true,
        result_blob: value.to_string().into_bytes(),
        error: String::new(),
    }
}

fn denied(msg: impl Into<String>) -> queries::QueryOutcome {
    queries::QueryOutcome {
        success: false,
        result_blob: Vec::new(),
        error: msg.into(),
    }
}

fn payload_str(sql: &str, key: &str) -> String {
    serde_json::from_str::<serde_json::Value>(sql)
        .ok()
        .and_then(|v| v.get(key).and_then(|x| x.as_str()).map(str::to_string))
        .unwrap_or_default()
}

fn payload_vec(sql: &str, key: &str) -> Vec<String> {
    serde_json::from_str::<serde_json::Value>(sql)
        .ok()
        .and_then(|v| {
            v.get(key).and_then(|x| x.as_array()).map(|arr| {
                arr.iter()
                    .filter_map(|e| e.as_str().map(str::to_string))
                    .collect()
            })
        })
        .unwrap_or_default()
}

fn read_profiles(config_state: &Arc<Mutex<ConfigState>>) -> ProfilesConfig {
    config::refresh_config(config_state);
    let mut p = config::get_config(config_state).profiles;
    // Fill/migrate display styles on read so UIs see the current off/live colors
    // even before the reconcile persists the migration.
    p.normalize_styles();
    p
}

/// Read/validate on the fresh config, then persist the mutation atomically.
fn mutate<F>(config_state: &Arc<Mutex<ConfigState>>, f: F) -> queries::QueryOutcome
where
    F: FnOnce(&mut ProfilesConfig) -> Result<(), String>,
{
    let mut cfg = {
        config::refresh_config(config_state);
        config::get_config(config_state)
    };
    if let Err(e) = f(&mut cfg.profiles) {
        return denied(e);
    }
    let profiles = cfg.profiles.clone();
    config::update_config(config_state, move |c| c.profiles = profiles);
    success(serde_json::json!({ "ok": true }))
}

/// `profile_list`: all profiles plus the configured and effective active name.
/// Open to every authenticated module (read-only control metadata).
pub fn profile_list(
    config_state: &Arc<Mutex<ConfigState>>,
    any_live: bool,
) -> queries::QueryOutcome {
    let p = read_profiles(config_state);
    let profiles: Vec<serde_json::Value> = p
        .names()
        .into_iter()
        .map(|name| {
            let def = p.def(&name);
            serde_json::json!({
                "name": name,
                "reserved": ProfilesConfig::is_reserved(&name),
                "abbr": def.map(|d| d.abbr.clone()).unwrap_or_default(),
                "color": def.map(|d| d.color.clone()).unwrap_or_default(),
                "modules": def.map(|d| d.modules.clone()).unwrap_or_default(),
            })
        })
        .collect();
    success(serde_json::json!({
        "active": p.active,
        "effective_active": p.active_name(any_live),
        "profiles": profiles,
    }))
}

/// `profile_create`: add an empty custom profile. Optional `abbr`/`color`
/// override the defaults (name-derived abbreviation, random color). Reserved
/// names are refused.
pub fn profile_create(config_state: &Arc<Mutex<ConfigState>>, sql: &str) -> queries::QueryOutcome {
    let name = payload_str(sql, "name").trim().to_string();
    let abbr = payload_str(sql, "abbr");
    let color = payload_str(sql, "color");
    if name.is_empty() {
        return denied("profile_create requires a name");
    }
    if ProfilesConfig::is_reserved(&name) {
        return denied(format!("'{name}' is a reserved profile"));
    }
    let abbr = config::sanitize_abbr(&abbr);
    let color = if color.trim().is_empty() {
        None
    } else {
        match config::normalize_hex_color(&color) {
            Ok(c) => Some(c),
            Err(e) => return denied(e),
        }
    };
    mutate(config_state, |p| {
        if p.custom.contains_key(&name) {
            return Err(format!("profile already exists: {name}"));
        }
        let abbr = if abbr.is_empty() {
            let a: String = name.chars().take(3).collect();
            if a.trim().is_empty() { "new".to_string() } else { a }
        } else {
            abbr.clone()
        };
        let color = color.clone().unwrap_or_else(|| {
            // Random color at creation time, persisted.
            let b = uuid::Uuid::now_v7().into_bytes();
            format!("#{:02x}{:02x}{:02x}", b[0], b[1], b[2])
        });
        p.custom.insert(
            name.clone(),
            config::ProfileDef { abbr, color, modules: Vec::new() },
        );
        Ok(())
    })
}

/// `profile_delete`: remove a custom profile (reserved ones are protected). If
/// it was the active override, fall back to automatic liveness selection.
pub fn profile_delete(config_state: &Arc<Mutex<ConfigState>>, sql: &str) -> queries::QueryOutcome {
    let name = payload_str(sql, "name").trim().to_string();
    if ProfilesConfig::is_reserved(&name) {
        return denied(format!("'{name}' is a reserved profile"));
    }
    mutate(config_state, |p| {
        if p.custom.remove(&name).is_none() {
            return Err(format!("no such profile: {name}"));
        }
        if p.active == name {
            p.active = "auto".to_string();
        }
        Ok(())
    })
}

/// `profile_rename`: rename a custom profile, carrying its module list and any
/// active override with it.
pub fn profile_rename(config_state: &Arc<Mutex<ConfigState>>, sql: &str) -> queries::QueryOutcome {
    let name = payload_str(sql, "name").trim().to_string();
    let new_name = payload_str(sql, "new_name").trim().to_string();
    if name.is_empty() || new_name.is_empty() {
        return denied("profile_rename requires name and new_name");
    }
    if ProfilesConfig::is_reserved(&name) || ProfilesConfig::is_reserved(&new_name) {
        return denied("cannot rename a reserved profile or use a reserved name");
    }
    mutate(config_state, |p| {
        let Some(list) = p.custom.remove(&name) else {
            return Err(format!("no such profile: {name}"));
        };
        if p.custom.contains_key(&new_name) {
            // Restore before bailing out so the original stays intact.
            p.custom.insert(name.clone(), list);
            return Err(format!("profile already exists: {new_name}"));
        }
        p.custom.insert(new_name.clone(), list);
        if p.active == name {
            p.active = new_name.clone();
        }
        Ok(())
    })
}

/// `profile_set_modules`: replace a profile's module set. Unknown module names
/// (not currently discovered) are dropped, matching the "prune unknowns" rule.
pub fn profile_set_modules(
    config_state: &Arc<Mutex<ConfigState>>,
    discovered_registry: &Arc<Mutex<ModuleRegistry>>,
    module_registry: &ModuleRegistryPersistence,
    auth_store: &AuthStore,
    sql: &str,
) -> queries::QueryOutcome {
    let name = payload_str(sql, "name").trim().to_string();
    if name.is_empty() {
        return denied("profile_set_modules requires a profile name");
    }
    let (known, locked) = {
        let reg = discovered_registry.lock().unwrap();
        let mut known = reg.iter().map(|(n, _)| n.clone()).collect::<HashSet<String>>();
        let mut locked = reg
            .iter()
            .filter(|(_, m)| {
                let control = m.manifest.capabilities == "control"
                    || m.manifest.kind == "tui"
                    || m.manifest.permissions.iter().any(|p| p == "surface:control");
                control || m.manifest.terminal
            })
            .map(|(n, _)| n.clone())
            .collect::<HashSet<String>>();
        drop(reg);
        known.extend(extra_known_names(module_registry, auth_store));
        locked.extend(known.iter().filter(|n| builtin_control(n)).cloned());
        (known, locked)
    };
    let mut modules: Vec<String> = payload_vec(sql, "modules")
        .into_iter()
        .filter(|m| known.contains(m) && !locked.contains(m))
        .collect();
    modules.sort();
    modules.dedup();
    mutate(config_state, |p| {
        let Some(def) = p.def_mut(&name) else {
            return Err(format!("no such profile: {name}"));
        };
        def.modules = modules.clone();
        Ok(())
    })
}

/// `profile_set_style`: update a profile's display abbreviation and/or color.
/// Omitted/blank fields are left unchanged. Works for reserved and custom.
pub fn profile_set_style(config_state: &Arc<Mutex<ConfigState>>, sql: &str) -> queries::QueryOutcome {
    let name = payload_str(sql, "name").trim().to_string();
    if name.is_empty() {
        return denied("profile_set_style requires a profile name");
    }
    let abbr = config::sanitize_abbr(&payload_str(sql, "abbr"));
    let color = payload_str(sql, "color");
    let color = if color.trim().is_empty() {
        None
    } else {
        match config::normalize_hex_color(&color) {
            Ok(c) => Some(c),
            Err(e) => return denied(e),
        }
    };
    mutate(config_state, |p| {
        let Some(def) = p.def_mut(&name) else {
            return Err(format!("no such profile: {name}"));
        };
        if !abbr.is_empty() {
            def.abbr = abbr.clone();
        }
        if let Some(c) = color.clone() {
            def.color = c;
        }
        Ok(())
    })
}

/// `profile_set_active`: `"auto"` follows stream liveness; otherwise activate an
/// existing custom profile. The reserved profiles are always auto-selected.
pub fn profile_set_active(
    config_state: &Arc<Mutex<ConfigState>>,
    sql: &str,
) -> queries::QueryOutcome {
    let name = payload_str(sql, "name").trim().to_string();
    if name.is_empty() {
        return denied("profile_set_active requires a name");
    }
    if ProfilesConfig::is_reserved(&name) {
        return denied("reserved profiles are selected automatically; use 'auto'");
    }
    mutate(config_state, |p| {
        if name == "auto" {
            p.active = "auto".to_string();
            return Ok(());
        }
        if !p.custom.contains_key(&name) {
            return Err(format!("no such profile: {name}"));
        }
        p.active = name.clone();
        Ok(())
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    fn state() -> (Arc<Mutex<ConfigState>>, PathBuf) {
        let dir = std::env::temp_dir().join(format!("ckt-profiles-{}", uuid::Uuid::now_v7()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("config.json");
        let content = r#"{"timeline_database_location":"./x.db","timeline_database_backup_location":"./y.db","port":9734}"#;
        std::fs::write(&path, content).unwrap();
        let cfg: crate::config::Config = serde_json::from_str(content).unwrap();
        let st = ConfigState {
            path,
            last_size: 0,
            last_modified: None,
            config: cfg,
            pin: 0,
            jwt_secret: String::new(),
        };
        (Arc::new(Mutex::new(st)), dir)
    }

    fn reg() -> Arc<Mutex<ModuleRegistry>> {
        Arc::new(Mutex::new(ModuleRegistry::new()))
    }

    fn list_profiles(state: &Arc<Mutex<ConfigState>>) -> serde_json::Value {
        let out = profile_list(state, false);
        assert!(out.success, "{:?}", out.error);
        serde_json::from_slice(&out.result_blob).unwrap()
    }

    #[test]
    fn create_then_list_and_reserved_is_protected() {
        let (state, dir) = state();
        let out = profile_create(&state, r#"{"name":"gaming"}"#);
        assert!(out.success, "{}", out.error);
        let v = list_profiles(&state);
        let names: Vec<&str> = v["profiles"]
            .as_array()
            .unwrap()
            .iter()
            .map(|p| p["name"].as_str().unwrap())
            .collect();
        assert!(names.contains(&"gaming"));
        assert!(names.contains(&"not_live"));
        // Reserved profiles cannot be created or deleted.
        assert!(!profile_create(&state, r#"{"name":"not_live"}"#).success);
        assert!(!profile_delete(&state, r#"{"name":"not_live"}"#).success);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn set_active_custom_then_delete_falls_back_to_auto() {
        let (state, dir) = state();
        assert!(profile_create(&state, r#"{"name":"gaming"}"#).success);
        assert!(profile_set_active(&state, r#"{"name":"gaming"}"#).success);
        assert_eq!(list_profiles(&state)["active"], "gaming");
        assert!(profile_delete(&state, r#"{"name":"gaming"}"#).success);
        assert_eq!(list_profiles(&state)["active"], "auto");
        // Unknown active target is refused.
        assert!(!profile_set_active(&state, r#"{"name":"nope"}"#).success);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn rename_moves_list_and_active() {
        let (state, dir) = state();
        assert!(profile_create(&state, r#"{"name":"a"}"#).success);
        assert!(profile_set_active(&state, r#"{"name":"a"}"#).success);
        assert!(profile_rename(&state, r#"{"name":"a","new_name":"b"}"#).success);
        let v = list_profiles(&state);
        assert_eq!(v["active"], "b");
        let names: Vec<&str> = v["profiles"]
            .as_array()
            .unwrap()
            .iter()
            .map(|p| p["name"].as_str().unwrap())
            .collect();
        assert!(names.contains(&"b"));
        assert!(!names.contains(&"a"));
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn create_with_style_and_set_style() {
        let (state, dir) = state();
        // Explicit abbreviation + color at creation.
        let out = profile_create(
            &state,
            r##"{"name":"gaming","abbr":"GG","color":"#AABBCC"}"##,
        );
        assert!(out.success, "{}", out.error);
        let cfg = config::get_config(&state);
        let g = cfg.profiles.custom.get("gaming").unwrap();
        assert_eq!(g.abbr, "GG");
        assert_eq!(g.color, "#aabbcc");
        // Update style; reserved profile styles are editable too.
        assert!(profile_set_style(&state, r##"{"name":"gaming","abbr":"gme"}"##).success);
        assert!(profile_set_style(&state, r##"{"name":"not_live","color":"#010203"}"##).success);
        let cfg = config::get_config(&state);
        assert_eq!(cfg.profiles.custom.get("gaming").unwrap().abbr, "gme");
        assert_eq!(cfg.profiles.custom.get("gaming").unwrap().color, "#aabbcc");
        assert_eq!(cfg.profiles.not_live.color, "#010203");
        // Bad color is refused.
        assert!(!profile_set_style(&state, r##"{"name":"gaming","color":"nope"}"##).success);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn set_modules_keeps_registered_child_modules() {
        let (state, dir) = state();
        assert!(profile_create(&state, r#"{"name":"gaming"}"#).success);
        let registered = ModuleRegistryPersistence::load(&state);
        registered.register(crate::module_registry::RegisteredModule {
            name: "event-display".to_string(),
            instance_uuid7: String::new(),
            position: "preprocess".to_string(),
            priority: 100,
            auto_auth: true,
            auth_token: String::new(),
        });
        let auth = AuthStore::new(String::new());
        let out = profile_set_modules(
            &state,
            &reg(),
            &registered,
            &auth,
            r#"{"name":"gaming","modules":["event-display"]}"#,
        );
        assert!(out.success, "{}", out.error);
        let cfg = config::get_config(&state);
        assert_eq!(
            cfg.profiles.custom.get("gaming").unwrap().modules,
            vec!["event-display".to_string()]
        );
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn set_modules_prunes_unknown_names() {
        let (state, dir) = state();
        assert!(profile_create(&state, r#"{"name":"gaming"}"#).success);
        // Empty discovered registry: every proposed name is unknown and dropped.
        let reg_persist = ModuleRegistryPersistence::load(&state);
        let auth = AuthStore::new(String::new());
        let out = profile_set_modules(
            &state,
            &reg(),
            &reg_persist,
            &auth,
            r#"{"name":"gaming","modules":["ghost"]}"#,
        );
        assert!(out.success, "{}", out.error);
        let cfg = config::get_config(&state);
        assert!(cfg.profiles.custom.get("gaming").unwrap().modules.is_empty());
        let _ = std::fs::remove_dir_all(dir);
    }

    #[cfg(unix)]
    #[test]
    fn reconcile_tick_skips_modules_with_active_restart_hold() {
        let (state, dir) = state();
        let mod_dir = dir.join("held-mod");
        std::fs::create_dir_all(&mod_dir).unwrap();
        std::fs::write(
            mod_dir.join("cockatiel_module_info.json"),
            serde_json::json!({ "name": "held-mod" }).to_string(),
        )
        .unwrap();
        let mut discovered = ModuleRegistry::new();
        discovered.discover(std::slice::from_ref(&dir)).unwrap();
        let discovered = Arc::new(Mutex::new(discovered));
        let supervisor: SharedSupervisor =
            Arc::new(Mutex::new(crate::supervision::ProcessTable::new()));
        {
            let mut sup = supervisor.lock().unwrap();
            sup.start(
                "held-mod",
                "/bin/sleep",
                &["30".to_string()],
                None,
                None,
                &[],
            )
            .unwrap();
        }
        let auth = AuthStore::new(String::new());
        let registered = ModuleRegistryPersistence::load(&state);
        let ui_state = Arc::new(Mutex::new(EngineState::new()));
        let mut reconcile = ReconcileState::default();

        // Hold active: desired profile does NOT include the module, but
        // reconcile must neither stop nor start it.
        supervisor.lock().unwrap().mark_restarting(
            "held-mod",
            std::time::Instant::now() + std::time::Duration::from_secs(60),
        );
        reconcile_tick(
            &supervisor,
            &auth,
            &state,
            &discovered,
            &registered,
            &ui_state,
            &mut reconcile,
            false,
        );
        assert!(queries::module_running(&supervisor, "held-mod"));

        // Without the hold, the same tick stops the unwanted running module.
        supervisor.lock().unwrap().clear_restarting("held-mod");
        reconcile_tick(
            &supervisor,
            &auth,
            &state,
            &discovered,
            &registered,
            &ui_state,
            &mut reconcile,
            false,
        );
        assert!(!queries::module_running(&supervisor, "held-mod"));
        supervisor.lock().unwrap().stop_all();
        let _ = std::fs::remove_dir_all(dir);
    }

    #[cfg(unix)]
    #[test]
    fn manual_restart_override_keeps_non_desired_module_until_cleared() {
        let (state, dir) = state();
        let mod_dir = dir.join("manual-mod");
        std::fs::create_dir_all(&mod_dir).unwrap();
        std::fs::write(
            mod_dir.join("cockatiel_module_info.json"),
            serde_json::json!({ "name": "manual-mod" }).to_string(),
        )
        .unwrap();
        let mut discovered = ModuleRegistry::new();
        discovered.discover(std::slice::from_ref(&dir)).unwrap();
        let discovered = Arc::new(Mutex::new(discovered));
        let supervisor: SharedSupervisor =
            Arc::new(Mutex::new(crate::supervision::ProcessTable::new()));
        supervisor.lock().unwrap().start(
            "manual-mod",
            "/bin/sleep",
            &["30".to_string()],
            None,
            None,
            &[],
        )
        .unwrap();
        let auth = AuthStore::new(String::new());
        let registered = ModuleRegistryPersistence::load(&state);
        let ui_state = Arc::new(Mutex::new(EngineState::new()));
        let mut reconcile = ReconcileState::default();

        // The module is not in the desired profile, but a manual restart
        // override keeps reconcile from stopping it.
        supervisor.lock().unwrap().mark_manual_running("manual-mod");
        reconcile_tick(
            &supervisor,
            &auth,
            &state,
            &discovered,
            &registered,
            &ui_state,
            &mut reconcile,
            false,
        );
        assert!(
            queries::module_running(&supervisor, "manual-mod"),
            "manually restarted module must stay running outside the profile"
        );

        // Clearing the override (operator stop/delete path) lets reconcile
        // stop the non-desired module again.
        supervisor.lock().unwrap().clear_manual_running("manual-mod");
        reconcile_tick(
            &supervisor,
            &auth,
            &state,
            &discovered,
            &registered,
            &ui_state,
            &mut reconcile,
            false,
        );
        assert!(!queries::module_running(&supervisor, "manual-mod"));
        supervisor.lock().unwrap().stop_all();
        let _ = std::fs::remove_dir_all(dir);
    }

    #[cfg(unix)]
    #[test]
    fn manual_override_survives_repeated_ticks_same_profile_and_clears_on_switch() {
        let (state, dir) = state();
        let mod_dir = dir.join("manual-mod");
        std::fs::create_dir_all(&mod_dir).unwrap();
        std::fs::write(
            mod_dir.join("cockatiel_module_info.json"),
            serde_json::json!({ "name": "manual-mod" }).to_string(),
        )
        .unwrap();
        let mut discovered = ModuleRegistry::new();
        discovered.discover(std::slice::from_ref(&dir)).unwrap();
        let discovered = Arc::new(Mutex::new(discovered));
        let supervisor: SharedSupervisor =
            Arc::new(Mutex::new(crate::supervision::ProcessTable::new()));
        supervisor.lock().unwrap().start(
            "manual-mod",
            "/bin/sleep",
            &["30".to_string()],
            None,
            None,
            &[],
        )
        .unwrap();
        let auth = AuthStore::new(String::new());
        let registered = ModuleRegistryPersistence::load(&state);
        let ui_state = Arc::new(Mutex::new(EngineState::new()));
        let mut reconcile = ReconcileState::default();

        // Pre-marked override survives the first tick (which only records the
        // active profile) and repeated ticks with the same active profile.
        supervisor.lock().unwrap().mark_manual_running("manual-mod");
        for _ in 0..3 {
            reconcile_tick(
                &supervisor,
                &auth,
                &state,
                &discovered,
                &registered,
                &ui_state,
                &mut reconcile,
                false,
            );
            assert_eq!(reconcile.last_active_profile.as_deref(), Some("not_live"));
            assert!(queries::module_running(&supervisor, "manual-mod"));
            assert!(supervisor.lock().unwrap().is_manual_running("manual-mod"));
        }

        // Auto active-name transition (offline -> live) counts as a profile
        // switch: the override clears and the omitted module is stopped.
        reconcile_tick(
            &supervisor,
            &auth,
            &state,
            &discovered,
            &registered,
            &ui_state,
            &mut reconcile,
            true,
        );
        assert_eq!(
            reconcile.last_active_profile.as_deref(),
            Some("currently_live")
        );
        assert!(!supervisor.lock().unwrap().is_manual_running("manual-mod"));
        assert!(!queries::module_running(&supervisor, "manual-mod"));
        supervisor.lock().unwrap().stop_all();
        let _ = std::fs::remove_dir_all(dir);
    }

    #[cfg(unix)]
    #[test]
    fn switching_to_profile_including_manual_module_keeps_it_running() {
        let (state, dir) = state();
        let mod_dir = dir.join("manual-mod");
        std::fs::create_dir_all(&mod_dir).unwrap();
        std::fs::write(
            mod_dir.join("cockatiel_module_info.json"),
            serde_json::json!({ "name": "manual-mod" }).to_string(),
        )
        .unwrap();
        let mut discovered = ModuleRegistry::new();
        discovered.discover(std::slice::from_ref(&dir)).unwrap();
        let discovered = Arc::new(Mutex::new(discovered));
        let supervisor: SharedSupervisor =
            Arc::new(Mutex::new(crate::supervision::ProcessTable::new()));
        supervisor.lock().unwrap().start(
            "manual-mod",
            "/bin/sleep",
            &["30".to_string()],
            None,
            None,
            &[],
        )
        .unwrap();
        let auth = AuthStore::new(String::new());
        let registered = ModuleRegistryPersistence::load(&state);
        let ui_state = Arc::new(Mutex::new(EngineState::new()));
        let mut reconcile = ReconcileState::default();

        supervisor.lock().unwrap().mark_manual_running("manual-mod");
        reconcile_tick(
            &supervisor,
            &auth,
            &state,
            &discovered,
            &registered,
            &ui_state,
            &mut reconcile,
            false,
        );
        assert!(queries::module_running(&supervisor, "manual-mod"));

        // Switch to a custom profile that includes the module: override clears,
        // but the desired set keeps it running normally.
        assert!(profile_create(&state, r#"{"name":"gaming"}"#).success);
        assert!(
            profile_set_modules(
                &state,
                &discovered,
                &registered,
                &auth,
                r#"{"name":"gaming","modules":["manual-mod"]}"#,
            )
            .success
        );
        assert!(profile_set_active(&state, r#"{"name":"gaming"}"#).success);
        reconcile_tick(
            &supervisor,
            &auth,
            &state,
            &discovered,
            &registered,
            &ui_state,
            &mut reconcile,
            false,
        );
        assert_eq!(reconcile.last_active_profile.as_deref(), Some("gaming"));
        assert!(!supervisor.lock().unwrap().is_manual_running("manual-mod"));
        assert!(queries::module_running(&supervisor, "manual-mod"));
        supervisor.lock().unwrap().stop_all();
        let _ = std::fs::remove_dir_all(dir);
    }
}
