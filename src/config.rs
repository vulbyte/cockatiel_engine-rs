use crate::ModuleEntry;
use serde::{Deserialize, Serialize};
use std::{
    env, fs,
    path::{Path, PathBuf},
    sync::{Arc, Mutex},
    time::SystemTime,
};
use uuid::Uuid;

#[derive(Debug, Serialize, Deserialize, Clone)]
pub struct Config {
    pub timeline_database_location: String,
    pub timeline_database_backup_location: String,
    /// Local timeline DB target size in MB — the DB-size warning fires when
    /// the file passes the 5 MB floor and reaches 95% of this target.
    #[serde(default = "default_timeline_target_mb")]
    pub timeline_database_target_mb: u32,
    /// Hard cap (MB) for the scratch timeline DB. At 80% of this size (or after
    /// `timeline_archive_interval_hours`, whichever is first) the scratch is
    /// rotated into the archive. Defaults to 100 MB; operators tune it per their
    /// chat volume.
    #[serde(default = "default_timeline_max_mb")]
    pub timeline_database_max_mb: u32,
    /// Where rotated timeline data is archived: a single, merged, read-mostly
    /// DB that grows as the scratch rotates into it. Defaults to
    /// `./archive/cockatiel_archive.db` (relative to the engine CWD).
    #[serde(default = "default_timeline_archive_location")]
    pub timeline_archive_location: String,
    /// Rotate the scratch DB into the archive at least this often (hours), even
    /// if it has not yet reached 80% of `timeline_database_max_mb`. Defaults to
    /// 24 (daily).
    #[serde(default = "default_timeline_archive_interval_hours")]
    pub timeline_archive_interval_hours: u32,
    pub port: u16,

    /// Global engine-owned chat command token (default `"!"`). The engine
    /// matches this exact prefix on ingest, normalizes module command flags to
    /// it, and tells modules/adapters via `engine_info` and
    /// `COCKATIEL_COMMAND_TOKEN`. Hot-reloaded on every ingest/registration.
    #[serde(default = "default_command_token")]
    pub command_token: String,

    #[serde(default)]
    pub inputs: Vec<ModuleEntry>,

    #[serde(default, rename = "preprocessModules")]
    pub preprocess_modules: Vec<ModuleEntry>,

    #[serde(default, rename = "inprocessModules")]
    pub inprocess_modules: Vec<ModuleEntry>,

    #[serde(default, rename = "postprocessModules")]
    pub postprocess_modules: Vec<ModuleEntry>,

    /// Dead-air threshold (seconds) before the engine probes a module with an
    /// AuthVerify. Defaults to 30.
    #[serde(default = "default_probe_interval_secs")]
    pub module_probe_interval_secs: u32,

    /// How long (seconds) a module has to answer a probe before it is
    /// declared unresponsive. Defaults to 15.
    #[serde(default = "default_probe_response_secs")]
    pub module_probe_response_secs: u32,

    /// Seconds between lightweight AuthVerify latency pings sent to connected
    /// authenticated modules (fills `module_list`'s `ping_ms`). Defaults to 5;
    /// 0 falls back to the default. Ping sends never start a liveness deadline.
    #[serde(default = "default_module_ping_interval_secs")]
    pub module_ping_interval_secs: u32,

    /// How long (milliseconds) the pipeline waits for a module to ack a stage
    /// message before timing out. Defaults to 15000; clamped to 250..=120000
    /// at use.
    #[serde(default = "default_module_ack_timeout_ms")]
    pub module_ack_timeout_ms: u32,

    /// Headless module-approval policy: "auto-deny" (default) or "auto-allow".
    #[serde(default = "default_approval_policy")]
    pub module_approval_policy: String,

    /// Maximum size (bytes) of a single WebSocket message/frame the engine
    /// will accept from a module connection. Defaults to 16 MB.
    #[serde(default = "default_max_message_bytes")]
    pub max_message_bytes: u64,

    /// Maximum number of concurrent module/TUI connections. Defaults to 128.
    #[serde(default = "default_max_connections")]
    pub max_connections: usize,

    /// Seconds a connection has to complete its TLS handshake and send its
    /// first (ConnectionRequest) message before it is dropped. Defaults to 10.
    #[serde(default = "default_handshake_timeout_secs")]
    pub handshake_timeout_secs: u32,

    /// Seconds a WebSocket outbound send may block before it is treated as a
    /// send failure. Defaults to 5.
    #[serde(default = "default_send_timeout_secs")]
    pub send_timeout_secs: u32,

    /// Seconds the engine waits after startup before draining stranded
    /// 'queued' messages from the timeline DB. Defaults to 10.
    #[serde(default = "default_recovery_grace_secs")]
    pub recovery_grace_secs: u32,

    /// Whether the engine starts with the message pipeline PAUSED. When true
    /// (the default) the engine ingests, persists and parses commands normally
    /// but dispatches nothing to any module until the control surface resumes
    /// it; queued messages accumulate and are replayed on resume, so nothing is
    /// lost. Overridden by `COCKATIEL_START_PAUSED` — see [`start_paused`].
    #[serde(default = "default_start_paused")]
    pub start_paused: bool,

    /// Whether the engine honours an `engine_shutdown` request from the control
    /// surface (the TUI). Defaults to false.
    ///
    /// The engine decides for itself whether to go down: shutting the engine
    /// stops ingest, the pipeline and every connected module, so it must never
    /// happen because something that merely holds a socket asked nicely — or
    /// asked maliciously. An engine that has never heard of this feature has to
    /// refuse, so false is the default and the operator opts in deliberately.
    #[serde(default = "default_shutdown_on_request")]
    pub shutdown_on_request: bool,

    /// The minimum role required to CREATE/RESOLVE a prediction
    /// ("owner" | "admin" | "mod" | "user"). Defaults to "mod". The predictions
    /// module reads ITS OWN config.json for the enforcement decision; this
    /// field is for the display / other surfaces.
    #[serde(default = "default_creator_role")]
    pub prediction_creator_role: String,

    /// Seconds between timeline DB backups (full-file snapshot). Defaults to
    /// 3600 (hourly): turso has no VACUUM, so the on-disk file only grows and a
    /// full-file copy is write-amplification — a 5-minute cadence re-copies a
    /// multi-GB DB 12× more than an hourly one. Compact the file offline with
    /// `scripts/shrink-timeline-db.sh` rather than backing it up more often.
    #[serde(default = "default_timeline_backup_interval_secs")]
    pub timeline_backup_interval_secs: u32,

    /// Run `PRAGMA quick_check` on the timeline DB at startup (before opening
    /// it), restoring a clean backup or moving a corrupt file aside. Defaults
    /// to true; set false to skip the full page walk on every start.
    #[serde(default = "default_timeline_integrity_check_on_open")]
    pub timeline_integrity_check_on_open: bool,

    /// Verify a timeline snapshot with `PRAGMA quick_check` before promoting it
    /// over the last-known-good backup. Defaults to false: the deep check runs
    /// at startup only. With a grown (multi-GB) timeline DB, a per-snapshot
    /// `quick_check` walks the whole file on every backup — doubling an already
    /// heavy full-file copy. A corrupt live DB is still caught at startup
    /// (`timeline_integrity_check_on_open`), which is the cheap place to do it.
    #[serde(default = "default_timeline_integrity_check_on_backup")]
    pub timeline_integrity_check_on_backup: bool,

    /// Minimum timeline DB size (MB) before the startup integrity check runs.
    /// Defaults to 5 (the DB-size warning floor); set 0 to always check.
    #[serde(default = "default_timeline_integrity_check_min_mb")]
    pub timeline_integrity_check_min_mb: u32,

    /// Minimum log severity (0.0–1.0) persisted to the timeline. Events below this
    /// never reach the timeline DB (they still stream to the TUI and the log file).
    /// Defaults to 0.3.
    #[serde(default = "default_log_min_severity")]
    pub log_min_severity: f32,

    /// Keep at most this many low-severity lifecycle noise rows when the timeline
    /// is culled over target. Defaults to 1000.
    #[serde(default = "default_timeline_keep_noise_rows")]
    pub timeline_keep_noise_rows: u32,

    /// Capacity of each module connection's outbound message channel. Query
    /// responses and routed messages queue here while the socket write catches
    /// up; a larger buffer rides out bursts (e.g. the TUI's periodic stats poll)
    /// instead of dropping query responses. Defaults to 256.
    #[serde(default = "default_module_outbound_channel_capacity")]
    pub module_outbound_channel_capacity: usize,

    /// Whether the engine periodically asks each chat module for the bans it
    /// currently holds (`bans.json`) and aggregates them with the global block
    /// list. Defaults to true.
    #[serde(default = "default_module_bans_enabled")]
    pub module_bans_enabled: bool,

    /// Seconds between per-module ban refreshes. A refresh asks every chat
    /// module to report its current bans, so hand edits to a module's
    /// `bans.json` are picked up. Defaults to 60; 0 falls back to the default.
    #[serde(default = "default_module_bans_refresh_secs")]
    pub module_bans_refresh_secs: u32,

    /// Seconds between module-manifest rescans. A changed manifest (version,
    /// colour, credentials schema, gates, …) and newly added/removed modules
    /// become visible without restarting the engine. Defaults to 5; 0 disables
    /// hot discovery.
    #[serde(default = "default_module_rescan_secs")]
    pub module_rescan_secs: u32,

    /// Path to the donation currency/PPP rate table. Relative paths resolve
    /// against the directory holding config.json. Defaults to
    /// `currency_rates.json`.
    #[serde(default = "default_currency_rates_path")]
    pub currency_rates_path: String,

    /// Frankfurter-compatible endpoint used to refresh FX rates. Defaults to
    /// the supported-currency query.
    #[serde(default = "default_currency_rates_url")]
    pub currency_rates_url: String,

    /// Seconds between FX refreshes. Defaults to 86400 (daily).
    #[serde(default = "default_currency_rates_refresh_secs")]
    pub currency_rates_refresh_secs: u32,

    /// Donation scoring basis: "ppp" (default) or "fx".
    #[serde(default = "default_donation_score_basis")]
    pub donation_score_basis: String,

    /// Seconds between stream-liveness checks for `live_only` module automation.
    /// The engine starts `live_only` modules when a stream goes live and stops
    /// them when every stream ends, polling at this cadence. Defaults to 30.
    #[serde(default = "default_stream_live_check_secs")]
    pub stream_live_check_secs: u32,

    /// Engine-owned metrics database location (`stats.db`). Separate from the
    /// timeline DB so metric history can be aged out independently.
    #[serde(default = "default_stats_location")]
    pub stats_database_location: String,

    /// How long metric samples are retained, in hours. Default 168 (7 days).
    #[serde(default = "default_stats_retention_hours")]
    pub stats_retention_hours: u32,

    /// Seconds between the engine's own metric self-samples (RAM). Default 30.
    #[serde(default = "default_stats_sample_secs")]
    pub stats_sample_secs: u32,

    /// Post-reply grace (milliseconds) before a chat-driven restart stops and
    /// relaunches the module, letting a platform adapter drain its outbound
    /// queue. Defaults to 200.
    #[serde(default = "default_restart_grace_ms")]
    pub restart_grace_ms: u64,

    /// Seconds a chat restart waits for a graceful protocol `Shutdown` to
    /// disconnect the module before killing its child. Defaults to 2.
    #[serde(default = "default_restart_shutdown_timeout_secs")]
    pub restart_shutdown_timeout_secs: u32,

    /// Extra settle seconds after killing a tracked child whose socket cleanup
    /// lags, before deciding it is still connected. Defaults to 1.
    #[serde(default = "default_restart_child_settle_secs")]
    pub restart_child_settle_secs: u32,

    /// Seconds after a non-building relaunch before reporting that the module
    /// exited before connecting. Defaults to 2.
    #[serde(default = "default_restart_early_fail_settle_secs")]
    pub restart_early_fail_settle_secs: u32,

    /// Seconds a chat restart waits for a freshly launched module to connect.
    /// Defaults to 60.
    #[serde(default = "default_restart_direct_timeout_secs")]
    pub restart_direct_timeout_secs: u32,

    /// Seconds a chat restart waits for a freshly rebuilt module to connect.
    /// Defaults to 600.
    #[serde(default = "default_restart_build_timeout_secs")]
    pub restart_build_timeout_secs: u32,

    /// Seconds an in-use module restart confirmation stays valid, and the
    /// window shown in the confirmation prompt. Defaults to 60.
    #[serde(default = "default_restart_confirm_timeout_secs")]
    pub restart_confirm_timeout_secs: u32,

    /// Seconds a manual-restart hold keeps profile reconcile away from a module
    /// (refreshed while waiting for a rebuild). Defaults to 120.
    #[serde(default = "default_restart_hold_secs")]
    pub restart_hold_secs: u32,

    /// Engine-owned module profiles: named sets of modules the reconcile loop
    /// starts/stops to match the active profile. See [`ProfilesConfig`].
    #[serde(default)]
    pub profiles: ProfilesConfig,

    /// Port for the V1 node-link WSS listener. Defaults to 9735. The listener
    /// only starts when `COCKATIEL_NODE_TOKEN` is configured in `.env`/env.
    #[serde(default = "default_node_port")]
    pub node_port: u16,

    /// Module name -> node id assignments for distributed placement. Absent or
    /// empty means every module runs locally (the pre-node behavior).
    #[serde(default)]
    pub module_placements: std::collections::HashMap<String, String>,

    /// Seconds without a node heartbeat before the node is marked offline.
    /// Defaults to 30; clamped to a sane 1..=600 range at use.
    #[serde(default = "default_node_lease_timeout_secs")]
    pub node_lease_timeout_secs: u32,

    /// Address the engine advertises to remote nodes/modules in the generated
    /// module config (`ip`). Defaults to `127.0.0.1`; `COCKATIEL_ADVERTISE_IP`
    /// overrides it at runtime.
    #[serde(default = "default_node_advertise_ip")]
    pub node_advertise_ip: String,

    /// Engine-side standby policy. Disabled by default; even when enabled a
    /// module manifest can opt out with `allow_standby: false`.
    #[serde(default)]
    pub allow_standby: bool,

    /// Suggested idle window (seconds) before a remote module enters standby.
    /// Defaults to 300.
    #[serde(default = "default_standby_idle_secs")]
    pub standby_idle_secs: u32,

    /// Seconds between engine standby checks. Defaults to 30; clamped to >= 1
    /// at use.
    #[serde(default = "default_standby_check_secs")]
    pub standby_check_secs: u32,

    /// Periodic module<->engine config/state sync interval (seconds).
    /// Defaults to 300. Also drives the mtime tolerance window (1.5x) used to
    /// tell delayed syncs apart from real conflicts. 0 falls back to 300.
    #[serde(default = "default_config_sync_interval_secs")]
    pub config_sync_interval_secs: u32,

    /// Unknown top-level sections (e.g. per-module settings backups written by
    /// config sync) preserved verbatim across config reads/writes/backfill.
    #[serde(default, flatten)]
    pub extra: serde_json::Map<String, serde_json::Value>,
}

/// One module profile: a short display abbreviation, a display color, and the
/// module set. Deserializes from either the legacy bare array of module names
/// (empty abbreviation/color, filled in later) or the current object form, so
/// older `config.json` files upgrade in place.
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct ProfileDef {
    /// Short label shown in the profiles column instead of a fixed 3 letters.
    pub abbr: String,
    /// Display color, `#rrggbb`.
    pub color: String,
    pub modules: Vec<String>,
}

impl Default for ProfileDef {
    fn default() -> Self {
        Self { abbr: String::new(), color: String::new(), modules: Vec::new() }
    }
}

impl<'de> Deserialize<'de> for ProfileDef {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        #[derive(Deserialize)]
        #[serde(untagged)]
        enum Raw {
            LegacyList(Vec<String>),
            Def {
                #[serde(default)]
                abbr: String,
                #[serde(default)]
                color: String,
                #[serde(default)]
                modules: Vec<String>,
            },
        }
        Ok(match Raw::deserialize(deserializer)? {
            Raw::LegacyList(modules) => ProfileDef { abbr: String::new(), color: String::new(), modules },
            Raw::Def { abbr, color, modules } => ProfileDef { abbr, color, modules },
        })
    }
}

/// Engine-owned module profiles.
///
/// A profile is a named set of modules. The reconcile loop runs exactly the
/// active profile's set: modules in it that are not running are started, and
/// modules running that are not in it are stopped (control surfaces excepted, so
/// the operator can never lock themselves out). `not_live` and `currently_live`
/// are reserved and auto-selected by stream liveness; `custom` holds
/// operator-created profiles. `active` is the manual override: `"auto"` follows
/// liveness, any other value must name a custom profile.
#[derive(Debug, Serialize, Deserialize, Clone)]
pub struct ProfilesConfig {
    /// `"auto"` follows stream liveness; otherwise a custom profile name.
    #[serde(default = "default_active_profile")]
    pub active: String,
    /// Whether the first-run seed from module manifests has happened. Keeps a
    /// deliberately-cleared profile set from being re-seeded on every boot.
    #[serde(default)]
    pub initialized: bool,
    #[serde(default)]
    pub not_live: ProfileDef,
    #[serde(default)]
    pub currently_live: ProfileDef,
    /// Operator-created profiles, keyed by name. `BTreeMap` keeps name order
    /// stable so the UI and prune output are deterministic.
    #[serde(default)]
    pub custom: std::collections::BTreeMap<String, ProfileDef>,
    /// One-time migration marker: adapters used to be force-run (and stripped
    /// from profiles). Set once after re-adding them to the reserved profiles so
    /// an operator's later removal is respected on every subsequent boot.
    #[serde(default)]
    pub adapters_profile_migrated: bool,
}

impl Default for ProfilesConfig {
    fn default() -> Self {
        Self {
            active: default_active_profile(),
            initialized: false,
            not_live: ProfileDef { abbr: NOT_LIVE_ABBR.into(), color: NOT_LIVE_COLOR.into(), modules: Vec::new() },
            currently_live: ProfileDef { abbr: CUR_LIVE_ABBR.into(), color: CUR_LIVE_COLOR.into(), modules: Vec::new() },
            custom: std::collections::BTreeMap::new(),
            adapters_profile_migrated: false,
        }
    }
}

/// Profile names the engine owns; they cannot be created, renamed or deleted.
pub const RESERVED_PROFILES: [&str; 2] = ["not_live", "currently_live"];

/// Default display styles for the reserved profiles.
pub const NOT_LIVE_ABBR: &str = "off";
/// Dark blue for the not-live profile.
pub const NOT_LIVE_COLOR: &str = "#1e3a8a";
pub const CUR_LIVE_ABBR: &str = "live";
/// Red for the live profile.
pub const CUR_LIVE_COLOR: &str = "#dc2626";
/// Shipped defaults that predate the blue/red scheme; migrated on load so
/// existing configs pick up the new colors without overriding custom choices.
const LEGACY_NOT_LIVE_COLOR: &str = "#6b7280";
const LEGACY_CUR_LIVE_COLOR: &str = "#22c55e";

fn default_active_profile() -> String {
    "auto".to_string()
}

/// The default abbreviation for a custom profile: the first three characters of
/// its name (falling back to "new").
fn default_abbr(name: &str) -> String {
    let a: String = name.chars().take(3).collect();
    if a.trim().is_empty() { "new".to_string() } else { a }
}

/// A random `#rrggbb` color derived from a fresh UUIDv7.
fn random_hex_color() -> String {
    let b = Uuid::now_v7().into_bytes();
    format!("#{:02x}{:02x}{:02x}", b[0], b[1], b[2])
}

/// Normalize user input to `#rrggbb`: accept `#rgb`/`rgb`/`rrggbb`, expand short
/// form, lowercase. Rejects anything non-hex.
pub fn normalize_hex_color(input: &str) -> Result<String, String> {
    let s = input.trim().trim_start_matches('#').to_ascii_lowercase();
    let (r, g, b) = match s.len() {
        3 => (
            format!("{}{}", &s[0..1], &s[0..1]),
            format!("{}{}", &s[1..2], &s[1..2]),
            format!("{}{}", &s[2..3], &s[2..3]),
        ),
        6 => (s[0..2].to_string(), s[2..4].to_string(), s[4..6].to_string()),
        _ => return Err(format!("invalid color '{input}' (expected #rrggbb)")),
    };
    if !r.chars().chain(g.chars()).chain(b.chars()).all(|c| c.is_ascii_hexdigit()) {
        return Err(format!("invalid color '{input}' (expected #rrggbb)"));
    }
    Ok(format!("#{r}{g}{b}"))
}

/// Trim an abbreviation to a short, sane label (max 8 chars); empty means "use
/// the default for this profile".
pub fn sanitize_abbr(input: &str) -> String {
    input.trim().chars().take(8).collect()
}

impl ProfilesConfig {
    pub fn is_reserved(name: &str) -> bool {
        RESERVED_PROFILES.contains(&name)
    }

    /// Every profile name in display order: reserved first, then custom.
    pub fn names(&self) -> Vec<String> {
        let mut v: Vec<String> = RESERVED_PROFILES.iter().map(|s| s.to_string()).collect();
        v.extend(self.custom.keys().cloned());
        v
    }

    /// The full definition for `name`, or `None` when it does not exist.
    pub fn def(&self, name: &str) -> Option<&ProfileDef> {
        match name {
            "not_live" => Some(&self.not_live),
            "currently_live" => Some(&self.currently_live),
            other => self.custom.get(other),
        }
    }

    /// Mutable definition for `name` (reserved or custom).
    pub fn def_mut(&mut self, name: &str) -> Option<&mut ProfileDef> {
        match name {
            "not_live" => Some(&mut self.not_live),
            "currently_live" => Some(&mut self.currently_live),
            other => self.custom.get_mut(other),
        }
    }

    /// The module list for `name`, or `None` when it does not exist.
    pub fn modules(&self, name: &str) -> Option<&[String]> {
        self.def(name).map(|d| d.modules.as_slice())
    }

    /// The effective active profile: the manual override when it still exists,
    /// otherwise the liveness-derived reserved profile.
    pub fn active_name(&self, any_live: bool) -> String {
        if self.active != "auto" && self.custom.contains_key(&self.active) {
            return self.active.clone();
        }
        if any_live {
            "currently_live".to_string()
        } else {
            "not_live".to_string()
        }
    }

    /// The set of module names that should be running under the active profile.
    pub fn desired_modules(&self, any_live: bool) -> std::collections::HashSet<String> {
        let name = self.active_name(any_live);
        self.modules(&name)
            .map(|m| m.iter().cloned().collect())
            .unwrap_or_default()
    }

    /// Every profile that contains `module`, in display order.
    pub fn containing(&self, module: &str) -> Vec<String> {
        self.names()
            .into_iter()
            .filter(|n| {
                self.modules(n)
                    .map(|m| m.iter().any(|x| x == module))
                    .unwrap_or(false)
            })
            .collect()
    }

    /// Fill any missing display style: reserved profiles get their fixed
    /// `off`/`live` defaults, custom profiles get a name-derived abbreviation and
    /// a random color. Returns whether anything changed.
    pub fn normalize_styles(&mut self) -> bool {
        let mut changed = false;
        let mut fill = |def: &mut ProfileDef, abbr: &str, color: &str| {
            if def.abbr.trim().is_empty() {
                def.abbr = abbr.to_string();
                changed = true;
            }
            if def.color.trim().is_empty() {
                def.color = color.to_string();
                changed = true;
            }
        };
        fill(&mut self.not_live, NOT_LIVE_ABBR, NOT_LIVE_COLOR);
        fill(&mut self.currently_live, CUR_LIVE_ABBR, CUR_LIVE_COLOR);
        // Migrate the older gray/green defaults to the current blue/red scheme.
        // A color the operator changed to anything else is left untouched.
        if self.not_live.color.eq_ignore_ascii_case(LEGACY_NOT_LIVE_COLOR) {
            self.not_live.color = NOT_LIVE_COLOR.to_string();
            changed = true;
        }
        if self.currently_live.color.eq_ignore_ascii_case(LEGACY_CUR_LIVE_COLOR) {
            self.currently_live.color = CUR_LIVE_COLOR.to_string();
            changed = true;
        }
        for (name, def) in self.custom.iter_mut() {
            if def.abbr.trim().is_empty() {
                def.abbr = default_abbr(name);
                changed = true;
            }
            if def.color.trim().is_empty() {
                def.color = random_hex_color();
                changed = true;
            }
        }
        changed
    }

    /// One-time: re-add adapters to the reserved profiles (they used to be
    /// force-run and stripped out). Runs once, then the operator's edits win.
    pub fn restore_adapters_once(
        &mut self,
        adapters: &std::collections::HashSet<String>,
    ) -> bool {
        if self.adapters_profile_migrated {
            return false;
        }
        self.adapters_profile_migrated = true;
        if adapters.is_empty() {
            return true;
        }
        for list in [&mut self.not_live.modules, &mut self.currently_live.modules] {
            for a in adapters {
                if !list.contains(a) {
                    list.push(a.clone());
                }
            }
            list.sort();
            list.dedup();
        }
        true
    }

    /// Remove any module name not in `known` from every profile. Returns
    /// whether anything changed (so the caller only persists on real edits).
    pub fn prune_unknown(&mut self, known: &std::collections::HashSet<String>) -> bool {
        let mut changed = false;
        let mut keep = |v: &mut Vec<String>| {
            let before = v.len();
            v.retain(|n| known.contains(n));
            changed |= v.len() != before;
        };
        keep(&mut self.not_live.modules);
        keep(&mut self.currently_live.modules);
        for def in self.custom.values_mut() {
            keep(&mut def.modules);
        }
        changed
    }

    /// Remove the given module names (adapters) from every profile. Adapters
    /// always run and are never part of a profile's start/stop set. Returns
    /// whether anything changed.
    pub fn exclude_modules(&mut self, excluded: &std::collections::HashSet<String>) -> bool {
        let mut changed = false;
        let mut keep = |v: &mut Vec<String>| {
            let before = v.len();
            v.retain(|n| !excluded.contains(n));
            changed |= v.len() != before;
        };
        keep(&mut self.not_live.modules);
        keep(&mut self.currently_live.modules);
        for def in self.custom.values_mut() {
            keep(&mut def.modules);
        }
        changed
    }

    /// First-run seed from module manifests: `not_live` is the always-on set
    /// (`autostart && !live_only`); `currently_live` is that set plus every
    /// `live_only` module (the full set that should run while live). No-op once
    /// `initialized`. Returns whether it seeded.
    pub fn seed_if_needed(&mut self, modules: &[(String, bool, bool)]) -> bool {
        if self.initialized {
            return false;
        }
        let mut always_on: Vec<String> = Vec::new();
        let mut live_only: Vec<String> = Vec::new();
        for (name, autostart, lo) in modules {
            if *lo {
                live_only.push(name.clone());
            } else if *autostart {
                always_on.push(name.clone());
            }
        }
        always_on.sort();
        live_only.sort();
        self.not_live.modules = always_on.clone();
        let mut live = always_on;
        live.extend(live_only);
        live.sort();
        live.dedup();
        self.currently_live.modules = live;
        if self.active != "auto" && !self.custom.contains_key(&self.active) {
            self.active = default_active_profile();
        }
        self.initialized = true;
        true
    }
}

fn default_probe_interval_secs() -> u32 {
    30
}

fn default_timeline_target_mb() -> u32 {
    50
}

fn default_timeline_max_mb() -> u32 {
    100
}

fn default_timeline_archive_location() -> String {
    "./archive/cockatiel_archive.db".to_string()
}

fn default_timeline_archive_interval_hours() -> u32 {
    24
}

fn default_probe_response_secs() -> u32 {
    15
}

fn default_module_ping_interval_secs() -> u32 {
    5
}

fn default_approval_policy() -> String {
    "auto-deny".to_string()
}

fn default_max_message_bytes() -> u64 {
    16 * 1024 * 1024
}

fn default_max_connections() -> usize {
    128
}

fn default_handshake_timeout_secs() -> u32 {
    10
}

fn default_send_timeout_secs() -> u32 {
    5
}

fn default_recovery_grace_secs() -> u32 {
    10
}

/// The engine boots PAUSED. See [`start_paused`].
fn default_start_paused() -> bool {
    true
}

/// Engine shutdown is DISABLED until an operator opts in. See
/// [`shutdown_on_request`](Config::shutdown_on_request).
fn default_shutdown_on_request() -> bool {
    false
}

/// The minimum role a user needs to create/resolve a prediction. Defaults to
/// "mod". See [`prediction_creator_role`](Config::prediction_creator_role).
fn default_creator_role() -> String {
    "mod".to_string()
}

fn default_timeline_backup_interval_secs() -> u32 {
    3600
}

fn default_timeline_integrity_check_on_open() -> bool {
    true
}

fn default_timeline_integrity_check_on_backup() -> bool {
    false
}

fn default_timeline_integrity_check_min_mb() -> u32 {
    5
}

fn default_log_min_severity() -> f32 {
    0.3
}

fn default_timeline_keep_noise_rows() -> u32 {
    1000
}

fn default_module_outbound_channel_capacity() -> usize {
    256
}

fn default_module_bans_enabled() -> bool {
    true
}

fn default_module_bans_refresh_secs() -> u32 {
    60
}

fn default_module_rescan_secs() -> u32 {
    5
}

fn default_currency_rates_path() -> String {
    "currency_rates.json".to_string()
}

fn default_currency_rates_url() -> String {
    "https://api.frankfurter.app/latest?from=USD&to=EUR,CNY,JPY,GBP,INR,AUD,CAD,BRL,MXN".to_string()
}

fn default_currency_rates_refresh_secs() -> u32 {
    86400
}

fn default_donation_score_basis() -> String {
    "ppp".to_string()
}

fn default_stream_live_check_secs() -> u32 {
    30
}

fn default_stats_location() -> String {
    "./stats.db".to_string()
}

fn default_stats_retention_hours() -> u32 {
    168
}

fn default_stats_sample_secs() -> u32 {
    30
}

fn default_module_ack_timeout_ms() -> u32 {
    15000
}

/// Clamp the configured module ack timeout to a sane range (250..=120000ms).
pub fn effective_module_ack_timeout_ms(configured: u32) -> u32 {
    configured.clamp(250, 120_000)
}

fn default_restart_grace_ms() -> u64 {
    200
}

fn default_restart_shutdown_timeout_secs() -> u32 {
    2
}

fn default_restart_child_settle_secs() -> u32 {
    1
}

fn default_restart_early_fail_settle_secs() -> u32 {
    2
}

fn default_restart_direct_timeout_secs() -> u32 {
    60
}

fn default_restart_build_timeout_secs() -> u32 {
    600
}

fn default_restart_confirm_timeout_secs() -> u32 {
    60
}

fn default_restart_hold_secs() -> u32 {
    120
}

fn default_command_token() -> String {
    "!".to_string()
}

fn default_node_port() -> u16 {
    9735
}

fn default_node_lease_timeout_secs() -> u32 {
    30
}

fn default_node_advertise_ip() -> String {
    "127.0.0.1".to_string()
}

fn default_standby_idle_secs() -> u32 {
    300
}

fn default_standby_check_secs() -> u32 {
    30
}

fn default_config_sync_interval_secs() -> u32 {
    300
}

/// Effective config-sync interval (seconds). 0 falls back to the 300s default.
pub fn effective_config_sync_interval_secs(configured: u32) -> u32 {
    if configured == 0 { 300 } else { configured }
}

/// Clamp the configured standby check cadence to a sane minimum (1s).
pub fn effective_standby_check_secs(configured: u32) -> u32 {
    configured.max(1)
}

/// Clamp the configured node lease timeout to a sane range (1..=600s).
/// Zero/unset falls back to the 30s default.
pub fn effective_node_lease_timeout_secs(configured: u32) -> u32 {
    if configured == 0 {
        default_node_lease_timeout_secs()
    } else {
        configured.clamp(1, 600)
    }
}

/// The advertised engine address for remote nodes/modules: the env override
/// `COCKATIEL_ADVERTISE_IP` when set and non-empty, else the config value,
/// else `127.0.0.1`.
pub fn effective_node_advertise_ip(configured: &str) -> String {
    if let Ok(v) = env::var("COCKATIEL_ADVERTISE_IP") {
        let trimmed = v.trim();
        if !trimmed.is_empty() {
            return trimmed.to_string();
        }
    }
    let trimmed = configured.trim();
    if trimmed.is_empty() {
        default_node_advertise_ip()
    } else {
        trimmed.to_string()
    }
}

/// Keep a configured command token verbatim when it is a non-empty string with
/// no whitespace or control characters; otherwise fall back to `"!"`.
/// Non-ASCII is allowed (unofficial support) — validation is about token
/// boundaries, not encoding.
pub fn normalize_command_token(token: &str) -> String {
    if !token.is_empty() && !token.chars().any(|c| c.is_whitespace() || c.is_control()) {
        token.to_string()
    } else {
        default_command_token()
    }
}

/// Should the engine boot with the message pipeline held?
///
/// Paused is the default, and it is the safe direction to be wrong in: a
/// backlog of unattended messages must never be dispatched to live modules
/// without an operator asking for it. Nothing is lost while paused — every
/// message is written to the timeline as 'queued' and replayed on resume.
///
/// `COCKATIEL_START_PAUSED` overrides the config value, following the same
/// precedence as every other environment override in the engine (a real
/// environment variable wins over the file, and `load_env_file` has already
/// pulled any `.env` key into the environment by the time this is read). It is
/// the headless / CI escape hatch: set it to `0` (or `false`) to boot running,
/// because nothing would ever press the resume key. An unparseable value falls
/// back to the config value rather than guessing in either direction.
pub fn start_paused(config: &Config) -> bool {
    resolve_start_paused(config, env::var("COCKATIEL_START_PAUSED").ok().as_deref())
}

/// [`start_paused`] with the environment value passed in, so the precedence and
/// the parsing are testable without mutating the process environment.
pub fn resolve_start_paused(config: &Config, env_value: Option<&str>) -> bool {
    // Trimmed and lowercased, so `0`, `FALSE` and ` off ` all mean the same
    // thing — a value that is merely mis-cased must not fall through to the
    // default and boot the engine paused for a headless run that asked to run.
    match env_value.map(|v| v.trim().to_ascii_lowercase()).as_deref() {
        Some("0") | Some("false") | Some("no") | Some("off") => false,
        Some("1") | Some("true") | Some("yes") | Some("on") => true,
        _ => config.start_paused,
    }
}

pub struct ConfigState {
    pub path: PathBuf,
    pub last_size: u32,
    /// File mtime alongside the size; an edit that keeps the byte length can
    /// still change the content, and the mtime catches that without reading on
    /// every message.
    pub last_modified: Option<SystemTime>,
    pub config: Config,
    /// Connection PIN (secret) — lives in `.env`, not config.json.
    pub pin: u32,
    /// JWT signing secret — lives in `.env`, not config.json.
    pub jwt_secret: String,
}

/// The engine's secrets file (next to config.json).
pub fn env_path(dir: &PathBuf) -> PathBuf {
    dir.join(".env")
}

/// Load a KEY=VALUE `.env` file into the process environment. Real environment
/// variables win — this only fills in what wasn't already set.
pub fn load_env_file(dir: &PathBuf) {
    let Ok(content) = fs::read_to_string(env_path(dir)) else {
        return;
    };
    for line in content.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if let Some((key, value)) = line.split_once('=') {
            let key = key.trim().to_string();
            let value = value.trim().trim_matches('"').to_string();
            if key.is_empty() {
                continue;
            }
            if env::var(&key).is_err() {
                // Safe: startup-only, values come from a file we own, and the
                // (single-threaded) engine reads them immediately after.
                unsafe {
                    env::set_var(key, value);
                }
            }
        }
    }
}

/// Merge key=value pairs into a `.env` file (creating it if missing), and
/// tighten the file permissions to owner-only since it holds secrets.
fn write_env_file(dir: &PathBuf, pairs: &[(&str, &str)]) {
    let path = env_path(dir);
    let mut lines: Vec<String> = fs::read_to_string(&path)
        .map(|c| c.lines().map(|l| l.to_string()).collect())
        .unwrap_or_default();
    for (key, value) in pairs {
        let entry = format!("{}={}", key, value);
        let prefix = format!("{}=", key);
        if let Some(idx) = lines.iter().position(|l| l.trim().starts_with(&prefix)) {
            lines[idx] = entry;
        } else {
            lines.push(entry);
        }
    }
    let mut content = lines.join("\n");
    if !content.ends_with('\n') {
        content.push('\n');
    }
    // Atomic owner-only write (unique temp + 0o600 before rename) so the
    // secrets never sit in a world-readable window.
    let _ = write_atomic(&path, &content);
}

/// Resolve the engine's secrets (PIN + JWT secret) and persist them in `.env`.
/// Precedence: real env vars → `.env` file → legacy config.json (migration) →
/// freshly generated. Also strips legacy `paring_pin`/`jwt_secret` out of
/// config.json so secrets no longer live in the settings file, and stores the
/// resolved values on the ConfigState. Returns the JWT secret.
pub fn ensure_secrets(state: &Arc<Mutex<ConfigState>>) -> String {
    let dir = state
        .lock()
        .unwrap()
        .path
        .parent()
        .unwrap_or(&PathBuf::from("."))
        .to_path_buf();
    load_env_file(&dir);

    // 1. Real env vars take precedence.
    let mut pin: Option<u32> = env::var("COCKATIEL_PIN").ok().and_then(|v| v.parse().ok());
    let mut secret: Option<String> = env::var("COCKATIEL_JWT_SECRET")
        .ok()
        .filter(|s| !s.trim().is_empty());

    // 2. Migrate from a legacy config.json that still carried the secrets.
    {
        let cfg_path = state.lock().unwrap().path.clone();
        if let Ok(data) = fs::read_to_string(&cfg_path) {
            if let Ok(root) = serde_json::from_str::<serde_json::Value>(&data) {
                if let Some(p) = root.get("paring_pin").and_then(|v| v.as_u64()) {
                    pin.get_or_insert(p as u32);
                }
                if let Some(s) = root.get("jwt_secret").and_then(|v| v.as_str()) {
                    if !s.is_empty() {
                        secret.get_or_insert_with(|| s.to_string());
                    }
                }
            }
        }
    }

    // 3. Generate anything still missing.
    let pin = pin.unwrap_or_else(|| 100000 + (Uuid::new_v4().as_u128() % 900000) as u32);
    let secret = secret.unwrap_or_else(|| Uuid::new_v4().to_string());

    // 4. Persist to `.env` (owner-only). Secrets are written from the resolved
    //    values; connection settings are only backfilled when missing so an
    //    operator-prepared bind address (e.g. 0.0.0.0 for remote modules) is
    //    never clobbered back to 127.0.0.1 on every engine start.
    let pin_s = pin.to_string();
    let existing_env = fs::read_to_string(env_path(&dir)).unwrap_or_default();
    let has_key = |key: &str| {
        let prefix = format!("{key}=");
        existing_env.lines().any(|l| l.trim().starts_with(&prefix))
    };
    let mut pairs: Vec<(&str, &str)> = vec![
        ("COCKATIEL_PIN", pin_s.as_str()),
        ("COCKATIEL_JWT_SECRET", secret.as_str()),
    ];
    for (key, default) in [
        ("COCKATIEL_BIND_IP", "127.0.0.1"),
        ("USER_DB_HOST", "127.0.0.1"),
        ("USER_DB_PORT", "9736"),
    ] {
        if !has_key(key) {
            pairs.push((key, default));
        }
    }
    write_env_file(&dir, &pairs);

    // 5. Strip the legacy secrets out of config.json so settings stay
    // non-sensitive, and apply the resolved values to the in-memory config.
    {
        let state = state.lock().unwrap();
        let cfg_path = &state.path;
        if let Ok(data) = fs::read_to_string(cfg_path) {
            if let Ok(mut root) = serde_json::from_str::<serde_json::Value>(&data) {
                let mut changed = false;
                if root.as_object().is_some() && root.get("paring_pin").is_some() {
                    root.as_object_mut().unwrap().remove("paring_pin");
                    changed = true;
                }
                if root.as_object().is_some() && root.get("jwt_secret").is_some() {
                    root.as_object_mut().unwrap().remove("jwt_secret");
                    changed = true;
                }
                if changed {
                    if let Ok(pretty) = serde_json::to_string_pretty(&root) {
                        let _ = write_atomic(&cfg_path, &pretty);
                    }
                }
            }
        }
    }

    let mut state = state.lock().unwrap();
    state.pin = pin;
    state.jwt_secret = secret.clone();
    secret
}

/// The engine's connection PIN (from `.env`).
pub fn get_pin(state: &Arc<Mutex<ConfigState>>) -> u32 {
    state.lock().unwrap().pin
}

/// Startup backfill + migrations (house convention): write any NEW config keys
/// into config.json with their code defaults so they are explicit and editable
/// on disk (missing keys already resolve to the same defaults in memory via
/// `#[serde(default)]`; this only persists them), and migrate the legacy
/// in-folder timeline backup default to the home-directory default. All other
/// keys are preserved untouched, and the file is only rewritten (atomically)
/// when something actually changed.
pub fn backfill_config_defaults(state: &Arc<Mutex<ConfigState>>) {
    let cfg_path = state.lock().unwrap().path.clone();
    let Ok(data) = fs::read_to_string(&cfg_path) else {
        return;
    };
    let Ok(mut root) = serde_json::from_str::<serde_json::Value>(&data) else {
        return;
    };
    let obj = match root.as_object_mut() {
        Some(obj) => obj,
        None => return,
    };

    let mut changed = false;
    let defaults: [(&str, serde_json::Value); 26] = [
        (
            "max_message_bytes",
            serde_json::json!(default_max_message_bytes()),
        ),
        (
            "max_connections",
            serde_json::json!(default_max_connections()),
        ),
        (
            "handshake_timeout_secs",
            serde_json::json!(default_handshake_timeout_secs()),
        ),
        (
            "send_timeout_secs",
            serde_json::json!(default_send_timeout_secs()),
        ),
        (
            "recovery_grace_secs",
            serde_json::json!(default_recovery_grace_secs()),
        ),
        ("start_paused", serde_json::json!(default_start_paused())),
        (
            "shutdown_on_request",
            serde_json::json!(default_shutdown_on_request()),
        ),
        (
            "prediction_creator_role",
            serde_json::json!(default_creator_role()),
        ),
        (
            "timeline_integrity_check_on_open",
            serde_json::json!(default_timeline_integrity_check_on_open()),
        ),
        (
            "timeline_integrity_check_on_backup",
            serde_json::json!(default_timeline_integrity_check_on_backup()),
        ),
        (
            "timeline_integrity_check_min_mb",
            serde_json::json!(default_timeline_integrity_check_min_mb()),
        ),
        (
            "module_bans_enabled",
            serde_json::json!(default_module_bans_enabled()),
        ),
        (
            "module_bans_refresh_secs",
            serde_json::json!(default_module_bans_refresh_secs()),
        ),
        (
            "module_rescan_secs",
            serde_json::json!(default_module_rescan_secs()),
        ),
        (
            "module_ping_interval_secs",
            serde_json::json!(default_module_ping_interval_secs()),
        ),
        (
            "currency_rates_path",
            serde_json::json!(default_currency_rates_path()),
        ),
        (
            "currency_rates_url",
            serde_json::json!(default_currency_rates_url()),
        ),
        (
            "currency_rates_refresh_secs",
            serde_json::json!(default_currency_rates_refresh_secs()),
        ),
        (
            "donation_score_basis",
            serde_json::json!(default_donation_score_basis()),
        ),
        (
            "timeline_database_max_mb",
            serde_json::json!(default_timeline_max_mb()),
        ),
        (
            "timeline_archive_location",
            serde_json::json!(default_timeline_archive_location()),
        ),
        (
            "timeline_archive_interval_hours",
            serde_json::json!(default_timeline_archive_interval_hours()),
        ),
        ("allow_standby", serde_json::json!(false)),
        (
            "standby_idle_secs",
            serde_json::json!(default_standby_idle_secs()),
        ),
        (
            "standby_check_secs",
            serde_json::json!(default_standby_check_secs()),
        ),
        (
            "config_sync_interval_secs",
            serde_json::json!(default_config_sync_interval_secs()),
        ),
    ];
    for (key, value) in defaults {
        if obj.get(key).is_none() {
            obj.insert(key.to_string(), value);
            changed = true;
        }
    }

    // Engine-owned stats.db settings (added with the metrics feature).
    for (key, value) in [
        ("stats_database_location", serde_json::json!(default_stats_location())),
        ("stats_retention_hours", serde_json::json!(default_stats_retention_hours())),
        ("stats_sample_secs", serde_json::json!(default_stats_sample_secs())),
    ] {
        if obj.get(key).is_none() {
            obj.insert(key.to_string(), value);
            changed = true;
        }
    }

    // Pipeline module ack timeout.
    if obj.get("module_ack_timeout_ms").is_none() {
        obj.insert(
            "module_ack_timeout_ms".to_string(),
            serde_json::json!(default_module_ack_timeout_ms()),
        );
        changed = true;
    }

    // Chat-driven restart timings.
    for (key, value) in [
        (
            "restart_grace_ms",
            serde_json::json!(default_restart_grace_ms()),
        ),
        (
            "restart_shutdown_timeout_secs",
            serde_json::json!(default_restart_shutdown_timeout_secs()),
        ),
        (
            "restart_child_settle_secs",
            serde_json::json!(default_restart_child_settle_secs()),
        ),
        (
            "restart_early_fail_settle_secs",
            serde_json::json!(default_restart_early_fail_settle_secs()),
        ),
        (
            "restart_direct_timeout_secs",
            serde_json::json!(default_restart_direct_timeout_secs()),
        ),
        (
            "restart_build_timeout_secs",
            serde_json::json!(default_restart_build_timeout_secs()),
        ),
        (
            "restart_confirm_timeout_secs",
            serde_json::json!(default_restart_confirm_timeout_secs()),
        ),
        (
            "restart_hold_secs",
            serde_json::json!(default_restart_hold_secs()),
        ),
    ] {
        if obj.get(key).is_none() {
            obj.insert(key.to_string(), value);
            changed = true;
        }
    }

    // Global chat command token.
    if obj.get("command_token").is_none() {
        obj.insert(
            "command_token".to_string(),
            serde_json::json!(default_command_token()),
        );
        changed = true;
    }

    // Distributed node control plane settings.
    for (key, value) in [
        ("node_port", serde_json::json!(default_node_port())),
        (
            "module_placements",
            serde_json::json!({}),
        ),
        (
            "node_lease_timeout_secs",
            serde_json::json!(default_node_lease_timeout_secs()),
        ),
        (
            "node_advertise_ip",
            serde_json::json!(default_node_advertise_ip()),
        ),
    ] {
        if obj.get(key).is_none() {
            obj.insert(key.to_string(), value);
            changed = true;
        }
    }

    // Engine-owned module profiles. Missing on configs that predate the feature;
    // `initialized: false` lets the reconcile loop seed the reserved profiles
    // from the module manifests on first run.
    if obj.get("profiles").is_none() {
        obj.insert(
            "profiles".to_string(),
            serde_json::json!({
                "active": "auto",
                "initialized": false,
                "not_live": {"abbr": "off", "color": "#1e3a8a", "modules": []},
                "currently_live": {"abbr": "live", "color": "#dc2626", "modules": []},
                "custom": {},
                "adapters_profile_migrated": false,
            }),
        );
        changed = true;
    }

    // Migrate the legacy in-folder backup default (`./cockatiel_backup.db`,
    // which sat NEXT TO the timeline DB) to the home-directory default, and
    // fill an empty value. A deleted or moved working folder must not take the
    // only backup with it. Idempotent: once the value is the home path (or any
    // other explicit path) this leaves it alone.
    if let Some(home) = migrated_backup_path(
        obj.get("timeline_database_backup_location")
            .and_then(|v| v.as_str()),
    ) {
        obj.insert(
            "timeline_database_backup_location".to_string(),
            serde_json::json!(home),
        );
        changed = true;
    }

    // Migrate the pre-fix backup cadence. The original defaults backed up every
    // 300s AND ran a full-file `quick_check` on every snapshot; with a grown
    // (multi-GB) timeline DB that is severe write amplification (a full copy +
    // a full page walk every five minutes). The new defaults are hourly and no
    // per-snapshot check (the deep check still runs once at startup). Only the
    // unchanged OLD defaults are migrated — a value the operator deliberately
    // set is left alone, and once migrated the new value is not touched again.
    if let Some(interval) = migrated_backup_interval(
        obj.get("timeline_backup_interval_secs").and_then(|v| v.as_u64()),
    ) {
        obj.insert(
            "timeline_backup_interval_secs".to_string(),
            serde_json::json!(interval),
        );
        changed = true;
    }
    if migrated_backup_integrity_check(
        obj.get("timeline_integrity_check_on_backup")
            .and_then(|v| v.as_bool()),
    ) {
        obj.insert(
            "timeline_integrity_check_on_backup".to_string(),
            serde_json::json!(false),
        );
        changed = true;
    }

    if changed {
        if let Ok(pretty) = serde_json::to_string_pretty(&root) {
            let _ = write_atomic(&cfg_path, &pretty);
        }
    }
}

/// The user's home directory from the environment: `$HOME` on unix,
/// `%USERPROFILE%` on Windows. `None` when neither is set (a stripped
/// service/CI environment).
pub fn home_dir() -> Option<PathBuf> {
    let non_empty = |key: &str| env::var_os(key).filter(|v| !v.is_empty());
    non_empty("HOME")
        .or_else(|| non_empty("USERPROFILE"))
        .map(PathBuf::from)
}

/// The default directory for database backups: `<home>/.cockatiel/backups`.
///
/// Deliberately OUTSIDE the working folder, so a deleted or moved working
/// folder cannot take the only backup with it. Falls back to
/// `./.cockatiel/backups` (relative to the cwd) when the home directory cannot
/// be resolved, so a backup is still attempted rather than skipped.
pub fn default_backup_dir() -> PathBuf {
    home_dir()
        .unwrap_or_else(|| PathBuf::from("."))
        .join(".cockatiel")
        .join("backups")
}

/// The default timeline backup file (see [`default_backup_dir`]).
pub fn default_timeline_backup_path() -> PathBuf {
    default_backup_dir().join("cockatiel_backup.db")
}

/// The home-directory timeline backup path to migrate TO, or `None` when the
/// current value is already an explicit path (leave it alone). A missing or
/// empty value, and the legacy in-folder default `./cockatiel_backup.db`, all
/// migrate. Pure so the migration rule is pinned by a test.
fn migrated_backup_path(current: Option<&str>) -> Option<String> {
    const LEGACY: &str = "./cockatiel_backup.db";
    let needs_migration = current
        .map(|v| v.trim().is_empty() || v == LEGACY)
        .unwrap_or(true);
    needs_migration.then(|| default_timeline_backup_path().to_string_lossy().to_string())
}

/// The pre-fix backup interval (seconds). Every five minutes re-copied the whole
/// timeline DB — with a grown file that is severe write amplification. The new
/// default is hourly.
const LEGACY_BACKUP_INTERVAL_SECS: u64 = 300;

/// Migrate the backup interval from the old 300s default to the new 3600s
/// default, or `None` when the current value is anything else (already migrated,
/// missing, or an explicit operator choice). Pure so the rule is pinned by a test.
pub(crate) fn migrated_backup_interval(current: Option<u64>) -> Option<u64> {
    (current == Some(LEGACY_BACKUP_INTERVAL_SECS)).then_some(default_timeline_backup_interval_secs() as u64)
}

/// Whether a per-snapshot `quick_check` setting still carries the old default of
/// `true` and should migrate to the new `false` default. A missing value (which
/// serde already resolves to `false`) or an explicit `false` needs no migration.
/// Pure so the rule is pinned by a test.
pub(crate) fn migrated_backup_integrity_check(current: Option<bool>) -> bool {
    current == Some(true)
}

/// The timeline backup location to actually USE at runtime: the configured
/// value, unless it is the legacy in-folder default or empty, in which case the
/// home-directory default. This is the same rule [`backfill_config_defaults`]
/// migrates the file to, applied to the in-memory config so the first boot
/// after the upgrade uses the home path immediately (not just the next one).
pub fn effective_timeline_backup_location(configured: &str) -> String {
    migrated_backup_path(Some(configured)).unwrap_or_else(|| configured.to_string())
}

/// The `config.json` template. `__TIMELINE_BACKUP__` is replaced with the
/// resolved default timeline backup path at creation time.
const CONFIG_TEMPLATE: &str = r##"{
    "timeline_database_location": "./cockatiel_data.db",
    "timeline_database_backup_location": "__TIMELINE_BACKUP__",
    "timeline_database_max_mb": 100,
    "timeline_archive_location": "./archive/cockatiel_archive.db",
    "timeline_archive_interval_hours": 24,
    "port": 9734,
    "node_port": 9735,
    "module_placements": {},
    "node_lease_timeout_secs": 30,
    "node_advertise_ip": "127.0.0.1",
    "allow_standby": false,
    "standby_idle_secs": 300,
    "standby_check_secs": 30,
    "config_sync_interval_secs": 300,
    "command_token": "!",
    "inputs": [],
    "preprocessModules": [],
    "inprocessModules": [],
    "postprocessModules": [],
    "module_probe_interval_secs": 30,
    "module_probe_response_secs": 15,
    "module_ping_interval_secs": 5,
    "module_ack_timeout_ms": 15000,
    "module_approval_policy": "auto-deny",
    "max_message_bytes": 16777216,
    "max_connections": 128,
    "handshake_timeout_secs": 10,
    "send_timeout_secs": 5,
    "recovery_grace_secs": 10,
    "start_paused": true,
    "shutdown_on_request": false,
    "prediction_creator_role": "mod",
    "timeline_backup_interval_secs": 3600,
    "timeline_integrity_check_on_open": true,
    "timeline_integrity_check_on_backup": false,
    "timeline_integrity_check_min_mb": 5,
    "log_min_severity": 0.3,
    "timeline_keep_noise_rows": 1000,
    "module_bans_enabled": true,
    "module_bans_refresh_secs": 60,
    "module_rescan_secs": 5,
    "currency_rates_path": "currency_rates.json",
    "currency_rates_url": "https://api.frankfurter.app/latest?from=USD&to=EUR,CNY,JPY,GBP,INR,AUD,CAD,BRL,MXN",
    "currency_rates_refresh_secs": 86400,
    "donation_score_basis": "ppp",
    "stats_database_location": "./stats.db",
    "stats_retention_hours": 168,
    "stats_sample_secs": 30,
    "restart_grace_ms": 200,
    "restart_shutdown_timeout_secs": 2,
    "restart_child_settle_secs": 1,
    "restart_early_fail_settle_secs": 2,
    "restart_direct_timeout_secs": 60,
    "restart_build_timeout_secs": 600,
    "restart_confirm_timeout_secs": 60,
    "restart_hold_secs": 120,
    "profiles": {
        "active": "auto",
        "initialized": false,
        "not_live": {"abbr": "off", "color": "#1e3a8a", "modules": []},
        "currently_live": {"abbr": "live", "color": "#dc2626", "modules": []},
        "custom": {},
        "adapters_profile_migrated": false
    }
}"##;

pub fn create_config(directory: PathBuf) -> Result<String, String> {
    let dev = dev_mode();
    let base = directory.join("config.json");
    if dev {
        reset_dev_config(&base);
    }
    let target = if dev { dev_sibling(&base, "dev-") } else { base.clone() };

    // Never overwrite an existing config — regenerating would rotate the
    // engine's settings and invalidate module ordering.
    if let Ok(content) = fs::read_to_string(&target) {
        return Ok(content);
    }

    // NOTE: secrets (PIN, JWT secret) intentionally live in `.env`, created by
    // `ensure_secrets` — config.json holds settings only. The default backup
    // lives in the home directory (outside the working folder); JSON-escape it
    // so a Windows path with backslashes stays valid.
    let backup = default_timeline_backup_path()
        .to_string_lossy()
        .replace('\\', "\\\\")
        .replace('"', "\\\"");
    let config = CONFIG_TEMPLATE.replace("__TIMELINE_BACKUP__", &backup);

    fs::write(&target, &config).map_err(|e| e.to_string())?;

    // In dev, also record the factory default once so the next dev start resets
    // to it.
    if dev {
        let def = dev_sibling(&base, "default-");
        if !def.exists() {
            let _ = fs::write(&def, &config);
        }
    }

    Ok(config)
}

/// Whether `COCKATIEL_NOCLEAR` is truthy (dev resets suppressed).
pub fn dev_noclear() -> bool {
    matches!(std::env::var("COCKATIEL_NOCLEAR"), Ok(v) if {
        let v = v.trim().to_ascii_lowercase();
        !(v.is_empty() || v == "0" || v == "false" || v == "no")
    })
}

/// Whether dev mode is active (`COCKATIEL_DEV` truthy). Inlined here because the
/// engine does not depend on `cockatiel-client`.
pub fn dev_mode() -> bool {
    match std::env::var("COCKATIEL_DEV") {
        Ok(v) => {
            let v = v.trim().to_ascii_lowercase();
            !(v.is_empty() || v == "0" || v == "false" || v == "no")
        }
        Err(_) => false,
    }
}

/// `config.json` -> `dev-config.json` / `default-config.json` (same directory).
fn dev_sibling(base: &std::path::Path, prefix: &str) -> PathBuf {
    let name = base
        .file_name()
        .map(|n| n.to_string_lossy().to_string())
        .unwrap_or_default();
    base.with_file_name(format!("{prefix}{name}"))
}

/// Path for engine runtime state in `dir`, dev-prefixed (`dev-<name>`) when
/// `COCKATIEL_DEV` is active so dev runs do not leak node/alias state into prod
/// files (and vice versa).
pub fn runtime_state_path(dir: &std::path::Path, name: &str) -> PathBuf {
    let base = dir.join(name);
    if dev_mode() {
        dev_sibling(&base, "dev-")
    } else {
        base
    }
}

/// In dev mode (unless `COCKATIEL_NOCLEAR`), drop the dev node registry,
/// remote-module aliases and their data dirs so each `--dev` run starts clean.
/// Never touches the production files. Best-effort; called before loading state.
pub fn reset_dev_runtime_state(config_dir: &std::path::Path) {
    if !dev_mode() || dev_noclear() {
        return;
    }
    let aliases_file = runtime_state_path(config_dir, "remote_modules.json");
    if let Ok(raw) = fs::read_to_string(&aliases_file) {
        if let Ok(serde_json::Value::Object(map)) = serde_json::from_str::<serde_json::Value>(&raw) {
            let data_root = crate::module_paths::data_root();
            for alias in map.keys() {
                if crate::remote_modules::valid_alias_name(alias) {
                    let _ = fs::remove_dir_all(crate::module_paths::module_data_dir_in(alias, &data_root));
                }
            }
        }
    }
    let _ = fs::remove_file(runtime_state_path(config_dir, "nodes.json"));
    let _ = fs::remove_file(&aliases_file);
    let _ = fs::remove_dir_all(runtime_state_path(config_dir, "remote_modules"));
    // Registered-module approvals/aliases are dev-scoped too: a clean --dev run
    // must not remember modules from the previous one.
    let _ = fs::remove_file(runtime_state_path(config_dir, "modules.json"));
}

/// In dev, reset `dev-config.json` from `default-config.json` (copy), or remove
/// it so the template regenerates. No-op outside dev or when `--noclear` is set.
fn reset_dev_config(base_config: &std::path::Path) {
    if !dev_mode() || dev_noclear() {
        return;
    }
    let dev = dev_sibling(base_config, "dev-");
    let def = dev_sibling(base_config, "default-");
    // Topology prepared by `scripts/prep-remote.sh --dev` is environment state,
    // not a user setting: keep node_port/node_advertise_ip across a clean dev
    // reset so plain `--dev` can drop remote modules/profiles while still
    // reaching the rig (the script is run before startup).
    let preserved: Option<serde_json::Value> = fs::read_to_string(&dev)
        .ok()
        .and_then(|raw| serde_json::from_str::<serde_json::Value>(&raw).ok())
        .map(|old| {
            let mut keep = serde_json::Map::new();
            for key in ["node_port", "node_advertise_ip"] {
                if let Some(v) = old.get(key) {
                    keep.insert(key.to_string(), v.clone());
                }
            }
            serde_json::Value::Object(keep)
        });
    if def.exists() {
        if let Some(keep) = preserved {
            if let (Ok(def_raw), Ok(mut def_json)) = (
                fs::read_to_string(&def),
                fs::read_to_string(&def).and_then(|r| {
                    serde_json::from_str::<serde_json::Value>(&r)
                        .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))
                }),
            ) {
                if let (Some(obj), Some(keep_obj)) =
                    (def_json.as_object_mut(), keep.as_object())
                {
                    for (k, v) in keep_obj {
                        obj.insert(k.clone(), v.clone());
                    }
                    if let Ok(pretty) = serde_json::to_string_pretty(&def_json) {
                        let _ = write_atomic(&dev, &pretty);
                        let _ = def_raw;
                        return;
                    }
                }
            }
        }
        let _ = fs::copy(&def, &dev);
    } else if dev.exists() {
        let _ = fs::remove_file(&dev);
    }
}

pub fn get_file(path: impl Into<PathBuf>) -> Result<String, std::io::Error> {
    fs::read_to_string(path.into())
}

/// Write a file atomically: write to a unique-name temp sibling (owner-only),
/// fsync, then rename over the target. `modules.json`/`config.json` are
/// written by BOTH the engine and the TUI supervisor — a torn/interleaved
/// write must never leave a half-written JSON the other side (or the engine's
/// size-based reload) can pick up. The temp name is a fresh UUIDv7 so an
/// attacker can't pre-create a symlink at a predictable `.name.tmp<pid>` path.
pub fn write_atomic(path: &PathBuf, content: &str) -> std::io::Result<()> {
    atomic_write_owner_only(path, content.as_bytes())
}

/// Byte-oriented variant of [`write_atomic`] for secret key material.
pub fn atomic_write_owner_only(path: &Path, content: &[u8]) -> std::io::Result<()> {
    let dir = path.parent().unwrap_or(Path::new("."));
    let tmp = dir.join(format!(
        ".{}.tmp{}",
        path.file_name().unwrap_or_default().to_string_lossy(),
        Uuid::now_v7()
    ));
    std::fs::write(&tmp, content)?;
    chmod_owner_only(&tmp)?;
    std::fs::File::open(&tmp)?.sync_all()?;
    std::fs::rename(&tmp, path)
}

/// Restrict a file to owner-only access (0o600 on unix). No-op on platforms
/// without unix permission bits. Used on secret stores and the TLS key.
pub fn chmod_owner_only(path: &Path) -> std::io::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))?;
    }
    #[cfg(not(unix))]
    {
        let _ = path;
    }
    Ok(())
}

pub fn modules_path(config_state: &Arc<Mutex<ConfigState>>) -> PathBuf {
    let state = config_state.lock().unwrap();
    let dir = state.path.parent().unwrap_or_else(|| Path::new("."));
    // Dev mode keeps its own approval registry (`dev-modules.json`) so modules
    // registered in one dev run (e.g. remote aliases) do not leak into the next
    // clean `--dev` run or into production.
    runtime_state_path(dir, "modules.json")
}

pub fn get_config(state: &Arc<Mutex<ConfigState>>) -> Config {
    let mut state = state.lock().unwrap();

    if let Ok(metadata) = fs::metadata(&state.path) {
        let size = metadata.len() as u32;
        let modified = metadata.modified().ok();

        if size != state.last_size || modified != state.last_modified {
            if let Ok(content) = fs::read_to_string(&state.path) {
                if let Ok(config) = serde_json::from_str(&content) {
                    state.config = config;
                    state.last_size = size;
                    state.last_modified = modified;
                }
            }
        }
    }

    state.config.clone()
}

/// Force `get_config` to re-read the file on its next call, bypassing the
/// size/mtime gate.
///
/// The gate exists so the message hot path never pays a file read when nothing
/// changed; this remains the explicit override for callers that know an
/// external rewrite happened even when the filesystem timestamps are coarse.
pub fn refresh_config(state: &Arc<Mutex<ConfigState>>) {
    let mut state = state.lock().unwrap();
    state.last_size = u32::MAX;
    state.last_modified = None;
}

pub async fn verify_config() -> Result<(String, PathBuf), Box<dyn std::error::Error>> {
    let dev = dev_mode();
    // In dev, reset the dev config from the factory default before reading it.
    let parent_base = PathBuf::from("../config.json");
    if dev {
        reset_dev_config(&parent_base);
    }
    let parent_path = if dev {
        dev_sibling(&parent_base, "dev-")
    } else {
        parent_base
    };
    if let Ok(content) = get_file(parent_path.clone()) {
        return Ok((content, parent_path));
    }

    let current = env::current_dir()?;

    let target = if current.ends_with("cockatiel-engine") {
        current.parent().unwrap_or(&current).to_path_buf()
    } else {
        current
    };

    let content = create_config(target.clone())?;

    let file = if dev {
        dev_sibling(&target.join("config.json"), "dev-")
    } else {
        target.join("config.json")
    };
    Ok((content, file))
}

pub fn update_config<F>(state: &Arc<Mutex<ConfigState>>, update: F)
where
    F: FnOnce(&mut Config),
{
    let mut state = state.lock().unwrap();

    // Re-read the file fresh BEFORE applying the update. The operator's TUI
    // rewrites config.json at runtime (Shift+up/down stage moves), and the
    // engine's in-memory copy can be stale until the next config-poll re-reads
    // it. Applying an update to a stale snapshot and writing it back would wipe
    // those external changes — the classic "moved a module and it snapped back"
    // bug. Reading the current on-disk state and updating on top of it keeps
    // every external write intact.
    if let Some(config) = fs::read_to_string(&state.path)
        .ok()
        .and_then(|content| serde_json::from_str::<Config>(&content).ok())
    {
        state.config = config;
    }

    update(&mut state.config);

    if let Ok(serialized) = serde_json::to_string_pretty(&state.config) {
        if write_atomic(&state.path, &serialized).is_ok() {
            if let Ok(metadata) = fs::metadata(&state.path) {
                state.last_size = metadata.len() as u32;
                state.last_modified = metadata.modified().ok();
            }
        }
    }
}

pub fn add_module_to_config(
    config_state: &Arc<Mutex<ConfigState>>,
    name: &str,
    position: &str,
    priority: i32,
) {
    update_config(config_state, |config| {
        // The operator's stage moves (the TUI's Shift+up/down) are the
        // AUTHORITATIVE placement once a module is in config.json. This
        // function runs on every module connect, and forcing a module back to
        // the position it happened to CONNECT with would silently revert a move
        // the operator just made (the classic "moves snap back" bug). So a
        // module already sitting in SOME ordering list keeps its operator-set
        // placement — only its priority is refreshed.
        let already_placed = ["input", "preprocess", "inprocess", "postprocess"]
            .iter()
            .any(|label| {
                let list = match *label {
                    "input" => &config.inputs,
                    "preprocess" => &config.preprocess_modules,
                    "inprocess" => &config.inprocess_modules,
                    "postprocess" => &config.postprocess_modules,
                    _ => unreachable!(),
                };
                list.iter().any(|entry| entry.name == name)
            });

        if already_placed {
            // Refresh the entry's priority wherever the operator placed it; do
            // not move it back to `position`.
            for list in [
                &mut config.inputs,
                &mut config.preprocess_modules,
                &mut config.inprocess_modules,
                &mut config.postprocess_modules,
            ] {
                if let Some(existing) = list.iter_mut().find(|entry| entry.name == name) {
                    existing.priority = priority;
                    return;
                }
            }
            return;
        }

        // Not placed yet (first registration): remove from the other stage
        // lists defensively, then add to `position` exactly once.
        let list = match position {
            "input" => &mut config.inputs,
            "preprocess" => &mut config.preprocess_modules,
            "inprocess" => &mut config.inprocess_modules,
            "postprocess" => &mut config.postprocess_modules,
            _ => return,
        };

        if let Some(existing) = list.iter_mut().find(|entry| entry.name == name) {
            existing.priority = priority;
            return;
        }

        list.push(ModuleEntry {
            name: name.into(),
            priority,
        });

        list.sort_by_key(|entry| entry.priority);
    });
}

#[cfg(test)]
mod backup_path_tests {
    use super::*;

    #[test]
    fn default_backup_dir_is_outside_the_working_folder() {
        let dir = default_backup_dir();
        assert!(dir.ends_with(".cockatiel/backups"), "got {dir:?}");
        assert_eq!(
            default_timeline_backup_path(),
            dir.join("cockatiel_backup.db")
        );
    }

    #[test]
    fn legacy_and_empty_backup_paths_migrate_to_home() {
        let home = default_timeline_backup_path().to_string_lossy().to_string();
        // Missing / empty / the legacy in-folder default all migrate.
        assert_eq!(migrated_backup_path(None), Some(home.clone()));
        assert_eq!(migrated_backup_path(Some("")), Some(home.clone()));
        assert_eq!(migrated_backup_path(Some("   ")), Some(home.clone()));
        assert_eq!(
            migrated_backup_path(Some("./cockatiel_backup.db")),
            Some(home)
        );
        // An explicit path (the home default itself, or anything else) is kept.
        assert_eq!(migrated_backup_path(Some("/mnt/backups/tl.db")), None);
        assert_eq!(
            migrated_backup_path(Some(&default_timeline_backup_path().to_string_lossy())),
            None
        );
    }

    #[test]
    fn effective_location_migrates_legacy_but_keeps_explicit() {
        let home = default_timeline_backup_path().to_string_lossy().to_string();
        assert_eq!(
            effective_timeline_backup_location("./cockatiel_backup.db"),
            home
        );
        assert_eq!(effective_timeline_backup_location(""), home);
        assert_eq!(
            effective_timeline_backup_location("/mnt/backups/tl.db"),
            "/mnt/backups/tl.db"
        );
    }

    #[test]
    fn create_config_embeds_the_home_backup_path_and_is_not_overwritten() {
        let dir = std::env::temp_dir().join(format!("ckt-cfg-{}", uuid::Uuid::now_v7()));
        std::fs::create_dir_all(&dir).unwrap();
        let content = create_config(dir.clone()).unwrap();
        let v: serde_json::Value = serde_json::from_str(&content).unwrap();
        assert_eq!(
            v["timeline_database_backup_location"].as_str().unwrap(),
            default_timeline_backup_path().to_string_lossy()
        );
        // A second call must not overwrite the existing file.
        assert_eq!(create_config(dir.clone()).unwrap(), content);
        let _ = std::fs::remove_dir_all(&dir);
    }
}

#[cfg(test)]
mod profile_tests {
    use super::*;

    fn def(modules: &[&str]) -> ProfileDef {
        ProfileDef {
            abbr: String::new(),
            color: String::new(),
            modules: modules.iter().map(|s| s.to_string()).collect(),
        }
    }

    fn seed_modules() -> Vec<(String, bool, bool)> {
        vec![
            ("always".to_string(), true, false),
            ("live".to_string(), false, true),
            ("off".to_string(), false, false),
            ("live-always".to_string(), true, true),
        ]
    }

    #[test]
    fn seed_splits_always_on_and_live_only() {
        let mut p = ProfilesConfig::default();
        assert!(p.seed_if_needed(&seed_modules()));
        // Always-on: autostart && !live_only.
        assert_eq!(p.not_live.modules, vec!["always".to_string()]);
        // Live set: always-on plus every live_only (sorted, deduped).
        assert_eq!(
            p.currently_live.modules,
            vec![
                "always".to_string(),
                "live".to_string(),
                "live-always".to_string()
            ]
        );
        assert!(p.initialized);
        // A second seed is a no-op (an operator-cleared set stays cleared).
        let mut empty = ProfilesConfig {
            initialized: true,
            ..ProfilesConfig::default()
        };
        assert!(!empty.seed_if_needed(&seed_modules()));
        assert!(empty.not_live.modules.is_empty());
    }

    #[test]
    fn active_name_follows_liveness_unless_custom_override() {
        let mut p = ProfilesConfig {
            currently_live: def(&["a"]),
            not_live: def(&["b"]),
            ..ProfilesConfig::default()
        };
        assert_eq!(p.active_name(false), "not_live");
        assert_eq!(p.active_name(true), "currently_live");
        // A custom override wins, regardless of liveness.
        p.custom.insert("gaming".to_string(), def(&["c"]));
        p.active = "gaming".to_string();
        assert_eq!(p.active_name(false), "gaming");
        assert_eq!(p.active_name(true), "gaming");
        // A dangling override falls back to liveness.
        p.active = "missing".to_string();
        assert_eq!(p.active_name(true), "currently_live");
    }

    #[test]
    fn desired_modules_are_the_active_profiles_set() {
        let p = ProfilesConfig {
            not_live: def(&["b"]),
            currently_live: def(&["a", "b"]),
            ..ProfilesConfig::default()
        };
        assert!(p.desired_modules(false).contains("b"));
        assert!(!p.desired_modules(false).contains("a"));
        assert!(p.desired_modules(true).contains("a"));
    }

    #[test]
    fn prune_unknown_drops_every_where_and_reports_change() {
        let mut p = ProfilesConfig {
            not_live: def(&["keep", "gone"]),
            currently_live: def(&["gone"]),
            ..ProfilesConfig::default()
        };
        p.custom.insert("x".to_string(), def(&["gone"]));
        let known: std::collections::HashSet<String> =
            ["keep".to_string()].into_iter().collect();
        assert!(p.prune_unknown(&known));
        assert_eq!(p.not_live.modules, vec!["keep".to_string()]);
        assert!(p.currently_live.modules.is_empty());
        assert!(p.custom.get("x").unwrap().modules.is_empty());
        // Nothing left to prune.
        assert!(!p.prune_unknown(&known));
    }

    #[test]
    fn containing_lists_profiles_in_display_order() {
        let mut p = ProfilesConfig {
            not_live: def(&["m"]),
            currently_live: def(&["m"]),
            ..ProfilesConfig::default()
        };
        p.custom.insert("c".to_string(), def(&["m"]));
        assert_eq!(
            p.containing("m"),
            vec!["not_live".to_string(), "currently_live".to_string(), "c".to_string()]
        );
    }

    #[test]
    fn normalize_styles_fills_reserved_defaults_and_custom_style() {
        let mut p = ProfilesConfig::default();
        p.not_live.abbr.clear();
        p.not_live.color.clear();
        p.currently_live.abbr.clear();
        p.currently_live.color.clear();
        p.custom.insert("gaming".to_string(), def(&["m"]));
        assert!(p.normalize_styles());
        assert_eq!(p.not_live.abbr, NOT_LIVE_ABBR);
        assert_eq!(p.currently_live.abbr, CUR_LIVE_ABBR);
        assert_eq!(p.not_live.color, NOT_LIVE_COLOR);
        let g = p.custom.get("gaming").unwrap();
        assert_eq!(g.abbr, "gam");
        assert!(g.color.starts_with('#') && g.color.len() == 7);
        // Idempotent once filled.
        assert!(!p.normalize_styles());
    }

    #[test]
    fn legacy_array_profiles_upgrade() {
        // Old configs stored profiles as bare arrays; ProfileDef accepts both.
        let mut p: ProfilesConfig = serde_json::from_str(
            r#"{"active":"auto","initialized":true,"not_live":["a"],"currently_live":["a","b"],"custom":{}}"#,
        )
        .unwrap();
        assert_eq!(p.not_live.modules, vec!["a".to_string()]);
        assert!(p.not_live.abbr.is_empty());
        // normalize_styles fills the reserved defaults.
        assert!(p.normalize_styles());
        assert_eq!(p.not_live.abbr, NOT_LIVE_ABBR);
        assert_eq!(p.currently_live.abbr, CUR_LIVE_ABBR);
        assert_eq!(p.not_live.color, NOT_LIVE_COLOR);
        // Object form round-trips.
        let o: ProfileDef =
            serde_json::from_str(r##"{"abbr":"off","color":"#112233","modules":["z"]}"##).unwrap();
        assert_eq!(o.abbr, "off");
        assert_eq!(o.color, "#112233");
    }

    #[test]
    fn legacy_default_colors_migrate() {
        let mut p = ProfilesConfig::default();
        p.not_live.color = "#6b7280".to_string();
        p.currently_live.color = "#22c55e".to_string();
        assert!(p.normalize_styles());
        assert_eq!(p.not_live.color, NOT_LIVE_COLOR);
        assert_eq!(p.currently_live.color, CUR_LIVE_COLOR);
        // An explicit non-default color is preserved.
        p.not_live.color = "#123456".to_string();
        p.normalize_styles();
        assert_eq!(p.not_live.color, "#123456");
    }

    #[test]
    fn exclude_modules_strips_adapters_everywhere() {
        let mut p = ProfilesConfig::default();
        p.not_live.modules = vec!["twitch-adapter".to_string(), "roll".to_string()];
        p.currently_live.modules = vec!["twitch-adapter".to_string()];
        p.custom
            .insert("g".to_string(), def(&["twitch-adapter", "clip"]));
        let ex: std::collections::HashSet<String> =
            ["twitch-adapter".to_string()].into_iter().collect();
        assert!(p.exclude_modules(&ex));
        assert_eq!(p.not_live.modules, vec!["roll".to_string()]);
        assert!(p.currently_live.modules.is_empty());
        assert_eq!(p.custom.get("g").unwrap().modules, vec!["clip".to_string()]);
        assert!(!p.exclude_modules(&ex), "idempotent");
    }

    #[test]
    fn hex_color_normalizes() {
        assert_eq!(normalize_hex_color("#ABCDEF").unwrap(), "#abcdef");
        assert_eq!(normalize_hex_color("abc").unwrap(), "#aabbcc");
        assert!(normalize_hex_color("nope").is_err());
        assert!(normalize_hex_color("#12345").is_err());
    }
}
