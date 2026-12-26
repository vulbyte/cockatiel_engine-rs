use serde::{Deserialize, Serialize};
use std::{
    collections::HashMap,
    fs,
    path::{Path, PathBuf},
};

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CredentialField {
    pub key: String,
    pub label: String,

    #[serde(default)]
    pub sensitive: bool,

    #[serde(default)]
    pub list: bool,

    /// Optional fields don't block "config complete" and are not required
    /// (e.g. oauth_token, which is auto-acquired by the adapter).
    #[serde(default)]
    pub optional: bool,

    /// Environment-variable name this credential maps to (the key the module's
    /// own code reads, e.g. "KICK_CLIENT_ID"). Credentials are stored in the
    /// module's `.env` under this name so modules load them via `env::var`.
    /// Empty → falls back to the field `key`.
    #[serde(default)]
    pub env: String,
}

impl CredentialField {
    /// The env name used in the module's `.env` file.
    pub fn env_name(&self) -> &str {
        if self.env.is_empty() {
            &self.key
        } else {
            &self.env
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ModuleManifest {
    pub name: String,

    #[serde(default)]
    pub description: String,

    #[serde(default)]
    pub version: String,

    /// Optional UI accent colour (hex, e.g. `#9146FF`) supplied by the module
    /// author. Empty means "no preference"; the TUI picks a fallback.
    #[serde(default)]
    pub color: String,

    /// Non-empty for core components (engine/tui/user-db/test-runner); a
    /// launchable plugin leaves it empty or sets `"module"`. Discovery skips
    /// anything else — the engine's own `modules/` now holds the user-db
    /// component, which must NOT be launched as a chat module.
    #[serde(default)]
    pub kind: String,

    #[serde(default)]
    pub capabilities: String,

    #[serde(default)]
    pub root_file: String,

    #[serde(default)]
    pub launch_command: String,

    #[serde(default)]
    pub command_flags: Vec<String>,

    #[serde(default)]
    pub autostart: bool,

    /// Autostart gated on stream liveness: a `live_only` module starts only
    /// while a stream is live and stops when every stream ends. The engine
    /// checks the aggregate liveness on a configurable cadence (see
    /// `stream_live_check_secs`).
    #[serde(default)]
    pub live_only: bool,

    /// Prebuilt binary paths per OS + CPU architecture (e.g.
    /// `{"macos": {"aarch64": "target/release/foo"}}`), or a flat per-OS string
    /// (`{"macos": "target/release/foo"}`). Relative to the module directory.
    /// When a route resolves to an existing file the engine runs it directly
    /// instead of compiling via `launch_command`. Kept as raw JSON so the two
    /// accepted shapes need no bespoke deserializer.
    #[serde(default)]
    pub binary: serde_json::Value,

    /// Explicit build command (e.g. "cargo"). Unused by the engine's own
    /// launcher yet — retained for manifest parity with the TUI.
    #[serde(default)]
    pub build_command: String,

    #[serde(default)]
    pub build_flags: Vec<String>,

    #[serde(default)]
    pub terminal: bool,

    /// Explicit opt-in marking this module as a platform adapter (always-on,
    /// never started/stopped by profiles). Set by any adapter that does not
    /// declare a `platform:*` permission, so adapter handling is not limited to
    /// the modules that happen to exist today.
    #[serde(default)]
    pub adapter: bool,

    #[serde(default)]
    pub credentials: Vec<CredentialField>,

    /// Capabilities this module declares to the engine (e.g.
    /// `platform:twitch`, `adapter:send`, `adapter:channel-stats`,
    /// `adapter:stream-control`). Routing and authorization key off these;
    /// the engine no longer hardcodes adapter/module names. An empty list
    /// grants nothing (fail closed).
    #[serde(default)]
    pub permissions: Vec<String>,

    /// Optional setup/docs URL shown when the engine prompts the operator to
    /// approve this module. Empty means "no link".
    #[serde(default)]
    pub setup_url: String,

    /// Optional per-module dead-air threshold (seconds) before the engine
    /// probes this module. 0 = use the engine config default (30s).
    #[serde(default)]
    pub unresponsive_timeout_secs: u32,

    /// Optional per-module probe response window (seconds). 0 = use the
    /// engine config default (15s).
    #[serde(default)]
    pub probe_response_secs: u32,

    /// How much score a user must spend for the module to run on their
    /// message. 0 = free. Deducted from the user's CURRENT score when the
    /// module receives their message; the lifetime `total_score` is untouched.
    #[serde(default)]
    pub price: u32,

    /// The minimum rank (0-1 float) a user needs (rank >= this) for the module
    /// to run on their message. 0 = no rank requirement. Numbers are for
    /// logic; tier NAMES are a display concern from the root `rank_chart.json`.
    #[serde(default)]
    pub min_rank: f32,

    /// The minimum authority (role) a user needs for the module to run on
    /// their message. Cascades UP: 0=user (no gate), 1=sponsor, 2=mod,
    /// 3=admin, 4=owner. A missing field defaults to MOD — new
    /// modules are mod-gated by default; existing modules opt down to `user`
    /// (0) explicitly. This keeps the safe default (a random new module can't
    /// run for every viewer) while letting an operator open a module up.
    #[serde(default = "default_authority")]
    pub authority: u32,

    /// Optional per-module standby opt-out. `None` (absent) defers to the
    /// engine's `allow_standby` config; `Some(false)` always forbids standby.
    #[serde(default)]
    pub allow_standby: Option<bool>,
}

/// The default authority for a module with no explicit `authority` field: MOD
/// (2). New modules are mod-gated by default; existing modules explicitly set
/// `authority: 0` (user) to stay open.
pub fn default_authority() -> u32 {
    2
}

impl ModuleManifest {
    /// Resolve the prebuilt binary path (relative to the module directory) for
    /// the given OS key + CPU arch, or `None` when the manifest carries no
    /// usable route. Accepts the nested shape (`{"macos":{"aarch64":"..."}}`)
    /// and the legacy flat shape (`{"macos":"..."}`), where a flat route (or a
    /// single-entry arch map) applies to any arch.
    pub fn binary_route(&self, os: &str, arch: &str) -> Option<String> {
        let obj = self.binary.as_object()?;
        let os_val = obj.get(os)?;
        if let Some(path) = os_val.as_str() {
            return Some(path.to_string());
        }
        let arch_map = os_val.as_object()?;
        if let Some(path) = arch_map.get(arch).or_else(|| arch_map.get("*")) {
            return path.as_str().map(str::to_string);
        }
        if arch_map.len() == 1 {
            return arch_map
                .values()
                .next()
                .and_then(|v| v.as_str())
                .map(str::to_string);
        }
        None
    }
}

impl ModuleManifest {
    /// Whether this module is a platform ADAPTER (it monitors a platform's live
    /// state and drives `ChannelStats`). Adapters must always run so the engine
    /// can detect when a stream starts/ends; profiles never start/stop them.
    pub fn is_adapter(&self) -> bool {
        self.adapter
            || self
                .permissions
                .iter()
                .any(|p| p.starts_with("platform:") || p.starts_with("adapter:"))
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct DiscoveredModule {
    pub manifest: ModuleManifest,
    pub directory: PathBuf,
    /// Short (7-char) HEAD revision of the module's own git checkout, resolved
    /// once at discovery. `None` when the directory is not the root of a git
    /// work tree (including when it merely sits inside an unrelated parent
    /// repo) or git is unavailable.
    pub git_revision: Option<String>,
}

/// Run a git subcommand against `directory`, returning trimmed stdout on
/// success. Any failure (git missing, non-zero exit, non-UTF-8, empty output)
/// yields `None` — discovery must never fail because of git.
fn git_stdout(directory: &Path, args: &[&str]) -> Option<String> {
    let output = std::process::Command::new("git")
        .arg("-C")
        .arg(directory)
        .args(args)
        .output()
        .ok()?;
    if !output.status.success() {
        return None;
    }
    let stdout = String::from_utf8(output.stdout).ok()?;
    let trimmed = stdout.trim();
    if trimmed.is_empty() {
        None
    } else {
        Some(trimmed.to_string())
    }
}

/// Resolve the short HEAD revision of the git work tree rooted exactly at
/// `directory`.
///
/// The show-toplevel equality check is essential: a module directory nested
/// inside an unrelated parent repo would otherwise inherit that repo's SHA.
fn resolve_git_revision(directory: &Path) -> Option<String> {
    let toplevel = PathBuf::from(git_stdout(directory, &["rev-parse", "--show-toplevel"])?);
    let module_dir = directory.canonicalize().ok()?;
    let toplevel = toplevel.canonicalize().ok()?;
    if toplevel != module_dir {
        return None;
    }
    git_stdout(directory, &["rev-parse", "--short=7", "HEAD"])
}

#[derive(Debug, Default, Clone)]
pub struct ModuleRegistry {
    modules: HashMap<String, DiscoveredModule>,
    /// alias name -> original module name. An alias is a second launchable
    /// instance sharing the original's directory/manifest (the module_duplicate
    /// query); re-materialized on every discovery merge so a rescan does not
    /// drop it and manifest edits propagate.
    aliases: HashMap<String, String>,
}

/// The names that changed between two discovery snapshots.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct DiscoveryDelta {
    pub added: Vec<String>,
    pub removed: Vec<String>,
    pub changed: Vec<String>,
}

impl DiscoveryDelta {
    pub fn is_empty(&self) -> bool {
        self.added.is_empty() && self.removed.is_empty() && self.changed.is_empty()
    }
}

impl std::fmt::Display for DiscoveryDelta {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let names = |v: &[String]| {
            if v.is_empty() {
                "-".to_string()
            } else {
                v.join(",")
            }
        };
        write!(
            f,
            "added [{}], removed [{}], changed [{}]",
            names(&self.added),
            names(&self.removed),
            names(&self.changed)
        )
    }
}

impl ModuleRegistry {
    pub fn new() -> Self {
        Self {
            modules: HashMap::new(),
            aliases: HashMap::new(),
        }
    }

    /// Remove a discovered module from the in-memory registry (used when the
    /// control surface deletes it, so it leaves the module list immediately).
    /// Removing an original also drops its duplicate aliases; removing an alias
    /// only drops that alias.
    pub fn remove(&mut self, name: &str) {
        self.modules.remove(name);
        self.aliases.remove(name);
        let dependent: Vec<String> = self
            .aliases
            .iter()
            .filter(|(_, source)| source.as_str() == name)
            .map(|(alias, _)| alias.clone())
            .collect();
        for alias in dependent {
            self.aliases.remove(&alias);
            self.modules.remove(&alias);
        }
    }

    /// Register a duplicate instance of `source` under `alias`. The alias shares
    /// the source's directory/manifest; `start_module` launches it with
    /// `--name alias` and its own per-name data dir. Kept across discovery
    /// rescans as long as the source still exists.
    pub fn duplicate(&mut self, source: &str, alias: &str) -> Result<(), String> {
        let alias = alias.trim();
        if alias.is_empty() {
            return Err("duplicate module requires a name".to_string());
        }
        if self.modules.contains_key(alias) {
            return Err(format!("module already exists: {alias}"));
        }
        let mut module = self
            .modules
            .get(source)
            .cloned()
            .ok_or_else(|| format!("unknown module: {source}"))?;
        module.manifest.name = alias.to_string();
        // Resolve a duplicate-of-a-duplicate back to the original source name,
        // since only the original exists in a fresh disk discovery snapshot.
        let root = self.aliases.get(source).cloned().unwrap_or_else(|| source.to_string());
        self.aliases.insert(alias.to_string(), root);
        self.modules.insert(alias.to_string(), module);
        Ok(())
    }

    /// Update a discovered module's in-memory `autostart` flag (the caller also
    /// writes the manifest to disk) so the module list reflects it immediately.
    pub fn set_autostart(&mut self, name: &str, autostart: bool) {
        if let Some(m) = self.modules.get_mut(name) {
            m.manifest.autostart = autostart;
        }
    }

    /// Mutate a discovered module's in-memory manifest (the caller also writes
    /// the manifest to disk) so the live view reflects an edit immediately.
    pub fn mutate_manifest<F: FnOnce(&mut ModuleManifest)>(&mut self, name: &str, f: F) {
        if let Some(m) = self.modules.get_mut(name) {
            f(&mut m.manifest);
        }
    }

    pub fn discover(&mut self, roots: &[PathBuf]) -> Result<(), Vec<String>> {
        let mut errors = Vec::new();

        for root in roots {
            if !root.exists() {
                continue;
            }

            if !root.is_dir() {
                errors.push(format!(
                    "Module search path is not a directory: {}",
                    root.display()
                ));
                continue;
            }

            self.discover_in(root, &mut errors);
        }

        if errors.is_empty() {
            Ok(())
        } else {
            Err(errors)
        }
    }

    /// Recursively walk `dir`, collecting launchable module manifests.
    ///
    /// A directory that contains a `cockatiel_module_info.json` is a LEAF:
    /// whether it loads as a valid module or not (core `kind`, invalid JSON,
    /// empty name), we never descend into its internals (`src/`, `target/`, …).
    /// A directory without a manifest is scanned recursively. Non-directory
    /// entries are ignored.
    fn discover_in(&mut self, dir: &Path, errors: &mut Vec<String>) {
        let entries = match fs::read_dir(dir) {
            Ok(entries) => entries,
            Err(error) => {
                errors.push(format!(
                    "Could not read module directory {}: {}",
                    dir.display(),
                    error
                ));
                return;
            }
        };

        for entry in entries {
            let entry = match entry {
                Ok(entry) => entry,
                Err(error) => {
                    errors.push(format!("Could not read module directory entry: {}", error));
                    continue;
                }
            };

            let path = entry.path();

            if !path.is_dir() {
                continue;
            }

            let manifest_path = path.join("cockatiel_module_info.json");
            if manifest_path.exists() {
                // A directory with a manifest is a leaf — never scan its
                // internals for more modules.
                match Self::load_manifest(&path) {
                    Ok(Some(module)) => {
                        let name = module.manifest.name.clone();

                        if let std::collections::hash_map::Entry::Vacant(slot) =
                            self.modules.entry(name.clone())
                        {
                            slot.insert(module);
                        } else {
                            errors.push(format!(
                                "Duplicate module manifest for '{}': {}",
                                name,
                                path.display()
                            ));
                        }
                    }

                    Ok(None) => {}

                    Err(error) => {
                        errors.push(error);
                    }
                }
            } else {
                self.discover_in(&path, errors);
            }
        }
    }

    fn load_manifest(directory: &Path) -> Result<Option<DiscoveredModule>, String> {
        let manifest_path = directory.join("cockatiel_module_info.json");

        if !manifest_path.exists() {
            return Ok(None);
        }

        let contents = fs::read_to_string(&manifest_path)
            .map_err(|error| format!("Could not read {}: {}", manifest_path.display(), error))?;

        let manifest: ModuleManifest = serde_json::from_str(&contents).map_err(|error| {
            format!(
                "Invalid module manifest {}: {}",
                manifest_path.display(),
                error
            )
        })?;

        if manifest.name.trim().is_empty() {
            return Err(format!(
                "Module manifest {} has an empty name",
                manifest_path.display()
            ));
        }

        // Only launchable plugin modules are discovered. A core component
        // manifest (engine/tui/user-db/test-runner) carries a non-empty `kind`.
        if !manifest.kind.is_empty() && manifest.kind != "module" {
            return Ok(None);
        }

        Ok(Some(DiscoveredModule {
            manifest,
            directory: directory.to_path_buf(),
            git_revision: resolve_git_revision(directory),
        }))
    }

    /// Merge a fresh discovery snapshot into this registry.
    ///
    /// Present modules are replaced wholesale, so manifest edits (version,
    /// colour, credentials, gates, …) become visible immediately. When
    /// `prune_missing` is true, modules no longer found on disk are dropped;
    /// a caller that saw scan errors passes false so a transient failure (an
    /// unreadable directory, a half-written manifest) cannot make the whole
    /// registry disappear. Returns only the names that actually changed.
    pub fn merge_discovery(
        &mut self,
        fresh: ModuleRegistry,
        prune_missing: bool,
    ) -> DiscoveryDelta {
        let mut delta = DiscoveryDelta::default();

        let fresh_names: std::collections::HashSet<String> =
            fresh.modules.keys().cloned().collect();
        for (name, module) in fresh.modules {
            match self.modules.get(&name) {
                None => delta.added.push(name.clone()),
                Some(existing) if existing != &module => delta.changed.push(name.clone()),
                _ => {}
            }
            self.modules.insert(name, module);
        }

        if prune_missing {
            let alias_names: std::collections::HashSet<String> = self.aliases.keys().cloned().collect();
            self.modules.retain(|name, _| {
                if fresh_names.contains(name) || alias_names.contains(name) {
                    true
                } else {
                    delta.removed.push(name.clone());
                    false
                }
            });
        }

        // Re-materialize aliases from their (possibly updated) source module.
        let aliases = self.aliases.clone();
        for (alias, source) in aliases {
            if let Some(source_module) = self.modules.get(&source).cloned() {
                let mut alias_module = source_module;
                alias_module.manifest.name = alias.clone();
                match self.modules.get(&alias) {
                    Some(existing) if existing == &alias_module => {}
                    Some(_) => {
                        delta.changed.push(alias.clone());
                        self.modules.insert(alias, alias_module);
                    }
                    None => {
                        delta.added.push(alias.clone());
                        self.modules.insert(alias, alias_module);
                    }
                }
            } else {
                self.aliases.remove(&alias);
                if self.modules.remove(&alias).is_some() {
                    delta.removed.push(alias);
                }
            }
        }

        delta.added.sort();
        delta.removed.sort();
        delta.changed.sort();
        delta
    }

    /// Insert a synthetic/discovered module directly (used for engine-managed
    /// remote aliases whose manifest lives under `<config_dir>/remote_modules`).
    /// Keeping it in the map here means discovery rescans merge it normally when
    /// the remote-modules root is on the search path.
    pub fn insert_discovered(&mut self, manifest: ModuleManifest, directory: PathBuf) {
        let name = manifest.name.clone();
        self.modules.insert(
            name,
            DiscoveredModule {
                manifest,
                directory,
                git_revision: None,
            },
        );
    }

    pub fn get(&self, name: &str) -> Option<&DiscoveredModule> {
        self.modules.get(name)
    }

    /// The permissions a module's CURRENT discovered manifest declares.
    /// Unknown modules yield an empty slice, so every permission check fails
    /// closed.
    pub fn permissions(&self, name: &str) -> &[String] {
        self.modules
            .get(name)
            .map(|module| module.manifest.permissions.as_slice())
            .unwrap_or(&[])
    }

    /// Whether `name` declares `permission`. Unknown modules and undeclared
    /// permissions are both `false`.
    pub fn has_permission(&self, name: &str, permission: &str) -> bool {
        self.permissions(name)
            .iter()
            .any(|declared| declared == permission)
    }

    /// Every discovered module that declares `permission`, sorted by name so
    /// routing is deterministic.
    pub fn modules_with_permission(&self, permission: &str) -> Vec<String> {
        let mut names: Vec<String> = self
            .modules
            .iter()
            .filter(|(_, module)| {
                module
                    .manifest
                    .permissions
                    .iter()
                    .any(|declared| declared == permission)
            })
            .map(|(name, _)| name.clone())
            .collect();
        names.sort();
        names
    }

    /// Every discovered module that declares `platform:<platform>` (the
    /// platform-adapter capability), sorted by name.
    pub fn modules_for_platform(&self, platform: &str) -> Vec<String> {
        self.modules_with_permission(&format!("platform:{}", platform))
    }

    /// The module's declared setup URL, or an empty string when it has none.
    pub fn setup_url(&self, name: &str) -> &str {
        self.modules
            .get(name)
            .map(|module| module.manifest.setup_url.as_str())
            .unwrap_or("")
    }

    pub fn iter(&self) -> impl Iterator<Item = (&String, &DiscoveredModule)> {
        self.modules.iter()
    }

    pub fn len(&self) -> usize {
        self.modules.len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_root(tag: &str) -> PathBuf {
        std::env::temp_dir().join(format!("ckt-modmgr-{}-{}", tag, uuid::Uuid::now_v7()))
    }

    fn git(dir: &Path, args: &[&str]) -> Option<String> {
        let output = std::process::Command::new("git")
            .arg("-C")
            .arg(dir)
            .args(args)
            .output()
            .ok()?;
        if !output.status.success() {
            return None;
        }
        Some(String::from_utf8(output.stdout).ok()?.trim().to_string())
    }

    fn git_available() -> bool {
        std::process::Command::new("git")
            .arg("--version")
            .output()
            .map(|o| o.status.success())
            .unwrap_or(false)
    }

    fn write_manifest(dir: &Path, name: &str, kind: &str) {
        fs::create_dir_all(dir).unwrap();
        fs::write(
            dir.join("cockatiel_module_info.json"),
            format!(r#"{{"name":"{}","kind":"{}"}}"#, name, kind),
        )
        .unwrap();
    }

    #[test]
    fn discovers_a_module_nested_two_levels_deep() {
        let root = temp_root("nested");
        write_manifest(
            &root.join("group").join("deep-module"),
            "deep-module",
            "module",
        );

        let mut registry = ModuleRegistry::new();
        registry
            .discover(std::slice::from_ref(&root))
            .expect("discovery succeeds");

        assert!(registry.get("deep-module").is_some());
        assert_eq!(registry.len(), 1);
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn a_directory_with_a_manifest_is_a_leaf() {
        let root = temp_root("leaf");
        // The outer plugin is a leaf; its internals (e.g. `target/`) must not
        // be scanned even though they contain another manifest.
        write_manifest(&root.join("plugin-a"), "plugin-a", "module");
        write_manifest(
            &root.join("plugin-a").join("target").join("nested"),
            "should-not-be-found",
            "module",
        );

        let mut registry = ModuleRegistry::new();
        registry
            .discover(std::slice::from_ref(&root))
            .expect("discovery succeeds");

        assert!(registry.get("plugin-a").is_some());
        assert!(
            registry.get("should-not-be-found").is_none(),
            "a plugin directory must be a leaf"
        );
        assert_eq!(registry.len(), 1);
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn core_kind_components_are_skipped_and_do_not_block_walk() {
        let root = temp_root("core");
        write_manifest(&root.join("core-component"), "engine", "engine");
        write_manifest(&root.join("real-module"), "real-module", "module");

        let mut registry = ModuleRegistry::new();
        registry
            .discover(std::slice::from_ref(&root))
            .expect("discovery succeeds");

        assert!(
            registry.get("engine").is_none(),
            "core kind must be skipped"
        );
        assert!(registry.get("real-module").is_some());
        assert_eq!(registry.len(), 1);
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn non_directory_entries_are_ignored() {
        let root = temp_root("files");
        fs::create_dir_all(&root).unwrap();
        // A stray file, even one named like a manifest, is not a directory.
        fs::write(root.join("readme.txt"), "hello").unwrap();
        fs::write(
            root.join("cockatiel_module_info.json"),
            r#"{"name":"not-a-dir"}"#,
        )
        .unwrap();
        write_manifest(&root.join("actual-module"), "actual-module", "module");

        let mut registry = ModuleRegistry::new();
        registry
            .discover(std::slice::from_ref(&root))
            .expect("discovery succeeds");

        assert!(registry.get("not-a-dir").is_none());
        assert!(registry.get("actual-module").is_some());
        assert_eq!(registry.len(), 1);
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn git_revision_is_none_without_a_repository() {
        let dir = temp_root("nogit");
        write_manifest(&dir, "plain-module", "module");

        let discovered = ModuleRegistry::load_manifest(&dir)
            .expect("manifest loads")
            .expect("module is discovered");
        assert_eq!(discovered.git_revision, None);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn git_revision_is_the_short_head_of_the_module_repo() {
        if !git_available() {
            eprintln!("skipping: git is not available");
            return;
        }

        let dir = temp_root("git-module");
        write_manifest(&dir, "git-module", "module");

        let initialized = git(&dir, &["init"]).is_some()
            && git(&dir, &["config", "user.email", "test@example.com"]).is_some()
            && git(&dir, &["config", "user.name", "Cockatiel Test"]).is_some()
            && git(&dir, &["add", "."]).is_some()
            && git(&dir, &["commit", "-m", "init"]).is_some();
        if !initialized {
            eprintln!("skipping: could not initialize a test git repository");
            let _ = fs::remove_dir_all(&dir);
            return;
        }

        let expected =
            git(&dir, &["rev-parse", "--short=7", "HEAD"]).expect("expected short revision");
        assert_eq!(expected.len(), 7);

        let discovered = ModuleRegistry::load_manifest(&dir)
            .expect("manifest loads")
            .expect("module is discovered");
        assert_eq!(discovered.git_revision.as_deref(), Some(expected.as_str()));

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_module_nested_inside_an_unrelated_repo_has_no_revision() {
        if !git_available() {
            eprintln!("skipping: git is not available");
            return;
        }

        let parent = temp_root("unrelated-repo");
        fs::create_dir_all(&parent).unwrap();
        if git(&parent, &["init"]).is_none() {
            eprintln!("skipping: could not initialize a test git repository");
            let _ = fs::remove_dir_all(&parent);
            return;
        }

        let module_dir = parent.join("nested-module");
        write_manifest(&module_dir, "nested-module", "module");

        let discovered = ModuleRegistry::load_manifest(&module_dir)
            .expect("manifest loads")
            .expect("module is discovered");
        assert_eq!(
            discovered.git_revision, None,
            "a nested module must not inherit its unrelated parent repo's SHA"
        );

        let _ = fs::remove_dir_all(&parent);
    }

    #[test]
    fn manifest_color_is_optional_and_parsed() {
        let with_color: ModuleManifest =
            serde_json::from_value(serde_json::json!({ "name": "m", "color": "#9146FF" }))
                .expect("manifest with color deserializes");
        assert_eq!(with_color.color, "#9146FF");

        let without: ModuleManifest = serde_json::from_value(serde_json::json!({ "name": "m" }))
            .expect("minimal manifest deserializes");
        assert_eq!(without.color, "");
    }

    #[test]
    fn permissions_and_setup_url_drive_lookup_and_routing() {
        let root = temp_root("permissions");
        let adapter = root.join("twitch");
        fs::create_dir_all(&adapter).unwrap();
        fs::write(
            adapter.join("cockatiel_module_info.json"),
            r#"{
                "name": "twitch-adapter",
                "kind": "module",
                "permissions": ["platform:twitch", "adapter:send", "adapter:channel-stats", "adapter:stream-control"],
                "setup_url": "https://example.test/setup"
            }"#,
        )
        .unwrap();
        write_manifest(&root.join("plain"), "plain", "module");

        let mut registry = ModuleRegistry::new();
        registry
            .discover(std::slice::from_ref(&root))
            .expect("discovery succeeds");

        assert!(registry.has_permission("twitch-adapter", "adapter:send"));
        assert!(registry.has_permission("twitch-adapter", "adapter:channel-stats"));
        assert!(registry.has_permission("twitch-adapter", "adapter:stream-control"));
        assert_eq!(
            registry.modules_with_permission("adapter:send"),
            vec!["twitch-adapter".to_string()]
        );
        assert_eq!(
            registry.modules_for_platform("twitch"),
            vec!["twitch-adapter".to_string()]
        );
        assert!(registry.modules_for_platform("kick").is_empty());
        assert_eq!(
            registry.setup_url("twitch-adapter"),
            "https://example.test/setup"
        );

        // Missing fields default to "no permissions / no link".
        assert!(registry.permissions("plain").is_empty());
        assert!(!registry.has_permission("plain", "adapter:send"));
        assert_eq!(registry.setup_url("plain"), "");
        // Unknown modules fail closed too.
        assert!(!registry.has_permission("missing", "adapter:send"));
        assert!(registry.permissions("missing").is_empty());

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn merge_discovery_adds_removes_and_updates_changed_manifests() {
        let root = temp_root("merge");
        write_manifest(&root.join("keep"), "keep", "module");
        write_manifest(&root.join("change"), "change", "module");
        write_manifest(&root.join("remove"), "remove", "module");

        let mut old = ModuleRegistry::new();
        old.discover(std::slice::from_ref(&root))
            .expect("initial discovery succeeds");

        // Rewrite the changed module's manifest and delete the removed one.
        fs::write(
            root.join("change").join("cockatiel_module_info.json"),
            r##"{"name":"change","kind":"module","version":"2.0.0","color":"#fff"}"##,
        )
        .unwrap();
        fs::remove_dir_all(root.join("remove")).unwrap();
        write_manifest(&root.join("new"), "new", "module");

        let mut fresh = ModuleRegistry::new();
        fresh
            .discover(std::slice::from_ref(&root))
            .expect("second discovery succeeds");

        let delta = old.merge_discovery(fresh, true);

        assert_eq!(delta.added, vec!["new".to_string()]);
        assert_eq!(delta.removed, vec!["remove".to_string()]);
        assert_eq!(delta.changed, vec!["change".to_string()]);

        assert!(old.get("new").is_some());
        assert!(old.get("remove").is_none());
        assert!(old.get("keep").is_some());
        let changed = old.get("change").expect("changed module remains");
        assert_eq!(changed.manifest.version, "2.0.0");
        assert_eq!(changed.manifest.color, "#fff");

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn merge_discovery_without_prune_keeps_missing_modules() {
        let root = temp_root("merge-keep");
        write_manifest(&root.join("keep"), "keep", "module");

        let mut old = ModuleRegistry::new();
        old.discover(std::slice::from_ref(&root))
            .expect("initial discovery succeeds");

        // An empty snapshot simulates a transient scan failure.
        let delta = old.merge_discovery(ModuleRegistry::new(), false);

        assert!(delta.is_empty(), "nothing was added/changed/removed");
        assert!(
            old.get("keep").is_some(),
            "a failed scan must not wipe the registry"
        );

        let _ = fs::remove_dir_all(&root);
    }
}
