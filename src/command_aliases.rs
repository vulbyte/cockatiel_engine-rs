//! Persisted module → chat-command aliases.
//!
//! When a module is down, its in-memory `CommandRegistry` registration is gone,
//! so `<token><command> restart` cannot resolve commands whose word differs from
//! the manifest/module name (e.g. `!bannedwords` → `banned-words`). The engine
//! records every command each module registers under the CURRENT global command
//! token in `command_aliases.json` next to `config.json`/`modules.json`, and
//! restart target resolution falls back to that persisted map. Aliases are only
//! used for restart resolution — never seeded into routing/help. Legacy files
//! (including names-only arrays and old `!`/other flags) still load; resolution
//! is keyed on command words and the global token.

use crate::cockatiel_protobuf::Commands;
use crate::config::{ConfigState, normalize_command_token, write_atomic};
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, BTreeSet, HashSet},
    fs,
    path::{Path, PathBuf},
    sync::{Arc, Mutex},
};

/// One persisted `(flag, command_name)` pair registered by a module.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct CommandAlias {
    pub flag: String,
    pub name: String,
}

impl CommandAlias {
    pub fn display(&self) -> String {
        format!("{}{}", self.flag, self.name)
    }
}

/// The `command_aliases.json` path in the engine directory.
pub fn command_aliases_path(config_state: &Arc<Mutex<ConfigState>>) -> PathBuf {
    crate::config::modules_path(config_state)
        .parent()
        .unwrap_or(&PathBuf::from("."))
        .join("command_aliases.json")
}

#[derive(Deserialize)]
#[serde(untagged)]
enum StoredAliases {
    Pairs(Vec<CommandAlias>),
    LegacyNames(Vec<String>),
}

fn normalize_aliases(mut aliases: Vec<CommandAlias>) -> Vec<CommandAlias> {
    aliases.sort();
    aliases.dedup();
    aliases
}

/// Read the persisted map. A missing or unparseable file loads as empty.
/// Legacy `{module: [names]}` files migrate as flag `!` aliases.
pub fn load_aliases(path: &Path) -> BTreeMap<String, Vec<CommandAlias>> {
    fs::read_to_string(path)
        .ok()
        .and_then(|content| {
            serde_json::from_str::<BTreeMap<String, StoredAliases>>(&content).ok()
        })
        .map(|map| {
            map.into_iter()
                .map(|(module, stored)| {
                    let aliases = match stored {
                        StoredAliases::Pairs(pairs) => pairs,
                        StoredAliases::LegacyNames(names) => names
                            .into_iter()
                            .map(|name| CommandAlias {
                                flag: "!".to_string(),
                                name,
                            })
                            .collect(),
                    };
                    (module, normalize_aliases(aliases))
                })
                .collect()
        })
        .unwrap_or_default()
}

fn write_aliases(path: &Path, map: &BTreeMap<String, Vec<CommandAlias>>) {
    let json = serde_json::to_string_pretty(map).unwrap_or_else(|_| "{}".to_string());
    let _ = write_atomic(&path.to_path_buf(), &json);
}

#[derive(Clone)]
pub struct CommandAliases {
    path: PathBuf,
    aliases: Arc<Mutex<BTreeMap<String, Vec<CommandAlias>>>>,
}

impl CommandAliases {
    pub fn load(config_state: &Arc<Mutex<ConfigState>>) -> Self {
        let path = command_aliases_path(config_state);
        let aliases = load_aliases(&path);
        Self {
            path,
            aliases: Arc::new(Mutex::new(aliases)),
        }
    }

    /// From an explicit path (tests).
    #[cfg(test)]
    fn load_at(path: PathBuf) -> Self {
        let aliases = load_aliases(&path);
        Self {
            path,
            aliases: Arc::new(Mutex::new(aliases)),
        }
    }

    /// Replace `module`'s recorded aliases with every command it registered,
    /// stored under the current global command token. Sorted and deduped;
    /// persisted best-effort.
    pub fn record_commands(&self, module: &str, commands: &Commands, token: &str) {
        let token = normalize_command_token(token);
        let aliases = normalize_aliases(
            commands
                .commands
                .iter()
                .map(|c| CommandAlias {
                    flag: token.clone(),
                    name: c.command_name.clone(),
                })
                .collect(),
        );
        let snapshot = {
            let mut map = self.aliases.lock().unwrap();
            map.insert(module.to_string(), aliases);
            map.clone()
        };
        write_aliases(&self.path, &snapshot);
    }

    /// Drop a module's aliases (idempotent), persisting best-effort.
    #[allow(dead_code)]
    pub fn remove(&self, module: &str) {
        let snapshot = {
            let mut map = self.aliases.lock().unwrap();
            if map.remove(module).is_none() {
                return;
            }
            map.clone()
        };
        write_aliases(&self.path, &snapshot);
    }

    /// Every distinct persisted flag prefix, sorted.
    pub fn flags(&self) -> Vec<String> {
        let map = self.aliases.lock().unwrap();
        let flags: BTreeSet<String> = map
            .values()
            .flat_map(|aliases| aliases.iter().map(|a| a.flag.clone()))
            .collect();
        flags.into_iter().collect()
    }

    /// All persisted aliases for a module, sorted by `(flag, name)`.
    pub fn aliases_for(&self, module: &str) -> Vec<CommandAlias> {
        self.aliases
            .lock()
            .unwrap()
            .get(module)
            .cloned()
            .unwrap_or_default()
    }

    /// Resolve a command word (case-insensitive) to its module only when it
    /// maps uniquely to exactly one module. Prefers aliases under `flag`, then
    /// falls back to a unique word match across all flags. Ambiguous or unknown
    /// → `None`.
    pub fn resolve_command<'a>(&self, word: &str, flag: impl Into<Option<&'a str>>) -> Option<String> {
        let flag = flag.into();
        let map = self.aliases.lock().unwrap();
        if let Some(flag) = flag {
            let mut matches: HashSet<&str> = HashSet::new();
            for (module, aliases) in map.iter() {
                if aliases.iter().any(|a| {
                    a.flag.eq_ignore_ascii_case(flag) && a.name.eq_ignore_ascii_case(word)
                }) {
                    matches.insert(module.as_str());
                }
            }
            if !matches.is_empty() {
                return (matches.len() == 1)
                    .then(|| matches.into_iter().next().map(str::to_string))
                    .flatten();
            }
        }
        let mut matches: HashSet<&str> = HashSet::new();
        for (module, aliases) in map.iter() {
            if aliases.iter().any(|a| a.name.eq_ignore_ascii_case(word)) {
                matches.insert(module.as_str());
            }
        }
        if matches.len() == 1 {
            matches.into_iter().next().map(str::to_string)
        } else {
            None
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cockatiel_protobuf::Command;

    fn temp_dir(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("ckt-aliases-{tag}-{}", uuid::Uuid::now_v7()));
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn state_with_dir(dir: &Path) -> Arc<Mutex<ConfigState>> {
        let path = dir.join("config.json");
        let content =
            r#"{"timeline_database_location":"./x.db","timeline_database_backup_location":"./y.db","port":9734}"#;
        fs::write(&path, content).unwrap();
        let cfg: crate::config::Config = serde_json::from_str(content).unwrap();
        Arc::new(Mutex::new(ConfigState {
            path,
            last_size: 0,
            last_modified: None,
            config: cfg,
            pin: 0,
            jwt_secret: String::new(),
        }))
    }

    fn commands(names: &[(&str, &str)]) -> Commands {
        Commands {
            commands: names
                .iter()
                .map(|(flag, name)| Command {
                    command_name: name.to_string(),
                    command_flag: flag.to_string(),
                    command_description: String::new(),
                    command_flags: vec![],
                    raw_args: String::new(),
                })
                .collect(),
            alert_on_unknown_command: false,
        }
    }

    fn alias(flag: &str, name: &str) -> CommandAlias {
        CommandAlias {
            flag: flag.to_string(),
            name: name.to_string(),
        }
    }

    #[test]
    fn missing_file_loads_empty() {
        let dir = temp_dir("missing");
        let path = dir.join("command_aliases.json");
        assert!(load_aliases(&path).is_empty());
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn corrupt_file_loads_empty() {
        let dir = temp_dir("corrupt");
        let path = dir.join("command_aliases.json");
        fs::write(&path, "not json").unwrap();
        assert!(load_aliases(&path).is_empty());
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn legacy_shape_migrates_names_to_bang_flag() {
        let dir = temp_dir("legacy");
        let path = dir.join("command_aliases.json");
        fs::write(
            &path,
            r#"{"banned-words":["words","bannedwords"]}"#,
        )
        .unwrap();
        let loaded = load_aliases(&path);
        assert_eq!(
            loaded.get("banned-words").unwrap(),
            &vec![alias("!", "bannedwords"), alias("!", "words")]
        );
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn record_round_trips_all_commands_under_current_token() {
        let dir = temp_dir("roundtrip");
        let state = state_with_dir(&dir);
        let aliases = CommandAliases::load(&state);
        aliases.record_commands(
            "banned-words",
            &commands(&[
                ("!", "bannedwords"),
                ("?", "other"),
                ("!", "bannedwords"),
                ("!", "words"),
            ]),
            "?",
        );
        let path = command_aliases_path(&state);
        assert!(path.exists());
        let loaded = load_aliases(&path);
        // Module-provided flags are ignored: every alias is stored under the
        // engine's current global token.
        assert_eq!(
            loaded.get("banned-words").unwrap(),
            &vec![
                alias("?", "bannedwords"),
                alias("?", "other"),
                alias("?", "words"),
            ]
        );
        let reloaded = CommandAliases::load(&state);
        assert_eq!(
            reloaded.resolve_command("BANNEDWORDS", "?"),
            Some("banned-words".to_string())
        );
        assert_eq!(
            reloaded.resolve_command("other", "?"),
            Some("banned-words".to_string())
        );
        assert_eq!(reloaded.flags(), vec!["?".to_string()]);
        assert_eq!(
            reloaded.aliases_for("banned-words"),
            vec![
                alias("?", "bannedwords"),
                alias("?", "other"),
                alias("?", "words"),
            ]
        );
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn re_registration_replaces_previous_list() {
        let dir = temp_dir("reregister");
        let state = state_with_dir(&dir);
        let aliases = CommandAliases::load(&state);
        aliases.record_commands("m", &commands(&[("!", "old")]), "!");
        aliases.record_commands("m", &commands(&[("!", "new")]), "!");
        assert_eq!(aliases.resolve_command("old", "!"), None);
        assert_eq!(
            aliases.resolve_command("new", "!"),
            Some("m".to_string())
        );
        let loaded = load_aliases(&command_aliases_path(&state));
        assert_eq!(loaded.get("m").unwrap(), &vec![alias("!", "new")]);
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn case_insensitive_unique_and_ambiguous_lookup() {
        let dir = temp_dir("lookup");
        let aliases = CommandAliases::load_at(dir.join("command_aliases.json"));
        aliases.record_commands("alpha", &commands(&[("!", "shared"), ("!", "OnlyAlpha")]), "!");
        aliases.record_commands("beta", &commands(&[("!", "shared")]), "!");
        assert_eq!(
            aliases.resolve_command("onlyalpha", "!"),
            Some("alpha".to_string())
        );
        assert_eq!(aliases.resolve_command("SHARED", "!"), None);
        assert_eq!(aliases.resolve_command("missing", "!"), None);
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn flag_hint_prefers_matching_flag_then_falls_back_uniquely() {
        let dir = temp_dir("flag-hint");
        let aliases = CommandAliases::load_at(dir.join("command_aliases.json"));
        aliases.record_commands("alpha", &commands(&[("?", "shared"), ("!", "alphaonly")]), "?");
        aliases.record_commands("beta", &commands(&[("!", "shared")]), "!");
        assert_eq!(
            aliases.resolve_command("shared", "?"),
            Some("alpha".to_string())
        );
        assert_eq!(
            aliases.resolve_command("shared", "!"),
            Some("beta".to_string())
        );
        // No match under the hinted flag falls back to a unique match elsewhere.
        assert_eq!(
            aliases.resolve_command("alphaonly", "?"),
            Some("alpha".to_string())
        );
        assert_eq!(
            aliases.resolve_command("alphaonly", "!"),
            Some("alpha".to_string())
        );
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn legacy_stored_flags_still_resolve_under_a_new_global_token() {
        let dir = temp_dir("legacy-flags");
        let path = dir.join("command_aliases.json");
        fs::write(
            &path,
            r#"{"fish-service":[{"flag":"!","name":"fish"}]}"#,
        )
        .unwrap();
        let aliases = CommandAliases::load_at(path);
        // Old `!`-flag alias is still found by unique word under the new token
        // hint, so restart resolution survives a prefix change.
        assert_eq!(
            aliases.resolve_command("fish", "?"),
            Some("fish-service".to_string())
        );
        let _ = fs::remove_dir_all(dir);
    }
}
