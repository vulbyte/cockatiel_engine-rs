// Command registry — the engine's record of which modules subscribe to which
// chat commands, plus the parsed-command parser.
//
// Modules register via the `Commands` protobuf payload:
//   - a non-empty `commands` list subscribes that module to those
//     (flag, command_name) pairs — the engine routes those commands to it;
//   - an EMPTY `commands` list makes the module a **catch-all** (it receives
//     every message, command or not);
//   - `alert_on_unknown_command` opts a module into the apology reply when a
//     user tries an unregistered command under one of its flags.
//
// The registry is a fast in-memory subscription check (no protobuf round-trip),
// which is what routing consults on every ingest.
use crate::cockatiel_protobuf::{Command, Commands, Flag};

/// Reserved `DatabaseQueryResult` push query id the engine sends to connected
/// modules/adapters when the global `command_token` changes live. Its
/// `result_blob` is JSON `{"command_token":"<normalized>"}`, letting modules
/// update live in addition to the launch-time env / `engine_info` value.
pub const COMMAND_TOKEN_QUERY: &str = "engine_command_token";

#[derive(Debug, Clone, Default)]
pub struct ModuleCommandReg {
    pub commands: Vec<Command>,
    pub catch_all: bool,
    pub alert_on_unknown: bool,
}

/// A `(flag, command_name)` pair claimed by more than one module. Registration
/// is last-writer-wins; this surfaces the overwrite so a collision is visible
/// (and fixable) instead of being silently resolved by registration order.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CommandCollision {
    pub flag: String,
    pub name: String,
    /// The module that previously owned the pair (now shadowed).
    pub existing_owner: String,
    /// The module whose registration overwrote it.
    pub new_owner: String,
}

#[derive(Debug, Clone)]
pub struct CommandRegistry {
    /// (flag, command_name) -> module that subscribed to it.
    index: std::collections::HashMap<(String, String), String>,
    /// module name -> its registration.
    modules: std::collections::HashMap<String, ModuleCommandReg>,
    /// The engine-owned global command token. Every registered command's flag
    /// is normalized to this value; modules/adapters never own the prefix.
    token: String,
}

impl Default for CommandRegistry {
    fn default() -> Self {
        Self {
            index: std::collections::HashMap::new(),
            modules: std::collections::HashMap::new(),
            token: crate::config::normalize_command_token("!"),
        }
    }
}

impl CommandRegistry {
    /// The current global command token (always normalized/non-empty).
    pub fn token(&self) -> &str {
        &self.token
    }

    /// Change the global command token, rewriting every stored command's
    /// `command_flag` and rebuilding the lookup index. Invalid/empty tokens
    /// fall back to `"!"`. Safe to call on every ingest/registration; it is a
    /// no-op (beyond re-normalizing) when the token didn't change.
    pub fn set_token(&mut self, token: &str) {
        let token = crate::config::normalize_command_token(token);
        if self.token == token && self.modules.values().all(|reg| {
            reg.commands.iter().all(|c| c.command_flag == token)
        }) {
            return;
        }
        self.token = token;
        for reg in self.modules.values_mut() {
            for cmd in &mut reg.commands {
                cmd.command_flag = self.token.clone();
            }
        }
        self.rebuild_index();
    }

    fn rebuild_index(&mut self) {
        self.index.clear();
        for (module, reg) in &self.modules {
            for cmd in &reg.commands {
                self.index.insert(
                    (cmd.command_flag.clone(), cmd.command_name.clone()),
                    module.clone(),
                );
            }
        }
    }

    /// (Re)register a module's command set. Replaces any prior registration
    /// for the same module. Module-provided `command_flag` values are ignored:
    /// every command is normalized to the registry's global token.
    ///
    /// Returns any `(flag, command_name)` pairs this registration claimed from a
    /// DIFFERENT module (last-writer-wins overwrites). The caller should log
    /// these as warnings so collisions are visible rather than silent.
    pub fn register(&mut self, module: &str, mut commands: Commands) -> Vec<CommandCollision> {
        for cmd in &mut commands.commands {
            cmd.command_flag = self.token.clone();
        }
        self.index.retain(|_, owner| owner != module);
        let reg = ModuleCommandReg {
            commands: commands.commands.clone(),
            catch_all: commands.commands.is_empty(),
            alert_on_unknown: commands.alert_on_unknown_command,
        };
        let mut collisions = Vec::new();
        for cmd in &reg.commands {
            let key = (cmd.command_flag.clone(), cmd.command_name.clone());
            if let Some(existing_owner) = self.index.get(&key)
                && existing_owner != module
            {
                collisions.push(CommandCollision {
                    flag: cmd.command_flag.clone(),
                    name: cmd.command_name.clone(),
                    existing_owner: existing_owner.clone(),
                    new_owner: module.to_string(),
                });
            }
            self.index.insert(key, module.to_string());
        }
        self.modules.insert(module.to_string(), reg);
        collisions
    }

    /// The module subscribed to a specific (flag, command). None if unregistered.
    pub fn owner(&self, flag: &str, name: &str) -> Option<String> {
        self.index
            .get(&(flag.to_string(), name.to_string()))
            .cloned()
    }

    /// Every module registered for a specific `(flag, command)`. Adapters on
    /// different platforms deliberately share `!ban`/`!timeout`/`!kick`, so
    /// routing must fan out to all of them; each adapter filters by its own
    /// `chat.platform`.
    pub fn owners(&self, flag: &str, name: &str) -> Vec<String> {
        let mut out: Vec<String> = self
            .modules
            .iter()
            .filter(|(_, reg)| {
                reg.commands
                    .iter()
                    .any(|c| c.command_flag == flag && c.command_name == name)
            })
            .map(|(module, _)| module.clone())
            .collect();
        out.sort();
        out
    }

    /// Case-insensitive `(flag, command)` owner lookup (used by engine-level
    /// commands like `!<command> restart` where the user's casing is free).
    pub fn owner_case_insensitive(&self, flag: &str, name: &str) -> Option<String> {
        self.index.iter().find_map(|((f, n), owner)| {
            (f.eq_ignore_ascii_case(flag) && n.eq_ignore_ascii_case(name))
                .then(|| owner.clone())
        })
    }

    /// Does any registered command use this flag prefix (e.g. `!`)?
    pub fn flag_known(&self, flag: &str) -> bool {
        self.index.keys().any(|(f, _)| f == flag)
    }

    /// The engine's global command token, as the flag-prefix list. Modules
    /// cannot introduce additional prefixes.
    pub fn flags(&self) -> Vec<String> {
        vec![self.token.clone()]
    }

    /// The command names registered under `flag` (for a "did you mean" hint).
    pub fn names(&self, flag: &str) -> Vec<String> {
        self.index
            .keys()
            .filter(|(f, _)| f == flag)
            .map(|(_, n)| n.clone())
            .collect()
    }

    /// The registered Flag definitions for a (flag, command), if any.
    pub fn command_flags(&self, flag: &str, name: &str) -> Vec<Flag> {
        self.index
            .get(&(flag.to_string(), name.to_string()))
            .and_then(|owner| {
                self.modules.get(owner).and_then(|reg| {
                    reg.commands
                        .iter()
                        .find(|c| c.command_flag == flag && c.command_name == name)
                })
            })
            .map(|c| c.command_flags.clone())
            .unwrap_or_default()
    }

    /// The description of a (flag, command), for `!help`.
    pub fn command_description(&self, flag: &str, name: &str) -> Option<String> {
        self.index
            .get(&(flag.to_string(), name.to_string()))
            .and_then(|owner| {
                self.modules.get(owner).and_then(|reg| {
                    reg.commands
                        .iter()
                        .find(|c| c.command_flag == flag && c.command_name == name)
                        .map(|c| c.command_description.clone())
                })
            })
    }

    /// Modules flagged as catch-alls (empty `Commands` registration).
    pub fn catch_alls(&self) -> Vec<String> {
        self.modules
            .iter()
            .filter(|(_, r)| r.catch_all)
            .map(|(m, _)| m.clone())
            .collect()
    }

    /// Whether a module has registered ANY command set (specific commands or a
    /// catch-all). Used to avoid clobbering a specific registration when a
    /// caller wants to add a catch-all fallback.
    pub fn has_registration(&self, module: &str) -> bool {
        self.modules.contains_key(module)
    }

    /// Whether `module` registered a NON-EMPTY command set — i.e. it only
    /// handles the specific commands it owns, as opposed to a catch-all or a
    /// module that never registered commands (both of which receive every
    /// message).
    pub fn is_command_scoped(&self, module: &str) -> bool {
        self.modules
            .get(module)
            .map(|r| !r.commands.is_empty())
            .unwrap_or(false)
    }

    /// Whether a command-scoped module should STILL receive plain (non-command)
    /// messages. A module that opted into `alert_on_unknown_command` is a
    /// catch-all-style handler for its flag (it wants to see chat), so it is not
    /// excluded from the plain-message fanout the way a pure command owner is.
    pub fn wants_plain_messages(&self, module: &str) -> bool {
        self.modules
            .get(module)
            .map(|r| r.alert_on_unknown)
            .unwrap_or(false)
    }

    /// A module that owns `flag` and has `alert_on_unknown_command` set, so an
    /// unregistered command under that flag gets the apology reply.
    pub fn alert_owner_for(&self, flag: &str) -> Option<String> {
        for ((f, _), owner) in &self.index {
            if f == flag
                && let Some(reg) = self.modules.get(owner)
                && reg.alert_on_unknown
            {
                return Some(owner.clone());
            }
        }
        None
    }

    /// Every registered command (for `!help`), deduplicated.
    pub fn all_commands(&self) -> Vec<Command> {
        let mut seen = std::collections::HashSet::new();
        let mut out = Vec::new();
        for reg in self.modules.values() {
            for c in &reg.commands {
                let key = (c.command_flag.clone(), c.command_name.clone());
                if seen.insert(key) {
                    out.push(c.clone());
                }
            }
        }
        out
    }

    /// The registered commands grouped by module name, in insertion order
    /// (deterministic: modules sorted, commands in registration order). Used by
    /// `!help` to group commands under their owning module.
    pub fn commands_by_module(&self) -> Vec<(String, Vec<Command>)> {
        let mut modules: Vec<String> = self.modules.keys().cloned().collect();
        modules.sort();
        modules
            .into_iter()
            .filter_map(|m| {
                let cmds = self.modules.get(&m).map(|r| r.commands.clone())?;
                if cmds.is_empty() {
                    None // a catch-all has no commands to show
                } else {
                    Some((m, cmds))
                }
            })
            .collect()
    }
}

/// A parsed chat command: the command + its flag values + the trailing args.
#[derive(Debug, Clone)]
pub struct ParsedCommand {
    /// The command with parsed Flag values attached (embedded in command_flags).
    pub command: Command,
    /// Everything after the command + flags (the message/args, trimmed).
    /// Consumed by the command modules (e.g. demerit's target + reason).
    #[allow(dead_code)]
    pub args: String,
}

/// Parse a raw message into a command, or None if it isn't a registered-flag
/// message. `-p:2` and `-p 2` are both accepted; bare `-d` = boolean "true";
/// the leading `-` is stripped so the flag name is just `p`.
pub fn parse_command(raw: &str, registry: &CommandRegistry) -> Option<ParsedCommand> {
    let raw = raw.trim();
    if raw.is_empty() {
        return None;
    }
    // Find which registered flag this message starts with.
    let mut matched_flag: Option<String> = None;
    for (f, _) in registry.index.keys() {
        if raw.starts_with(f) {
            // Pick the longest matching flag so "->" isn't shadowed by "-".
            match &matched_flag {
                Some(cur) if f.len() > cur.len() => matched_flag = Some(f.clone()),
                None => matched_flag = Some(f.clone()),
                _ => {}
            }
        }
    }
    let flag = matched_flag?;
    let after_flag = raw[flag.len()..].trim_start();
    if after_flag.is_empty() {
        return None;
    }
    // Command token = up to first whitespace.
    let (name, rest) = match after_flag.find(char::is_whitespace) {
        Some(i) => (&after_flag[..i], after_flag[i..].trim()),
        None => (after_flag, ""),
    };

    let definitions = registry.command_flags(&flag, name);
    let mut parsed_flags: Vec<Flag> = Vec::new();
    let mut args: Vec<String> = Vec::new();

    let rest = rest.trim();
    let raw_args = rest.to_string();
    if !rest.is_empty() {
        let tokens: Vec<String> = rest.split_whitespace().map(|p| p.to_string()).collect();
        let mut i = 0;
        while i < tokens.len() {
            let tok = &tokens[i];
            if tok.starts_with('-') && tok.len() > 1 {
                // Flag token: -name[:value] or -name [value].
                let body = &tok[1..];
                let (fname, inline_val) = match body.split_once(':') {
                    Some((n, v)) => (n.to_string(), Some(v.to_string())),
                    None => (body.to_string(), None),
                };
                let value = if let Some(v) = inline_val {
                    v
                } else if i + 1 < tokens.len() && !tokens[i + 1].starts_with('-') {
                    i += 1;
                    tokens[i].clone()
                } else {
                    "true".to_string()
                };
                let mut pf = Flag {
                    flag_name: fname.clone(),
                    flag_description: String::new(),
                    limiting_type: 0,
                    min_val: 0.0,
                    max_val: 0.0,
                    options: Vec::new(),
                    value,
                };
                // Copy the registered description/limits if known.
                if let Some(def) = definitions.iter().find(|d| d.flag_name == fname) {
                    pf.flag_description = def.flag_description.clone();
                    pf.limiting_type = def.limiting_type;
                    pf.min_val = def.min_val;
                    pf.max_val = def.max_val;
                    pf.options = def.options.clone();
                }
                parsed_flags.push(pf);
            } else {
                // Positional token = part of the trailing message/args.
                args.push(tok.clone());
            }
            i += 1;
        }
    }

    Some(ParsedCommand {
        command: Command {
            command_name: name.to_string(),
            command_flag: flag.clone(),
            command_description: registry
                .command_description(&flag, name)
                .unwrap_or_default(),
            command_flags: parsed_flags,
            raw_args,
        },
        args: args.join(" "),
    })
}
#[cfg(test)]
mod tests {
    use super::*;

    fn sample_registry() -> CommandRegistry {
        let mut r = CommandRegistry::default();
        // tts module registers `!tts` with flags p, r, v.
        let tts = Commands {
            commands: vec![Command {
                command_name: "tts".into(),
                command_flag: "!".into(),
                command_description: "read chat out loud".into(),
                command_flags: vec![
                    Flag {
                        flag_name: "p".into(),
                        flag_description: "priority".into(),
                        limiting_type: 0,
                        min_val: 0.0,
                        max_val: 0.0,
                        options: vec![],
                        value: String::new(),
                    },
                    Flag {
                        flag_name: "v".into(),
                        flag_description: "voice".into(),
                        limiting_type: 0,
                        min_val: 0.0,
                        max_val: 0.0,
                        options: vec![],
                        value: String::new(),
                    },
                ],
                raw_args: String::new(),
            }],
            alert_on_unknown_command: true,
        };
        r.register("tts-service", tts);
        // demerit module registers `!demerit` (no flags) — not alerting.
        let demerit = Commands {
            commands: vec![Command {
                command_name: "demerit".into(),
                command_flag: "!".into(),
                command_description: "demerit a user".into(),
                command_flags: vec![],
                raw_args: String::new(),
            }],
            alert_on_unknown_command: false,
        };
        r.register("demerit", demerit);
        r
    }

    #[test]
    fn parses_command_with_flags_both_forms() {
        let r = sample_registry();
        let p = parse_command("!tts -p 2 -r:1.4 -v 88 hey! how are you today?", &r).unwrap();
        assert_eq!(p.command.command_name, "tts");
        assert_eq!(p.command.command_flag, "!");
        let vals: Vec<(String, String)> = p
            .command
            .command_flags
            .iter()
            .map(|f| (f.flag_name.clone(), f.value.clone()))
            .collect();
        assert_eq!(
            vals,
            vec![
                ("p".to_string(), "2".to_string()),
                ("r".to_string(), "1.4".to_string()),
                ("v".to_string(), "88".to_string())
            ]
        );
        // The `-` is stripped; positional args = the trailing message.
        assert_eq!(p.args, "hey! how are you today?");
    }

    #[test]
    fn parses_demerit_with_mention_and_reason() {
        let r = sample_registry();
        let p = parse_command("!demerit @user saying offensive things", &r).unwrap();
        assert_eq!(p.command.command_name, "demerit");
        assert!(p.command.command_flags.is_empty());
        assert_eq!(p.args, "@user saying offensive things");
    }

    #[test]
    fn bare_flag_is_boolean() {
        let r = sample_registry();
        let p = parse_command("!tts -v hey there", &r).unwrap();
        assert_eq!(p.command.command_flags[0].value, "hey");
        // `-v` followed by "hey" — "hey" is consumed as the value; nothing left.
        let p2 = parse_command("!tts -v", &r).unwrap();
        assert_eq!(p2.command.command_flags[0].value, "true");
    }

    #[test]
    fn unknown_command_parses_but_has_no_owner() {
        let r = sample_registry();
        // `!unknown` starts with a registered flag (!) but isn't registered.
        let p = parse_command("!unknown foo", &r).unwrap();
        assert_eq!(p.command.command_name, "unknown");
        assert!(r.owner("!", "unknown").is_none());
        // alert_owner_for returns the module that alerts (tts-service owns "!").
        assert_eq!(r.alert_owner_for("!").unwrap(), "tts-service");
    }

    #[test]
    fn raw_args_preserves_exact_trailing_text() {
        let mut r = sample_registry();
        r.register(
            "roll",
            Commands {
                commands: vec![Command {
                    command_name: "roll".into(),
                    command_flag: "!".into(),
                    command_description: "roll dice".into(),
                    command_flags: vec![],
                    raw_args: String::new(),
                }],
                alert_on_unknown_command: false,
            },
        );
        assert_eq!(
            parse_command("!roll d20", &r).unwrap().command.raw_args,
            "d20"
        );
        assert_eq!(
            parse_command("!demerit @user saying offensive things", &r)
                .unwrap()
                .command
                .raw_args,
            "@user saying offensive things"
        );
        assert_eq!(
            parse_command("!tts -p 2 hello world", &r)
                .unwrap()
                .command
                .raw_args,
            "-p 2 hello world"
        );
        assert_eq!(parse_command("!fish", &r).unwrap().command.raw_args, "");
    }

    #[test]
    fn raw_args_with_custom_token() {
        let mut r = CommandRegistry::default();
        r.set_token("?");
        r.register(
            "fish-service",
            Commands {
                commands: vec![Command {
                    command_name: "fish".into(),
                    command_flag: "!".into(),
                    command_description: "fish".into(),
                    command_flags: vec![],
                    raw_args: String::new(),
                }],
                alert_on_unknown_command: false,
            },
        );
        let p = parse_command("?fish cast", &r).unwrap();
        assert_eq!(p.command.command_flag, "?");
        assert_eq!(p.command.command_name, "fish");
        assert_eq!(p.command.raw_args, "cast");
    }

    #[test]
    fn non_flag_message_is_none() {
        let r = sample_registry();
        assert!(parse_command("hello world", &r).is_none());
        assert!(parse_command(">tts hi", &r).is_none()); // ">" isn't registered
    }

    #[test]
    fn catch_all_and_owner() {
        let mut r = sample_registry();
        r.register(
            "catch-all-mod",
            Commands {
                commands: vec![],
                alert_on_unknown_command: false,
            },
        );
        assert_eq!(r.catch_alls(), vec!["catch-all-mod".to_string()]);
        assert_eq!(r.owner("!", "tts").unwrap(), "tts-service");
        assert_eq!(r.owner("!", "demerit").unwrap(), "demerit");
        assert_eq!(r.all_commands().len(), 2);
    }

    #[test]
    fn re_registration_on_reconnect_replaces_the_old_set() {
        let mut r = CommandRegistry::default();
        r.register(
            "mod",
            Commands {
                commands: vec![Command {
                    command_name: "old".into(),
                    command_flag: "!".into(),
                    command_description: String::new(),
                    command_flags: vec![],
                    raw_args: String::new(),
                }],
                alert_on_unknown_command: false,
            },
        );
        assert!(r.has_registration("mod"));
        assert_eq!(r.owner("!", "old").unwrap(), "mod");
        assert!(r.owner("!", "new").is_none());

        // A reconnect sends a FRESH CommandsPayload; it must REPLACE the old
        // set, never accumulate — a stale command from a previous connection
        // must not keep routing after the module reconnected with different
        // commands.
        r.register(
            "mod",
            Commands {
                commands: vec![Command {
                    command_name: "new".into(),
                    command_flag: "!".into(),
                    command_description: String::new(),
                    command_flags: vec![],
                    raw_args: String::new(),
                }],
                alert_on_unknown_command: true,
            },
        );
        assert!(
            r.owner("!", "old").is_none(),
            "old command must be gone after re-registration"
        );
        assert_eq!(r.owner("!", "new").unwrap(), "mod");
        assert_eq!(r.alert_owner_for("!"), Some("mod".to_string()));
        // Exactly one registration remains (no duplicate owner rows).
        assert_eq!(r.catch_alls(), Vec::<String>::new());
        assert_eq!(r.all_commands().len(), 1);
    }

    #[test]
    fn command_recipients_scopes_by_command_and_catch_all() {
        use crate::pipeline::command_recipients;
        let mut r = CommandRegistry::default();
        r.register(
            "tts-service",
            Commands {
                commands: vec![Command {
                    command_name: "tts".into(),
                    command_flag: "!".into(),
                    command_description: String::new(),
                    command_flags: vec![],
                    raw_args: String::new(),
                }],
                alert_on_unknown_command: false,
            },
        );
        r.register(
            "display",
            Commands {
                commands: vec![],
                alert_on_unknown_command: false,
            },
        );
        let stage = vec![
            "tts-service".to_string(),
            "display".to_string(),
            "other".to_string(),
        ];

        let cmd = Command {
            command_name: "tts".into(),
            command_flag: "!".into(),
            command_description: String::new(),
            command_flags: vec![],
            raw_args: String::new(),
        };
        // A registered command -> owner + catch-all.
        let targets = command_recipients(Some(&cmd), &r, &stage).unwrap();
        assert!(targets.contains(&"tts-service".to_string()));
        assert!(targets.contains(&"display".to_string()));
        assert!(
            !targets.contains(&"other".to_string()),
            "a module outside the stage is excluded"
        );

        // A plain message (no command) -> every stage module EXCEPT the
        // command-scoped one. Catch-alls and never-registered modules get it;
        // "tts-service" (which owns !tts) does not, so its price is not charged.
        let plain = command_recipients(None, &r, &stage).unwrap();
        assert!(plain.contains(&"display".to_string()));
        assert!(plain.contains(&"other".to_string()));
        assert!(
            !plain.contains(&"tts-service".to_string()),
            "command-scoped modules must be skipped for plain messages"
        );
    }
}
