//! `<token>help` rendering.
//!
//! The output is deliberately Markdown-shaped (headings, ordered lists and
//! two-space-continued list items) so Discord and other Markdown-aware clients
//! render it cleanly, while plain clients still see a readable structure.

use crate::cockatiel_protobuf::{Flag, FlagLimitType};
use crate::command_registry::CommandRegistry;

/// Render the `<token>help` overview: every module with its commands, each numbered.
pub fn format_overview(registry: &CommandRegistry) -> String {
    let token = registry.token();
    let mut lines = vec!["## Commands".to_string(), String::new()];
    let by_module = registry.commands_by_module();
    if by_module.is_empty() {
        lines.push("_No commands are available yet._".to_string());
        lines.push(String::new());
        lines.push(format!(
            "Admins/owners can restart a supervised module with `{token}<module-or-command> restart`."
        ));
        return lines.join("\n");
    }
    for (module, commands) in by_module {
        lines.push(format!("### {module}"));
        for (i, c) in commands.iter().enumerate() {
            lines.push(format!(
                "{}. `{}{}` — {}",
                i + 1,
                c.command_flag,
                c.command_name,
                c.command_description
            ));
        }
        lines.push(String::new());
    }
    while lines.last().is_some_and(|l| l.is_empty()) {
        lines.pop();
    }
    lines.push(String::new());
    lines.push(format!(
        "Admins/owners can restart a supervised module with `{token}<module-or-command> restart`."
    ));
    lines.join("\n")
}

/// Render `<token>help <module>`: the module's commands, each with its flags and
/// inferred value types.
pub fn format_module(registry: &CommandRegistry, module: &str) -> Option<String> {
    let token = registry.token();
    let commands = registry
        .commands_by_module()
        .into_iter()
        .find(|(m, _)| m.eq_ignore_ascii_case(module))
        .map(|(_, cmds)| cmds)?;
    let mut lines = vec![format!("## `{token}help {module}`"), String::new()];
    for c in &commands {
        lines.push(format!("### `{}{}`", c.command_flag, c.command_name));
        if !c.command_description.is_empty() {
            lines.push(c.command_description.clone());
            lines.push(String::new());
        }
        if c.command_flags.is_empty() {
            lines.push("_No options._".to_string());
        } else {
            lines.push("Options:".to_string());
            for f in &c.command_flags {
                lines.push(format!("- `-{}` — {}", f.flag_name, flag_value_type(f)));
                if !f.flag_description.is_empty() {
                    lines.push(format!("  {}", f.flag_description));
                }
            }
        }
        lines.push(String::new());
    }
    lines.push(format!("Use `{token}help` to list every command."));
    Some(lines.join("\n"))
}

/// The inferred value type string for a flag, from its `limiting_type`.
fn flag_value_type(f: &Flag) -> String {
    match FlagLimitType::try_from(f.limiting_type).unwrap_or(FlagLimitType::Unspecified) {
        FlagLimitType::Any => "text".to_string(),
        FlagLimitType::Options => {
            if f.options.is_empty() {
                "a value".to_string()
            } else {
                format!("one of: {}", f.options.join(" | "))
            }
        }
        FlagLimitType::Range => {
            if f.min_val == 0.0 && f.max_val == 0.0 {
                "a number".to_string()
            } else {
                format!("a number ({}..{})", f.min_val, f.max_val)
            }
        }
        FlagLimitType::Unspecified => "a value".to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cockatiel_protobuf::{Command, Commands};

    fn flag(name: &str, desc: &str, limiting: i32, min: f32, max: f32, options: Vec<&str>) -> Flag {
        Flag {
            flag_name: name.into(),
            flag_description: desc.into(),
            limiting_type: limiting,
            min_val: min,
            max_val: max,
            options: options.into_iter().map(String::from).collect(),
            value: String::new(),
        }
    }

    fn registry() -> CommandRegistry {
        let mut r = CommandRegistry::default();
        r.register(
            "predictions",
            Commands {
                commands: vec![
                    Command {
                        command_name: "pred".into(),
                        command_flag: "!".into(),
                        command_description: "start/stop a zero-sum prediction".into(),
                        command_flags: vec![
                            flag("l", "bet on the left", 0, 0.0, 0.0, vec![]),
                            flag("r", "bet on the right", 0, 0.0, 0.0, vec![]),
                        ],
                        raw_args: String::new(),
                    },
                    Command {
                        command_name: "poll".into(),
                        command_flag: "!".into(),
                        command_description: "create a free-vote poll".into(),
                        command_flags: vec![
                            flag("p", "the poll prompt", 1, 0.0, 0.0, vec![]),
                            flag("h", "hide live counts", 0, 0.0, 0.0, vec![]),
                        ],
                        raw_args: String::new(),
                    },
                ],
                alert_on_unknown_command: true,
            },
        );
        r.register(
            "tts",
            Commands {
                commands: vec![Command {
                    command_name: "tts".into(),
                    command_flag: "!".into(),
                    command_description: "read a message out loud".into(),
                    command_flags: vec![
                        flag("voice", "which voice", 3, 0.0, 10.0, vec![]),
                        flag("side", "which side", 2, 0.0, 0.0, vec!["l", "r"]),
                    ],
                    raw_args: String::new(),
                }],
                alert_on_unknown_command: false,
            },
        );
        r
    }

    #[test]
    fn overview_uses_markdown_headings_and_numbered_lists() {
        let r = registry();
        let text = format_overview(&r);
        assert!(text.starts_with("## Commands\n"));
        assert!(text.contains("### predictions\n1. `!pred` — start/stop"));
        assert!(text.contains("2. `!poll` — create a free-vote poll"));
        assert!(text.contains("### tts\n1. `!tts` — read a message out loud"));
    }

    #[test]
    fn module_detail_uses_markdown_and_indented_continuations() {
        let r = registry();
        let text = format_module(&r, "tts").unwrap();
        assert!(text.starts_with("## `!help tts`\n"));
        assert!(text.contains("### `!tts`"));
        assert!(text.contains("- `-voice` — a number (0..10)\n  which voice"));
        assert!(text.contains("- `-side` — one of: l | r\n  which side"));
    }

    #[test]
    fn module_lookup_is_case_insensitive() {
        let r = registry();
        assert!(format_module(&r, "TTS").is_some());
        assert_eq!(format_module(&r, "nonexistent"), None);
    }

    #[test]
    fn empty_registry_overview_is_graceful() {
        let r = CommandRegistry::default();
        assert!(format_overview(&r).contains("_No commands are available yet._"));
    }

    #[test]
    fn custom_token_is_used_in_examples_and_headings() {
        let r = registry();
        let mut r = r;
        r.set_token("?");
        let overview = format_overview(&r);
        assert!(overview.contains("`?pred`"), "{overview}");
        assert!(overview.contains("`?<module-or-command> restart`"), "{overview}");
        assert!(!overview.contains("`!pred`"), "{overview}");
        let detail = format_module(&r, "tts").unwrap();
        assert!(detail.starts_with("## `?help tts`"), "{detail}");
        assert!(detail.contains("### `?tts`"), "{detail}");
        assert!(detail.contains("Use `?help` to list every command."), "{detail}");
    }
}
