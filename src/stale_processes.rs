//! Startup reaping of orphaned module processes from a previous run.
//!
//! On a clean engine shutdown the supervised children are stopped (see
//! `supervision::ProcessTable`), but a crash, a killed engine, or a stale
//! manually-launched module can leave a child holding one of our fixed local
//! ports (`web-chat` 9735 / avatar 9740, `web-control` 9737 / 9738). A later
//! launch then fails to bind and avatar serving breaks.
//!
//! Policy (deliberately conservative):
//! - Kill a process only when it is clearly ours: its command line carries our
//!   module launch marker (`--name <module>`) or, for a process actually
//!   holding one of our configured module ports, its command line matches that
//!   module's directory / crate / binary name.
//! - Never kill an unrelated process. If a known port is held by something we
//!   cannot identify as a Cockatiel module, log it clearly and leave it alone.
//! - On startup this runs before the module reconcile loop / autostart, so the
//!   ports are free before a fresh module child binds them.

use std::collections::{BTreeMap, HashMap};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{Duration, Instant};

use crate::supervision::{
    default_escalation_plan, EscalationStep, TerminationSignal,
};

/// A configured local module port and a human label for it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PortBinding {
    pub port: u16,
    pub label: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProcessEntry {
    pub pid: u32,
    pub command: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PortHolder {
    pub port: u16,
    pub pid: u32,
}

/// A module we may reap. `markers` are command-line substrings that identify
/// the module's own install path / crate / binary (used only for confirmed
/// holders of our configured ports).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KnownModule {
    pub name: String,
    pub markers: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StaleTarget {
    pub pid: u32,
    pub reason: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UnknownPortHolder {
    pub port: u16,
    pub pid: u32,
    pub command: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct StaleScan {
    pub targets: Vec<StaleTarget>,
    pub unknown_port_holders: Vec<UnknownPortHolder>,
}

/// The configured local ports for known modules, read from each module's
/// runtime config in the data root with built-in defaults as fallback.
pub fn module_ports(data_root: &Path) -> Vec<PortBinding> {
    let mut out: Vec<PortBinding> = Vec::new();
    let mut add = |port: u16, label: &str| {
        if !out.iter().any(|b| b.port == port) {
            out.push(PortBinding {
                port,
                label: label.to_string(),
            });
        }
    };

    let web_chat = read_json(&data_root.join("modules/web-chat/web_chat_config.json"));
    add(
        json_u16(&web_chat, "port").unwrap_or(9735),
        "web-chat WebSocket",
    );
    add(
        json_u16(&web_chat, "avatar_server_port").unwrap_or(9740),
        "web-chat avatar HTTP",
    );

    let web_control = read_json(&data_root.join("modules/web-control/web_control_config.json"));
    add(
        json_u16(&web_control, "ws_port").unwrap_or(9737),
        "web-control browser WS",
    );
    add(
        json_u16(&web_control, "http_port").unwrap_or(9738),
        "web-control HTTP",
    );

    out.sort_by_key(|b| b.port);
    out
}

fn read_json(path: &Path) -> serde_json::Value {
    std::fs::read_to_string(path)
        .ok()
        .and_then(|s| serde_json::from_str(&s).ok())
        .unwrap_or(serde_json::Value::Null)
}

fn json_u16(value: &serde_json::Value, key: &str) -> Option<u16> {
    let v = value.get(key)?;
    v.as_u64()
        .and_then(|n| u16::try_from(n).ok())
        .or_else(|| v.as_str().and_then(|s| s.trim().parse::<u16>().ok()))
}

/// Parse `ps -axo pid=,command=` output. Blank/malformed lines are skipped.
pub fn parse_ps_commands(output: &str) -> Vec<ProcessEntry> {
    let mut entries = Vec::new();
    for line in output.lines() {
        let line = line.trim_start();
        if line.is_empty() {
            continue;
        }
        let mut parts = line.splitn(2, char::is_whitespace);
        let (Some(pid), Some(command)) = (parts.next(), parts.next()) else {
            continue;
        };
        let Ok(pid) = pid.parse::<u32>() else {
            continue;
        };
        let command = command.trim();
        if command.is_empty() {
            continue;
        }
        entries.push(ProcessEntry {
            pid,
            command: command.to_string(),
        });
    }
    entries
}

/// Parse `lsof ... -t` output (one PID per line). Sorted and deduplicated.
pub fn parse_lsof_pids(output: &str) -> Vec<u32> {
    let mut pids: Vec<u32> = output
        .lines()
        .filter_map(|line| line.trim().parse::<u32>().ok())
        .collect();
    pids.sort_unstable();
    pids.dedup();
    pids
}

/// Parse Windows `netstat -ano -p tcp` output and return PIDs listening on
/// `port`.
#[allow(dead_code)]
pub fn parse_netstat_listeners(output: &str, port: u16) -> Vec<u32> {
    let suffix = format!(":{port}");
    let mut pids: Vec<u32> = Vec::new();
    for line in output.lines() {
        let fields: Vec<&str> = line.split_whitespace().collect();
        if fields.len() < 5 {
            continue;
        }
        if !fields[0].eq_ignore_ascii_case("TCP") {
            continue;
        }
        if !fields[1].ends_with(&suffix) {
            continue;
        }
        let state = fields[fields.len() - 2];
        if !state.eq_ignore_ascii_case("LISTENING") {
            continue;
        }
        if let Ok(pid) = fields[fields.len() - 1].parse::<u32>() {
            pids.push(pid);
        }
    }
    pids.sort_unstable();
    pids.dedup();
    pids
}

/// Parse Linux `ss -ltnp` output and return PIDs listening on `port`.
#[allow(dead_code)]
pub fn parse_ss_listeners(output: &str, port: u16) -> Vec<u32> {
    let suffix = format!(":{port}");
    let mut pids = Vec::new();
    for line in output.lines() {
        let fields: Vec<&str> = line.split_whitespace().collect();
        if fields.len() < 4 {
            continue;
        }
        // Local address is column 3 in `ss -ltnp`; match `addr:port` or `*:port`.
        if !fields[3].ends_with(&suffix) {
            continue;
        }
        let mut rest = line;
        while let Some(idx) = rest.find("pid=") {
            let after = &rest[idx + 4..];
            let digits: String = after.chars().take_while(char::is_ascii_digit).collect();
            if let Ok(pid) = digits.parse::<u32>() {
                pids.push(pid);
            }
            rest = after;
        }
    }
    pids.sort_unstable();
    pids.dedup();
    pids
}

/// Parse PowerShell `Get-CimInstance Win32_Process ... | ConvertTo-Json` output
/// (a JSON array, or a single object when one process matches).
#[allow(dead_code)]
pub fn parse_windows_process_json(output: &str) -> Vec<ProcessEntry> {
    let Ok(value) = serde_json::from_str::<serde_json::Value>(output.trim()) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    let mut push = |v: &serde_json::Value| {
        let pid = v
            .get("ProcessId")
            .and_then(|p| p.as_u64().or_else(|| p.as_str().and_then(|s| s.parse().ok())));
        let command = v
            .get("CommandLine")
            .and_then(|c| c.as_str())
            .unwrap_or("")
            .trim();
        if let (Some(pid), false) = (pid, command.is_empty())
            && let Ok(pid) = u32::try_from(pid)
        {
            out.push(ProcessEntry {
                pid,
                command: command.to_string(),
            });
        }
    };
    match &value {
        serde_json::Value::Array(items) => {
            for item in items {
                push(item);
            }
        }
        serde_json::Value::Object(_) => push(&value),
        _ => {}
    }
    out
}

/// True when the command line has `--port <port>` or `--port=<port>`.
/// Engine-launched modules always receive the module-facing engine WSS port;
/// scoping reaping to it prevents one engine (e.g. a temp test engine) from
/// killing another engine's same-named modules on the same host.
pub fn has_engine_port_arg(command: &str, port: u16) -> bool {
    let port = port.to_string();
    let tokens: Vec<&str> = command.split_whitespace().collect();
    for (idx, token) in tokens.iter().enumerate() {
        if *token == "--port" {
            if tokens.get(idx + 1).is_some_and(|v| *v == port) {
                return true;
            }
        } else if let Some(value) = token.strip_prefix("--port=") {
            if value == port {
                return true;
            }
        }
    }
    false
}

/// True when the command line has `--name <name>` or `--name=<name>`.
pub fn has_module_name_arg(command: &str, name: &str) -> bool {
    let tokens: Vec<&str> = command.split_whitespace().collect();
    let mut i = 0;
    while i < tokens.len() {
        let token = tokens[i].trim_matches(|c| c == '"' || c == '\'');
        if token == "--name" {
            if let Some(next) = tokens.get(i + 1)
                && next.trim_matches(|c| c == '"' || c == '\'') == name
            {
                return true;
            }
        } else if let Some(value) = token.strip_prefix("--name=")
            && value.trim_matches(|c| c == '"' || c == '\'') == name
        {
            return true;
        }
        i += 1;
    }
    false
}

/// True when the command line identifies `module` either by the engine launch
/// marker (`--name`) or by one of its path/crate/binary markers.
pub fn command_matches_module(command: &str, module: &KnownModule) -> bool {
    has_module_name_arg(command, &module.name)
        || module
            .markers
            .iter()
            .any(|marker| !marker.is_empty() && command.contains(marker))
}

fn builtin_modules() -> Vec<KnownModule> {
    vec![
        KnownModule {
            name: "web-chat".to_string(),
            markers: vec![
                "cockatiel_module-web_chat".to_string(),
                "web_chat_rs".to_string(),
                "web-chat".to_string(),
            ],
        },
        KnownModule {
            name: "web-control".to_string(),
            markers: vec![
                "cockatiel_module-web_control".to_string(),
                "web_control_rs".to_string(),
                "web-control".to_string(),
            ],
        },
    ]
}

fn merge_modules(discovered: &[KnownModule]) -> Vec<KnownModule> {
    let mut out = discovered.to_vec();
    for builtin in builtin_modules() {
        if let Some(existing) = out.iter_mut().find(|m| m.name == builtin.name) {
            for marker in builtin.markers {
                if !existing.markers.contains(&marker) {
                    existing.markers.push(marker);
                }
            }
        } else {
            out.push(builtin);
        }
    }
    out
}

/// Build the known-module set from discovered modules (name, install directory
/// path + directory/file-name markers).
pub fn known_modules_from(
    modules: &[(String, PathBuf)],
) -> Vec<KnownModule> {
    modules
        .iter()
        .map(|(name, directory)| {
            let mut markers = Vec::new();
            markers.push(directory.to_string_lossy().to_string());
            if let Some(file_name) = directory.file_name().and_then(|n| n.to_str()) {
                markers.push(file_name.to_string());
            }
            KnownModule {
                name: name.clone(),
                markers,
            }
        })
        .collect()
}

/// Classify processes into stale-module targets and unknown port holders.
///
/// Pure so the conservative policy is unit-tested:
/// - a process with `--name <known module>` is a target (process scan);
/// - a known-port holder is a target only if its command matches a known module
///   (`--name` or module marker); otherwise it is reported as unknown;
/// - pid <= 1, this process, and unknown-named processes are never targets.
pub fn classify_stale(
    processes: &[ProcessEntry],
    port_holders: &[PortHolder],
    modules: &[KnownModule],
    self_pid: u32,
    engine_port: u16,
) -> StaleScan {
    let command_by_pid: HashMap<u32, &str> = processes
        .iter()
        .map(|p| (p.pid, p.command.as_str()))
        .collect();
    let mut target_reasons: BTreeMap<u32, Vec<String>> = BTreeMap::new();
    let mut unknown: Vec<UnknownPortHolder> = Vec::new();

    for process in processes {
        if process.pid <= 1 || process.pid == self_pid {
            continue;
        }
        if let Some(module) = modules
            .iter()
            .find(|m| has_module_name_arg(&process.command, &m.name))
        {
            // Only reap instances launched by THIS engine (same module-facing
            // port); another engine on the host may run the same module name.
            if engine_port != 0 && !has_engine_port_arg(&process.command, engine_port) {
                continue;
            }
            target_reasons
                .entry(process.pid)
                .or_default()
                .push(format!("module '{}' (--name)", module.name));
        }
    }

    for holder in port_holders {
        if holder.pid <= 1 || holder.pid == self_pid {
            continue;
        }
        if let Some(reasons) = target_reasons.get_mut(&holder.pid) {
            reasons.push(format!("holds port {}", holder.port));
            continue;
        }
        let command = command_by_pid.get(&holder.pid).copied().unwrap_or("");
        if let Some(module) = modules
            .iter()
            .find(|m| command_matches_module(command, m))
        {
            if engine_port != 0 && !has_engine_port_arg(command, engine_port) {
                // Another engine's module holds this fixed port; report it as
                // unknown instead of killing a different stack's process.
                if !unknown
                    .iter()
                    .any(|u| u.pid == holder.pid && u.port == holder.port)
                {
                    unknown.push(UnknownPortHolder {
                        port: holder.port,
                        pid: holder.pid,
                        command: command.to_string(),
                    });
                }
                continue;
            }
            target_reasons
                .entry(holder.pid)
                .or_default()
                .push(format!("module '{}' holds port {}", module.name, holder.port));
        } else if !unknown
            .iter()
            .any(|u| u.pid == holder.pid && u.port == holder.port)
        {
            unknown.push(UnknownPortHolder {
                port: holder.port,
                pid: holder.pid,
                command: command.to_string(),
            });
        }
    }

    unknown.sort_by_key(|u| (u.port, u.pid));
    let targets = target_reasons
        .into_iter()
        .map(|(pid, reasons)| StaleTarget {
            pid,
            reason: reasons.join("; "),
        })
        .collect();
    StaleScan {
        targets,
        unknown_port_holders: unknown,
    }
}

/// Enumerate local processes with command lines (best-effort; empty on error).
pub fn list_processes() -> Vec<ProcessEntry> {
    #[cfg(unix)]
    {
        let output = match Command::new("ps")
            .args(["-axo", "pid=,command="])
            .output()
        {
            Ok(output) if output.status.success() => output,
            _ => return Vec::new(),
        };
        parse_ps_commands(&String::from_utf8_lossy(&output.stdout))
    }
    #[cfg(windows)]
    {
        let script = "Get-CimInstance Win32_Process | Select-Object ProcessId,CommandLine | ConvertTo-Json -Compress";
        let output = match Command::new("powershell")
            .args(["-NoProfile", "-NonInteractive", "-Command", script])
            .output()
        {
            Ok(output) if output.status.success() => output,
            _ => return Vec::new(),
        };
        parse_windows_process_json(&String::from_utf8_lossy(&output.stdout))
    }
    #[cfg(not(any(unix, windows)))]
    {
        Vec::new()
    }
}

/// PIDs listening on `port`, best-effort per platform.
pub fn port_listeners(port: u16) -> Vec<u32> {
    #[cfg(target_os = "macos")]
    {
        let output = match Command::new("lsof")
            .args(["-nP", &format!("-iTCP:{port}"), "-sTCP:LISTEN", "-t"])
            .output()
        {
            Ok(output) if output.status.success() => output,
            _ => return Vec::new(),
        };
        parse_lsof_pids(&String::from_utf8_lossy(&output.stdout))
    }
    #[cfg(target_os = "linux")]
    {
        if let Ok(output) = Command::new("lsof")
            .args(["-nP", &format!("-iTCP:{port}"), "-sTCP:LISTEN", "-t"])
            .output()
        {
            if output.status.success() {
                let pids = parse_lsof_pids(&String::from_utf8_lossy(&output.stdout));
                if !pids.is_empty() {
                    return pids;
                }
            }
        }
        if let Ok(output) = Command::new("ss").args(["-ltnp"]).output() {
            if output.status.success() {
                return parse_ss_listeners(&String::from_utf8_lossy(&output.stdout), port);
            }
        }
        Vec::new()
    }
    #[cfg(windows)]
    {
        let output = match Command::new("netstat").args(["-ano", "-p", "tcp"]).output() {
            Ok(output) if output.status.success() => output,
            _ => return Vec::new(),
        };
        parse_netstat_listeners(&String::from_utf8_lossy(&output.stdout), port)
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = port;
        Vec::new()
    }
}

fn process_alive(pid: u32) -> bool {
    #[cfg(unix)]
    {
        Command::new("kill")
            .arg("-0")
            .arg(pid.to_string())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .status()
            .map(|s| s.success())
            .unwrap_or(false)
    }
    #[cfg(windows)]
    {
        let filter = format!("PID eq {pid}");
        Command::new("tasklist")
            .args(["/FI", &filter, "/NH"])
            .output()
            .map(|out| {
                out.status.success()
                    && String::from_utf8_lossy(&out.stdout).contains(&pid.to_string())
            })
            .unwrap_or(false)
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = pid;
        false
    }
}

fn signal_pid(pid: u32, signal: TerminationSignal) {
    #[cfg(unix)]
    {
        let sig = match signal {
            TerminationSignal::Term => "-TERM",
            TerminationSignal::Kill => "-KILL",
        };
        let _ = Command::new("kill")
            .arg(sig)
            .arg(pid.to_string())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .status();
    }
    #[cfg(windows)]
    {
        let mut cmd = Command::new("taskkill");
        cmd.args(["/PID", &pid.to_string(), "/T"]);
        if signal == TerminationSignal::Kill {
            cmd.arg("/F");
        }
        let _ = cmd
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .status();
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = (pid, signal);
    }
}

/// Terminate one process with the TERM→KILL escalation plan. Returns true when
/// the process is gone afterwards.
pub fn terminate_pid(pid: u32, plan: &[EscalationStep; 2]) -> bool {
    for step in plan {
        if !process_alive(pid) {
            return true;
        }
        signal_pid(pid, step.signal);
        let deadline = Instant::now() + step.wait;
        while process_alive(pid) {
            if Instant::now() >= deadline {
                break;
            }
            std::thread::sleep(Duration::from_millis(50));
        }
    }
    !process_alive(pid)
}

/// Scan and reap stale module processes/port holders. Returns the scan result
/// (targets attempted and unknown holders reported). `log` receives one line
/// per action/warning so the engine can surface it in its log window.
pub fn reap_stale_modules<F: FnMut(String)>(
    data_root: &Path,
    discovered: &[KnownModule],
    engine_port: u16,
    log: &mut F,
) -> StaleScan {
    let modules = merge_modules(discovered);
    let processes = list_processes();
    let bindings = module_ports(data_root);
    let mut holders = Vec::new();
    for binding in &bindings {
        for pid in port_listeners(binding.port) {
            holders.push(PortHolder {
                port: binding.port,
                pid,
            });
        }
    }
    let scan = classify_stale(
        &processes,
        &holders,
        &modules,
        std::process::id(),
        engine_port,
    );
    for unknown in &scan.unknown_port_holders {
        let command = if unknown.command.is_empty() {
            "command unavailable"
        } else {
            unknown.command.as_str()
        };
        log(format!(
            "[supervision] WARN: module port {} is held by unrelated process {} ({}) — not killing it; free the port or stop that process manually",
            unknown.port, unknown.pid, command
        ));
    }
    let plan = default_escalation_plan();
    for target in &scan.targets {
        log(format!(
            "[supervision] reaping stale module process {} ({})",
            target.pid, target.reason
        ));
        if !terminate_pid(target.pid, &plan) {
            log(format!(
                "[supervision] WARN: stale module process {} did not exit after KILL",
                target.pid
            ));
        }
    }
    scan
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ps_parser_skips_malformed_lines() {
        let out = "  100 cargo run --release -- --name web-chat\n\nbad line\n  200 /bin/sleep 5\n  x nope\n";
        let entries = parse_ps_commands(out);
        assert_eq!(entries.len(), 2);
        assert_eq!(entries[0].pid, 100);
        assert!(entries[0].command.contains("--name web-chat"));
        assert_eq!(entries[1].pid, 200);
    }

    #[test]
    fn lsof_pids_parse_and_dedupe() {
        assert_eq!(parse_lsof_pids("123\n456\n123\n\nnope\n"), vec![123, 456]);
    }

    #[test]
    fn netstat_parser_matches_only_listening_port() {
        let out = "\
  TCP    127.0.0.1:9735         0.0.0.0:0              LISTENING       1234\r
  TCP    127.0.0.1:9735         127.0.0.1:50000        ESTABLISHED     9999\r
  TCP    127.0.0.1:9740         0.0.0.0:0              LISTENING       4321\r
  TCP    [::]:9735              [::]:0                 LISTENING       5678\r
";
        assert_eq!(parse_netstat_listeners(out, 9735), vec![1234, 5678]);
        assert_eq!(parse_netstat_listeners(out, 9740), vec![4321]);
    }

    #[test]
    fn ss_parser_extracts_pid_for_matching_port() {
        let out = "\
LISTEN 0 128 127.0.0.1:9735 0.0.0.0:* users:((\"web_chat_rs\",pid=111,fd=7))\r
LISTEN 0 128 0.0.0.0:9740 0.0.0.0:* users:((\"web_chat_rs\",pid=222,fd=8))\r
";
        assert_eq!(parse_ss_listeners(out, 9735), vec![111]);
        assert_eq!(parse_ss_listeners(out, 9740), vec![222]);
    }

    #[test]
    fn windows_process_json_handles_array_and_object() {
        let array = r#"[{"ProcessId":10,"CommandLine":"cargo run -- --name web-chat"},{"ProcessId":11,"CommandLine":null}]"#;
        let entries = parse_windows_process_json(array);
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].pid, 10);
        let single = r#"{"ProcessId":12,"CommandLine":"web_chat_rs --name web-chat"}"#;
        let entries = parse_windows_process_json(single);
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].pid, 12);
    }

    #[test]
    fn module_name_arg_matches_both_forms_only() {
        assert!(has_module_name_arg("cargo run -- --name web-chat", "web-chat"));
        assert!(has_module_name_arg("bin --name=web-chat --ip 127.0.0.1", "web-chat"));
        assert!(!has_module_name_arg("bin --name web-control", "web-chat"));
        assert!(!has_module_name_arg("bin --name-web-chat", "web-chat"));
    }

    #[test]
    fn classify_reaps_known_modules_and_reports_unknown_port_holders() {
        let modules = vec![
            KnownModule {
                name: "web-chat".to_string(),
                markers: vec!["cockatiel_module-web_chat".to_string()],
            },
            KnownModule {
                name: "web-control".to_string(),
                markers: vec!["cockatiel_module-web_control".to_string()],
            },
        ];
        let processes = vec![
            ProcessEntry {
                pid: 10,
                command: "cargo run --release -- --name web-chat --port 9734".to_string(),
            },
            ProcessEntry {
                pid: 20,
                command: "/opt/other/thing --name unrelated".to_string(),
            },
            ProcessEntry {
                pid: 30,
                command: "/usr/local/bin/python server.py".to_string(),
            },
            ProcessEntry {
                pid: 40,
                command: "/repo/modules/cockatiel_module-web_chat-rs/target/release/web_chat_rs --port 9734".to_string(),
            },
            ProcessEntry {
                pid: 50,
                command: "engine --name web-chat".to_string(),
            },
            ProcessEntry {
                pid: 60,
                command: "cargo run --release -- --name web-chat --port 19734".to_string(),
            },
            ProcessEntry {
                pid: 61,
                command: "/repo/modules/cockatiel_module-web_chat-rs/target/release/web_chat_rs --port 19734".to_string(),
            },
        ];
        let holders = vec![
            PortHolder { port: 9735, pid: 40 },
            PortHolder { port: 9740, pid: 30 },
            PortHolder { port: 9737, pid: 999 },
            PortHolder { port: 18001, pid: 61 },
        ];
        let scan = classify_stale(&processes, &holders, &modules, 50, 9734);
        let pids: Vec<u32> = scan.targets.iter().map(|t| t.pid).collect();
        assert_eq!(pids, vec![10, 40]);
        assert!(scan.targets[1].reason.contains("holds port 9735"));
        let unknown: Vec<(u16, u32)> = scan
            .unknown_port_holders
            .iter()
            .map(|u| (u.port, u.pid))
            .collect();
        assert_eq!(unknown, vec![(9737, 999), (9740, 30), (18001, 61)]);
        assert!(
            !pids.contains(&50),
            "self pid must never be a target even if its command mentions a module"
        );
        assert!(
            !pids.contains(&60) && !pids.contains(&61),
            "modules belonging to another engine's port must not be reaped"
        );
        assert!(has_engine_port_arg("bin --port=9734 --name x", 9734));
        assert!(!has_engine_port_arg("bin --port 19734 --name x", 9734));
    }

    #[test]
    fn port_bindings_use_configured_values_and_defaults() {
        let dir = std::env::temp_dir().join(format!("ckt-ports-{}", uuid::Uuid::now_v7()));
        std::fs::create_dir_all(dir.join("modules/web-chat")).unwrap();
        std::fs::create_dir_all(dir.join("modules/web-control")).unwrap();
        std::fs::write(
            dir.join("modules/web-chat/web_chat_config.json"),
            r#"{"port": 18001, "avatar_server_port": 18002}"#,
        )
        .unwrap();
        // Missing web-control config falls back to 9737/9738.
        let bindings = module_ports(&dir);
        let ports: Vec<u16> = bindings.iter().map(|b| b.port).collect();
        assert_eq!(ports, vec![9737, 9738, 18001, 18002]);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
