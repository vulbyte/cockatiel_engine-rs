//! Engine-owned module process supervision (increment 1 foundation).
//!
//! This is the engine half of the "single-WebSocket control surface" rewrite
//! (see repo-root `ENGINE_SUPERVISION.md`). Today the TUI owns process launch;
//! this module gives the engine the building blocks to own it instead: a
//! per-name [`ProcessTable`] plus a [`build_launch_command`] helper that turns a
//! module manifest + engine connection settings into the exact `argv` a module
//! child needs.
//!
//! It is intentionally *not yet wired into the query dispatch* — that is a
//! follow-up step. This lands the logic in a form `cargo test` can cover so the
//! rest of increment 1 builds on a verified foundation.
//!
//! Everything here is `pub` for the follow-up wiring but not yet called from
//! production code, so dead-code lints are expected until the query surface
//! lands.
#![allow(dead_code)]

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};

use crate::module_manager::ModuleManifest;

/// The engine bind address used in a module's connection args, matching the
/// TUI supervisor's `--ip 127.0.0.1` (modules connect over loopback).
pub const DEFAULT_IP: &str = "127.0.0.1";

/// The fully-resolved command, args and working directory for a module launch.
pub struct ResolvedLaunch {
    pub cmd: String,
    pub args: Vec<String>,
    pub cwd: PathBuf,
    /// True when the launch compiles from source (`cargo run --release`) rather
    /// than running a prebuilt binary — i.e. the module will take a while to
    /// connect. Surfaced to the TUI as "building".
    pub building: bool,
}

/// The current OS key used in a manifest's `binary` map.
fn os_key() -> &'static str {
    match std::env::consts::OS {
        "macos" => "macos",
        "windows" => "windows",
        _ => "linux",
    }
}

/// The current CPU architecture key used in a manifest's `binary` map.
fn arch_key() -> &'static str {
    std::env::consts::ARCH
}

/// Resolve how to launch a module: prefer a prebuilt binary (when the manifest
/// carries a route whose file exists on disk), falling back to the
/// `launch_command`/`command_flags` path (`cargo run --release`).
///
/// A compiled module runs from its per-module DATA dir (its install dir may be
/// read-only); an interpreted / `cargo run` module keeps its install dir so it
/// still sees its source tree.
pub fn resolve_launch(
    manifest: &ModuleManifest,
    directory: &Path,
    data_dir: &Path,
    ip: &str,
    port: u16,
    pin: u32,
    global_emulator: Option<&str>,
) -> ResolvedLaunch {
    let binary = manifest
        .binary_route(os_key(), arch_key())
        .map(|rel| directory.join(rel))
        .filter(|bin| bin.is_file());

    let (cmd, args, cwd, building) = if let Some(bin) = binary {
        let mut parts = vec![bin.to_string_lossy().to_string()];
        append_conn_args(&mut parts, ip, port, pin, &manifest.name);
        (
            parts.remove(0),
            parts,
            data_dir.to_path_buf(),
            false,
        )
    } else {
        let mut parts = build_launch_command(manifest, ip, port, pin);
        (
            parts.remove(0),
            parts,
            directory.to_path_buf(),
            true,
        )
    };

    // A `terminal: true` module (a TUI such as term-chat) needs a real TTY, so
    // it is launched inside a terminal window instead of as a headless child.
    if manifest.terminal
        && let Some((tcmd, targs)) = terminal_launch(
            &manifest.name,
            &cmd,
            &args,
            &cwd,
            data_dir,
            pin,
            read_terminal_emulator_from(data_dir)
                .as_deref()
                .or(global_emulator),
        )
    {
        return ResolvedLaunch {
            cmd: tcmd,
            args: targs,
            cwd,
            building,
        };
        // No supported terminal: fall back to a plain launch (headless).
    }

    ResolvedLaunch {
        cmd,
        args,
        cwd,
        building,
    }
}

/// A terminal module's configured emulator, read from its data-dir `config.json`.
/// Resolution: the `module_specific.terminal_emulator` string wins; when empty,
/// the first ENABLED name in `module_specific.terminal_emulators` is used (so a
/// toggle map like `{cool-retro-term: true, Terminal: false}` still resolves).
/// `None` when nothing is set/enabled, so the caller falls back to the global
/// or OS default.
fn read_terminal_emulator_from(data_dir: &Path) -> Option<String> {
    let content = std::fs::read_to_string(data_dir.join("config.json")).ok()?;
    let config: serde_json::Value = serde_json::from_str(&content).ok()?;
    let module_specific = config.get("module_specific");

    if let Some(s) = module_specific
        .and_then(|v| v.get("terminal_emulator"))
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        return Some(s.to_string());
    }

    let toggles = module_specific
        .and_then(|v| v.get("terminal_emulators"))
        .and_then(|v| v.as_object())?;
    let mut enabled: Vec<String> = toggles
        .iter()
        .filter(|(_, v)| v.as_bool() == Some(true))
        .map(|(k, _)| k.clone())
        .collect();
    enabled.sort();
    enabled.first().cloned()
}

/// Wrap `cmd args...` in a terminal window so a `terminal: true` module gets a
/// real TTY, using the configured emulator (or the OS default). Returns the
/// replacement `(cmd, args)`, or `None` when the platform has no terminal.
fn terminal_launch(
    name: &str,
    cmd: &str,
    args: &[String],
    cwd: &Path,
    data_dir: &Path,
    pin: u32,
    emulator: Option<&str>,
) -> Option<(String, Vec<String>)> {
    #[cfg(target_os = "macos")]
    {
        // `open` launches the emulator through LaunchServices, which does NOT
        // inherit the engine's environment — so the module's connection env
        // (TLS cert, data dir, PIN) is exported inside the command line.
        let emu = emulator.filter(|s| !s.trim().is_empty()).unwrap_or("Terminal");
        let command_line = terminal_command_line(cmd, args, cwd, data_dir, pin);

        // Terminal.app runs a `.command` file; every other emulator is launched
        // by its own binary (`open -a <emu> <script>` does not reliably run the
        // script in cool-retro-term / WezTerm / kitty).
        if !is_terminal_app(emu)
            && let Some(binary) = macos_resolve_binary(emu)
        {
            let mut argv = macos_launch_args(emu);
            argv.push(command_line);
            return Some((binary, argv));
        }

        // Terminal.app, or an emulator we could not resolve to a binary: write
        // the command to a `.command` file and `open` it.
        let script = format!("#!/bin/bash\n{}\n", command_line);
        let path = std::env::temp_dir().join(format!(
            "cockatiel-{}-{}.command",
            name,
            std::process::id()
        ));
        if std::fs::write(&path, &script).is_ok() {
            let _ = Command::new("chmod").args(["+x"]).arg(&path).status();
            return Some((
                "open".to_string(),
                vec![
                    "-a".to_string(),
                    emu.to_string(),
                    path.to_string_lossy().to_string(),
                ],
            ));
        }
        return None;
    }
    #[cfg(target_os = "linux")]
    {
        // A Linux emulator is spawned directly (not through a service), so the
        // engine's environment is inherited; only the command line is needed.
        let mut script = format!("cd {} && exec {}", shell_quote(&cwd.to_string_lossy()), shell_quote(cmd));
        for a in args {
            script.push(' ');
            script.push_str(&shell_quote(a));
        }
        // A configured emulator (an executable name) uses its own arg
        // convention; otherwise fall back to the freedesktop default.
        if let Some(emu) = emulator.filter(|s| !s.trim().is_empty()) {
            let (bin, args_conv) = linux_emulator_invocation(emu);
            let mut argv: Vec<String> = args_conv.iter().map(|s| s.to_string()).collect();
            argv.push(script);
            return Some((bin.to_string(), argv));
        }
        return Some((
            "x-terminal-emulator".to_string(),
            vec!["-e".to_string(), script],
        ));
    }
    #[cfg(target_os = "windows")]
    {
        let mut line = cmd.to_string();
        for a in args {
            line.push(' ');
            line.push_str(a);
        }
        return Some((
            "cmd".to_string(),
            vec!["/c".to_string(), "start".to_string(), String::new(), line],
        ));
    }
    #[allow(unreachable_code)]
    None
}

/// Build a single-line shell command that exports the module's connection env
/// (`open` does not inherit the engine's env), then `cd`s into the module and
/// `exec`s the resolved command. Used both by Terminal.app (wrapped in a
/// `.command` file) and by a directly-launched emulator binary (`-e sh -c`).
#[cfg(target_os = "macos")]
fn terminal_command_line(cmd: &str, args: &[String], cwd: &Path, data_dir: &Path, pin: u32) -> String {
    // The cert must be ABSOLUTE: the module runs from its own cwd, where the
    // engine's relative `tls/cockatiel-cert.pem` does not exist.
    let cert = crate::tls::cert_path()
        .canonicalize()
        .unwrap_or_else(|_| crate::tls::cert_path());
    let mut line = String::new();
    line.push_str(&format!(
        "export COCKATIEL_TLS_CERT={};",
        shell_quote(&cert.to_string_lossy())
    ));
    line.push_str(&format!(
        "export COCKATIEL_DATA_DIR={};",
        shell_quote(&crate::module_paths::data_root().to_string_lossy())
    ));
    line.push_str(&format!(
        "export COCKATIEL_MODULE_DATA_DIR={};",
        shell_quote(&data_dir.to_string_lossy())
    ));
    line.push_str(&format!("export COCKATIEL_PIN={};", pin));
    line.push_str(&format!("cd {} && exec {}", shell_quote(&cwd.to_string_lossy()), shell_quote(cmd)));
    for a in args {
        line.push(' ');
        line.push_str(&shell_quote(a));
    }
    line
}

/// True when `emu` names the macOS default Terminal.app (whose bundle id is
/// `com.apple.Terminal`). Terminal is the one emulator launched via `open` +
/// `.command`; everything else is launched by its own binary.
#[cfg(target_os = "macos")]
fn is_terminal_app(emu: &str) -> bool {
    let e = emu.trim().to_ascii_lowercase();
    e == "terminal" || e == "terminal.app" || e == "com.apple.terminal"
}

/// Resolve a configured emulator name to the executable inside its `.app`
/// bundle, searching the user and system Applications dirs. The name may be an
/// app stem ("cool-retro-term"), a bundle name ("cool-retro-term.app"), or a
/// fuzzy partial. Returns the binary path, or `None` when nothing matches.
#[cfg(target_os = "macos")]
fn macos_resolve_binary(emu: &str) -> Option<String> {
    let query = emu
        .trim()
        .strip_suffix(".app")
        .or_else(|| emu.trim().strip_suffix(".APP"))
        .unwrap_or(emu.trim())
        .to_ascii_lowercase();
    if query.is_empty() {
        return None;
    }

    let mut dirs = Vec::new();
    if let Ok(home) = std::env::var("HOME") {
        dirs.push(std::path::PathBuf::from(home).join("Applications"));
    }
    dirs.push(std::path::PathBuf::from("/Applications"));
    dirs.push(std::path::PathBuf::from("/System/Applications"));
    dirs.push(std::path::PathBuf::from("/System/Applications/Utilities"));

    let mut best: Option<(usize, std::path::PathBuf)> = None;
    for dir in dirs {
        let Ok(entries) = std::fs::read_dir(dir) else { continue };
        for entry in entries.flatten() {
            let path = entry.path();
            let Some(name) = path.file_name().and_then(|n| n.to_str()) else { continue };
            if !name.to_ascii_lowercase().ends_with(".app") {
                continue;
            }
            let stem = name
                .strip_suffix(".app")
                .or_else(|| name.strip_suffix(".APP"))
                .unwrap_or(name)
                .to_ascii_lowercase();
            // Exact stem beats a substring; a substring beats no match.
            let score = if stem == query {
                2
            } else if stem.contains(&query) || query.contains(&stem) {
                1
            } else {
                0
            };
            if score == 0 {
                continue;
            }
            if best.as_ref().map(|(s, _)| score > *s).unwrap_or(true) {
                best = Some((score, path));
            }
        }
    }

    let bundle = best?.1;
    let macos = bundle.join("Contents").join("MacOS");
    for entry in std::fs::read_dir(&macos).ok()?.flatten() {
        if entry.path().is_file() {
            return Some(entry.path().to_string_lossy().to_string());
        }
    }
    None
}

/// The CLI argument convention a macOS emulator binary uses to run a command
/// line in a new window. WezTerm and kitty have their own; everything else
/// (cool-retro-term and most xterm-style emulators) uses `-e sh -c`.
#[cfg(target_os = "macos")]
fn macos_launch_args(emu: &str) -> Vec<String> {
    let e = emu.to_ascii_lowercase();
    if e.contains("wezterm") {
        vec!["start".into(), "--".into(), "sh".into(), "-c".into()]
    } else if e.contains("kitty") {
        vec!["--hold".into(), "sh".into(), "-c".into()]
    } else {
        vec!["-e".into(), "sh".into(), "-c".into()]
    }
}

/// The executable + argument convention a named Linux terminal emulator uses to
/// run a command line in a new window. Falls back to `-e sh -c` for anything not
/// listed.
#[cfg(target_os = "linux")]
fn linux_emulator_invocation(emu: &str) -> (&str, &'static [&'static str]) {
    match emu {
        "gnome-terminal" => ("gnome-terminal", &["--", "sh", "-c"]),
        "wezterm" => ("wezterm", &["start", "--", "sh", "-c"]),
        "kitty" => ("kitty", &["sh", "-c"]),
        "foot" => ("foot", &["sh", "-c"]),
        "st" => ("st", &["-e", "sh", "-c"]),
        _ => (emu, &["-e", "sh", "-c"]),
    }
}

/// POSIX single-quote shell escaping: the value sits between literal single
/// quotes, so an embedded `'` is emitted as `'\''` and nothing else needs
/// escaping.
fn shell_quote(s: &str) -> String {
    format!("'{}'", s.replace('\'', "'\\''"))
}

/// Build the command-line `argv` a module launches with: the manifest's
/// `launch_command` (split on whitespace), then `command_flags`, then the
/// engine connection args `--ip <ip> --port <port> --pin <pin> --name <name>`.
///
/// Mirrors the TUI supervisor's `build_module_command` + `append_conn_args` so
/// engine- and TUI-side launches agree byte-for-byte. The `--` separator is
/// inserted before the connection args when the command contains `run`, `start`
/// or `exec` (so `cargo run --release -- --ip ...` passes the args to the
/// module binary, not to cargo).
pub fn build_launch_command(manifest: &ModuleManifest, ip: &str, port: u16, pin: u32) -> Vec<String> {
    let mut parts: Vec<String> = manifest
        .launch_command
        .split_whitespace()
        .map(String::from)
        .collect();

    // A Python module launched from a Rosetta (x86_64-translated) parent would
    // inherit the translated interpreter while its pip packages were installed
    // for the native arch (arm64 on Apple Silicon). Prefix `arch -<native>` so
    // the module always runs under the interpreter that matches its packages.
    if cfg!(target_os = "macos")
        && parts
            .first()
            .map(String::as_str)
            .is_some_and(|first| first.starts_with("python"))
    {
        let native = if std::env::consts::ARCH == "aarch64" {
            "arm64"
        } else {
            "x86_64"
        };
        let mut arch_parts = vec!["arch".to_string(), format!("-{native}")];
        arch_parts.append(&mut parts);
        parts = arch_parts;
    }

    for flag in &manifest.command_flags {
        parts.push(flag.clone());
    }

    append_conn_args(&mut parts, ip, port, pin, &manifest.name);
    parts
}

/// Append the engine connection args (`--ip --port --pin --name`) to `parts`.
fn append_conn_args(parts: &mut Vec<String>, ip: &str, port: u16, pin: u32, name: &str) {
    if parts.iter().any(|s| s == "run" || s == "start" || s == "exec") {
        parts.push("--".into());
    }
    parts.push("--ip".into());
    parts.push(ip.to_string());
    parts.push("--port".into());
    parts.push(port.to_string());
    parts.push("--pin".into());
    parts.push(pin.to_string());
    if !name.trim().is_empty() {
        parts.push("--name".into());
        parts.push(name.to_string());
    }
}

/// A map of module name → live child process.
///
/// One entry per module name (the identity the engine pins on connect), so a
/// second `start` of the same name stops the previous process first. Each child
/// is spawned in its own process group so a later group TERM/KILL reaches the
/// module *and* anything it spawned.
#[derive(Default)]
pub struct ProcessTable {
    children: HashMap<String, Child>,
}

impl ProcessTable {
    pub fn new() -> Self {
        Self::default()
    }

    /// Spawn `cmd` with `args` under `name`, replacing any existing child of the
    /// same name. `pin`, when `Some`, is delivered via `COCKATIEL_PIN` (never on
    /// the command line). `cwd`, when `Some`, is the child's working directory.
    /// `env` is applied on top of the engine's own inherited environment.
    pub fn start(
        &mut self,
        name: &str,
        cmd: &str,
        args: &[String],
        pin: Option<u32>,
        cwd: Option<&Path>,
        env: &[(String, String)],
    ) -> Result<(), String> {
        self.stop(name);
        let child = spawn_child(cmd, args, pin, cwd, env)?;
        self.children.insert(name.to_string(), child);
        Ok(())
    }

    /// Stop (and reap) the child under `name`, if any. Returns `true` if a child
    /// was present.
    pub fn stop(&mut self, name: &str) -> bool {
        let Some(mut child) = self.children.remove(name) else {
            return false;
        };
        kill_child(&mut child);
        true
    }

    /// Stop every supervised child.
    pub fn stop_all(&mut self) {
        for (_, mut child) in self.children.drain() {
            kill_child(&mut child);
        }
    }

    /// Whether a child is currently running under `name` (spawned and not yet
    /// exited). `false` for unknown names.
    pub fn running(&mut self, name: &str) -> bool {
        let Some(child) = self.children.get_mut(name) else {
            return false;
        };
        matches!(child.try_wait(), Ok(None))
    }

    /// Number of supervised children (whether or not they have exited).
    pub fn len(&self) -> usize {
        self.children.len()
    }

    pub fn is_empty(&self) -> bool {
        self.children.is_empty()
    }

    /// The live child PID for every supervised module name.
    pub fn pids(&self) -> HashMap<String, u32> {
        self.children
            .iter()
            .map(|(name, child)| (name.clone(), child.id()))
            .collect()
    }
}

/// Spawn `cmd` with `args`. stdin is null (a module never reads the operator's
/// TUI keystrokes), stdout/stderr are piped, and on unix the child owns its
/// process group so a group TERM/KILL later reaches grandchildren too.
///
/// When a pin is supplied it is moved off the command line (visible in `ps`)
/// into the `COCKATIEL_PIN` env var, matching the TUI supervisor's behaviour.
fn spawn_child(
    cmd: &str,
    args: &[String],
    pin: Option<u32>,
    cwd: Option<&Path>,
    env: &[(String, String)],
) -> Result<Child, String> {
    let args: Vec<String> = match pin {
        Some(_) => strip_pin_from_args(args),
        None => args.to_vec(),
    };
    let mut command = Command::new(cmd);
    command.args(&args).stdin(Stdio::null());
    if let Some(cwd) = cwd {
        command.current_dir(cwd);
    }
    if let Some(pin) = pin {
        command.env("COCKATIEL_PIN", pin.to_string());
    }
    for (key, value) in env {
        command.env(key, value);
    }
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        command.process_group(0);
    }
    command
        .spawn()
        .map_err(|e| format!("failed to launch '{cmd}': {e}"))
}

/// Remove any `--pin <value>` pair from `args`, returning the rest. The pin is
/// delivered out-of-band (via `COCKATIEL_PIN`) instead of on the command line.
fn strip_pin_from_args(args: &[String]) -> Vec<String> {
    let mut out = Vec::with_capacity(args.len());
    let mut i = 0;
    while i < args.len() {
        if args[i] == "--pin" && i + 1 < args.len() {
            i += 2;
            continue;
        }
        out.push(args[i].clone());
        i += 1;
    }
    out
}

/// Terminate a child in its own process group (unix), then wait to reap it.
fn kill_child(child: &mut Child) {
    #[cfg(unix)]
    {
        let pgid = child.id() as i32;
        // A child in its own process group is signalled via negative PID.
        let _ = Command::new("kill")
            .arg("-TERM")
            .arg(pgid.to_string())
            .status();
    }
    let _ = child.kill();
    let _ = child.wait();
}

/// Resident memory (bytes) per module, sampled from one `ps` invocation over the
/// engine's supervised process groups. A child leads its own process group (see
/// [`spawn_child`]), so the whole group's RSS — the module plus any descendants
/// it spawned — is attributed to that module. Empty on non-unix or when `ps`
/// cannot be run/parsed.
#[cfg(unix)]
pub fn sample_process_rss(pids: &HashMap<String, u32>) -> HashMap<String, u64> {
    let output = match Command::new("ps")
        .args(["-axo", "pid=,pgid=,rss="])
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .output()
    {
        Ok(output) if output.status.success() => output,
        _ => return HashMap::new(),
    };
    let tables = parse_ps_rss(&String::from_utf8_lossy(&output.stdout));

    let mut result = HashMap::new();
    for (name, pid) in pids {
        if let Some(bytes) = rss_for_pid(&tables, *pid) {
            result.insert(name.clone(), bytes);
        }
    }
    result
}

/// Non-unix stub: there is no `ps` RSS table to sample.
#[cfg(not(unix))]
pub fn sample_process_rss(_pids: &HashMap<String, u32>) -> HashMap<String, u64> {
    HashMap::new()
}

/// Parsed `ps -axo pid=,pgid=,rss=` output: per-pid RSS and per-group summed RSS.
#[cfg(unix)]
#[derive(Default)]
struct PsRssTables {
    pid_rss: HashMap<u32, u64>,
    pid_pgid: HashMap<u32, u32>,
    pgid_rss: HashMap<u32, u64>,
}

/// Parse `ps -axo pid=,pgid=,rss=` output into pid→bytes and pgid→summed-bytes.
/// RSS is reported in KiB, so values are scaled to bytes here. Blank/malformed
/// lines are skipped.
#[cfg(unix)]
fn parse_ps_rss(output: &str) -> PsRssTables {
    let mut tables = PsRssTables::default();
    for line in output.lines() {
        let mut fields = line.split_whitespace();
        let (Some(pid), Some(pgid), Some(rss_kb)) = (fields.next(), fields.next(), fields.next())
        else {
            continue;
        };
        let (Ok(pid), Ok(pgid), Ok(rss_kb)) =
            (pid.parse::<u32>(), pgid.parse::<u32>(), rss_kb.parse::<u64>())
        else {
            continue;
        };
        let rss = rss_kb.saturating_mul(1024);
        tables.pid_rss.insert(pid, rss);
        tables.pid_pgid.insert(pid, pgid);
        *tables.pgid_rss.entry(pgid).or_insert(0) += rss;
    }
    tables
}

/// The resident bytes for `pid`: the whole process group's total when `pid` is
/// that group's leader, otherwise its own RSS. Falls back to the pid's own RSS
/// when the group table has no entry.
#[cfg(unix)]
fn rss_for_pid(tables: &PsRssTables, pid: u32) -> Option<u64> {
    if tables.pid_pgid.get(&pid) == Some(&pid)
        && let Some(group) = tables.pgid_rss.get(&pid)
    {
        return Some(*group);
    }
    tables.pid_rss.get(&pid).copied()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn manifest(launch: &str, flags: &[&str], name: &str) -> ModuleManifest {
        // Deserialize from a minimal JSON manifest so the real `#[serde(default)]`
        // fallbacks (authority → MOD, empty credentials/permissions, …) apply,
        // exactly as a manifest on disk would.
        serde_json::from_value(serde_json::json!({
            "name": name,
            "launch_command": launch,
            "command_flags": flags,
        }))
        .expect("minimal manifest deserializes")
    }

    #[test]
    fn binary_route_resolves_nested_flat_and_single_entry_shapes() {
        let m: ModuleManifest = serde_json::from_value(serde_json::json!({
            "name": "m",
            "binary": {
                "linux": { "aarch64": "target/release/a", "x86_64": "target/release/x" },
                "macos": "target/release/mac",
                "windows": { "only": "target/release/one.exe" }
            }
        }))
        .unwrap();
        assert_eq!(m.binary_route("linux", "aarch64").as_deref(), Some("target/release/a"));
        assert_eq!(m.binary_route("linux", "x86_64").as_deref(), Some("target/release/x"));
        assert_eq!(m.binary_route("macos", "aarch64").as_deref(), Some("target/release/mac"));
        assert_eq!(m.binary_route("windows", "x86_64").as_deref(), Some("target/release/one.exe"));
        assert_eq!(m.binary_route("linux", "arm"), None);
    }

    #[test]
    fn resolve_launch_prefers_an_existing_binary_over_cargo_run() {
        let dir = std::env::temp_dir().join(format!("ckt-launch-{}", uuid::Uuid::now_v7()));
        let data = dir.join("data");
        std::fs::create_dir_all(dir.join("target/release")).unwrap();
        let bin = dir.join("target/release/cockatiel-tts");
        std::fs::write(&bin, "").unwrap();

        let mut arch_map = serde_json::Map::new();
        arch_map.insert(arch_key().to_string(), serde_json::json!("target/release/cockatiel-tts"));
        let mut os_map = serde_json::Map::new();
        os_map.insert(os_key().to_string(), serde_json::Value::Object(arch_map));

        let m: ModuleManifest = serde_json::from_value(serde_json::json!({
            "name": "tts",
            "launch_command": "cargo",
            "command_flags": ["run", "--release"],
            "binary": serde_json::Value::Object(os_map),
        }))
        .unwrap();

        // The binary exists for this OS/arch → run it directly from the data dir.
        let launch = resolve_launch(&m, &dir, &data, DEFAULT_IP, 9734, 7, None);
        assert_eq!(launch.cmd, bin.to_string_lossy());
        assert!(!launch.args.iter().any(|a| a == "--"), "no `--` separator for a binary launch");
        assert_eq!(launch.cwd, data);

        // Delete the binary → fall back to `cargo run --release` from the install dir.
        std::fs::remove_file(&bin).unwrap();
        let launch = resolve_launch(&m, &dir, &data, DEFAULT_IP, 9734, 7, None);
        assert_eq!(launch.cmd, "cargo");
        assert!(launch.args.iter().any(|a| a == "--"));
        assert_eq!(launch.cwd, dir);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn builds_launch_command_and_connection_args() {
        let m = manifest("cargo", &["run", "--release"], "twitch-adapter");
        let parts = build_launch_command(&m, DEFAULT_IP, 9734, 123456);
        assert_eq!(
            parts,
            vec![
                "cargo", "run", "--release", "--", "--ip", "127.0.0.1", "--port", "9734",
                "--pin", "123456", "--name", "twitch-adapter",
            ]
        );
    }

    #[test]
    fn connection_args_are_appended_without_separator_when_no_subcommand() {
        // `node` deliberately (not `python…`) so the macOS Rosetta arch-prefix
        // branch is not exercised here; that behaviour is platform-gated.
        let m = manifest("node", &["main.js"], "tts");
        let parts = build_launch_command(&m, DEFAULT_IP, 9734, 7);
        assert_eq!(
            parts,
            vec![
                "node", "main.js", "--ip", "127.0.0.1", "--port", "9734", "--pin", "7",
                "--name", "tts",
            ]
        );
    }

    #[test]
    fn empty_name_omits_the_name_argument() {
        let m = manifest("foo", &[], "");
        let parts = build_launch_command(&m, DEFAULT_IP, 1, 2);
        assert!(!parts.iter().any(|s| s == "--name"));
    }

    #[cfg(unix)]
    #[test]
    fn ps_rss_sums_a_process_group_and_falls_back_to_own_rss() {
        // pid 100 leads its own group (pgid 100) with a child (pid 101); pid 200
        // is not a group leader. RSS is reported in KiB by `ps`.
        let tables = parse_ps_rss("100 100 10\n101 100 5\n200 999 7\n");
        // The leader gets its whole group summed: (10 + 5) KiB -> bytes.
        assert_eq!(rss_for_pid(&tables, 100), Some(15 * 1024));
        // A non-leader falls back to its own RSS.
        assert_eq!(rss_for_pid(&tables, 200), Some(7 * 1024));
        // An unknown pid is None.
        assert_eq!(rss_for_pid(&tables, 999), None);
    }

    #[cfg(unix)]
    #[test]
    fn ps_rss_skips_malformed_lines() {
        let tables = parse_ps_rss("not a valid line\n100 100 3\n\n101 100 x\n");
        assert_eq!(rss_for_pid(&tables, 100), Some(3 * 1024));
        assert_eq!(rss_for_pid(&tables, 101), None);
    }

    #[test]
    fn shell_quote_wraps_and_escapes_single_quotes() {
        assert_eq!(shell_quote("foo"), "'foo'");
        assert_eq!(shell_quote("it's"), "'it'\\''s'");
        assert_eq!(shell_quote("a b"), "'a b'");
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn terminal_command_line_exports_the_connection_env() {
        let line = terminal_command_line(
            "foo",
            &["--bar".to_string()],
            std::path::Path::new("/tmp"),
            std::path::Path::new("/tmp/mod"),
            42,
        );
        assert!(line.contains("export COCKATIEL_TLS_CERT="), "{line}");
        assert!(line.contains("export COCKATIEL_DATA_DIR="), "{line}");
        assert!(line.contains("export COCKATIEL_MODULE_DATA_DIR="), "{line}");
        assert!(line.contains("export COCKATIEL_PIN=42;"), "{line}");
        assert!(line.contains("cd '/tmp' && exec 'foo' '--bar'"), "{line}");
    }

    #[test]
    fn strip_pin_removes_only_the_pin_pair() {
        let args: Vec<String> = ["--ip", "127.0.0.1", "--pin", "123456", "--name", "tts"]
            .iter()
            .map(|s| s.to_string())
            .collect();
        assert_eq!(
            strip_pin_from_args(&args),
            vec!["--ip", "127.0.0.1", "--name", "tts"]
        );
        // A trailing --pin with no value is left untouched (malformed but not ours
        // to silently drop).
        let dangling: Vec<String> = ["--pin"].iter().map(|s| s.to_string()).collect();
        assert_eq!(strip_pin_from_args(&dangling), vec!["--pin".to_string()]);
    }

    #[cfg(unix)]
    #[test]
    fn process_table_starts_stops_and_replaces_children() {
        let mut table = ProcessTable::new();
        let sleep = vec!["5".to_string()];

        table
            .start("a", "/bin/sleep", &sleep, None, None, &[])
            .expect("spawn");
        assert!(table.running("a"));
        assert_eq!(table.len(), 1);

        // A second start of the same name replaces (and stops) the first.
        table
            .start("a", "/bin/sleep", &sleep, Some(42), None, &[])
            .expect("respawn");
        assert!(table.running("a"));

        assert!(table.stop("a"));
        assert!(!table.running("a"));
        assert!(table.is_empty());
    }

    #[cfg(unix)]
    #[test]
    fn stop_all_reaps_every_child() {
        let mut table = ProcessTable::new();
        let sleep = vec!["5".to_string()];
        table.start("a", "/bin/sleep", &sleep, None, None, &[]).unwrap();
        table.start("b", "/bin/sleep", &sleep, None, None, &[]).unwrap();
        table.stop_all();
        assert!(table.is_empty());
    }
}
