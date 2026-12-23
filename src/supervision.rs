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

use std::collections::{HashMap, HashSet};
use std::path::{Component, Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use crate::module_manager::ModuleManifest;

/// How long a child gets to exit after `SIGTERM` before it is `SIGKILL`ed.
pub const TERM_GRACE: Duration = Duration::from_secs(2);
/// How long to wait after `SIGKILL` for the child to be reaped.
pub const KILL_GRACE: Duration = Duration::from_millis(500);

/// A signal used while stopping a supervised child, in escalation order.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TerminationSignal {
    Term,
    Kill,
}

/// One step of the shutdown escalation: send `signal`, then wait up to `wait`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EscalationStep {
    pub signal: TerminationSignal,
    pub wait: Duration,
}

/// The shutdown escalation plan: graceful `SIGTERM` with a grace period, then
/// `SIGKILL` if the child is still running. Pure so tests pin the ordering and
/// the grace duration.
pub fn escalation_plan(term_grace: Duration, kill_grace: Duration) -> [EscalationStep; 2] {
    [
        EscalationStep {
            signal: TerminationSignal::Term,
            wait: term_grace,
        },
        EscalationStep {
            signal: TerminationSignal::Kill,
            wait: kill_grace,
        },
    ]
}

/// The default escalation plan used to stop supervised children and stale
/// module processes.
pub fn default_escalation_plan() -> [EscalationStep; 2] {
    escalation_plan(TERM_GRACE, KILL_GRACE)
}

/// The engine bind address used in a module's connection args, matching the
/// TUI supervisor's `--ip 127.0.0.1` (modules connect over loopback).
pub const DEFAULT_IP: &str = "127.0.0.1";

/// The fully-resolved command, args and working directory for a module launch.
#[derive(Debug, Clone)]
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

/// Directories never descended into when scanning a module for source inputs.
const IGNORED_SOURCE_DIRS: &[&str] = &["target", ".git", "node_modules", "__pycache__"];

/// The manifest's prebuilt binary path for the current OS/arch, when that file
/// exists on disk. `None` when there is no route or the file is missing.
pub fn existing_binary_path(manifest: &ModuleManifest, directory: &Path) -> Option<PathBuf> {
    manifest
        .binary_route(os_key(), arch_key())
        .map(|rel| directory.join(rel))
        .filter(|bin| bin.is_file())
}

/// A regular file that is NOT a symlink (symlinks are never followed/traversed).
fn regular_non_symlink_file(path: &Path) -> bool {
    std::fs::symlink_metadata(path)
        .map(|m| m.file_type().is_file())
        .unwrap_or(false)
}

/// Normalize a manifest-relative path, rejecting absolute paths and `..`
/// escapes. Returns `None` for anything outside the module directory.
fn safe_relative(rel: &str) -> Option<PathBuf> {
    let path = Path::new(rel);
    if path.is_absolute() {
        return None;
    }
    let mut clean = PathBuf::new();
    for component in path.components() {
        match component {
            std::path::Component::Normal(part) => clean.push(part),
            std::path::Component::CurDir => {}
            _ => return None,
        }
    }
    if clean.as_os_str().is_empty() {
        None
    } else {
        Some(clean)
    }
}

fn has_ignored_component(path: &Path) -> bool {
    path.components().any(|component| match component {
        Component::Normal(part) => part
            .to_str()
            .map(|s| s.starts_with('.') || IGNORED_SOURCE_DIRS.contains(&s))
            .unwrap_or(false),
        _ => false,
    })
}

/// Runtime/manifest names that must never count as build inputs even when test
/// code `include_str!`s them (e.g. achievements' `config.json` / `*.test.json`).
fn is_excluded_input_name(name: &str) -> bool {
    name == "config.json"
        || name == "cockatiel_module_info.json"
        || name.ends_with(".test.json")
}

/// Recursively collect regular files under `dir`, skipping hidden entries,
/// ignored build/runtime directories and symlinks (never traversed).
fn collect_source_tree(dir: &Path, out: &mut Vec<PathBuf>) {
    let is_real_dir = std::fs::symlink_metadata(dir)
        .map(|m| m.file_type().is_dir())
        .unwrap_or(false);
    if !is_real_dir {
        return;
    }
    let entries = match std::fs::read_dir(dir) {
        Ok(entries) => entries,
        Err(_) => return,
    };
    for entry in entries.flatten() {
        let name = entry.file_name();
        let Some(name_str) = name.to_str() else {
            continue;
        };
        if name_str.starts_with('.') || IGNORED_SOURCE_DIRS.contains(&name_str) {
            continue;
        }
        let Ok(file_type) = entry.file_type() else {
            continue;
        };
        if file_type.is_symlink() {
            continue;
        }
        let path = entry.path();
        if file_type.is_dir() {
            collect_source_tree(&path, out);
        } else if file_type.is_file() {
            if is_excluded_input_name(name_str) {
                continue;
            }
            if !out.contains(&path) {
                out.push(path);
            }
        }
    }
}

fn add_source_input(out: &mut Vec<PathBuf>, directory: &Path, rel: &str) {
    let Some(clean) = safe_relative(rel.trim()) else {
        return;
    };
    if has_ignored_component(&clean)
        || clean
            .file_name()
            .and_then(|n| n.to_str())
            .is_some_and(is_excluded_input_name)
    {
        return;
    }
    let path = directory.join(clean);
    if regular_non_symlink_file(&path) && !out.contains(&path) {
        out.push(path);
    }
}

/// Lexically normalize `rel` relative to `base_rel` (which is itself relative to
/// the module dir), allowing `..` only while it stays inside the module dir.
/// Rejects absolute paths and any escape above the module root.
fn normalize_within(base_rel: &Path, rel: &str) -> Option<PathBuf> {
    let path = Path::new(rel);
    if path.is_absolute() || rel.trim().is_empty() {
        return None;
    }
    let mut stack: Vec<std::ffi::OsString> = Vec::new();
    for component in base_rel.components() {
        if let Component::Normal(part) = component {
            stack.push(part.to_os_string());
        }
    }
    for component in path.components() {
        match component {
            Component::Normal(part) => stack.push(part.to_os_string()),
            Component::CurDir => {}
            Component::ParentDir => {
                stack.pop()?;
            }
            _ => return None,
        }
    }
    if stack.is_empty() {
        return None;
    }
    let mut out = PathBuf::new();
    for part in stack {
        out.push(part);
    }
    Some(out)
}

/// Resolve `rel` against `base` lexically (no filesystem access), allowing `..`
/// to escape `base` but never an absolute path or the filesystem root.
fn resolve_lexical(base: &Path, rel: &str) -> Option<PathBuf> {
    let path = Path::new(rel);
    if path.is_absolute() || rel.trim().is_empty() {
        return None;
    }
    let mut out = base.to_path_buf();
    for component in path.components() {
        match component {
            Component::Normal(part) => out.push(part),
            Component::CurDir => {}
            Component::ParentDir => {
                if !out.pop() {
                    return None;
                }
            }
            _ => return None,
        }
    }
    Some(out)
}

fn real_non_symlink_dir(path: &Path) -> bool {
    std::fs::symlink_metadata(path)
        .map(|m| m.file_type().is_dir())
        .unwrap_or(false)
}

/// Extract a simple string literal starting at `start` (which must point at
/// `"` or `r`/`r#`). Returns `(value, next_index)`. Supports backslash escapes
/// in normal strings and `r#"..."#` raw strings.
fn parse_string_literal(src: &str, start: usize) -> Option<(String, usize)> {
    let bytes = src.as_bytes();
    if start >= bytes.len() {
        return None;
    }
    if bytes[start] == b'"' {
        let mut out = String::new();
        let mut i = start + 1;
        while i < bytes.len() {
            match bytes[i] {
                b'\\' => {
                    if i + 1 >= bytes.len() {
                        return None;
                    }
                    let esc = bytes[i + 1];
                    out.push(match esc {
                        b'n' => '\n',
                        b'r' => '\r',
                        b't' => '\t',
                        b'\\' => '\\',
                        b'"' => '"',
                        b'\'' => '\'',
                        other => other as char,
                    });
                    i += 2;
                }
                b'"' => return Some((out, i + 1)),
                other => {
                    // Decode UTF-8 char-by-char from the source string.
                    let ch = src[i..].chars().next()?;
                    out.push(ch);
                    let _ = other;
                    i += ch.len_utf8();
                }
            }
        }
        return None;
    }
    if bytes[start] == b'r' {
        let mut i = start + 1;
        let mut hashes = 0usize;
        while i < bytes.len() && bytes[i] == b'#' {
            hashes += 1;
            i += 1;
        }
        if i >= bytes.len() || bytes[i] != b'"' {
            return None;
        }
        i += 1;
        let content_start = i;
        let close = format!("\"{}", "#".repeat(hashes));
        let rel_end = src[content_start..].find(&close)?;
        let end = content_start + rel_end;
        let value = src[content_start..end].to_string();
        return Some((value, end + close.len()));
    }
    None
}

/// Collect every ordinary string literal in a Rust source file (best effort).
fn extract_string_literals(src: &str) -> Vec<String> {
    let mut out = Vec::new();
    let bytes = src.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'/' if i + 1 < bytes.len() && bytes[i + 1] == b'/' => {
                while i < bytes.len() && bytes[i] != b'\n' {
                    i += 1;
                }
            }
            b'"' => {
                if let Some((lit, next)) = parse_string_literal(src, i) {
                    out.push(lit);
                    i = next;
                } else {
                    i += 1;
                }
            }
            b'r' if i + 1 < bytes.len() && (bytes[i + 1] == b'"' || bytes[i + 1] == b'#') => {
                // Only treat as raw string if it is not part of an identifier.
                let boundary = i == 0 || !(bytes[i - 1] as char).is_ascii_alphanumeric() && bytes[i - 1] != b'_';
                if boundary
                    && let Some((lit, next)) = parse_string_literal(src, i)
                {
                    out.push(lit);
                    i = next;
                    continue;
                }
                i += 1;
            }
            b'\'' => {
                // Skip char literals ('x', '\n') so their contents aren't mistaken.
                if i + 2 < bytes.len() && bytes[i + 2] == b'\'' {
                    i += 3;
                } else if i + 3 < bytes.len() && bytes[i + 1] == b'\\' && bytes[i + 3] == b'\'' {
                    i += 4;
                } else {
                    i += 1;
                }
            }
            _ => i += 1,
        }
    }
    out
}

/// Scan a `.rs` file for `include_str!`, `include_bytes!` and `include_dir!`
/// with a single literal string argument, resolving each target relative to the
/// containing file's directory with lexical normalization inside the module.
fn collect_include_targets(
    module_dir: &Path,
    source_file: &Path,
    source: &str,
    out: &mut Vec<PathBuf>,
) {
    let rel_file = source_file.strip_prefix(module_dir).unwrap_or(source_file);
    let rel_parent = rel_file.parent().unwrap_or(Path::new(""));
    for (macro_name, is_dir) in [
        ("include_str", false),
        ("include_bytes", false),
        ("include_dir", true),
    ] {
        let mut search = 0;
        while let Some(found) = source[search..].find(macro_name) {
            let mut i = search + found + macro_name.len();
            let bytes = source.as_bytes();
            while i < bytes.len() && (bytes[i] as char).is_ascii_whitespace() {
                i += 1;
            }
            if i >= bytes.len() || bytes[i] != b'!' {
                search += found + macro_name.len();
                continue;
            }
            i += 1;
            while i < bytes.len() && (bytes[i] as char).is_ascii_whitespace() {
                i += 1;
            }
            if i >= bytes.len() || bytes[i] != b'(' {
                search += found + macro_name.len();
                continue;
            }
            i += 1;
            while i < bytes.len() && (bytes[i] as char).is_ascii_whitespace() {
                i += 1;
            }
            let parsed = parse_string_literal(source, i);
            let Some((literal, mut next)) = parsed else {
                search += found + macro_name.len();
                continue;
            };
            let bytes = source.as_bytes();
            while next < bytes.len() && (bytes[next] as char).is_ascii_whitespace() {
                next += 1;
            }
            // Require a simple single-literal argument.
            if next >= bytes.len() || (bytes[next] != b')' && bytes[next] != b',') {
                search += found + macro_name.len();
                continue;
            }
            search = next;
            if literal.contains('$') || literal.contains('{') {
                continue;
            }
            let Some(clean) = normalize_within(rel_parent, &literal) else {
                continue;
            };
            if has_ignored_component(&clean) {
                continue;
            }
            let basename = clean
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or_default();
            if is_excluded_input_name(basename) {
                continue;
            }
            let path = module_dir.join(clean);
            if is_dir {
                if real_non_symlink_dir(&path) {
                    collect_source_tree(&path, out);
                }
            } else if regular_non_symlink_file(&path) && !out.contains(&path) {
                out.push(path);
            }
        }
    }
}

/// Collect root-level `*.proto` inputs (regular non-symlink, no hidden entries).
fn collect_root_protos(directory: &Path, out: &mut Vec<PathBuf>) {
    let Ok(entries) = std::fs::read_dir(directory) else {
        return;
    };
    for entry in entries.flatten() {
        let name = entry.file_name();
        let Some(name_str) = name.to_str() else {
            continue;
        };
        if name_str.starts_with('.') || !name_str.ends_with(".proto") {
            continue;
        }
        let Ok(file_type) = entry.file_type() else {
            continue;
        };
        if file_type.is_file() && !file_type.is_symlink() {
            let path = entry.path();
            if !out.contains(&path) {
                out.push(path);
            }
        }
    }
}

/// Add an existing file or directory target (skipping hidden/ignored components
/// and symlinks; directories are traversed recursively).
fn add_rerun_target(target: &Path, out: &mut Vec<PathBuf>) {
    if target.to_string_lossy().is_empty() {
        return;
    }
    // Skip targets whose filename itself is ignored/hidden (e.g. `.env`).
    if target
        .components()
        .any(|c| match c {
            Component::Normal(part) => part.to_str().map(|s| s.starts_with('.')).unwrap_or(false),
            _ => false,
        })
    {
        return;
    }
    if regular_non_symlink_file(target) {
        if !out.contains(&target.to_path_buf()) {
            out.push(target.to_path_buf());
        }
    } else if real_non_symlink_dir(target) {
        collect_source_tree(target, out);
    }
}

/// Parse `cargo:rerun-if-changed=` literals from a crate's `build.rs` and
/// resolve them relative to the crate dir. Also handles the common
/// `println!("cargo:rerun-if-changed={}", path.display())` shape via a
/// conservative scan for path-like literals joined against `..`/`.` bases.
fn collect_build_rs_rerun_inputs(crate_dir: &Path, build_rs: &Path, out: &mut Vec<PathBuf>) {
    let Ok(source) = std::fs::read_to_string(build_rs) else {
        return;
    };
    let literals = extract_string_literals(&source);
    let mut had_unresolved = false;
    for literal in &literals {
        let rest = literal
            .strip_prefix("cargo:rerun-if-changed=")
            .or_else(|| literal.strip_prefix("cargo::rerun-if-changed="));
        let Some(rest) = rest else {
            if (literal.contains("cargo:rerun-if-changed=")
                || literal.contains("cargo::rerun-if-changed="))
                && (literal.contains('{') || literal.contains('$'))
            {
                had_unresolved = true;
            }
            continue;
        };
        let rest = rest.trim();
        if rest.is_empty() || rest.contains('{') || rest.contains('$') {
            if rest.is_empty() || rest.contains('{') {
                had_unresolved = true;
            }
            continue;
        }
        let Some(target) = resolve_lexical(crate_dir, rest) else {
            continue;
        };
        // Never treat a filesystem root or an ancestor of the crate as a build
        // input directory (that would pull in the whole workspace).
        if real_non_symlink_dir(&target)
            && (target == Path::new("/")
                || (target != crate_dir && crate_dir.starts_with(&target)))
        {
            continue;
        }
        add_rerun_target(&target, out);
    }

    if had_unresolved {
        // Format-string builds: discover path literals and try them against the
        // crate dir and any literal directory bases (e.g. `"../.."`).
        let mut bases = vec![crate_dir.to_path_buf()];
        for literal in &literals {
            if literal.contains("cargo:")
                || literal.contains('$')
                || literal.contains('{')
                || literal.trim().is_empty()
            {
                continue;
            }
            if (literal == "." || literal == ".." || literal.starts_with(".."))
                && let Some(base) = resolve_lexical(crate_dir, literal)
                && real_non_symlink_dir(&base)
                && !bases.contains(&base)
            {
                bases.push(base);
            }
        }
        for literal in &literals {
            if literal.contains("cargo:")
                || literal.contains('$')
                || literal.contains('{')
                || literal.trim().is_empty()
            {
                continue;
            }
            if literal == "." || literal == ".." || literal.starts_with("..") {
                continue;
            }
            if !(literal.contains('.') || literal.contains('/')) {
                continue;
            }
            if literal.contains(char::is_whitespace) {
                continue;
            }
            for base in &bases {
                if let Some(target) = resolve_lexical(base, literal)
                    && regular_non_symlink_file(&target)
                {
                    if let Some(name) = target.file_name().and_then(|n| n.to_str())
                        && is_excluded_input_name(name)
                    {
                        continue;
                    }
                    if !out.contains(&target) {
                        out.push(target);
                    }
                }
            }
        }
    }
}

/// Extract `path = "..."` values from dependency sections of a Cargo.toml.
fn parse_path_dependencies(cargo_toml: &Path) -> Vec<String> {
    let Ok(content) = std::fs::read_to_string(cargo_toml) else {
        return Vec::new();
    };
    let mut deps = Vec::new();
    let mut in_dependency_section = false;
    for raw_line in content.lines() {
        let line = raw_line.trim();
        if line.starts_with('[') && line.ends_with(']') {
            let section = line.trim_matches(['[', ']']).to_ascii_lowercase();
            in_dependency_section = section.contains("dependencies");
            continue;
        }
        if !in_dependency_section || line.starts_with('#') {
            continue;
        }
        // Scan for `path` as a key, followed by `=` and a quoted literal.
        let bytes = line.as_bytes();
        let mut i = 0;
        while i + 4 <= bytes.len() {
            if &line[i..i + 4] == "path" {
                let before_ok = i == 0
                    || matches!(bytes[i - 1], b' ' | b'\t' | b'{' | b',' | b'=');
                let mut j = i + 4;
                while j < bytes.len() && (bytes[j] as char).is_ascii_whitespace() {
                    j += 1;
                }
                if before_ok && j < bytes.len() && bytes[j] == b'=' {
                    j += 1;
                    while j < bytes.len() && (bytes[j] as char).is_ascii_whitespace() {
                        j += 1;
                    }
                    if j < bytes.len() && (bytes[j] == b'"' || bytes[j] == b'\'') {
                        let quote = bytes[j];
                        let start = j + 1;
                        let mut k = start;
                        while k < bytes.len() && bytes[k] != quote {
                            k += 1;
                        }
                        if k < bytes.len() {
                            deps.push(line[start..k].to_string());
                            i = k + 1;
                            continue;
                        }
                    }
                }
            }
            i += 1;
        }
    }
    deps
}

const DEP_MAX_DEPTH: usize = 8;
const DEP_MAX_VISITED: usize = 64;

fn resolve_dep_path(base: &Path, rel: &str) -> Option<PathBuf> {
    if rel.contains('$') || rel.contains('{') || rel.trim().is_empty() {
        return None;
    }
    if Path::new(rel).is_absolute() {
        return None;
    }
    let resolved = resolve_lexical(base, rel)?;
    if real_non_symlink_dir(&resolved) {
        Some(resolved)
    } else {
        None
    }
}

fn collect_dependency_inputs(
    dep_dir: &Path,
    depth: usize,
    visited: &mut HashSet<PathBuf>,
    out: &mut Vec<PathBuf>,
) {
    if depth > DEP_MAX_DEPTH || visited.len() >= DEP_MAX_VISITED {
        return;
    }
    let key = std::fs::canonicalize(dep_dir).unwrap_or_else(|_| dep_dir.to_path_buf());
    if !visited.insert(key) {
        return;
    }
    for name in ["Cargo.toml", "Cargo.lock", "build.rs"] {
        let path = dep_dir.join(name);
        if regular_non_symlink_file(&path) {
            if !out.contains(&path) {
                out.push(path.clone());
            }
            if name == "build.rs" {
                collect_build_rs_rerun_inputs(dep_dir, &path, out);
            }
        }
    }
    collect_source_tree(&dep_dir.join("src"), out);
    let cargo_toml = dep_dir.join("Cargo.toml");
    if regular_non_symlink_file(&cargo_toml) {
        for rel in parse_path_dependencies(&cargo_toml) {
            if let Some(dep) = resolve_dep_path(dep_dir, &rel) {
                collect_dependency_inputs(&dep, depth + 1, visited, out);
            }
        }
    }
}

/// Collect the source/build inputs relevant to a Cargo-based module's prebuilt
/// binary. Runtime data/config (`config.json`, `*.db`, logs, `.env`, `images/`,
/// `clips/`, `avatar_cache/`, …) is deliberately excluded.
fn source_inputs(manifest: &ModuleManifest, directory: &Path) -> Vec<PathBuf> {
    let mut out = Vec::new();
    for name in ["Cargo.toml", "Cargo.lock", "build.rs"] {
        add_source_input(&mut out, directory, name);
    }
    if !manifest.root_file.trim().is_empty() {
        add_source_input(&mut out, directory, &manifest.root_file);
    }
    for token in manifest
        .build_command
        .split_whitespace()
        .chain(
            manifest
                .build_flags
                .iter()
                .flat_map(|flag| flag.split_whitespace()),
        )
    {
        if token.starts_with('-') {
            continue;
        }
        add_source_input(&mut out, directory, token);
    }
    let mut src_files = Vec::new();
    collect_source_tree(&directory.join("src"), &mut src_files);
    for file in &src_files {
        if file.extension().and_then(|e| e.to_str()) == Some("rs")
            && let Ok(source) = std::fs::read_to_string(file)
        {
            collect_include_targets(directory, file, &source, &mut out);
        }
    }
    for file in src_files {
        if !out.contains(&file) {
            out.push(file);
        }
    }
    collect_root_protos(directory, &mut out);
    let build_rs = directory.join("build.rs");
    if regular_non_symlink_file(&build_rs) {
        collect_build_rs_rerun_inputs(directory, &build_rs, &mut out);
    }
    let cargo_toml = directory.join("Cargo.toml");
    if regular_non_symlink_file(&cargo_toml) {
        let mut visited = HashSet::new();
        for rel in parse_path_dependencies(&cargo_toml) {
            if let Some(dep) = resolve_dep_path(directory, &rel) {
                collect_dependency_inputs(&dep, 0, &mut visited, &mut out);
            }
        }
    }
    out
}

/// Whether any relevant source/build input of a Cargo module is newer than its
/// prebuilt binary. Returns `false` when there is no `Cargo.toml` (not a Cargo
/// project, so staleness tracking does not apply) or when the binary mtime
/// cannot be read.
pub fn source_is_newer_than_binary(
    manifest: &ModuleManifest,
    directory: &Path,
    binary: &Path,
) -> bool {
    if !regular_non_symlink_file(&directory.join("Cargo.toml")) {
        return false;
    }
    let Ok(binary_mtime) = std::fs::metadata(binary).and_then(|m| m.modified()) else {
        return false;
    };
    source_inputs(manifest, directory).into_iter().any(|path| {
        std::fs::metadata(&path)
            .and_then(|m| m.modified())
            .map(|mtime| mtime > binary_mtime)
            .unwrap_or(false)
    })
}

/// The command + args used to rebuild a module before launching its prebuilt
/// binary. Runs with the module directory as its working directory.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BuildSpec {
    pub cmd: String,
    pub args: Vec<String>,
}

/// How the engine should launch a module.
#[derive(Debug, Clone)]
pub enum LaunchPlan {
    /// A prebuilt binary exists, is fresh, and no rebuild was forced. Run it
    /// directly from the module's data dir (`building=false`).
    RunBinary {
        binary: PathBuf,
        launch: ResolvedLaunch,
    },
    /// A binary route is configured but the binary is missing/stale or a rebuild
    /// was forced. Run the build asynchronously, then launch the binary.
    BuildThenRun {
        binary: PathBuf,
        build: BuildSpec,
        module_dir: PathBuf,
        /// An existing (stale) binary to fall back to if the build fails.
        fallback: Option<PathBuf>,
    },
    /// No binary route: run `launch_command`/`command_flags` directly.
    Direct { launch: ResolvedLaunch },
}

impl LaunchPlan {
    pub fn building(&self) -> bool {
        match self {
            LaunchPlan::RunBinary { .. } => false,
            LaunchPlan::BuildThenRun { .. } => true,
            LaunchPlan::Direct { launch } => launch.building,
        }
    }
}

/// Choose the build command for a `BuildThenRun` plan: an explicit
/// `build_command` + `build_flags` wins (e.g. term-chat's `bash build.sh`);
/// otherwise Cargo modules get `cargo build --release`; otherwise fall back to
/// `launch_command` + `command_flags` on a best-effort basis.
fn build_spec(manifest: &ModuleManifest, directory: &Path) -> Result<BuildSpec, String> {
    if !manifest.build_command.trim().is_empty() {
        let mut parts = manifest.build_command.split_whitespace().map(String::from);
        let cmd = parts.next().unwrap_or_default();
        let mut args: Vec<String> = parts.collect();
        args.extend(
            manifest
                .build_flags
                .iter()
                .flat_map(|flag| flag.split_whitespace().map(String::from)),
        );
        return Ok(BuildSpec { cmd, args });
    }
    let launch_parts: Vec<String> = manifest
        .launch_command
        .split_whitespace()
        .map(String::from)
        .collect();
    let launch_is_cargo = launch_parts.first().map(String::as_str) == Some("cargo");
    if launch_is_cargo || regular_non_symlink_file(&directory.join("Cargo.toml")) {
        return Ok(BuildSpec {
            cmd: "cargo".to_string(),
            args: vec!["build".to_string(), "--release".to_string()],
        });
    }
    if let Some(cmd) = launch_parts.first() {
        let mut args: Vec<String> = launch_parts.iter().skip(1).cloned().collect();
        args.extend(manifest.command_flags.iter().cloned());
        return Ok(BuildSpec {
            cmd: cmd.clone(),
            args,
        });
    }
    Err(format!("module {} has no build command", manifest.name))
}

/// Wrap a resolved command in a terminal window when the manifest asks for one
/// (`terminal: true`, e.g. term-chat), else return it headless.
#[allow(clippy::too_many_arguments)]
fn wrap_terminal_launch(
    manifest: &ModuleManifest,
    cmd: String,
    args: Vec<String>,
    cwd: PathBuf,
    data_dir: &Path,
    secret: &str,
    global_emulator: Option<&str>,
    building: bool,
    command_token: &str,
) -> ResolvedLaunch {
    if manifest.terminal
        && let Some((tcmd, targs)) = terminal_launch(
            &manifest.name,
            &cmd,
            &args,
            &cwd,
            data_dir,
            secret,
            read_terminal_emulator_from(data_dir)
                .as_deref()
                .or(global_emulator),
            command_token,
        )
    {
        return ResolvedLaunch {
            cmd: tcmd,
            args: targs,
            cwd,
            building,
        };
    }
    ResolvedLaunch {
        cmd,
        args,
        cwd,
        building,
    }
}

/// Resolve a launch that runs `binary` directly, appending the engine connection
/// args and wrapping in a terminal window when `terminal: true`. Used both for
/// fresh binaries and for the final spawn after a background build, so the
/// caller can mint a fresh per-launch JWT first.
#[allow(clippy::too_many_arguments)]
pub fn resolve_binary_launch(
    manifest: &ModuleManifest,
    _directory: &Path,
    data_dir: &Path,
    ip: &str,
    port: u16,
    secret: &str,
    global_emulator: Option<&str>,
    binary: &Path,
    command_token: &str,
) -> ResolvedLaunch {
    let mut parts = vec![binary.to_string_lossy().to_string()];
    append_conn_args(&mut parts, ip, port, &manifest.name);
    let cmd = parts.remove(0);
    wrap_terminal_launch(
        manifest,
        cmd,
        parts,
        data_dir.to_path_buf(),
        data_dir,
        secret,
        global_emulator,
        false,
        command_token,
    )
}

/// Decide how to launch a module. When `force` is true a configured binary
/// route always takes the `BuildThenRun` path (coarse/equal mtimes cannot be
/// trusted to detect a requested rebuild).
#[allow(clippy::too_many_arguments)]
pub fn resolve_launch_plan(
    manifest: &ModuleManifest,
    directory: &Path,
    data_dir: &Path,
    ip: &str,
    port: u16,
    secret: &str,
    global_emulator: Option<&str>,
    force: bool,
    command_token: &str,
) -> Result<LaunchPlan, String> {
    if let Some(rel) = manifest.binary_route(os_key(), arch_key()) {
        let binary = directory.join(&rel);
        let exists = binary.is_file();
        let stale = exists && source_is_newer_than_binary(manifest, directory, &binary);
        if exists && !stale && !force {
            let launch = resolve_binary_launch(
                manifest,
                directory,
                data_dir,
                ip,
                port,
                secret,
                global_emulator,
                &binary,
                command_token,
            );
            return Ok(LaunchPlan::RunBinary { binary, launch });
        }
        let build = build_spec(manifest, directory)?;
        let fallback = if exists { Some(binary.clone()) } else { None };
        return Ok(LaunchPlan::BuildThenRun {
            binary,
            build,
            module_dir: directory.to_path_buf(),
            fallback,
        });
    }

    if manifest.launch_command.trim().is_empty() {
        return Err(format!("module {} has no launch_command", manifest.name));
    }
    let mut parts = build_launch_command(manifest, ip, port);
    let cmd = parts.remove(0);
    let args = parts;
    let cwd = directory.to_path_buf();
    let launch = wrap_terminal_launch(
        manifest,
        cmd,
        args,
        cwd,
        data_dir,
        secret,
        global_emulator,
        true,
        command_token,
    );
    Ok(LaunchPlan::Direct { launch })
}

/// Compatibility helper returning a flat [`ResolvedLaunch`]: fresh binaries and
/// direct launches resolve as before; a `BuildThenRun` plan returns its build
/// command from the module directory with `building = true`.
#[allow(clippy::too_many_arguments)]
pub fn resolve_launch(
    manifest: &ModuleManifest,
    directory: &Path,
    data_dir: &Path,
    ip: &str,
    port: u16,
    secret: &str,
    global_emulator: Option<&str>,
    command_token: &str,
) -> ResolvedLaunch {
    match resolve_launch_plan(
        manifest,
        directory,
        data_dir,
        ip,
        port,
        secret,
        global_emulator,
        false,
        command_token,
    ) {
        Ok(LaunchPlan::RunBinary { launch, .. }) | Ok(LaunchPlan::Direct { launch }) => launch,
        Ok(LaunchPlan::BuildThenRun {
            build, module_dir, ..
        }) => ResolvedLaunch {
            cmd: build.cmd,
            args: build.args,
            cwd: module_dir,
            building: true,
        },
        Err(_) => {
            let mut parts = build_launch_command(manifest, ip, port);
            let cmd = if parts.is_empty() {
                String::new()
            } else {
                parts.remove(0)
            };
            ResolvedLaunch {
                cmd,
                args: parts,
                cwd: directory.to_path_buf(),
                building: true,
            }
        }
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
    secret: &str,
    emulator: Option<&str>,
    command_token: &str,
) -> Option<(String, Vec<String>)> {
    #[cfg(target_os = "macos")]
    {
        // `open` launches the emulator through LaunchServices, which does NOT
        // inherit the engine's environment — so the module's connection env
        // (TLS cert, data dir, engine secret) is exported inside the command line.
        let emu = emulator.filter(|s| !s.trim().is_empty()).unwrap_or("Terminal");
        let command_line = terminal_command_line(cmd, args, cwd, data_dir, secret, command_token);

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
        // Export the command token explicitly because the engine itself does
        // not put it in its own process environment.
        let mut script = format!(
            "export COCKATIEL_COMMAND_TOKEN={}; cd {} && exec {}",
            shell_quote(&crate::config::normalize_command_token(command_token)),
            shell_quote(&cwd.to_string_lossy()),
            shell_quote(cmd)
        );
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
        let mut line = format!(
            "set \"COCKATIEL_COMMAND_TOKEN={}\" && {}",
            crate::config::normalize_command_token(command_token),
            cmd
        );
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
fn terminal_command_line(
    cmd: &str,
    args: &[String],
    cwd: &Path,
    data_dir: &Path,
    secret: &str,
    command_token: &str,
) -> String {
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
    // A pre-minted, per-launch JWT (never the master PIN) authorizes the module.
    line.push_str(&format!("export COCKATIEL_SECRET={};", shell_quote(secret)));
    line.push_str(&format!(
        "export COCKATIEL_COMMAND_TOKEN={};",
        shell_quote(&crate::config::normalize_command_token(command_token))
    ));
    // Forward dev flags: `open` drops the engine's env, but the module must see
    // dev mode (and its reset suppression) exactly as the engine does.
    for flag in ["COCKATIEL_DEV", "COCKATIEL_NOCLEAR"] {
        if let Ok(v) = std::env::var(flag) {
            line.push_str(&format!("export {flag}={};", shell_quote(&v)));
        }
    }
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
pub fn build_launch_command(manifest: &ModuleManifest, ip: &str, port: u16) -> Vec<String> {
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

    append_conn_args(&mut parts, ip, port, &manifest.name);
    parts
}

/// Append the engine connection args (`--ip --port --name`) to `parts`.
///
/// The auth secret is NOT placed on the command line (visible in `ps`); it is
/// delivered via the `COCKATIEL_SECRET` env var (a per-launch JWT the engine
/// mints), so a launch never carries the master PIN.
fn append_conn_args(parts: &mut Vec<String>, ip: &str, port: u16, name: &str) {
    if parts.iter().any(|s| s == "run" || s == "start" || s == "exec") {
        parts.push("--".into());
    }
    parts.push("--ip".into());
    parts.push(ip.to_string());
    parts.push("--port".into());
    parts.push(port.to_string());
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
/// A token + cancellation channel handed to an in-flight background build.
pub struct BuildHandle {
    pub token: u64,
    pub cancel: tokio::sync::watch::Receiver<bool>,
}

struct BuildEntry {
    directory: PathBuf,
    cancel_tx: tokio::sync::watch::Sender<bool>,
    token: u64,
}

/// A map of module name → live child process, plus explicit async-build state.
///
/// One entry per module name (the identity the engine pins on connect), so a
/// second `start` of the same name stops the previous process first. Each child
/// is spawned in its own process group so a later group TERM/KILL reaches the
/// module *and* anything it spawned.
#[derive(Default)]
pub struct ProcessTable {
    children: HashMap<String, Child>,
    building: HashMap<String, BuildEntry>,
    next_build_token: u64,
    /// Modules currently being restarted through the chat restart command.
    /// `profiles::reconcile_tick` skips these (neither starts nor stops them)
    /// so it cannot race the stop/rebuild/relaunch. Entries are expiry-based so
    /// a crashed restart task self-heals.
    restart_holds: HashMap<String, Instant>,
    /// Modules an operator manually restarted (or launched) and explicitly
    /// wants running even when the active profile / live-only state says
    /// otherwise. In-memory only: an engine restart resets the override.
    /// Cleared only by an explicit operator stop/delete, never by the internal
    /// stop/relaunch inside `start` or by restart-hold expiry.
    manual_running: HashSet<String>,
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

    /// Stop (and reap) the child under `name`, and cancel any in-flight build
    /// with that name. Returns `true` if a child or build was present.
    pub fn stop(&mut self, name: &str) -> bool {
        let cancelled = self.cancel_build(name);
        let Some(mut child) = self.children.remove(name) else {
            return cancelled;
        };
        terminate_children(std::slice::from_mut(&mut child), &default_escalation_plan());
        true
    }

    /// Stop every supervised child and cancel every in-flight build, TERM-ing
    /// all groups before KILL-ing any stragglers so one stubborn child cannot
    /// delay the others' graceful exit.
    pub fn stop_all(&mut self) {
        for (_, entry) in self.building.drain() {
            let _ = entry.cancel_tx.send(true);
        }
        let mut children: Vec<Child> = self.children.drain().map(|(_, child)| child).collect();
        terminate_children(&mut children, &default_escalation_plan());
    }

    /// Whether a child is currently running under `name` (spawned and not yet
    /// exited). `false` for unknown names.
    pub fn running(&mut self, name: &str) -> bool {
        let Some(child) = self.children.get_mut(name) else {
            return false;
        };
        matches!(child.try_wait(), Ok(None))
    }

    /// Whether an async build is in flight for `name`.
    pub fn is_building(&self, name: &str) -> bool {
        self.building.contains_key(name)
    }

    /// Whether any in-flight build targets `directory` (dedupes aliases sharing
    /// one source tree).
    pub fn is_building_directory(&self, directory: &Path) -> bool {
        self.building.values().any(|b| b.directory == directory)
    }

    /// Register an in-flight build for `name`. Returns `None` when a build is
    /// already running for this name or source directory (dedupe).
    pub fn begin_build(&mut self, name: &str, directory: &Path) -> Option<BuildHandle> {
        if self.building.contains_key(name) || self.is_building_directory(directory) {
            return None;
        }
        let (cancel_tx, cancel) = tokio::sync::watch::channel(false);
        self.next_build_token = self.next_build_token.wrapping_add(1);
        let token = self.next_build_token;
        self.building.insert(
            name.to_string(),
            BuildEntry {
                directory: directory.to_path_buf(),
                cancel_tx,
                token,
            },
        );
        Some(BuildHandle { token, cancel })
    }

    /// Hold profile reconciliation off `name` until `deadline`.
    pub fn mark_restarting(&mut self, name: &str, deadline: Instant) {
        self.restart_holds.insert(name.to_string(), deadline);
    }

    /// Whether `name` has an active restart hold. Expired entries are pruned.
    pub fn is_restarting(&mut self, name: &str) -> bool {
        match self.restart_holds.get(name) {
            Some(deadline) if Instant::now() < *deadline => true,
            Some(_) => {
                self.restart_holds.remove(name);
                false
            }
            None => false,
        }
    }

    /// Clear any restart hold for `name`.
    pub fn clear_restarting(&mut self, name: &str) {
        self.restart_holds.remove(name);
    }

    /// Mark `name` as manually running: profile reconcile treats it as wanted
    /// (launching it if absent, keeping it running) until the override is
    /// explicitly cleared. Survives restart-hold expiry.
    pub fn mark_manual_running(&mut self, name: &str) {
        self.manual_running.insert(name.to_string());
    }

    /// Clear the manual-running override for `name` (operator stop/delete).
    pub fn clear_manual_running(&mut self, name: &str) {
        self.manual_running.remove(name);
    }

    /// Clear all manual-running overrides (profile switch).
    pub fn clear_all_manual_running(&mut self) {
        self.manual_running.clear();
    }

    /// Whether `name` currently has a manual-running override.
    pub fn is_manual_running(&self, name: &str) -> bool {
        self.manual_running.contains(name)
    }

    /// Cancel and remove the in-flight build for `name`, if any.
    pub fn cancel_build(&mut self, name: &str) -> bool {
        let Some(entry) = self.building.remove(name) else {
            return false;
        };
        let _ = entry.cancel_tx.send(true);
        true
    }

    /// Clear the building state only if `token` is still the active build.
    pub fn finish_build(&mut self, name: &str, token: u64) -> bool {
        if self.building.get(name).map(|entry| entry.token) == Some(token) {
            self.building.remove(name);
            true
        } else {
            false
        }
    }

    /// Atomically finish an active build and optionally spawn its process. If
    /// the build was cancelled/replaced (token no longer current), nothing is
    /// spawned and `Ok(false)` is returned.
    #[allow(clippy::type_complexity)]
    pub fn finish_build_and_start(
        &mut self,
        name: &str,
        token: u64,
        launch: Option<(&str, &[String], Option<&Path>, &[(String, String)])>,
    ) -> Result<bool, String> {
        if self.building.get(name).map(|entry| entry.token) != Some(token) {
            return Ok(false);
        }
        self.building.remove(name);
        if let Some((cmd, args, cwd, env)) = launch {
            let child = spawn_child(cmd, args, None, cwd, env)?;
            if let Some(mut old) = self.children.insert(name.to_string(), child) {
                terminate_children(std::slice::from_mut(&mut old), &default_escalation_plan());
            }
        }
        Ok(true)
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

/// `true` once the child has exited (and been reaped by `try_wait`).
fn child_exited(child: &mut Child) -> bool {
    matches!(child.try_wait(), Ok(Some(_)) | Err(_))
}

/// Signal a child's process group (unix) or the child itself (fallback).
/// Unspawned/unrelated failures are ignored: the final `child.kill()` + `wait`
/// is the backstop.
fn signal_child_group(child: &Child, signal: TerminationSignal) {
    #[cfg(unix)]
    {
        let pgid = child.id() as i32;
        let sig = match signal {
            TerminationSignal::Term => "-TERM",
            TerminationSignal::Kill => "-KILL",
        };
        // A child in its own process group is signalled via negative PID so
        // the module AND any descendants it spawned receive the signal.
        let _ = Command::new("kill")
            .arg(sig)
            .arg((-pgid).to_string())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
    }
    #[cfg(not(unix))]
    {
        let _ = (child, signal);
    }
}

/// Terminate a set of children with an escalation plan: signal all alive
/// children together, wait up to each step's grace period, then move to the
/// next signal. Children that exit during a grace period are reaped and skipped.
fn terminate_children(children: &mut [Child], plan: &[EscalationStep; 2]) {
    for step in plan {
        let mut any_alive = false;
        for child in children.iter_mut() {
            if child_exited(child) {
                continue;
            }
            any_alive = true;
            signal_child_group(child, step.signal);
            if step.signal == TerminationSignal::Kill {
                let _ = child.kill();
            }
        }
        if !any_alive {
            return;
        }
        let deadline = Instant::now() + step.wait;
        loop {
            let remaining = children.iter_mut().any(|child| !child_exited(child));
            if !remaining {
                return;
            }
            if Instant::now() >= deadline {
                break;
            }
            std::thread::sleep(Duration::from_millis(25));
        }
    }
    for child in children.iter_mut() {
        if !child_exited(child) {
            let _ = child.kill();
            let _ = child.wait();
        }
    }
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
        let launch = resolve_launch(&m, &dir, &data, DEFAULT_IP, 9734, "jwt", None, "!");
        assert_eq!(launch.cmd, bin.to_string_lossy());
        assert!(!launch.args.iter().any(|a| a == "--"), "no `--` separator for a binary launch");
        assert_eq!(launch.cwd, data);

        // Delete the binary → BuildThenRun with the default cargo build.
        std::fs::remove_file(&bin).unwrap();
        let plan = resolve_launch_plan(&m, &dir, &data, DEFAULT_IP, 9734, "jwt", None, false, "!")
            .expect("plan");
        match plan {
            LaunchPlan::BuildThenRun {
                binary,
                build,
                module_dir,
                fallback,
            } => {
                assert_eq!(binary, bin);
                assert_eq!(build.cmd, "cargo");
                assert_eq!(build.args, vec!["build", "--release"]);
                assert_eq!(module_dir, dir);
                assert!(fallback.is_none());
            }
            other => panic!("expected BuildThenRun, got {other:?}"),
        }

        let _ = std::fs::remove_dir_all(&dir);
    }

    fn cargo_binary_manifest() -> ModuleManifest {
        let mut arch_map = serde_json::Map::new();
        arch_map.insert(arch_key().to_string(), serde_json::json!("target/release/m"));
        let mut os_map = serde_json::Map::new();
        os_map.insert(os_key().to_string(), serde_json::Value::Object(arch_map));
        let m: ModuleManifest = serde_json::from_value(serde_json::json!({
            "name": "m",
            "launch_command": "cargo",
            "command_flags": ["run", "--release"],
            "root_file": "./src/main.rs",
            "build_command": "bash",
            "build_flags": ["build.sh"],
            "binary": serde_json::Value::Object(os_map),
        }))
        .unwrap();
        m
    }

    const TEST_MTIME_BASE: u64 = 1_600_000_000;

    fn set_mtime(path: &Path, secs: u64) {
        let t = std::time::UNIX_EPOCH + Duration::from_secs(secs);
        let file = std::fs::OpenOptions::new().write(true).open(path).unwrap();
        file.set_modified(t).unwrap();
    }

    fn write_with_mtime(path: &Path, secs: u64) {
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent).unwrap();
        }
        std::fs::write(path, "").unwrap();
        set_mtime(path, secs);
    }

    fn stale_test_dir(tag: &str) -> (PathBuf, ModuleManifest, PathBuf) {
        let dir = std::env::temp_dir().join(format!("ckt-stale-{tag}-{}", uuid::Uuid::now_v7()));
        let bin = dir.join("target/release/m");
        write_with_mtime(&bin, TEST_MTIME_BASE);
        for rel in [
            "Cargo.toml",
            "Cargo.lock",
            "build.rs",
            "build.sh",
            "src/main.rs",
            "src/deep/nested/mod.rs",
            "src/bin/extra.rs",
        ] {
            write_with_mtime(&dir.join(rel), TEST_MTIME_BASE - 100);
        }
        (dir, cargo_binary_manifest(), bin)
    }

    fn assert_stale_and_falls_back_to_cargo(dir: &Path, manifest: &ModuleManifest) {
        assert!(
            source_is_newer_than_binary(manifest, dir, &dir.join("target/release/m")),
            "expected stale binary in {}",
            dir.display()
        );
        let data = dir.join("data");
        let plan = resolve_launch_plan(manifest, dir, &data, DEFAULT_IP, 9734, "jwt", None, false, "!")
            .expect("plan");
        match plan {
            LaunchPlan::BuildThenRun {
                binary,
                build,
                module_dir,
                fallback,
            } => {
                assert_eq!(binary, dir.join("target/release/m"));
                assert_eq!(build.cmd, "bash", "manifest build_command wins");
                assert_eq!(build.args, vec!["build.sh"]);
                assert_eq!(module_dir, dir);
                assert!(fallback.is_some(), "stale binary is a fallback");
            }
            other => panic!("expected BuildThenRun, got {other:?}"),
        }
    }

    fn assert_fresh_uses_binary(dir: &Path, manifest: &ModuleManifest) {
        assert!(
            !source_is_newer_than_binary(manifest, dir, &dir.join("target/release/m")),
            "expected fresh binary in {}",
            dir.display()
        );
        let data = dir.join("data");
        let plan = resolve_launch_plan(manifest, dir, &data, DEFAULT_IP, 9734, "jwt", None, false, "!")
            .expect("plan");
        match plan {
            LaunchPlan::RunBinary { binary, launch } => {
                assert_eq!(binary, dir.join("target/release/m"));
                assert_eq!(launch.cmd, dir.join("target/release/m").to_string_lossy());
                assert!(!launch.building);
                assert_eq!(launch.cwd, data);
            }
            other => panic!("expected RunBinary, got {other:?}"),
        }
    }

    #[test]
    fn newer_source_files_mark_a_cargo_binary_stale() {
        let (dir, manifest, _) = stale_test_dir("sources");
        assert_fresh_uses_binary(&dir, &manifest);
        for rel in [
            "src/main.rs",
            "src/deep/nested/mod.rs",
            "src/bin/extra.rs",
            "Cargo.toml",
            "Cargo.lock",
            "build.rs",
            "build.sh",
        ] {
            let path = dir.join(rel);
            set_mtime(&path, TEST_MTIME_BASE + 100);
            assert_stale_and_falls_back_to_cargo(&dir, &manifest);
            set_mtime(&path, TEST_MTIME_BASE - 100);
            assert_fresh_uses_binary(&dir, &manifest);
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn runtime_data_and_config_do_not_mark_a_binary_stale() {
        let (dir, manifest, _) = stale_test_dir("runtime");
        for rel in [
            "config.json",
            "module.db",
            "module.log",
            ".env",
            "notes.txt",
            "images/a.png",
            "clips/a.mp4",
            "avatar_cache/a.png",
            "src/.hidden.rs",
        ] {
            write_with_mtime(&dir.join(rel), TEST_MTIME_BASE + 100);
        }
        assert_fresh_uses_binary(&dir, &manifest);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn ignored_directories_and_hidden_entries_are_not_traversed() {
        let (dir, manifest, _) = stale_test_dir("ignored");
        for rel in [
            "src/target/a.rs",
            "src/.git/a.rs",
            "src/node_modules/a.rs",
            "src/__pycache__/a.rs",
            "src/.hidden_dir/a.rs",
            "target/other.rs",
            "node_modules/a.js",
            ".git/a.rs",
        ] {
            write_with_mtime(&dir.join(rel), TEST_MTIME_BASE + 100);
        }
        assert_fresh_uses_binary(&dir, &manifest);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn symlinks_are_not_traversed_for_staleness() {
        let (dir, manifest, _) = stale_test_dir("symlink");
        let outside = std::env::temp_dir().join(format!("ckt-stale-outside-{}", uuid::Uuid::now_v7()));
        write_with_mtime(&outside.join("new.rs"), TEST_MTIME_BASE + 100);
        std::os::unix::fs::symlink(&outside, dir.join("src/linkdir")).unwrap();
        std::os::unix::fs::symlink(outside.join("new.rs"), dir.join("src/link.rs")).unwrap();
        assert_fresh_uses_binary(&dir, &manifest);
        let _ = std::fs::remove_dir_all(&dir);
        let _ = std::fs::remove_dir_all(&outside);
    }

    #[test]
    fn no_cargo_toml_is_never_stale_and_still_prefers_the_binary() {
        let dir = std::env::temp_dir().join(format!("ckt-stale-nocargo-{}", uuid::Uuid::now_v7()));
        let bin = dir.join("target/release/m");
        write_with_mtime(&bin, TEST_MTIME_BASE);
        write_with_mtime(&dir.join("src/main.rs"), TEST_MTIME_BASE + 100);
        let manifest = cargo_binary_manifest();
        assert!(!source_is_newer_than_binary(&manifest, &dir, &bin));
        assert_fresh_uses_binary(&dir, &manifest);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn builds_launch_command_and_connection_args() {
        let m = manifest("cargo", &["run", "--release"], "twitch-adapter");
        let parts = build_launch_command(&m, DEFAULT_IP, 9734);
        assert_eq!(
            parts,
            vec![
                "cargo", "run", "--release", "--", "--ip", "127.0.0.1", "--port", "9734",
                "--name", "twitch-adapter",
            ]
        );
    }

    #[test]
    fn connection_args_are_appended_without_separator_when_no_subcommand() {
        // `node` deliberately (not `python…`) so the macOS Rosetta arch-prefix
        // branch is not exercised here; that behaviour is platform-gated.
        let m = manifest("node", &["main.js"], "tts");
        let parts = build_launch_command(&m, DEFAULT_IP, 9734);
        assert_eq!(
            parts,
            vec![
                "node", "main.js", "--ip", "127.0.0.1", "--port", "9734", "--name", "tts",
            ]
        );
        // The master PIN is never on the command line.
        assert!(!parts.iter().any(|s| s == "--pin"));
    }

    #[test]
    fn empty_name_omits_the_name_argument() {
        let m = manifest("foo", &[], "");
        let parts = build_launch_command(&m, DEFAULT_IP, 1);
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
            "jwt-secret",
            "?",
        );
        assert!(line.contains("export COCKATIEL_COMMAND_TOKEN='?';"), "{line}");
        assert!(line.contains("export COCKATIEL_TLS_CERT="), "{line}");
        assert!(line.contains("export COCKATIEL_DATA_DIR="), "{line}");
        assert!(line.contains("export COCKATIEL_MODULE_DATA_DIR="), "{line}");
        assert!(line.contains("export COCKATIEL_SECRET='jwt-secret';"), "{line}");
        assert!(!line.contains("COCKATIEL_PIN"), "the master PIN must not be exported: {line}");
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

    #[test]
    fn termination_plan_escalates_term_to_kill_with_the_configured_grace() {
        let plan = escalation_plan(Duration::from_millis(250), Duration::from_millis(50));
        assert_eq!(plan[0].signal, TerminationSignal::Term);
        assert_eq!(plan[0].wait, Duration::from_millis(250));
        assert_eq!(plan[1].signal, TerminationSignal::Kill);
        assert_eq!(plan[1].wait, Duration::from_millis(50));
        assert_eq!(default_escalation_plan()[0].wait, TERM_GRACE);
        assert_eq!(default_escalation_plan()[1].wait, KILL_GRACE);
    }

    #[cfg(unix)]
    #[test]
    fn escalation_kills_a_child_that_ignores_term_after_the_grace() {
        let args = vec![
            "-c".to_string(),
            "trap '' TERM; while :; do :; done".to_string(),
        ];
        let mut child = spawn_child("/bin/sh", &args, None, None, &[]).unwrap();
        std::thread::sleep(Duration::from_millis(100));
        let plan = escalation_plan(Duration::from_millis(150), Duration::from_millis(150));
        let started = Instant::now();
        terminate_children(std::slice::from_mut(&mut child), &plan);
        let elapsed = started.elapsed();
        assert!(
            elapsed < Duration::from_secs(3),
            "escalation must terminate a TERM-ignoring child (took {elapsed:?})"
        );
        assert!(
            elapsed >= Duration::from_millis(150),
            "TERM grace should be honoured before KILL (took {elapsed:?})"
        );
        assert!(child_exited(&mut child));
    }

    fn write_text_with_mtime(path: &Path, text: &str, secs: u64) {
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent).unwrap();
        }
        std::fs::write(path, text).unwrap();
        set_mtime(path, secs);
    }

    fn manifest_with_binary(
        name: &str,
        launch: &str,
        command_flags: &[&str],
        build_command: &str,
        build_flags: &[&str],
        root_file: &str,
    ) -> ModuleManifest {
        let mut arch_map = serde_json::Map::new();
        arch_map.insert(arch_key().to_string(), serde_json::json!("target/release/m"));
        let mut os_map = serde_json::Map::new();
        os_map.insert(os_key().to_string(), serde_json::Value::Object(arch_map));
        serde_json::from_value(serde_json::json!({
            "name": name,
            "launch_command": launch,
            "command_flags": command_flags,
            "build_command": build_command,
            "build_flags": build_flags,
            "root_file": root_file,
            "binary": serde_json::Value::Object(os_map),
        }))
        .unwrap()
    }

    #[test]
    fn include_macros_track_root_data_and_reject_escapes() {
        let (dir, manifest, _) = stale_test_dir("include-root");
        write_text_with_mtime(
            &dir.join("src/logic/data.rs"),
            r#"
const FISH: &str = include_str!("../../fish.json");
const SEED: &[u8] = include_bytes!("../../seed.json");
const DIR: include_dir::Dir = include_dir!("../../assets");
const ESCAPED: &str = include_str!("../../../outside.json");
"#,
            TEST_MTIME_BASE - 100,
        );
        write_text_with_mtime(
            &dir.join("src/dup.rs"),
            r#"const FISH2: &str = include_str!("../fish.json");"#,
            TEST_MTIME_BASE - 100,
        );
        write_with_mtime(&dir.join("fish.json"), TEST_MTIME_BASE - 100);
        write_with_mtime(&dir.join("seed.json"), TEST_MTIME_BASE - 100);
        write_with_mtime(&dir.join("assets/a.txt"), TEST_MTIME_BASE - 100);
        write_with_mtime(&dir.join("assets/target/skip.txt"), TEST_MTIME_BASE - 100);
        write_with_mtime(&dir.join("assets/.hidden"), TEST_MTIME_BASE - 100);
        let outside = std::env::temp_dir().join(format!("ckt-outside-{}.json", uuid::Uuid::now_v7()));
        std::fs::write(&outside, "{}").unwrap();
        set_mtime(&outside, TEST_MTIME_BASE + 100);

        assert!(!source_is_newer_than_binary(&manifest, &dir, &dir.join("target/release/m")));
        let inputs = source_inputs(&manifest, &dir);
        assert!(inputs.contains(&dir.join("fish.json")));
        assert!(inputs.contains(&dir.join("seed.json")));
        assert!(inputs.contains(&dir.join("assets/a.txt")));
        assert!(!inputs.contains(&dir.join("assets/target/skip.txt")));
        assert!(!inputs.contains(&dir.join("assets/.hidden")));
        assert_eq!(
            inputs.iter().filter(|p| **p == dir.join("fish.json")).count(),
            1,
            "duplicate includes must be deduplicated"
        );
        assert!(!inputs.iter().any(|p| p == &outside));
        let _ = std::fs::remove_file(&outside);

        for rel in ["fish.json", "seed.json", "assets/a.txt"] {
            let path = dir.join(rel);
            set_mtime(&path, TEST_MTIME_BASE + 100);
            assert_stale_and_falls_back_to_cargo(&dir, &manifest);
            set_mtime(&path, TEST_MTIME_BASE - 100);
            assert_fresh_uses_binary(&dir, &manifest);
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_only_runtime_and_manifest_includes_are_excluded() {
        let (dir, manifest, _) = stale_test_dir("include-excluded");
        write_text_with_mtime(
            &dir.join("src/main.rs"),
            r#"
fn test_defs() -> &'static str {
    include_str!("../config.json")
}
const META: &str = include_str!("../cockatiel_module_info.json");
const FIXTURE: &str = include_str!("../achievements.test.json");
"#,
            TEST_MTIME_BASE - 100,
        );
        for rel in ["config.json", "cockatiel_module_info.json", "achievements.test.json"] {
            write_with_mtime(&dir.join(rel), TEST_MTIME_BASE + 100);
        }
        let inputs = source_inputs(&manifest, &dir);
        for rel in ["config.json", "cockatiel_module_info.json", "achievements.test.json"] {
            assert!(!inputs.contains(&dir.join(rel)), "{rel} must be excluded");
        }
        assert_fresh_uses_binary(&dir, &manifest);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn root_proto_files_are_tracked_and_hidden_protos_ignored() {
        let (dir, manifest, _) = stale_test_dir("proto");
        write_with_mtime(&dir.join("youtube_stream_list.proto"), TEST_MTIME_BASE - 100);
        write_with_mtime(&dir.join(".hidden.proto"), TEST_MTIME_BASE + 100);
        let inputs = source_inputs(&manifest, &dir);
        assert!(inputs.contains(&dir.join("youtube_stream_list.proto")));
        assert!(!inputs.contains(&dir.join(".hidden.proto")));
        assert_fresh_uses_binary(&dir, &manifest);

        set_mtime(
            &dir.join("youtube_stream_list.proto"),
            TEST_MTIME_BASE + 100,
        );
        assert_stale_and_falls_back_to_cargo(&dir, &manifest);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn build_rs_rerun_if_changed_literals_are_followed() {
        let root = std::env::temp_dir().join(format!("ckt-buildrs-{}", uuid::Uuid::now_v7()));
        let crate_dir = root.join("crate");
        let bin = crate_dir.join("target/release/m");
        write_with_mtime(&bin, TEST_MTIME_BASE);
        write_with_mtime(&crate_dir.join("Cargo.toml"), TEST_MTIME_BASE - 100);
        write_text_with_mtime(
            &crate_dir.join("src/main.rs"),
            "fn main() {}\n",
            TEST_MTIME_BASE - 100,
        );
        write_text_with_mtime(
            &crate_dir.join("build.rs"),
            r#"
fn main() {
    println!("cargo:rerun-if-changed=../shared.proto");
    println!("cargo:rerun-if-changed=$OUT_DIR/env.proto");
    println!("cargo:rerun-if-changed={}", std::path::Path::new("..").join("computed.proto").display());
}
"#,
            TEST_MTIME_BASE - 100,
        );
        write_with_mtime(&root.join("shared.proto"), TEST_MTIME_BASE - 100);
        write_with_mtime(&root.join("computed.proto"), TEST_MTIME_BASE - 100);
        let manifest = manifest_with_binary("m", "cargo", &["run", "--release"], "", &[], "./src/main.rs");

        assert!(!source_is_newer_than_binary(&manifest, &crate_dir, &bin));
        let inputs = source_inputs(&manifest, &crate_dir);
        assert!(inputs.contains(&root.join("shared.proto")));
        assert!(inputs.contains(&root.join("computed.proto")));

        for rel in ["shared.proto", "computed.proto"] {
            let path = root.join(rel);
            set_mtime(&path, TEST_MTIME_BASE + 100);
            assert!(source_is_newer_than_binary(&manifest, &crate_dir, &bin));
            set_mtime(&path, TEST_MTIME_BASE - 100);
            assert!(!source_is_newer_than_binary(&manifest, &crate_dir, &bin));
        }
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn path_dependencies_are_tracked_recursively_with_cycles_and_ignored_dirs() {
        let root = std::env::temp_dir().join(format!("ckt-deps-{}", uuid::Uuid::now_v7()));
        let module_dir = root.join("modules/m");
        let bin = module_dir.join("target/release/m");
        write_with_mtime(&bin, TEST_MTIME_BASE);
        write_with_mtime(&module_dir.join("build.sh"), TEST_MTIME_BASE - 100);
        write_text_with_mtime(
            &module_dir.join("src/main.rs"),
            "fn main() {}\n",
            TEST_MTIME_BASE - 100,
        );
        write_text_with_mtime(
            &module_dir.join("Cargo.toml"),
            r#"
[package]
name = "m"
version = "0.1.0"

[dependencies]
client = { path = "../../lib/rust/client" }
abs = { path = "/definitely/not/a/real/abs/path" }
"#,
            TEST_MTIME_BASE - 100,
        );

        let client = root.join("lib/rust/client");
        write_text_with_mtime(
            &client.join("Cargo.toml"),
            r#"
[package]
name = "client"

[dependencies.proto]
path = "../proto"
"#,
            TEST_MTIME_BASE - 100,
        );
        write_text_with_mtime(&client.join("src/lib.rs"), "pub fn a() {}\n", TEST_MTIME_BASE - 100);
        for rel in [
            "src/target/ignored.rs",
            "src/.hidden/ignored.rs",
            "src/node_modules/ignored.rs",
            "target/ignored.rs",
            ".git/ignored.rs",
        ] {
            write_with_mtime(&client.join(rel), TEST_MTIME_BASE + 100);
        }

        let proto = root.join("lib/rust/proto");
        write_text_with_mtime(
            &proto.join("Cargo.toml"),
            r#"
[package]
name = "proto"

[dev-dependencies]
client = { path = "../client" }
"#,
            TEST_MTIME_BASE - 100,
        );
        write_text_with_mtime(&proto.join("src/lib.rs"), "pub fn p() {}\n", TEST_MTIME_BASE - 100);
        write_text_with_mtime(
            &proto.join("build.rs"),
            r#"fn main() { println!("cargo:rerun-if-changed=../../shared.proto"); }"#,
            TEST_MTIME_BASE - 100,
        );
        let shared_proto = root.join("lib/shared.proto");
        write_with_mtime(&shared_proto, TEST_MTIME_BASE - 100);

        let abs_dir = root.join("abs_dep");
        write_text_with_mtime(
            &abs_dir.join("Cargo.toml"),
            &format!("[dependencies]\nx = {{ path = \"{}\" }}\n", client.display()),
            TEST_MTIME_BASE - 100,
        );
        write_with_mtime(&abs_dir.join("src/lib.rs"), TEST_MTIME_BASE + 100);

        let manifest = cargo_binary_manifest();
        assert!(!source_is_newer_than_binary(&manifest, &module_dir, &bin));
        let inputs = source_inputs(&manifest, &module_dir);
        assert!(inputs.contains(&client.join("src/lib.rs")));
        assert!(inputs.contains(&proto.join("src/lib.rs")));
        assert!(inputs.contains(&proto.join("build.rs")));
        assert!(inputs.contains(&shared_proto));
        for rel in [
            "src/target/ignored.rs",
            "src/.hidden/ignored.rs",
            "src/node_modules/ignored.rs",
            "target/ignored.rs",
            ".git/ignored.rs",
        ] {
            assert!(!inputs.contains(&client.join(rel)), "{rel} must be ignored");
        }

        for path in [
            client.join("src/lib.rs"),
            proto.join("src/lib.rs"),
            shared_proto.clone(),
        ] {
            set_mtime(&path, TEST_MTIME_BASE + 100);
            assert!(
                source_is_newer_than_binary(&manifest, &module_dir, &bin),
                "{} must mark the binary stale",
                path.display()
            );
            set_mtime(&path, TEST_MTIME_BASE - 100);
            assert!(!source_is_newer_than_binary(&manifest, &module_dir, &bin));
        }
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn launch_plan_fresh_run_binary_and_force_rebuild() {
        let (dir, manifest, _) = stale_test_dir("plan-force");
        let data = dir.join("data");
        match resolve_launch_plan(&manifest, &dir, &data, DEFAULT_IP, 9734, "jwt", None, false, "!").unwrap() {
            LaunchPlan::RunBinary { launch, .. } => {
                assert_eq!(launch.cmd, dir.join("target/release/m").to_string_lossy());
                assert_eq!(launch.cwd, data);
                assert!(!launch.building);
            }
            other => panic!("expected RunBinary, got {other:?}"),
        }
        match resolve_launch_plan(&manifest, &dir, &data, DEFAULT_IP, 9734, "jwt", None, true, "!").unwrap() {
            LaunchPlan::BuildThenRun { build, fallback, .. } => {
                assert_eq!(build.cmd, "bash");
                assert_eq!(build.args, vec!["build.sh"]);
                assert!(fallback.is_some());
            }
            other => panic!("expected BuildThenRun on force, got {other:?}"),
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn launch_plan_term_chat_uses_bash_build_sh() {
        let root = std::env::temp_dir().join(format!("ckt-termchat-{}", uuid::Uuid::now_v7()));
        let dir = root.join("term-chat");
        write_with_mtime(&dir.join("Cargo.toml"), TEST_MTIME_BASE - 100);
        write_with_mtime(&dir.join("build.sh"), TEST_MTIME_BASE - 100);
        write_with_mtime(&dir.join("src/main.rs"), TEST_MTIME_BASE - 100);
        let manifest = manifest_with_binary(
            "term-chat",
            "cargo",
            &["run", "--release"],
            "bash",
            &["build.sh"],
            "./src/main.rs",
        );
        let data = root.join("data");

        // Missing binary → BuildThenRun via `bash build.sh`, no fallback.
        match resolve_launch_plan(&manifest, &dir, &data, DEFAULT_IP, 9734, "jwt", None, false, "!").unwrap() {
            LaunchPlan::BuildThenRun { build, module_dir, fallback, .. } => {
                assert_eq!(build.cmd, "bash");
                assert_eq!(build.args, vec!["build.sh"]);
                assert_eq!(module_dir, dir);
                assert!(fallback.is_none());
            }
            other => panic!("expected BuildThenRun, got {other:?}"),
        }

        // Stale binary → BuildThenRun with the stale binary as fallback.
        let bin = dir.join("target/release/m");
        write_with_mtime(&bin, TEST_MTIME_BASE);
        set_mtime(&dir.join("src/main.rs"), TEST_MTIME_BASE + 100);
        match resolve_launch_plan(&manifest, &dir, &data, DEFAULT_IP, 9734, "jwt", None, false, "!").unwrap() {
            LaunchPlan::BuildThenRun { build, fallback, .. } => {
                assert_eq!(build.cmd, "bash");
                assert_eq!(fallback, Some(bin));
            }
            other => panic!("expected BuildThenRun, got {other:?}"),
        }
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn launch_plan_default_cargo_build_and_prebuilt_only_rebuild() {
        let root = std::env::temp_dir().join(format!("ckt-plan-cargo-{}", uuid::Uuid::now_v7()));
        let dir = root.join("m");
        std::fs::create_dir_all(dir.join("target/release")).unwrap();
        write_with_mtime(&dir.join("Cargo.toml"), TEST_MTIME_BASE - 100);
        write_with_mtime(&dir.join("src/main.rs"), TEST_MTIME_BASE - 100);
        let data = root.join("data");

        // build_command empty + Cargo.toml → default `cargo build --release`.
        let manifest = manifest_with_binary("m", "cargo", &["run", "--release"], "", &[], "./src/main.rs");
        match resolve_launch_plan(&manifest, &dir, &data, DEFAULT_IP, 9734, "jwt", None, false, "!").unwrap() {
            LaunchPlan::BuildThenRun { build, .. } => {
                assert_eq!(build.cmd, "cargo");
                assert_eq!(build.args, vec!["build", "--release"]);
            }
            other => panic!("expected BuildThenRun, got {other:?}"),
        }

        // Prebuilt-only stale manifest with build_command rebuilds rather than
        // silently running the stale binary.
        let bin = dir.join("target/release/m");
        write_with_mtime(&bin, TEST_MTIME_BASE);
        set_mtime(&dir.join("src/main.rs"), TEST_MTIME_BASE + 100);
        let prebuilt = manifest_with_binary("m", "", &[], "bash", &["build.sh"], "./src/main.rs");
        match resolve_launch_plan(&prebuilt, &dir, &data, DEFAULT_IP, 9734, "jwt", None, false, "!").unwrap() {
            LaunchPlan::BuildThenRun { build, fallback, .. } => {
                assert_eq!(build.cmd, "bash");
                assert_eq!(build.args, vec!["build.sh"]);
                assert_eq!(fallback, Some(bin.clone()));
            }
            other => panic!("expected BuildThenRun, got {other:?}"),
        }

        // No usable build command at all → error (not silently stale).
        let no_cargo_dir = root.join("nocargo");
        std::fs::create_dir_all(no_cargo_dir.join("target/release")).unwrap();
        write_with_mtime(&no_cargo_dir.join("target/release/m"), TEST_MTIME_BASE);
        let no_build = manifest_with_binary("m", "", &[], "", &[], "");
        assert!(
            resolve_launch_plan(&no_build, &no_cargo_dir, &data, DEFAULT_IP, 9734, "jwt", None, true, "!")
                .is_err()
        );

        // No binary route → Direct launch via launch_command/command_flags.
        let direct: ModuleManifest = serde_json::from_value(serde_json::json!({
            "name": "m",
            "launch_command": "cargo",
            "command_flags": ["run", "--release"],
        }))
        .unwrap();
        match resolve_launch_plan(&direct, &dir, &data, DEFAULT_IP, 9734, "jwt", None, false, "!").unwrap() {
            LaunchPlan::Direct { launch } => {
                assert_eq!(launch.cmd, "cargo");
                assert!(launch.args.iter().any(|a| a == "--"));
                assert!(launch.building);
                assert_eq!(launch.cwd, dir);
            }
            other => panic!("expected Direct, got {other:?}"),
        }

        // Non-cargo launch_command fallback for the build spec.
        let make: ModuleManifest = serde_json::from_value(serde_json::json!({
            "name": "m",
            "launch_command": "make",
            "command_flags": ["all"],
            "binary": { os_key(): { arch_key(): "target/release/m" } },
        }))
        .unwrap();
        match resolve_launch_plan(&make, &no_cargo_dir, &data, DEFAULT_IP, 9734, "jwt", None, true, "!").unwrap() {
            LaunchPlan::BuildThenRun { build, .. } => {
                assert_eq!(build.cmd, "make");
                assert_eq!(build.args, vec!["all"]);
            }
            other => panic!("expected BuildThenRun, got {other:?}"),
        }
        let _ = std::fs::remove_dir_all(&root);
    }

    #[tokio::test]
    async fn process_table_build_state_dedupes_cancels_and_restarts() {
        let mut table = ProcessTable::new();
        let dir = Path::new("/tmp/ckt-build-dir");
        let h1 = table.begin_build("a", dir).expect("first build");
        assert!(table.is_building("a"));
        assert!(table.is_building_directory(dir));
        assert!(table.begin_build("a", dir).is_none(), "same name dedupes");
        assert!(table.begin_build("alias", dir).is_none(), "same dir dedupes");
        assert!(table.finish_build("a", h1.token));
        assert!(!table.is_building("a"));
        assert!(!table.finish_build("a", h1.token));

        let h2 = table.begin_build("a", dir).expect("second build");
        assert!(table.cancel_build("a"));
        assert!(*h2.cancel.borrow());
        assert!(!table.finish_build("a", h2.token), "cancelled token is stale");

        let h3 = table.begin_build("a", dir).expect("third build");
        assert!(table.stop("a"), "stop reports cancelled build");
        assert!(!table.is_building("a"));
        assert!(*h3.cancel.borrow());
        assert!(table.begin_build("b", dir).is_some());
        table.stop_all();
        assert!(!table.is_building("b"));
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn finish_build_and_start_spawns_only_for_current_token() {
        let mut table = ProcessTable::new();
        let sleep = vec!["5".to_string()];
        let h = table.begin_build("a", Path::new("/tmp/x")).unwrap();
        table.cancel_build("a");
        let spawned = table
            .finish_build_and_start("a", h.token, Some(("/bin/sleep", &sleep, None, &[])))
            .unwrap();
        assert!(!spawned, "cancelled build must not spawn");
        assert!(!table.running("a"));

        let h2 = table.begin_build("b", Path::new("/tmp/y")).unwrap();
        let spawned = table
            .finish_build_and_start("b", h2.token, Some(("/bin/sleep", &sleep, None, &[])))
            .unwrap();
        assert!(spawned);
        assert!(table.running("b"));
        table.stop("b");
    }

    #[test]
    fn manual_running_mark_clear_and_query() {
        let mut table = ProcessTable::new();
        assert!(!table.is_manual_running("a"));
        table.mark_manual_running("a");
        assert!(table.is_manual_running("a"));
        // Idempotent.
        table.mark_manual_running("a");
        assert!(table.is_manual_running("a"));
        assert!(!table.is_manual_running("b"));
        table.clear_manual_running("a");
        assert!(!table.is_manual_running("a"));
        // Clearing an unknown name is harmless.
        table.clear_manual_running("missing");
        // Clearing all removes every override at once.
        table.mark_manual_running("a");
        table.mark_manual_running("b");
        table.clear_all_manual_running();
        assert!(!table.is_manual_running("a"));
        assert!(!table.is_manual_running("b"));
    }

    #[cfg(unix)]
    #[test]
    fn manual_running_survives_internal_stop_and_start() {
        let mut table = ProcessTable::new();
        let sleep = vec!["5".to_string()];
        table.mark_manual_running("a");
        table
            .start("a", "/bin/sleep", &sleep, None, None, &[])
            .expect("spawn");
        assert!(table.is_manual_running("a"));
        // A second start calls internal stop() before respawning; the override
        // must survive that replace/relaunch path.
        table
            .start("a", "/bin/sleep", &sleep, None, None, &[])
            .expect("respawn");
        assert!(table.is_manual_running("a"));
        assert!(table.stop("a"));
        assert!(
            table.is_manual_running("a"),
            "ProcessTable::stop must not clear the manual override"
        );
        table.clear_manual_running("a");
        assert!(!table.is_manual_running("a"));
    }

    #[test]
    fn restart_hold_sets_expires_and_clears() {
        let mut table = ProcessTable::new();
        assert!(!table.is_restarting("a"));
        table.mark_restarting("a", Instant::now() + Duration::from_secs(60));
        assert!(table.is_restarting("a"));
        table.clear_restarting("a");
        assert!(!table.is_restarting("a"));
        table.mark_restarting("a", Instant::now() + Duration::from_millis(20));
        assert!(table.is_restarting("a"));
        std::thread::sleep(Duration::from_millis(30));
        assert!(!table.is_restarting("a"), "expired hold is pruned");
        // Expired entry is gone from the map (not merely reported false).
        table.clear_restarting("a");
    }
}
