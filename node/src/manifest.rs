//! Local module manifest discovery + NodeInventory construction.

use std::collections::HashSet;
use std::fs;
use std::io::Read;
use std::path::{Component, Path, PathBuf};

use cockatiel_proto::proto::{NodeInventory, NodeModuleInventory};
use serde::Deserialize;
use sha2::{Digest, Sha256};

#[derive(Clone, Debug, Default, Deserialize)]
pub struct Manifest {
    #[serde(default)]
    pub name: String,
    #[serde(default)]
    pub description: String,
    #[serde(default)]
    pub version: String,
    #[serde(default)]
    pub capabilities: String,
    #[serde(default)]
    pub kind: String,
    #[serde(default)]
    pub root_file: String,
    #[serde(default)]
    pub launch_command: String,
    #[serde(default)]
    pub command_flags: Vec<String>,
    #[serde(default)]
    pub binary: serde_json::Value,
    #[serde(default)]
    pub build_command: String,
    #[serde(default)]
    pub build_flags: Vec<String>,
    #[serde(default)]
    pub terminal: bool,
}

impl Manifest {
    /// Resolve the prebuilt binary path relative to the module directory for
    /// the current OS/arch. Accepts nested (`{"macos":{"aarch64":"..."}}`) and
    /// flat (`{"macos":"..."}`) shapes like the engine's manifest parser.
    pub fn binary_route(&self, os: &str, arch: &str) -> Option<String> {
        let obj = self.binary.as_object()?;
        let os_val = obj.get(os)?;
        if let Some(path) = os_val.as_str() {
            return (!path.trim().is_empty()).then(|| path.to_string());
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

#[derive(Clone, Debug)]
pub struct DiscoveredModule {
    pub name: String,
    pub dir: PathBuf,
    pub manifest_path: PathBuf,
    pub manifest_raw: String,
    pub manifest: Manifest,
    pub binary_path: Option<PathBuf>,
    pub artifact_hash: String,
    pub has_binary: bool,
}

/// Join a manifest-relative route under the module directory, rejecting
/// absolute paths and `..` traversal.
pub fn safe_module_relative(module_dir: &Path, relative: &str) -> Option<PathBuf> {
    let path = Path::new(relative);
    if path.is_absolute() {
        return None;
    }
    for comp in path.components() {
        match comp {
            Component::Normal(_) => {}
            Component::CurDir => {}
            _ => return None,
        }
    }
    Some(module_dir.join(path))
}

fn collect_module_dirs(
    dir: &Path,
    depth: usize,
    visited: &mut HashSet<PathBuf>,
    out: &mut Vec<PathBuf>,
) {
    if depth > 8 {
        return;
    }
    let Ok(canon) = fs::canonicalize(dir) else {
        return;
    };
    if !visited.insert(canon) {
        return;
    }
    if !dir.is_dir() {
        return;
    }
    if dir.join("cockatiel_module_info.json").is_file() {
        out.push(dir.to_path_buf());
        return;
    }
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    let mut children: Vec<PathBuf> = entries
        .filter_map(|e| e.ok())
        .map(|e| e.path())
        .filter(|p| p.is_dir())
        .collect();
    children.sort();
    for child in children {
        let name = child
            .file_name()
            .map(|n| n.to_string_lossy().to_string())
            .unwrap_or_default();
        if matches!(name.as_str(), ".git" | "target" | "node_modules") {
            continue;
        }
        collect_module_dirs(&child, depth + 1, visited, out);
    }
}

fn load_module(dir: &Path) -> Option<DiscoveredModule> {
    let manifest_path = dir.join("cockatiel_module_info.json");
    let manifest_raw = match fs::read_to_string(&manifest_path) {
        Ok(raw) => raw,
        Err(e) => {
            tracing::warn!(path = %manifest_path.display(), error = %e, "unreadable module manifest; skipping");
            return None;
        }
    };
    let manifest: Manifest = match serde_json::from_str(&manifest_raw) {
        Ok(m) => m,
        Err(e) => {
            tracing::warn!(path = %manifest_path.display(), error = %e, "invalid module manifest; skipping");
            return None;
        }
    };
    let name = manifest.name.trim().to_string();
    if name.is_empty() {
        tracing::warn!(path = %manifest_path.display(), "module manifest with empty name; skipping");
        return None;
    }
    if !manifest.kind.is_empty() && manifest.kind != "module" {
        return None;
    }

    let os = std::env::consts::OS;
    let arch = std::env::consts::ARCH;
    let binary_path = manifest
        .binary_route(os, arch)
        .and_then(|route| safe_module_relative(dir, &route))
        .filter(|p| p.is_file());
    let has_binary = binary_path.is_some();
    let artifact_hash = match &binary_path {
        Some(path) => hash_file(path)
            .map(|h| format!("sha256:{h}"))
            .unwrap_or_else(|_| hash_bytes(manifest_raw.as_bytes())),
        None => format!("sha256:{}", hash_bytes(manifest_raw.as_bytes())),
    };

    Some(DiscoveredModule {
        name,
        dir: dir.to_path_buf(),
        manifest_path,
        manifest_raw,
        manifest,
        binary_path,
        artifact_hash,
        has_binary,
    })
}

/// Scan module paths for launchable module manifests. Manifest directories are
/// leaves; malformed/duplicate/foreign-kind manifests are skipped leniently.
pub fn scan_module_paths(paths: &[PathBuf]) -> Vec<DiscoveredModule> {
    let mut dirs = Vec::new();
    let mut visited = HashSet::new();
    for path in paths {
        collect_module_dirs(path, 0, &mut visited, &mut dirs);
    }
    let mut seen_names = HashSet::new();
    let mut modules = Vec::new();
    for dir in dirs {
        if let Some(module) = load_module(&dir) {
            if seen_names.insert(module.name.clone()) {
                modules.push(module);
            } else {
                tracing::warn!(module = %module.name, dir = %module.dir.display(), "duplicate module manifest; skipping");
            }
        }
    }
    modules
}

pub fn resolve_module(paths: &[PathBuf], name: &str) -> Option<DiscoveredModule> {
    scan_module_paths(paths)
        .into_iter()
        .find(|m| m.name == name)
}

pub fn hash_bytes(bytes: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    hex_digest(hasher.finalize())
}

fn hash_file(path: &Path) -> std::io::Result<String> {
    let mut file = fs::File::open(path)?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 64 * 1024];
    loop {
        let n = file.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Ok(hex_digest(hasher.finalize()))
}

fn hex_digest(digest: impl AsRef<[u8]>) -> String {
    let bytes = digest.as_ref();
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        use std::fmt::Write as _;
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

pub fn module_inventory_entry(module: &DiscoveredModule) -> NodeModuleInventory {
    NodeModuleInventory {
        module_name: module.name.clone(),
        description: module.manifest.description.clone(),
        version: module.manifest.version.clone(),
        capabilities: module.manifest.capabilities.clone(),
        manifest_json: module.manifest_raw.clone(),
        artifact_hash: module.artifact_hash.clone(),
        has_binary: module.has_binary,
    }
}

pub fn build_inventory(module_paths: &[PathBuf]) -> NodeInventory {
    let modules = scan_module_paths(module_paths)
        .iter()
        .map(module_inventory_entry)
        .collect();
    let cpu_cores = std::thread::available_parallelism()
        .map(|n| n.get() as i32)
        .unwrap_or(1);
    NodeInventory {
        modules,
        cpu_cores,
        ram_bytes: ram_bytes(),
        labels: Vec::new(),
    }
}

fn ram_bytes() -> u64 {
    #[cfg(target_os = "linux")]
    {
        if let Ok(raw) = fs::read_to_string("/proc/meminfo") {
            for line in raw.lines() {
                if let Some(rest) = line.strip_prefix("MemTotal:") {
                    if let Some(kb) = rest.split_whitespace().next().and_then(|v| v.parse::<u64>().ok()) {
                        return kb.saturating_mul(1024);
                    }
                }
            }
        }
        0
    }
    #[cfg(target_os = "macos")]
    {
        let mut size: u64 = 0;
        let mut len = std::mem::size_of::<u64>();
        let name = b"hw.memsize\0";
        let rc = unsafe {
            libc::sysctlbyname(
                name.as_ptr() as *const libc::c_char,
                &mut size as *mut u64 as *mut libc::c_void,
                &mut len,
                std::ptr::null_mut(),
                0,
            )
        };
        if rc == 0 { size } else { 0 }
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    {
        0
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use uuid::Uuid;

    fn temp_dir(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("cockatiel-node-{tag}-{}", Uuid::now_v7()));
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn write_manifest(dir: &Path, value: serde_json::Value) {
        fs::create_dir_all(dir).unwrap();
        fs::write(
            dir.join("cockatiel_module_info.json"),
            serde_json::to_string(&value).unwrap(),
        )
        .unwrap();
    }

    #[test]
    fn scan_builds_inventory_and_skips_bad_manifests() {
        let root = temp_dir("inv");
        let os = std::env::consts::OS;
        let arch = std::env::consts::ARCH;
        let bin_rel = "bin/fake-mod";
        let alpha_dir = root.join("alpha");
        write_manifest(
            &alpha_dir,
            serde_json::json!({
                "name": "alpha",
                "description": "Alpha module",
                "version": "1.2.3",
                "capabilities": "chat,commands",
                "kind": "module",
                "launch_command": "sh",
                "command_flags": ["-c", "true"],
                "binary": { os: { arch: bin_rel } }
            }),
        );
        fs::create_dir_all(alpha_dir.join("bin")).unwrap();
        fs::write(alpha_dir.join(bin_rel), b"fake-binary-bytes").unwrap();

        // Nested launchable module.
        write_manifest(
            &root.join("nested").join("beta"),
            serde_json::json!({ "name": "beta", "version": "0.1.0" }),
        );
        // Foreign kind (engine) skipped.
        write_manifest(
            &root.join("engine-ish"),
            serde_json::json!({ "name": "engine", "kind": "engine" }),
        );
        // Malformed JSON skipped leniently.
        let bad_dir = root.join("broken");
        fs::create_dir_all(&bad_dir).unwrap();
        fs::write(bad_dir.join("cockatiel_module_info.json"), "{ not json").unwrap();
        // Duplicate name skipped.
        write_manifest(
            &root.join("alpha-dup"),
            serde_json::json!({ "name": "alpha", "version": "9" }),
        );

        let inv = build_inventory(std::slice::from_ref(&root));
        let names: Vec<&str> = inv.modules.iter().map(|m| m.module_name.as_str()).collect();
        assert_eq!(names, vec!["alpha", "beta"]);
        assert!(inv.cpu_cores >= 1);

        let alpha = inv.modules.iter().find(|m| m.module_name == "alpha").unwrap();
        assert_eq!(alpha.description, "Alpha module");
        assert_eq!(alpha.version, "1.2.3");
        assert_eq!(alpha.capabilities, "chat,commands");
        assert!(alpha.has_binary);
        assert!(alpha.artifact_hash.starts_with("sha256:"));
        assert_eq!(
            alpha.artifact_hash,
            format!("sha256:{}", hash_bytes(b"fake-binary-bytes"))
        );
        let _ = &alpha.manifest_json;
        assert!(alpha.manifest_json.contains("\"name\""));
        // Hash changes with binary content, not manifest.
        fs::write(alpha_dir.join(bin_rel), b"different").unwrap();
        let inv2 = build_inventory(std::slice::from_ref(&root));
        let alpha2 = inv2.modules.iter().find(|m| m.module_name == "alpha").unwrap();
        assert_ne!(alpha.artifact_hash, alpha2.artifact_hash);

        let beta = inv2.modules.iter().find(|m| m.module_name == "beta").unwrap();
        assert!(!beta.has_binary);
        assert_eq!(
            beta.artifact_hash,
            format!("sha256:{}", hash_bytes(beta.manifest_json.as_bytes()))
        );

        let resolved = resolve_module(std::slice::from_ref(&root), "beta");
        assert_eq!(resolved.unwrap().name, "beta");
        assert!(resolve_module(std::slice::from_ref(&root), "nope").is_none());

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn binary_route_shapes_and_safe_relative() {
        let nested: Manifest = serde_json::from_value(serde_json::json!({
            "name": "m",
            "binary": { "macos": { "aarch64": "target/release/m" } }
        }))
        .unwrap();
        assert_eq!(nested.binary_route("macos", "aarch64").as_deref(), Some("target/release/m"));
        assert_eq!(nested.binary_route("linux", "x86_64"), None);

        let flat: Manifest = serde_json::from_value(serde_json::json!({
            "name": "m",
            "binary": { "linux": "run.sh" }
        }))
        .unwrap();
        assert_eq!(flat.binary_route("linux", "arm").as_deref(), Some("run.sh"));

        let dir = Path::new("/tmp/mod");
        assert_eq!(safe_module_relative(dir, "bin/x"), Some(PathBuf::from("/tmp/mod/bin/x")));
        assert_eq!(safe_module_relative(dir, "../escape"), None);
        assert_eq!(safe_module_relative(dir, "/abs/path"), None);
    }
}
