//! Child process launch planning, log ring, config materialization, and
//! process-group helpers.

use std::collections::BTreeMap;
use std::fs;
use std::path::{Component, Path, PathBuf};
use std::process::Stdio;
use std::sync::{Arc, Mutex};

use cockatiel_proto::proto::NodeStartParams;
use serde_json::Value;
use tokio::io::{AsyncRead, AsyncReadExt};
use tokio::process::{Child, Command};
use tokio::task::JoinHandle;

use crate::config::{Config, atomic_write};
use crate::manifest::DiscoveredModule;

pub const LOG_RING_CAP: usize = 64 * 1024;

/// Bounded byte ring keeping the last `cap` bytes of a child's output.
pub struct LogRing {
    buf: Vec<u8>,
    cap: usize,
}

impl LogRing {
    pub fn new(cap: usize) -> LogRing {
        LogRing {
            buf: Vec::new(),
            cap: cap.max(1),
        }
    }

    pub fn push(&mut self, data: &[u8]) {
        if data.len() >= self.cap {
            self.buf.clear();
            self.buf.extend_from_slice(&data[data.len() - self.cap..]);
            return;
        }
        self.buf.extend_from_slice(data);
        if self.buf.len() > self.cap {
            let excess = self.buf.len() - self.cap;
            self.buf.drain(..excess);
        }
    }

    pub fn as_bytes(&self) -> &[u8] {
        &self.buf
    }

    pub fn snapshot(&self) -> Vec<u8> {
        self.buf.clone()
    }

    pub fn len(&self) -> usize {
        self.buf.len()
    }

    pub fn is_empty(&self) -> bool {
        self.buf.is_empty()
    }
}

impl Default for LogRing {
    fn default() -> Self {
        LogRing::new(LOG_RING_CAP)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LaunchSpec {
    pub program: String,
    pub args: Vec<String>,
    pub cwd: PathBuf,
    pub env: BTreeMap<String, String>,
    pub data_dir: PathBuf,
}

/// `<data_root>/modules/<module_name>` with a single safe path component.
pub fn module_data_dir(data_root: &Path, module_name: &str) -> Result<PathBuf, String> {
    if module_name.is_empty() || module_name.trim() != module_name {
        return Err(format!("invalid module name '{module_name}'"));
    }
    if module_name.contains('\\') || module_name.contains('\0') {
        return Err(format!("invalid module name '{module_name}'"));
    }
    let path = Path::new(module_name);
    let mut comps = path.components();
    match (comps.next(), comps.next()) {
        (Some(Component::Normal(_)), None) => {}
        _ => return Err(format!("invalid module name '{module_name}'")),
    }
    Ok(data_root.join("modules").join(module_name))
}

pub fn parse_env_json(bytes: &[u8], field: &str) -> Result<BTreeMap<String, String>, String> {
    let mut map = BTreeMap::new();
    if bytes.is_empty() {
        return Ok(map);
    }
    let value: Value = serde_json::from_slice(bytes)
        .map_err(|e| format!("invalid {field} (not JSON): {e}"))?;
    let obj = value
        .as_object()
        .ok_or_else(|| format!("invalid {field}: expected a JSON object"))?;
    for (key, val) in obj {
        if key == "COCKATIEL_NODE_TOKEN" {
            continue;
        }
        let s = match val {
            Value::String(s) => s.clone(),
            Value::Number(n) => n.to_string(),
            Value::Bool(b) => b.to_string(),
            Value::Null => String::new(),
            _ => return Err(format!("invalid {field}: value for '{key}' must be scalar")),
        };
        map.insert(key.clone(), s);
    }
    Ok(map)
}

pub fn validate_config_json(bytes: &[u8]) -> Result<(), String> {
    if bytes.is_empty() {
        return Ok(());
    }
    serde_json::from_slice::<Value>(bytes)
        .map(|_| ())
        .map_err(|e| format!("invalid config_json: {e}"))
}

/// The engine address a module should dial. The engine sends the module-facing
/// address inside `config_json` (`ip`/`port`); the node's own `engine_ip`/
/// `engine_port` point at the node-link listener, which speaks NodeEnvelope
/// rather than the module protocol (and is usually a different port). Fall
/// back to the node's engine address when `config_json` omits them.
fn module_connection_target(config: &Config, config_json: &[u8]) -> (String, u16) {
    let parsed: Option<Value> = if config_json.is_empty() {
        None
    } else {
        serde_json::from_slice(config_json).ok()
    };
    let ip = parsed
        .as_ref()
        .and_then(|v| v.get("ip"))
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .unwrap_or_else(|| config.engine_ip.clone());
    let port = parsed
        .as_ref()
        .and_then(|v| v.get("port"))
        .and_then(|v| {
            v.as_u64()
                .and_then(|n| u16::try_from(n).ok())
                .or_else(|| v.as_str().and_then(|s| s.trim().parse::<u16>().ok()))
        })
        .unwrap_or(config.engine_port);
    (ip, port)
}

/// Plan a launch: prebuilt manifest binary route (cwd module data dir) wins,
/// else `launch_command` + `command_flags` (cwd module dir). Connection args
/// and placement env are appended/injected last; the node auth token is never
/// passed to a module.
pub fn build_launch_spec(
    config: &Config,
    node_id: &str,
    node_boot_id: &str,
    module: &DiscoveredModule,
    instance_id: &str,
    module_name: &str,
    params: &NodeStartParams,
) -> Result<LaunchSpec, String> {
    let mut env = parse_env_json(&params.env_json, "env_json")?;
    env.remove("COCKATIEL_NODE_TOKEN");

    let data_dir = module_data_dir(&config.data_dir, module_name)?;
    let (module_ip, module_port) =
        module_connection_target(config, &params.config_json);
    let conn_args = [
        "--ip".to_string(),
        module_ip,
        "--port".to_string(),
        module_port.to_string(),
        "--name".to_string(),
        module_name.to_string(),
    ];

    let (program, args, cwd) = if let Some(binary) = &module.binary_path {
        (
            binary.to_string_lossy().to_string(),
            conn_args.to_vec(),
            data_dir.clone(),
        )
    } else if !module.manifest.launch_command.trim().is_empty() {
        let mut args = module.manifest.command_flags.clone();
        // Mirror the engine's supervision.append_conn_args: `cargo run --release
        // -- --ip ...` needs the `--` separator or cargo rejects the module args.
        let mut command_tokens: Vec<String> = module
            .manifest
            .launch_command
            .split_whitespace()
            .map(String::from)
            .collect();
        command_tokens.extend(module.manifest.command_flags.iter().cloned());
        if command_tokens
            .iter()
            .any(|s| s == "run" || s == "start" || s == "exec")
        {
            args.push("--".to_string());
        }
        args.extend(conn_args);
        (
            module.manifest.launch_command.clone(),
            args,
            module.dir.clone(),
        )
    } else {
        return Err(format!(
            "module '{module_name}' manifest has neither a prebuilt binary nor launch_command"
        ));
    };

    env.insert("COCKATIEL_NODE_ID".to_string(), node_id.to_string());
    env.insert(
        "COCKATIEL_PLACEMENT_INSTANCE_ID".to_string(),
        instance_id.to_string(),
    );
    env.insert(
        "COCKATIEL_NODE_BOOT_ID".to_string(),
        node_boot_id.to_string(),
    );
    env.insert(
        "COCKATIEL_MODULE_DATA_DIR".to_string(),
        data_dir.to_string_lossy().to_string(),
    );
    env.insert(
        "COCKATIEL_DATA_DIR".to_string(),
        config.data_dir.to_string_lossy().to_string(),
    );
    // The module runs on the node's host, so it needs the node-local copy of
    // the pinned engine cert (never the engine host's path). A listen-only node
    // has no configured engine cert; use the one captured from the inbound
    // engine handshake instead.
    if let Some(tls_cert) = &config.tls_cert {
        env.insert(
            "COCKATIEL_TLS_CERT".to_string(),
            tls_cert.to_string_lossy().to_string(),
        );
    } else {
        let captured = crate::tls_identity::engine_cert_path(&config.data_dir);
        if captured.is_file() {
            env.insert(
                "COCKATIEL_TLS_CERT".to_string(),
                captured.to_string_lossy().to_string(),
            );
        }
    }
    env.remove("COCKATIEL_NODE_TOKEN");

    Ok(LaunchSpec {
        program,
        args,
        cwd,
        env,
        data_dir,
    })
}

/// Validate + atomically write `config.json` in the module's data dir when
/// `config_json` is non-empty; an empty payload preserves the existing file.
pub fn materialize_config(
    data_root: &Path,
    module_name: &str,
    config_json: &[u8],
) -> Result<Option<PathBuf>, String> {
    validate_config_json(config_json)?;
    let data_dir = module_data_dir(data_root, module_name)?;
    fs::create_dir_all(&data_dir)
        .map_err(|e| format!("create module data dir {}: {e}", data_dir.display()))?;

    fs::create_dir_all(data_root)
        .map_err(|e| format!("create data root {}: {e}", data_root.display()))?;
    let root_canon = fs::canonicalize(data_root)
        .map_err(|e| format!("canonicalize data root {}: {e}", data_root.display()))?;
    let dir_canon = fs::canonicalize(&data_dir)
        .map_err(|e| format!("canonicalize module data dir {}: {e}", data_dir.display()))?;
    if !dir_canon.starts_with(&root_canon) {
        return Err(format!(
            "module data dir {} escapes data root {}",
            dir_canon.display(),
            root_canon.display()
        ));
    }

    if config_json.is_empty() {
        return Ok(None);
    }
    let path = data_dir.join("config.json");
    atomic_write(&path, config_json)
        .map_err(|e| format!("write {}: {e}", path.display()))?;
    Ok(Some(path))
}

pub fn spawn_child(spec: &LaunchSpec) -> std::io::Result<Child> {
    let mut cmd = Command::new(&spec.program);
    cmd.args(&spec.args);
    cmd.current_dir(&spec.cwd);
    cmd.env_remove("COCKATIEL_NODE_TOKEN");
    for (key, value) in &spec.env {
        if key == "COCKATIEL_NODE_TOKEN" {
            continue;
        }
        cmd.env(key, value);
    }
    cmd.stdin(Stdio::null());
    cmd.stdout(Stdio::piped());
    cmd.stderr(Stdio::piped());
    #[cfg(unix)]
    {
        cmd.process_group(0);
    }
    cmd.kill_on_drop(true);
    cmd.spawn()
}

/// Optional callback receiving each raw stdout/stderr chunk for streaming to
/// the engine as `NodeLogChunk`. Must be non-blocking (e.g. `try_send`).
pub type LogChunkSink = Arc<dyn Fn(&[u8]) + Send + Sync>;

/// Attach bounded log readers to the child's stdout/stderr. Output is mirrored
/// to the node's stderr with a prefix; the ring keeps the last 64KB. Returns
/// the reader task handles so callers (builds) can wait for EOF.
pub fn spawn_log_readers(
    child: &mut Child,
    log: Arc<Mutex<LogRing>>,
    instance_prefix: String,
    sink: Option<LogChunkSink>,
) -> Vec<JoinHandle<()>> {
    let mut handles = Vec::new();
    if let Some(stdout) = child.stdout.take() {
        handles.push(spawn_log_reader(
            stdout,
            log.clone(),
            format!("[{instance_prefix}:out]"),
            sink.clone(),
        ));
    }
    if let Some(stderr) = child.stderr.take() {
        handles.push(spawn_log_reader(
            stderr,
            log,
            format!("[{instance_prefix}:err]"),
            sink,
        ));
    }
    handles
}

fn spawn_log_reader<R: AsyncRead + Unpin + Send + 'static>(
    mut reader: R,
    log: Arc<Mutex<LogRing>>,
    prefix: String,
    sink: Option<LogChunkSink>,
) -> JoinHandle<()> {
    tokio::spawn(async move {
        let mut buf = [0u8; 4096];
        loop {
            match reader.read(&mut buf).await {
                Ok(0) => break,
                Ok(n) => {
                    let chunk = &buf[..n];
                    if let Ok(mut guard) = log.lock() {
                        guard.push(chunk);
                    }
                    let text = String::from_utf8_lossy(chunk);
                    for line in text.lines() {
                        eprintln!("{prefix} {line}");
                    }
                    if let Some(sink) = &sink {
                        sink(chunk);
                    }
                }
                Err(_) => break,
            }
        }
    })
}

#[cfg(unix)]
pub fn signal_process_group(pid: u32, signal: i32) -> bool {
    if pid == 0 {
        return false;
    }
    unsafe { libc::kill(-(pid as i32), signal) == 0 }
}

#[cfg(unix)]
pub fn send_term(pid: u32) {
    signal_process_group(pid, libc::SIGTERM);
}

#[cfg(unix)]
pub fn send_kill(pid: u32) {
    signal_process_group(pid, libc::SIGKILL);
}

#[cfg(not(unix))]
pub fn send_term(_pid: u32) {}

#[cfg(not(unix))]
pub fn send_kill(_pid: u32) {}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::manifest::Manifest;
    use uuid::Uuid;

    fn temp_dir(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("cockatiel-node-{tag}-{}", Uuid::now_v7()));
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn test_config(dir: &Path) -> Config {
        Config {
            engine_ip: "127.0.0.1".into(),
            engine_port: 9735,
            tls_cert: Some(dir.join("cert.pem")),
            node_token: Some("super-secret-node-token".into()),
            node_name: "node".into(),
            data_dir: dir.join("data"),
            node_id_override: None,
            module_paths: vec![dir.join("mods")],
            engine_epoch_file: dir.join("data").join("engine_epoch"),
            transport: crate::config::TransportMode::Wss,
            iroh_engine_ticket: None,
            iroh_engine_id: None,
            iroh_engine_addrs: Vec::new(),
            iroh_relay_url: None,
            iroh_relay_ca: None,
            iroh_node_key: dir.join("data").join("iroh_node_key"),
            listen: None,
            pinned_engine_fingerprint: None,
        }
    }

    fn module(dir: &Path, binary_path: Option<PathBuf>, manifest: Manifest) -> DiscoveredModule {
        DiscoveredModule {
            name: manifest.name.clone(),
            dir: dir.to_path_buf(),
            manifest_path: dir.join("cockatiel_module_info.json"),
            manifest_raw: "{}".into(),
            manifest,
            binary_path,
            artifact_hash: "sha256:x".into(),
            has_binary: false,
        }
    }

    #[test]
    fn log_ring_keeps_last_bytes() {
        let mut ring = LogRing::new(8);
        ring.push(b"12345");
        assert_eq!(ring.as_bytes(), b"12345");
        ring.push(b"6789");
        assert_eq!(ring.as_bytes(), b"23456789");
        ring.push(b"abcdefghij");
        assert_eq!(ring.as_bytes(), b"cdefghij");
        assert_eq!(ring.len(), 8);
    }

    #[test]
    fn launch_spec_prefers_binary_with_data_dir_cwd_and_env_injection() {
        let dir = temp_dir("spec-bin");
        let cfg = test_config(&dir);
        let mod_dir = dir.join("mods").join("foo");
        let manifest: Manifest = serde_json::from_value(serde_json::json!({
            "name": "foo",
            "launch_command": "cargo",
            "command_flags": ["run", "--release"]
        }))
        .unwrap();
        let bin_path = mod_dir.join("target/release/foo");
        let m = module(&mod_dir, Some(bin_path.clone()), manifest);
        let params = NodeStartParams {
            env_json: br#"{
                "FOO": "bar",
                "COCKATIEL_SECRET": "jwt-secret",
                "COCKATIEL_NODE_TOKEN": "leak-attempt"
            }"#
            .to_vec(),
            ..Default::default()
        };

        let spec = build_launch_spec(
            &cfg,
            "node-id-1",
            "boot-id-1",
            &m,
            "inst-1",
            "foo",
            &params,
        )
        .unwrap();
        assert_eq!(spec.program, bin_path.to_string_lossy());
        assert_eq!(
            spec.args,
            vec!["--ip", "127.0.0.1", "--port", "9735", "--name", "foo"]
        );
        assert_eq!(spec.cwd, cfg.data_dir.join("modules").join("foo"));
        assert_eq!(spec.env.get("FOO").map(String::as_str), Some("bar"));
        assert_eq!(
            spec.env.get("COCKATIEL_SECRET").map(String::as_str),
            Some("jwt-secret")
        );
        assert_eq!(
            spec.env.get("COCKATIEL_NODE_ID").map(String::as_str),
            Some("node-id-1")
        );
        assert_eq!(
            spec.env.get("COCKATIEL_PLACEMENT_INSTANCE_ID").map(String::as_str),
            Some("inst-1")
        );
        assert_eq!(
            spec.env.get("COCKATIEL_NODE_BOOT_ID").map(String::as_str),
            Some("boot-id-1")
        );
        assert_eq!(
            spec.env.get("COCKATIEL_MODULE_DATA_DIR").map(String::as_str),
            Some(cfg.data_dir.join("modules/foo").to_string_lossy().as_ref())
        );
        assert_eq!(
            spec.env.get("COCKATIEL_DATA_DIR").map(String::as_str),
            Some(cfg.data_dir.to_string_lossy().as_ref())
        );
        assert_eq!(
            spec.env.get("COCKATIEL_TLS_CERT").map(String::as_str),
            Some(cfg.tls_cert.as_ref().unwrap().to_string_lossy().as_ref())
        );
        assert!(!spec.env.contains_key("COCKATIEL_NODE_TOKEN"));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn launch_spec_falls_back_to_launch_command_with_module_dir_cwd() {
        let dir = temp_dir("spec-cmd");
        let cfg = test_config(&dir);
        let mod_dir = dir.join("mods").join("foo");
        let manifest: Manifest = serde_json::from_value(serde_json::json!({
            "name": "foo",
            "launch_command": "sh",
            "command_flags": ["-c", "echo hi"]
        }))
        .unwrap();
        let m = module(&mod_dir, None, manifest);
        let spec = build_launch_spec(
            &cfg,
            "n",
            "b",
            &m,
            "i",
            "foo",
            &NodeStartParams::default(),
        )
        .unwrap();
        assert_eq!(spec.program, "sh");
        assert_eq!(
            spec.args,
            vec!["-c", "echo hi", "--ip", "127.0.0.1", "--port", "9735", "--name", "foo"]
        );
        assert_eq!(spec.cwd, mod_dir);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn launch_spec_inserts_dash_dash_for_cargo_run_like_flags() {
        let dir = temp_dir("spec-cargo");
        let cfg = test_config(&dir);
        let mod_dir = dir.join("mods").join("foo");
        for (launch, flags) in [
            ("cargo", vec!["run", "--release"]),
            ("cargo", vec!["start"]),
            ("cargo", vec!["exec"]),
            ("cargo run --release", vec![]),
        ] {
            let manifest: Manifest = serde_json::from_value(serde_json::json!({
                "name": "foo",
                "launch_command": launch,
                "command_flags": flags
            }))
            .unwrap();
            let m = module(&mod_dir, None, manifest);
            let spec = build_launch_spec(
                &cfg,
                "n",
                "b",
                &m,
                "i",
                "foo",
                &NodeStartParams::default(),
            )
            .unwrap();
            let dash = spec.args.iter().position(|a| a == "--").expect("-- separator");
            assert_eq!(
                &spec.args[dash + 1..],
                &["--ip", "127.0.0.1", "--port", "9735", "--name", "foo"]
            );
        }
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn launch_spec_uses_engine_port_from_config_json_not_node_link_port() {
        let dir = temp_dir("spec-cfg-port");
        let cfg = test_config(&dir);
        assert_eq!(cfg.engine_port, 9735);
        let mod_dir = dir.join("mods").join("foo");
        let manifest: Manifest =
            serde_json::from_value(serde_json::json!({"name": "foo"})).unwrap();
        let m = module(&mod_dir, Some(mod_dir.join("foo-bin")), manifest);
        let params = NodeStartParams {
            config_json: br#"{"ip":"10.0.0.5","port":19734,"pin":123}"#.to_vec(),
            ..Default::default()
        };
        let spec = build_launch_spec(&cfg, "n", "b", &m, "i", "foo", &params).unwrap();
        assert_eq!(
            spec.args,
            vec!["--ip", "10.0.0.5", "--port", "19734", "--name", "foo"]
        );
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn launch_spec_rejects_bad_env_and_missing_launcher() {
        let dir = temp_dir("spec-err");
        let cfg = test_config(&dir);
        let mod_dir = dir.join("mods").join("foo");
        let manifest: Manifest = serde_json::from_value(serde_json::json!({"name": "foo"})).unwrap();
        let m = module(&mod_dir, None, manifest);
        assert!(build_launch_spec(&cfg, "n", "b", &m, "i", "foo", &NodeStartParams::default()).is_err());

        let params = NodeStartParams {
            env_json: b"not-json".to_vec(),
            ..Default::default()
        };
        let manifest2: Manifest =
            serde_json::from_value(serde_json::json!({"name": "foo", "launch_command": "sh"})).unwrap();
        let m2 = module(&mod_dir, None, manifest2);
        assert!(build_launch_spec(&cfg, "n", "b", &m2, "i", "foo", &params).is_err());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn config_materialization_is_atomic_and_confined() {
        let dir = temp_dir("materialize");
        let root = dir.join("data");
        let written = materialize_config(&root, "foo", br#"{"a":1}"#).unwrap();
        assert_eq!(written, Some(root.join("modules/foo/config.json")));
        assert_eq!(
            fs::read(root.join("modules/foo/config.json")).unwrap(),
            br#"{"a":1}"#
        );
        // Empty payload preserves the existing config.
        assert_eq!(materialize_config(&root, "foo", b"").unwrap(), None);
        assert_eq!(
            fs::read(root.join("modules/foo/config.json")).unwrap(),
            br#"{"a":1}"#
        );
        // Invalid JSON rejected before writing.
        assert!(materialize_config(&root, "foo", b"{bad").is_err());
        // Path traversal / separators rejected.
        assert!(materialize_config(&root, "../escape", b"{}").is_err());
        assert!(materialize_config(&root, "a/b", b"{}").is_err());
        assert!(materialize_config(&root, "..", b"{}").is_err());
        assert!(materialize_config(&root, "", b"{}").is_err());
        let _ = fs::remove_dir_all(&dir);
    }
}
