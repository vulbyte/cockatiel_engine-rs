//! Node daemon configuration: env overrides an optional `--config <path>` JSON
//! file, which overrides built-in defaults. Secrets are never rendered by Debug.

use std::collections::HashMap;
use std::fmt;
use std::fs;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use serde_json::Value;
use uuid::Uuid;

pub const DEFAULT_ENGINE_IP: &str = "127.0.0.1";
pub const DEFAULT_ENGINE_PORT: u16 = 9735;
pub const DEFAULT_HEARTBEAT_SECS: u32 = 5;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TransportMode {
    Wss,
    Iroh,
}

#[derive(Clone)]
pub struct Config {
    pub engine_ip: String,
    pub engine_port: u16,
    pub tls_cert: Option<PathBuf>,
    pub node_token: Option<String>,
    pub node_name: String,
    pub data_dir: PathBuf,
    pub node_id_override: Option<String>,
    pub module_paths: Vec<PathBuf>,
    pub engine_epoch_file: PathBuf,
    pub transport: TransportMode,
    pub iroh_engine_ticket: Option<String>,
    pub iroh_engine_id: Option<String>,
    pub iroh_engine_addrs: Vec<std::net::SocketAddr>,
    pub iroh_relay_url: Option<String>,
    pub iroh_relay_ca: Option<PathBuf>,
    pub iroh_node_key: PathBuf,
    pub listen: Option<SocketAddr>,
    pub pinned_engine_fingerprint: Option<String>,
}

impl fmt::Debug for Config {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Config")
            .field("engine_ip", &self.engine_ip)
            .field("engine_port", &self.engine_port)
            .field("tls_cert", &self.tls_cert)
            .field("node_token", &"<redacted>")
            .field("node_name", &self.node_name)
            .field("data_dir", &self.data_dir)
            .field("node_id_override", &self.node_id_override)
            .field("module_paths", &self.module_paths)
            .field("engine_epoch_file", &self.engine_epoch_file)
            .field("transport", &self.transport)
            .field("iroh_engine_ticket", &self.iroh_engine_ticket)
            .field("iroh_engine_id", &self.iroh_engine_id)
            .field("iroh_engine_addrs", &self.iroh_engine_addrs)
            .field("iroh_relay_url", &self.iroh_relay_url)
            .field("iroh_relay_ca", &self.iroh_relay_ca)
            .field("iroh_node_key", &self.iroh_node_key)
            .field("listen", &self.listen)
            .field("pinned_engine_fingerprint", &self.pinned_engine_fingerprint)
            .finish()
    }
}

impl Config {
    /// Whether the node should dial the engine (existing outbound mode).
    pub fn outbound_enabled(&self) -> bool {
        self.tls_cert.is_some() && self.node_token.is_some()
    }

    /// Load from `--config <path>` (or `--config=<path>`), `--listen <addr|port>`
    /// and the process env.
    pub fn load_from_args(
        args: impl IntoIterator<Item = String>,
    ) -> Result<Config, String> {
        let mut config_path: Option<PathBuf> = None;
        let mut cli_listen: Option<String> = None;
        let mut iter = args.into_iter().peekable();
        while let Some(arg) = iter.next() {
            if arg == "--help" || arg == "-h" {
                return Err(usage());
            }
            if arg == "--config" || arg == "-c" {
                let Some(path) = iter.next() else {
                    return Err(format!("missing value for {arg}\n{}", usage()));
                };
                config_path = Some(PathBuf::from(path));
            } else if let Some(path) = arg.strip_prefix("--config=") {
                config_path = Some(PathBuf::from(path));
            } else if arg == "--listen" {
                let Some(value) = iter.next() else {
                    return Err(format!("missing value for {arg}\n{}", usage()));
                };
                cli_listen = Some(value);
            } else if let Some(value) = arg.strip_prefix("--listen=") {
                cli_listen = Some(value.to_string());
            } else {
                return Err(format!("unknown argument '{arg}'\n{}", usage()));
            }
        }
        let env: HashMap<String, String> = std::env::vars().collect();
        Config::resolve_with_cli(config_path.as_deref(), &env, cli_listen.as_deref())
    }

    /// Resolve config from an optional JSON file plus an explicit env map.
    /// Env wins over the file; the file wins over defaults.
    pub fn resolve(
        config_path: Option<&Path>,
        env: &HashMap<String, String>,
    ) -> Result<Config, String> {
        Config::resolve_with_cli(config_path, env, None)
    }

    pub fn resolve_with_cli(
        config_path: Option<&Path>,
        env: &HashMap<String, String>,
        cli_listen: Option<&str>,
    ) -> Result<Config, String> {
        let file: Value = match config_path {
            Some(path) => {
                let raw = fs::read_to_string(path)
                    .map_err(|e| format!("read config {}: {}", path.display(), e))?;
                serde_json::from_str(&raw)
                    .map_err(|e| format!("parse config {}: {}", path.display(), e))?
            }
            None => Value::Object(Default::default()),
        };

        let engine_ip = env_string(env, "COCKATIEL_ENGINE_IP")
            .or_else(|| json_string(&file, &["engine_ip", "engineIp", "COCKATIEL_ENGINE_IP"]))
            .unwrap_or_else(|| DEFAULT_ENGINE_IP.to_string());

        let engine_port = match env_string(env, "COCKATIEL_ENGINE_PORT") {
            Some(v) => parse_port(&v, "COCKATIEL_ENGINE_PORT")?,
            None => match json_port(&file, &["engine_port", "enginePort", "COCKATIEL_ENGINE_PORT"])? {
                Some(p) => p,
                None => DEFAULT_ENGINE_PORT,
            },
        };

        let tls_cert = env_string(env, "COCKATIEL_TLS_CERT")
            .or_else(|| json_string(&file, &["tls_cert", "tlsCert", "COCKATIEL_TLS_CERT"]))
            .map(|s| expand_tilde(s.trim()));

        let node_token = env_nonempty_raw(env, "COCKATIEL_NODE_TOKEN")
            .or_else(|| json_string(&file, &["node_token", "nodeToken", "COCKATIEL_NODE_TOKEN"]));

        let node_name = env_string(env, "COCKATIEL_NODE_NAME")
            .or_else(|| json_string(&file, &["node_name", "nodeName", "COCKATIEL_NODE_NAME"]))
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(default_node_name);

        let data_dir = env_string(env, "COCKATIEL_NODE_DATA_DIR")
            .or_else(|| {
                json_string(
                    &file,
                    &[
                        "node_data_dir",
                        "data_dir",
                        "dataDir",
                        "COCKATIEL_NODE_DATA_DIR",
                    ],
                )
            })
            .map(|s| expand_tilde(s.trim()))
            .unwrap_or_else(|| default_data_dir().join(".cockatiel-node"));

        let listen_from_cli = cli_listen
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(|v| parse_listen_value(v, "--listen"))
            .transpose()?;
        let listen_from_env = match env_string(env, "COCKATIEL_NODE_LISTEN") {
            Some(v) => Some(parse_listen_value(&v, "COCKATIEL_NODE_LISTEN")?),
            None => json_listen(
                &file,
                &["listen", "node_listen", "nodeListen", "COCKATIEL_NODE_LISTEN"],
            )?,
        };
        let listen = listen_from_cli
            .or(listen_from_env)
            .or_else(|| read_persisted_listen(&data_dir));

        let pinned_engine_fingerprint = env_string(env, "COCKATIEL_PINNED_ENGINE_FINGERPRINT")
            .or_else(|| {
                json_string(
                    &file,
                    &[
                        "pinned_engine_fingerprint",
                        "pinnedEngineFingerprint",
                        "COCKATIEL_PINNED_ENGINE_FINGERPRINT",
                    ],
                )
            })
            .map(|s| normalize_fingerprint(&s))
            .filter(|s| !s.is_empty());

        if listen.is_none() {
            if tls_cert.is_none() {
                return Err(
                    "COCKATIEL_TLS_CERT is required (pinned engine cert PEM) unless listen mode is configured"
                        .to_string(),
                );
            }
            if node_token.is_none() {
                return Err(
                    "COCKATIEL_NODE_TOKEN is required unless listen mode is configured".to_string(),
                );
            }
        } else if tls_cert.is_some() != node_token.is_some() {
            return Err(
                "listen mode: set both COCKATIEL_TLS_CERT and COCKATIEL_NODE_TOKEN to enable outbound dialing, or neither"
                    .to_string(),
            );
        }

        let node_id_override = env_string(env, "COCKATIEL_NODE_ID")
            .or_else(|| json_string(&file, &["node_id", "nodeId", "COCKATIEL_NODE_ID"]))
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());

        let module_paths = match env_string(env, "COCKATIEL_MODULE_PATHS") {
            Some(s) => parse_module_paths(&s),
            None => match json_module_paths(&file, &["module_paths", "modulePaths", "COCKATIEL_MODULE_PATHS"])? {
                Some(paths) => paths,
                None => default_module_paths(),
            },
        };

        let engine_epoch_file = env_string(env, "COCKATIEL_NODE_ENGINE_EPOCH_FILE")
            .or_else(|| {
                json_string(
                    &file,
                    &[
                        "node_engine_epoch_file",
                        "engine_epoch_file",
                        "engineEpochFile",
                        "COCKATIEL_NODE_ENGINE_EPOCH_FILE",
                    ],
                )
            })
            .map(|s| expand_tilde(s.trim()))
            .unwrap_or_else(|| data_dir.join("engine_epoch"));

        let iroh_env = env
            .get("COCKATIEL_IROH")
            .map(|v| !v.trim().is_empty() && !matches!(v.trim().to_ascii_lowercase().as_str(), "0" | "false" | "no" | "off"))
            .unwrap_or(false);
        let transport_raw = env_string(env, "COCKATIEL_TRANSPORT")
            .or_else(|| {
                json_string(
                    &file,
                    &["transport", "node_transport", "nodeTransport", "COCKATIEL_TRANSPORT"],
                )
            });
        let transport = match transport_raw.as_deref().map(|s| s.to_ascii_lowercase()) {
            Some(s) if s == "iroh" => TransportMode::Iroh,
            Some(s) if s == "wss" || s == "websocket" || s == "direct" || s == "tls" => {
                TransportMode::Wss
            }
            Some(other) => {
                return Err(format!(
                    "invalid transport '{other}' (expected 'wss' or 'iroh')"
                ));
            }
            None if iroh_env => TransportMode::Iroh,
            None => TransportMode::Wss,
        };

        let iroh_engine_ticket = env_string(env, "COCKATIEL_IROH_ENGINE_TICKET")
            .or_else(|| env_string(env, "COCKATIEL_IROH_ENGINE_ID_FILE"))
            .or_else(|| {
                json_string(
                    &file,
                    &[
                        "iroh_engine_ticket",
                        "irohEngineTicket",
                        "COCKATIEL_IROH_ENGINE_TICKET",
                    ],
                )
            });
        let iroh_engine_id = env_string(env, "COCKATIEL_IROH_ENGINE_ID").or_else(|| {
            json_string(
                &file,
                &["iroh_engine_id", "irohEngineId", "COCKATIEL_IROH_ENGINE_ID"],
            )
        });
        let iroh_engine_addrs = match env_string(env, "COCKATIEL_IROH_ENGINE_ADDRS") {
            Some(s) => parse_socket_list(&s)?,
            None => match json_socket_list(
                &file,
                &[
                    "iroh_engine_addrs",
                    "irohEngineAddrs",
                    "COCKATIEL_IROH_ENGINE_ADDRS",
                ],
            )? {
                Some(list) => list,
                None => Vec::new(),
            },
        };
        let iroh_relay_url = env_string(env, "COCKATIEL_IROH_RELAY_URL").or_else(|| {
            json_string(
                &file,
                &["iroh_relay_url", "irohRelayUrl", "COCKATIEL_IROH_RELAY_URL"],
            )
        });
        let iroh_relay_ca = env_string(env, "COCKATIEL_IROH_RELAY_CA")
            .or_else(|| {
                json_string(
                    &file,
                    &["iroh_relay_ca", "irohRelayCa", "COCKATIEL_IROH_RELAY_CA"],
                )
            })
            .map(|s| expand_tilde(s.trim()));
        let iroh_node_key = env_string(env, "COCKATIEL_IROH_NODE_KEY")
            .or_else(|| {
                json_string(
                    &file,
                    &["iroh_node_key", "irohNodeKey", "COCKATIEL_IROH_NODE_KEY"],
                )
            })
            .map(|s| expand_tilde(s.trim()))
            .unwrap_or_else(|| data_dir.join("iroh_node_key"));

        if transport == TransportMode::Iroh
            && iroh_engine_ticket.is_none()
            && iroh_engine_id.is_none()
        {
            return Err(
                "COCKATIEL_TRANSPORT=iroh requires COCKATIEL_IROH_ENGINE_TICKET or COCKATIEL_IROH_ENGINE_ID"
                    .to_string(),
            );
        }

        Ok(Config {
            engine_ip,
            engine_port,
            tls_cert,
            node_token,
            node_name,
            data_dir,
            node_id_override,
            module_paths,
            engine_epoch_file,
            transport,
            iroh_engine_ticket,
            iroh_engine_id,
            iroh_engine_addrs,
            iroh_relay_url,
            iroh_relay_ca,
            iroh_node_key,
            listen,
            pinned_engine_fingerprint,
        })
    }
}

fn usage() -> String {
    "usage: cockatiel-node [--config <path>] [--listen <addr|port>]\n\
     env: COCKATIEL_ENGINE_IP, COCKATIEL_ENGINE_PORT, COCKATIEL_TLS_CERT,\n\
     COCKATIEL_NODE_TOKEN, COCKATIEL_NODE_LISTEN (addr or bare port),\n\
     COCKATIEL_PINNED_ENGINE_FINGERPRINT, COCKATIEL_NODE_NAME,\n\
     COCKATIEL_NODE_DATA_DIR, COCKATIEL_NODE_ID, COCKATIEL_MODULE_PATHS,\n\
     COCKATIEL_NODE_ENGINE_EPOCH_FILE, COCKATIEL_TRANSPORT=wss|iroh,\n\
     COCKATIEL_IROH, COCKATIEL_IROH_ENGINE_TICKET, COCKATIEL_IROH_ENGINE_ID,\n\
     COCKATIEL_IROH_ENGINE_ADDRS, COCKATIEL_IROH_RELAY_URL,\n\
     COCKATIEL_IROH_RELAY_CA, COCKATIEL_IROH_NODE_KEY"
        .to_string()
}

/// Parse `COCKATIEL_NODE_LISTEN` / `--listen`: full socket address or bare port
/// (mapped to `0.0.0.0:<port>`).
pub fn parse_listen_value(raw: &str, name: &str) -> Result<SocketAddr, String> {
    let value = raw.trim();
    if let Ok(port) = value.parse::<u16>() {
        return Ok(SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), port));
    }
    value
        .parse::<SocketAddr>()
        .map_err(|e| format!("invalid {name} '{raw}': {e} (expected ADDR:PORT or bare PORT)"))
}

fn json_listen(value: &Value, keys: &[&str]) -> Result<Option<SocketAddr>, String> {
    match json_get(value, keys) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(s)) => parse_listen_value(s, "listen").map(Some),
        Some(Value::Number(n)) => {
            let port = n
                .as_u64()
                .and_then(|p| u16::try_from(p).ok())
                .ok_or_else(|| format!("invalid listen port {n}"))?;
            Ok(Some(SocketAddr::new(
                IpAddr::V4(Ipv4Addr::UNSPECIFIED),
                port,
            )))
        }
        Some(_) => Err("listen must be a string or port number".to_string()),
    }
}

fn read_persisted_listen(data_dir: &Path) -> Option<SocketAddr> {
    let path = data_dir.join("listen_addr");
    let raw = fs::read_to_string(path).ok()?;
    let value = raw.trim();
    if value.is_empty() {
        return None;
    }
    parse_listen_value(value, "listen_addr").ok()
}

fn normalize_fingerprint(raw: &str) -> String {
    let s = raw.trim().to_ascii_lowercase();
    s.strip_prefix("sha256:").unwrap_or(&s).to_string()
}

/// Normalize a SHA-256 fingerprint to lowercase hex without prefix.
pub fn normalize_fingerprint_hex(raw: &str) -> String {
    normalize_fingerprint(raw)
}

fn parse_port(v: &str, name: &str) -> Result<u16, String> {
    v.trim()
        .parse::<u16>()
        .map_err(|e| format!("invalid {name} '{}': {}", v, e))
}

fn parse_socket_list(raw: &str) -> Result<Vec<std::net::SocketAddr>, String> {
    raw.split(|c: char| c == ',' || c.is_whitespace())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|s| {
            s.parse::<std::net::SocketAddr>()
                .map_err(|e| format!("invalid socket address '{s}': {e}"))
        })
        .collect()
}

fn json_socket_list(
    value: &Value,
    keys: &[&str],
) -> Result<Option<Vec<std::net::SocketAddr>>, String> {
    match json_get(value, keys) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(s)) => Ok(Some(parse_socket_list(s)?)),
        Some(Value::Array(items)) => {
            let mut out = Vec::new();
            for item in items {
                let s = item
                    .as_str()
                    .ok_or_else(|| "iroh_engine_addrs entries must be strings".to_string())?;
                out.extend(parse_socket_list(s)?);
            }
            Ok(Some(out))
        }
        Some(_) => Err("iroh_engine_addrs must be a string or array of strings".to_string()),
    }
}

fn env_string(env: &HashMap<String, String>, key: &str) -> Option<String> {
    env.get(key)
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
}

fn env_nonempty_raw(env: &HashMap<String, String>, key: &str) -> Option<String> {
    env.get(key)
        .filter(|s| !s.trim().is_empty())
        .cloned()
}

fn json_get<'a>(value: &'a Value, keys: &[&str]) -> Option<&'a Value> {
    let obj = value.as_object()?;
    keys.iter().find_map(|k| obj.get(*k))
}

fn json_string(value: &Value, keys: &[&str]) -> Option<String> {
    match json_get(value, keys)? {
        Value::String(s) if !s.trim().is_empty() => Some(s.clone()),
        _ => None,
    }
}

fn json_port(value: &Value, keys: &[&str]) -> Result<Option<u16>, String> {
    match json_get(value, keys) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::Number(n)) => n
            .as_u64()
            .and_then(|p| u16::try_from(p).ok())
            .map(Some)
            .ok_or_else(|| format!("invalid engine_port {}", n)),
        Some(Value::String(s)) => parse_port(s, "engine_port").map(Some),
        Some(_) => Err("invalid engine_port type".to_string()),
    }
}

fn json_module_paths(value: &Value, keys: &[&str]) -> Result<Option<Vec<PathBuf>>, String> {
    match json_get(value, keys) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(s)) => Ok(Some(parse_module_paths(s))),
        Some(Value::Array(items)) => {
            let mut paths = Vec::new();
            for item in items {
                let s = item
                    .as_str()
                    .ok_or_else(|| "module_paths entries must be strings".to_string())?;
                paths.extend(parse_module_paths(s));
            }
            Ok(Some(paths))
        }
        Some(_) => Err("module_paths must be a string or array of strings".to_string()),
    }
}

/// Colon- or comma-separated directory list. Empty entries are ignored.
pub fn parse_module_paths(raw: &str) -> Vec<PathBuf> {
    raw.split([':', ','])
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(PathBuf::from)
        .collect()
}

fn default_module_paths() -> Vec<PathBuf> {
    let mut paths = vec![PathBuf::from("./modules")];
    if Path::new("../modules").exists() {
        paths.push(PathBuf::from("../modules"));
    }
    paths
}

fn home_dir() -> Option<PathBuf> {
    std::env::var_os("HOME")
        .or_else(|| std::env::var_os("USERPROFILE"))
        .filter(|s| !s.is_empty())
        .map(PathBuf::from)
}

fn default_data_dir() -> PathBuf {
    home_dir().unwrap_or_else(|| PathBuf::from("."))
}

fn expand_tilde(raw: &str) -> PathBuf {
    if raw == "~" {
        return default_data_dir();
    }
    if let Some(rest) = raw.strip_prefix("~/") {
        return default_data_dir().join(rest);
    }
    PathBuf::from(raw)
}

fn default_node_name() -> String {
    for key in ["HOSTNAME", "COMPUTERNAME"] {
        if let Ok(v) = std::env::var(key) {
            let v = v.trim().to_string();
            if !v.is_empty() {
                return v;
            }
        }
    }
    if let Ok(raw) = fs::read_to_string("/etc/hostname") {
        let v = raw.trim().to_string();
        if !v.is_empty() {
            return v;
        }
    }
    "node".to_string()
}

pub fn now_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0)
}

/// Write `bytes` to `path` via a sibling temp file + rename, owner-only (0600).
pub fn atomic_write(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    let parent = path.parent().filter(|p| !p.as_os_str().is_empty());
    if let Some(parent) = parent {
        fs::create_dir_all(parent)?;
    }
    let file_name = path
        .file_name()
        .ok_or_else(|| std::io::Error::new(std::io::ErrorKind::InvalidInput, "path has no file name"))?
        .to_string_lossy();
    let tmp_name = format!(".{}.tmp-{}", file_name, Uuid::now_v7());
    let tmp_path = match parent {
        Some(parent) => parent.join(&tmp_name),
        None => PathBuf::from(&tmp_name),
    };
    fs::write(&tmp_path, bytes)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&tmp_path, fs::Permissions::from_mode(0o600))?;
    }
    if let Err(e) = fs::rename(&tmp_path, path) {
        let _ = fs::remove_file(&tmp_path);
        return Err(e);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn env(pairs: &[(&str, &str)]) -> HashMap<String, String> {
        pairs
            .iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect()
    }

    #[test]
    fn parses_colon_and_comma_module_paths() {
        assert_eq!(parse_module_paths("./a:/b,c"), vec![
            PathBuf::from("./a"),
            PathBuf::from("/b"),
            PathBuf::from("c")
        ]);
        assert!(parse_module_paths(" , : ").is_empty());
    }

    #[test]
    fn env_overrides_config_file() {
        let dir = std::env::temp_dir().join(format!("cockatiel-node-cfg-{}", Uuid::now_v7()));
        fs::create_dir_all(&dir).unwrap();
        let cfg_path = dir.join("node.json");
        fs::write(
            &cfg_path,
            serde_json::json!({
                "engine_ip": "10.0.0.2",
                "engine_port": 1234,
                "tls_cert": "/from/file/cert.pem",
                "node_token": "file-token",
                "node_name": "file-name",
                "node_data_dir": "/from/file/data",
                "module_paths": ["/from/file/mods"],
                "node_engine_epoch_file": "/from/file/epoch"
            })
            .to_string(),
        )
        .unwrap();

        let env = env(&[
            ("COCKATIEL_ENGINE_IP", "127.0.0.9"),
            ("COCKATIEL_ENGINE_PORT", "9999"),
            ("COCKATIEL_NODE_TOKEN", "env-token"),
            ("COCKATIEL_MODULE_PATHS", "/env/a,/env/b"),
        ]);
        let cfg = Config::resolve(Some(&cfg_path), &env).unwrap();
        assert_eq!(cfg.engine_ip, "127.0.0.9");
        assert_eq!(cfg.engine_port, 9999);
        assert_eq!(cfg.tls_cert, Some(PathBuf::from("/from/file/cert.pem")));
        assert_eq!(cfg.node_token.as_deref(), Some("env-token"));
        assert_eq!(cfg.node_name, "file-name");
        assert_eq!(cfg.data_dir, PathBuf::from("/from/file/data"));
        assert_eq!(cfg.module_paths, vec![PathBuf::from("/env/a"), PathBuf::from("/env/b")]);
        assert_eq!(cfg.engine_epoch_file, PathBuf::from("/from/file/epoch"));

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn defaults_and_derived_epoch_file() {
        let env = env(&[
            ("COCKATIEL_TLS_CERT", "/tmp/cert.pem"),
            ("COCKATIEL_NODE_TOKEN", "SECRET_VALUE_123"),
            ("COCKATIEL_NODE_DATA_DIR", "/tmp/node-data"),
            ("COCKATIEL_MODULE_PATHS", "./m"),
        ]);
        let cfg = Config::resolve(None, &env).unwrap();
        assert_eq!(cfg.engine_ip, DEFAULT_ENGINE_IP);
        assert_eq!(cfg.engine_port, DEFAULT_ENGINE_PORT);
        assert_eq!(cfg.engine_epoch_file, PathBuf::from("/tmp/node-data/engine_epoch"));
        assert!(!format!("{:?}", cfg).contains("SECRET_VALUE_123"));
    }

    #[test]
    fn missing_required_fields_error() {
        let cfg = Config::resolve(None, &env(&[]));
        assert!(cfg.is_err());
        let cfg = Config::resolve(
            None,
            &env(&[("COCKATIEL_TLS_CERT", "/tmp/cert.pem")]),
        );
        assert!(cfg.is_err());
    }

    #[test]
    fn iroh_transport_env_is_opt_in_and_parsed() {
        let base = env(&[
            ("COCKATIEL_TLS_CERT", "/tmp/cert.pem"),
            ("COCKATIEL_NODE_TOKEN", "tok"),
            ("COCKATIEL_NODE_DATA_DIR", "/tmp/node-data"),
        ]);
        let cfg = Config::resolve(None, &base).unwrap();
        assert_eq!(cfg.transport, TransportMode::Wss);
        assert_eq!(
            cfg.iroh_node_key,
            PathBuf::from("/tmp/node-data/iroh_node_key")
        );

        let bad = env(&[
            ("COCKATIEL_TLS_CERT", "/tmp/cert.pem"),
            ("COCKATIEL_NODE_TOKEN", "tok"),
            ("COCKATIEL_TRANSPORT", "iroh"),
        ]);
        assert!(Config::resolve(None, &bad).is_err());

        let iroh = env(&[
            ("COCKATIEL_TLS_CERT", "/tmp/cert.pem"),
            ("COCKATIEL_NODE_TOKEN", "tok"),
            ("COCKATIEL_TRANSPORT", "iroh"),
            ("COCKATIEL_IROH_ENGINE_ID", "ae58ff8833241ac82d6ff7611046ed67b5072d142c588d0063e942d9a75502b6"),
            ("COCKATIEL_IROH_ENGINE_ADDRS", "127.0.0.1:5555, 127.0.0.1:5556"),
            ("COCKATIEL_IROH_RELAY_URL", "https://relay.local:3340/"),
            ("COCKATIEL_IROH_RELAY_CA", "/tmp/relay-ca.pem"),
            ("COCKATIEL_IROH_NODE_KEY", "/tmp/node-iroh.key"),
        ]);
        let cfg = Config::resolve(None, &iroh).unwrap();
        assert_eq!(cfg.transport, TransportMode::Iroh);
        assert_eq!(
            cfg.iroh_engine_id.as_deref(),
            Some("ae58ff8833241ac82d6ff7611046ed67b5072d142c588d0063e942d9a75502b6")
        );
        assert_eq!(cfg.iroh_engine_addrs.len(), 2);
        assert_eq!(cfg.iroh_relay_url.as_deref(), Some("https://relay.local:3340/"));
        assert_eq!(cfg.iroh_relay_ca, Some(PathBuf::from("/tmp/relay-ca.pem")));
        assert_eq!(cfg.iroh_node_key, PathBuf::from("/tmp/node-iroh.key"));

        let flag = env(&[
            ("COCKATIEL_TLS_CERT", "/tmp/cert.pem"),
            ("COCKATIEL_NODE_TOKEN", "tok"),
            ("COCKATIEL_IROH", "1"),
            ("COCKATIEL_IROH_ENGINE_TICKET", "/tmp/engine.ticket"),
        ]);
        let cfg = Config::resolve(None, &flag).unwrap();
        assert_eq!(cfg.transport, TransportMode::Iroh);
        assert_eq!(
            cfg.iroh_engine_ticket.as_deref(),
            Some("/tmp/engine.ticket")
        );
    }

    #[test]
    fn listen_mode_does_not_require_tls_or_token() {
        let base = env(&[
            ("COCKATIEL_NODE_LISTEN", "12345"),
            ("COCKATIEL_NODE_DATA_DIR", "/tmp/node-listen-data"),
        ]);
        let cfg = Config::resolve(None, &base).unwrap();
        assert_eq!(
            cfg.listen,
            Some("0.0.0.0:12345".parse::<SocketAddr>().unwrap())
        );
        assert!(cfg.tls_cert.is_none());
        assert!(cfg.node_token.is_none());
        assert!(!cfg.outbound_enabled());
        assert!(!format!("{:?}", cfg).contains("SECRET"));

        let addr = Config::resolve(
            None,
            &env(&[("COCKATIEL_NODE_LISTEN", "0.0.0.0:12000")]),
        )
        .unwrap();
        assert_eq!(
            addr.listen,
            Some("0.0.0.0:12000".parse::<SocketAddr>().unwrap())
        );

        let v6 = Config::resolve(
            None,
            &env(&[("COCKATIEL_NODE_LISTEN", "[::]:12001")]),
        )
        .unwrap();
        assert_eq!(v6.listen, Some("[::]:12001".parse::<SocketAddr>().unwrap()));

        let cli = Config::resolve_with_cli(
            None,
            &env(&[]),
            Some("23456"),
        )
        .unwrap();
        assert_eq!(cli.listen, Some("0.0.0.0:23456".parse::<SocketAddr>().unwrap()));

        let bad = Config::resolve(
            None,
            &env(&[("COCKATIEL_NODE_LISTEN", "not-an-addr")]),
        );
        assert!(bad.is_err());

        let mixed = Config::resolve(
            None,
            &env(&[
                ("COCKATIEL_NODE_LISTEN", "9000"),
                ("COCKATIEL_TLS_CERT", "/tmp/cert.pem"),
            ]),
        );
        assert!(mixed.is_err());
    }

    #[test]
    fn persisted_listen_addr_used_when_env_cli_unset() {
        let dir = std::env::temp_dir().join(format!("cockatiel-node-listen-{}", Uuid::now_v7()));
        fs::create_dir_all(&dir).unwrap();
        fs::write(dir.join("listen_addr"), "127.0.0.1:34567\n").unwrap();
        let env = env(&[(
            "COCKATIEL_NODE_DATA_DIR",
            dir.to_str().unwrap(),
        )]);
        let cfg = Config::resolve(None, &env).unwrap();
        assert_eq!(
            cfg.listen,
            Some("127.0.0.1:34567".parse::<SocketAddr>().unwrap())
        );
        let cli = Config::resolve_with_cli(None, &env, Some("45678")).unwrap();
        assert_eq!(cli.listen, Some("0.0.0.0:45678".parse::<SocketAddr>().unwrap()));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn pinned_engine_fingerprint_is_normalized() {
        let cfg = Config::resolve(
            None,
            &env(&[
                ("COCKATIEL_NODE_LISTEN", "9000"),
                (
                    "COCKATIEL_PINNED_ENGINE_FINGERPRINT",
                    "SHA256:ABCDEF",
                ),
            ]),
        )
        .unwrap();
        assert_eq!(cfg.pinned_engine_fingerprint.as_deref(), Some("abcdef"));
    }

    #[test]
    fn atomic_write_replaces_and_sets_mode() {
        let dir = std::env::temp_dir().join(format!("cockatiel-node-aw-{}", Uuid::now_v7()));
        let path = dir.join("nested").join("file.json");
        atomic_write(&path, b"one").unwrap();
        atomic_write(&path, b"two").unwrap();
        assert_eq!(fs::read(&path).unwrap(), b"two");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(&path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }
        let _ = fs::remove_dir_all(&dir);
    }
}
