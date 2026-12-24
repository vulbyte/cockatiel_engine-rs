//! Node daemon configuration: env overrides an optional `--config <path>` JSON
//! file, which overrides built-in defaults. Secrets are never rendered by Debug.

use std::collections::HashMap;
use std::fmt;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use serde_json::Value;
use uuid::Uuid;

pub const DEFAULT_ENGINE_IP: &str = "127.0.0.1";
pub const DEFAULT_ENGINE_PORT: u16 = 9735;
pub const DEFAULT_HEARTBEAT_SECS: u32 = 5;

#[derive(Clone)]
pub struct Config {
    pub engine_ip: String,
    pub engine_port: u16,
    pub tls_cert: PathBuf,
    pub node_token: String,
    pub node_name: String,
    pub data_dir: PathBuf,
    pub node_id_override: Option<String>,
    pub module_paths: Vec<PathBuf>,
    pub engine_epoch_file: PathBuf,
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
            .finish()
    }
}

impl Config {
    /// Load from `--config <path>` (or `--config=<path>`) and the process env.
    pub fn load_from_args(
        args: impl IntoIterator<Item = String>,
    ) -> Result<Config, String> {
        let mut config_path: Option<PathBuf> = None;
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
            } else {
                return Err(format!("unknown argument '{arg}'\n{}", usage()));
            }
        }
        let env: HashMap<String, String> = std::env::vars().collect();
        Config::resolve(config_path.as_deref(), &env)
    }

    /// Resolve config from an optional JSON file plus an explicit env map.
    /// Env wins over the file; the file wins over defaults.
    pub fn resolve(
        config_path: Option<&Path>,
        env: &HashMap<String, String>,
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
            .ok_or_else(|| "COCKATIEL_TLS_CERT is required (pinned engine cert PEM)".to_string())?;
        let tls_cert = expand_tilde(tls_cert.trim());

        let node_token = env_nonempty_raw(env, "COCKATIEL_NODE_TOKEN")
            .or_else(|| json_string(&file, &["node_token", "nodeToken", "COCKATIEL_NODE_TOKEN"]))
            .ok_or_else(|| "COCKATIEL_NODE_TOKEN is required".to_string())?;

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
        })
    }
}

fn usage() -> String {
    "usage: cockatiel-node [--config <path>]\n\
     env: COCKATIEL_ENGINE_IP, COCKATIEL_ENGINE_PORT, COCKATIEL_TLS_CERT,\n\
     COCKATIEL_NODE_TOKEN, COCKATIEL_NODE_NAME, COCKATIEL_NODE_DATA_DIR,\n\
     COCKATIEL_NODE_ID, COCKATIEL_MODULE_PATHS, COCKATIEL_NODE_ENGINE_EPOCH_FILE"
        .to_string()
}

fn parse_port(v: &str, name: &str) -> Result<u16, String> {
    v.trim()
        .parse::<u16>()
        .map_err(|e| format!("invalid {name} '{}': {}", v, e))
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
        assert_eq!(cfg.tls_cert, PathBuf::from("/from/file/cert.pem"));
        assert_eq!(cfg.node_token, "env-token");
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
