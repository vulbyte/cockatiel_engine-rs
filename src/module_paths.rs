//! Per-module writable state locations.
//!
//! A module's connection config (`config.json`) and credentials (`.env`) are
//! operator state, not install artefacts, so they live under a single data root
//! instead of inside the module's checkout:
//!
//! ```text
//! <data_root>/modules/<module-name>/config.json
//! <data_root>/modules/<module-name>/.env
//! ```
//!
//! Install/manifest directories are untouched — only connection config and
//! credentials move.
//!
//! The data root is `COCKATIEL_DATA_DIR` when set, else `$HOME/.cockatiel`
//! (`%USERPROFILE%` on Windows), else a relative `.cockatiel`. The
//! environment-resolving entry points are thin wrappers over the pure
//! `*_from` / `*_in` helpers so tests can inject a root without mutating the
//! process environment.

use std::path::{Path, PathBuf};

/// Environment variable that overrides the data root.
pub const DATA_DIR_ENV: &str = "COCKATIEL_DATA_DIR";

/// Resolve the data root from an explicit env value and home directory.
///
/// Pure so the precedence is testable without touching the process env:
/// `COCKATIEL_DATA_DIR` wins, then `<home>/.cockatiel`, then `.cockatiel`.
pub fn data_root_from(env_value: Option<&str>, home: Option<&Path>) -> PathBuf {
    if let Some(value) = env_value.map(str::trim).filter(|v| !v.is_empty()) {
        return PathBuf::from(value);
    }
    match home {
        Some(home) => home.join(".cockatiel"),
        None => PathBuf::from(".cockatiel"),
    }
}

/// The process's data root, honouring `COCKATIEL_DATA_DIR`.
pub fn data_root() -> PathBuf {
    data_root_from(
        std::env::var(DATA_DIR_ENV).ok().as_deref(),
        crate::config::home_dir().as_deref(),
    )
}

/// `<root>/modules/<name>` with an injected root (no env access).
pub fn module_data_dir_in(name: &str, root: &Path) -> PathBuf {
    root.join("modules").join(name)
}

/// `<data_root>/modules/<name>`.
pub fn module_data_dir(name: &str) -> PathBuf {
    module_data_dir_in(name, &data_root())
}

/// `<root>/modules/<name>/config.json` with an injected root.
pub fn module_config_path_in(name: &str, root: &Path) -> PathBuf {
    module_data_dir_in(name, root).join("config.json")
}

/// `<data_root>/modules/<name>/config.json`.
pub fn module_config_path(name: &str) -> PathBuf {
    module_data_dir(name).join("config.json")
}

/// `<root>/modules/<name>/.env` with an injected root.
pub fn module_env_path_in(name: &str, root: &Path) -> PathBuf {
    module_data_dir_in(name, root).join(".env")
}

/// `<data_root>/modules/<name>/.env`.
pub fn module_env_path(name: &str) -> PathBuf {
    module_data_dir(name).join(".env")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn env_override_wins_over_home() {
        let root = data_root_from(Some("/custom/data"), Some(Path::new("/home/streamer")));
        assert_eq!(root, PathBuf::from("/custom/data"));
    }

    #[test]
    fn blank_env_override_falls_back_to_home() {
        let root = data_root_from(Some("   "), Some(Path::new("/home/streamer")));
        assert_eq!(root, PathBuf::from("/home/streamer/.cockatiel"));
    }

    #[test]
    fn missing_home_falls_back_to_relative_dot_dir() {
        assert_eq!(data_root_from(None, None), PathBuf::from(".cockatiel"));
    }

    #[test]
    fn module_paths_live_under_modules() {
        let root = Path::new("/data");
        assert_eq!(
            module_data_dir_in("discord", root),
            PathBuf::from("/data/modules/discord")
        );
        assert_eq!(
            module_config_path_in("discord", root),
            PathBuf::from("/data/modules/discord/config.json")
        );
        assert_eq!(
            module_env_path_in("discord", root),
            PathBuf::from("/data/modules/discord/.env")
        );
    }
}
