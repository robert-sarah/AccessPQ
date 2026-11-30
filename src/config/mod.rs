//! Configuration handling: model, loading and validation.

pub mod model;
pub mod validate;

pub use model::{
    AuditConfig, ClientConfig, Config, ControlConfig, LoggingConfig, MessagingConfig, ServerConfig,
    TlsConfig, TransferConfig,
};
pub use validate::{Finding, Severity, validate};

use std::path::{Path, PathBuf};

use crate::error::Result;

/// Default configuration file name, looked up in the current directory.
pub const DEFAULT_CONFIG_FILE: &str = "accesspq.toml";

/// Locate the configuration file to use.
///
/// Precedence: explicit `--config` path, then `$ACCESSPQ_CONFIG`, then
/// `./accesspq.toml`, then `~/.accesspq/config.toml`.
pub fn discover(explicit: Option<&Path>) -> Option<PathBuf> {
    if let Some(path) = explicit {
        return Some(path.to_path_buf());
    }
    if let Ok(value) = std::env::var("ACCESSPQ_CONFIG")
        && !value.is_empty()
    {
        return Some(PathBuf::from(value));
    }
    let local = PathBuf::from(DEFAULT_CONFIG_FILE);
    if local.exists() {
        return Some(local);
    }
    let global = crate::util::config_root().join("config.toml");
    if global.exists() {
        return Some(global);
    }
    None
}

/// Load the configuration, falling back to the defaults when no file exists.
pub fn load_or_default(explicit: Option<&Path>) -> Result<(Config, Option<PathBuf>)> {
    match discover(explicit) {
        Some(path) => {
            let config = Config::load(&path)?;
            Ok((config, Some(path)))
        }
        None => Ok((Config::default(), None)),
    }
}
