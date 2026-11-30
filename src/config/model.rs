//! Configuration file model.
//!
//! AccessPQ is configured with a single TOML file (default `accesspq.toml`).
//! Every field has a safe default, so an empty file is a valid configuration.

use std::path::PathBuf;

use serde::{Deserialize, Serialize};

use crate::constants::{
    DEFAULT_CREDIT_WINDOW, DEFAULT_IDLE_TIMEOUT_MS, DEFAULT_KEY_ROTATION_DAYS,
    DEFAULT_MAX_CONNECTIONS, DEFAULT_MSG_MAX_SIZE, DEFAULT_MTU,
};

fn default_listen() -> String {
    "0.0.0.0:4433".to_string()
}
fn default_alpn() -> String {
    crate::constants::PROTOCOL_NAME.to_string()
}
fn default_aead() -> String {
    "auto".to_string()
}
fn default_mtu() -> u16 {
    DEFAULT_MTU
}
fn default_idle_timeout() -> u64 {
    DEFAULT_IDLE_TIMEOUT_MS
}
fn default_max_conn() -> usize {
    DEFAULT_MAX_CONNECTIONS
}
fn default_msg_max_size() -> usize {
    DEFAULT_MSG_MAX_SIZE
}
fn default_credit_window() -> u64 {
    DEFAULT_CREDIT_WINDOW
}
fn default_chunk_size() -> usize {
    crate::constants::FILE_CHUNK_SIZE
}
fn default_max_file_size() -> u64 {
    crate::constants::MAX_FILE_SIZE
}
fn default_max_chunks() -> u64 {
    crate::constants::MAX_CHUNKS_PER_FILE
}
fn default_retention_days() -> u32 {
    crate::constants::DEFAULT_AUDIT_RETENTION_DAYS
}
fn default_rotation_days() -> u32 {
    DEFAULT_KEY_ROTATION_DAYS
}
fn default_log_level() -> String {
    "info".to_string()
}

/// Root configuration document.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Config {
    /// Server-side settings.
    pub server: ServerConfig,
    /// TLS settings, shared by the client and the server.
    pub tls: TlsConfig,
    /// Client-side defaults.
    pub client: ClientConfig,
    /// Control plane settings.
    pub control: ControlConfig,
    /// Logging settings.
    pub logging: LoggingConfig,
    /// Audit trail settings.
    pub audit: AuditConfig,
    /// Messaging (APQ-MP) settings.
    pub messaging: MessagingConfig,
    /// File transfer (APQ-FT) settings.
    pub transfer: TransferConfig,
}

/// `[server]` section.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ServerConfig {
    /// Address the QUIC endpoint binds to.
    pub listen: String,
    /// Optional TCP+TLS fallback listener.
    pub tcp_fallback: Option<String>,
    /// Maximum number of concurrently accepted connections.
    pub max_connections: usize,
    /// QUIC idle timeout, in milliseconds.
    pub idle_timeout_ms: u64,
    /// QUIC path MTU.
    pub mtu: u16,
    /// Require kernel GSO/GRO support.
    pub gso_gro: bool,
    /// Directory where received files are written.
    pub file_dir: PathBuf,
    /// Maximum accepted file size, in bytes.
    pub max_file_size: u64,
    /// Maximum number of chunks per file.
    pub max_chunks: u64,
    /// Directory holding resumable transfers.
    pub resume_dir: PathBuf,
    /// Enable zstd compression of file chunks.
    pub compress: bool,
    /// Advertise the relay as an end-to-end encryption relay.
    pub e2ee_relay: bool,
}

/// `[tls]` section.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct TlsConfig {
    /// Server certificate chain, PEM encoded.
    pub cert: Option<PathBuf>,
    /// Server private key, PEM encoded.
    pub key: Option<PathBuf>,
    /// ALPN token.
    pub alpn: String,
    /// Require a client certificate (mutual TLS).
    pub mtls: bool,
    /// Certificate authority used to validate the peer.
    pub ca: Option<PathBuf>,
    /// Require the post-quantum hybrid key exchange group.
    pub require_pq: bool,
    /// Application layer AEAD: `auto`, `aes-gcm` or `chacha20`.
    pub aead: String,
    /// Enable 0-RTT early data on the server.
    pub enable_0rtt: bool,
    /// Restrict 0-RTT to idempotent operations only.
    pub zero_rtt_idempotent_only: bool,
    /// Enable Encrypted Client Hello (experimental).
    pub ech: bool,
    /// Certificate pinning: expected SHA-256 fingerprint of the peer leaf.
    pub pin: Option<String>,
}

/// `[client]` section.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ClientConfig {
    /// Default server address.
    pub default_server: Option<String>,
    /// Server name used for SNI and certificate validation.
    pub sni: Option<String>,
    /// Trust anchor used by default.
    pub ca: Option<PathBuf>,
    /// Skip certificate validation. Test use only.
    pub insecure: bool,
    /// Connection timeout, in milliseconds.
    pub timeout_ms: u64,
}

/// `[control]` section.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ControlConfig {
    /// Base URL of the control plane HTTP API.
    pub url: String,
    /// The token of the write endpoints of the control plane.
    ///
    /// A secret has no place in a configuration file that is often
    /// shared: the `token_file` field is preferred.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub token: Option<String>,
    /// The file that holds the token of the write endpoints.
    ///
    /// The file **MUST** be readable by the owner only (`0600`). It is
    /// the recommended way to hold the token: unlike the environment, it
    /// is not visible in `/proc/<pid>/environ`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub token_file: Option<PathBuf>,
    /// Enable the Prometheus metrics endpoint.
    pub metrics: bool,
    /// Address the embedded metrics listener binds to.
    pub metrics_addr: String,
}

/// `[logging]` section.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct LoggingConfig {
    /// Log level: `error`, `warn`, `info`, `debug` or `trace`.
    pub level: String,
    /// Emit logs as JSON lines.
    pub json: bool,
    /// Redact sensitive values in logs.
    pub redact: bool,
    /// Optional log file.
    pub file: Option<PathBuf>,
}

/// `[audit]` section.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct AuditConfig {
    /// Enable the signed audit trail.
    pub enabled: bool,
    /// Path of the Ed25519 key used to sign audit records.
    pub signing_key: Option<PathBuf>,
    /// Retention period, in days.
    pub retention_days: u32,
    /// Days after which keys must be rotated.
    pub key_rotation_days: u32,
}

/// `[messaging]` section (APQ-MP).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct MessagingConfig {
    /// Maximum size of a single message payload, in bytes.
    pub max_size: usize,
    /// Credit based flow control window, in bytes.
    pub credit_window: u64,
    /// Maximum number of messages per second and per session.
    pub rate_limit: Option<f64>,
    /// Compress payloads larger than 1 KiB.
    pub compress: bool,
}

/// `[transfer]` section (APQ-FT).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct TransferConfig {
    /// Size of a file chunk, in bytes.
    pub chunk_size: usize,
    /// Number of chunks sent in parallel.
    pub chunks: usize,
    /// Verify the global hash after reception.
    pub verify: bool,
    /// Compress the file chunks before sending them.
    pub compress: bool,
    /// Maximum bandwidth, in bytes per second (0 = unlimited).
    pub max_bandwidth: u64,
}

impl Default for ServerConfig {
    fn default() -> Self {
        ServerConfig {
            listen: default_listen(),
            tcp_fallback: None,
            max_connections: default_max_conn(),
            idle_timeout_ms: default_idle_timeout(),
            mtu: default_mtu(),
            gso_gro: false,
            file_dir: PathBuf::from("./incoming"),
            max_file_size: default_max_file_size(),
            max_chunks: default_max_chunks(),
            resume_dir: PathBuf::from(crate::constants::RESUME_DIR),
            compress: true,
            e2ee_relay: false,
        }
    }
}

impl Default for TlsConfig {
    fn default() -> Self {
        TlsConfig {
            cert: None,
            key: None,
            alpn: default_alpn(),
            mtls: false,
            ca: None,
            require_pq: true,
            aead: default_aead(),
            enable_0rtt: false,
            zero_rtt_idempotent_only: true,
            ech: false,
            pin: None,
        }
    }
}

impl Default for ClientConfig {
    fn default() -> Self {
        ClientConfig {
            default_server: None,
            sni: None,
            ca: None,
            insecure: false,
            timeout_ms: 10_000,
        }
    }
}

impl Default for ControlConfig {
    fn default() -> Self {
        ControlConfig {
            url: "http://127.0.0.1:9100".to_string(),
            token: None,
            token_file: None,
            metrics: true,
            metrics_addr: "127.0.0.1:9101".to_string(),
        }
    }
}

impl Default for LoggingConfig {
    fn default() -> Self {
        LoggingConfig {
            level: default_log_level(),
            json: false,
            redact: true,
            file: None,
        }
    }
}

impl Default for AuditConfig {
    fn default() -> Self {
        AuditConfig {
            enabled: true,
            signing_key: None,
            retention_days: default_retention_days(),
            key_rotation_days: default_rotation_days(),
        }
    }
}

impl Default for MessagingConfig {
    fn default() -> Self {
        MessagingConfig {
            max_size: default_msg_max_size(),
            credit_window: default_credit_window(),
            rate_limit: None,
            compress: true,
        }
    }
}

impl Default for TransferConfig {
    fn default() -> Self {
        TransferConfig {
            chunk_size: default_chunk_size(),
            chunks: 8,
            verify: true,
            compress: true,
            max_bandwidth: 0,
        }
    }
}

impl Config {
    /// Parse a configuration document from TOML text.
    pub fn parse(text: &str) -> crate::Result<Self> {
        toml::from_str(text).map_err(|e| crate::Error::config(format!("invalid TOML: {e}")))
    }

    /// Load a configuration file.
    pub fn load(path: &std::path::Path) -> crate::Result<Self> {
        let text = crate::util::read_to_string(path)
            .map_err(|e| crate::Error::config(format!("cannot read {}: {e}", path.display())))?;
        let mut config = Self::parse(&text)
            .map_err(|e| crate::Error::config(format!("{}: {e}", path.display())))?;
        config.resolve_paths();
        Ok(config)
    }

    /// Serialize the configuration as a TOML document.
    pub fn to_toml(&self) -> crate::Result<String> {
        toml::to_string_pretty(self)
            .map_err(|e| crate::Error::config(format!("cannot serialise configuration: {e}")))
    }

    /// Expand `~` and relative paths so that every path is absolute.
    pub fn resolve_paths(&mut self) {
        for path in [&mut self.server.file_dir, &mut self.server.resume_dir] {
            *path = expand_path(path);
        }
        for path in [
            &mut self.tls.cert,
            &mut self.tls.key,
            &mut self.tls.ca,
            &mut self.client.ca,
            &mut self.logging.file,
            &mut self.audit.signing_key,
        ] {
            if let Some(p) = path.as_mut() {
                *p = expand_path(p);
            }
        }
    }
}

/// Expand a leading `~` and turn a relative path into an absolute one.
pub fn expand_path(path: &std::path::Path) -> PathBuf {
    let raw = path.to_string_lossy().to_string();
    let expanded = if raw == "~" {
        crate::util::home_dir().to_string_lossy().to_string()
    } else if let Some(rest) = raw.strip_prefix("~/") {
        crate::util::home_dir()
            .join(rest)
            .to_string_lossy()
            .to_string()
    } else {
        raw
    };
    let candidate = PathBuf::from(expanded);
    if candidate.is_absolute() {
        candidate
    } else {
        std::env::current_dir()
            .unwrap_or_else(|_| PathBuf::from("."))
            .join(candidate)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn defaults_are_valid() {
        let config = Config::default();
        assert_eq!(config.tls.alpn, "accesspq");
        assert!(config.tls.require_pq);
        assert!(!config.tls.enable_0rtt);
        assert_eq!(config.server.mtu, 1452);
    }

    #[test]
    fn empty_document_yields_defaults() {
        let config = Config::parse("").unwrap();
        assert_eq!(config.server.listen, "0.0.0.0:4433");
        assert_eq!(config.transfer.chunk_size, 65_536);
    }

    #[test]
    fn unknown_fields_are_rejected() {
        assert!(Config::parse("[server]\nnope = 1\n").is_err());
    }

    #[test]
    fn roundtrip_through_toml() {
        let mut config = Config::default();
        config.server.listen = "127.0.0.1:9000".to_string();
        config.tls.mtls = true;
        let text = config.to_toml().unwrap();
        let parsed = Config::parse(&text).unwrap();
        assert_eq!(parsed.server.listen, "127.0.0.1:9000");
        assert!(parsed.tls.mtls);
    }
}
