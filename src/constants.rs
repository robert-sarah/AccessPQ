//! Protocol-wide constants for AccessPQ.
//!
//! Every value here is normative: changing one is a protocol version change.
//! See `docs/spec.md` for the rationale behind each choice.

/// Human readable protocol name, also used as the default ALPN token.
pub const PROTOCOL_NAME: &str = "accesspq";

/// Wire protocol version carried in every APQ-MP / APQ-FT frame header.
pub const PROTOCOL_VERSION: u8 = 0x01;

/// ALPN token negotiated during the TLS 1.3 handshake.
pub const ALPN: &[u8] = b"accesspq";

/// Magic bytes `AP` shared by the APQ-MP and APQ-FT frame families.
pub const APQ_MP_MAGIC: [u8; 2] = [0x41, 0x50];
pub const APQ_MP_VERSION: u8 = 0x01;

pub const APQ_FT_MAGIC: [u8; 2] = [0x41, 0x50];
pub const APQ_FT_VERSION: u8 = 0x01;

/// Directory (relative to the user home) holding configuration and state.
pub const CONFIG_DIR: &str = ".accesspq";
pub const RESUME_DIR: &str = ".accesspq/resume";
pub const IDENTITY_DIR: &str = ".accesspq/identities";

/// Fixed APQ-MP frame layout.
///
/// ```text
/// magic      : 2 bytes  = 0x41 0x50 ("AP")
/// version    : 1 byte   = 0x01
/// type       : 1 byte
/// flags      : 1 byte
/// msg_id     : 16 bytes (UUID v7)
/// timestamp  : 8 bytes  (u64 BE, milliseconds since the Unix epoch)
/// seq        : 4 bytes  (u32 BE, monotone per session)
/// payload_len: 4 bytes  (u32 BE)
/// payload    : payload_len bytes (CBOR or binary)
/// mac        : 16 bytes (truncated HMAC-SHA256 over header || payload)
/// ```
pub const FRAME_HEADER_LEN: usize = 2 + 1 + 1 + 1 + 16 + 8 + 4 + 4;
pub const FRAME_MAC_LEN: usize = 16;
pub const FRAME_OVERHEAD: usize = FRAME_HEADER_LEN + FRAME_MAC_LEN;

/// Maximum size of a single APQ-MP payload (before chunking), 1 MiB.
pub const DEFAULT_MSG_MAX_SIZE: usize = 1024 * 1024;

/// Payloads larger than this are transparently compressed with zstd.
pub const COMPRESSION_THRESHOLD: usize = 1024;

/// Chunk size used when a payload must be split (32 KiB).
pub const MESSAGE_CHUNK_SIZE: usize = 32 * 1024;

/// File transfer chunk size (64 KiB).
pub const FILE_CHUNK_SIZE: usize = 64 * 1024;

/// Maximum number of chunks a single file may be split into.
pub const MAX_CHUNKS_PER_FILE: u64 = 1_000_000;

/// Maximum accepted file size (10 GiB).
pub const MAX_FILE_SIZE: u64 = 10 * 1024 * 1024 * 1024;

/// Deduplication window size (65 536 entries), per session.
pub const DEDUP_WINDOW_SIZE: usize = 65_536;

/// Size of the selective-ACK bitmap, in bytes (64 bits of window).
pub const ACK_BITMAP_LEN: usize = 8;

/// Retransmission timeout for missing messages, in milliseconds.
pub const NACK_TIMEOUT_MS: u64 = 500;

/// Credit based flow-control window, 1 MiB per session.
pub const DEFAULT_CREDIT_WINDOW: u64 = 1024 * 1024;

/// Default QUIC idle timeout (10 minutes).
pub const DEFAULT_IDLE_TIMEOUT_MS: u64 = 600_000;

/// Default QUIC path MTU (1452 bytes: 1500 - 20 IP - 8 UDP, IPv6 safe).
pub const DEFAULT_MTU: u16 = 1452;

/// Default maximum number of concurrent connections accepted by a server.
pub const DEFAULT_MAX_CONNECTIONS: usize = 10_000;

/// Default QUIC version: v1 (RFC 9000).
pub const QUIC_VERSION_1: u32 = 0x0000_0001;

/// TLS versions we accept. TLS 1.3 only — TLS 1.2 is refused on purpose.
///
/// The value is a reference to the rustls protocol version table; it is
/// declared here so that the policy lives next to the other constants.
pub fn tls13_only() -> &'static [&'static rustls::SupportedProtocolVersion] {
    const VERSIONS: &[&rustls::SupportedProtocolVersion] = &[&rustls::version::TLS13];
    VERSIONS
}

/// Name of the post-quantum hybrid key exchange group (X25519 + ML-KEM-768).
pub const PQ_KX_GROUP: &str = "X25519MLKEM768";

/// Context string for the hybrid PQ key derivation (RFC 8446 style).
pub const KDF_CONTEXT_HYBRID: &[u8] = b"accesspq hybrid pq v1";
/// Context string for the application session keys derived from the QUIC exporter.
pub const KDF_CONTEXT_SESSION: &[u8] = b"accesspq session v1";
/// Context string for the E2EE payload keys.
pub const KDF_CONTEXT_E2EE: &[u8] = b"accesspq e2ee v1";
/// Context string for the Double Ratchet root chain.
pub const KDF_CONTEXT_RATCHET: &[u8] = b"accesspq ratchet v1";
/// Context string for the APQ-FT chunk keys.
pub const KDF_CONTEXT_FILE: &[u8] = b"accesspq file v1";

/// Version tag embedded in every artefact we sign (audit logs, identities).
pub const ARTIFACT_VERSION: u8 = 0x01;

/// Default audit log retention, in days.
pub const DEFAULT_AUDIT_RETENTION_DAYS: u32 = 90;

/// Default certificate validity, in days.
pub const DEFAULT_CERT_DAYS: i64 = 365;

/// Default key rotation period, in days.
pub const DEFAULT_KEY_ROTATION_DAYS: u32 = 30;

/// Presence entries expire after this many seconds.
pub const PRESENCE_TTL_SECS: u64 = 30;
