//! Transport layer: QUIC (RFC 9000) over TLS 1.3 (RFC 8446) with
//! post-quantum hybrid key exchange, plus a TCP fallback for networks that
//! block UDP.

pub mod client;
pub mod server;
pub mod session;
pub mod tcp;
pub mod tls;

pub use client::{Client, ClientSettings, TransferResult};
pub use server::{Server, ServerSettings};
pub use session::{SessionKeys, read_frame, write_frame};
pub use tls::{PQ_KX_GROUP_NAME, TlsOptions};
