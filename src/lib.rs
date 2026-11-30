//! AccessPQ — post-quantum security made accessible from the command line.
//!
//! AccessPQ layers two application protocols on top of QUIC (RFC 9000) and
//! TLS 1.3 (RFC 8446) with post-quantum hybrid key exchange:
//!
//! * **APQ-MP** — reliable application messaging with selective ACKs,
//!   deduplication, chunking and optional end-to-end encryption.
//! * **APQ-FT** — resumable, integrity-checked file transfer.
//!
//! The crate is split so that every layer can be tested independently:
//!
//! | Module | Responsibility |
//! |---|---|
//! | [`constants`] | Normative protocol constants |
//! | [`crypto`] | AEAD, KDF, hashing and the hybrid PQ key agreement |
//! | [`config`] | Configuration model and validation |
//! | [`transport`] | QUIC/TLS server and client, TCP fallback |
//! | [`apq_mp`] | Messaging protocol |
//! | [`apq_ft`] | File transfer protocol |
//! | [`pki`] | Local certificate authority |
//! | [`identity`] | Long term user identities |
//! | [`chat`] | End-to-end encrypted conversations |
//! | [`audit`] | Signed, hash-chained audit trail |
//! | [`compliance`] | Compliance report generation |
//! | [`sbom`] | Software bill of materials and provenance |
//! | [`control`] | Control plane client |
//! | [`cli`] | Command line interface |

pub mod apq_ft;
pub mod apq_mp;
pub mod audit;
pub mod chat;
pub mod cli;
pub mod compliance;
pub mod config;
pub mod constants;
pub mod control;
pub mod crypto;
pub mod error;
pub mod identity;
pub mod pki;
pub mod sbom;
pub mod transport;
pub mod util;

/// The crate version, as reported by `accesspq version`.
pub const VERSION: &str = env!("CARGO_PKG_VERSION");

/// The crate name.
pub const CRATE_NAME: &str = env!("CARGO_PKG_NAME");

pub use error::{Error, Result};
