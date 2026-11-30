//! End-to-end encrypted conversations.
//!
//! A conversation is protected by the [Double Ratchet](ratchet::DoubleRatchet)
//! extended with a post-quantum hybrid step. The relay only ever forwards
//! opaque blobs.

pub mod ratchet;
pub mod session;

pub use ratchet::{DoubleRatchet, EncryptedMessage, MessageHeader, RatchetState};
pub use session::{ChatSession, Handshake};
