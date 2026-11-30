//! APQ-MP — the AccessPQ Messaging Protocol.
//!
//! APQ-MP runs over QUIC and provides reliable, ordered application messaging
//! with selective acknowledgements, deduplication, transparent fragmentation
//! and optional end-to-end encryption.
//!
//! See `docs/apq-mp.md` for the full specification.

pub mod ack;
pub mod chunk;
pub mod control;
pub mod e2ee;
pub mod frame;
pub mod session;

pub use ack::{AckPayload, AckStats, NackPayload, ReceiveWindow, SendWindow};
pub use chunk::{CHUNK_HASH_LEN, ChunkAssembler, ChunkPayload};
pub use control::{ControlMessage, HistoryEntry, ServerMessage};
pub use e2ee::{E2eeSession, SealedPayload};
pub use frame::{Frame, FrameFlags, FrameHeader, FrameType, MAX_PAYLOAD_LEN};
pub use session::{DataPayload, MessageSession, RateLimiter, TopicRegistry, compress, decompress};
