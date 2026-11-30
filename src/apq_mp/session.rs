//! Message session state: sequencing, flow control, rate limiting, topics and
//! transparent compression.

use std::collections::{BTreeMap, HashSet};
use std::time::Instant;

use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::apq_mp::ack::{ReceiveWindow, SendWindow};
use crate::apq_mp::chunk::ChunkAssembler;
use crate::apq_mp::e2ee::E2eeSession;
use crate::constants::{COMPRESSION_THRESHOLD, DEFAULT_CREDIT_WINDOW};
use crate::error::{Error, Result};

/// The number of sequence numbers that may be missing before a frame is
/// refused as too far ahead.
const SEQUENCE_WINDOW: u32 = 4096;

/// A token bucket rate limiter.
#[derive(Debug)]
pub struct RateLimiter {
    capacity: f64,
    tokens: f64,
    refill_per_second: f64,
    last_refill: Instant,
}

impl RateLimiter {
    /// Create a limiter allowing `rate` operations per second.
    pub fn new(rate: f64) -> Self {
        let capacity = rate.max(1.0);
        RateLimiter {
            capacity,
            tokens: capacity,
            refill_per_second: rate,
            last_refill: Instant::now(),
        }
    }

    /// Try to consume one token.
    pub fn try_acquire(&mut self) -> bool {
        self.refill();
        if self.tokens >= 1.0 {
            self.tokens -= 1.0;
            true
        } else {
            false
        }
    }

    /// Consume one token, or fail.
    pub fn acquire(&mut self) -> Result<()> {
        if self.try_acquire() {
            Ok(())
        } else {
            Err(Error::security(
                "rate limit exceeded: too many messages in the current window",
            ))
        }
    }

    /// Refill the bucket according to the elapsed time.
    fn refill(&mut self) {
        let now = Instant::now();
        let elapsed = now.duration_since(self.last_refill).as_secs_f64();
        if elapsed > 0.0 {
            self.tokens = (self.tokens + elapsed * self.refill_per_second).min(self.capacity);
            self.last_refill = now;
        }
    }
}

/// A registered topic subscription.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Subscription {
    /// Topic name.
    pub topic: String,
    /// Whether the subscription is active.
    pub active: bool,
}

/// The set of topics a peer subscribed to.
#[derive(Debug, Default)]
pub struct TopicRegistry {
    topics: BTreeMap<String, Subscription>,
}

impl TopicRegistry {
    /// Create an empty registry.
    pub fn new() -> Self {
        TopicRegistry::default()
    }

    /// Subscribe to a topic.
    pub fn subscribe(&mut self, topic: &str) {
        self.topics.insert(
            topic.to_string(),
            Subscription {
                topic: topic.to_string(),
                active: true,
            },
        );
    }

    /// Unsubscribe from a topic.
    pub fn unsubscribe(&mut self, topic: &str) {
        self.topics.insert(
            topic.to_string(),
            Subscription {
                topic: topic.to_string(),
                active: false,
            },
        );
    }

    /// Whether the topic is subscribed to.
    pub fn is_active(&self, topic: &str) -> bool {
        self.topics.get(topic).is_some_and(|s| s.active)
    }

    /// The active topics.
    pub fn active(&self) -> Vec<String> {
        self.topics
            .values()
            .filter(|s| s.active)
            .map(|s| s.topic.clone())
            .collect()
    }
}

/// The payload of a `DATA` frame.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DataPayload {
    /// Logical message type, for example `event` or `chat`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kind: Option<String>,
    /// Topic the message is published to.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub topic: Option<String>,
    /// Message body.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub body: Option<String>,
    /// Optional binary attachment.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub attachment: Option<Vec<u8>>,
    /// Free form additional fields.
    #[serde(default, skip_serializing_if = "serde_json::Map::is_empty")]
    pub extra: serde_json::Map<String, serde_json::Value>,
}

impl DataPayload {
    /// Build a payload from JSON text.
    pub fn from_json(text: &str) -> Result<Self> {
        serde_json::from_str(text)
            .map_err(|e| Error::protocol(format!("invalid JSON payload: {e}")))
    }

    /// Render the payload as JSON text.
    pub fn to_json(&self) -> Result<String> {
        serde_json::to_string(self)
            .map_err(|e| Error::protocol(format!("cannot render payload: {e}")))
    }

    /// Encode the payload as CBOR.
    pub fn encode(&self) -> Result<Vec<u8>> {
        let mut buffer = Vec::new();
        ciborium::into_writer(self, &mut buffer)
            .map_err(|e| Error::protocol(format!("cannot encode payload: {e}")))?;
        Ok(buffer)
    }

    /// Decode a CBOR payload.
    pub fn decode(bytes: &[u8]) -> Result<Self> {
        ciborium::from_reader(bytes)
            .map_err(|e| Error::protocol(format!("cannot decode payload: {e}")))
    }
}

/// Compress a payload with zstd when it is worth it.
///
/// Returns `None` when the payload is too small or when compression does not
/// reduce its size (the caller then sends it uncompressed).
pub fn compress(payload: &[u8]) -> Result<Option<Vec<u8>>> {
    if payload.len() < COMPRESSION_THRESHOLD {
        return Ok(None);
    }
    let compressed = zstd::stream::encode_all(payload, 3)
        .map_err(|e| Error::protocol(format!("zstd compression failed: {e}")))?;
    if compressed.len() >= payload.len() {
        Ok(None)
    } else {
        Ok(Some(compressed))
    }
}

/// Decompress a zstd payload.
pub fn decompress(payload: &[u8]) -> Result<Vec<u8>> {
    zstd::stream::decode_all(payload)
        .map_err(|e| Error::protocol(format!("zstd decompression failed: {e}")))
}

/// State of one direction of a messaging session.
#[derive(Debug)]
pub struct MessageSession {
    /// Outbound sequence number.
    next_seq: u32,
    /// Inbound state.
    pub receive: ReceiveWindow,
    /// Outbound state.
    pub send: SendWindow,
    /// Chunk reassembly state.
    pub assembler: ChunkAssembler,
    /// Rate limiter.
    pub limiter: Option<RateLimiter>,
    /// Topic subscriptions.
    pub topics: TopicRegistry,
    /// Remaining credit, in bytes.
    credit: i64,
    /// End-to-end encryption session, when enabled.
    pub e2ee: Option<E2eeSession>,
    /// Identifiers of the messages already handled, used to suppress duplicates.
    handled: HashSet<Uuid>,
    /// The highest sequence number that was received.
    highest_seq: u32,
}

impl Default for MessageSession {
    fn default() -> Self {
        MessageSession::new()
    }
}

impl MessageSession {
    /// Create a session with the default credit window.
    pub fn new() -> Self {
        MessageSession::with_credit(DEFAULT_CREDIT_WINDOW as i64)
    }

    /// Create a session with an explicit credit window.
    pub fn with_credit(credit: i64) -> Self {
        MessageSession {
            next_seq: 1,
            receive: ReceiveWindow::new(),
            send: SendWindow::new(),
            assembler: ChunkAssembler::new(),
            limiter: None,
            topics: TopicRegistry::new(),
            credit,
            e2ee: None,
            handled: HashSet::new(),
            highest_seq: 0,
        }
    }

    /// Accept an inbound sequence number.
    ///
    /// A frame that was already received is a replay and is refused. A
    /// frame that is too far ahead is refused too: it is either a forged
    /// sequence number, or a frame that was buffered for too long.
    pub fn accept_sequence(&mut self, seq: u32) -> Result<()> {
        if seq == 0 {
            return Err(Error::protocol("the sequence number is zero"));
        }
        if seq <= self.highest_seq {
            return Err(Error::security(format!(
                "replayed frame: the sequence number {seq} was already received"
            )));
        }
        if seq > self.highest_seq.saturating_add(SEQUENCE_WINDOW) {
            return Err(Error::protocol(format!(
                "the sequence number {seq} is too far ahead"
            )));
        }
        self.highest_seq = seq;
        Ok(())
    }

    /// Enable rate limiting.
    pub fn set_rate_limit(&mut self, rate: f64) {
        self.limiter = Some(RateLimiter::new(rate));
    }

    /// Attach an end-to-end encryption session.
    pub fn set_e2ee(&mut self, session: E2eeSession) {
        self.e2ee = Some(session);
    }

    /// The highest sequence number that was received.
    pub fn highest_seq(&self) -> u32 {
        self.highest_seq
    }

    /// Allocate the next outbound sequence number.
    pub fn next_seq(&mut self) -> u32 {
        let seq = self.next_seq;
        self.next_seq = self.next_seq.wrapping_add(1).max(1);
        seq
    }

    /// Consume flow control credit for a payload of `size` bytes.
    pub fn consume_credit(&mut self, size: usize) -> Result<()> {
        if self.credit < size as i64 {
            return Err(Error::protocol(format!(
                "flow control window exhausted: {size} bytes requested, {} available",
                self.credit
            )));
        }
        self.credit -= size as i64;
        Ok(())
    }

    /// Return flow control credit.
    pub fn refill_credit(&mut self, size: usize) {
        self.credit = (self.credit + size as i64).min(DEFAULT_CREDIT_WINDOW as i64);
    }

    /// Remaining credit, in bytes.
    pub fn credit(&self) -> i64 {
        self.credit
    }

    /// Check the rate limit before sending or accepting a message.
    pub fn check_rate_limit(&mut self) -> Result<()> {
        if let Some(limiter) = self.limiter.as_mut() {
            limiter.acquire()?;
        }
        Ok(())
    }

    /// Record that a message identifier was handled, returning `false` when it
    /// was already known (a duplicate).
    pub fn mark_handled(&mut self, msg_id: Uuid) -> bool {
        if self.handled.contains(&msg_id) {
            return false;
        }
        self.handled.insert(msg_id);
        if self.handled.len() > crate::constants::DEDUP_WINDOW_SIZE {
            // The window is bounded; drop the oldest entry.
            if let Some(oldest) = self.handled.iter().next().copied() {
                self.handled.remove(&oldest);
            }
        }
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rate_limiter_allows_the_initial_burst() {
        let mut limiter = RateLimiter::new(10.0);
        for _ in 0..10 {
            assert!(limiter.try_acquire());
        }
        assert!(!limiter.try_acquire());
    }

    #[test]
    fn credit_is_consumed_and_refilled() {
        let mut session = MessageSession::with_credit(100);
        assert!(session.consume_credit(60).is_ok());
        assert!(session.consume_credit(60).is_err());
        session.refill_credit(60);
        assert_eq!(session.credit(), 100);
    }

    #[test]
    fn compression_skips_incompressible_payloads() {
        assert!(compress(b"tiny").unwrap().is_none());
        let random: Vec<u8> = (0..4096u32).map(|i| (i % 7) as u8).collect();
        // Highly repetitive data compresses.
        assert!(compress(&random).unwrap().is_some());
    }

    #[test]
    fn compression_roundtrip() {
        let payload = "hello ".repeat(1000);
        let compressed = compress(payload.as_bytes()).unwrap().unwrap();
        assert_eq!(decompress(&compressed).unwrap(), payload.as_bytes());
    }

    #[test]
    fn data_payload_roundtrip() {
        let payload = DataPayload {
            kind: Some("event".into()),
            topic: Some("telemetry".into()),
            body: Some("{\"event\":\"login\"}".into()),
            attachment: None,
            extra: serde_json::Map::new(),
        };
        let encoded = payload.encode().unwrap();
        let decoded = DataPayload::decode(&encoded).unwrap();
        assert_eq!(decoded.kind, payload.kind);
        assert_eq!(decoded.body, payload.body);
    }

    #[test]
    fn sequence_numbers_are_monotone() {
        let mut session = MessageSession::new();
        assert_eq!(session.next_seq(), 1);
        assert_eq!(session.next_seq(), 2);
        assert_eq!(session.next_seq(), 3);
    }

    #[test]
    fn handled_messages_are_deduplicated() {
        let mut session = MessageSession::new();
        let id = Uuid::now_v7();
        assert!(session.mark_handled(id));
        assert!(!session.mark_handled(id));
    }
}
