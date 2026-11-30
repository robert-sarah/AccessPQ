//! Selective acknowledgements, retransmission requests and the reliability
//! windows that drive them (specification §6.5).

use std::collections::VecDeque;
use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::constants::{ACK_BITMAP_LEN, DEDUP_WINDOW_SIZE};
use crate::error::{Error, Result};

/// The acknowledgement payload carried by an `ACK` frame.
///
/// `cumulative` is the highest sequence number received without gaps; the
/// bitmap covers the 64 sequence numbers that follow it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AckPayload {
    /// Highest contiguous sequence number received.
    pub cumulative: u32,
    /// Bitmap of the 64 sequence numbers following `cumulative`.
    pub bitmap: Vec<u8>,
    /// Identifier of the last message received.
    pub last_msg_id: Uuid,
}

impl AckPayload {
    /// Build a payload from a cumulative value and a bitmap.
    ///
    /// Bit `i` of the bitmap covers the sequence number `cumulative + i + 1`.
    /// The eight bytes are stored in little endian order, so byte `j` holds
    /// the bits of the sequences `cumulative + 8*j + 1` to `cumulative + 8*j + 8`.
    pub fn new(cumulative: u32, bitmap: u64, last_msg_id: Uuid) -> Self {
        AckPayload {
            cumulative,
            bitmap: bitmap.to_le_bytes().to_vec(),
            last_msg_id,
        }
    }

    /// The bitmap as a `u64`.
    pub fn bitmap_value(&self) -> Result<u64> {
        if self.bitmap.len() != ACK_BITMAP_LEN {
            return Err(Error::protocol(format!(
                "acknowledgement bitmap must be {ACK_BITMAP_LEN} bytes, got {}",
                self.bitmap.len()
            )));
        }
        let mut bytes = [0u8; ACK_BITMAP_LEN];
        bytes.copy_from_slice(&self.bitmap);
        Ok(u64::from_le_bytes(bytes))
    }

    /// Encode the payload as CBOR.
    pub fn encode(&self) -> Result<Vec<u8>> {
        let mut buffer = Vec::new();
        ciborium::into_writer(self, &mut buffer)
            .map_err(|e| Error::protocol(format!("cannot encode acknowledgement: {e}")))?;
        Ok(buffer)
    }

    /// Decode a CBOR payload.
    pub fn decode(bytes: &[u8]) -> Result<Self> {
        let payload: AckPayload = ciborium::from_reader(bytes)
            .map_err(|e| Error::protocol(format!("cannot decode acknowledgement: {e}")))?;
        if payload.bitmap.len() != ACK_BITMAP_LEN {
            return Err(Error::protocol(format!(
                "acknowledgement bitmap must be {ACK_BITMAP_LEN} bytes, got {}",
                payload.bitmap.len()
            )));
        }
        Ok(payload)
    }
}

/// The acknowledgement payload carried by a `NACK` frame.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NackPayload {
    /// Sequence numbers the receiver is missing.
    pub missing: Vec<u32>,
}

impl NackPayload {
    /// Build a payload.
    pub fn new(missing: Vec<u32>) -> Self {
        NackPayload { missing }
    }

    /// Encode the payload as CBOR.
    pub fn encode(&self) -> Result<Vec<u8>> {
        let mut buffer = Vec::new();
        ciborium::into_writer(self, &mut buffer)
            .map_err(|e| Error::protocol(format!("cannot encode NACK: {e}")))?;
        Ok(buffer)
    }

    /// Decode a CBOR payload.
    pub fn decode(bytes: &[u8]) -> Result<Self> {
        ciborium::from_reader(bytes)
            .map_err(|e| Error::protocol(format!("cannot decode NACK: {e}")))
    }
}

/// Receiver side state: which sequence numbers have been seen.
///
/// `cumulative` is the highest sequence number received without gaps. The
/// bitmap covers the 64 sequence numbers that follow it, bit `i` standing for
/// `cumulative + i + 1`.
#[derive(Debug, Default)]
pub struct ReceiveWindow {
    /// Highest sequence number received without gaps (0 when nothing arrived).
    cumulative: u32,
    /// Whether at least one message was received.
    started: bool,
    /// Highest sequence number received, contiguous or not.
    highest: u32,
    /// Bitmap of the 64 sequence numbers above `cumulative`.
    bitmap: u64,
    /// Out of order sequence numbers above `cumulative`.
    received: BTreeSet<u32>,
    /// Identifiers of recently accepted messages, used for deduplication.
    seen: BTreeSet<Uuid>,
    /// Insertion order of `seen`, used to evict old entries.
    seen_order: VecDeque<Uuid>,
    /// Identifier of the last accepted message.
    last_msg_id: Option<Uuid>,
}

impl ReceiveWindow {
    /// Create an empty window.
    pub fn new() -> Self {
        ReceiveWindow::default()
    }

    /// Record a received sequence number.
    ///
    /// Returns `true` when the message is new, `false` when it is a duplicate
    /// that must be discarded (specification §6.5).
    pub fn record(&mut self, seq: u32, msg_id: Uuid) -> bool {
        if !self.seen.insert(msg_id) {
            return false;
        }
        self.seen_order.push_back(msg_id);
        if self.seen.len() > DEDUP_WINDOW_SIZE
            && let Some(old) = self.seen_order.pop_front()
        {
            self.seen.remove(&old);
        }

        if !self.started {
            self.started = true;
            self.cumulative = seq;
            self.highest = seq;
        } else {
            if seq > self.highest {
                self.highest = seq;
            }
            if seq > self.cumulative {
                self.received.insert(seq);
                // Advance the cumulative point while the next sequence arrived.
                loop {
                    let next = self.cumulative.saturating_add(1);
                    if self.received.remove(&next) {
                        self.cumulative = next;
                    } else {
                        break;
                    }
                }
                self.rebuild_bitmap();
            }
        }

        self.last_msg_id = Some(msg_id);
        true
    }

    /// Recompute the selective bitmap from the out of order set.
    fn rebuild_bitmap(&mut self) {
        let mut bitmap = 0u64;
        for seq in &self.received {
            let delta = seq.saturating_sub(self.cumulative);
            if (1..64).contains(&delta) {
                bitmap |= 1u64 << (delta - 1);
            }
        }
        self.bitmap = bitmap;
    }

    /// The highest contiguous sequence number received.
    pub fn cumulative(&self) -> u32 {
        self.cumulative
    }

    /// The selective bitmap of the 64 sequences above the cumulative point.
    pub fn bitmap(&self) -> u64 {
        self.bitmap
    }

    /// Build the acknowledgement payload describing the current state.
    pub fn ack_payload(&self) -> AckPayload {
        AckPayload::new(
            self.cumulative(),
            self.bitmap,
            self.last_msg_id.unwrap_or_else(Uuid::nil),
        )
    }

    /// Sequence numbers that are missing below the highest one received.
    pub fn missing(&self) -> Vec<u32> {
        if !self.started {
            return Vec::new();
        }
        let mut missing = Vec::new();
        let mut seq = self.cumulative.saturating_add(1);
        while seq <= self.highest {
            if !self.received.contains(&seq) {
                missing.push(seq);
            }
            seq = seq.saturating_add(1);
        }
        missing
    }

    /// Whether a message identifier was already processed.
    pub fn contains(&self, msg_id: &Uuid) -> bool {
        self.seen.contains(msg_id)
    }

    /// Number of distinct messages recorded.
    pub fn len(&self) -> usize {
        self.seen.len()
    }

    /// Whether no message has been recorded yet.
    pub fn is_empty(&self) -> bool {
        self.seen.is_empty()
    }
}

/// Sender side state: which messages are still in flight.
#[derive(Debug, Default)]
pub struct SendWindow {
    /// Frames waiting for an acknowledgement, keyed by sequence number.
    pending: BTreeMap<u32, Vec<u8>>,
    /// Frames that may be retransmitted on request.
    retransmittable: BTreeMap<u32, Vec<u8>>,
    /// Total number of frames sent.
    sent: u64,
    /// Total number of frames acknowledged.
    acknowledged: u64,
    /// Total number of retransmissions.
    retransmissions: u64,
}

impl SendWindow {
    /// Create an empty window.
    pub fn new() -> Self {
        SendWindow::default()
    }

    /// Register a sent frame.
    pub fn record(&mut self, seq: u32, frame: Vec<u8>, requires_ack: bool) {
        self.sent += 1;
        if requires_ack {
            self.pending.insert(seq, frame.clone());
        }
        self.retransmittable.insert(seq, frame);
    }

    /// Process an acknowledgement: returns the sequence numbers that are now
    /// acknowledged.
    pub fn on_ack(&mut self, ack: &AckPayload) -> Vec<u32> {
        let mut cleared = Vec::new();
        let cumulative = ack.cumulative;
        let acknowledged: Vec<u32> = self
            .pending
            .keys()
            .copied()
            .filter(|seq| *seq <= cumulative)
            .collect();
        for seq in &acknowledged {
            self.pending.remove(seq);
            cleared.push(*seq);
        }

        if let Ok(bitmap) = ack.bitmap_value() {
            for delta in 1u32..64 {
                if bitmap & (1u64 << (delta - 1)) != 0 {
                    let seq = cumulative.saturating_add(delta);
                    if self.pending.remove(&seq).is_some() {
                        cleared.push(seq);
                    }
                }
            }
        }

        self.acknowledged += cleared.len() as u64;
        cleared
    }

    /// Process a retransmission request: returns the frames to resend.
    pub fn on_nack(&mut self, nack: &NackPayload) -> Vec<(u32, Vec<u8>)> {
        let mut to_resend = Vec::new();
        for seq in &nack.missing {
            if let Some(frame) = self.retransmittable.get(seq) {
                to_resend.push((*seq, frame.clone()));
            }
        }
        self.retransmissions += to_resend.len() as u64;
        to_resend
    }

    /// Number of frames waiting for an acknowledgement.
    pub fn pending(&self) -> usize {
        self.pending.len()
    }

    /// Total number of frames sent.
    pub fn sent(&self) -> u64 {
        self.sent
    }

    /// Total number of frames acknowledged.
    pub fn acknowledged(&self) -> u64 {
        self.acknowledged
    }

    /// Total number of retransmissions.
    pub fn retransmissions(&self) -> u64 {
        self.retransmissions
    }

    /// Statistics for `accesspq msg ack-stats`.
    pub fn stats(&self) -> AckStats {
        AckStats {
            sent: self.sent,
            acknowledged: self.acknowledged,
            pending: self.pending.len() as u64,
            retransmissions: self.retransmissions,
            duplicate_rate: if self.sent == 0 {
                0.0
            } else {
                self.retransmissions as f64 / self.sent as f64
            },
        }
    }
}

/// Statistics about the reliability of a session.
#[derive(Debug, Clone, Copy, serde::Serialize)]
pub struct AckStats {
    /// Frames sent.
    pub sent: u64,
    /// Frames acknowledged.
    pub acknowledged: u64,
    /// Frames still in flight.
    pub pending: u64,
    /// Retransmissions performed.
    pub retransmissions: u64,
    /// Retransmissions divided by frames sent.
    pub duplicate_rate: f64,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ack_payload_roundtrip() {
        let payload = AckPayload::new(42, 0b1010, Uuid::now_v7());
        let encoded = payload.encode().unwrap();
        let decoded = AckPayload::decode(&encoded).unwrap();
        assert_eq!(decoded, payload);
        assert_eq!(decoded.bitmap_value().unwrap(), 0b1010);
    }

    #[test]
    fn ack_payload_rejects_wrong_bitmap_size() {
        let payload = AckPayload {
            cumulative: 1,
            bitmap: vec![0; 4],
            last_msg_id: Uuid::nil(),
        };
        let encoded = payload.encode().unwrap();
        assert!(AckPayload::decode(&encoded).is_err());
    }

    #[test]
    fn duplicates_are_detected() {
        let mut window = ReceiveWindow::new();
        let id = Uuid::now_v7();
        assert!(window.record(1, id));
        assert!(!window.record(1, id));
        assert_eq!(window.len(), 1);
    }

    #[test]
    fn cumulative_advances_over_contiguous_sequences() {
        let mut window = ReceiveWindow::new();
        window.record(1, Uuid::now_v7());
        window.record(2, Uuid::now_v7());
        window.record(3, Uuid::now_v7());
        assert_eq!(window.cumulative(), 3);
        assert!(window.missing().is_empty());
    }

    #[test]
    fn gaps_are_reported_as_missing() {
        let mut window = ReceiveWindow::new();
        window.record(1, Uuid::now_v7());
        window.record(3, Uuid::now_v7());
        assert_eq!(window.cumulative(), 1);
        let missing = window.missing();
        assert_eq!(missing, vec![2]);
    }

    #[test]
    fn filling_the_gap_advances_the_window() {
        let mut window = ReceiveWindow::new();
        window.record(1, Uuid::now_v7());
        window.record(3, Uuid::now_v7());
        window.record(2, Uuid::now_v7());
        assert_eq!(window.cumulative(), 3);
        assert!(window.missing().is_empty());
    }

    #[test]
    fn send_window_clears_acknowledged_frames() {
        let mut window = SendWindow::new();
        window.record(1, vec![1], true);
        window.record(2, vec![2], true);
        window.record(3, vec![3], true);

        let ack = AckPayload::new(2, 0, Uuid::nil());
        let cleared = window.on_ack(&ack);
        assert_eq!(cleared, vec![1, 2]);
        assert_eq!(window.pending(), 1);
    }

    #[test]
    fn nack_triggers_retransmission() {
        let mut window = SendWindow::new();
        window.record(1, vec![1], true);
        window.record(2, vec![2], true);
        let nack = NackPayload::new(vec![2]);
        let resend = window.on_nack(&nack);
        assert_eq!(resend.len(), 1);
        assert_eq!(resend[0].0, 2);
        assert_eq!(window.retransmissions(), 1);
    }

    #[test]
    fn selective_bitmap_acknowledges_individual_frames() {
        let mut window = SendWindow::new();
        for seq in 1..=4 {
            window.record(seq, vec![seq as u8], true);
        }
        // cumulative 1, bit 2 set -> sequence 3 acknowledged.
        let ack = AckPayload::new(1, 0b10, Uuid::nil());
        let cleared = window.on_ack(&ack);
        assert!(cleared.contains(&3));
        assert_eq!(window.pending(), 2);
    }
}
