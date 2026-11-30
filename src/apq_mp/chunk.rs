//! Fragmentation of payloads larger than the maximum message size
//! (specification §6.6).
//!
//! A payload above the threshold is split in chunks of 32 KiB. Each chunk
//! carries its index, the total number of chunks, the identifier of the
//! message it belongs to and a truncated BLAKE3 hash of its own content, so a
//! corrupted chunk is detected as soon as it is received.

use std::collections::HashMap;

use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::constants::MESSAGE_CHUNK_SIZE;
use crate::error::{Error, Result};

/// Length of the per chunk hash, in bytes (truncated BLAKE3).
pub const CHUNK_HASH_LEN: usize = 8;

/// The payload of a `CHUNK` frame.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChunkPayload {
    /// Index of this chunk, starting at zero.
    pub chunk_index: u16,
    /// Total number of chunks the message was split into.
    pub chunk_total: u16,
    /// Identifier of the message this chunk belongs to.
    pub parent_msg_id: Uuid,
    /// Truncated BLAKE3 hash of the chunk content.
    pub chunk_hash: Vec<u8>,
    /// Chunk content.
    pub data: Vec<u8>,
}

impl ChunkPayload {
    /// Build a chunk from its parts.
    pub fn new(parent_msg_id: Uuid, chunk_index: u16, chunk_total: u16, data: Vec<u8>) -> Self {
        let chunk_hash = crate::crypto::blake3_digest(&data)[..CHUNK_HASH_LEN].to_vec();
        ChunkPayload {
            chunk_index,
            chunk_total,
            parent_msg_id,
            chunk_hash,
            data,
        }
    }

    /// Verify the chunk content against its hash.
    pub fn verify(&self) -> bool {
        let expected = &crate::crypto::blake3_digest(&self.data)[..CHUNK_HASH_LEN];
        expected == self.chunk_hash.as_slice()
    }

    /// Encode the chunk as CBOR.
    pub fn encode(&self) -> Result<Vec<u8>> {
        let mut buffer = Vec::new();
        ciborium::into_writer(self, &mut buffer)
            .map_err(|e| Error::protocol(format!("cannot encode chunk: {e}")))?;
        Ok(buffer)
    }

    /// Decode a CBOR chunk.
    pub fn decode(bytes: &[u8]) -> Result<Self> {
        ciborium::from_reader(bytes)
            .map_err(|e| Error::protocol(format!("cannot decode chunk: {e}")))
    }
}

/// Split a payload into chunks.
///
/// Returns an empty vector when the payload fits in a single frame.
pub fn split(payload: &[u8], parent_msg_id: Uuid, chunk_size: usize) -> Result<Vec<ChunkPayload>> {
    if chunk_size == 0 {
        return Err(Error::protocol("chunk size must be greater than zero"));
    }
    if payload.len() <= chunk_size {
        return Ok(Vec::new());
    }
    let total = payload.len().div_ceil(chunk_size);
    if total > u16::MAX as usize {
        return Err(Error::protocol(format!(
            "payload requires {total} chunks, more than the {} supported",
            u16::MAX
        )));
    }
    let mut chunks = Vec::with_capacity(total);
    for index in 0..total {
        let start = index * chunk_size;
        let end = ((index + 1) * chunk_size).min(payload.len());
        chunks.push(ChunkPayload::new(
            parent_msg_id,
            index as u16,
            total as u16,
            payload[start..end].to_vec(),
        ));
    }
    Ok(chunks)
}

/// Reassembles chunks into the original payload.
#[derive(Debug, Default)]
pub struct ChunkAssembler {
    pending: HashMap<Uuid, Vec<Option<ChunkPayload>>>,
}

impl ChunkAssembler {
    /// Create an empty assembler.
    pub fn new() -> Self {
        ChunkAssembler::default()
    }

    /// Feed a chunk into the assembler.
    ///
    /// Returns the complete payload once every chunk has been received.
    pub fn push(&mut self, chunk: ChunkPayload) -> Result<Option<Vec<u8>>> {
        if !chunk.verify() {
            return Err(Error::security(format!(
                "chunk {} of message {} failed its integrity check",
                chunk.chunk_index, chunk.parent_msg_id
            )));
        }
        if chunk.chunk_index >= chunk.chunk_total {
            return Err(Error::protocol(format!(
                "chunk index {} is out of range (total {})",
                chunk.chunk_index, chunk.chunk_total
            )));
        }

        let parent_id = chunk.parent_msg_id;
        let total = chunk.chunk_total as usize;
        let index = chunk.chunk_index as usize;

        let slots = self
            .pending
            .entry(parent_id)
            .or_insert_with(|| vec![None; total]);

        if slots.len() != total {
            slots.resize(total, None);
        }
        slots[index] = Some(chunk);

        if slots.iter().all(|slot| slot.is_some()) {
            let slots = self.pending.remove(&parent_id).unwrap_or_default();
            let mut payload = Vec::new();
            for chunk in slots.into_iter().flatten() {
                payload.extend_from_slice(&chunk.data);
            }
            return Ok(Some(payload));
        }
        Ok(None)
    }

    /// Number of messages currently being reassembled.
    pub fn in_progress(&self) -> usize {
        self.pending.len()
    }
}

/// The default chunk size used by the messaging protocol.
pub fn default_chunk_size() -> usize {
    MESSAGE_CHUNK_SIZE
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn small_payload_is_not_split() {
        let chunks = split(b"hello", Uuid::now_v7(), 1024).unwrap();
        assert!(chunks.is_empty());
    }

    #[test]
    fn payload_is_split_into_the_expected_number_of_chunks() {
        let payload = vec![7u8; 2500];
        let chunks = split(&payload, Uuid::now_v7(), 1000).unwrap();
        assert_eq!(chunks.len(), 3);
        assert_eq!(chunks[0].chunk_total, 3);
        assert_eq!(chunks[2].chunk_index, 2);
        assert_eq!(chunks[1].data.len(), 1000);
        assert_eq!(chunks[2].data.len(), 500);
    }

    #[test]
    fn chunks_reassemble_into_the_original_payload() {
        let payload: Vec<u8> = (0..5000u32).map(|i| (i % 251) as u8).collect();
        let id = Uuid::now_v7();
        let chunks = split(&payload, id, 1024).unwrap();
        let mut assembler = ChunkAssembler::new();
        let mut result = None;
        for chunk in chunks {
            if let Some(complete) = assembler.push(chunk).unwrap() {
                result = Some(complete);
            }
        }
        assert_eq!(result.unwrap(), payload);
    }

    #[test]
    fn corrupted_chunk_is_rejected() {
        let id = Uuid::now_v7();
        let mut chunk = ChunkPayload::new(id, 0, 2, vec![1, 2, 3]);
        chunk.data[0] ^= 0xff;
        let mut assembler = ChunkAssembler::new();
        assert!(assembler.push(chunk).is_err());
    }

    #[test]
    fn incomplete_message_is_not_emitted() {
        let id = Uuid::now_v7();
        let mut assembler = ChunkAssembler::new();
        let chunk = ChunkPayload::new(id, 0, 2, vec![1, 2, 3]);
        assert!(assembler.push(chunk).unwrap().is_none());
        assert_eq!(assembler.in_progress(), 1);
    }

    #[test]
    fn chunk_payload_roundtrips_through_cbor() {
        let chunk = ChunkPayload::new(Uuid::now_v7(), 3, 7, vec![9; 100]);
        let encoded = chunk.encode().unwrap();
        let decoded = ChunkPayload::decode(&encoded).unwrap();
        assert_eq!(decoded, chunk);
    }
}
