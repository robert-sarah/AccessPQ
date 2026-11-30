//! File transfer control messages (specification §7.5).

use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::error::{Error, Result};

/// The `file_offer` message: the description of a file being sent.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileOffer {
    /// Unique identifier of the transfer.
    pub id: Uuid,
    /// Name of the file, as provided by the sender.
    pub name: String,
    /// Size of the file, in bytes.
    pub size: u64,
    /// Global hash of the file, `blake3:<hex>`.
    pub hash: String,
    /// Number of chunks the file is split into.
    pub chunks: u64,
    /// Size of each chunk, in bytes.
    pub chunk_size: u64,
    /// Whether the sender compresses the chunks.
    pub compressed: bool,
}

impl FileOffer {
    /// Build an offer.
    pub fn new(
        id: Uuid,
        name: impl Into<String>,
        size: u64,
        hash: impl Into<String>,
        chunks: u64,
        chunk_size: u64,
        compressed: bool,
    ) -> Self {
        FileOffer {
            id,
            name: name.into(),
            size,
            hash: hash.into(),
            chunks,
            chunk_size,
            compressed,
        }
    }

    /// Encode the offer as CBOR.
    pub fn encode(&self) -> Result<Vec<u8>> {
        let mut buffer = Vec::new();
        ciborium::into_writer(self, &mut buffer)
            .map_err(|e| Error::protocol(format!("cannot encode file offer: {e}")))?;
        Ok(buffer)
    }

    /// Decode a CBOR offer.
    pub fn decode(bytes: &[u8]) -> Result<Self> {
        ciborium::from_reader(bytes)
            .map_err(|e| Error::protocol(format!("cannot decode file offer: {e}")))
    }

    /// Validate the offer against the configured limits.
    pub fn validate(&self, max_file_size: u64, max_chunks: u64) -> Result<()> {
        if self.size > max_file_size {
            return Err(Error::security(format!(
                "the offered file is {} bytes, the limit is {max_file_size}",
                self.size
            )));
        }
        if self.chunks > max_chunks {
            return Err(Error::security(format!(
                "the offered file needs {} chunks, the limit is {max_chunks}",
                self.chunks
            )));
        }
        if self.chunks == 0 && self.size > 0 {
            return Err(Error::protocol(
                "the offer declares chunks but the file is not empty".to_string(),
            ));
        }
        crate::apq_ft::sanitize::sanitize_filename(&self.name)?;
        Ok(())
    }
}

/// The `file_end` message: the sender confirms the transfer is complete.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileEnd {
    /// Identifier of the transfer.
    pub id: Uuid,
    /// Whether the receiver verified the global hash.
    pub hash_verified: bool,
}

impl FileEnd {
    /// Build the message.
    pub fn new(id: Uuid, hash_verified: bool) -> Self {
        FileEnd { id, hash_verified }
    }

    /// Encode the message as CBOR.
    pub fn encode(&self) -> Result<Vec<u8>> {
        let mut buffer = Vec::new();
        ciborium::into_writer(self, &mut buffer)
            .map_err(|e| Error::protocol(format!("cannot encode file end: {e}")))?;
        Ok(buffer)
    }

    /// Decode a CBOR message.
    pub fn decode(bytes: &[u8]) -> Result<Self> {
        ciborium::from_reader(bytes)
            .map_err(|e| Error::protocol(format!("cannot decode file end: {e}")))
    }
}

/// A peer accepting or rejecting an offer.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileAccept {
    /// Identifier of the transfer.
    pub id: Uuid,
    /// Whether the offer was accepted.
    pub accepted: bool,
    /// Human readable reason when the offer was rejected.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    /// Resume token, when the receiver already has part of the file.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resume_token: Option<String>,
    /// The indices of the chunks that the receiver still needs.
    ///
    /// The list is empty when the transfer is new, and holds every chunk
    /// when the receiver has nothing. A transfer that was interrupted is
    /// resumed: the sender only sends the chunks that are missing.
    #[serde(default)]
    pub missing: Vec<u64>,
}

impl FileAccept {
    /// Build an acceptance.
    pub fn accepted(id: Uuid) -> Self {
        FileAccept {
            id,
            accepted: true,
            reason: None,
            resume_token: None,
            missing: Vec::new(),
        }
    }

    /// Build an acceptance that carries the chunks that are missing.
    pub fn accepted_with_missing(id: Uuid, missing: Vec<u64>) -> Self {
        FileAccept {
            id,
            accepted: true,
            reason: None,
            resume_token: None,
            missing,
        }
    }

    /// Build a rejection.
    pub fn rejected(id: Uuid, reason: impl Into<String>) -> Self {
        FileAccept {
            id,
            accepted: false,
            reason: Some(reason.into()),
            missing: Vec::new(),
            resume_token: None,
        }
    }

    /// Encode the message as CBOR.
    pub fn encode(&self) -> Result<Vec<u8>> {
        let mut buffer = Vec::new();
        ciborium::into_writer(self, &mut buffer)
            .map_err(|e| Error::protocol(format!("cannot encode file accept: {e}")))?;
        Ok(buffer)
    }

    /// Decode a CBOR message.
    pub fn decode(bytes: &[u8]) -> Result<Self> {
        ciborium::from_reader(bytes)
            .map_err(|e| Error::protocol(format!("cannot decode file accept: {e}")))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn offer_roundtrip() {
        let offer = FileOffer::new(
            Uuid::now_v7(),
            "rapport.pdf",
            10_485_760,
            "blake3:abcd",
            160,
            65_536,
            false,
        );
        let encoded = offer.encode().unwrap();
        let decoded = FileOffer::decode(&encoded).unwrap();
        assert_eq!(decoded, offer);
    }

    #[test]
    fn offer_rejects_oversized_files() {
        let offer = FileOffer::new(Uuid::now_v7(), "big.bin", 1000, "blake3:x", 1, 1000, false);
        assert!(offer.validate(100, 10).is_err());
        assert!(offer.validate(10_000, 10).is_ok());
    }

    #[test]
    fn offer_rejects_unsafe_names() {
        let offer = FileOffer::new(Uuid::now_v7(), "../escape", 10, "blake3:x", 1, 10, false);
        assert!(offer.validate(10_000, 10).is_err());
    }

    #[test]
    fn end_roundtrip() {
        let end = FileEnd::new(Uuid::now_v7(), true);
        let decoded = FileEnd::decode(&end.encode().unwrap()).unwrap();
        assert_eq!(decoded, end);
    }

    #[test]
    fn accept_roundtrip() {
        let accept = FileAccept::accepted(Uuid::now_v7());
        let decoded = FileAccept::decode(&accept.encode().unwrap()).unwrap();
        assert_eq!(decoded, accept);
    }
}
