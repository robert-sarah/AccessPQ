//! Crash-safe resume state for file transfers (specification §7.6).
//!
//! The state is a bit-vector recording which chunks have been received. It is
//! persisted atomically: the new state is written to a temporary file in the
//! same directory, `fsync`ed, then renamed over the previous one. A crash
//! therefore leaves either the previous state or the new one, never a
//! corrupted file.

use std::path::{Path, PathBuf};

use uuid::Uuid;

use crate::error::{Error, Result};

/// Magic bytes of a resume file.
pub const RESUME_MAGIC: [u8; 4] = *b"APQR";

/// Version of the resume file format.
pub const RESUME_VERSION: u8 = 1;

/// The persisted state of an interrupted transfer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResumeState {
    /// Identifier of the transfer.
    pub id: Uuid,
    /// Name of the file.
    pub name: String,
    /// Size of the file, in bytes.
    pub size: u64,
    /// Global hash of the file, `blake3:<hex>`.
    pub hash: String,
    /// Number of chunks in the file.
    pub chunk_count: u64,
    /// Size of each chunk, in bytes.
    pub chunk_size: u64,
    /// Which chunks have been received.
    bitmap: Vec<u8>,
}

impl ResumeState {
    /// Create a fresh state for a transfer.
    pub fn new(
        id: Uuid,
        name: impl Into<String>,
        size: u64,
        hash: impl Into<String>,
        chunk_count: u64,
        chunk_size: u64,
    ) -> Self {
        let bytes = (chunk_count as usize).div_ceil(8);
        ResumeState {
            id,
            name: name.into(),
            size,
            hash: hash.into(),
            chunk_count,
            chunk_size,
            bitmap: vec![0u8; bytes],
        }
    }

    /// Whether the chunk has been received.
    pub fn is_received(&self, index: u64) -> bool {
        let byte = (index / 8) as usize;
        if byte >= self.bitmap.len() {
            return false;
        }
        self.bitmap[byte] & (1u8 << (index % 8)) != 0
    }

    /// Mark a chunk as received. Returns `true` when it was not already.
    pub fn mark_received(&mut self, index: u64) -> bool {
        if index >= self.chunk_count {
            return false;
        }
        let byte = (index / 8) as usize;
        if byte >= self.bitmap.len() {
            return false;
        }
        let mask = 1u8 << (index % 8);
        if self.bitmap[byte] & mask != 0 {
            return false;
        }
        self.bitmap[byte] |= mask;
        true
    }

    /// Number of chunks received so far.
    pub fn received_count(&self) -> u64 {
        let mut count = 0u64;
        for byte in &self.bitmap {
            count += byte.count_ones() as u64;
        }
        count
    }

    /// Whether every chunk has been received.
    pub fn is_complete(&self) -> bool {
        self.chunk_count == 0 || self.received_count() == self.chunk_count
    }

    /// The indices of the chunks that are still missing.
    pub fn missing(&self) -> Vec<u64> {
        (0..self.chunk_count)
            .filter(|i| !self.is_received(*i))
            .collect()
    }

    /// Check that the state describes the file of an offer.
    ///
    /// A state that describes another file — a stale file, or a file that
    /// was replaced — is refused: the chunks it holds would be written at
    /// the wrong offsets, and the file would be corrupted.
    pub fn matches(&self, size: u64, hash: &str, chunk_count: u64, chunk_size: u64) -> bool {
        self.size == size
            && self.hash == hash
            && self.chunk_count == chunk_count
            && self.chunk_size == chunk_size
    }

    /// Completion ratio, between 0 and 1.
    pub fn progress(&self) -> f64 {
        if self.chunk_count == 0 {
            return 1.0;
        }
        self.received_count() as f64 / self.chunk_count as f64
    }

    /// Serialise the state.
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(128 + self.name.len() + self.bitmap.len());
        out.extend_from_slice(&RESUME_MAGIC);
        out.push(RESUME_VERSION);
        out.extend_from_slice(self.id.as_bytes());
        out.extend_from_slice(&self.size.to_be_bytes());
        out.extend_from_slice(&self.chunk_count.to_be_bytes());
        out.extend_from_slice(&self.chunk_size.to_be_bytes());
        let name = self.name.as_bytes();
        out.extend_from_slice(&(name.len() as u16).to_be_bytes());
        out.extend_from_slice(name);
        let hash = self.hash.as_bytes();
        out.extend_from_slice(&(hash.len() as u16).to_be_bytes());
        out.extend_from_slice(hash);
        out.extend_from_slice(&(self.bitmap.len() as u64).to_be_bytes());
        out.extend_from_slice(&self.bitmap);

        // Integrity: SHA-256 over everything written so far.
        let digest = crate::crypto::sha256(&out);
        out.extend_from_slice(&digest);
        out
    }

    /// Deserialise a state, verifying its integrity.
    pub fn decode(bytes: &[u8]) -> Result<Self> {
        if bytes.len() < 4 + 1 + 16 + 8 * 3 {
            return Err(Error::protocol("the resume file is truncated"));
        }
        if bytes[0..4] != RESUME_MAGIC {
            return Err(Error::protocol("invalid resume file magic"));
        }
        if bytes[4] != RESUME_VERSION {
            return Err(Error::protocol(format!(
                "unsupported resume file version {}",
                bytes[4]
            )));
        }
        let content_len = bytes.len() - 32;
        let expected = crate::crypto::sha256(&bytes[..content_len]);
        if expected[..] != bytes[content_len..] {
            return Err(Error::security(
                "the resume file failed its integrity check",
            ));
        }

        let mut offset = 5usize;
        let mut id_bytes = [0u8; 16];
        id_bytes.copy_from_slice(&bytes[offset..offset + 16]);
        offset += 16;
        let id = Uuid::from_bytes(id_bytes);

        let size = read_u64(bytes, &mut offset)?;
        let chunk_count = read_u64(bytes, &mut offset)?;
        let chunk_size = read_u64(bytes, &mut offset)?;

        // Every field is bounded by the bytes that are left: a truncated
        // file, or a file that was crafted, is refused and never panics.
        let name_len = read_u16(bytes, &mut offset)? as usize;
        let name_bytes = read_bytes(bytes, &mut offset, name_len)?;
        let name = String::from_utf8(name_bytes.to_vec())
            .map_err(|_| Error::protocol("the resume file holds an invalid name"))?;

        let hash_len = read_u16(bytes, &mut offset)? as usize;
        let hash_bytes = read_bytes(bytes, &mut offset, hash_len)?;
        let hash = String::from_utf8(hash_bytes.to_vec())
            .map_err(|_| Error::protocol("the resume file holds an invalid hash"))?;

        let bitmap_len = read_u64(bytes, &mut offset)? as usize;
        let bitmap = read_bytes(bytes, &mut offset, bitmap_len)?.to_vec();

        Ok(ResumeState {
            id,
            name,
            size,
            hash,
            chunk_count,
            chunk_size,
            bitmap,
        })
    }

    /// Persist the state atomically.
    pub fn save(&self, path: &Path) -> Result<()> {
        crate::util::atomic_write(path, &self.encode())
    }

    /// Load a state from disk.
    pub fn load(path: &Path) -> Result<Self> {
        let bytes = crate::util::read_file(path)?;
        ResumeState::decode(&bytes)
    }

    /// The default path of the resume file for a transfer.
    pub fn path_for(resume_dir: &Path, id: Uuid) -> PathBuf {
        resume_dir.join(format!("{id}.resume"))
    }
}

/// Read a field of `length` bytes, and check that it is there.
fn read_bytes<'a>(bytes: &'a [u8], offset: &mut usize, length: usize) -> Result<&'a [u8]> {
    let end = offset
        .checked_add(length)
        .ok_or_else(|| Error::protocol("the resume file is truncated"))?;
    if end > bytes.len() {
        return Err(Error::protocol(format!(
            "the resume file is truncated: {length} bytes were announced at the offset {offset}"
        )));
    }
    let field = &bytes[*offset..end];
    *offset = end;
    Ok(field)
}

fn read_u64(bytes: &[u8], offset: &mut usize) -> Result<u64> {
    let slice = bytes
        .get(*offset..*offset + 8)
        .ok_or_else(|| Error::protocol("the resume file is truncated"))?;
    *offset += 8;
    Ok(u64::from_be_bytes(slice.try_into().unwrap()))
}

fn read_u16(bytes: &[u8], offset: &mut usize) -> Result<u16> {
    let slice = bytes
        .get(*offset..*offset + 2)
        .ok_or_else(|| Error::protocol("the resume file is truncated"))?;
    *offset += 2;
    Ok(u16::from_be_bytes(slice.try_into().unwrap()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tracks_received_chunks() {
        let mut state = ResumeState::new(Uuid::now_v7(), "a.bin", 300, "blake3:x", 3, 100);
        assert!(state.mark_received(0));
        assert!(!state.mark_received(0));
        assert!(state.mark_received(2));
        assert_eq!(state.received_count(), 2);
        assert_eq!(state.missing(), vec![1]);
        assert!(!state.is_complete());
        assert!((state.progress() - 2.0 / 3.0).abs() < 1e-9);
    }

    #[test]
    fn roundtrip_through_bytes() {
        let mut state = ResumeState::new(Uuid::now_v7(), "a.bin", 300, "blake3:x", 3, 100);
        state.mark_received(1);
        let encoded = state.encode();
        let decoded = ResumeState::decode(&encoded).unwrap();
        assert_eq!(decoded, state);
        assert!(decoded.is_received(1));
        assert!(!decoded.is_received(0));
    }

    #[test]
    fn corrupted_state_is_rejected() {
        let state = ResumeState::new(Uuid::now_v7(), "a.bin", 300, "blake3:x", 3, 100);
        let mut encoded = state.encode();
        let idx = encoded.len() - 40;
        encoded[idx] ^= 0xff;
        assert!(ResumeState::decode(&encoded).is_err());
    }

    #[test]
    fn state_is_saved_and_loaded_atomically() {
        let dir = tempfile::tempdir().unwrap();
        let path = ResumeState::path_for(dir.path(), Uuid::now_v7());
        let mut state = ResumeState::new(Uuid::now_v7(), "a.bin", 300, "blake3:x", 3, 100);
        state.mark_received(0);
        state.save(&path).unwrap();
        let loaded = ResumeState::load(&path).unwrap();
        assert_eq!(loaded.received_count(), 1);
        // No temporary file is left behind.
        let leftovers: Vec<_> = std::fs::read_dir(dir.path())
            .unwrap()
            .filter_map(|e| e.ok())
            .filter(|e| e.file_name().to_string_lossy().contains(".tmp."))
            .collect();
        assert!(leftovers.is_empty());
    }

    /// A state that announces a field longer than the file is refused.
    ///
    /// The bytes come from the disk: a truncated file, or a file that was
    /// crafted, must never panic the process. This input was found by the
    /// fuzzer.
    #[test]
    fn a_truncated_state_is_refused_and_never_panics() {
        let input: &[u8] = &[
            0x41, 0x50, 0x51, 0x52, 0x01, 0x00, 0x00, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x34,
            0x34, 0x34, 0x34, 0x34, 0x34, 0x34, 0x34, 0x34, 0x34, 0x34, 0x34, 0x34, 0x34, 0x34,
            0x34, 0x34, 0x34, 0x34, 0x34, 0x34, 0x34, 0x34, 0x34, 0x34, 0x34, 0x34, 0x34, 0x34,
            0x34, 0x34, 0x34, 0x34, 0x34, 0x34, 0x34, 0x34, 0x34, 0x34, 0x54, 0x7b, 0xba, 0x91,
            0x88, 0x01, 0xb8, 0x80, 0x1f, 0x1a, 0xa6, 0x9f, 0x46, 0x7b, 0x6b, 0x39, 0x6b, 0xa3,
            0x8f, 0xab, 0x08, 0x2f, 0x0e, 0x08, 0xa5, 0x87, 0xea, 0x04, 0x9c, 0x53, 0x53, 0x86,
        ];
        // The decoder refuses the file, and it does not panic.
        assert!(ResumeState::decode(input).is_err());
    }

    #[test]
    fn a_stale_state_is_refused() {
        let dir = tempfile::tempdir().unwrap();
        let state = ResumeState::new(Uuid::now_v7(), "file.bin", 1024, "blake3:aaaa", 4, 256);
        state.save(&dir.path().join("state.resume")).unwrap();

        let loaded = ResumeState::load(&dir.path().join("state.resume")).unwrap();
        // The state describes the very file it was written for.
        assert!(loaded.matches(1024, "blake3:aaaa", 4, 256));
        // It does not describe another file.
        assert!(!loaded.matches(2048, "blake3:aaaa", 4, 256));
        assert!(!loaded.matches(1024, "blake3:bbbb", 4, 256));
        assert!(!loaded.matches(1024, "blake3:aaaa", 8, 256));
        assert!(!loaded.matches(1024, "blake3:aaaa", 4, 512));
    }
}
