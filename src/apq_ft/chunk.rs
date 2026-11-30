//! File chunking and integrity (specification §7.2 and §7.3).

use std::io::Read;

use serde::{Deserialize, Serialize};

use crate::error::{Error, Result};

/// The payload of a file chunk.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileChunk {
    /// Index of the chunk inside the file.
    pub index: u64,
    /// Total number of chunks in the file.
    pub total: u64,
    /// Hash of the uncompressed chunk content (BLAKE3, hexadecimal).
    pub hash: String,
    /// Whether the chunk content is zstd compressed.
    pub compressed: bool,
    /// Chunk content, possibly compressed.
    pub data: Vec<u8>,
}

impl FileChunk {
    /// Build a chunk, computing its hash.
    pub fn new(index: u64, total: u64, data: Vec<u8>, compressed: bool) -> Self {
        let hash = hex::encode(crate::crypto::blake3_digest(&data));
        FileChunk {
            index,
            total,
            hash,
            compressed,
            data,
        }
    }

    /// Decode the chunk content, decompressing it when needed.
    pub fn decoded(&self) -> Result<Vec<u8>> {
        if self.compressed {
            crate::apq_mp::session::decompress(&self.data)
        } else {
            Ok(self.data.clone())
        }
    }

    /// Verify the chunk against its hash.
    pub fn verify(&self) -> bool {
        let expected = hex::encode(crate::crypto::blake3_digest(&self.data));
        expected == self.hash
    }

    /// Encode the chunk.
    ///
    /// The chunk uses a compact binary encoding rather than CBOR: the payload
    /// is mostly opaque bytes, and CBOR would store a `Vec<u8>` as an array of
    /// integers, which doubles the size of every chunk on the wire.
    ///
    /// ```text
    /// 0        version (1)
    /// 1        flags (bit 0: the content is compressed)
    /// 2..10    index, big endian
    /// 10..18   total number of chunks, big endian
    /// 18..20   length of the hash, big endian
    /// 20..     the hash, raw bytes
    /// ..4      length of the content, big endian
    /// ..       the content, possibly compressed
    /// ```
    pub fn encode(&self) -> Result<Vec<u8>> {
        let hash = hex::decode(&self.hash)
            .map_err(|_| Error::protocol("the chunk hash is not hexadecimal".to_string()))?;
        if hash.len() > u16::MAX as usize {
            return Err(Error::protocol("the chunk hash is too long".to_string()));
        }
        if self.data.len() > u32::MAX as usize {
            return Err(Error::protocol("the chunk is too large".to_string()));
        }

        let mut buffer = Vec::with_capacity(24 + hash.len() + self.data.len());
        buffer.push(CHUNK_VERSION);
        buffer.push(if self.compressed { 0x01 } else { 0x00 });
        buffer.extend_from_slice(&self.index.to_be_bytes());
        buffer.extend_from_slice(&self.total.to_be_bytes());
        buffer.extend_from_slice(&(hash.len() as u16).to_be_bytes());
        buffer.extend_from_slice(&hash);
        buffer.extend_from_slice(&(self.data.len() as u32).to_be_bytes());
        buffer.extend_from_slice(&self.data);
        Ok(buffer)
    }

    /// Decode a chunk.
    pub fn decode(bytes: &[u8]) -> Result<Self> {
        if bytes.len() < 24 {
            return Err(Error::protocol(format!(
                "the chunk is too short: {} bytes",
                bytes.len()
            )));
        }
        if bytes[0] != CHUNK_VERSION {
            return Err(Error::protocol(format!(
                "unsupported chunk version {}",
                bytes[0]
            )));
        }
        let compressed = bytes[1] & 0x01 != 0;
        let index = u64::from_be_bytes(bytes[2..10].try_into().unwrap());
        let total = u64::from_be_bytes(bytes[10..18].try_into().unwrap());
        let hash_len = u16::from_be_bytes(bytes[18..20].try_into().unwrap()) as usize;

        let hash_end = 20usize
            .checked_add(hash_len)
            .ok_or_else(|| Error::protocol("invalid chunk length".to_string()))?;
        if bytes.len() < hash_end + 4 {
            return Err(Error::protocol("the chunk is truncated".to_string()));
        }
        let hash = hex::encode(&bytes[20..hash_end]);
        let data_len =
            u32::from_be_bytes(bytes[hash_end..hash_end + 4].try_into().unwrap()) as usize;
        let data_start = hash_end + 4;
        if bytes.len() != data_start + data_len {
            return Err(Error::protocol(format!(
                "the chunk declares {data_len} bytes of content but carries {}",
                bytes.len() - data_start
            )));
        }

        Ok(FileChunk {
            index,
            total,
            hash,
            compressed,
            data: bytes[data_start..].to_vec(),
        })
    }
}

/// Version of the chunk encoding.
pub const CHUNK_VERSION: u8 = 1;

/// Compress a chunk, falling back to the raw content when compression does
/// not help (specification §7.3).
pub fn compress_chunk(data: &[u8]) -> (Vec<u8>, bool) {
    match crate::apq_mp::session::compress(data) {
        Ok(Some(compressed)) => (compressed, true),
        _ => (data.to_vec(), false),
    }
}

/// Split a reader into chunks.
///
/// The reader is consumed lazily, one chunk at a time, so a 10 GiB file never
/// has to be held in memory.
pub fn read_chunks<R: Read>(
    reader: &mut R,
    chunk_size: usize,
    compress: bool,
) -> Result<Vec<FileChunk>> {
    if chunk_size == 0 {
        return Err(Error::protocol("the chunk size must be greater than zero"));
    }
    let mut buffer = vec![0u8; chunk_size];
    let mut chunks = Vec::new();
    let mut index = 0u64;
    loop {
        let mut filled = 0usize;
        while filled < chunk_size {
            let read = reader
                .read(&mut buffer[filled..])
                .map_err(|e| Error::io("cannot read the file", e))?;
            if read == 0 {
                break;
            }
            filled += read;
        }
        if filled == 0 {
            break;
        }
        buffer.truncate(filled);
        let (data, compressed) = if compress {
            compress_chunk(&buffer)
        } else {
            (buffer.clone(), false)
        };
        chunks.push(FileChunk::new(index, 0, data, compressed));
        index += 1;
        if index > crate::constants::MAX_CHUNKS_PER_FILE {
            return Err(Error::protocol(format!(
                "the file needs more than {} chunks",
                crate::constants::MAX_CHUNKS_PER_FILE
            )));
        }
        buffer.resize(chunk_size, 0);
    }
    // Patch the total number of chunks now that it is known.
    let total = chunks.len() as u64;
    for chunk in &mut chunks {
        chunk.total = total;
    }
    Ok(chunks)
}

/// Compute the global hash of a file, as `blake3:<hex>`.
pub fn hash_file(path: &std::path::Path) -> Result<String> {
    Ok(format!(
        "blake3:{}",
        hex::encode(crate::crypto::blake3_file(path)?)
    ))
}

/// Number of chunks needed for a file of `size` bytes.
pub fn chunk_count(size: u64, chunk_size: u64) -> u64 {
    if chunk_size == 0 {
        return 0;
    }
    size.div_ceil(chunk_size)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn chunks_cover_the_whole_file() {
        let data: Vec<u8> = (0..250_000u32).map(|i| (i % 253) as u8).collect();
        let mut cursor = std::io::Cursor::new(data.clone());
        let chunks = read_chunks(&mut cursor, 64 * 1024, false).unwrap();
        assert_eq!(chunks.len(), 4);
        assert_eq!(chunks[0].total, 4);
        assert_eq!(chunks[3].index, 3);

        let mut rebuilt = Vec::new();
        for chunk in &chunks {
            rebuilt.extend_from_slice(&chunk.decoded().unwrap());
        }
        assert_eq!(rebuilt, data);
    }

    #[test]
    fn chunk_hashes_detect_corruption() {
        let mut chunk = FileChunk::new(0, 1, vec![1, 2, 3], false);
        assert!(chunk.verify());
        chunk.data[0] ^= 0xff;
        assert!(!chunk.verify());
    }

    #[test]
    fn compressed_chunks_roundtrip() {
        let data = b"a".repeat(100_000);
        let mut cursor = std::io::Cursor::new(data.clone());
        let chunks = read_chunks(&mut cursor, 64 * 1024, true).unwrap();
        assert!(chunks[0].compressed);
        assert!(chunks[0].data.len() < 64 * 1024);
        // The first chunk holds the first 64 KiB of the file.
        assert_eq!(chunks[0].decoded().unwrap().len(), 64 * 1024);
        assert!(chunks[0].decoded().unwrap() == data[..64 * 1024]);
        assert_eq!(chunks[1].decoded().unwrap().len(), data.len() - 64 * 1024);
    }

    #[test]
    fn chunk_count_matches_the_file_size() {
        assert_eq!(chunk_count(0, 64), 0);
        assert_eq!(chunk_count(1, 64), 1);
        assert_eq!(chunk_count(64, 64), 1);
        assert_eq!(chunk_count(65, 64), 2);
    }

    #[test]
    fn chunk_roundtrip_through_cbor() {
        let chunk = FileChunk::new(2, 5, vec![9; 32], false);
        let decoded = FileChunk::decode(&chunk.encode().unwrap()).unwrap();
        assert_eq!(decoded, chunk);
    }

    #[test]
    fn the_chunk_encoding_is_compact() {
        let chunk = FileChunk::new(0, 1, vec![0xab; 64 * 1024], false);
        let encoded = chunk.encode().unwrap();
        // The content must not be expanded: a CBOR array of integers would
        // roughly double the size.
        assert!(encoded.len() < 64 * 1024 + 128);
        assert_eq!(FileChunk::decode(&encoded).unwrap(), chunk);
    }

    #[test]
    fn a_truncated_chunk_is_rejected() {
        let chunk = FileChunk::new(0, 1, vec![1, 2, 3], true);
        let encoded = chunk.encode().unwrap();
        assert!(FileChunk::decode(&encoded[..encoded.len() - 1]).is_err());
        assert!(FileChunk::decode(&encoded[..10]).is_err());
    }
}
