//! APQ-FT — the AccessPQ File Transfer protocol.
//!
//! APQ-FT transfers files over QUIC using parallel unidirectional streams.
//! Each chunk is hashed with BLAKE3, the whole file is hashed with BLAKE3,
//! and the transfer can be resumed after an interruption thanks to a
//! crash-safe bit-vector of the chunks already received.
//!
//! See `docs/apq-ft.md` for the full specification.

pub mod chunk;
pub mod offer;
pub mod resume;
pub mod sanitize;

pub use chunk::{FileChunk, chunk_count, compress_chunk, hash_file, read_chunks};
pub use offer::{FileAccept, FileEnd, FileOffer};
pub use resume::ResumeState;
pub use sanitize::{resolve_in_directory, sanitize_filename, sanitize_relative_path};
