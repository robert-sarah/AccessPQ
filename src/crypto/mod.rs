//! Cryptographic primitives used by AccessPQ.
//!
//! Every primitive here comes from a vetted upstream implementation; AccessPQ
//! never rolls its own. This module only wires them together and provides the
//! adaptive AEAD policy described in the specification (§4.2).

pub mod aead;
pub mod hash;
pub mod hybrid;
pub mod kdf;
pub mod random;

pub use aead::{AEAD_NONCE_LEN, AEAD_TAG_LEN, Aead, AeadAlgorithm};
pub use hash::{blake3_digest, blake3_file, sha256, sha256_hex, sha256_truncated};
pub use hybrid::{HybridHandshake, HybridKem, MLKEM768_CT_LEN, MLKEM768_EK_LEN, MLKEM768_SEED_LEN};
pub use kdf::{hkdf_expand, hkdf_extract_expand};
pub use random::{fill_random, random_array};
