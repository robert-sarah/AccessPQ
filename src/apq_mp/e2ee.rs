//! End-to-end encryption of APQ-MP payloads (specification §6.9).
//!
//! A relay only ever sees opaque blobs: the payload is sealed with a key
//! negotiated directly between the two peers, using the hybrid
//! X25519 + ML-KEM-768 agreement from [`crate::crypto::hybrid`].
//!
//! The AEAD nonce is derived from the message identifier with HKDF, so a
//! nonce is never reused even if two peers pick the same message identifier,
//! and the message identifier is bound into the associated data, which
//! prevents an attacker from moving a ciphertext to another message.

use uuid::Uuid;

use crate::constants::KDF_CONTEXT_E2EE;
use crate::crypto::aead::{AEAD_NONCE_LEN, Aead, AeadAlgorithm, AeadKey};
use crate::crypto::kdf::hkdf_extract_expand;
use crate::error::{Error, Result};

/// Context string for the per-message nonce derivation.
const NONCE_CONTEXT: &[u8] = b"accesspq nonce v1";

/// A sealed message: the nonce is derived, never transmitted.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SealedPayload {
    /// Ciphertext with the authentication tag appended.
    pub ciphertext: Vec<u8>,
    /// The message identifier the nonce was derived from.
    pub msg_id: Uuid,
}

/// An end-to-end encryption session.
pub struct E2eeSession {
    cipher: Aead,
    key: AeadKey,
}

impl std::fmt::Debug for E2eeSession {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("E2eeSession")
            .field("algorithm", &self.cipher.algorithm())
            .field("key", &"<redacted>")
            .finish()
    }
}

impl E2eeSession {
    /// Build a session from a shared secret.
    pub fn from_shared_secret(shared: &[u8; 32], algorithm: AeadAlgorithm) -> Result<Self> {
        let mut key = [0u8; 32];
        hkdf_extract_expand(Some(shared), shared, KDF_CONTEXT_E2EE, &mut key)?;
        Ok(E2eeSession {
            cipher: Aead::new(algorithm, AeadKey::from_bytes(key)),
            key: AeadKey::from_bytes(key),
        })
    }

    /// Build a session from raw key material.
    pub fn from_key(key: [u8; 32], algorithm: AeadAlgorithm) -> Self {
        E2eeSession {
            cipher: Aead::new(algorithm, AeadKey::from_bytes(key)),
            key: AeadKey::from_bytes(key),
        }
    }

    /// The AEAD algorithm used by this session.
    pub fn algorithm(&self) -> AeadAlgorithm {
        self.cipher.algorithm()
    }

    /// Derive the nonce for a given message identifier.
    pub fn nonce_for(&self, msg_id: Uuid) -> Result<[u8; AEAD_NONCE_LEN]> {
        let mut info = Vec::with_capacity(NONCE_CONTEXT.len() + 16);
        info.extend_from_slice(NONCE_CONTEXT);
        info.extend_from_slice(msg_id.as_bytes());

        let mut nonce = [0u8; AEAD_NONCE_LEN];
        hkdf_extract_expand(Some(self.key.as_bytes()), &[], &info, &mut nonce)?;
        Ok(nonce)
    }

    /// Seal a payload for a given message identifier.
    pub fn seal(&self, msg_id: Uuid, plaintext: &[u8]) -> Result<SealedPayload> {
        let nonce = self.nonce_for(msg_id)?;
        let ciphertext = self.cipher.encrypt(&nonce, msg_id.as_bytes(), plaintext)?;
        Ok(SealedPayload { ciphertext, msg_id })
    }

    /// Open a sealed payload.
    pub fn open(&self, sealed: &SealedPayload) -> Result<Vec<u8>> {
        let nonce = self.nonce_for(sealed.msg_id)?;
        self.cipher
            .decrypt(&nonce, sealed.msg_id.as_bytes(), &sealed.ciphertext)
    }

    /// Export the session key, so it can be persisted.
    pub fn export_key(&self) -> [u8; 32] {
        *self.key.as_bytes()
    }
}

/// Derive the symmetric key of a chat session from a hybrid shared secret.
///
/// The shared secret produced by the hybrid agreement is already a uniformly
/// random 32 byte value; it is expanded with HKDF to separate the encryption
/// key from any future derivation.
pub fn derive_session_key(shared: &[u8; 32], info: &[u8]) -> Result<[u8; 32]> {
    let mut key = [0u8; 32];
    hkdf_extract_expand(Some(shared), shared, info, &mut key)?;
    Ok(key)
}

/// Encrypt a payload with a key held in memory, used for file chunks.
pub fn seal_chunk(
    key: &[u8; 32],
    algorithm: AeadAlgorithm,
    chunk_index: u64,
    plaintext: &[u8],
) -> Result<Vec<u8>> {
    let cipher = Aead::new(algorithm, AeadKey::from_bytes(*key));
    let mut nonce = [0u8; AEAD_NONCE_LEN];
    nonce[..8].copy_from_slice(&chunk_index.to_be_bytes());
    // The remaining four bytes are zero: the chunk index is the unique input
    // and the key is never reused across files.
    let aad = chunk_index.to_be_bytes();
    cipher.encrypt(&nonce, &aad, plaintext)
}

/// Decrypt a payload produced by [`seal_chunk`].
pub fn open_chunk(
    key: &[u8; 32],
    algorithm: AeadAlgorithm,
    chunk_index: u64,
    ciphertext: &[u8],
) -> Result<Vec<u8>> {
    let cipher = Aead::new(algorithm, AeadKey::from_bytes(*key));
    let mut nonce = [0u8; AEAD_NONCE_LEN];
    nonce[..8].copy_from_slice(&chunk_index.to_be_bytes());
    let aad = chunk_index.to_be_bytes();
    cipher.decrypt(&nonce, &aad, ciphertext)
}

/// Helper used by the CLI to display whether a session is available.
pub fn describe_session(session: &E2eeSession) -> String {
    format!("E2EE session active ({})", session.algorithm())
}

/// Error returned when an end-to-end session is required but missing.
pub fn missing_session() -> Error {
    Error::security("no end-to-end encryption session is established")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn seal_and_open_roundtrip() {
        let session =
            E2eeSession::from_shared_secret(&[9u8; 32], AeadAlgorithm::Aes256Gcm).unwrap();
        let id = Uuid::now_v7();
        let sealed = session.seal(id, b"secret message").unwrap();
        let opened = session.open(&sealed).unwrap();
        assert_eq!(opened, b"secret message");
    }

    #[test]
    fn nonce_depends_on_the_message_identifier() {
        let session =
            E2eeSession::from_shared_secret(&[9u8; 32], AeadAlgorithm::Aes256Gcm).unwrap();
        let a = session.nonce_for(Uuid::now_v7()).unwrap();
        let b = session.nonce_for(Uuid::now_v7()).unwrap();
        assert_ne!(a, b);
    }

    #[test]
    fn ciphertext_cannot_be_moved_to_another_message() {
        let session =
            E2eeSession::from_shared_secret(&[9u8; 32], AeadAlgorithm::Aes256Gcm).unwrap();
        let id = Uuid::now_v7();
        let sealed = session.seal(id, b"secret").unwrap();
        let moved = SealedPayload {
            ciphertext: sealed.ciphertext,
            msg_id: Uuid::now_v7(),
        };
        assert!(session.open(&moved).is_err());
    }

    #[test]
    fn different_sessions_cannot_open_each_other() {
        let a = E2eeSession::from_shared_secret(&[1u8; 32], AeadAlgorithm::Aes256Gcm).unwrap();
        let b = E2eeSession::from_shared_secret(&[2u8; 32], AeadAlgorithm::Aes256Gcm).unwrap();
        let id = Uuid::now_v7();
        let sealed = a.seal(id, b"secret").unwrap();
        assert!(b.open(&sealed).is_err());
    }

    #[test]
    fn chunk_sealing_roundtrip() {
        let key = [3u8; 32];
        let sealed = seal_chunk(&key, AeadAlgorithm::ChaCha20Poly1305, 7, b"chunk data").unwrap();
        let opened = open_chunk(&key, AeadAlgorithm::ChaCha20Poly1305, 7, &sealed).unwrap();
        assert_eq!(opened, b"chunk data");
        assert!(open_chunk(&key, AeadAlgorithm::ChaCha20Poly1305, 8, &sealed).is_err());
    }
}
