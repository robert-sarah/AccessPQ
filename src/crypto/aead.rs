//! Adaptive AEAD selection.
//!
//! Specification §4.2: use AES-256-GCM when the CPU exposes AES-NI and
//! PCLMULQDQ, otherwise fall back to ChaCha20-Poly1305. The selection can be
//! overridden explicitly with `--aead aes-gcm|chacha20|auto`.
//!
//! Both ciphers are used with a 96-bit nonce and a 128-bit tag. Nonces are
//! never reused: the caller derives them from a counter or from a unique
//! message identifier (see [`crate::apq_mp::e2ee`]).

use aes_gcm::aead::{Aead as AeadTrait, Payload};
use aes_gcm::{Aes256Gcm, KeyInit};
use chacha20poly1305::ChaCha20Poly1305;
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::error::{Error, Result};

/// Length of the AEAD nonce, in bytes (96 bits, the standard for both ciphers).
pub const AEAD_NONCE_LEN: usize = 12;

/// Length of the AEAD authentication tag, in bytes.
pub const AEAD_TAG_LEN: usize = 16;

/// Length of the symmetric key, in bytes.
pub const AEAD_KEY_LEN: usize = 32;

/// Supported application layer AEAD algorithms.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, Hash, clap::ValueEnum, serde::Serialize, serde::Deserialize,
)]
#[serde(rename_all = "kebab-case")]
pub enum AeadAlgorithm {
    /// AES-256-GCM. Fastest on CPUs with AES-NI.
    Aes256Gcm,
    /// ChaCha20-Poly1305. Fastest on CPUs without AES-NI.
    ChaCha20Poly1305,
}

impl std::fmt::Display for AeadAlgorithm {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            AeadAlgorithm::Aes256Gcm => "aes-256-gcm",
            AeadAlgorithm::ChaCha20Poly1305 => "chacha20-poly1305",
        })
    }
}

impl AeadAlgorithm {
    /// Parse the textual representation used on the command line.
    ///
    /// `auto` resolves to the algorithm best suited to the current CPU.
    pub fn parse(value: &str) -> Result<Self> {
        match value.to_ascii_lowercase().replace('_', "-").as_str() {
            "auto" | "detect" => Ok(AeadAlgorithm::detect()),
            "aes" | "aes-gcm" | "aes-256-gcm" | "aead-gcm" => Ok(AeadAlgorithm::Aes256Gcm),
            "chacha" | "chacha20" | "chacha20-poly1305" => Ok(AeadAlgorithm::ChaCha20Poly1305),
            other => Err(Error::config(format!("unknown AEAD algorithm: {other}"))),
        }
    }

    /// Human readable name.
    pub fn as_str(self) -> &'static str {
        match self {
            AeadAlgorithm::Aes256Gcm => "AES-256-GCM",
            AeadAlgorithm::ChaCha20Poly1305 => "ChaCha20-Poly1305",
        }
    }

    /// Select the algorithm appropriate for the current CPU.
    ///
    /// Returns [`AeadAlgorithm::Aes256Gcm`] when the processor implements both
    /// AES-NI (hardware AES) and PCLMULQDQ (carry-less multiplication, used by
    /// the GCM GHASH path), otherwise [`AeadAlgorithm::ChaCha20Poly1305`].
    pub fn detect() -> Self {
        if Self::aes_ni_available() {
            AeadAlgorithm::Aes256Gcm
        } else {
            AeadAlgorithm::ChaCha20Poly1305
        }
    }

    /// Whether the CPU provides the AES-GCM hardware acceleration.
    pub fn aes_ni_available() -> bool {
        #[cfg(target_arch = "x86_64")]
        {
            std::is_x86_feature_detected!("aes") && std::is_x86_feature_detected!("pclmulqdq")
        }
        #[cfg(target_arch = "aarch64")]
        {
            // AArch64 mandates the AES and PMULL extensions: the
            // acceleration is always there.
            true
        }
        #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
        {
            false
        }
    }
}

/// A symmetric key that is wiped from memory when dropped.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct AeadKey([u8; AEAD_KEY_LEN]);

impl AeadKey {
    /// Wrap raw key material.
    pub fn from_bytes(bytes: [u8; AEAD_KEY_LEN]) -> Self {
        AeadKey(bytes)
    }

    /// Generate a fresh key from the system CSPRNG.
    pub fn generate() -> Self {
        AeadKey(crate::crypto::random::random_array::<AEAD_KEY_LEN>())
    }

    /// Borrow the raw key material.
    pub fn as_bytes(&self) -> &[u8; AEAD_KEY_LEN] {
        &self.0
    }
}

impl std::fmt::Debug for AeadKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("AeadKey(<redacted>)")
    }
}

/// An AEAD cipher bound to a key and an algorithm.
pub struct Aead {
    algorithm: AeadAlgorithm,
    key: AeadKey,
}

impl std::fmt::Debug for Aead {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Aead")
            .field("algorithm", &self.algorithm)
            .field("key", &"<redacted>")
            .finish()
    }
}

impl Aead {
    /// Build a cipher from a key.
    pub fn new(algorithm: AeadAlgorithm, key: AeadKey) -> Self {
        Aead { algorithm, key }
    }

    /// Build a cipher from raw key material.
    pub fn from_bytes(algorithm: AeadAlgorithm, bytes: [u8; AEAD_KEY_LEN]) -> Self {
        Aead::new(algorithm, AeadKey::from_bytes(bytes))
    }

    /// The algorithm backing this cipher.
    pub fn algorithm(&self) -> AeadAlgorithm {
        self.algorithm
    }

    /// Encrypt `plaintext`, authenticating `aad`.
    ///
    /// The returned buffer is `plaintext.len() + 16` bytes: the ciphertext
    /// followed by the authentication tag.
    pub fn encrypt(
        &self,
        nonce: &[u8; AEAD_NONCE_LEN],
        aad: &[u8],
        plaintext: &[u8],
    ) -> Result<Vec<u8>> {
        match self.algorithm {
            AeadAlgorithm::Aes256Gcm => {
                let cipher = Aes256Gcm::new_from_slice(self.key.as_bytes())
                    .map_err(|_| Error::crypto("invalid AES-256-GCM key length"))?;
                let n = aes_gcm::Nonce::from(*nonce);
                cipher
                    .encrypt(
                        &n,
                        Payload {
                            msg: plaintext,
                            aad,
                        },
                    )
                    .map_err(|_| Error::crypto("AES-256-GCM encryption failed"))
            }
            AeadAlgorithm::ChaCha20Poly1305 => {
                let cipher = ChaCha20Poly1305::new_from_slice(self.key.as_bytes())
                    .map_err(|_| Error::crypto("invalid ChaCha20-Poly1305 key length"))?;
                let n = chacha20poly1305::Nonce::from(*nonce);
                cipher
                    .encrypt(
                        &n,
                        Payload {
                            msg: plaintext,
                            aad,
                        },
                    )
                    .map_err(|_| Error::crypto("ChaCha20-Poly1305 encryption failed"))
            }
        }
    }

    /// Decrypt and verify `ciphertext`.
    pub fn decrypt(
        &self,
        nonce: &[u8; AEAD_NONCE_LEN],
        aad: &[u8],
        ciphertext: &[u8],
    ) -> Result<Vec<u8>> {
        if ciphertext.len() < AEAD_TAG_LEN {
            return Err(Error::crypto(
                "ciphertext shorter than the authentication tag",
            ));
        }
        match self.algorithm {
            AeadAlgorithm::Aes256Gcm => {
                let cipher = Aes256Gcm::new_from_slice(self.key.as_bytes())
                    .map_err(|_| Error::crypto("invalid AES-256-GCM key length"))?;
                let n = aes_gcm::Nonce::from(*nonce);
                cipher
                    .decrypt(
                        &n,
                        Payload {
                            msg: ciphertext,
                            aad,
                        },
                    )
                    .map_err(|_| Error::crypto("AES-256-GCM authentication failed"))
            }
            AeadAlgorithm::ChaCha20Poly1305 => {
                let cipher = ChaCha20Poly1305::new_from_slice(self.key.as_bytes())
                    .map_err(|_| Error::crypto("invalid ChaCha20-Poly1305 key length"))?;
                let n = chacha20poly1305::Nonce::from(*nonce);
                cipher
                    .decrypt(
                        &n,
                        Payload {
                            msg: ciphertext,
                            aad,
                        },
                    )
                    .map_err(|_| Error::crypto("ChaCha20-Poly1305 authentication failed"))
            }
        }
    }

    /// Encrypt a buffer in place, appending the authentication tag.
    pub fn encrypt_in_place(
        &self,
        nonce: &[u8; AEAD_NONCE_LEN],
        aad: &[u8],
        buffer: &mut Vec<u8>,
    ) -> Result<()> {
        let out = self.encrypt(nonce, aad, buffer)?;
        *buffer = out;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn roundtrip(algorithm: AeadAlgorithm) {
        let key = AeadKey::generate();
        let cipher = Aead::new(algorithm, key);
        let nonce = [7u8; AEAD_NONCE_LEN];
        let aad = b"header";
        let plaintext = b"the quick brown fox jumps over the lazy dog";

        let ciphertext = cipher.encrypt(&nonce, aad, plaintext).unwrap();
        assert_eq!(ciphertext.len(), plaintext.len() + AEAD_TAG_LEN);
        assert_ne!(ciphertext.as_slice(), plaintext);

        let recovered = cipher.decrypt(&nonce, aad, &ciphertext).unwrap();
        assert_eq!(recovered, plaintext);
    }

    #[test]
    fn aes_gcm_roundtrip() {
        roundtrip(AeadAlgorithm::Aes256Gcm);
    }

    #[test]
    fn chacha_roundtrip() {
        roundtrip(AeadAlgorithm::ChaCha20Poly1305);
    }

    #[test]
    fn tampered_ciphertext_is_rejected() {
        let cipher = Aead::new(AeadAlgorithm::Aes256Gcm, AeadKey::generate());
        let nonce = [1u8; AEAD_NONCE_LEN];
        let mut ciphertext = cipher.encrypt(&nonce, b"aad", b"payload").unwrap();
        ciphertext[0] ^= 0xff;
        assert!(cipher.decrypt(&nonce, b"aad", &ciphertext).is_err());
    }

    #[test]
    fn wrong_aad_is_rejected() {
        let cipher = Aead::new(AeadAlgorithm::Aes256Gcm, AeadKey::generate());
        let nonce = [1u8; AEAD_NONCE_LEN];
        let ciphertext = cipher.encrypt(&nonce, b"aad", b"payload").unwrap();
        assert!(cipher.decrypt(&nonce, b"other", &ciphertext).is_err());
    }

    #[test]
    fn wrong_key_is_rejected() {
        let cipher = Aead::new(AeadAlgorithm::Aes256Gcm, AeadKey::generate());
        let other = Aead::new(AeadAlgorithm::Aes256Gcm, AeadKey::generate());
        let nonce = [1u8; AEAD_NONCE_LEN];
        let ciphertext = cipher.encrypt(&nonce, b"aad", b"payload").unwrap();
        assert!(other.decrypt(&nonce, b"aad", &ciphertext).is_err());
    }

    #[test]
    fn detection_matches_hardware() {
        let detected = AeadAlgorithm::detect();
        if AeadAlgorithm::aes_ni_available() {
            assert_eq!(detected, AeadAlgorithm::Aes256Gcm);
        } else {
            assert_eq!(detected, AeadAlgorithm::ChaCha20Poly1305);
        }
    }
}
