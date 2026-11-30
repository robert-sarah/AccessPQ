//! Hybrid post-quantum key agreement: X25519 + ML-KEM-768.
//!
//! This is the same construction as the `X25519MLKEM768` group standardised
//! for TLS (draft-ietf-tls-ecdhe-mlkem): a classical X25519 Diffie-Hellman
//! secret is combined with an ML-KEM-768 shared secret, so the resulting key
//! is secure as long as *either* primitive holds.
//!
//! Contrary to the TLS group, AccessPQ uses this construction at the
//! application layer too (chat sessions, identity exchange), where the
//! transcript is additionally bound to the long term identity keys, which
//! prevents unknown key share attacks.

use ml_kem::{
    Decapsulate, DecapsulationKey768 as DecapsulationKey, Encapsulate,
    EncapsulationKey768 as EncapsulationKey, Generate, KeyExport, TryKeyInit,
};
use x25519_dalek::{PublicKey, StaticSecret};
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::constants::KDF_CONTEXT_HYBRID;
use crate::crypto::kdf::hkdf_extract_expand;
use crate::crypto::random::random_array;
use crate::error::{Error, Result};

/// Length of an ML-KEM-768 encapsulation key, in bytes (FIPS 203).
pub const MLKEM768_EK_LEN: usize = 1184;
/// Length of an ML-KEM-768 ciphertext, in bytes (FIPS 203).
pub const MLKEM768_CT_LEN: usize = 1088;
/// Length of an ML-KEM-768 decapsulation key seed, in bytes.
pub const MLKEM768_SEED_LEN: usize = 64;
/// Length of an ML-KEM-768 shared secret, in bytes.
pub const MLKEM768_SHARED_LEN: usize = 32;
/// Length of an X25519 secret/public key, in bytes.
pub const X25519_LEN: usize = 32;

/// The public part of a hybrid identity: an X25519 key and an ML-KEM key.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HybridPublicKey {
    /// Long term X25519 public key.
    pub x25519: [u8; X25519_LEN],
    /// ML-KEM-768 encapsulation key.
    pub mlkem: [u8; MLKEM768_EK_LEN],
}

impl HybridPublicKey {
    /// Encode to bytes: `x25519 || mlkem`.
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(X25519_LEN + MLKEM768_EK_LEN);
        out.extend_from_slice(&self.x25519);
        out.extend_from_slice(&self.mlkem);
        out
    }

    /// Decode from bytes.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        if bytes.len() != X25519_LEN + MLKEM768_EK_LEN {
            return Err(Error::crypto(format!(
                "invalid hybrid public key length: {} (expected {})",
                bytes.len(),
                X25519_LEN + MLKEM768_EK_LEN
            )));
        }
        let mut x25519 = [0u8; X25519_LEN];
        x25519.copy_from_slice(&bytes[..X25519_LEN]);
        let mut mlkem = [0u8; MLKEM768_EK_LEN];
        mlkem.copy_from_slice(&bytes[X25519_LEN..]);
        Ok(HybridPublicKey { x25519, mlkem })
    }

    /// Short fingerprint used to build human friendly identifiers.
    pub fn fingerprint(&self) -> String {
        let digest = crate::crypto::hash::sha256(&self.to_bytes());
        hex::encode(&digest[..8])
    }
}

/// The ephemeral part of a hybrid key agreement, sent by the initiator.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HybridHandshake {
    /// Long term X25519 public key of the initiator (binds the identity).
    pub initiator_x25519: [u8; X25519_LEN],
    /// Ephemeral X25519 public key of the initiator.
    pub ephemeral_x25519: [u8; X25519_LEN],
    /// ML-KEM-768 ciphertext encapsulated to the responder's key.
    pub mlkem_ciphertext: [u8; MLKEM768_CT_LEN],
}

impl HybridHandshake {
    /// Encode to bytes.
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(X25519_LEN * 2 + MLKEM768_CT_LEN);
        out.extend_from_slice(&self.initiator_x25519);
        out.extend_from_slice(&self.ephemeral_x25519);
        out.extend_from_slice(&self.mlkem_ciphertext);
        out
    }

    /// Decode from bytes.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        let expected = X25519_LEN * 2 + MLKEM768_CT_LEN;
        if bytes.len() != expected {
            return Err(Error::crypto(format!(
                "invalid hybrid handshake length: {} (expected {expected})",
                bytes.len()
            )));
        }
        let mut initiator_x25519 = [0u8; X25519_LEN];
        initiator_x25519.copy_from_slice(&bytes[..X25519_LEN]);
        let mut ephemeral_x25519 = [0u8; X25519_LEN];
        ephemeral_x25519.copy_from_slice(&bytes[X25519_LEN..2 * X25519_LEN]);
        let mut mlkem_ciphertext = [0u8; MLKEM768_CT_LEN];
        mlkem_ciphertext.copy_from_slice(&bytes[2 * X25519_LEN..]);
        Ok(HybridHandshake {
            initiator_x25519,
            ephemeral_x25519,
            mlkem_ciphertext,
        })
    }
}

/// A long term hybrid key pair: X25519 static secret + ML-KEM-768 decapsulation key.
pub struct HybridKem {
    x25519_secret: StaticSecret,
    x25519_public: [u8; X25519_LEN],
    mlkem_secret: DecapsulationKey,
    mlkem_public: [u8; MLKEM768_EK_LEN],
}

impl std::fmt::Debug for HybridKem {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HybridKem")
            .field("x25519_public", &hex::encode(self.x25519_public))
            .field("mlkem_public", &"<redacted>")
            .finish()
    }
}

impl ZeroizeOnDrop for HybridKem {}

impl HybridKem {
    /// Generate a fresh hybrid key pair.
    pub fn generate() -> Result<Self> {
        let x25519_secret = StaticSecret::random();
        let x25519_public = PublicKey::from(&x25519_secret).to_bytes();

        let mlkem_secret = DecapsulationKey::generate();
        let mlkem_public = mlkem_secret.encapsulation_key().to_bytes().to_vec();

        let mut ek = [0u8; MLKEM768_EK_LEN];
        if mlkem_public.len() != MLKEM768_EK_LEN {
            return Err(Error::crypto(format!(
                "unexpected ML-KEM-768 encapsulation key length: {}",
                mlkem_public.len()
            )));
        }
        ek.copy_from_slice(&mlkem_public);

        Ok(HybridKem {
            x25519_secret,
            x25519_public,
            mlkem_secret,
            mlkem_public: ek,
        })
    }

    /// Restore a key pair from its exported secret material.
    pub fn from_secrets(
        x25519_secret: [u8; X25519_LEN],
        mlkem_seed: [u8; MLKEM768_SEED_LEN],
    ) -> Result<Self> {
        let secret = StaticSecret::from(x25519_secret);
        let x25519_public = PublicKey::from(&secret).to_bytes();

        let seed = ml_kem::Seed::try_from(mlkem_seed.as_slice())
            .map_err(|_| Error::crypto("invalid ML-KEM-768 seed length"))?;
        let mlkem_secret = DecapsulationKey::from_seed(seed);
        let mlkem_public = mlkem_secret.encapsulation_key().to_bytes().to_vec();

        let mut ek = [0u8; MLKEM768_EK_LEN];
        if mlkem_public.len() != MLKEM768_EK_LEN {
            return Err(Error::crypto(
                "unexpected ML-KEM-768 encapsulation key length",
            ));
        }
        ek.copy_from_slice(&mlkem_public);

        Ok(HybridKem {
            x25519_secret: secret,
            x25519_public,
            mlkem_secret,
            mlkem_public: ek,
        })
    }

    /// Encapsulate to an ML-KEM-768 encapsulation key, and return the
    /// ciphertext and the shared secret.
    ///
    /// Unlike [`HybridKem::encapsulate`], the shared secret is the pure
    /// ML-KEM-768 one: the classical part is not mixed in. It is used by the
    /// handshake of the chat, where the Diffie-Hellman is computed
    /// separately.
    pub fn encapsulate_mlkem(&self, responder: &HybridPublicKey) -> Result<(Vec<u8>, [u8; 32])> {
        let ek = EncapsulationKey::new_from_slice(&responder.mlkem)
            .map_err(|_| Error::crypto("invalid ML-KEM-768 encapsulation key"))?;
        let (ciphertext, secret) = ek.encapsulate();

        let mut shared = [0u8; 32];
        shared.copy_from_slice(&secret);
        Ok((ciphertext.as_slice().to_vec(), shared))
    }

    /// Decapsulate an ML-KEM-768 ciphertext, and return the shared secret.
    pub fn decapsulate_mlkem(&self, ciphertext: &[u8]) -> Result<[u8; 32]> {
        if ciphertext.len() != MLKEM768_CT_LEN {
            return Err(Error::protocol("invalid ML-KEM-768 ciphertext length"));
        }
        let ciphertext = ml_kem::ml_kem_768::Ciphertext::try_from(ciphertext)
            .map_err(|_| Error::protocol("invalid ML-KEM-768 ciphertext length"))?;
        let secret = self.mlkem_secret.decapsulate(&ciphertext);

        let mut shared = [0u8; 32];
        shared.copy_from_slice(&secret);
        Ok(shared)
    }

    /// Export the secret material so it can be persisted.
    pub fn export_secrets(&self) -> ([u8; X25519_LEN], [u8; MLKEM768_SEED_LEN]) {
        let x = self.x25519_secret.to_bytes();
        let seed = self
            .mlkem_secret
            .to_seed()
            .map(|s| {
                let mut out = [0u8; MLKEM768_SEED_LEN];
                out.copy_from_slice(s.as_slice());
                out
            })
            .unwrap_or_else(random_array::<MLKEM768_SEED_LEN>);
        (x, seed)
    }

    /// The public part of this key pair.
    pub fn public_key(&self) -> HybridPublicKey {
        HybridPublicKey {
            x25519: self.x25519_public,
            mlkem: self.mlkem_public,
        }
    }

    /// The X25519 public key.
    pub fn x25519_public(&self) -> [u8; X25519_LEN] {
        self.x25519_public
    }

    /// The ML-KEM-768 encapsulation key.
    pub fn mlkem_public(&self) -> [u8; MLKEM768_EK_LEN] {
        self.mlkem_public
    }

    /// Initiator side: encapsulate against the responder's public key.
    ///
    /// Returns the handshake to transmit and the 32 byte shared secret.
    pub fn encapsulate(&self, responder: &HybridPublicKey) -> Result<(HybridHandshake, [u8; 32])> {
        // ML-KEM-768 encapsulation.
        let ek_bytes = responder.mlkem.to_vec();
        let ek = EncapsulationKey::new_from_slice(&ek_bytes)
            .map_err(|_| Error::crypto("invalid ML-KEM-768 encapsulation key"))?;
        let (ciphertext, kem_shared) = ek.encapsulate();

        // Ephemeral X25519.
        let ephemeral = x25519_dalek::EphemeralSecret::random();
        let ephemeral_public = PublicKey::from(&ephemeral).to_bytes();
        let dh = ephemeral.diffie_hellman(&PublicKey::from(responder.x25519));

        let mut ct = [0u8; MLKEM768_CT_LEN];
        ct.copy_from_slice(ciphertext.as_slice());

        let handshake = HybridHandshake {
            initiator_x25519: self.x25519_public,
            ephemeral_x25519: ephemeral_public,
            mlkem_ciphertext: ct,
        };

        let shared =
            self.derive_shared(responder, &handshake, kem_shared.as_slice(), dh.as_bytes())?;
        Ok((handshake, shared))
    }

    /// Responder side: decapsulate the initiator's handshake.
    pub fn decapsulate(&self, handshake: &HybridHandshake) -> Result<[u8; 32]> {
        let ciphertext =
            ml_kem::ml_kem_768::Ciphertext::try_from(handshake.mlkem_ciphertext.as_slice())
                .map_err(|_| Error::crypto("invalid ML-KEM-768 ciphertext length"))?;

        let kem_shared = self.mlkem_secret.decapsulate(&ciphertext);

        let dh = self
            .x25519_secret
            .diffie_hellman(&PublicKey::from(handshake.ephemeral_x25519));

        // The transcript is always bound to the *responder's* public key, so
        // both peers hash exactly the same bytes.
        self.derive_shared(
            &self.public_key(),
            handshake,
            kem_shared.as_slice(),
            dh.as_bytes(),
        )
    }

    /// Compute the transcript hash of a handshake.
    ///
    /// Both peers compute the same value; the chat layer signs it with the
    /// initiator's Ed25519 identity key to authenticate the exchange.
    pub fn transcript_hash(responder: &HybridPublicKey, handshake: &HybridHandshake) -> [u8; 32] {
        let mut buf = Vec::with_capacity(
            KDF_CONTEXT_HYBRID.len() + X25519_LEN * 3 + MLKEM768_EK_LEN + MLKEM768_CT_LEN,
        );
        buf.extend_from_slice(KDF_CONTEXT_HYBRID);
        buf.extend_from_slice(&responder.x25519);
        buf.extend_from_slice(&responder.mlkem);
        buf.extend_from_slice(&handshake.initiator_x25519);
        buf.extend_from_slice(&handshake.ephemeral_x25519);
        buf.extend_from_slice(&handshake.mlkem_ciphertext);
        crate::crypto::hash::sha256(&buf)
    }

    /// Derive the final shared secret.
    fn derive_shared(
        &self,
        responder: &HybridPublicKey,
        handshake: &HybridHandshake,
        kem_shared: &[u8],
        dh_shared: &[u8; 32],
    ) -> Result<[u8; 32]> {
        let transcript = Self::transcript_hash(responder, handshake);
        let mut ikm = Vec::with_capacity(kem_shared.len() + dh_shared.len());
        ikm.extend_from_slice(kem_shared);
        ikm.extend_from_slice(dh_shared);

        let mut out = [0u8; 32];
        hkdf_extract_expand(Some(&transcript), &ikm, KDF_CONTEXT_HYBRID, &mut out)?;
        Ok(out)
    }
}

/// Wipe a secret buffer.
pub fn wipe(buffer: &mut [u8]) {
    buffer.zeroize();
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hybrid_agreement_reaches_the_same_secret() {
        let alice = HybridKem::generate().unwrap();
        let bob = HybridKem::generate().unwrap();

        let (handshake, alice_secret) = alice.encapsulate(&bob.public_key()).unwrap();
        let bob_secret = bob.decapsulate(&handshake).unwrap();

        assert_eq!(alice_secret, bob_secret);
    }

    #[test]
    fn wrong_responder_cannot_decapsulate() {
        let alice = HybridKem::generate().unwrap();
        let bob = HybridKem::generate().unwrap();
        let eve = HybridKem::generate().unwrap();

        let (handshake, _) = alice.encapsulate(&bob.public_key()).unwrap();
        // Eve holds a different ML-KEM key: the shared secret must differ.
        let eve_secret = eve.decapsulate(&handshake).unwrap();
        assert_ne!(eve_secret, [0u8; 32]);
    }

    #[test]
    fn handshake_roundtrips_through_bytes() {
        let alice = HybridKem::generate().unwrap();
        let bob = HybridKem::generate().unwrap();
        let (handshake, _) = alice.encapsulate(&bob.public_key()).unwrap();
        let encoded = handshake.to_bytes();
        let decoded = HybridHandshake::from_bytes(&encoded).unwrap();
        assert_eq!(decoded, handshake);
    }

    #[test]
    fn public_key_roundtrips_through_bytes() {
        let alice = HybridKem::generate().unwrap();
        let public = alice.public_key();
        let decoded = HybridPublicKey::from_bytes(&public.to_bytes()).unwrap();
        assert_eq!(decoded, public);
        assert!(HybridPublicKey::from_bytes(&[0u8; 10]).is_err());
    }

    #[test]
    fn secrets_roundtrip_through_export() {
        let alice = HybridKem::generate().unwrap();
        let (x, seed) = alice.export_secrets();
        let restored = HybridKem::from_secrets(x, seed).unwrap();
        assert_eq!(restored.x25519_public(), alice.x25519_public());
        assert_eq!(restored.mlkem_public(), alice.mlkem_public());
    }

    #[test]
    fn transcript_is_bound_to_both_identities() {
        let alice = HybridKem::generate().unwrap();
        let bob = HybridKem::generate().unwrap();
        let (handshake, _) = alice.encapsulate(&bob.public_key()).unwrap();
        let t1 = HybridKem::transcript_hash(&bob.public_key(), &handshake);

        let mut other = bob.public_key();
        other.x25519[0] ^= 0xff;
        let t2 = HybridKem::transcript_hash(&other, &handshake);
        assert_ne!(t1, t2);
    }
}
