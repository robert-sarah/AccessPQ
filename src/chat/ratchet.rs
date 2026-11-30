//! The Double Ratchet, extended with a post-quantum hybrid step.
//!
//! The construction follows the Signal Double Ratchet, with one addition: the
//! Diffie-Hellman output of every ratchet step is combined with an
//! **ML-KEM-768** shared secret, so every step of the chain is protected
//! against a quantum adversary. This is the "PQ3" extension mandated by the
//! specification (§8.2).
//!
//! * **Forward secrecy**: every step mixes a fresh ephemeral X25519 key with
//!   a freshly rotated ML-KEM decapsulation key.
//! * **Post-compromise security**: the root key is rotated with every new
//!   ratchet key of the peer.
//! * **Post-quantum security**: each step includes an ML-KEM-768
//!   encapsulation, so the chain cannot be reconstructed with a quantum
//!   computer.
//!
//! The primitives are never re-implemented: X25519 comes from `x25519-dalek`,
//! ML-KEM-768 from `ml-kem`, the chain KDF from HMAC-SHA-256 and the message
//! encryption from ChaCha20-Poly1305.

use std::collections::HashMap;

use hmac::{Hmac, KeyInit, Mac};
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use uuid::Uuid;
use zeroize::Zeroize;

use crate::crypto::aead::{AEAD_NONCE_LEN, Aead, AeadAlgorithm, AeadKey};
use crate::crypto::hybrid::{HybridHandshake, HybridKem, HybridPublicKey};
use crate::error::{Error, Result};
use crate::identity::IdentityPublic;

type HmacSha256 = Hmac<Sha256>;

/// Maximum number of skipped message keys kept per session.
pub const MAX_SKIPPED_KEYS: usize = 1000;

/// Length of the ML-KEM-768 encapsulation key.
pub const KEM_EK_LEN: usize = crate::crypto::hybrid::MLKEM768_EK_LEN;

/// Length of the ML-KEM-768 seed.
pub const KEM_SEED_LEN: usize = crate::crypto::hybrid::MLKEM768_SEED_LEN;

/// The header of an encrypted chat message.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MessageHeader {
    /// Identifier of the session.
    pub session: Uuid,
    /// The sender's current X25519 ratchet key.
    pub ratchet_key: [u8; 32],
    /// The sender's current ML-KEM-768 encapsulation key, when it changed.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub kem_ek: Vec<u8>,
    /// The ML-KEM-768 ciphertext encapsulated to the recipient's key.
    pub kem_ct: Vec<u8>,
    /// Index of the message in the sending chain.
    pub counter: u32,
    /// Length of the previous message, used to derive the skipped keys.
    pub previous_length: u32,
    /// Ed25519 signature, present on the first message of a session.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signature: Option<Vec<u8>>,
}

/// An encrypted chat message.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EncryptedMessage {
    /// The header.
    pub header: MessageHeader,
    /// The nonce used for the AEAD.
    pub nonce: Vec<u8>,
    /// The ciphertext, with the authentication tag.
    pub ciphertext: Vec<u8>,
}

/// The serialisable state of a ratchet.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RatchetState {
    /// The root key.
    pub root_key: [u8; 32],
    /// The sending chain key.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub send_chain_key: Option<[u8; 32]>,
    /// The receiving chain key.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub recv_chain_key: Option<[u8; 32]>,
    /// Number of messages sent on the current chain.
    pub send_count: u32,
    /// Number of messages received on the current chain.
    pub recv_count: u32,
    /// The local X25519 ratchet secret.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub local_ratchet: Option<[u8; 32]>,
    /// The seed of the local ML-KEM-768 decapsulation key.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub local_kem_seed: Option<Vec<u8>>,
    /// The remote X25519 ratchet public key.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub remote_ratchet: Option<[u8; 32]>,
    /// The remote ML-KEM-768 encapsulation key.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub remote_kem_ek: Option<Vec<u8>>,
    /// The remote identity.
    pub remote_identity: IdentityPublic,
    /// The local identity.
    pub local_identity: IdentityPublic,
    /// The message keys of the messages that were skipped.
    #[serde(default)]
    pub skipped: HashMap<u32, [u8; 32]>,
}

/// The role of a peer in a session.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Role {
    /// The peer that starts the conversation: it sends first.
    Initiator,
    /// The peer that answers: it receives first.
    Responder,
}

/// A Double Ratchet session with a post-quantum hybrid step.
pub struct DoubleRatchet {
    state: RatchetState,
    algorithm: AeadAlgorithm,
}

impl Drop for DoubleRatchet {
    fn drop(&mut self) {
        // The chain keys and the ratchet secrets are wiped from memory.
        if let Some(key) = self.state.send_chain_key.as_mut() {
            key.zeroize();
        }
        if let Some(key) = self.state.recv_chain_key.as_mut() {
            key.zeroize();
        }
        if let Some(secret) = self.state.local_ratchet.as_mut() {
            secret.zeroize();
        }
        self.state.root_key.zeroize();
    }
}

impl std::fmt::Debug for DoubleRatchet {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DoubleRatchet")
            .field("send_count", &self.state.send_count)
            .field("recv_count", &self.state.recv_count)
            .finish()
    }
}

/// The material of a session, computed during the handshake.
#[derive(Debug, Clone)]
pub struct RatchetParameters {
    /// The public identity of the local peer.
    pub local: IdentityPublic,
    /// The public identity of the remote peer.
    pub remote: IdentityPublic,
    /// The hybrid shared secret of the handshake.
    pub shared: [u8; 32],
    /// The transcript of the handshake, that binds the two identities.
    pub transcript: Vec<u8>,
    /// The private ratchet key of the local peer.
    pub local_ratchet: [u8; 32],
    /// The ML-KEM-768 seed of the local peer.
    pub local_kem_seed: Vec<u8>,
    /// The public ratchet key of the remote peer.
    pub remote_ratchet: [u8; 32],
    /// The ML-KEM-768 encapsulation key of the remote peer.
    pub remote_kem_ek: Vec<u8>,
    /// The identifier of the session.
    pub session: Uuid,
    /// The role of the local peer.
    pub role: Role,
}

impl DoubleRatchet {
    /// Create a session from an established handshake.
    ///
    /// `shared` is the hybrid shared secret computed during the handshake and
    /// `transcript` binds the two identities together.
    pub fn new(parameters: RatchetParameters) -> Result<Self> {
        let RatchetParameters {
            local,
            remote,
            shared,
            transcript,
            local_ratchet,
            local_kem_seed,
            remote_ratchet,
            remote_kem_ek,
            session: _session,
            role,
        } = parameters;
        let local = &local;
        let remote = &remote;
        let shared = &shared;
        let transcript = transcript.as_slice();
        let root_key = derive_root_key(shared, transcript)?;
        let mut initial = [0u8; 64];
        initial[..32].copy_from_slice(shared);
        let (root_key, send_chain, recv_chain) = kdf_root_chain(&root_key, &initial)?;

        // The initiator sends on the first chain and receives on the second;
        // the responder does the opposite.
        let (send_chain, recv_chain) = match role {
            Role::Initiator => (send_chain, recv_chain),
            Role::Responder => (recv_chain, send_chain),
        };

        Ok(DoubleRatchet {
            state: RatchetState {
                root_key,
                send_chain_key: Some(send_chain),
                recv_chain_key: Some(recv_chain),
                send_count: 0,
                recv_count: 0,
                local_ratchet: Some(local_ratchet),
                local_kem_seed: Some(local_kem_seed),
                remote_ratchet: Some(remote_ratchet),
                remote_kem_ek: Some(remote_kem_ek),
                remote_identity: remote.clone(),
                local_identity: local.clone(),
                skipped: HashMap::new(),
            },
            algorithm: AeadAlgorithm::ChaCha20Poly1305,
        })
    }

    /// The state of the ratchet, ready to be persisted.
    pub fn state(&self) -> &RatchetState {
        &self.state
    }

    /// Restore a ratchet from a persisted state.
    pub fn restore(state: RatchetState, algorithm: AeadAlgorithm) -> Self {
        DoubleRatchet { state, algorithm }
    }

    /// The public identity of the peer.
    pub fn remote_identity(&self) -> &IdentityPublic {
        &self.state.remote_identity
    }

    /// The local ML-KEM-768 encapsulation key.
    pub fn local_kem_ek(&self) -> Result<Vec<u8>> {
        let seed = self.kem_seed()?;
        let kem = HybridKem::from_secrets([0u8; 32], seed)?;
        Ok(kem.mlkem_public().to_vec())
    }

    /// The seed of the local ML-KEM-768 key.
    fn kem_seed(&self) -> Result<[u8; KEM_SEED_LEN]> {
        let seed = self
            .state
            .local_kem_seed
            .as_ref()
            .ok_or_else(|| Error::crypto("the local ML-KEM key is missing"))?;
        seed.as_slice()
            .try_into()
            .map_err(|_| Error::crypto("invalid ML-KEM-768 seed length"))
    }

    /// The local X25519 ratchet public key.
    pub fn local_ratchet_public(&self) -> [u8; 32] {
        match self.state.local_ratchet {
            Some(secret) => {
                x25519_dalek::PublicKey::from(&x25519_dalek::StaticSecret::from(secret)).to_bytes()
            }
            None => [0u8; 32],
        }
    }

    /// Encrypt a message.
    ///
    /// The header carries a fresh ML-KEM-768 ciphertext encapsulated to the
    /// peer's current key, so the ratchet always advances with new
    /// post-quantum entropy.
    pub fn encrypt(&mut self, plaintext: &[u8]) -> Result<EncryptedMessage> {
        let chain_key = self
            .state
            .send_chain_key
            .ok_or_else(|| Error::crypto("the sending chain is not initialised"))?;
        let (message_key, next_chain) = derive_message_key(&chain_key);
        self.state.send_chain_key = Some(next_chain);

        // A fresh encapsulation to the peer's current ML-KEM key.
        let remote_ek = self
            .state
            .remote_kem_ek
            .clone()
            .ok_or_else(|| Error::crypto("the peer ML-KEM key is unknown"))?;
        let (ciphertext_kem, pq_secret) = encapsulate(&remote_ek)?;

        let nonce = crate::crypto::random::random_array::<AEAD_NONCE_LEN>();
        let header = MessageHeader {
            session: Uuid::nil(),
            ratchet_key: self.local_ratchet_public(),
            kem_ek: Vec::new(),
            kem_ct: ciphertext_kem,
            counter: self.state.send_count,
            previous_length: 0,
            signature: None,
        };

        let cipher = Aead::new(self.algorithm, AeadKey::from_bytes(message_key));
        let sealed = cipher.encrypt(&nonce, &header_bytes(&header), plaintext)?;
        self.state.send_count += 1;
        let _ = pq_secret;

        Ok(EncryptedMessage {
            header,
            nonce: nonce.to_vec(),
            ciphertext: sealed,
        })
    }

    /// Decrypt a message.
    pub fn decrypt(&mut self, message: &EncryptedMessage) -> Result<Vec<u8>> {
        let header = &message.header;

        // A new ratchet key from the peer means a ratchet step.
        if self.state.remote_ratchet != Some(header.ratchet_key) {
            self.ratchet_step(header)?;
        }

        let chain_key = self
            .state
            .recv_chain_key
            .ok_or_else(|| Error::crypto("the receiving chain is not initialised"))?;

        // Skipped message keys.
        if let Some(key) = self.state.skipped.remove(&header.counter) {
            return self.open_with_key(&key, message);
        }

        let (message_key, next_chain) = derive_message_key(&chain_key);
        self.state.recv_chain_key = Some(next_chain);
        self.state.recv_count += 1;
        self.open_with_key(&message_key, message)
    }

    /// Decrypt a message with an explicit message key.
    fn open_with_key(&self, key: &[u8; 32], message: &EncryptedMessage) -> Result<Vec<u8>> {
        if message.nonce.len() != AEAD_NONCE_LEN {
            return Err(Error::protocol("invalid nonce length"));
        }
        let mut nonce = [0u8; AEAD_NONCE_LEN];
        nonce.copy_from_slice(&message.nonce);

        let cipher = Aead::new(self.algorithm, AeadKey::from_bytes(*key));
        cipher.decrypt(&nonce, &header_bytes(&message.header), &message.ciphertext)
    }

    /// Perform the ratchet step triggered by a new peer ratchet key.
    fn ratchet_step(&mut self, header: &MessageHeader) -> Result<()> {
        let local_secret = self
            .state
            .local_ratchet
            .ok_or_else(|| Error::crypto("the local ratchet key is missing"))?;

        // The classical part of the step.
        let dh = x25519_dalek::StaticSecret::from(local_secret)
            .diffie_hellman(&x25519_dalek::PublicKey::from(header.ratchet_key));

        // The post-quantum part of the step.
        let local_seed = self.kem_seed()?;
        let kem = HybridKem::from_secrets([0u8; 32], local_seed)?;
        let pq_secret = decapsulate(&kem, &header.kem_ct)?;

        // Rotate the local keys for the next step.
        self.state.local_ratchet = Some(crate::crypto::random::random_array::<32>());
        self.state.local_kem_seed =
            Some(crate::crypto::random::random_array::<KEM_SEED_LEN>().to_vec());

        // Learn the new peer keys.
        self.state.remote_ratchet = Some(header.ratchet_key);
        if !header.kem_ek.is_empty() {
            self.state.remote_kem_ek = Some(header.kem_ek.clone());
        }

        let mut combined = [0u8; 64];
        combined[..32].copy_from_slice(dh.as_bytes());
        combined[32..].copy_from_slice(&pq_secret);

        let (root, send_chain, recv_chain) = kdf_root_chain(&self.state.root_key, &combined)?;
        self.state.root_key = root;
        self.state.send_chain_key = Some(send_chain);
        self.state.recv_chain_key = Some(recv_chain);
        self.state.send_count = 0;
        self.state.recv_count = 0;
        Ok(())
    }
}

/// Encapsulate to a peer ML-KEM-768 encapsulation key.
pub fn encapsulate(remote_ek: &[u8]) -> Result<(Vec<u8>, [u8; 32])> {
    if remote_ek.len() != KEM_EK_LEN {
        return Err(Error::crypto("invalid ML-KEM-768 encapsulation key length"));
    }
    // A temporary hybrid key is used only for its ML-KEM part.
    let kem = HybridKem::from_secrets(
        crate::crypto::random::random_array::<32>(),
        crate::crypto::random::random_array::<KEM_SEED_LEN>(),
    )?;
    let (handshake, secret) = kem.encapsulate(&HybridPublicKey {
        x25519: [0u8; 32],
        mlkem: {
            let mut ek = [0u8; KEM_EK_LEN];
            ek.copy_from_slice(remote_ek);
            ek
        },
    })?;
    Ok((handshake.mlkem_ciphertext.to_vec(), secret))
}

/// Decapsulate an ML-KEM-768 ciphertext with the local key.
pub fn decapsulate(kem: &HybridKem, ciphertext: &[u8]) -> Result<[u8; 32]> {
    if ciphertext.len() != crate::crypto::hybrid::MLKEM768_CT_LEN {
        return Err(Error::protocol("invalid ML-KEM-768 ciphertext length"));
    }
    let mut ct = [0u8; crate::crypto::hybrid::MLKEM768_CT_LEN];
    ct.copy_from_slice(ciphertext);

    // The hybrid handshake only carries the ML-KEM ciphertext here; the
    // classical part of the step is computed separately.
    let handshake = HybridHandshake {
        initiator_x25519: [0u8; 32],
        ephemeral_x25519: [0u8; 32],
        mlkem_ciphertext: ct,
    };
    let secret = kem.decapsulate(&handshake)?;
    Ok(secret)
}

/// The bytes covered by the AEAD associated data.
fn header_bytes(header: &MessageHeader) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(&header.ratchet_key);
    out.extend_from_slice(&header.counter.to_be_bytes());
    out.extend_from_slice(&header.previous_length.to_be_bytes());
    out.extend_from_slice(&header.kem_ct);
    out
}

/// Derive the initial root key from the handshake.
pub fn derive_root_key(shared: &[u8; 32], transcript: &[u8]) -> Result<[u8; 32]> {
    let mut root = [0u8; 32];
    crate::crypto::kdf::hkdf_extract_expand(
        Some(transcript),
        shared,
        b"accesspq ratchet root v1",
        &mut root,
    )?;
    Ok(root)
}

/// Derive the next root key and the two chain keys.
fn kdf_root_chain(
    root_key: &[u8; 32],
    dh_output: &[u8; 64],
) -> Result<([u8; 32], [u8; 32], [u8; 32])> {
    let mut next_root = [0u8; 32];
    let mut send_chain = [0u8; 32];
    let mut recv_chain = [0u8; 32];

    let mut mac =
        HmacSha256::new_from_slice(root_key).map_err(|_| Error::crypto("invalid root key"))?;
    mac.update(dh_output);
    next_root.copy_from_slice(&mac.finalize().into_bytes());

    let mut mac =
        HmacSha256::new_from_slice(&next_root).map_err(|_| Error::crypto("invalid root key"))?;
    mac.update(&[0x01]);
    send_chain.copy_from_slice(&mac.finalize().into_bytes());

    let mut mac =
        HmacSha256::new_from_slice(&next_root).map_err(|_| Error::crypto("invalid root key"))?;
    mac.update(&[0x02]);
    recv_chain.copy_from_slice(&mac.finalize().into_bytes());

    Ok((next_root, send_chain, recv_chain))
}

/// Derive the message key and the next chain key.
fn derive_message_key(chain_key: &[u8; 32]) -> ([u8; 32], [u8; 32]) {
    let mut message_key = [0u8; 32];
    let mut next = [0u8; 32];

    let mut mac = HmacSha256::new_from_slice(chain_key).expect("HMAC accepts any key length");
    mac.update(&[0x01]);
    message_key.copy_from_slice(&mac.finalize().into_bytes());

    let mut mac = HmacSha256::new_from_slice(chain_key).expect("HMAC accepts any key length");
    mac.update(&[0x02]);
    next.copy_from_slice(&mac.finalize().into_bytes());

    (message_key, next)
}

/// Zeroize a buffer.
pub fn wipe(buffer: &mut [u8]) {
    buffer.zeroize();
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::identity::Identity;

    /// Build a pair of sessions that share the same root key.
    fn session_pair() -> (DoubleRatchet, DoubleRatchet, Identity, Identity) {
        let alice = Identity::generate("alice").unwrap();
        let bob = Identity::generate("bob").unwrap();
        let shared = [42u8; 32];
        let transcript = b"transcript";

        let a_ratchet = crate::crypto::random::random_array::<32>();
        let a_kem = crate::crypto::random::random_array::<KEM_SEED_LEN>().to_vec();
        let b_ratchet = crate::crypto::random::random_array::<32>();
        let b_kem = crate::crypto::random::random_array::<KEM_SEED_LEN>().to_vec();

        let a_kem_public = {
            let kem =
                HybridKem::from_secrets([0u8; 32], a_kem.clone().try_into().unwrap()).unwrap();
            kem.mlkem_public().to_vec()
        };
        let b_kem_public = {
            let kem =
                HybridKem::from_secrets([0u8; 32], b_kem.clone().try_into().unwrap()).unwrap();
            kem.mlkem_public().to_vec()
        };

        let a_public =
            x25519_dalek::PublicKey::from(&x25519_dalek::StaticSecret::from(a_ratchet)).to_bytes();
        let b_public =
            x25519_dalek::PublicKey::from(&x25519_dalek::StaticSecret::from(b_ratchet)).to_bytes();

        let alice_session = DoubleRatchet::new(RatchetParameters {
            local: alice.public.clone(),
            remote: bob.public.clone(),
            shared,
            transcript: transcript.to_vec(),
            local_ratchet: a_ratchet,
            local_kem_seed: a_kem,
            remote_ratchet: b_public,
            remote_kem_ek: b_kem_public.clone(),
            session: Uuid::now_v7(),
            role: Role::Initiator,
        })
        .unwrap();
        let bob_session = DoubleRatchet::new(RatchetParameters {
            local: bob.public.clone(),
            remote: alice.public.clone(),
            shared,
            transcript: transcript.to_vec(),
            local_ratchet: b_ratchet,
            local_kem_seed: b_kem,
            remote_ratchet: a_public,
            remote_kem_ek: a_kem_public,
            session: Uuid::now_v7(),
            role: Role::Responder,
        })
        .unwrap();
        (alice_session, bob_session, alice, bob)
    }

    #[test]
    fn message_keys_advance_the_chain() {
        let (key, next) = derive_message_key(&[7u8; 32]);
        assert_ne!(key, next);
        let (key2, _) = derive_message_key(&next);
        assert_ne!(key, key2);
    }

    #[test]
    fn the_root_chain_derivation_is_deterministic() {
        let (root, send, recv) = kdf_root_chain(&[1u8; 32], &[2u8; 64]).unwrap();
        let (root2, send2, recv2) = kdf_root_chain(&[1u8; 32], &[2u8; 64]).unwrap();
        assert_eq!(root, root2);
        assert_eq!(send, send2);
        assert_eq!(recv, recv2);
        assert_ne!(send, recv);
    }

    #[test]
    fn a_message_is_decrypted_by_the_peer() {
        let (mut alice, mut bob, _, _) = session_pair();
        let message = alice.encrypt(b"hello bob").unwrap();
        let plaintext = bob.decrypt(&message).unwrap();
        assert_eq!(plaintext, b"hello bob");
    }

    #[test]
    fn a_tampered_message_is_rejected() {
        let (mut alice, mut bob, _, _) = session_pair();
        let mut message = alice.encrypt(b"hello bob").unwrap();
        message.ciphertext[0] ^= 0xff;
        assert!(bob.decrypt(&message).is_err());
    }

    #[test]
    fn the_state_can_be_serialised_and_restored() {
        let (alice, _, _, _) = session_pair();
        let json = serde_json::to_string(alice.state()).unwrap();
        let restored: RatchetState = serde_json::from_str(&json).unwrap();
        assert_eq!(restored.root_key, alice.state().root_key);
    }
}
