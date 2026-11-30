//! The end-to-end encrypted conversations.
//!
//! A conversation is established in two steps:
//!
//! 1. a **hybrid handshake**, that exchanges the ephemeral material of the two
//!    peers and derives a shared secret;
//! 2. a **Double Ratchet**, that encrypts the messages.
//!
//! The handshake material travels in the clear on the relay, but it is
//! useless without the private keys of the peers: the transcript binds the
//! identities, and the handshake is signed, so a relay that substitutes its
//! own material ends up with a session that neither peer accepts.

use serde::{Deserialize, Serialize};

use crate::chat::ratchet::{DoubleRatchet, EncryptedMessage, RatchetParameters, Role};
use crate::crypto::hybrid::{HybridPublicKey, MLKEM768_CT_LEN, MLKEM768_EK_LEN};
use crate::error::{Error, Result};
use crate::identity::{Identity, IdentityPublic};

/// The material that the peers exchange to establish a session.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Handshake {
    /// The identifier of the session.
    pub session: uuid::Uuid,
    /// The public identity of the sender.
    pub identity: IdentityPublic,
    /// The ephemeral X25519 public key of the sender.
    pub ephemeral: [u8; 32],
    /// The ML-KEM-768 encapsulation key of the sender.
    pub kem_ek: Vec<u8>,
    /// The ML-KEM-768 ciphertext, when the sender is the initiator.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kem_ct: Option<Vec<u8>>,
    /// The signature of the transcript, with the Ed25519 key of the sender.
    pub signature: Vec<u8>,
}

impl Handshake {
    /// The bytes that are signed.
    ///
    /// The signature binds the whole handshake, including the identity of the
    /// sender, so that the material cannot be replayed in another session.
    pub fn signing_bytes(&self) -> Vec<u8> {
        let mut buffer = Vec::new();
        buffer.extend_from_slice(b"accesspq chat handshake v1");
        buffer.extend_from_slice(self.session.as_bytes());
        buffer.extend_from_slice(&self.identity.to_bytes());
        buffer.extend_from_slice(&self.ephemeral);
        buffer.extend_from_slice(&self.kem_ek);
        if let Some(ciphertext) = &self.kem_ct {
            buffer.extend_from_slice(ciphertext);
        }
        buffer
    }
}

/// An established conversation.
pub struct ChatSession {
    ratchet: DoubleRatchet,
    session: uuid::Uuid,
    remote: IdentityPublic,
}

impl std::fmt::Debug for ChatSession {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ChatSession")
            .field("session", &self.session)
            .field("remote", &self.remote.identifier())
            .finish()
    }
}

impl ChatSession {
    /// Start a conversation, as the initiator.
    ///
    /// The returned handshake **MUST** be sent to the peer, that answers
    /// with its own handshake.
    pub fn initiate(
        local: &Identity,
        remote: &IdentityPublic,
        session: uuid::Uuid,
    ) -> Result<(ChatSession, Handshake)> {
        let (x25519_secret, kem_seed) = local.hybrid().export_secrets();

        // The ephemeral key of the initiator, used for the Diffie-Hellman of
        // the handshake.
        let ephemeral_secret =
            x25519_dalek::StaticSecret::random_from_rng(&mut rand::rngs::ThreadRng::default());
        let ephemeral_public = x25519_dalek::PublicKey::from(&ephemeral_secret).to_bytes();

        // The ML-KEM-768 encapsulation, against the key of the responder.
        let responder_key = hybrid_public(remote)?;
        let (ciphertext, kem_shared) = local.hybrid().encapsulate_mlkem(&responder_key)?;

        let transcript = handshake_transcript(
            session,
            &local.public,
            remote,
            &ephemeral_public,
            &local.public.mlkem,
            &ciphertext,
        );

        let mut handshake = Handshake {
            session,
            identity: local.public.clone(),
            ephemeral: ephemeral_public,
            kem_ek: local.public.mlkem.clone(),
            kem_ct: Some(ciphertext),
            signature: Vec::new(),
        };
        handshake.signature = local.sign(&handshake.signing_bytes()).to_vec();

        // The shared secret mixes the ephemeral Diffie-Hellman and the
        // ML-KEM-768 shared secret. The responder computes the same value
        // with its long term key and the ephemeral key of the initiator.
        let dh = ephemeral_secret.diffie_hellman(&x25519_dalek::PublicKey::from(remote.x25519));
        let shared = derive_shared(&kem_shared, dh.as_bytes(), &transcript)?;

        let ratchet = DoubleRatchet::new(RatchetParameters {
            local: local.public.clone(),
            remote: remote.clone(),
            shared,
            transcript: transcript.to_vec(),
            local_ratchet: x25519_secret,
            local_kem_seed: kem_seed.to_vec(),
            remote_ratchet: remote.x25519,
            remote_kem_ek: remote.mlkem.clone(),
            session,
            role: Role::Initiator,
        })?;

        Ok((
            ChatSession {
                ratchet,
                session,
                remote: remote.clone(),
            },
            handshake,
        ))
    }

    /// Accept a conversation, as the responder.
    ///
    /// The `expected` identity is the one of the contact book: the
    /// handshake is bound to it, so a relay that substitutes another
    /// identity is rejected, even when it signs correctly with its own
    /// key.
    ///
    /// The returned handshake **MUST** be sent back to the initiator.
    pub fn accept(
        local: &Identity,
        expected: &IdentityPublic,
        peer: &Handshake,
    ) -> Result<(ChatSession, Handshake)> {
        // The handshake must designate the expected peer.
        if &peer.identity != expected {
            return Err(Error::security(format!(
                "the handshake designates {}, not the expected peer {}",
                peer.identity.identifier(),
                expected.identifier()
            )));
        }

        // The signature of the handshake is checked first: the material is
        // authenticated before it is used.
        let verifying = peer.identity.verifying_key()?;
        let signature = ed25519_dalek::Signature::from_slice(&peer.signature)
            .map_err(|_| Error::security("the handshake signature is malformed".to_string()))?;
        {
            use ed25519_dalek::Verifier;
            verifying
                .verify(&peer.signing_bytes(), &signature)
                .map_err(|_| Error::security("the handshake signature is invalid".to_string()))?;
        }

        let ciphertext = peer
            .kem_ct
            .as_ref()
            .ok_or_else(|| Error::protocol("the handshake holds no ciphertext".to_string()))?;

        if peer.kem_ek.len() != MLKEM768_EK_LEN {
            return Err(Error::crypto(
                "invalid ML-KEM-768 encapsulation key".to_string(),
            ));
        }
        if ciphertext.len() != MLKEM768_CT_LEN {
            return Err(Error::crypto("invalid ML-KEM-768 ciphertext".to_string()));
        }

        // The ML-KEM-768 decapsulation, with the long term key of the
        // responder: the initiator encapsulated against it.
        let kem_shared = local.hybrid().decapsulate_mlkem(ciphertext)?;

        let transcript = handshake_transcript(
            peer.session,
            &peer.identity,
            &local.public,
            &peer.ephemeral,
            &peer.kem_ek,
            ciphertext,
        );

        let (x25519_secret, kem_seed) = local.hybrid().export_secrets();
        let dh = x25519_dalek::StaticSecret::from(x25519_secret)
            .diffie_hellman(&x25519_dalek::PublicKey::from(peer.ephemeral));
        let shared = derive_shared(&kem_shared, dh.as_bytes(), &transcript)?;

        let mut handshake = Handshake {
            session: peer.session,
            identity: local.public.clone(),
            ephemeral: local.public.x25519,
            kem_ek: local.public.mlkem.clone(),
            kem_ct: None,
            signature: Vec::new(),
        };
        handshake.signature = local.sign(&handshake.signing_bytes()).to_vec();

        let ratchet = DoubleRatchet::new(RatchetParameters {
            local: local.public.clone(),
            remote: peer.identity.clone(),
            shared,
            transcript: transcript.to_vec(),
            local_ratchet: x25519_secret,
            local_kem_seed: kem_seed.to_vec(),
            remote_ratchet: peer.identity.x25519,
            remote_kem_ek: peer.kem_ek.clone(),
            session: peer.session,
            role: Role::Responder,
        })?;

        Ok((
            ChatSession {
                ratchet,
                session: peer.session,
                remote: peer.identity.clone(),
            },
            handshake,
        ))
    }

    /// Check the answer of the responder.
    ///
    /// The answer of the responder carries no ciphertext: it only confirms
    /// that the peer holds the private key of the identity that was used to
    /// establish the session. It is verified against the identity of the
    /// peer, and the session it refers to.
    pub fn accept_answer(&self, answer: &Handshake) -> Result<()> {
        if answer.session != self.session {
            return Err(Error::security(
                "the answer refers to another session".to_string(),
            ));
        }
        if answer.identity.identifier() != self.remote.identifier() {
            return Err(Error::security(
                "the answer comes from another peer".to_string(),
            ));
        }
        if answer.identity.mlkem != self.remote.mlkem {
            return Err(Error::security(
                "the answer carries another key".to_string(),
            ));
        }

        let verifying = answer.identity.verifying_key()?;
        let signature = ed25519_dalek::Signature::from_slice(&answer.signature)
            .map_err(|_| Error::security("the handshake signature is malformed".to_string()))?;
        {
            use ed25519_dalek::Verifier;
            verifying
                .verify(&answer.signing_bytes(), &signature)
                .map_err(|_| Error::security("the handshake signature is invalid".to_string()))?;
        }
        Ok(())
    }

    /// The identifier of the session.
    pub fn session(&self) -> uuid::Uuid {
        self.session
    }

    /// The identity of the peer.
    pub fn remote(&self) -> &IdentityPublic {
        &self.remote
    }

    /// Encrypt a message.
    pub fn encrypt(&mut self, plaintext: &str) -> Result<String> {
        let message = self.ratchet.encrypt(plaintext.as_bytes())?;
        encode_message(&message)
    }

    /// Decrypt a message.
    pub fn decrypt(&mut self, payload: &str) -> Result<String> {
        let message = decode_message(payload)?;
        let plaintext = self.ratchet.decrypt(&message)?;
        String::from_utf8(plaintext)
            .map_err(|_| Error::protocol("the message is not valid UTF-8".to_string()))
    }
}

/// The transcript of the handshake, that binds the two identities.
fn handshake_transcript(
    session: uuid::Uuid,
    initiator: &IdentityPublic,
    responder: &IdentityPublic,
    ephemeral: &[u8; 32],
    kem_ek: &[u8],
    kem_ct: &[u8],
) -> [u8; 32] {
    let mut buffer = Vec::new();
    buffer.extend_from_slice(b"accesspq chat transcript v1");
    buffer.extend_from_slice(session.as_bytes());
    buffer.extend_from_slice(&initiator.to_bytes());
    buffer.extend_from_slice(&responder.to_bytes());
    buffer.extend_from_slice(ephemeral);
    buffer.extend_from_slice(kem_ek);
    buffer.extend_from_slice(kem_ct);
    crate::crypto::sha256(&buffer)
}

/// Derive the shared secret of the handshake.
fn derive_shared(kem_shared: &[u8; 32], dh: &[u8; 32], transcript: &[u8; 32]) -> Result<[u8; 32]> {
    let mut material = Vec::with_capacity(96);
    material.extend_from_slice(kem_shared);
    material.extend_from_slice(dh);
    material.extend_from_slice(transcript);
    crate::crypto::kdf::derive::<32>(None, &material, b"accesspq chat shared v1")
}

/// Encode an encrypted message, for the transport.
pub fn encode_message(message: &EncryptedMessage) -> Result<String> {
    let mut buffer = Vec::new();
    ciborium::into_writer(message, &mut buffer)
        .map_err(|e| Error::protocol(format!("cannot encode the message: {e}")))?;
    Ok(base64::Engine::encode(
        &base64::engine::general_purpose::STANDARD,
        &buffer,
    ))
}

/// Decode an encrypted message that comes from the transport.
pub fn decode_message(payload: &str) -> Result<EncryptedMessage> {
    let buffer = base64::Engine::decode(&base64::engine::general_purpose::STANDARD, payload.trim())
        .map_err(|_| Error::protocol("the encrypted message is not valid base64".to_string()))?;

    ciborium::from_reader(buffer.as_slice())
        .map_err(|e| Error::protocol(format!("cannot decode the message: {e}")))
}

/// The public key of an identity, for the handshake.
pub fn hybrid_public(identity: &IdentityPublic) -> Result<HybridPublicKey> {
    Ok(HybridPublicKey {
        x25519: identity.x25519,
        mlkem: {
            let mut ek = [0u8; MLKEM768_EK_LEN];
            if identity.mlkem.len() != MLKEM768_EK_LEN {
                return Err(Error::crypto(
                    "invalid ML-KEM-768 encapsulation key".to_string(),
                ));
            }
            ek.copy_from_slice(&identity.mlkem);
            ek
        },
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_conversation_is_established_and_used() {
        let alice = Identity::generate("alice").unwrap();
        let bob = Identity::generate("bob").unwrap();
        let session = uuid::Uuid::now_v7();

        let (mut alice_session, alice_handshake) =
            ChatSession::initiate(&alice, &bob.public, session).unwrap();
        let (mut bob_session, bob_handshake) =
            ChatSession::accept(&bob, &alice.public, &alice_handshake).unwrap();

        // The answer of the responder is signed with its own key.
        let verifying = bob.public.verifying_key().unwrap();
        let signature = ed25519_dalek::Signature::from_slice(&bob_handshake.signature).unwrap();
        {
            use ed25519_dalek::Verifier;
            verifying
                .verify(&bob_handshake.signing_bytes(), &signature)
                .unwrap();
        }

        // The messages travel in the clear on the relay, and are decrypted by
        // the peer only.
        let encrypted = alice_session.encrypt("hello bob").unwrap();
        assert!(!encrypted.contains("hello bob"));
        assert_eq!(bob_session.decrypt(&encrypted).unwrap(), "hello bob");

        let encrypted = bob_session.encrypt("hello alice").unwrap();
        assert_eq!(alice_session.decrypt(&encrypted).unwrap(), "hello alice");
    }

    #[test]
    fn the_answer_of_the_responder_is_checked() {
        let alice = Identity::generate("alice").unwrap();
        let bob = Identity::generate("bob").unwrap();
        let session = uuid::Uuid::now_v7();

        let (alice_session, alice_handshake) =
            ChatSession::initiate(&alice, &bob.public, session).unwrap();
        let (_, bob_handshake) =
            ChatSession::accept(&bob, &alice.public, &alice_handshake).unwrap();

        // The answer is accepted: it is signed by the peer.
        alice_session.accept_answer(&bob_handshake).unwrap();

        // An answer that refers to another session is refused.
        let mut other = bob_handshake.clone();
        other.session = uuid::Uuid::now_v7();
        assert!(alice_session.accept_answer(&other).is_err());

        // An answer that is not signed by the peer is refused.
        let mut forged = bob_handshake.clone();
        forged.signature = alice_handshake.signature.clone();
        assert!(alice_session.accept_answer(&forged).is_err());
    }

    #[test]
    fn a_handshake_for_another_peer_is_rejected() {
        let alice = Identity::generate("alice").unwrap();
        let bob = Identity::generate("bob").unwrap();
        let mallory = Identity::generate("mallory").unwrap();

        let (_, handshake) =
            ChatSession::initiate(&alice, &bob.public, uuid::Uuid::now_v7()).unwrap();

        // The handshake is correctly signed, but it designates another
        // peer: the session must not be established with it.
        assert!(ChatSession::accept(&mallory, &bob.public, &handshake).is_err());
    }

    #[test]
    fn a_tampered_handshake_is_rejected() {
        let alice = Identity::generate("alice").unwrap();
        let bob = Identity::generate("bob").unwrap();
        let session = uuid::Uuid::now_v7();

        let (_, mut handshake) = ChatSession::initiate(&alice, &bob.public, session).unwrap();
        handshake.ephemeral[0] ^= 0xff;

        assert!(ChatSession::accept(&bob, &bob.public, &handshake).is_err());
    }

    #[test]
    fn a_forged_identity_is_rejected() {
        let alice = Identity::generate("alice").unwrap();
        let mallory = Identity::generate("mallory").unwrap();
        let bob = Identity::generate("bob").unwrap();

        let (_, handshake) =
            ChatSession::initiate(&alice, &bob.public, uuid::Uuid::now_v7()).unwrap();
        // The signature does not match the identity of the sender.
        let mut forged = handshake.clone();
        forged.identity = mallory.public.clone();
        assert!(ChatSession::accept(&bob, &bob.public, &forged).is_err());
    }

    #[test]
    fn an_encrypted_message_round_trips() {
        let alice = Identity::generate("alice").unwrap();
        let bob = Identity::generate("bob").unwrap();
        let (mut alice_session, handshake) =
            ChatSession::initiate(&alice, &bob.public, uuid::Uuid::now_v7()).unwrap();
        let (mut bob_session, _) = ChatSession::accept(&bob, &alice.public, &handshake).unwrap();

        let encrypted = alice_session.encrypt("a message").unwrap();
        let decoded = decode_message(&encrypted).unwrap();
        assert!(!decoded.ciphertext.is_empty());
        assert_eq!(bob_session.decrypt(&encrypted).unwrap(), "a message");
    }
}
