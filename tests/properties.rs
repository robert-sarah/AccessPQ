//! Property based tests.
//!
//! These tests explore the input space of the protocol primitives with
//! `proptest`: the framing, the sanitiser, the key derivation and the
//! ratchet must behave correctly for *every* input, not only for the cases
//! that were thought of while writing the code.

use accesspq::apq_ft::sanitize::{resolve_in_directory, sanitize_filename};
use accesspq::apq_mp::frame::{Frame, FrameFlags, FrameType};
use accesspq::crypto::aead::{Aead, AeadAlgorithm, AeadKey};
use accesspq::crypto::hash::sha256;
use accesspq::crypto::kdf::hkdf_extract_expand;
use proptest::prelude::*;

proptest! {
    #![proptest_config(ProptestConfig::with_cases(256))]

    /// A frame always round trips through its encoding.
    #[test]
    fn frames_roundtrip(payload in proptest::collection::vec(any::<u8>(), 0..4096)) {
        let key = [0x42u8; 32];
        let aead_key = [0x22u8; 32];
        let frame = Frame::new(FrameType::Data, FrameFlags::new(FrameFlags::REQUIRE_ACK), 7, payload);
        let encoded = frame.encode(&key, &aead_key, AeadAlgorithm::Aes256Gcm).unwrap();
        let decoded = Frame::decode(&encoded, &key, &aead_key, AeadAlgorithm::Aes256Gcm).unwrap();
        prop_assert_eq!(decoded, frame);
    }

    /// A frame that is modified in any way never authenticates.
    #[test]
    fn a_modified_frame_is_rejected(
        payload in proptest::collection::vec(any::<u8>(), 1..1024),
        index in 0usize..4096,
    ) {
        let key = [0x11u8; 32];
        let aead_key = [0x22u8; 32];
        let frame = Frame::new(FrameType::Data, FrameFlags::default(), 1, payload);
        let mut encoded = frame.encode(&key, &aead_key, AeadAlgorithm::Aes256Gcm).unwrap();
        let position = index % encoded.len();
        encoded[position] ^= 0x80;
        prop_assert!(Frame::decode(&encoded, &key, &aead_key, AeadAlgorithm::Aes256Gcm).is_err());
    }

    /// A frame authenticated with another key is rejected.
    #[test]
    fn a_frame_is_bound_to_its_key(payload in proptest::collection::vec(any::<u8>(), 0..512)) {
        let aead_key = [0x22u8; 32];
        let frame = Frame::new(FrameType::Data, FrameFlags::default(), 1, payload);
        let encoded = frame
            .encode(&[1u8; 32], &aead_key, AeadAlgorithm::Aes256Gcm)
            .unwrap();
        prop_assert!(Frame::decode(&encoded, &[2u8; 32], &aead_key, AeadAlgorithm::Aes256Gcm).is_err());
    }

    /// The AEAD round trips and detects any modification.
    #[test]
    fn the_aead_roundtrips(
        plaintext in proptest::collection::vec(any::<u8>(), 0..4096),
        aad in proptest::collection::vec(any::<u8>(), 0..64),
    ) {
        let algorithm = AeadAlgorithm::detect();
        let cipher = Aead::new(algorithm, AeadKey::generate());
        let nonce = [0x5au8; 12];
        let ciphertext = cipher.encrypt(&nonce, &aad, &plaintext).unwrap();
        let decrypted = cipher.decrypt(&nonce, &aad, &ciphertext).unwrap();
        prop_assert_eq!(decrypted, plaintext);

        // A different associated data breaks the authentication.
        let mut other_aad = aad.clone();
        other_aad.push(0);
        prop_assert!(cipher.decrypt(&nonce, &other_aad, &ciphertext).is_err());
    }

    /// The sanitiser never lets a file name escape its directory.
    #[test]
    fn the_sanitiser_contains_every_name(name in ".{0,64}") {
        match sanitize_filename(&name) {
            Ok(safe) => {
                prop_assert!(!safe.contains('/'));
                prop_assert!(!safe.contains('\\'));
                prop_assert!(!safe.contains(".."));
                prop_assert!(!safe.starts_with('.'));
            }
            Err(_) => {
                // Rejecting a name is always acceptable.
            }
        }
    }

    /// A resolved path always stays inside its directory.
    #[test]
    fn a_resolved_path_stays_inside_its_directory(
        name in "[a-zA-Z0-9._-]{1,32}",
        directory in "/tmp/[a-z]{1,8}",
    ) {
        let directory = std::path::Path::new(&directory);
        if let Ok(safe) = sanitize_filename(&name) {
            let path = resolve_in_directory(directory, &safe).unwrap();
            prop_assert_eq!(path.parent(), Some(directory));
        }
    }

    /// The hash of a message never changes.
    #[test]
    fn the_hash_is_deterministic(data in proptest::collection::vec(any::<u8>(), 0..8192)) {
        prop_assert_eq!(sha256(&data), sha256(&data));
        prop_assert_eq!(sha256(&data).len(), 32);
    }

    /// The key derivation is deterministic and separates its outputs.
    #[test]
    fn the_key_derivation_is_deterministic(ikm in proptest::collection::vec(any::<u8>(), 16..64)) {
        let mut first = [0u8; 32];
        let mut second = [0u8; 32];
        hkdf_extract_expand(Some(&ikm), &ikm, b"test", &mut first).unwrap();
        hkdf_extract_expand(Some(&ikm), &ikm, b"test", &mut second).unwrap();
        prop_assert_eq!(first, second);

        let mut other = [0u8; 32];
        hkdf_extract_expand(Some(&ikm), &ikm, b"other", &mut other).unwrap();
        prop_assert_ne!(first, other);
    }
}
