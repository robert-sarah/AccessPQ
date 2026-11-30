//! The frame decoder must never panic, whatever the bytes it receives.
//!
//! A frame comes from the network: a malformed frame must be refused, not
//! crash the process.

#![no_main]

use libfuzzer_sys::fuzz_target;

use accesspq::apq_mp::frame::Frame;
use accesspq::crypto::aead::AeadAlgorithm;

fuzz_target!(|data: &[u8]| {
    // The decoder of a frame that was never authenticated.
    let _ = Frame::decode_unverified(data);

    // The decoder of a frame, with a key.
    let mac_key = [0x11u8; 32];
    let aead_key = [0x22u8; 32];
    let _ = Frame::decode(data, &mac_key, &aead_key, AeadAlgorithm::Aes256Gcm);
    let _ = Frame::decode(data, &mac_key, &aead_key, AeadAlgorithm::ChaCha20Poly1305);
});
