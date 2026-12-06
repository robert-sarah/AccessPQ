//! APQ-MP frame format.
//!
//! ```text
//! ┌──────────────────────────────────────────────┐
//! │  magic      : 2 octets  = 0x41 0x50 ("AP")   │
//! │  version    : 1 octet   = 0x01               │
//! │  type       : 1 octet   (see FrameType)      │
//! │  flags      : 1 octet   (see FrameFlags)     │
//! │  msg_id     : 16 octets (UUID v7)            │
//! │  timestamp  : 8 octets  (ms epoch, u64 BE)   │
//! │  seq        : 4 octets  (u32, monotone)      │
//! │  payload_len: 4 octets  (u32 BE)             │
//! │  nonce      : 12 octets (aleatoire)          │
//! │  payload    : N octets  (chiffre, AEAD)      │
//! │  tag        : 16 octets (HMAC-SHA256 tronqué) │
//! └──────────────────────────────────────────────┘
//! ```
//!
//! The header is 37 bytes long. The payload is encrypted with the AEAD of
//! the session, and the tag is the truncated HMAC of the header, the nonce
//! and the ciphertext, with a per-session key derived from the QUIC TLS
//! exporter: a frame cannot be replayed or modified outside of the session
//! it belongs to.

use hmac::{Hmac, KeyInit, Mac};
use sha2::Sha256;
use subtle::ConstantTimeEq;

use uuid::Uuid;

use crate::constants::{APQ_MP_MAGIC, APQ_MP_VERSION, FRAME_HEADER_LEN, FRAME_MAC_LEN};
use crate::crypto::aead::{AEAD_NONCE_LEN, AEAD_TAG_LEN, Aead, AeadAlgorithm};
use crate::error::{Error, Result};

type HmacSha256 = Hmac<Sha256>;

/// Maximum accepted payload length (16 MiB), a hard limit against memory abuse.
pub const MAX_PAYLOAD_LEN: usize = 16 * 1024 * 1024;

/// Message type carried in the frame header.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum FrameType {
    /// Application message.
    Data = 0x01,
    /// Cumulative acknowledgement plus a selective bitmap.
    Ack = 0x02,
    /// Targeted retransmission request.
    Nack = 0x03,
    /// Keepalive and application level RTT measurement.
    ///
    /// The payload carries `{"kind":"ping"}` or `{"kind":"pong"}`.
    Ping = 0x04,
    /// Topic subscription.
    ///
    /// The payload carries `{"op":"subscribe"|"unsubscribe","topic":"…"}`.
    Subscribe = 0x05,
    /// Fragment of a payload larger than the maximum message size.
    Chunk = 0x06,
    /// Application level error.
    Error = 0x07,
    /// Clean shutdown notification.
    Close = 0x08,
}

impl FrameType {
    /// Decode a type byte.
    pub fn from_u8(value: u8) -> Result<Self> {
        Ok(match value {
            0x01 => FrameType::Data,
            0x02 => FrameType::Ack,
            0x03 => FrameType::Nack,
            0x04 => FrameType::Ping,
            0x05 => FrameType::Subscribe,
            0x06 => FrameType::Chunk,
            0x07 => FrameType::Error,
            0x08 => FrameType::Close,
            other => {
                return Err(Error::protocol(format!("unknown frame type 0x{other:02x}")));
            }
        })
    }

    /// The numeric value carried on the wire.
    pub fn as_u8(self) -> u8 {
        self as u8
    }
}

/// Frame header flags.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct FrameFlags(pub u8);

impl FrameFlags {
    /// The payload is compressed with zstd.
    pub const COMPRESSED: u8 = 0x01;
    /// The payload is encrypted end to end.
    pub const E2EE: u8 = 0x02;
    /// The sender expects an acknowledgement.
    pub const REQUIRE_ACK: u8 = 0x04;
    /// The operation is idempotent and may be sent in 0-RTT.
    pub const IDEMPOTENT: u8 = 0x08;

    /// Build a flag set.
    pub fn new(bits: u8) -> Self {
        FrameFlags(bits)
    }

    /// Whether a bit is set.
    pub fn contains(self, bit: u8) -> bool {
        self.0 & bit != 0
    }

    /// Set a bit.
    pub fn with(mut self, bit: u8) -> Self {
        self.0 |= bit;
        self
    }

    /// The raw bits.
    pub fn bits(self) -> u8 {
        self.0
    }
}

/// The fixed part of an APQ-MP frame.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FrameHeader {
    /// Message type.
    pub frame_type: FrameType,
    /// Header flags.
    pub flags: FrameFlags,
    /// Unique message identifier (UUID v7, time ordered).
    pub msg_id: Uuid,
    /// Creation timestamp, in milliseconds since the Unix epoch.
    pub timestamp: u64,
    /// Monotone sequence number, per session and direction.
    pub seq: u32,
    /// Length of the payload, in bytes.
    pub payload_len: u32,
}

/// A complete APQ-MP frame.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Frame {
    /// Frame header.
    pub header: FrameHeader,
    /// Frame payload (CBOR by convention).
    pub payload: Vec<u8>,
}

impl Frame {
    /// Build a frame with a fresh identifier and timestamp.
    pub fn new(frame_type: FrameType, flags: FrameFlags, seq: u32, payload: Vec<u8>) -> Self {
        Frame {
            header: FrameHeader {
                frame_type,
                flags,
                msg_id: Uuid::now_v7(),
                timestamp: crate::util::now_millis(),
                seq,
                payload_len: payload.len() as u32,
            },
            payload,
        }
    }

    /// Build a frame with an explicit identifier (used by the test suites).
    pub fn with_id(
        frame_type: FrameType,
        flags: FrameFlags,
        msg_id: Uuid,
        seq: u32,
        payload: Vec<u8>,
    ) -> Self {
        let mut frame = Frame::new(frame_type, flags, seq, payload);
        frame.header.msg_id = msg_id;
        frame
    }

    /// Whether the payload is compressed.
    pub fn is_compressed(&self) -> bool {
        self.header.flags.contains(FrameFlags::COMPRESSED)
    }

    /// Whether the payload is encrypted end to end.
    pub fn is_e2ee(&self) -> bool {
        self.header.flags.contains(FrameFlags::E2EE)
    }

    /// Whether the sender expects an acknowledgement.
    pub fn requires_ack(&self) -> bool {
        self.header.flags.contains(FrameFlags::REQUIRE_ACK)
    }

    /// Whether the operation is idempotent.
    pub fn is_idempotent(&self) -> bool {
        self.header.flags.contains(FrameFlags::IDEMPOTENT)
    }

    /// Encode the frame and compute its authentication tag.
    ///
    /// The returned buffer is `header || payload || mac`.
    pub fn encode(
        &self,
        mac_key: &[u8; 32],
        aead_key: &[u8; 32],
        algorithm: AeadAlgorithm,
    ) -> Result<Vec<u8>> {
        if self.payload.len() > MAX_PAYLOAD_LEN {
            return Err(Error::protocol(format!(
                "payload of {} bytes exceeds the {MAX_PAYLOAD_LEN} byte limit",
                self.payload.len()
            )));
        }
        let header = self.encode_header();

        // The payload is encrypted with the AEAD of the session: the relay,
        // and any middlebox that terminates the TLS, never sees it. The
        // header is the associated data: it cannot be modified without
        // breaking the authentication.
        let nonce = crate::crypto::random::random_array::<AEAD_NONCE_LEN>();
        let cipher = Aead::from_bytes(algorithm, *aead_key);
        let ciphertext = cipher.encrypt(&nonce, &header, &self.payload)?;

        let mut out =
            Vec::with_capacity(header.len() + AEAD_NONCE_LEN + ciphertext.len() + FRAME_MAC_LEN);
        out.extend_from_slice(&header);
        out.extend_from_slice(&nonce);
        out.extend_from_slice(&ciphertext);

        let mut mac = HmacSha256::new_from_slice(mac_key)
            .map_err(|_| Error::crypto("invalid MAC key length"))?;
        mac.update(&out);
        let tag = mac.finalize().into_bytes();
        out.extend_from_slice(&tag[..FRAME_MAC_LEN]);
        Ok(out)
    }

    /// Encode just the header.
    pub fn encode_header(&self) -> [u8; FRAME_HEADER_LEN] {
        let mut header = [0u8; FRAME_HEADER_LEN];
        header[0..2].copy_from_slice(&APQ_MP_MAGIC);
        header[2] = APQ_MP_VERSION;
        header[3] = self.header.frame_type.as_u8();
        header[4] = self.header.flags.bits();
        header[5..21].copy_from_slice(self.header.msg_id.as_bytes());
        header[21..29].copy_from_slice(&self.header.timestamp.to_be_bytes());
        header[29..33].copy_from_slice(&self.header.seq.to_be_bytes());
        header[33..37].copy_from_slice(&(self.payload.len() as u32).to_be_bytes());
        header
    }

    /// Decode and authenticate a frame.
    ///
    /// The MAC is verified in constant time; a frame that fails authentication
    /// is rejected before its payload is interpreted.
    pub fn decode(
        bytes: &[u8],
        mac_key: &[u8; 32],
        aead_key: &[u8; 32],
        algorithm: AeadAlgorithm,
    ) -> Result<Self> {
        if bytes.len() < FRAME_HEADER_LEN + AEAD_NONCE_LEN + FRAME_MAC_LEN {
            return Err(Error::protocol(format!(
                "frame is too short: {} bytes (minimum {})",
                bytes.len(),
                FRAME_HEADER_LEN + AEAD_NONCE_LEN + FRAME_MAC_LEN
            )));
        }
        if bytes[0..2] != APQ_MP_MAGIC {
            return Err(Error::protocol("invalid frame magic"));
        }
        if bytes[2] != APQ_MP_VERSION {
            return Err(Error::protocol(format!(
                "unsupported frame version 0x{:02x}",
                bytes[2]
            )));
        }

        let frame_type = FrameType::from_u8(bytes[3])?;
        let flags = FrameFlags::new(bytes[4]);
        let msg_id = Uuid::from_slice(&bytes[5..21])
            .map_err(|_| Error::protocol("invalid message identifier"))?;
        let timestamp = u64::from_be_bytes(bytes[21..29].try_into().unwrap());
        let seq = u32::from_be_bytes(bytes[29..33].try_into().unwrap());
        let payload_len = u32::from_be_bytes(bytes[33..37].try_into().unwrap()) as usize;

        if payload_len > MAX_PAYLOAD_LEN {
            return Err(Error::protocol(format!(
                "declared payload length {payload_len} exceeds the {MAX_PAYLOAD_LEN} byte limit"
            )));
        }
        // The ciphertext is the plaintext, the nonce and the tag of the
        // AEAD.
        let ciphertext_len = payload_len + AEAD_TAG_LEN;
        let expected_len = FRAME_HEADER_LEN + AEAD_NONCE_LEN + ciphertext_len + FRAME_MAC_LEN;
        if bytes.len() != expected_len {
            return Err(Error::protocol(format!(
                "frame length mismatch: got {} bytes, header declares {expected_len}",
                bytes.len()
            )));
        }

        // Authenticate the header, the nonce and the ciphertext before
        // using them.
        let signed = &bytes[..FRAME_HEADER_LEN + AEAD_NONCE_LEN + ciphertext_len];
        let mut mac = HmacSha256::new_from_slice(mac_key)
            .map_err(|_| Error::crypto("invalid MAC key length"))?;
        mac.update(signed);
        let expected = mac.finalize().into_bytes();
        if expected[..FRAME_MAC_LEN]
            .ct_eq(&bytes[FRAME_HEADER_LEN + AEAD_NONCE_LEN + ciphertext_len..])
            .unwrap_u8()
            != 1
        {
            return Err(Error::security("frame authentication failed"));
        }

        // The payload is decrypted with the AEAD of the session. The
        // header is the associated data: a frame that was moved, or whose
        // header was modified, is refused.
        let mut nonce = [0u8; AEAD_NONCE_LEN];
        nonce.copy_from_slice(&bytes[FRAME_HEADER_LEN..FRAME_HEADER_LEN + AEAD_NONCE_LEN]);
        let cipher = Aead::from_bytes(algorithm, *aead_key);
        let payload = cipher.decrypt(
            &nonce,
            &bytes[..FRAME_HEADER_LEN],
            &bytes[FRAME_HEADER_LEN + AEAD_NONCE_LEN
                ..FRAME_HEADER_LEN + AEAD_NONCE_LEN + ciphertext_len],
        )?;

        Ok(Frame {
            header: FrameHeader {
                frame_type,
                flags,
                msg_id,
                timestamp,
                seq,
                payload_len: payload_len as u32,
            },
            payload,
        })
    }

    /// Decode a frame without verifying the MAC.
    ///
    /// Only used by fuzzers and by the diagnostics tooling: never on a
    /// received frame.
    pub fn decode_unverified(bytes: &[u8]) -> Result<Self> {
        let mut copy = bytes.to_vec();
        if copy.len() < FRAME_HEADER_LEN + FRAME_MAC_LEN {
            return Err(Error::protocol("frame is too short"));
        }
        let payload_len = u32::from_be_bytes(copy[33..37].try_into().unwrap()) as usize;
        if payload_len > MAX_PAYLOAD_LEN {
            return Err(Error::protocol("payload length out of range"));
        }
        copy.truncate(FRAME_HEADER_LEN + payload_len);
        let payload = copy[FRAME_HEADER_LEN..].to_vec();
        Ok(Frame {
            header: FrameHeader {
                frame_type: FrameType::from_u8(copy[3])?,
                flags: FrameFlags::new(copy[4]),
                msg_id: Uuid::from_slice(&copy[5..21])
                    .map_err(|_| Error::protocol("invalid message identifier"))?,
                timestamp: u64::from_be_bytes(copy[21..29].try_into().unwrap()),
                seq: u32::from_be_bytes(copy[29..33].try_into().unwrap()),
                payload_len: payload_len as u32,
            },
            payload,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn aead_key() -> [u8; 32] {
        [0x22u8; 32]
    }

    fn key() -> [u8; 32] {
        [42u8; 32]
    }

    #[test]
    fn roundtrip() {
        let frame = Frame::new(
            FrameType::Data,
            FrameFlags::new(FrameFlags::REQUIRE_ACK),
            7,
            b"hello".to_vec(),
        );
        let encoded = frame
            .encode(&key(), &aead_key(), AeadAlgorithm::Aes256Gcm)
            .unwrap();
        let decoded =
            Frame::decode(&encoded, &key(), &aead_key(), AeadAlgorithm::Aes256Gcm).unwrap();
        assert_eq!(decoded, frame);
        assert_eq!(decoded.header.seq, 7);
        assert!(decoded.requires_ack());
    }

    #[test]
    fn header_layout_is_stable() {
        let frame = Frame::new(FrameType::Data, FrameFlags::default(), 1, vec![0u8; 3]);
        let encoded = frame
            .encode(&key(), &aead_key(), AeadAlgorithm::Aes256Gcm)
            .unwrap();
        assert_eq!(&encoded[0..2], b"AP");
        assert_eq!(encoded[2], 0x01);
        assert_eq!(encoded[3], 0x01);
        assert_eq!(encoded[4], 0x00);
        // The header, the nonce, the ciphertext (the payload and the tag
        // of the AEAD) and the authentication tag of the frame.
        assert_eq!(
            encoded.len(),
            FRAME_HEADER_LEN + AEAD_NONCE_LEN + 3 + AEAD_TAG_LEN + FRAME_MAC_LEN
        );
    }

    #[test]
    fn wrong_key_is_rejected() {
        let frame = Frame::new(FrameType::Data, FrameFlags::default(), 1, b"x".to_vec());
        let encoded = frame
            .encode(&key(), &aead_key(), AeadAlgorithm::Aes256Gcm)
            .unwrap();
        let err =
            Frame::decode(&encoded, &[0u8; 32], &aead_key(), AeadAlgorithm::Aes256Gcm).unwrap_err();
        assert!(matches!(err, Error::Security(_)));
    }

    #[test]
    fn tampered_payload_is_rejected() {
        let frame = Frame::new(FrameType::Data, FrameFlags::default(), 1, b"hello".to_vec());
        let mut encoded = frame
            .encode(&key(), &aead_key(), AeadAlgorithm::Aes256Gcm)
            .unwrap();
        let idx = FRAME_HEADER_LEN;
        encoded[idx] ^= 0xff;
        assert!(Frame::decode(&encoded, &key(), &aead_key(), AeadAlgorithm::Aes256Gcm).is_err());
    }

    #[test]
    fn truncated_frame_is_rejected() {
        let frame = Frame::new(FrameType::Data, FrameFlags::default(), 1, b"hello".to_vec());
        let encoded = frame
            .encode(&key(), &aead_key(), AeadAlgorithm::Aes256Gcm)
            .unwrap();
        assert!(
            Frame::decode(
                &encoded[..encoded.len() - 1],
                &key(),
                &aead_key(),
                AeadAlgorithm::Aes256Gcm
            )
            .is_err()
        );
        assert!(
            Frame::decode(
                &encoded[..10],
                &key(),
                &aead_key(),
                AeadAlgorithm::Aes256Gcm
            )
            .is_err()
        );
    }

    #[test]
    fn bad_magic_is_rejected() {
        let frame = Frame::new(FrameType::Data, FrameFlags::default(), 1, b"hello".to_vec());
        let mut encoded = frame
            .encode(&key(), &aead_key(), AeadAlgorithm::Aes256Gcm)
            .unwrap();
        encoded[0] = b'X';
        assert!(Frame::decode(&encoded, &key(), &aead_key(), AeadAlgorithm::Aes256Gcm).is_err());
    }

    #[test]
    fn unknown_type_is_rejected() {
        let frame = Frame::new(FrameType::Data, FrameFlags::default(), 1, b"hello".to_vec());
        let mut encoded = frame
            .encode(&key(), &aead_key(), AeadAlgorithm::Aes256Gcm)
            .unwrap();
        encoded[3] = 0x7f;
        assert!(Frame::decode(&encoded, &key(), &aead_key(), AeadAlgorithm::Aes256Gcm).is_err());
    }

    #[test]
    fn oversized_payload_is_rejected() {
        let frame = Frame::new(
            FrameType::Data,
            FrameFlags::default(),
            1,
            vec![0u8; MAX_PAYLOAD_LEN + 1],
        );
        assert!(
            frame
                .encode(&key(), &aead_key(), AeadAlgorithm::Aes256Gcm)
                .is_err()
        );
    }
}
