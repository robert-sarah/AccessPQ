//! Session state derived from the TLS handshake, and frame I/O over QUIC
//! streams.

use std::time::Duration;

use quinn::{Connection, RecvStream, SendStream};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

use crate::apq_mp::frame::{Frame, FrameHeader};
use crate::constants::{FRAME_HEADER_LEN, FRAME_MAC_LEN, KDF_CONTEXT_SESSION};
use crate::crypto::aead::AeadAlgorithm;
use crate::crypto::aead::{AEAD_NONCE_LEN, AEAD_TAG_LEN};
use crate::error::{Error, Result};

/// Length of the session material exchanged in the preamble.
pub const SESSION_MATERIAL_LEN: usize = 32;

/// Keys bound to a QUIC session.
///
/// The keys are derived from the TLS exporter of the **client**.
///
/// The TLS exporter of RFC 5705 is not symmetric in practice: rustls prefixes
/// the label with `EXPORTER-Channel-0` on the client and
/// `EXPORTER-Channel-1` on the server (RFC 9266), so the two endpoints derive
/// different values from the same handshake. AccessPQ therefore sends the
/// client exporter value in the preamble of the control stream, inside the
/// TLS protected channel, and both endpoints derive the same keys from it.
///
/// The material is fresh for every connection, never leaves the encrypted
/// channel, and cannot be tampered with: the TLS handshake already
/// authenticated both peers.
#[derive(Debug, Clone)]
pub struct SessionKeys {
    /// Key used to authenticate APQ-MP frames.
    pub mac_key: [u8; 32],
    /// Key used by the application layer AEAD.
    pub aead_key: [u8; 32],
    /// The material the keys were derived from.
    pub material: [u8; SESSION_MATERIAL_LEN],
    /// AEAD algorithm in use.
    pub algorithm: AeadAlgorithm,
}

impl SessionKeys {
    /// Derive the session keys from the client side of a live connection.
    ///
    /// This is what the client does; the returned material is the preamble it
    /// sends to the server.
    pub fn derive_client(connection: &Connection, algorithm: AeadAlgorithm) -> Result<Self> {
        let mut material = [0u8; SESSION_MATERIAL_LEN];
        connection
            .export_keying_material(&mut material, KDF_CONTEXT_SESSION, b"accesspq")
            .map_err(|e| Error::crypto(format!("cannot export the session keys: {e:?}")))?;
        let mut keys = Self::from_material(&material, algorithm);
        keys.material = material;
        Ok(keys)
    }

    /// Derive the session keys from the material received in the preamble.
    pub fn from_material(material: &[u8; SESSION_MATERIAL_LEN], algorithm: AeadAlgorithm) -> Self {
        let mut mac_key = [0u8; 32];
        let mut aead_key = [0u8; 32];
        let _ = crate::crypto::kdf::hkdf_extract_expand(
            Some(material),
            material,
            b"accesspq mac key v1",
            &mut mac_key,
        );
        let _ = crate::crypto::kdf::hkdf_extract_expand(
            Some(material),
            material,
            b"accesspq aead key v1",
            &mut aead_key,
        );
        SessionKeys {
            mac_key,
            aead_key,
            material: *material,
            algorithm,
        }
    }
}

/// Accept an inbound sequence number.
///
/// A frame that was already received is a replay and is refused. A frame
/// that is too far ahead is refused too: it is either a forged sequence
/// number, or a frame that was buffered for too long.
pub fn accept_sequence(highest: &mut u32, seq: u32) -> Result<()> {
    const WINDOW: u32 = 4096;

    if seq == 0 {
        return Err(Error::protocol("the sequence number is zero".to_string()));
    }
    if seq <= *highest {
        return Err(Error::security(format!(
            "replayed frame: the sequence number {seq} was already received"
        )));
    }
    if seq > highest.saturating_add(WINDOW) {
        return Err(Error::protocol(format!(
            "the sequence number {seq} is too far ahead"
        )));
    }
    *highest = seq;
    Ok(())
}

/// Write the session preamble on the control stream.
pub async fn write_session_preamble<W: AsyncWrite + Unpin + ?Sized>(
    writer: &mut W,
    material: &[u8; SESSION_MATERIAL_LEN],
) -> Result<()> {
    writer
        .write_all(material)
        .await
        .map_err(|e| Error::transport(format!("cannot write the session preamble: {e}")))?;
    writer
        .flush()
        .await
        .map_err(|e| Error::transport(format!("cannot flush the session preamble: {e}")))?;
    Ok(())
}

/// Read the session preamble from the control stream.
pub async fn read_session_preamble<R: AsyncRead + Unpin + ?Sized>(
    reader: &mut R,
) -> Result<[u8; SESSION_MATERIAL_LEN]> {
    let mut material = [0u8; SESSION_MATERIAL_LEN];
    reader
        .read_exact(&mut material)
        .await
        .map_err(|e| Error::transport(format!("cannot read the session preamble: {e}")))?;
    Ok(material)
}

/// Write a frame on a QUIC stream.
pub async fn write_frame(send: &mut SendStream, frame: &Frame, keys: &SessionKeys) -> Result<()> {
    let encoded = frame.encode(&keys.mac_key, &keys.aead_key, keys.algorithm)?;
    send.write_all(&encoded)
        .await
        .map_err(|e| Error::transport(format!("cannot write the frame: {e}")))?;
    Ok(())
}

/// Read a frame from a QUIC stream.
///
/// The function returns `Ok(None)` when the peer closed the stream cleanly.
pub async fn read_frame(recv: &mut RecvStream, keys: &SessionKeys) -> Result<Option<Frame>> {
    let mut header = [0u8; FRAME_HEADER_LEN];
    match recv.read_exact(&mut header).await {
        Ok(_) => {}
        Err(quinn::ReadExactError::FinishedEarly(_)) => return Ok(None),
        Err(e) => {
            return Err(Error::transport(format!(
                "cannot read the frame header: {e}"
            )));
        }
    }

    let payload_len = u32::from_be_bytes(header[33..37].try_into().unwrap()) as usize;
    if payload_len > crate::apq_mp::frame::MAX_PAYLOAD_LEN {
        return Err(Error::protocol(format!(
            "the peer announced a payload of {payload_len} bytes, which exceeds the limit"
        )));
    }

    // The body is the nonce, the ciphertext (the payload and the tag of
    // the AEAD) and the authentication tag of the frame.
    let mut body = vec![0u8; AEAD_NONCE_LEN + payload_len + AEAD_TAG_LEN + FRAME_MAC_LEN];
    if !body.is_empty() {
        match recv.read_exact(&mut body).await {
            Ok(_) => {}
            Err(quinn::ReadExactError::FinishedEarly(_)) => {
                return Err(Error::transport("the peer closed the stream mid-frame"));
            }
            Err(e) => return Err(Error::transport(format!("cannot read the frame body: {e}"))),
        }
    }

    let mut raw = Vec::with_capacity(FRAME_HEADER_LEN + body.len());
    raw.extend_from_slice(&header);
    raw.extend_from_slice(&body);

    Frame::decode(&raw, &keys.mac_key, &keys.aead_key, keys.algorithm).map(Some)
}

/// Write a raw buffer with a 4 byte length prefix.
pub async fn write_blob(send: &mut SendStream, payload: &[u8]) -> Result<()> {
    if payload.len() > u32::MAX as usize {
        return Err(Error::protocol("payload is too large to be framed"));
    }
    let mut framed = Vec::with_capacity(4 + payload.len());
    framed.extend_from_slice(&(payload.len() as u32).to_be_bytes());
    framed.extend_from_slice(payload);
    send.write_all(&framed)
        .await
        .map_err(|e| Error::transport(format!("cannot write the payload: {e}")))?;
    Ok(())
}

/// Read a buffer written by [`write_blob`].
pub async fn read_blob(recv: &mut RecvStream) -> Result<Option<Vec<u8>>> {
    let mut length = [0u8; 4];
    match recv.read_exact(&mut length).await {
        Ok(_) => {}
        Err(quinn::ReadExactError::FinishedEarly(_)) => return Ok(None),
        Err(e) => return Err(Error::transport(format!("cannot read the length: {e}"))),
    }
    let len = u32::from_be_bytes(length) as usize;
    if len > crate::constants::MAX_FILE_SIZE as usize {
        return Err(Error::protocol("the peer announced an oversized payload"));
    }
    let mut payload = vec![0u8; len];
    if len > 0 {
        match recv.read_exact(&mut payload).await {
            Ok(_) => {}
            Err(quinn::ReadExactError::FinishedEarly(_)) => {
                return Err(Error::transport(
                    "the peer closed the stream before the end of the payload",
                ));
            }
            Err(e) => return Err(Error::transport(format!("cannot read the payload: {e}"))),
        }
    }
    Ok(Some(payload))
}

/// The header of a frame, without its payload.
pub fn header_of(frame: &Frame) -> &FrameHeader {
    &frame.header
}

/// A short description of the peer address, for logs.
pub fn peer_label(connection: &Connection) -> String {
    connection.remote_address().to_string()
}

/// Default timeout applied to the handshake.
pub const DEFAULT_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);

#[cfg(test)]
mod tests {
    use super::*;

    /// A frame that was already received is refused: it is a replay.
    #[test]
    fn a_replayed_frame_is_refused() {
        let mut highest = 0u32;
        accept_sequence(&mut highest, 1).unwrap();
        accept_sequence(&mut highest, 2).unwrap();
        assert!(accept_sequence(&mut highest, 2).is_err());
        assert!(accept_sequence(&mut highest, 1).is_err());
    }

    /// The sequence number zero is reserved: it is not used by the frames
    /// of the protocol.
    #[test]
    fn the_sequence_number_zero_is_refused() {
        let mut highest = 0u32;
        assert!(accept_sequence(&mut highest, 0).is_err());
    }

    /// A frame that is too far ahead is refused: it is either forged, or
    /// it was buffered for too long.
    #[test]
    fn a_frame_that_is_too_far_ahead_is_refused() {
        let mut highest = 0u32;
        accept_sequence(&mut highest, 1).unwrap();
        assert!(accept_sequence(&mut highest, 100_000).is_err());
    }

    /// The window tolerates the gaps of a lossy network.
    #[test]
    fn the_gaps_are_tolerated() {
        let mut highest = 0u32;
        accept_sequence(&mut highest, 1).unwrap();
        accept_sequence(&mut highest, 1000).unwrap();
        accept_sequence(&mut highest, 1001).unwrap();
    }

    #[test]
    fn session_keys_are_deterministic_for_a_given_material() {
        let material = [7u8; SESSION_MATERIAL_LEN];
        let a = SessionKeys::from_material(&material, AeadAlgorithm::Aes256Gcm);
        let b = SessionKeys::from_material(&material, AeadAlgorithm::Aes256Gcm);
        assert_eq!(a.mac_key, b.mac_key);
        assert_eq!(a.aead_key, b.aead_key);
        assert_ne!(a.mac_key, a.aead_key);
    }

    #[test]
    fn different_material_yields_different_keys() {
        let a = SessionKeys::from_material(&[1u8; SESSION_MATERIAL_LEN], AeadAlgorithm::Aes256Gcm);
        let b = SessionKeys::from_material(&[2u8; SESSION_MATERIAL_LEN], AeadAlgorithm::Aes256Gcm);
        assert_ne!(a.mac_key, b.mac_key);
    }
}
