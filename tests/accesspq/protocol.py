"""The reference implementation of the APQ-MP framing.

The tests use this module to check the wire format of the implementation
against the specification, independently of the Rust code: the framing is
simple enough to be re-implemented in a few lines, and an independent
implementation is the cheapest way to catch an accidental change of the
format.
"""

from __future__ import annotations

import hashlib
import hmac
import os
import struct
from dataclasses import dataclass

from cryptography.hazmat.primitives.ciphers.aead import AESGCM, ChaCha20Poly1305

# The magic bytes at the beginning of every frame.
MAGIC = b"AP"

# The version of the framing.
VERSION = 1

# The length of the frame header.
HEADER_LEN = 37

# The length of the authentication tag.
MAC_LEN = 16

# The length of the nonce of the AEAD.
NONCE_LEN = 12

# The length of the tag of the AEAD.
AEAD_TAG_LEN = 16

# The AEAD algorithms of the project.
AEAD_AES_256_GCM = "aes-256-gcm"
AEAD_CHACHA20_POLY1305 = "chacha20-poly1305"

# The maximum accepted payload.
MAX_PAYLOAD_LEN = 16 * 1024 * 1024

# The size of the anti-replay window of a session.
SEQUENCE_WINDOW = 4096

# The frame types.
FRAME_DATA = 0x01
FRAME_ACK = 0x02
FRAME_NACK = 0x03
FRAME_PING = 0x04
FRAME_SUBSCRIBE = 0x05
FRAME_CHUNK = 0x06
FRAME_ERROR = 0x07
FRAME_CLOSE = 0x08

# The frame flags.
FLAG_COMPRESSED = 0x01
FLAG_E2EE = 0x02
FLAG_REQUIRE_ACK = 0x04
FLAG_IDEMPOTENT = 0x08


class ProtocolError(ValueError):
    """The frame does not follow the specification."""


@dataclass
class Frame:
    """A decoded APQ-MP frame."""

    frame_type: int
    flags: int
    msg_id: bytes
    timestamp: int
    sequence: int
    payload: bytes

    def encode(
        self,
        mac_key: bytes,
        aead_key: bytes | None = None,
        algorithm: str = AEAD_AES_256_GCM,
    ) -> bytes:
        """Encode the frame, encrypt the payload and compute the tag.

        The payload is encrypted with the AEAD of the session, and the
        header is the associated data: it cannot be modified without
        breaking the authentication.
        """
        header = self.encode_header()
        if aead_key is None:
            # The clear mode is only used by the tests of the format.
            signed = header + self.payload
            tag = hmac.new(mac_key, signed, hashlib.sha256).digest()[:MAC_LEN]
            return signed + tag

        nonce = os.urandom(NONCE_LEN)
        ciphertext = _cipher(algorithm, aead_key).encrypt(nonce, self.payload, header)
        signed = header + nonce + ciphertext
        tag = hmac.new(mac_key, signed, hashlib.sha256).digest()[:MAC_LEN]
        return signed + tag

    def encode_header(self) -> bytes:
        """Encode the header of the frame."""
        if len(self.msg_id) != 16:
            raise ProtocolError("the message identifier must be 16 bytes long")
        return (
            MAGIC
            + struct.pack("!BB", VERSION, self.frame_type)
            + struct.pack("!B", self.flags)
            + self.msg_id
            + struct.pack("!Q", self.timestamp)
            + struct.pack("!I", self.sequence)
            + struct.pack("!I", len(self.payload))
        )


def _cipher(algorithm: str, key: bytes):
    """Build the AEAD of the algorithm."""
    if algorithm == AEAD_AES_256_GCM:
        return AESGCM(key)
    if algorithm == AEAD_CHACHA20_POLY1305:
        return ChaCha20Poly1305(key)
    raise ProtocolError(f"unknown algorithm {algorithm}")


def decode(
    data: bytes,
    mac_key: bytes | None = None,
    aead_key: bytes | None = None,
    algorithm: str = AEAD_AES_256_GCM,
) -> Frame:
    """Decode a frame, and check its authentication tag when a key is given."""
    if len(data) < HEADER_LEN + NONCE_LEN + MAC_LEN:
        raise ProtocolError("the frame is too short")

    if data[0:2] != MAGIC:
        raise ProtocolError("invalid magic")

    if data[2] != VERSION:
        raise ProtocolError(f"unsupported version {data[2]}")

    frame_type = data[3]
    flags = data[4]
    msg_id = data[5:21]
    timestamp = struct.unpack("!Q", data[21:29])[0]
    sequence = struct.unpack("!I", data[29:33])[0]
    payload_len = struct.unpack("!I", data[33:37])[0]

    if payload_len > MAX_PAYLOAD_LEN:
        raise ProtocolError(f"the payload of {payload_len} bytes is too large")

    ciphertext_len = payload_len + AEAD_TAG_LEN
    if len(data) != HEADER_LEN + NONCE_LEN + ciphertext_len + MAC_LEN:
        raise ProtocolError("the length of the frame does not match its header")

    if mac_key is not None:
        signed = data[: HEADER_LEN + NONCE_LEN + ciphertext_len]
        expected = hmac.new(mac_key, signed, hashlib.sha256).digest()[:MAC_LEN]
        if not hmac.compare_digest(
            expected, data[HEADER_LEN + NONCE_LEN + ciphertext_len :]
        ):
            raise ProtocolError("the authentication tag does not match")

    if aead_key is None:
        payload = data[HEADER_LEN : HEADER_LEN + payload_len]
    else:
        nonce = data[HEADER_LEN : HEADER_LEN + NONCE_LEN]
        ciphertext = data[
            HEADER_LEN + NONCE_LEN : HEADER_LEN + NONCE_LEN + ciphertext_len
        ]
        try:
            payload = _cipher(algorithm, aead_key).decrypt(
                nonce, ciphertext, data[:HEADER_LEN]
            )
        except Exception as error:  # noqa: BLE001
            raise ProtocolError(f"the payload cannot be decrypted: {error}") from error

    return Frame(frame_type, flags, msg_id, timestamp, sequence, payload)


class SequenceWindow:
    """The anti-replay window of the receiver.

    The implementation of the specification keeps the highest sequence
    number that was received: a frame whose number was already seen is a
    replay, and a frame that is too far ahead is refused as well.
    """

    def __init__(self) -> None:
        self.highest_seq = 0

    def accept(self, sequence: int) -> None:
        """Accept a sequence number, or refuse the frame."""
        if sequence == 0:
            raise ProtocolError("the sequence number is zero")
        if sequence <= self.highest_seq:
            raise ProtocolError(
                f"replayed frame: the sequence number {sequence} was already received"
            )
        if sequence > self.highest_seq + SEQUENCE_WINDOW:
            raise ProtocolError(f"the sequence number {sequence} is too far ahead")
        self.highest_seq = sequence


def encode_chunk(index: int, total: int, content: bytes, compressed: bool = False) -> bytes:
    """Encode a file chunk with the compact binary format of APQ-FT."""
    digest = hashlib.blake3b(content).hexdigest().encode() if _has_blake3() else \
        hashlib.sha256(content).hexdigest().encode()

    buffer = bytearray()
    buffer.append(1)  # version
    buffer.append(0x01 if compressed else 0x00)
    buffer += struct.pack("!Q", index)
    buffer += struct.pack("!Q", total)
    buffer += struct.pack("!H", len(digest))
    buffer += digest
    buffer += struct.pack("!I", len(content))
    buffer += content
    return bytes(buffer)


def decode_chunk(data: bytes) -> tuple[int, int, bytes, bool]:
    """Decode a file chunk, and return the index, the total, the content and
    the compression flag."""
    if len(data) < 24:
        raise ProtocolError("the chunk is too short")

    if data[0] != 1:
        raise ProtocolError(f"unsupported chunk version {data[0]}")

    compressed = data[1] & 0x01 != 0
    index = struct.unpack("!Q", data[2:10])[0]
    total = struct.unpack("!Q", data[10:18])[0]
    hash_len = struct.unpack("!H", data[18:20])[0]
    hash_end = 20 + hash_len

    if len(data) < hash_end + 4:
        raise ProtocolError("the chunk is truncated")

    length = struct.unpack("!I", data[hash_end : hash_end + 4])[0]
    if len(data) != hash_end + 4 + length:
        raise ProtocolError("the length of the chunk does not match")

    return index, total, data[hash_end + 4 :], compressed


def _has_blake3() -> bool:
    """Whether the `blake3` module is available."""
    try:
        import blake3  # noqa: F401

        return True
    except ImportError:
        return False
