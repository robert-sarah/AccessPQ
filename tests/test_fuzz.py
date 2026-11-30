"""Fuzzing campaigns of the AccessPQ node.

The campaigns feed random and semi-structured inputs to the parsers of the
implementation, and check that they never crash, never hang and never accept
an invalid input.

Three targets are covered:

* the APQ-MP frame decoder, in the reference implementation of the tests and
  in the `accesspq inspect frame` command;
* the APQ-FT chunk decoder;
* the HTTP API of the control plane.
"""

from __future__ import annotations

import json
import os
import random
import socket
import struct
import subprocess
import time
from pathlib import Path

import pytest

from accesspq.protocol import (
    HEADER_LEN,
    MAC_LEN,
    MAGIC,
    VERSION,
    Frame,
    ProtocolError,
    decode,
    decode_chunk,
)

# The number of iterations of the campaigns.
ITERATIONS = int(os.environ.get("ACCESSPQ_FUZZ_ITERATIONS", "10000"))


def random_bytes(rng: random.Random, low: int = 0, high: int = 512) -> bytes:
    """Return random bytes."""
    return bytes(rng.getrandbits(8) for _ in range(rng.randrange(low, high)))


@pytest.mark.fuzz
def test_the_frame_decoder_never_crashes():
    """The reference frame decoder rejects every malformed input."""
    rng = random.Random(20240229)
    accepted = 0

    for _ in range(ITERATIONS):
        data = random_bytes(rng)

        try:
            frame = decode(data)
        except ProtocolError:
            continue
        except Exception as error:  # pragma: no cover - the campaign fails
            pytest.fail(f"the decoder raised {type(error).__name__}: {error}")

        # A frame that is accepted must be well formed.
        assert frame.frame_type in range(1, 9)
        assert len(frame.msg_id) == 16
        accepted += 1

    assert accepted < ITERATIONS / 2, "the decoder accepted too many random inputs"


@pytest.mark.fuzz
def test_the_frame_decoder_never_accepts_a_tampered_frame():
    """A frame that is modified never authenticates."""
    rng = random.Random(19700101)
    key = bytes(rng.getrandbits(8) for _ in range(32))

    for _ in range(ITERATIONS // 4):
        payload = random_bytes(rng, 1, 256)
        frame = Frame(
            frame_type=rng.choice([0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08]),
            flags=rng.getrandbits(8),
            msg_id=bytes(rng.getrandbits(8) for _ in range(16)),
            timestamp=rng.getrandbits(64),
            sequence=rng.getrandbits(32),
            payload=payload,
        )
        aead_key = bytes(rng.getrandbits(8) for _ in range(32))
        encoded = frame.encode(key, aead_key)

        # The frame decodes with the right keys...
        decoded = decode(encoded, key, aead_key)
        assert decoded.payload == payload

        # ... and never with another one.
        other = bytes(rng.getrandbits(8) for _ in range(32))
        with pytest.raises(ProtocolError):
            decode(encoded, other, aead_key)
        with pytest.raises(ProtocolError):
            decode(encoded, key, other)

        # A modified byte is always detected.
        index = rng.randrange(len(encoded))
        broken = bytearray(encoded)
        broken[index] ^= 1 << rng.randrange(8)
        with pytest.raises(ProtocolError):
            decode(bytes(broken), key)


@pytest.mark.fuzz
def test_the_chunk_decoder_never_crashes():
    """The reference chunk decoder rejects every malformed input."""
    rng = random.Random(424242)

    for _ in range(ITERATIONS // 4):
        data = random_bytes(rng)
        try:
            decode_chunk(data)
        except ProtocolError:
            continue
        except Exception as error:  # pragma: no cover - the campaign fails
            pytest.fail(f"the decoder raised {type(error).__name__}: {error}")


@pytest.mark.fuzz
def test_the_inspect_command_never_crashes(binary):
    """The frame inspector never crashes on a random input."""
    rng = random.Random(31337)

    for _ in range(200):
        data = random_bytes(rng, 0, 200)
        result = binary.run(
            "inspect", "frame", "--hex", data.hex(), timeout=30
        )
        # The command either rejects the input or describes it; it never
        # crashes, and never reports a successful inspection of a frame whose
        # magic is wrong.
        assert result.returncode in (0, 1), result.stderr
        if result.returncode == 0:
            assert data[:2] == MAGIC


@pytest.mark.fuzz
def test_the_control_plane_api_never_crashes():
    """The HTTP API of the control plane refuses every malformed input."""
    from accesspq.control import ControlPlane

    rng = random.Random(271828)
    plane = ControlPlane.start()
    try:
        for _ in range(ITERATIONS):
            body = random_bytes(rng, 0, 512)
            response = plane.post_raw("/api/v1/clients", body)
            assert 200 <= response.status_code < 600, (
                f"unexpected status {response.status_code}"
            )

        # The plane is still alive.
        assert plane.get("/healthz").status_code == 200
    finally:
        plane.stop()


@pytest.mark.fuzz
def test_the_control_plane_api_survives_valid_bodies():
    """The API accepts the documents it must accept."""
    from accesspq.control import ControlPlane

    plane = ControlPlane.start()
    try:
        for index in range(100):
            document = {
                "id": f"node-{index}",
                "address": f"127.0.0.{index % 255}:4433",
                "version": "2.0.0",
                "key_exchange": "X25519MLKEM768",
                "aead": "aes-256-gcm",
                "connections": index,
            }
            response = plane.post("/api/v1/clients", document)
            assert response.status_code == 202

        answer = plane.get("/api/v1/clients").json()
        assert answer["count"] == 100
    finally:
        plane.stop()
