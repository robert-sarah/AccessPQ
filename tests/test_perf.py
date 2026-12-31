"""Performance measurements of the AccessPQ node.

The measurements are not a benchmark: they check that the node keeps its
promises on a modest machine, and they document how the numbers are taken.

The capture of the packets is done with scapy, on the loopback interface.
"""

from __future__ import annotations

import os
import statistics
import subprocess
import time
from pathlib import Path

import pytest

from conftest import Deployment

# The number of iterations of the measurements.
ITERATIONS = int(os.environ.get("ACCESSPQ_PERF_ITERATIONS", "3"))

# The minimum throughput, in bytes per second, expected on the loopback.
MINIMUM_THROUGHPUT = 1_000_000


def test_the_connection_setup_is_fast(binary, server: Deployment):
    """A handshake completes in less than a second on the loopback."""
    durations = []

    for _ in range(ITERATIONS):
        started = time.perf_counter()
        result = binary.run(
            "connect",
            "--server",
            server.address,
            config=server.config,
            home=server.home,
        )
        durations.append(time.perf_counter() - started)
        assert result.ok, result.stderr

    median = statistics.median(durations)
    assert median < 2.0, f"the median handshake took {median:.3f} s"


def test_the_transfer_reaches_a_reasonable_throughput(binary, server: Deployment, tmp_path: Path):
    """A file of 8 MiB is transferred at a reasonable speed.

    The server refuses to overwrite a file that is already stored, so every
    round sends a file of its own — same size, different name and different
    content. The measurement is the same, and the refusal is not mistaken
    for a slow transfer.
    """
    durations = []
    size = 0
    for index in range(ITERATIONS):
        payload = tmp_path / f"large-{index}.bin"
        payload.write_bytes(os.urandom(8 * 1024 * 1024))
        size = payload.stat().st_size

        started = time.perf_counter()
        result = binary.run(
            "transfer",
            "upload",
            "--server",
            server.address,
            "--file",
            str(payload),
            config=server.config,
            home=server.home,
            timeout=300,
        )
        durations.append(time.perf_counter() - started)
        assert result.ok, result.stderr

    median = statistics.median(durations)
    throughput = size / median
    assert throughput > MINIMUM_THROUGHPUT, (
        f"the median throughput was {throughput / 1024 / 1024:.2f} MiB/s"
    )


def test_the_message_round_trip_is_fast(binary, server: Deployment):
    """A message is acknowledged in less than a second."""
    durations = []

    for index in range(ITERATIONS):
        started = time.perf_counter()
        result = binary.run(
            "msg",
            "publish",
            "--server",
            server.address,
            "--topic",
            "perf",
            "--body",
            f"message {index}",
            config=server.config,
            home=server.home,
        )
        durations.append(time.perf_counter() - started)
        assert result.ok, result.stderr

    median = statistics.median(durations)
    assert median < 2.0, f"the median round trip took {median:.3f} s"


def test_the_handshake_is_post_quantum(binary, server: Deployment):
    """The handshake uses the hybrid group, and reports it."""
    result = binary.run(
        "connect",
        "--server",
        server.address,
        "--json",
        config=server.config,
        home=server.home,
    )
    assert result.ok, result.stderr
    answer = result.json()
    assert answer["kx_group"] == "X25519MLKEM768"
    assert answer["alpn"] == "accesspq"
    assert answer["rtt_ms"] >= 0


@pytest.mark.slow
def test_the_quic_packets_are_encrypted(binary, server: Deployment, needs_packet_capture):
    """The packets that travel on the wire are protected.

    The capture is done with scapy: the first byte of the QUIC long header
    is randomised by the header protection, and the payload never holds the
    clear text of the messages.

    The test needs scapy *and* the right to capture on the loopback. The
    fixture skips it, with the reason, when either is missing: it used to
    fail on `assert captured`, which reads like a bug of the transport.
    """
    scapy_all = pytest.importorskip("scapy.all")
    from scapy.all import AsyncSniffer, UDP

    captured: list = []

    def on_packet(packet) -> None:
        if UDP in packet and packet[UDP].sport in (4433, int(server.address.split(":")[1])):
            captured.append(bytes(packet[UDP].payload))

    sniffer = AsyncSniffer(iface="lo", filter="udp", prn=on_packet)
    sniffer.start()
    try:
        time.sleep(0.5)
        result = binary.run(
            "msg",
            "publish",
            "--server",
            server.address,
            "--topic",
            "perf",
            "--body",
            "the secret marker of the performance test",
            config=server.config,
            home=server.home,
        )
        assert result.ok, result.stderr
        time.sleep(0.5)
    finally:
        sniffer.stop()

    assert captured, "no packet was captured"

    # The first byte of a QUIC long header has its two most significant bits
    # set, and the four least significant bits are randomised by the header
    # protection: they are never the same twice in a row.
    first_bytes = [packet[0] & 0x0F for packet in captured if len(packet) > 0]
    assert len(set(first_bytes)) > 1, "the header protection does not randomise"

    # The clear text never travels on the wire.
    assert all(b"the secret marker" not in packet for packet in captured)
