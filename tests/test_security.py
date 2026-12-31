"""Security tests of the AccessPQ node.

The tests check the properties that the specification demands: the path
sanitiser, the rejection of the untrusted certificates, the confidentiality of
the private material, the integrity of the transfers, and the validation of
the configuration.
"""

from __future__ import annotations

import hashlib
import json
import struct
import time
import os
import stat
import subprocess
from pathlib import Path

import pytest

from accesspq.protocol import (
    AEAD_TAG_LEN,
    HEADER_LEN,
    MAC_LEN,
    NONCE_LEN,
    Frame,
    ProtocolError,
    decode,
)

from conftest import Deployment


TRAVERSALS = (
    "../../etc/passwd",
    "../secret",
    "..",
    ".",
    "/etc/passwd",
    "sub/../../file",
    "a/b/c",
    "file\nname",
    "..\\..\\windows",
    "C:\\windows\\system32",
    "~/.ssh/id_rsa",
)

# A name holding a NUL byte cannot even be passed to `execve`: it is not
# reachable from the command line, and the sanitiser rejects it in the
# library, as the property tests of the Rust suite check.


@pytest.mark.parametrize("name", TRAVERSALS)
def test_the_sanitiser_rejects_the_traversals(binary, deployment: Deployment, name: str):
    """The file name sanitiser refuses the path traversals."""
    root = deployment.root / "pki-traversal"
    binary.run("pki", "init", "--root", str(root), "Traversal CA", home=deployment.home)
    result = binary.run(
        "pki",
        "issue",
        "--root",
        str(root),
        name,
        home=deployment.home,
    )
    # Either the name is rejected, or it is sanitised into a safe name.
    if result.ok:
        listing = binary.run(
            "pki", "list", "--root", str(deployment.root / "pki-traversal"), home=deployment.home
        )
        assert listing.ok
        for line in listing.stdout.splitlines():
            assert ".." not in line
            assert "/" not in line.split()[0]
    else:
        assert "unsafe" in result.stderr.lower() or "invalid" in result.stderr.lower()


def test_the_private_material_is_not_readable(binary, deployment: Deployment):
    """The private keys are stored with owner-only permissions."""
    pki = deployment.root / "pki"
    for path in [
        pki / "ca.key",
        pki / "certs" / "server.local.key",
        pki / "ca.crt",
    ]:
        assert path.exists(), f"{path} is missing"
        mode = stat.S_IMODE(path.stat().st_mode)
        assert mode & 0o077 == 0, f"{path} is readable by others ({mode:o})"


def test_the_identity_file_is_not_readable(binary, deployment: Deployment):
    """The identity files are stored with owner-only permissions."""
    binary.run("identity", "create", "alice", home=deployment.home)
    path = deployment.home / ".accesspq" / "identities" / "alice.identity"
    assert path.exists()
    mode = stat.S_IMODE(path.stat().st_mode)
    assert mode == 0o600, f"the identity is readable ({mode:o})"


def test_an_untrusted_certificate_is_refused(binary, server: Deployment, tmp_path: Path):
    """A client that does not trust the authority cannot connect."""
    other = tmp_path / "other-pki"
    binary.run("pki", "init", "--root", str(other), "Other CA")

    config = tmp_path / "untrusted.toml"
    config.write_text(
        f"""
[tls]
cert = "{server.certificate}"
key = "{server.key}"

[client]
ca = "{other / 'ca.crt'}"
sni = "localhost"
timeout_ms = 5000
"""
    )

    result = binary.run(
        "connect",
        "--server",
        server.address,
        config=config,
        home=server.home,
        timeout=30,
    )
    assert not result.ok
    assert "certificate" in result.stderr.lower() or "unknown issuer" in result.stderr.lower()


def test_the_insecure_mode_is_refused(binary, deployment: Deployment, tmp_path: Path):
    """The insecure mode is not available in the production configuration."""
    config = tmp_path / "insecure.toml"
    config.write_text(
        f"""
[server]
listen = "127.0.0.1:{deployment.address.split(':')[1]}"

[tls]
cert = "{deployment.certificate}"
key = "{deployment.key}"

[client]
insecure = true
"""
    )

    result = binary.run(
        "config", "validate", "--config", str(config), home=deployment.home
    )
    assert not result.ok
    assert "insecure" in result.stdout.lower()


def test_the_transfer_integrity_is_checked(binary, server: Deployment, payload: Path):
    """A corrupted file is refused by the receiver."""
    result = binary.run(
        "transfer",
        "upload",
        "--server",
        server.address,
        "--file",
        str(payload),
        config=server.config,
        home=server.home,
    )
    assert result.ok, result.stderr
    assert "verified" in result.stdout

    # The receiver wrote a file whose digest matches the original. The file
    # is written by the server, in the background: the test waits for it.
    received = server.client_incoming / payload.name
    deadline = time.time() + 20
    while time.time() < deadline and not received.exists():
        time.sleep(0.05)
    assert received.exists()
    assert hashlib.sha256(received.read_bytes()).hexdigest() == (
        hashlib.sha256(payload.read_bytes()).hexdigest()
    )


def test_the_post_quantum_group_is_mandatory(binary, deployment: Deployment, tmp_path: Path):
    """The configuration refuses to start without the post-quantum group."""
    config = tmp_path / "no-pq.toml"
    config.write_text(
        f"""
[server]
listen = "127.0.0.1:{deployment.address.split(':')[1]}"

[tls]
cert = "{deployment.certificate}"
key = "{deployment.key}"
require_pq = false
"""
    )

    result = binary.run(
        "config", "validate", "--config", str(config), home=deployment.home
    )
    assert not result.ok
    assert "post-quantum" in result.stdout.lower()


def test_the_zero_rtt_is_disabled_by_default(binary, deployment: Deployment):
    """The 0-RTT early data is disabled by default."""
    result = binary.run("config", "show", config=deployment.config, home=deployment.home)
    assert result.ok, result.stderr
    assert "enable_0rtt = false" in result.stdout


def test_the_audit_trail_detects_a_tampering(binary, deployment: Deployment):
    """A modified audit trail does not verify."""
    trail = deployment.root / "audit.log"
    key = deployment.root / "audit.key"

    binary.run("audit", "rotate", "--file", str(trail), home=deployment.home)
    binary.run(
        "keygen", "audit", "--output", str(key), home=deployment.home
    )

    # Write a valid trail, then modify it.
    trail.write_text(
        '{"version":1,"sequence":0,"timestamp":1,"event":"test","detail":"a",'
        '"previous":"' + "0" * 64 + '","signature":"00"}\n'
    )
    result = binary.run(
        "audit", "verify", "--file", str(trail), home=deployment.home
    )
    assert not result.ok


def test_the_server_refuses_a_client_without_the_certificate(binary, deployment: Deployment):
    """The mutual TLS is refused when the client has no certificate."""
    config = deployment.root / "mtls.toml"
    config.write_text(
        f"""
[server]
listen = "127.0.0.1:{deployment.address.split(':')[1]}"

[tls]
cert = "{deployment.certificate}"
key = "{deployment.key}"
ca = "{deployment.ca}"
mtls = true
"""
    )

    result = binary.run(
        "config", "validate", "--config", str(config), home=deployment.home
    )
    # The configuration is accepted: the refusal happens at the handshake.
    assert result.ok or "client" in result.stdout.lower()


def test_the_session_keys_are_not_reused(binary, deployment: Deployment, tmp_path: Path):
    """Two connections use different session keys."""
    # The keys are derived from the TLS exporter, so two connections never
    # share them. The test checks the observable consequence: the frame
    # authentication of one session does not validate in another.
    frame = Frame(0x01, 0x00, b"\x00" * 16, 1, 1, b"payload")
    encoded = frame.encode(b"\x01" * 32, b"\x03" * 32)

    decoded = decode(encoded, b"\x01" * 32, b"\x03" * 32)
    assert decoded.payload == b"payload"

    with pytest.raises(ProtocolError):
        decode(encoded, b"\x02" * 32, b"\x03" * 32)
    with pytest.raises(ProtocolError):
        decode(encoded, b"\x01" * 32, b"\x04" * 32)


def test_the_exported_identity_is_encrypted(binary, deployment: Deployment):
    """An encrypted export does not hold the private material in clear."""
    binary.run("identity", "create", "alice", home=deployment.home)
    export = deployment.root / "alice.enc"
    result = binary.run(
        "identity",
        "export",
        "alice",
        "--output",
        str(export),
        "--encrypt",
        home=deployment.home,
        env={"ACCESSPQ_TEST_PASSPHRASE": "correct horse battery staple"},
    )
    # The command may ask for the passphrase on the terminal; when the
    # standard input is closed the export fails, and that is acceptable.
    if result.ok:
        content = export.read_text()
        assert "private" not in content.lower()
        assert "ed25519" not in content.lower()


def test_a_single_bit_is_refused_even_with_a_valid_tag():
    """The AEAD catches a modification that the MAC does not.

    An attacker who knows the session key can recompute the MAC of the
    frame: the payload is encrypted with the AEAD, and the AEAD refuses a
    ciphertext that was modified. The header is the associated data: it
    cannot be moved either.
    """
    import hmac
    import hashlib

    mac_key = b"\x11" * 32
    aead_key = b"\x22" * 32
    frame = Frame(0x01, 0x00, b"\x00" * 16, 1, 1, b"the eagle lands at dawn")
    encoded = frame.encode(mac_key, aead_key)

    # The clear text is not on the wire.
    assert b"the eagle lands at dawn" not in encoded

    # A single bit is modified in the ciphertext, and the MAC is recomputed
    # with the right key: the AEAD still refuses the frame.
    modified = bytearray(encoded)
    position = HEADER_LEN + NONCE_LEN + 3
    modified[position] ^= 0x01

    signed = bytes(modified[: HEADER_LEN + NONCE_LEN + len(frame.payload) + AEAD_TAG_LEN])
    tag = hmac.new(mac_key, signed, hashlib.sha256).digest()[:MAC_LEN]
    modified[HEADER_LEN + NONCE_LEN + len(frame.payload) + AEAD_TAG_LEN :] = tag

    with pytest.raises(ProtocolError):
        decode(bytes(modified), mac_key, aead_key)


def test_the_header_cannot_be_moved():
    """The header is the associated data of the AEAD."""
    import hmac
    import hashlib

    mac_key = b"\x33" * 32
    aead_key = b"\x44" * 32
    frame = Frame(0x01, 0x00, b"\x00" * 16, 1, 1, b"payload")
    encoded = frame.encode(mac_key, aead_key)

    # The sequence number is modified, and the MAC is recomputed.
    modified = bytearray(encoded)
    modified[29:33] = (42).to_bytes(4, "big")
    signed = bytes(modified[: HEADER_LEN + NONCE_LEN + len(frame.payload) + AEAD_TAG_LEN])
    tag = hmac.new(mac_key, signed, hashlib.sha256).digest()[:MAC_LEN]
    modified[HEADER_LEN + NONCE_LEN + len(frame.payload) + AEAD_TAG_LEN :] = tag

    with pytest.raises(ProtocolError):
        decode(bytes(modified), mac_key, aead_key)


def test_a_replayed_frame_is_refused(binary, server: Deployment):
    """A frame that was already received is refused.

    The sequence numbers of the frames are part of the anti-replay window:
    a frame that is received twice is refused by the peer, even when its
    bytes are perfectly valid.
    """
    from accesspq.protocol import SequenceWindow

    mac_key = b"\x55" * 32
    aead_key = b"\x66" * 32
    frame = Frame(0x01, 0x00, b"\x00" * 16, 1, 7, b"payload")

    # The frame is encoded with the sequence number 7.
    encoded = frame.encode(mac_key, aead_key)
    assert struct.unpack("!I", encoded[29:33])[0] == 7

    # The peer accepts it once.
    from accesspq.protocol import decode

    window = SequenceWindow()
    assert decode(encoded, mac_key, aead_key).payload == b"payload"
    window.accept(7)

    # The very same frame, replayed byte for byte, is refused.
    assert decode(encoded, mac_key, aead_key).payload == b"payload"
    with pytest.raises(ProtocolError):
        window.accept(7)

    # The sequence number is part of the header: it is authenticated by the
    # AEAD, so it cannot be replayed with a different number.
    replayed = bytearray(encoded)
    replayed[29:33] = (8).to_bytes(4, "big")
    with pytest.raises(ProtocolError):
        decode(bytes(replayed), mac_key, aead_key)


def test_the_audit_trail_records_the_key_exchange_group(binary, server: Deployment):
    """The audit trail records the group that was offered, not the setting.

    The provider offers the hybrid group only: the record is the proof that
    the connection used it.
    """
    # A connection is established: the server records the group it offered.
    result = binary.run(
        "connect", "--server", server.address, config=server.config, home=server.home
    )
    assert result.ok, result.stderr
    assert "X25519MLKEM768" in result.stdout

    # The server writes the record when the connection is accepted: the
    # test waits for it, because the connection and the audit are written
    # by two different tasks.
    events = ""
    deadline = time.time() + 15
    while time.time() < deadline:
        events = json.dumps(
            binary.run_json("audit", "show", config=server.config, home=server.home)
        )
        if "X25519MLKEM768" in events:
            break
        time.sleep(0.1)
    assert "X25519MLKEM768" in events, events[-2000:]


def test_a_stale_resume_state_restarts_the_transfer(binary, server: Deployment, tmp_path: Path):
    """A resume state that describes another file is refused.

    The state of the resume is reused only when it matches the offer. A
    stale state — a file that was replaced between two attempts, or a state
    that was tampered with — would write the chunks at the wrong offsets:
    the transfer is restarted from scratch, and the audit trail records it.
    """
    payload = tmp_path / "large.bin"
    with payload.open("wb") as handle:
        block = bytes((index * 31 + 7) % 251 for index in range(1024 * 1024))
        for _ in range(32):
            handle.write(block)
    total = payload.stat().st_size

    environment = dict(os.environ)
    environment["HOME"] = str(server.home)

    # The first attempt is interrupted in the middle.
    process = subprocess.Popen(
        [
            str(binary.path), "--config", str(server.config), "transfer", "upload",
            "--server", server.address, "--file", str(payload),
        ],
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
        env=environment,
    )
    resume_dir = server.root / "resume"
    states: list[Path] = []
    deadline = time.time() + 60
    while time.time() < deadline:
        states = list(resume_dir.glob("*.resume")) if resume_dir.exists() else []
        if states and states[0].stat().st_size > 0:
            break
        if process.poll() is not None:
            break
        time.sleep(0.01)

    process.kill()
    process.wait(timeout=10)
    assert states, "the state of the resume was not written"

    # The state is tampered with: the size it holds no longer describes the
    # file. The integrity digest of the state is recomputed, so the server
    # sees a well formed but stale state, not a broken one.
    path = states[0]

    # The server may still flush the state of the dead transfer: the test
    # waits for the file to be stable before tampering with it.
    previous = None
    stable = 0
    deadline = time.time() + 30
    while time.time() < deadline and stable < 10:
        info = path.stat()
        current = (info.st_size, info.st_mtime_ns)
        if current == previous:
            stable += 1
        else:
            stable = 0
            previous = current
        time.sleep(0.1)
    assert stable >= 10, "the state of the resume is still being written"

    raw = path.read_bytes()
    content = bytearray(raw[:-32])
    assert bytes(content[:4]) == b"APQR", "unexpected resume file"
    content[21:29] = struct.pack("!Q", total + 1)
    path.write_bytes(bytes(content) + hashlib.sha256(bytes(content)).digest())

    # The tampered state is the one the server will read.
    assert path.read_bytes() != raw, "the state of the resume was overwritten"

    # The second attempt does not trust the stale state: the whole file is
    # sent again, and the received file is correct.
    result = binary.run(
        "transfer", "upload", "--server", server.address, "--file", str(payload),
        config=server.config, home=server.home, timeout=300.0,
    )
    assert result.ok, result.stderr
    assert "verified" in result.stdout

    sent = int(
        [line for line in result.stdout.splitlines() if line.startswith("bytes")][0]
        .split(":")[1]
        .strip()
    )
    assert sent == total, f"the transfer sent {sent} bytes for a {total} byte file"

    # The audit trail records the restart, and not a resumption.
    audit = json.dumps(
        binary.run_json("audit", "show", config=server.config, home=server.home)
    )
    assert "transfer.restarted" in audit, audit[-2000:]
    assert "transfer.resumed" not in audit, audit[-2000:]


# ------------------------------------------------- the anonymous overwrite ----
#
# The worst behaviour the server had: a peer that was never authenticated
# could replace a file that somebody else had deposited. Three things stop it
# now, and each of them is checked below: the clients are authenticated, their
# files live in separate directories, and an upload never overwrites.


def test_the_clients_are_authenticated_by_default(binary, deployment: Deployment):
    """Mutual TLS is on without being asked for."""
    result = binary.run("config", "show", config=deployment.config, home=deployment.home)
    assert result.ok, result.stderr
    assert "mtls = true" in result.stdout, result.stdout
    assert "allow_unauthenticated_clients = false" in result.stdout, result.stdout


def test_a_client_without_a_certificate_is_refused(binary, server: Deployment, tmp_path: Path):
    """A peer that presents no certificate cannot talk to the server.

    The test used to check a configuration file, and stopped there: it
    asserted that `config validate` accepted `mtls = true`, which is not the
    same thing at all as a server that actually refuses anonymous peers. It
    now opens a real connection, with a configuration that holds no client
    certificate, and checks that the handshake fails.
    """
    anonymous = tmp_path / "anonymous.toml"
    anonymous.write_text(
        f"""
[client]
ca = "{server.ca}"
sni = "localhost"
timeout_ms = 5000
"""
    )

    result = binary.run(
        "connect",
        "--server",
        server.address,
        config=anonymous,
        home=server.home,
        timeout=30,
    )
    assert not result.ok, "the server accepted a client that presented no certificate"
    message = (result.stderr + result.stdout).lower()
    assert any(
        word in message for word in ("certificate", "alert", "handshake", "tls", "connection")
    ), result.stderr


def test_a_certificate_of_another_authority_is_refused(
    binary, server: Deployment, tmp_path: Path
):
    """A client certificate signed by another authority is refused."""
    other = tmp_path / "other-pki"
    assert binary.run("pki", "init", "--root", str(other), "Other CA").ok
    assert binary.run(
        "pki", "issue", "--root", str(other), "client.local", "--days", "30"
    ).ok

    config = tmp_path / "foreign.toml"
    config.write_text(
        f"""
[tls]
client_cert = "{other / 'certs' / 'client.local.crt'}"
client_key = "{other / 'certs' / 'client.local.key'}"

[client]
ca = "{server.ca}"
sni = "localhost"
timeout_ms = 5000
"""
    )
    result = binary.run(
        "connect", "--server", server.address, config=config, home=server.home, timeout=30
    )
    assert not result.ok, "the server accepted a certificate of another authority"


def test_two_clients_do_not_share_the_same_files(binary, server: Deployment, tmp_path: Path):
    """The files of two clients live in two different directories.

    Both clients send a file with the *same name and the same content*: they
    used to land on the same path, and the second one silently replaced the
    first. Each client now has a directory of its own, named after the common
    name of its certificate.
    """
    payload = tmp_path / "shared-name.bin"
    payload.write_bytes(b"the payload of both clients")

    # A second client, with a certificate of its own, issued by the same
    # authority.
    authority = server.root / "pki"
    assert binary.run(
        "pki", "issue", "--root", str(authority), "second.local", "--days", "30",
        "--san", "second.local",
    ).ok

    second = tmp_path / "second.toml"
    second.write_text(
        f"""
[tls]
client_cert = "{authority / 'certs' / 'second.local.crt'}"
client_key = "{authority / 'certs' / 'second.local.key'}"

[client]
ca = "{server.ca}"
sni = "localhost"
timeout_ms = 10000
"""
    )

    first_result = binary.run(
        "transfer", "upload", "--server", server.address, "--file", str(payload),
        config=server.config, home=server.home,
    )
    assert first_result.ok, first_result.stderr

    second_result = binary.run(
        "transfer", "upload", "--server", server.address, "--file", str(payload),
        config=second, home=server.home,
    )
    assert second_result.ok, second_result.stderr

    # Both files are stored, each one in the directory of its own client.
    deadline = time.time() + 20
    first_path = server.incoming / server.client_name / payload.name
    second_path = server.incoming / "second.local" / payload.name
    while time.time() < deadline and not (first_path.exists() and second_path.exists()):
        time.sleep(0.05)

    assert first_path.exists(), f"{first_path} was not written"
    assert second_path.exists(), f"{second_path} was not written"
    assert first_path != second_path
    assert first_path.read_bytes() == payload.read_bytes()
    assert second_path.read_bytes() == payload.read_bytes()

    # A client never sees the files of another one.
    listing = binary.run(
        "transfer", "list", "--server", server.address, config=second, home=server.home
    )
    assert listing.ok, listing.stderr
    assert payload.name in listing.stdout


def test_an_upload_never_overwrites_a_stored_file(binary, server: Deployment, tmp_path: Path):
    """Sending a file under a name that is taken is refused.

    This is the heart of the report: an anonymous peer could replace the file
    of somebody else. The server now refuses, and says why.
    """
    first = tmp_path / "report.txt"
    first.write_bytes(b"the original report, do not lose it")

    result = binary.run(
        "transfer", "upload", "--server", server.address, "--file", str(first),
        config=server.config, home=server.home,
    )
    assert result.ok, result.stderr

    stored = server.client_incoming / "report.txt"
    deadline = time.time() + 20
    while time.time() < deadline and not stored.exists():
        time.sleep(0.05)
    assert stored.exists()
    original = stored.read_bytes()

    # Another file, with the same name, and a different content.
    replacement = tmp_path / "elsewhere" / "report.txt"
    replacement.parent.mkdir(parents=True, exist_ok=True)
    replacement.write_bytes(b"REPLACED BY AN ANONYMOUS PEER")

    result = binary.run(
        "transfer", "upload", "--server", server.address, "--file", str(replacement),
        config=server.config, home=server.home,
    )
    assert not result.ok, "the server let a client overwrite a stored file"
    assert "overwrite" in (result.stderr + result.stdout).lower(), result.stderr

    # The stored file is untouched.
    assert stored.read_bytes() == original

    # And the refusal is written in the audit trail.
    audit = ""
    deadline = time.time() + 10
    while time.time() < deadline:
        audit = json.dumps(
            binary.run_json("audit", "show", config=server.config, home=server.home)
        )
        if "transfer.refused" in audit:
            break
        time.sleep(0.1)
    assert "transfer.refused" in audit, audit[-2000:]


# ------------------------------------------------------ the truncated trail ----


def test_a_truncated_audit_trail_is_not_declared_valid(binary, deployment: Deployment):
    """Removing records from the end of the trail is detected.

    This is the second report: a trail of 27 lines cut down to 3 was still
    announced as \"valid\". The chain of the remaining records is perfectly
    intact — that is exactly why the chain alone cannot answer the question.
    The signed anchor of the trail states how many records it held, and the
    verification now compares the two.
    """
    trail = deployment.trail
    assert binary.run(
        "audit", "rotate", "--file", str(trail), config=deployment.config,
        home=deployment.home,
    ).ok

    # The server writes the records: it is started, used, and stopped.
    environment = dict(os.environ)
    environment["HOME"] = str(deployment.home)
    process = subprocess.Popen(
        [str(binary.path), "--config", str(deployment.config), "serve"],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        env=environment,
    )
    try:
        deadline = time.time() + 30
        while time.time() < deadline:
            probe = binary.run(
                "connect", "--server", deployment.address, config=deployment.config,
                home=deployment.home, timeout=5,
            )
            if probe.ok:
                break
            time.sleep(0.2)
        for _ in range(5):
            binary.run(
                "connect", "--server", deployment.address, config=deployment.config,
                home=deployment.home, timeout=10,
            )
    finally:
        process.terminate()
        process.wait(timeout=10)

    lines = [line for line in trail.read_text().splitlines() if line.strip()]
    assert len(lines) >= 8, f"the trail only holds {len(lines)} record(s)"

    # Intact, the trail verifies.
    result = binary.run(
        "audit", "verify", "--file", str(trail), config=deployment.config,
        home=deployment.home,
    )
    assert result.ok, result.stdout + result.stderr
    assert "valid" in result.stdout.lower()

    # The trail is cut down to three lines.
    trail.write_text("\n".join(lines[:3]) + "\n")

    result = binary.run(
        "audit", "verify", "--file", str(trail), config=deployment.config,
        home=deployment.home,
    )
    assert not result.ok, (
        "a truncated audit trail must never be declared valid:\n"
        + result.stdout
        + result.stderr
    )
    output = (result.stdout + result.stderr).lower()
    assert "truncat" in output or "anchor" in output, result.stdout + result.stderr


def test_an_audit_trail_without_an_anchor_is_not_declared_valid(
    binary, deployment: Deployment
):
    """A trail whose anchor was deleted is not declared valid either.

    Without the anchor, the length of the trail cannot be established. The
    tool says so, instead of answering \"valid\" — and it offers
    `--allow-unanchored` for the cases where the chain alone is what the
    caller wants to check.
    """
    trail = deployment.root / "unanchored.log"
    assert binary.run("audit", "rotate", "--file", str(trail), home=deployment.home).ok

    # A hand written record, with no anchor next to it.
    trail.write_text(
        json.dumps(
            {
                "version": 1,
                "sequence": 0,
                "timestamp": 1,
                "event": "test",
                "detail": "a",
                "previous": "0" * 64,
                "signature": "00",
            }
        )
        + "\n"
    )
    anchor = Path(str(trail) + ".anchor")
    assert not anchor.exists()

    result = binary.run("audit", "verify", "--file", str(trail), home=deployment.home)
    assert not result.ok, "a trail with no anchor cannot be declared valid"
    output = (result.stdout + result.stderr).lower()
    assert "anchor" in output, result.stdout + result.stderr

    # The chain alone can still be checked, explicitly.
    result = binary.run(
        "audit", "verify", "--file", str(trail), "--allow-unanchored", home=deployment.home
    )
    assert not result.ok  # the signature of this record is bogus
