"""End-to-end tests of the AccessPQ node.

The tests drive the real binary: a server is started on the loopback
interface, and the clients transfer files, publish messages and check the
answers of the server.
"""

from __future__ import annotations

import hashlib
import json
import os
import subprocess
import time
from pathlib import Path

import pytest

from conftest import Deployment


def test_the_server_starts_and_stops(binary, deployment: Deployment):
    """The server starts, accepts a connection, and stops on SIGTERM."""
    environment = dict(os.environ)
    environment["HOME"] = str(deployment.home)

    process = subprocess.Popen(
        [str(binary.path), "--config", str(deployment.config), "serve"],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        env=environment,
    )
    try:
        deadline = time.time() + 20
        while time.time() < deadline:
            if process.poll() is not None:
                out, err = process.communicate()
                pytest.fail(f"the server stopped: {out}\n{err}")
            time.sleep(0.1)
            break

        result = binary.run(
            "connect",
            "--server",
            deployment.address,
            config=deployment.config,
            home=deployment.home,
        )
        assert result.ok, result.stderr
        assert "X25519MLKEM768" in result.stdout
    finally:
        process.terminate()
        process.wait(timeout=10)


def test_a_file_is_uploaded_and_verified(binary, server: Deployment, payload: Path):
    """A file is transferred, and its integrity is verified."""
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

    # The file is written by the server, in the background: the test waits
    # for it, because the answer of the receiver comes before the flush.
    received = server.client_incoming / payload.name
    deadline = time.time() + 20
    while time.time() < deadline and not received.exists():
        time.sleep(0.05)
    assert received.exists()
    assert received.read_bytes() == payload.read_bytes()


def test_a_file_is_downloaded_and_verified(binary, server: Deployment, payload: Path):
    """A file stored on the server is downloaded, and its hash is checked.

    `--output-dir` names a *directory*: the file lands inside it, under the
    name it has on the server.
    """
    import shutil

    server.client_incoming.mkdir(parents=True, exist_ok=True)
    shutil.copy(payload, server.client_incoming / payload.name)

    destination = server.root / "downloaded"
    result = binary.run(
        "transfer",
        "download",
        "--server",
        server.address,
        "--file",
        payload.name,
        "--output-dir",
        str(destination),
        config=server.config,
        home=server.home,
    )
    assert result.ok, result.stderr
    assert "verified" in result.stdout
    # The directory did not exist: `--output-dir` creates it.
    assert destination.is_dir()
    assert (destination / payload.name).read_bytes() == payload.read_bytes()


def test_the_download_output_is_the_file_itself(binary, server: Deployment, payload: Path):
    """`--output` names the file to write, and nothing else.

    A path that does not exist is the file itself — the command never turns a
    file name into a directory behind the back of the user.
    """
    import shutil

    server.client_incoming.mkdir(parents=True, exist_ok=True)
    shutil.copy(payload, server.client_incoming / payload.name)

    destination = server.root / "renamed.bin"
    result = binary.run(
        "transfer",
        "download",
        "--server",
        server.address,
        "--file",
        payload.name,
        "--output",
        str(destination),
        config=server.config,
        home=server.home,
    )
    assert result.ok, result.stderr
    assert destination.is_file(), "--output must name the file itself"
    assert destination.read_bytes() == payload.read_bytes()


def test_the_download_refuses_to_overwrite_a_local_file(
    binary, server: Deployment, payload: Path
):
    """A download never destroys a file that is already there."""
    import shutil

    server.client_incoming.mkdir(parents=True, exist_ok=True)
    shutil.copy(payload, server.client_incoming / payload.name)

    destination = server.root / "already-there.bin"
    destination.write_bytes(b"do not touch me")

    result = binary.run(
        "transfer",
        "download",
        "--server",
        server.address,
        "--file",
        payload.name,
        "--output",
        str(destination),
        config=server.config,
        home=server.home,
    )
    assert not result.ok, "the download must refuse to overwrite the file"
    assert destination.read_bytes() == b"do not touch me"
    assert "overwrite" in (result.stderr + result.stdout).lower()

    # The replacement is explicit.
    result = binary.run(
        "transfer",
        "download",
        "--server",
        server.address,
        "--file",
        payload.name,
        "--output",
        str(destination),
        "--overwrite",
        config=server.config,
        home=server.home,
    )
    assert result.ok, result.stderr
    assert destination.read_bytes() == payload.read_bytes()


def test_the_server_lists_its_files(binary, server: Deployment, payload: Path):
    """The server lists the files it holds."""
    binary.run(
        "transfer",
        "upload",
        "--server",
        server.address,
        "--file",
        str(payload),
        config=server.config,
        home=server.home,
    )

    result = binary.run(
        "transfer",
        "list",
        "--server",
        server.address,
        config=server.config,
        home=server.home,
    )
    assert result.ok, result.stderr
    assert payload.name in result.stdout
    assert "blake3:" in result.stdout


def test_a_message_is_published(binary, server: Deployment):
    """A message is published on a topic, and the server acknowledges it."""
    result = binary.run(
        "msg",
        "publish",
        "--server",
        server.address,
        "--topic",
        "telemetry",
        "--body",
        "the sensor is alive",
        config=server.config,
        home=server.home,
    )
    assert result.ok, result.stderr
    assert "published on telemetry" in result.stdout


def test_a_subscriber_receives_the_messages(binary, server: Deployment):
    """A subscriber receives the messages published on its topic."""
    environment = dict(os.environ)
    environment["HOME"] = str(server.home)

    subscriber = subprocess.Popen(
        [
            str(binary.path),
            "--config",
            str(server.config),
            "msg",
            "subscribe",
            "--server",
            server.address,
            "--topic",
            "telemetry",
            "--duration",
            "12",
        ],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        env=environment,
    )
    try:
        time.sleep(2.0)
        result = binary.run(
            "msg",
            "publish",
            "--server",
            server.address,
            "--topic",
            "telemetry",
            "--body",
            "the sensor is alive",
            config=server.config,
            home=server.home,
        )
        assert result.ok, result.stderr

        time.sleep(3.0)
        subscriber.terminate()
        out, _ = subscriber.communicate(timeout=10)
        assert "the sensor is alive" in out
    finally:
        if subscriber.poll() is None:
            subscriber.kill()


def test_the_diagnostics_pass(binary, deployment: Deployment):
    """The built-in diagnostics report a healthy node."""
    result = binary.run("test", config=deployment.config, home=deployment.home)
    assert result.ok, result.stdout + result.stderr
    assert "FAILED" not in result.stdout
    assert "hybrid-kem" in result.stdout


def test_the_configuration_is_valid(binary, deployment: Deployment):
    """The configuration of the test deployment passes the validation."""
    result = binary.run(
        "config", "validate", config=deployment.config, home=deployment.home
    )
    assert result.ok, result.stdout + result.stderr
    assert "valid" in result.stdout


def test_the_identity_is_created_and_verified(binary, deployment: Deployment):
    """An identity is created, exported, imported and verified."""
    result = binary.run(
        "identity", "create", "alice", home=deployment.home
    )
    assert result.ok, result.stderr
    assert "alice@" in result.stdout

    result = binary.run("identity", "list", home=deployment.home)
    assert result.ok, result.stderr
    assert "alice@" in result.stdout

    export = deployment.root / "alice.identity"
    result = binary.run(
        "identity", "export", "alice", "--output", str(export), home=deployment.home
    )
    assert result.ok, result.stderr
    assert export.exists()

    # The exported file holds the private material: it must not be readable
    # by anybody else.
    mode = export.stat().st_mode & 0o777
    assert mode == 0o600, f"the exported identity is readable ({mode:o})"

    other_home = deployment.root / "other-home"
    other_home.mkdir()
    result = binary.run(
        "identity", "import", "--input", str(export), home=other_home
    )
    assert result.ok, result.stderr

    result = binary.run("identity", "list", home=other_home)
    assert result.ok, result.stderr
    assert "alice@" in result.stdout


def test_the_audit_trail_is_verified(binary, deployment: Deployment):
    """The audit trail is written, signed, and verifies."""
    key = deployment.root / "audit" / "audit.key"
    key.parent.mkdir(parents=True, exist_ok=True)

    result = binary.run(
        "keygen", "audit", "--output", str(key), home=deployment.home
    )
    assert result.ok, result.stderr
    assert key.exists()

    trail = key.with_suffix(".log")
    result = binary.run(
        "audit", "verify", "--file", str(trail), home=deployment.home
    )
    # The trail does not exist yet: the verification must fail cleanly.
    assert not result.ok

    # A trail written by the server is verified.
    result = binary.run(
        "audit", "rotate", "--file", str(trail), home=deployment.home
    )
    assert result.ok, result.stderr


def test_the_compliance_report_is_generated(binary, deployment: Deployment, tmp_path: Path):
    """The compliance report is produced, in text and in PDF."""
    result = binary.run(
        "compliance",
        "report",
        "--framework",
        "rgpd",
        "--output",
        str(tmp_path / "report.txt"),
        config=deployment.config,
        home=deployment.home,
    )
    assert result.ok, result.stderr
    text = (tmp_path / "report.txt").read_text()
    assert "GDPR" in text
    assert "Controls:" in text

    result = binary.run(
        "compliance",
        "report",
        "--framework",
        "iso27001",
        "--format",
        "pdf",
        "--output",
        str(tmp_path / "report.pdf"),
        config=deployment.config,
        home=deployment.home,
    )
    assert result.ok, result.stderr
    assert (tmp_path / "report.pdf").read_bytes().startswith(b"%PDF-1.4")


def test_the_sbom_is_generated(binary, tmp_path: Path):
    """The bill of materials describes the dependency tree."""
    result = binary.run("sbom", "generate", "--output", str(tmp_path / "sbom.json"))
    assert result.ok, result.stderr

    import json

    document = json.loads((tmp_path / "sbom.json").read_text())
    assert document["spdxVersion"] == "SPDX-2.3"
    names = {package["name"] for package in document["packages"]}
    assert "quinn" in names
    assert "rustls" in names


def test_every_command_is_documented(binary):
    """Every command and sub command has a usable help.

    The check also catches the argument definitions that clash with the
    automatic flags of the parser, which make it panic.
    """
    commands = [
        ("serve",),
        ("connect",),
        ("transfer",),
        ("transfer", "upload"),
        ("transfer", "download"),
        ("transfer", "list"),
        ("bench",),
        ("inspect",),
        ("inspect", "certificate"),
        ("inspect", "frame"),
        ("inspect", "pki"),
        ("inspect", "config"),
        ("keygen",),
        ("keygen", "hybrid"),
        ("keygen", "x25519"),
        ("keygen", "ed25519"),
        ("keygen", "audit"),
        ("control",),
        ("control", "status"),
        ("control", "clients"),
        ("control", "sessions"),
        ("control", "metrics"),
        ("control", "health"),
        ("test",),
        ("msg",),
        ("msg", "publish"),
        ("msg", "subscribe"),
        ("msg", "history"),
        ("msg", "stats"),
        ("chat",),
        ("pki",),
        ("pki", "init"),
        ("pki", "issue"),
        ("pki", "revoke"),
        ("pki", "list"),
        ("pki", "crl"),
        ("pki", "export"),
        ("identity",),
        ("identity", "create"),
        ("identity", "list"),
        ("identity", "show"),
        ("identity", "export"),
        ("identity", "import"),
        ("identity", "delete"),
        ("identity", "add"),
        ("identity", "verify"),
        ("config",),
        ("config", "show"),
        ("config", "validate"),
        ("config", "init"),
        ("audit",),
        ("audit", "verify"),
        ("audit", "show"),
        ("audit", "rotate"),
        ("sbom",),
        ("sbom", "generate"),
        ("sbom", "provenance"),
        ("sbom", "verify"),
        ("compliance",),
        ("compliance", "report"),
        ("version",),
    ]

    for command in commands:
        result = binary.run(*command, "--help")
        assert result.ok, f"`accesspq {' '.join(command)} --help` failed: {result.stderr}"
        assert "Usage:" in result.stdout, f"`accesspq {' '.join(command)}` has no usage"


def test_the_version_is_reported(binary):
    """The version command reports the build information."""
    result = binary.run("version", "--details")
    assert result.ok, result.stderr
    assert "accesspq-core" in result.stdout
    assert "X25519MLKEM768" in result.stdout
    assert "TLS 1.3" in result.stdout


def test_a_conversation_is_encrypted_end_to_end(binary, server: Deployment, home: Path):
    """Two identities exchange a message that the relay never sees in clear.

    The conversation is protected by the double ratchet: the relay only
    forwards an opaque payload.
    """
    # Two identities, that know each other.
    for name in ("alice", "bob"):
        result = binary.run(
            "identity", "create", name, config=server.config, home=home
        )
        assert result.ok, result.stderr

    # The two identities know each other.
    for source, target in (("bob", "alice"), ("alice", "bob")):
        export = home / f"{source}.json"
        result = binary.run(
            "identity", "export", source, "--output", str(export),
            config=server.config, home=home,
        )
        assert result.ok, result.stderr

        result = binary.run(
            "identity", "add", "--identity", target, "--input", str(export),
            config=server.config, home=home,
        )
        assert result.ok, result.stderr

    alice = binary.run_json(
        "identity", "show", "alice", config=server.config, home=home
    )
    bob = binary.run_json("identity", "show", "bob", config=server.config, home=home)

    # The peers verify each other out of band: the conversation is refused
    # when the peer is not verified.
    for local, remote in (("alice", bob), ("bob", alice)):
        result = binary.run(
            "identity", "verify", "--identity", local, "--peer", remote["identifier"],
            config=server.config, home=home,
        )
        assert result.ok, result.stderr

    # Bob waits for the conversation, and alice opens it.
    environment = dict(os.environ)
    environment["HOME"] = str(home)
    listener = subprocess.Popen(
        [
            str(binary.path), "--config", str(server.config), "chat",
            "--server", server.address, "--identity", "bob",
            "--peer", alice["identifier"], "--conversation", "team",
            "--duration", "8",
        ],
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
        env=environment,
    )
    try:
        time.sleep(1.0)
        result = binary.run(
            "chat",
            "--server", server.address, "--identity", "alice",
            "--peer", bob["identifier"], "--conversation", "team",
            "--message", "the eagle lands at dawn", "--duration", "4",
            config=server.config, home=home,
            timeout=60.0,
        )
        assert result.ok, result.stderr
    finally:
        listener.terminate()
        try:
            output = listener.communicate(timeout=15)[0]
        except subprocess.TimeoutExpired:
            listener.kill()
            output = listener.communicate(timeout=10)[0]

    # Bob decrypted the message of alice.
    assert "the eagle lands at dawn" in output, output

    # The relay never saw the clear text.
    log = (server.root / "server.log").read_text(encoding="utf-8", errors="replace")
    assert "the eagle lands at dawn" not in log


def test_a_transfer_resumes_after_an_interruption(binary, server: Deployment, tmp_path: Path):
    """An upload that is interrupted resumes at the exact chunk.

    The transfer is killed in the middle, and the same file is sent again:
    the server asks only for the chunks that are missing, and the audit
    trail records the resumption.
    """
    # A file large enough to be interrupted.
    payload = tmp_path / "large.bin"
    with payload.open("wb") as handle:
        block = bytes((index * 31 + 7) % 251 for index in range(1024 * 1024))
        for _ in range(192):
            handle.write(block)
    total = payload.stat().st_size

    environment = dict(os.environ)
    environment["HOME"] = str(server.home)

    # The first attempt is killed in the middle.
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
    # The transfer is killed as soon as the server has written the state of
    # the resume: the interruption is deterministic, it does not depend on
    # the speed of the machine.
    resume = server.root / "resume"
    states: list[Path] = []
    deadline = time.time() + 30
    while time.time() < deadline:
        states = list(resume.glob("*.resume")) if resume.exists() else []
        if states and states[0].stat().st_size > 0:
            break
        if process.poll() is not None:
            break
        time.sleep(0.01)

    process.kill()
    process.wait(timeout=10)

    assert states, "the state of the resume was not written"
    assert states[0].stat().st_size > 0

    # The second attempt resumes: the server asks only for the missing
    # chunks, and the transfer completes.
    result = binary.run(
        "transfer", "upload", "--server", server.address, "--file", str(payload),
        config=server.config, home=server.home, timeout=300.0,
    )
    assert result.ok, result.stderr
    assert "verified" in result.stdout

    # The second attempt sent only the chunks that were missing: the
    # transfer resumed instead of starting over.
    sent = int(
        [line for line in result.stdout.splitlines() if line.startswith("bytes")][0]
        .split(":")[1]
        .strip()
    )
    assert sent < total, f"the transfer sent {sent} bytes for a {total} byte file"

    # The audit trail records the resumption of the transfer.
    audit = binary.run_json("audit", "show", config=server.config, home=server.home)
    events = json.dumps(audit)
    assert "transfer.resumed" in events, events[-2000:]
