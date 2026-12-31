"""Tests of the identity model: the names, the collisions and the directories.

The model of AccessPQ is decentralised: the name of an identity is chosen by
its owner, and the fingerprint is what tells two identities apart. An
organisation that needs unique names inside its own perimeter uses its own
certificate authority as a directory. The optional directory of the control
plane is a point of trust, and it is opt-in.
"""

from __future__ import annotations

import json
import os
import subprocess
import time
from pathlib import Path

import pytest

from accesspq.binary import Binary
from accesspq.control import ControlPlane
from conftest import Deployment


def test_an_identity_is_never_replaced_silently(binary: Binary, home: Path):
    """The creation refuses to replace an identity, unless it is explicit."""
    result = binary.run("identity", "create", "alice", home=home)
    assert result.ok, result.stderr

    result = binary.run("identity", "create", "alice", home=home)
    assert not result.ok
    assert "already exists" in result.stderr, result.stderr

    # The replacement is explicit.
    result = binary.run("identity", "create", "alice", "--force", home=home)
    assert result.ok, result.stderr


def test_a_contact_is_resolved_by_its_alias(binary: Binary, home: Path):
    """A peer is designated by its identifier, its name or its nickname."""
    binary.run("identity", "create", "alice", home=home)
    binary.run("identity", "create", "bob", home=home)

    export = home / "bob.json"
    binary.run("identity", "export", "bob", "--output", str(export), home=home)
    result = binary.run(
        "identity",
        "add",
        "--identity",
        "alice",
        "--input",
        str(export),
        "--alias",
        "Bob (work)",
        home=home,
    )
    assert result.ok, result.stderr

    # The contact is listed with its nickname and its state.
    result = binary.run_json("identity", "contacts", "--identity", "alice", home=home)
    assert len(result) == 1
    assert result[0]["aliases"] == ["Bob (work)"]
    assert result[0]["verified"] is False

    # The verification is accepted with the nickname as well as with the
    # identifier.
    result = binary.run(
        "identity", "verify", "--identity", "alice", "--peer", "Bob (work)", home=home
    )
    assert result.ok, result.stderr
    assert "verified" in result.stdout.lower()

    result = binary.run_json("identity", "contacts", "--identity", "alice", home=home)
    assert result[0]["verified"] is True


def test_an_alias_cannot_designate_two_contacts(binary: Binary, home: Path):
    """The alias of a contact is unique in the contact book."""
    binary.run("identity", "create", "alice", home=home)
    binary.run("identity", "create", "bob", home=home)
    binary.run("identity", "create", "carol", home=home)

    export = home / "bob.json"
    binary.run("identity", "export", "bob", "--output", str(export), home=home)
    result = binary.run(
        "identity",
        "add",
        "--identity",
        "alice",
        "--input",
        str(export),
        "--alias",
        "Work",
        home=home,
    )
    assert result.ok, result.stderr

    # The second contact cannot take the alias of the first one.
    export = home / "carol.json"
    binary.run("identity", "export", "carol", "--output", str(export), home=home)
    result = binary.run(
        "identity",
        "add",
        "--identity",
        "alice",
        "--input",
        str(export),
        "--alias",
        "Work",
        home=home,
    )
    assert not result.ok
    assert "alias" in result.stderr or "fingerprint" in result.stderr, result.stderr

    # A different nickname is accepted.
    result = binary.run(
        "identity",
        "add",
        "--identity",
        "alice",
        "--input",
        str(export),
        "--alias",
        "Home",
        home=home,
    )
    assert result.ok, result.stderr


def test_a_chat_refuses_an_unverified_peer(binary: Binary, home: Path, server: Deployment):
    """The conversation is refused when the peer was not verified."""
    binary.run("identity", "create", "alice", home=home)
    binary.run("identity", "create", "bob", home=home)
    export = home / "bob.json"
    binary.run("identity", "export", "bob", "--output", str(export), home=home)
    binary.run("identity", "add", "--identity", "alice", "--input", str(export), home=home)

    bob = binary.run_json("identity", "show", "bob", home=home)
    result = binary.run(
        "chat",
        "--server",
        server.address,
        "--identity",
        "alice",
        "--peer",
        bob["identifier"],
        "--conversation",
        "team",
        "--message",
        "hello",
        "--duration",
        "2",
        config=server.config,
        home=home,
        timeout=60.0,
    )
    assert not result.ok
    assert "not verified" in result.stderr, result.stderr

    # The refusal can be bypassed explicitly.
    result = binary.run(
        "chat",
        "--server",
        server.address,
        "--identity",
        "alice",
        "--peer",
        bob["identifier"],
        "--conversation",
        "team",
        "--message",
        "hello",
        "--duration",
        "2",
        "--allow-unverified",
        config=server.config,
        home=home,
        timeout=60.0,
    )
    assert result.ok, result.stderr


def test_the_directory_of_an_organisation_resolves_a_name(
    binary: Binary, home: Path, tmp_path: Path
):
    """The authority binds a name to an identity, and signs the directory."""
    pki = tmp_path / "authority"
    result = binary.run("pki", "init", "--key-type", "ed25519", "--root", str(pki))
    assert result.ok, result.stderr

    # Two members of the organisation.
    binary.run("identity", "create", "alice", home=home)
    binary.run("identity", "create", "bob", home=home)

    for name in ("alice", "bob"):
        result = binary.run(
            "pki",
            "bind",
            "--identity",
            name,
            "--name",
            name,
            "--root",
            str(pki),
            home=home,
        )
        assert result.ok, result.stderr

    # The name of a member cannot be taken over by another identity.
    result = binary.run(
        "pki", "bind", "--identity", "bob", "--name", "alice", "--root", str(pki), home=home
    )
    assert not result.ok
    assert "already bound" in result.stderr, result.stderr

    # The authority signs the directory.
    directory = tmp_path / "directory.json"
    result = binary.run(
        "pki",
        "directory",
        "--organization",
        "Test Organisation",
        "--output",
        str(directory),
        "--root",
        str(pki),
        home=home,
    )
    assert result.ok, result.stderr

    document = json.loads(directory.read_text())
    assert document["organization"] == "Test Organisation"
    assert len(document["entries"]) == 2
    assert document["signature"]

    # A member imports the directory, after checking the signature.
    result = binary.run(
        "identity",
        "trust",
        "--input",
        str(directory),
        "--ca",
        str(pki / "ca.crt"),
        home=home,
    )
    assert result.ok, result.stderr

    result = binary.run_json("identity", "trusted", home=home)
    assert len(result) == 1
    assert result[0]["organization"] == "Test Organisation"

    # The name of the member is now resolved through the directory: the
    # safety number of the two identities is computed.
    result = binary.run(
        "identity", "verify", "--identity", "alice", "--peer", "bob", home=home
    )
    assert result.ok, result.stderr
    assert len(result.stdout.split()) >= 5, result.stdout

    # The contact is added to the book, with the certification.
    result = binary.run_json("identity", "contacts", "--identity", "alice", home=home)
    assert len(result) == 1
    assert result[0]["certified_by"] == "Test Organisation"


def test_a_conversation_uses_a_name_of_a_directory(
    binary: Binary, home: Path, server: Deployment, tmp_path: Path
):
    """A name of a trusted directory designates the peer of the session."""
    pki = tmp_path / "authority"
    result = binary.run("pki", "init", "--key-type", "ed25519", "--root", str(pki))
    assert result.ok, result.stderr
    binary.run("identity", "create", "alice", home=home)
    binary.run("identity", "create", "bob", home=home)

    # The authority binds the name of the two members.
    for name in ("alice", "bob"):
        result = binary.run(
            "pki", "bind", "--identity", name, "--name", name, "--root", str(pki), home=home
        )
        assert result.ok, result.stderr
    directory = tmp_path / "directory.json"
    result = binary.run(
        "pki",
        "directory",
        "--organization",
        "Test Organisation",
        "--output",
        str(directory),
        "--root",
        str(pki),
        home=home,
    )
    assert result.ok, result.stderr

    result = binary.run(
        "identity",
        "trust",
        "--input",
        str(directory),
        "--ca",
        str(pki / "ca.crt"),
        home=home,
    )
    assert result.ok, result.stderr

    # Bob waits for the conversation.
    environment = dict(os.environ)
    environment["HOME"] = str(home)
    listener = subprocess.Popen(
        [
            str(binary.path), "--config", str(server.config), "chat",
            "--server", server.address, "--identity", "bob",
            "--peer", "alice", "--conversation", "team", "--duration", "8",
        ],
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
        env=environment,
    )
    try:
        time.sleep(1.0)
        # Alice designates bob by the name of the directory.
        result = binary.run(
            "chat",
            "--server", server.address, "--identity", "alice",
            "--peer", "bob", "--conversation", "team",
            "--message", "the eagle lands at dawn", "--duration", "4",
            config=server.config, home=home, timeout=60.0,
        )
        assert result.ok, result.stderr
    finally:
        listener.terminate()
        try:
            output = listener.communicate(timeout=15)[0]
        except subprocess.TimeoutExpired:
            listener.kill()
            output = listener.communicate(timeout=10)[0]

    assert "the eagle lands at dawn" in output, output

    # The peer was added to the contact book, with the certification of the
    # organisation.
    result = binary.run_json("identity", "contacts", "--identity", "alice", home=home)
    contacts = {entry["name"]: entry for entry in result}
    assert "bob" in contacts, contacts
    assert contacts["bob"]["certified_by"] == "Test Organisation"


def test_a_tampered_directory_is_refused(binary: Binary, home: Path, tmp_path: Path):
    """The signature of the authority protects the directory."""
    pki = tmp_path / "authority"
    result = binary.run("pki", "init", "--key-type", "ed25519", "--root", str(pki))
    assert result.ok, result.stderr
    binary.run("identity", "create", "alice", home=home)
    result = binary.run(
        "pki", "bind", "--identity", "alice", "--name", "alice", "--root", str(pki), home=home
    )
    assert result.ok, result.stderr

    directory = tmp_path / "directory.json"
    binary.run(
        "pki",
        "directory",
        "--organization",
        "Test Organisation",
        "--output",
        str(directory),
        "--root",
        str(pki),
        home=home,
    )

    # The name of a member is replaced by another one.
    document = json.loads(directory.read_text())
    document["entries"][0]["name"] = "mallory"
    document["entries"][0]["identifier"] = "mallory@0000000000000000"
    directory.write_text(json.dumps(document))

    result = binary.run(
        "identity",
        "trust",
        "--input",
        str(directory),
        "--ca",
        str(pki / "ca.crt"),
        home=home,
    )
    assert not result.ok
    assert "signature" in result.stderr, result.stderr


def test_the_directory_of_the_control_plane_is_opt_in(binary: Binary, home: Path):
    """The federated directory only exists when the server enables it."""
    plane = ControlPlane.start()
    try:
        result = binary.run(
            "identity", "directory", "list", "--control", f"http://{plane.address}", home=home
        )
        assert not result.ok
        assert "404" in result.stderr, result.stderr
    finally:
        plane.stop()


def test_an_identity_is_published_and_resolved(binary: Binary, home: Path):
    """The federated directory resolves a name into a public identity."""
    plane = ControlPlane.start(directory=True, organization="Test Organisation")
    try:
        binary.run("identity", "create", "alice", home=home)
        result = binary.run(
            "identity",
            "directory",
            "publish",
            "--control",
            f"http://{plane.address}",
            "--identity",
            "alice",
            home=home,
        )
        assert result.ok, result.stderr

        # The name is resolved.
        result = binary.run_json(
            "identity", "directory", "lookup", "--control", f"http://{plane.address}", "alice",
            home=home,
        )
        assert result["name"] == "alice"
        assert result["identifier"].startswith("alice@")

        # The listing holds the identity.
        result = binary.run_json(
            "identity", "directory", "list", "--control", f"http://{plane.address}", home=home
        )
        assert len(result) == 1
        assert result[0]["name"] == "alice"

        # Another identity cannot take the name.
        binary.run("identity", "create", "mallory", home=home)
        result = binary.run(
            "identity",
            "directory",
            "publish",
            "--control",
            f"http://{plane.address}",
            "--identity",
            "mallory",
            "--name",
            "alice",
            home=home,
        )
        assert not result.ok
        assert "taken" in result.stderr, result.stderr
    finally:
        plane.stop()


def test_the_control_plane_survives_a_restart(binary: Binary, home: Path, tmp_path: Path):
    """The state of the control plane is persisted on the disk.

    A restart never loses the history of the platform: the nodes that
    reported themselves are still known.
    """
    from accesspq.control import ControlPlane

    state = tmp_path / "control" / "state.json"

    plane = ControlPlane.start(state=state)
    try:
        response = plane.post(
            "/api/v1/clients",
            {
                "id": "node-1",
                "address": "127.0.0.1:4433",
                "version": "2.0.0",
                "key_exchange": "X25519MLKEM768",
                "aead": "aes-256-gcm",
                "connections": 4,
            },
        )
        assert response.status_code == 202, response.body

        answer = plane.get("/api/v1/clients").json()
        assert answer["count"] == 1
    finally:
        plane.stop()

    # The state is on the disk, with the owner-only permissions.
    assert state.exists()
    assert oct(state.stat().st_mode & 0o777) == "0o600"
    assert oct(state.parent.stat().st_mode & 0o777) == "0o700"

    # The control plane restarts, and the state is restored.
    plane = ControlPlane.start(state=state)
    try:
        answer = plane.get("/api/v1/clients").json()
        assert answer["count"] == 1
        assert answer["clients"][0]["id"] == "node-1"
        assert answer["clients"][0]["connections"] == 4
    finally:
        plane.stop()


def test_the_node_authenticates_against_a_secured_control_plane(
    binary: Binary, home: Path, tmp_path: Path
):
    """The node sends the token of the control plane on the write endpoints.

    Without the token, the heartbeat of the node would be refused by a
    control plane that requires one.
    """
    from accesspq.control import ControlPlane

    state = tmp_path / "control" / "state.json"
    plane = ControlPlane.start(state=state, directory=True, token="a-secret-token")
    try:
        binary.run("identity", "create", "alice", home=home)

        config = home / "accesspq.toml"
        config.write_text(f'[control]\nurl = "http://{plane.address}"\n')

        # Without the token, the write endpoints refuse the publication.
        result = binary.run(
            "identity", "directory", "publish",
            "--control", f"http://{plane.address}",
            "--identity", "alice",
            config=config, home=home,
        )
        assert not result.ok, result.stdout
        assert "401" in result.stderr, result.stderr

        # With the token in the environment, the publication succeeds.
        result = binary.run(
            "identity", "directory", "publish",
            "--control", f"http://{plane.address}",
            "--identity", "alice",
            config=config, home=home,
            env={"ACCESSPQ_CONTROL_TOKEN": "a-secret-token"},
        )
        assert result.ok, result.stderr

        # The token of the configuration is used as well.
        config.write_text(
            f'[control]\nurl = "http://{plane.address}"\ntoken = "a-secret-token"\n'
        )
        result = binary.run(
            "identity", "directory", "publish",
            "--control", f"http://{plane.address}",
            "--identity", "alice",
            config=config, home=home,
        )
        assert result.ok, result.stderr

        # The entry is in the directory. The read endpoints are protected
        # too, when a token is configured.
        response = plane.get("/api/v1/directory/identities?name=alice")
        assert response.status_code == 401, response.body
    finally:
        plane.stop()


def test_the_relay_only_ever_forwards_opaque_blobs(
    binary: Binary, home: Path, server: Deployment, tmp_path: Path, needs_tcpdump
):
    """The relay never sees the clear text of a conversation.

    The frames of APQ-MP are encrypted with the AEAD of the session: the
    relay stores and forwards an opaque blob. The capture of the traffic
    confirms it on the wire.

    The test needs `tcpdump` and the right to capture on the loopback. When
    either is missing it is skipped, with the reason: it used to fail with a
    `FileNotFoundError`, which reads like a bug of the relay.
    """
    import subprocess as sp

    secret = "the eagle lands at dawn, and nobody knows"

    binary.run("identity", "create", "alice", home=home)
    binary.run("identity", "create", "bob", home=home)
    for source, target in (("bob", "alice"), ("alice", "bob")):
        export = home / f"{source}.json"
        binary.run("identity", "export", source, "--output", str(export), home=home)
        binary.run(
            "identity", "add", "--identity", target, "--input", str(export), home=home
        )

    alice = binary.run_json("identity", "show", "alice", home=home)
    bob = binary.run_json("identity", "show", "bob", home=home)
    for local, remote in (("alice", bob), ("bob", alice)):
        binary.run(
            "identity", "verify", "--identity", local, "--peer", remote["identifier"],
            home=home,
        )

    environment = dict(os.environ)
    environment["HOME"] = str(home)

    # The capture of the traffic, on the loopback interface.
    capture = tmp_path / "traffic.pcap"
    tcpdump = sp.Popen(
        [
            "tcpdump", "-i", "lo", "-w", str(capture), "-s", "0",
            "udp port " + server.address.split(":")[1],
        ],
        stdout=sp.DEVNULL,
        stderr=sp.DEVNULL,
    )
    time.sleep(1.0)

    listener = sp.Popen(
        [
            str(binary.path), "--config", str(server.config), "chat",
            "--server", server.address, "--identity", "bob",
            "--peer", alice["identifier"], "--conversation", "team",
            "--duration", "8",
        ],
        stdout=sp.PIPE,
        stderr=sp.STDOUT,
        text=True,
        env=environment,
    )
    try:
        time.sleep(1.0)
        result = binary.run(
            "chat",
            "--server", server.address, "--identity", "alice",
            "--peer", bob["identifier"], "--conversation", "team",
            "--message", secret, "--duration", "4",
            config=server.config, home=home, timeout=60.0,
        )
        assert result.ok, result.stderr
    finally:
        listener.terminate()
        try:
            output = listener.communicate(timeout=15)[0]
        except sp.TimeoutExpired:
            listener.kill()
            output = listener.communicate(timeout=10)[0]
        tcpdump.terminate()
        tcpdump.wait(timeout=10)

    # Bob decrypted the message: the conversation works.
    assert secret in output, output

    # The capture holds no clear text.
    assert capture.exists()
    raw = capture.read_bytes()
    assert secret.encode() not in raw, "the clear text appears in the capture"
    assert b"the eagle lands" not in raw

    # The log of the relay holds no clear text either.
    log = (server.root / "server.log").read_text(encoding="utf-8", errors="replace")
    assert secret not in log
