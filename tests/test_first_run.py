"""Tests of the first launch and of the profile of the user.

AccessPQ never creates an identity without the consent of the user, and it
never blocks a script. The tests below check the three behaviours that
matter: the prompt in an interactive terminal, the silence in a pipe, and
the clear failure of the commands that need an identity.
"""

from __future__ import annotations

import os
import subprocess
from pathlib import Path

import pytest

from accesspq.binary import Binary
from conftest import Deployment


def test_first_run_non_tty_silent(binary: Binary, home: Path):
    """A pipe never triggers a prompt: the tool works in anonymous mode."""
    environment = dict(os.environ)
    environment["HOME"] = str(home)

    completed = subprocess.run(
        [str(binary.path)],
        capture_output=True,
        text=True,
        timeout=60,
        env=environment,
        input="",
    )
    assert completed.returncode == 0, completed.stderr
    assert "Create an identity now?" not in completed.stdout
    assert "Create an identity now?" not in completed.stderr

    # The state directory exists, with the owner-only permissions.
    assert (home / ".accesspq").is_dir()
    assert oct((home / ".accesspq").stat().st_mode & 0o777) == "0o700"


def test_first_run_quiet_flag_silent(binary: Binary, home: Path):
    """The quiet mode never prompts either."""
    environment = dict(os.environ)
    environment["HOME"] = str(home)

    completed = subprocess.run(
        [str(binary.path), "--quiet"],
        capture_output=True,
        text=True,
        timeout=60,
        env=environment,
        input="",
    )
    assert completed.returncode == 0, completed.stderr
    assert "Create an identity now?" not in completed.stdout
    assert completed.stdout.strip() == ""


def test_first_run_json_silent(binary: Binary, home: Path):
    """The machine readable output never prompts."""
    environment = dict(os.environ)
    environment["HOME"] = str(home)

    completed = subprocess.run(
        [str(binary.path), "--json"],
        capture_output=True,
        text=True,
        timeout=60,
        env=environment,
        input="",
    )
    assert completed.returncode == 0, completed.stderr
    assert "Create an identity now?" not in completed.stdout


def test_the_non_interactive_variable_forces_the_silence(
    binary: Binary, home: Path
):
    """The environment variable forces the anonymous mode."""
    environment = dict(os.environ)
    environment["HOME"] = str(home)
    environment["ACCESSPQ_NONINTERACTIVE"] = "1"

    completed = subprocess.run(
        [str(binary.path)],
        capture_output=True,
        text=True,
        timeout=60,
        env=environment,
        input="y\nalice\n",
    )
    assert completed.returncode == 0, completed.stderr
    assert "Create an identity now?" not in completed.stdout
    # No identity was created: the answer was not read.
    assert not (home / ".accesspq" / "identities" / "alice.identity").exists()


def test_the_state_directory_is_created_in_the_anonymous_mode(
    binary: Binary, home: Path
):
    """The state directory exists, even when no identity was created."""
    environment = dict(os.environ)
    environment["HOME"] = str(home)

    subprocess.run(
        [str(binary.path)],
        capture_output=True,
        text=True,
        timeout=60,
        env=environment,
        input="",
    )
    assert (home / ".accesspq").is_dir()
    assert (home / ".accesspq" / "identities").is_dir()
    assert oct((home / ".accesspq").stat().st_mode & 0o777) == "0o700"
    assert oct((home / ".accesspq" / "identities").stat().st_mode & 0o777) == "0o700"


def test_the_identity_required_command_fails(binary: Binary, home: Path):
    """A command that needs an identity fails with a clear message."""
    environment = dict(os.environ)
    environment["HOME"] = str(home)

    completed = subprocess.run(
        [
            str(binary.path), "chat", "--server", "127.0.0.1:1",
            "--identity", "alice", "--peer", "bob", "--message", "hello",
        ],
        capture_output=True,
        text=True,
        timeout=60,
        env=environment,
    )
    assert completed.returncode == 2, completed.stderr
    assert "No identity is configured" in completed.stderr
    assert "accesspq identity create" in completed.stderr


def test_an_identity_is_created_with_correct_permissions(
    binary: Binary, home: Path
):
    """The private key is 0600, and the public key is 0644."""
    result = binary.run("identity", "create", "alice", home=home)
    assert result.ok, result.stderr

    identities = home / ".accesspq" / "identities"
    private = identities / "alice.identity"
    public = identities / "alice.pub"
    assert private.exists()
    assert public.exists()
    assert oct(private.stat().st_mode & 0o777) == "0o600"
    assert oct(public.stat().st_mode & 0o777) == "0o644"
    assert oct(identities.stat().st_mode & 0o777) == "0o700"


def test_the_private_key_is_not_in_the_clear_when_it_is_encrypted(
    binary: Binary, home: Path
):
    """The encrypted identity holds an envelope, not the secret."""
    passphrase = "a correct horse battery staple"
    environment = dict(os.environ)
    environment["HOME"] = str(home)
    environment["ACCESSPQ_IDENTITY_PASSPHRASE"] = passphrase

    completed = subprocess.run(
        [str(binary.path), "identity", "create", "alice", "--encrypt"],
        capture_output=True,
        text=True,
        timeout=60,
        env=environment,
        input=f"{passphrase}\n{passphrase}\n",
    )
    assert completed.returncode == 0, completed.stderr

    path = home / ".accesspq" / "identities" / "alice.identity"
    content = path.read_text()
    assert "ed25519_secret" not in content
    assert "ciphertext" in content
    assert oct(path.stat().st_mode & 0o777) == "0o600"

    # The identity is usable with the right passphrase.
    result = binary.run(
        "identity", "show", "alice", home=home,
        env={"ACCESSPQ_IDENTITY_PASSPHRASE": passphrase},
    )
    assert result.ok, result.stderr

    # And it is not usable with the wrong one.
    environment["ACCESSPQ_IDENTITY_PASSPHRASE"] = "wrong"
    completed = subprocess.run(
        [str(binary.path), "identity", "show", "alice"],
        capture_output=True,
        text=True,
        timeout=60,
        env=environment,
        input="",
    )
    assert completed.returncode != 0


def test_an_invalid_name_is_rejected(binary: Binary, home: Path):
    """The name of an identity follows a strict grammar."""
    for name in ("Alice", "alice bob", "alice@host", "a" * 33, ""):
        result = binary.run("identity", "create", name, home=home)
        assert not result.ok, f"{name!r} was accepted"
        assert result.returncode == 2, result.stderr


def test_a_duplicate_name_is_rejected(binary: Binary, home: Path):
    """An identity is never replaced silently."""
    result = binary.run("identity", "create", "alice", home=home)
    assert result.ok, result.stderr

    result = binary.run("identity", "create", "alice", home=home)
    assert not result.ok
    assert result.returncode == 2
    assert "already exists" in result.stderr

    # The replacement is explicit.
    result = binary.run("identity", "create", "alice", "--force", home=home)
    assert result.ok, result.stderr


def test_the_contact_fingerprint_change_alerts(binary: Binary, home: Path):
    """A key that changes under a known alias is a security event."""
    binary.run("identity", "create", "alice", home=home)

    # Two different identities, with the same display name.
    first = home / "first.json"
    second = home / "second.json"
    binary.run("identity", "create", "bob", home=home)
    binary.run("identity", "export", "bob", "--output", str(first), home=home)

    result = binary.run(
        "identity", "add", "--identity", "alice", "--input", str(first),
        "--alias", "Bob (work)", home=home,
    )
    assert result.ok, result.stderr

    # A second identity, with the same display name, tries to take the
    # alias: the tool refuses, with the code 3.
    import json

    record = json.loads(first.read_text())
    record["public"]["name"] = "bob"
    record["public"]["ed25519"][0] ^= 0xFF
    second.write_text(json.dumps(record))

    result = binary.run(
        "identity", "add", "--identity", "alice", "--input", str(second),
        "--alias", "Bob (work)", home=home,
    )
    assert not result.ok
    assert result.returncode == 3, result.stderr
    assert "fingerprint" in result.stderr, result.stderr


def test_the_contact_book_is_a_readable_document(binary: Binary, home: Path):
    """The contact book is a TOML document, that the user may read."""
    binary.run("identity", "create", "alice", home=home)
    binary.run("identity", "create", "bob", home=home)
    export = home / "bob.json"
    binary.run("identity", "export", "bob", "--output", str(export), home=home)
    result = binary.run(
        "identity", "add", "--identity", "alice", "--input", str(export),
        "--alias", "Bob (work)", home=home,
    )
    assert result.ok, result.stderr

    book = home / ".accesspq" / "contacts.toml"
    assert book.exists()
    content = book.read_text()
    assert "[[contacts]]" in content
    assert 'aliases = ["Bob (work)"]' in content
    assert "identifier" in content
    assert "fingerprint" in content
    assert oct(book.stat().st_mode & 0o777) == "0o600"


def test_a_contact_holds_several_aliases(binary: Binary, home: Path):
    """A contact may be designated by several local names."""
    binary.run("identity", "create", "alice", home=home)
    binary.run("identity", "create", "bob", home=home)
    export = home / "bob.json"
    binary.run("identity", "export", "bob", "--output", str(export), home=home)
    result = binary.run(
        "identity", "add", "--identity", "alice", "--input", str(export),
        "--alias", "Bob (work)", home=home,
    )
    assert result.ok, result.stderr

    result = binary.run(
        "identity", "add", "--identity", "alice", "--peer", "Bob (work)",
        "--alias", "Bob (boulot)", home=home,
    )
    assert result.ok, result.stderr

    # Both aliases resolve to the same contact.
    for alias in ("Bob (work)", "Bob (boulot)"):
        result = binary.run(
            "identity", "verify", "--identity", "alice", "--peer", alias, home=home
        )
        assert result.ok, result.stderr


def test_the_commands_that_do_not_need_an_identity_work(
    binary: Binary, home: Path
):
    """The anonymous mode does not block the other commands."""
    result = binary.run("version", home=home)
    assert result.ok, result.stderr

    result = binary.run(
        "sbom", "generate", "--output", str(home / "sbom.json"), home=home
    )
    assert result.ok, result.stderr

    result = binary.run("config", "validate", home=home)
    assert result.ok, result.stderr
