"""Tests of the paths given on the command line.

The commands that read or write a file take a path, and the meaning of that
path must never be a surprise: `--output` names a file, `--output-dir` names a
directory, and a path that does not exist is never silently turned into a
directory.

These tests drive the real binary, without a server: they check the decisions
the command makes about the filesystem, which is where the incoherences were.
"""

from __future__ import annotations

import os
import subprocess
from pathlib import Path

import pytest

from accesspq.binary import Binary


def run(binary: Binary, *args: str, home: Path, cwd: Path) -> subprocess.CompletedProcess:
    """Run the binary in a given working directory."""
    environment = dict(os.environ)
    environment["HOME"] = str(home)
    return subprocess.run(
        [str(binary.path), *args],
        capture_output=True,
        text=True,
        timeout=60,
        env=environment,
        cwd=str(cwd),
        stdin=subprocess.DEVNULL,
    )


# --------------------------------------------------------------- the help ----


def test_the_download_help_says_what_output_means(binary: Binary):
    """The help states whether `--output` is a file or a directory."""
    completed = subprocess.run(
        [str(binary.path), "transfer", "download", "--help"],
        capture_output=True,
        text=True,
        timeout=60,
        stdin=subprocess.DEVNULL,
    )
    assert completed.returncode == 0, completed.stderr
    text = completed.stdout
    assert "--output" in text
    assert "--output-dir" in text, (
        "the help must offer an explicit way to name a directory"
    )
    lowered = text.lower()
    assert "directory" in lowered and "file" in lowered


def test_the_two_output_options_areExclusive(binary: Binary, tmp_path: Path, home: Path):
    """`--output` and `--output-dir` cannot be given together."""
    completed = run(
        binary,
        "transfer",
        "download",
        "--server",
        "127.0.0.1:1",
        "--file",
        "x",
        "--output",
        str(tmp_path / "a"),
        "--output-dir",
        str(tmp_path),
        home=home,
        cwd=tmp_path,
    )
    assert completed.returncode != 0
    assert "cannot be used with" in completed.stderr or "conflict" in completed.stderr


# --------------------------------------------------- the resolution rules ----


def test_an_identity_export_writes_the_named_file(binary: Binary, home: Path, tmp_path: Path):
    """`--output` of `identity export` is the file to write."""
    binary.run("identity", "create", "alice", home=home)

    target = tmp_path / "alice.json"
    result = binary.run("identity", "export", "alice", "--output", str(target), home=home)
    assert result.ok, result.stderr
    assert target.is_file()
    assert not target.is_dir()
    assert "alice" in target.read_text()


def test_an_identity_export_never_creates_a_directory_from_a_file_name(
    binary: Binary, home: Path, tmp_path: Path
):
    """A file name is a file name, even when it does not exist yet."""
    binary.run("identity", "create", "alice", home=home)

    target = tmp_path / "sub" / "alice.json"
    result = binary.run("identity", "export", "alice", "--output", str(target), home=home)
    assert result.ok, result.stderr
    assert target.is_file(), "the parent directory must be created, not the target"


def test_the_sbom_is_written_to_the_named_file(binary: Binary, home: Path, tmp_path: Path):
    """`--output` of `sbom generate` is the file to write."""
    target = tmp_path / "sbom.json"
    result = binary.run("sbom", "generate", "--output", str(target), home=home)
    assert result.ok, result.stderr
    assert target.is_file()
    assert target.read_text().lstrip().startswith("{")


def test_the_sbom_is_written_in_a_directory_that_exists(
    binary: Binary, home: Path, tmp_path: Path
):
    """An existing directory is accepted, and the file lands inside it."""
    target = tmp_path / "reports"
    target.mkdir()
    result = binary.run("sbom", "generate", "--output", str(target), home=home)
    # Either the command writes a file inside the directory, or it refuses
    # with a message that says so. What it must never do is fail silently.
    if result.ok:
        assert any(target.iterdir()), "the command succeeded but wrote nothing"
    else:
        assert "directory" in (result.stderr + result.stdout).lower()


def test_a_relative_path_is_resolved_from_the_working_directory(
    binary: Binary, home: Path, tmp_path: Path
):
    """A relative path is relative to where the command runs."""
    result = run(
        binary, "sbom", "generate", "--output", "relative.json", home=home, cwd=tmp_path
    )
    assert result.returncode == 0, result.stderr
    assert (tmp_path / "relative.json").is_file()
    assert not (Path.cwd() / "relative.json").exists()


def test_a_path_that_cannot_be_written_is_reported(
    binary: Binary, home: Path, tmp_path: Path
):
    """A path the program cannot write fails with a clear message."""
    blocker = tmp_path / "blocker"
    blocker.write_text("i am a file, not a directory")

    result = binary.run(
        "sbom", "generate", "--output", str(blocker / "sbom.json"), home=home
    )
    assert not result.ok
    message = (result.stderr + result.stdout).lower()
    assert "cannot" in message or "not a directory" in message or "error" in message


# ------------------------------------------------------- the pki directories --


def test_the_pki_root_is_created_where_it_is_asked_for(
    binary: Binary, home: Path, tmp_path: Path
):
    """`--root` of the `pki` commands is a directory, and it is created."""
    root = tmp_path / "authority"
    result = binary.run("pki", "init", "--root", str(root), "Test CA", home=home)
    assert result.ok, result.stderr
    assert root.is_dir()
    assert (root / "ca.crt").is_file()
    assert (root / "ca.key").is_file()


def test_the_pki_refuses_a_file_as_its_root(binary: Binary, home: Path, tmp_path: Path):
    """A regular file given as `--root` is refused, not overwritten."""
    blocker = tmp_path / "not-a-directory"
    blocker.write_text("precious data")

    result = binary.run("pki", "init", "--root", str(blocker), "Test CA", home=home)
    assert not result.ok
    assert blocker.read_text() == "precious data"


# ---------------------------------------------------------- the audit paths ---


def test_the_audit_trail_path_is_the_file_that_is_read(
    binary: Binary, home: Path, tmp_path: Path
):
    """`audit verify --file` reads exactly the file it is given."""
    trail = tmp_path / "audit.log"
    binary.run("audit", "rotate", "--file", str(trail), home=home)

    result = binary.run("audit", "verify", "--file", str(trail), home=home)
    # The trail is empty: it cannot be valid, but the command must answer
    # about *this* file, and say which one it looked at.
    assert str(trail) in (result.stdout + result.stderr)


def test_the_audit_verify_reports_a_missing_file(binary: Binary, home: Path, tmp_path: Path):
    """A trail that does not exist is reported, never declared valid."""
    trail = tmp_path / "does-not-exist.log"
    result = binary.run("audit", "verify", "--file", str(trail), home=home)
    assert not result.ok
