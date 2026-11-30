"""Deployment fixtures: a certificate authority, a configuration and a server."""

from __future__ import annotations

import os
import socket
import subprocess
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Iterator

import pytest

from accesspq.binary import Binary, find_binary


def free_port() -> int:
    """Return a free TCP port."""
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


@dataclass
class Deployment:
    """A running AccessPQ node."""

    binary: Binary
    home: Path
    root: Path
    config: Path
    address: str
    process: subprocess.Popen | None = None
    log: object | None = None

    @property
    def ca(self) -> Path:
        """The certificate authority of the deployment."""
        return self.root / "pki" / "ca.crt"

    @property
    def certificate(self) -> Path:
        """The server certificate."""
        return self.root / "pki" / "certs" / "server.local.crt"

    @property
    def key(self) -> Path:
        """The server key."""
        return self.root / "pki" / "certs" / "server.local.key"

    @property
    def incoming(self) -> Path:
        """The directory where the received files are written."""
        return self.root / "incoming"


@pytest.fixture(scope="session")
def binary() -> Binary:
    """The `accesspq` binary."""
    return Binary(find_binary())


@pytest.fixture
def home(tmp_path: Path) -> Path:
    """An isolated home directory for the identities and the keys."""
    directory = tmp_path / "home"
    directory.mkdir(parents=True, exist_ok=True)
    return directory


@pytest.fixture
def pki(binary: Binary, tmp_path: Path) -> Path:
    """A certificate authority, ready to issue server certificates."""
    root = tmp_path / "pki"
    result = binary.run("pki", "init", "--root", str(root), "AccessPQ Test CA")
    assert result.ok, result.stderr

    result = binary.run(
        "pki",
        "issue",
        "--root",
        str(root),
        "server.local",
        "--days",
        "365",
        "--san",
        "localhost",
        "--san",
        "127.0.0.1",
    )
    assert result.ok, result.stderr
    return root


@pytest.fixture
def config(tmp_path: Path, pki: Path) -> Path:
    """A configuration file pointing at the test certificate authority."""
    path = tmp_path / "accesspq.toml"
    port = free_port()
    path.write_text(
        f"""
[server]
listen = "127.0.0.1:{port}"
file_dir = "{tmp_path / 'incoming'}"
resume_dir = "{tmp_path / 'resume'}"

[tls]
cert = "{pki / 'certs' / 'server.local.crt'}"
key = "{pki / 'certs' / 'server.local.key'}"
ca = "{pki / 'ca.crt'}"
require_pq = true

[client]
ca = "{pki / 'ca.crt'}"
sni = "localhost"
timeout_ms = 10000
""".strip()
    )
    return path


@pytest.fixture
def deployment(binary: Binary, home: Path, tmp_path: Path, config: Path) -> Deployment:
    """A deployment with a stopped server, ready to be started."""
    port = int(config.read_text().split('listen = "127.0.0.1:')[1].split('"')[0])
    return Deployment(
        binary=binary,
        home=home,
        root=tmp_path,
        config=config,
        address=f"127.0.0.1:{port}",
    )


@pytest.fixture
def server(binary: Binary, deployment: Deployment) -> Iterator[Deployment]:
    """A running AccessPQ server."""
    environment = dict(os.environ)
    environment["HOME"] = str(deployment.home)

    # The output of the server is written in a file, so that a failure can
    # be diagnosed after the fact.
    log = open(deployment.root / "server.log", "w+", encoding="utf-8")
    deployment.log = log
    deployment.process = subprocess.Popen(
        [str(binary.path), "--config", str(deployment.config), "serve"],
        stdout=log,
        stderr=subprocess.STDOUT,
        text=True,
        env=environment,
    )

    # Wait for the listener to answer: the transport is QUIC, so the probe is
    # a real handshake and not a TCP connection.
    deadline = time.time() + 30
    while time.time() < deadline:
        if deployment.process.poll() is not None:
            out, err = deployment.process.communicate()
            raise AssertionError(f"the server stopped: {out}\n{err}")

        probe = binary.run(
            "connect",
            "--server",
            deployment.address,
            config=deployment.config,
            home=deployment.home,
            timeout=5.0,
        )
        if probe.ok:
            break
        time.sleep(0.2)
    else:
        raise AssertionError("the server did not start in time")

    yield deployment

    # The server is stopped at the end of the test: the next tests must not
    # inherit a listener, nor the sockets it holds.
    if deployment.process is not None and deployment.process.poll() is None:
        deployment.process.terminate()
        try:
            deployment.process.wait(timeout=10)
        except subprocess.TimeoutExpired:
            deployment.process.kill()
            deployment.process.wait(timeout=10)
    if deployment.log is not None:
        deployment.log.close()


@pytest.fixture
def payload(tmp_path: Path) -> Path:
    """A deterministic test file."""
    path = tmp_path / "payload.bin"
    path.write_bytes(bytes((index * 7 + 13) % 251 for index in range(256 * 1024)))
    return path
