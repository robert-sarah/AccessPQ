"""A client of the AccessPQ control plane, for the tests."""

from __future__ import annotations

import json
import os
import socket
import subprocess
import time
from pathlib import Path

import pytest

# The default address of the control plane.
DEFAULT_ADDRESS = "127.0.0.1:9100"

# The binary of the control plane, built by the Makefile.
BINARY_CANDIDATES = (
    "control/bin/accesspq-control",
    "../control/bin/accesspq-control",
)

# The directory that holds the Go module of the control plane, relative to
# the root of the source tree.
CONTROL_MODULE = "control"

# Set to 0 to stop the suite from building the control plane itself.
BUILD_ENV = "ACCESSPQ_BUILD_CONTROL"


def source_root() -> Path:
    """The root of the source tree."""
    return Path(__file__).resolve().parents[2]


def find_binary() -> Path | None:
    """Return the path of the control plane binary, when it is built.

    The lookup order is the `ACCESSPQ_CONTROL_BIN` environment variable, then
    the build directory of the source tree — wherever `CARGO_TARGET_DIR` put
    it, and `control/bin`.
    """
    override = os.environ.get("ACCESSPQ_CONTROL_BIN")
    if override:
        path = Path(override)
        return path if path.exists() else None

    root = source_root()
    candidates = list(BINARY_CANDIDATES)

    # The build directory may have been moved with `CARGO_TARGET_DIR`.
    target = os.environ.get("CARGO_TARGET_DIR")
    if target:
        candidates.insert(0, str(Path(target) / "accesspq-control"))

    for candidate in candidates:
        path = (root / candidate).resolve()
        if path.exists() and os.access(path, os.X_OK):
            return path
    return None


def build_binary(timeout: float = 300.0) -> Path | None:
    """Build the control plane from the sources, and return the binary.

    The suite used to skip every control plane test when the binary was
    missing, with a message that said "not built" — leaving the reader to
    find the `make control` target. The tests now build it themselves, once,
    when the Go toolchain is available. The build can be turned off with
    `ACCESSPQ_BUILD_CONTROL=0`.
    """
    if os.environ.get(BUILD_ENV, "1").lower() in ("0", "false", "no"):
        return None

    from .prereq import go_path

    go = go_path()
    if go is None:
        return None

    root = source_root()
    module = root / CONTROL_MODULE
    if not (module / "go.mod").exists():
        return None

    output = module / "bin" / "accesspq-control"
    output.parent.mkdir(parents=True, exist_ok=True)
    try:
        completed = subprocess.run(
            [go, "build", "-o", str(output), "./cmd/accesspq-control"],
            cwd=str(module),
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
        )
    except (OSError, subprocess.SubprocessError):
        return None
    if completed.returncode != 0:
        return None
    return output if output.exists() else None


def ensure_binary() -> tuple[Path | None, str]:
    """Return the control plane binary, building it when needed.

    The second element of the tuple is the reason why it is unavailable, and
    it is empty when the binary was found.
    """
    binary = find_binary()
    if binary is not None:
        return binary, ""
    binary = build_binary()
    if binary is not None:
        return binary, ""

    from .prereq import go_path

    if go_path() is None:
        reason = (
            "the control plane binary is not built and the Go toolchain was not "
            "found: build it with `make control`, or install Go"
        )
    else:
        reason = (
            "the control plane binary could not be built: run `make control` in the "
            "source tree to see why"
        )
    return None, reason


def free_port() -> int:
    """Return a free TCP port."""
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


class Response:
    """The answer of the control plane."""

    def __init__(self, status_code: int, body: bytes):
        self.status_code = status_code
        self.body = body

    def json(self) -> dict:
        """Decode the body as JSON."""
        return json.loads(self.body.decode("utf-8"))


class ControlPlane:
    """A control plane started for the tests."""

    def __init__(self, process: subprocess.Popen, address: str):
        self.process = process
        self.address = address

    @classmethod
    def start(
        cls,
        http_port: int | None = None,
        directory: bool = False,
        organization: str = "",
        token: str = "",
        state: str | Path | None = None,
    ) -> "ControlPlane":
        """Start a control plane on a free port."""
        binary, reason = ensure_binary()
        if binary is None:
            pytest.skip(reason)

        http_port = http_port or free_port()
        metrics_port = free_port()
        grpc_port = free_port()
        address = f"127.0.0.1:{http_port}"

        command = [
            str(binary),
            "--http",
            address,
            "--metrics",
            f"127.0.0.1:{metrics_port}",
            "--grpc",
            f"127.0.0.1:{grpc_port}",
        ]
        if directory:
            command += ["--directory"]
        if organization:
            command += ["--directory-organization", organization]
        if token:
            command += ["--api-token", token]
        if state is not None:
            command += ["--state", str(state)]

        process = subprocess.Popen(
            command,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
        )

        plane = cls(process, address)
        deadline = time.time() + 20
        while time.time() < deadline:
            if process.poll() is not None:
                out, _ = process.communicate()
                raise AssertionError(f"the control plane stopped: {out}")
            try:
                plane.get("/healthz")
                return plane
            except OSError:
                time.sleep(0.05)

        plane.stop()
        raise AssertionError("the control plane did not start in time")

    def stop(self) -> None:
        """Stop the control plane."""
        if self.process.poll() is None:
            self.process.terminate()
            try:
                self.process.wait(timeout=10)
            except subprocess.TimeoutExpired:
                self.process.kill()
                self.process.wait(timeout=5)

    def request(self, method: str, path: str, body: bytes | None = None) -> Response:
        """Perform an HTTP request."""
        host, port = self.address.split(":")
        with socket.create_connection((host, int(port)), 5) as sock:
            request = f"{method} {path} HTTP/1.1\r\nHost: {self.address}\r\n"
            request += "Content-Type: application/json\r\nConnection: close\r\n"
            if body is not None:
                request += f"Content-Length: {len(body)}\r\n"
            request += "\r\n"

            sock.sendall(request.encode())
            if body is not None:
                sock.sendall(body)

            chunks = []
            while True:
                chunk = sock.recv(65536)
                if not chunk:
                    break
                chunks.append(chunk)

        raw = b"".join(chunks)
        head, _, payload = raw.partition(b"\r\n\r\n")
        status = int(head.split(b"\r\n")[0].split()[1])

        # The server answers with a chunked body when the length is unknown.
        if b"transfer-encoding: chunked" in head.lower():
            payload = self._decode_chunked(payload)

        return Response(status, payload)

    @staticmethod
    def _decode_chunked(payload: bytes) -> bytes:
        """Decode a chunked body."""
        out = bytearray()
        rest = payload
        while True:
            line, separator, remainder = rest.partition(b"\r\n")
            if not separator:
                break
            try:
                size = int(line.split(b";")[0].strip(), 16)
            except ValueError:
                break
            if size == 0:
                break
            out += remainder[:size]
            rest = remainder[size + 2 :]
        return bytes(out)

    def get(self, path: str) -> Response:
        """Perform a GET request."""
        return self.request("GET", path)

    def post(self, path: str, document: dict) -> Response:
        """Perform a POST request with a JSON body."""
        return self.request("POST", path, json.dumps(document).encode())

    def post_raw(self, path: str, body: bytes) -> Response:
        """Perform a POST request with a raw body."""
        return self.request("POST", path, body)
