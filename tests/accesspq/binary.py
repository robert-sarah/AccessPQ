"""Location and execution of the `accesspq` binary."""

from __future__ import annotations

import os
import shutil
import subprocess
from dataclasses import dataclass
from pathlib import Path

# The environment variable that overrides the location of the binary.
BINARY_ENV = "ACCESSPQ_BIN"

# The candidates that are tried when the variable is not set.
CANDIDATES = (
    "target/release/accesspq",
    "target/debug/accesspq",
    "../target/release/accesspq",
    "../target/debug/accesspq",
)


class BinaryNotFound(RuntimeError):
    """The `accesspq` binary could not be found."""


def find_binary(root: Path | None = None) -> Path:
    """Return the path of the `accesspq` binary.

    The lookup order is the `ACCESSPQ_BIN` environment variable, the release
    build, then the debug build.
    """
    override = os.environ.get(BINARY_ENV)
    if override:
        path = Path(override)
        if path.exists():
            return path
        raise BinaryNotFound(f"{BINARY_ENV} points to {path}, which does not exist")

    root = root or Path(__file__).resolve().parents[2]
    candidates = list(CANDIDATES)

    # The build directory may have been moved with `CARGO_TARGET_DIR`.
    target = os.environ.get("CARGO_TARGET_DIR")
    if target:
        candidates.insert(0, str(Path(target) / "release" / "accesspq"))
        candidates.insert(1, str(Path(target) / "debug" / "accesspq"))

    for candidate in candidates:
        path = (root / candidate).resolve()
        if path.exists() and os.access(path, os.X_OK):
            return path

    found = shutil.which("accesspq")
    if found:
        return Path(found)

    raise BinaryNotFound(
        "the accesspq binary was not found: build it with `cargo build --release` "
        f"or set {BINARY_ENV}"
    )


@dataclass
class Result:
    """The result of a command."""

    returncode: int
    stdout: str
    stderr: str

    @property
    def ok(self) -> bool:
        """Whether the command succeeded."""
        return self.returncode == 0

    def json(self) -> dict:
        """Decode the standard output as JSON."""
        import json

        return json.loads(self.stdout)


class Binary:
    """The `accesspq` binary, driven from the tests."""

    def __init__(self, path: Path):
        self.path = path

    def run(
        self,
        *args: str,
        config: Path | None = None,
        env: dict | None = None,
        timeout: float = 120.0,
        check: bool = False,
        home: Path | None = None,
    ) -> Result:
        """Run the binary with the given arguments."""
        command = [str(self.path)]
        if config is not None:
            command += ["--config", str(config)]
        command += list(args)

        environment = dict(os.environ)
        if home is not None:
            environment["HOME"] = str(home)
            environment["ACCESSPQ_HOME"] = str(home)
        if env:
            environment.update(env)

        completed = subprocess.run(
            command,
            capture_output=True,
            text=True,
            timeout=timeout,
            env=environment,
            check=False,
        )
        result = Result(completed.returncode, completed.stdout, completed.stderr)
        if check and not result.ok:
            raise AssertionError(
                f"the command failed ({result.returncode}): {' '.join(command)}\n"
                f"stdout: {result.stdout}\nstderr: {result.stderr}"
            )
        return result

    def run_json(self, *args: str, **kwargs) -> dict:
        """Run the binary and decode the answer as JSON."""
        kwargs.setdefault("check", True)
        return self.run(*args, "--json", **kwargs).json()
