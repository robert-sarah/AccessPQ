"""Detection of what the machine can actually do.

Several tests of the suite need something the machine may not have: the
`tcpdump` binary, the right to capture packets on an interface, or the Go
toolchain that builds the control plane. They used to fail with a
`FileNotFoundError`, a `PermissionError` or a bare assertion — the reader had
to work out that the machine, and not the code under test, was the problem.

Every capability is now probed once, and the tests that need it are skipped
with a message that says what is missing and how to provide it.

The probes are cheap, they never raise, and their result is cached for the
whole session.
"""

from __future__ import annotations

import os
import shutil
import socket
import subprocess
from functools import lru_cache
from pathlib import Path

# CAP_NET_RAW and CAP_NET_ADMIN, from linux/capability.h. `tcpdump` and the
# scapy sniffer need one of them to open a capture socket.
CAP_NET_ADMIN = 12
CAP_NET_RAW = 13


@lru_cache(maxsize=1)
def is_root() -> bool:
    """Whether the tests run as root."""
    try:
        return os.geteuid() == 0
    except AttributeError:  # pragma: no cover - not a POSIX system
        return False


@lru_cache(maxsize=1)
def capabilities() -> set[int]:
    """The effective capabilities of this process, on Linux.

    The set is empty when the information is not available — on another
    system, or in a container that hides `/proc`.
    """
    try:
        status = Path("/proc/self/status").read_text(encoding="utf-8")
    except OSError:
        return set()
    for line in status.splitlines():
        if line.startswith("CapEff:"):
            try:
                mask = int(line.split()[1], 16)
            except (IndexError, ValueError):
                return set()
            return {bit for bit in range(64) if mask & (1 << bit)}
    return set()


@lru_cache(maxsize=1)
def can_open_capture_socket() -> bool:
    """Whether a raw capture socket can be opened on the loopback.

    This is the real test: it asks the kernel, instead of guessing from the
    user identifier. It is what both `tcpdump` and scapy need.
    """
    if not hasattr(socket, "AF_PACKET"):
        # Not Linux: fall back on the user identifier.
        return is_root()
    try:
        sock = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.ntohs(0x0003))
    except (PermissionError, OSError):
        return False
    else:
        sock.close()
        return True


@lru_cache(maxsize=1)
def can_capture_packets() -> bool:
    """Whether this process may capture network traffic."""
    if is_root():
        return True
    caps = capabilities()
    if CAP_NET_RAW in caps or CAP_NET_ADMIN in caps:
        return True
    return can_open_capture_socket()


@lru_cache(maxsize=1)
def tcpdump_path() -> str | None:
    """The path of `tcpdump`, when it is installed."""
    return shutil.which("tcpdump")


@lru_cache(maxsize=1)
def tcpdump_usable() -> bool:
    """Whether `tcpdump` can actually capture on the loopback.

    The binary may be present and still unable to capture: the capture needs
    `CAP_NET_RAW`, root, or the file capabilities that the distribution sets
    on the binary. The probe runs the real command, with a packet count of
    one and a deadline of a second.
    """
    path = tcpdump_path()
    if path is None:
        return False
    try:
        completed = subprocess.run(
            [path, "-i", "lo", "-c", "1", "-w", os.devnull, "udp"],
            capture_output=True,
            timeout=3,
            check=False,
        )
    except (OSError, subprocess.SubprocessError):
        return False
    # `tcpdump -c 1` stops after one packet, or on the timeout. What matters
    # is that it started: a permission problem makes it exit at once with a
    # message on the standard error.
    if completed.returncode not in (0,):
        stderr = completed.stderr.decode("utf-8", "replace").lower()
        if "permission" in stderr or "not permitted" in stderr:
            return False
        # A timeout of the probe itself is not a permission problem.
        return "permission" not in stderr and "not permitted" not in stderr
    return True


@lru_cache(maxsize=1)
def scapy_available() -> bool:
    """Whether scapy is importable."""
    try:
        import scapy.all  # noqa: F401
    except Exception:
        return False
    return True


def capture_skip_reason() -> str | None:
    """Why the network capture tests cannot run, or `None` when they can."""
    if not can_capture_packets():
        return (
            "this process may not capture network traffic: run the tests as root, "
            "or grant CAP_NET_RAW (setcap cap_net_raw,cap_net_admin=eip $(which tcpdump))"
        )
    return None


def tcpdump_skip_reason() -> str | None:
    """Why the `tcpdump` tests cannot run, or `None` when they can."""
    if tcpdump_path() is None:
        return (
            "tcpdump is not installed: install it (apt-get install tcpdump) to run "
            "the capture tests"
        )
    reason = capture_skip_reason()
    if reason is not None:
        return reason
    if not tcpdump_usable():
        return (
            f"tcpdump ({tcpdump_path()}) cannot capture on the loopback: check the "
            "capabilities of the binary and of this process"
        )
    return None


def scapy_skip_reason() -> str | None:
    """Why the scapy capture tests cannot run, or `None` when they can."""
    if not scapy_available():
        return "scapy is not installed: pip install -r tests/requirements.txt"
    return capture_skip_reason()


@lru_cache(maxsize=1)
def go_path() -> str | None:
    """The path of the Go toolchain, when it is installed."""
    return shutil.which("go")


def describe() -> str:
    """A one line summary of the capabilities, for the test report."""
    return (
        f"root={is_root()} capture={can_capture_packets()} "
        f"tcpdump={'yes' if tcpdump_path() else 'no'} "
        f"scapy={'yes' if scapy_available() else 'no'} "
        f"go={'yes' if go_path() else 'no'}"
    )
