"""Helpers for the AccessPQ test suites.

The package gives the tests a small, explicit API to drive the `accesspq`
binary: it locates the executable, generates a certificate authority, starts a
server, and speaks the APQ-MP framing on its own, so that the tests can check
the wire format independently of the implementation.
"""

__all__ = ["binary", "control", "prereq", "protocol"]
