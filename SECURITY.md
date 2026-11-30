# Security policy

## Supported versions

| Version | Supported |
|---|---|
| 2.0.x | yes |
| < 2.0 | no |

## Reporting a vulnerability

Report a vulnerability privately, by opening a
[GitHub security advisory](https://github.com/accesspq/accesspq/security/advisories/new).

Please include:

* the version of AccessPQ (`accesspq version --details`);
* the configuration that is used, with the secrets removed;
* the steps to reproduce the issue;
* the impact you observed.

The report is acknowledged within 72 hours, and the fix is published within
90 days, or sooner when the issue is critical.

Please do not open a public issue for a vulnerability before it is fixed.

## The security model

### What is protected

* **The content of the communications** — end to end, with the Double
  Ratchet, and with a post-quantum step at every ratchet step.
* **The content of the transfers** — with the AEAD of the session, and with
  the BLAKE3 digest of every chunk and of every file.
* **The metadata of the exchanges** — the traffic analysis is out of scope,
  see below.
* **The audit trail** — hash chained and signed, so that a deletion or a
  modification is detected.
* **The local secrets** — the private keys are stored with the permissions
  `0600`, inside directories with the permissions `0700`.
* **The payloads of the protocol** — the frames of APQ-MP are encrypted with
  the AEAD of the session, with the header as the associated data: a relay,
  or a middlebox that terminates the TLS, only ever sees ciphertext.

### The cryptographic choices

| Purpose | Algorithm | Source |
|---|---|---|
| Key exchange | X25519 + ML-KEM-768 | rustls, `aws-lc-rs` |
| Transport | TLS 1.3 | rustls |
| Application AEAD | AES-256-GCM or ChaCha20-Poly1305 | `aes-gcm`, `chacha20poly1305` |
| Integrity | BLAKE3, SHA-256 | `blake3`, `sha2` |
| Key derivation | HKDF-SHA-256 | `hkdf` |
| Signatures | Ed25519 | `ed25519-dalek` |
| Passwords | Argon2id | `argon2` |
| Compression | zstd | `zstd` |

AccessPQ never implements a cryptographic primitive itself. The compression
and the encoding are the only non-cryptographic dependencies.

### The invariants

The following invariants are enforced by the code and checked by the test
suites:

1. **TLS 1.3 only.** The provider refuses TLS 1.2 and below.
2. **The hybrid group only.** When `tls.require_pq` is set, the provider
   offers `X25519MLKEM768` and nothing else. The setting cannot be turned
   off without the configuration being refused.
3. **No `--insecure` in production.** `client.insecure = true` is reported
   as an error by the validator, and the client never skips the certificate
   validation on its own.
4. **No secret in the logs.** The logging layer redacts the sensitive
   values by default (`logging.redact`).
5. **No world readable private key.** The files are written atomically, with
   the permissions `0600`.
6. **No path traversal.** Every file name that comes from the network is
   sanitised, and the resolved path is checked.
7. **The audit trail is tamper evident.** The chain and the signatures are
   verified by `accesspq audit verify`.
8. **The dependencies are pinned.** Every version is exact, and the
   continuous integration runs `cargo audit` and `cargo deny`.

### What is *not* protected

* **The traffic analysis.** An observer that can see the packets learns the
  addresses, the timings and the sizes. The protocol does not try to hide
  them.
* **The availability.** A deployment can be flooded; the rate limiter and
  the limit on the concurrent connections reduce the impact, but they do not
  prevent it.
* **A compromised endpoint.** A machine that is under the control of an
  attacker exposes its identities and its conversations.
* **The relay.** A relay that is under the control of an attacker can drop
  the messages, replay them, or refuse to forward them. The end-to-end
  encryption detects the modifications, not the drops.
* **The denial of service on the certificate authority.** The authority is
  local, and a compromised authority can issue the certificates of the
  attacker. The audit trail records every issuance.

### The threats that are addressed

| Threat | Mitigation |
|---|---|
| A passive observer | TLS 1.3 with the hybrid key exchange, application AEAD |
| An active man in the middle | The certificate validation, the pinning, the safety numbers |
| A quantum adversary on the recorded traffic | The hybrid key exchange, the ML-KEM-768 step of the ratchet |
| A malicious server | The client certificate validation, the pinning, the end-to-end encryption |
| A malicious relay | The end-to-end encryption, the integrity of the audit trail |
| A replay | The counters of the ratchet, the anti-replay window of the sequence numbers in both directions, the message identifiers |
| A tampered file | The digest of every chunk, the digest of every file |
| A tampered audit trail | The hash chain and the Ed25519 signatures |
| A path traversal | The sanitiser of the file names |
| A leaked private key | The permissions `0600`, the encrypted export, the rotation |

## The deployment recommendations

* **Always** set `tls.require_pq = true` (the default).
* **Always** use mutual TLS on the deployments that are exposed.
* **Pin** the certificate of the peers whose identity matters.
* **Verify** the identities of the contacts, out of band, with the safety
  number.
* **Rotate** the certificates every six months, and the audit signing key
  every 90 days.
* **Restrict** the audit trail to the administrators, and copy it to an
  append-only storage.
* **Monitor** the metrics of the control plane: a sudden drop of the
  traffic, or a burst of the failed handshakes, is worth an investigation.
* **Protect the control plane with a token** (`--api-token`), and give it
  to the nodes through `ACCESSPQ_CONTROL_TOKEN`. Without a token, every
  endpoint is open to whoever reaches the port.
* **Keep the state of the control plane** on a durable disk: it is written
  atomically with the mode `0600`, and a corrupted file stops the control
  plane instead of being discarded silently.

## The dependencies

The dependency tree is pinned exactly, and the continuous integration checks
it:

* `cargo audit` — the advisories of the RustSec database;
* `cargo deny` — the licences, the bans, the duplicated versions and the
  sources;
* `cargo vet` — the suspicious patterns of the build scripts.

The bill of materials (`accesspq sbom generate`) describes the exact
dependency tree of the binary, and the provenance manifests
(`accesspq sbom provenance`) bind the artefacts to their digest.

## The known deviations

The `double-ratchet-2` crate is not used. The reason is documented in
[spec.md §11](docs/spec.md#11-the-dependency-policy) and in the
[changelog](CHANGELOG.md). The ratchet is implemented in the crate itself, on
the same audited primitives, and is checked against the official Signal test
vectors.
