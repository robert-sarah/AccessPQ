# Changelog

All the notable changes of this project are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

The hardening pass that closes the adversarial test classes: the
post-quantum proof, the bit flip, the fuzzing, the resume at 50 %, and the
blind capture of an encrypted conversation.

A second pass follows an external audit. Four of its findings were
reproducible, and each one is closed below, with the test that keeps it
closed.

### Security

#### The anonymous overwrite is closed

A peer that was never authenticated could replace a file that somebody else
had deposited. Three things stop it now, and all three are the default:

* **The clients are authenticated.** `tls.mtls` is `true` out of the box,
  and the client certificate is now *mandatory* — the verifier used to be
  built with `allow_unauthenticated()`, which let an anonymous peer complete
  the handshake even with mutual TLS switched on. Turning it off is an
  explicit downgrade, and `config validate` reports it.
* **The files are isolated per client.** Every authenticated client has a
  directory of its own under `server.file_dir`, named after the common name
  of its certificate. The listing and the download are scoped the same way:
  a client neither sees nor overwrites the files of another one.
  `server.isolate_clients = true`.
* **An upload never overwrites.** `server.refuse_overwrite = true`. The two
  exceptions concern the very file the transfer itself created: the
  resumption of the same transfer, and the restart of an interrupted one.
  The refusal is immediate, it says why, and it is written in the audit
  trail (`transfer.refused`). The file is opened with `create_new`, so two
  uploads racing for the same name cannot both win.

#### The client is told when it is refused

TLS 1.3 lets a client consider the handshake complete as soon as it has sent
its own `Finished` — *before* the server has looked at the client
certificate. A client without a certificate was therefore told that the
connection had succeeded, while the server was closing it. The server now
opens the session with a `welcome` message, and the client waits for it: no
welcome, no connection. `accesspq connect` prints the identity the server
read in the certificate.

#### The truncated audit trail is detected

A trail of 27 records cut down to 3 was still announced as "valid": the
hash chain of the remaining records is perfectly intact, and a chain alone
cannot tell a complete trail from a truncated one. Every append now writes
a **signed anchor** next to the trail (`audit.log.anchor`) stating how many
records it holds and the digest of the last one. The verification compares
the two, and a shorter trail is refused with

```
the audit trail was TRUNCATED: it holds 3 record(s) but its anchor states 34.
31 record(s) were removed from the end of the trail.
```

The sequence numbers are checked too: they start at zero and never skip, so
records removed from the *front* of the trail are caught as well. A trail
with no anchor at all is refused by default — its length cannot be
established — and `--allow-unanchored` is there to check the chain alone.

### Fixed

#### The announced validity is the one written in the certificate

The tool announced authorities valid until the year 24461 for certificates
that expired in 2036, and could write a certificate whose `notAfter` was
1970 while printing another date. Three causes, all closed:

* the reported validity is now **read back from the DER file** that was just
  written, and never computed on the side;
* a date that cannot be represented in a certificate is an error instead of
  a silent fallback to the Unix epoch;
* a certificate never outlives its authority — the validity is shortened,
  and the command says so. `--days` is bounded (1 to 36 525), and
  `--days 8200000` is refused.

`accesspq inspect pki` and `accesspq pki list` now print the validity read
from the certificates, and flag an expired one.

#### A CA certificate is recognised as one

The check that refuses a CA certificate configured as the server certificate
never fired: the DER parser skipped two bytes for the `critical` flag of
`basicConstraints`, which is three bytes long, so it answered `false` for
every real authority certificate. The parser now walks complete
tag-length-value elements.

#### `accesspq transfer download --output`

The destination was ambiguous, and the one reproducible functional failure
of the audit. The rule is now stated in `--help`, and it is the only one:

* `--output PATH` is the file to write — a path that does not exist is never
  turned into a directory;
* `--output-dir DIR` is a directory, created when it is missing;
* an existing directory given to `--output` still receives the file, as
  before, but it is now documented;
* neither option writes `./<name>`;
* `--overwrite` is required to replace a local file.

### Added

#### The certificate usage

`accesspq pki issue --usage server|client|both` (default `both`). A
certificate issued before this change carried `serverAuth` only, and was
refused by a server that authenticates its clients. `tls.client_cert` and
`tls.client_key` configure the certificate this node presents when *it*
connects.

#### The test suites

* The directory tests no longer share a scratch directory: they named it
  after the clock, and `cargo test`, which runs them in parallel, made two
  of them use the same one. Every fixture now has a unique directory.
* The non-interactive mode is tested for what it does, and not for how the
  suite was launched: the decision is a pure function of its inputs, and the
  Python test drives a real pseudo terminal, so it proves something whatever
  `pytest` is attached to.
* The network capture tests detect what the machine can do — `tcpdump`, the
  right to capture, scapy — and are skipped with the reason instead of
  failing. The header of the report says what was detected.
* The control plane is built by the test suite itself when it is missing and
  Go is available.
* A new suite covers the paths given on the command line
  (`tests/test_cli_paths.py`), which is where the remaining incoherence was.

#### The example scripts

They looked for the binary in `/opt/at/release/accesspq`, which exists on no
machine but the one they were written on. `scripts/lib.sh` finds it — `BIN`,
`CARGO_TARGET_DIR`, the build tree, or the `PATH` — and builds it when it is
missing. The working directory is created inside the source tree. Both
scripts now run, unmodified, from a fresh checkout.

### Added

#### The transport

* The anti-replay window of the sequence numbers, in both directions: the
  receiver refuses a frame whose number was already seen, and a frame that
  is too far ahead. The server allocates real sequence numbers, one per
  frame, instead of repeating the same one.

#### The audit trail

* The record of the connection carries the key exchange group that the
  provider offered. The provider offers the hybrid group only, so the group
  that was negotiated is that one — the record is the proof that the
  connection used it, and not a copy of the setting.

#### The file transfer

* The record of a transfer that starts over: `transfer.restarted`. The state
  of the resume is reused only when it describes the very file of the
  offer — a state that describes another file would write the chunks at the
  wrong offsets, and corrupt the file.

#### The tests

* Seven fuzzing targets: the frames, the control messages, the sanitiser
  of the file names, the state of the resume, the chunks, the contact book
  and the identity store. They run in the continuous integration.
* The reference implementation of the framing in Python, with the AEAD of
  the session: the tests check the wire format of the implementation
  against the specification, independently of the Rust code.
* The Python tests of the adversarial classes: the single bit flip, the
  header that is moved, the replayed frame, the audit of the key exchange
  group, and the state of the resume that is stale.

### Fixed

* The detection of the hardware acceleration of the AEAD did not compile on
  the processors that are not x86: the branch of AArch64 called a macro of
  the x86. The extension of the cryptography is mandatory on AArch64, and it
  is now used directly.
* The application layer AEAD was derived but never used: the payload of
  the frames was sent in the clear, behind the encryption of the transport.
  It is now encrypted with the AEAD of the session, and the header is the
  associated data.
* The identifier of a transfer was random: an interrupted transfer could
  never resume. It is now derived from the name, the size and the hash of
  the file, and the receiver answers with the list of the chunks that are
  missing.
* A state of the resume that was truncated made the node panic: the
  truncation is now refused, and the regression test uses the exact bytes
  of the crash that the fuzzer found.
* The chunks of a transfer that was already completed made the client fail
  with "the server closed the connection".
* The audit trail missed the connections that were closed immediately, and
  it held an empty line between the records.
* `msg history` printed nothing: the client waited for a control answer,
  where the server answers with a `ServerMessage::History` frame, and the
  entries were then discarded. The client now waits for the right answer,
  prints the entries in the order of the events, and fails loudly when the
  server does not answer instead of printing an empty history.
* `control metrics` asked the JSON API of the control plane, which does not
  serve the metrics: the answer was a 404. The command now queries the
  Prometheus endpoint (`control.metrics_addr`), where the metrics live, and
  reports that the endpoint is disabled when `control.metrics` is off.
* The chat answered a new session with a hard coded greeting, `hello <peer>,
  this is <me>`: a message the user never wrote, counted as sent. The
  answer of the handshake now carries no message, as the specification
  already said, and the conversation starts silently. The empty payloads
  are the protocol answers, and are neither printed nor counted.
* `audit rotate` replaced the signing key and the whole trail became
  unverifiable: the verification used the key of the day alone. The key
  that is retired is now archived in a keyring (`audit.keys`) next to the
  signing key, the records carry the fingerprint of their key
  (`key_id`, signed with the record), and the verification walks the
  whole trail with the key of the day and the retired keys. The records
  of the old format, without `key_id`, verify as they always did.
* `sbom provenance` wrote a silently unsigned manifest when `--key` was
  missing: the verification then failed with a bare `INVALID`. The key is
  now required, and `sbom verify` distinguishes an unsigned manifest from
  an invalid signature.
* `transfer download --output` was a directory whatever the path: a file
  name silently became a directory. The destination is now the file to
  write, or the directory that receives it when it is an existing
  directory (or ends with a separator).
* `identity add --input` refused the public document written beside the
  identity in the store (`missing field version`): only the exported form
  was accepted. Both sharing formats are now accepted, and the identifier
  and the fingerprint of the document are checked against the keys.
* `pki init` created a P-256 authority by default, and the signed
  directory of an organisation requires Ed25519: the first step of the
  organisation flow failed on a fresh install. Ed25519 is now the
  default, and the error message names the command that creates a
  suitable authority.
* `pki init` and `pki issue` recorded the whole DER of the certificate in
  the `serial` field, and the authority record held a validity of
  "24443-01-01" — a day count printed as a year. The serial is now a real
  128 bit serial number, shared with the certificate, and the validity
  window of the record is the one of the certificate.
* The audit trail recorded `transfer.completed` once per parallel chunk
  stream: eight identical records for one transfer. The completion is now
  recorded once, when the file is verified, and the record carries the
  number of chunks of the file.
* The diagram of the frame header of `docs/spec.md` drew a 8 byte
  sequence number, where the implementation uses a 4 byte one. The
  diagram is now an exact offset table, and the module documentation of
  the framing shows the nonce and the ciphertext.

## [2.0.0] — 2026-01-15

The first complete release. The project is no longer a prototype: every
layer is implemented, tested and documented.

### Added

#### Transport

* QUIC v1 server and client, with the segmentation offload, the path MTU
  discovery and the datagrams (RFC 9221).
* TLS 1.3 only, with the `X25519MLKEM768` hybrid key exchange. When the
  post-quantum requirement is enabled, the provider offers that group only,
  so a completed handshake proves that the hybrid exchange was used.
* A TCP+TLS fallback, with the same framing and the same application layer
  AEAD, for the networks that block the UDP.
* The session keys are derived from the TLS exporter of the client, which is
  sent in the preamble of the control stream, because the exporter of rustls
  is not symmetric between the two roles.

#### APQ-MP, the messaging protocol

* The framing: a 37 byte header, a 12 byte nonce, the encrypted payload and
  a 16 byte authentication tag. The payload is encrypted with the AEAD of
  the session, with the header as the associated data: the relay never
  sees it in the clear, and a frame whose header was modified is refused.
* The control messages, encoded with CBOR: `subscribe`, `unsubscribe`,
  `publish`, `history`, `ack_stats`, `chat`, `chat_secure`, `presence`,
  `file_list`, `file_offer`, `file_accept`, `file_request`, `file_end`,
  `chunk_start`, `error`.
* The selective acknowledgements, with a little endian bitmap, and the
  retransmission requests.
* The credit based flow control, and the rate limiter.
* The compression of the payloads with zstd.
* The deduplication of the frames, with their UUIDv7 identifier.

#### APQ-FT, the file transfer

* The parallel chunk streams, with zstd compression and the BLAKE3 integrity.
* The resumable transfers: the identifier of a transfer is derived from the
  file, the receiver answers with the chunks that are missing, and the state
  of the resume is written every 8 chunks. An interrupted transfer
  therefore resumes at the exact chunk.
* The compact binary encoding of the chunks, that avoids the doubling of the
  payload that the CBOR encoding of a byte string would cause.
* The sanitisation of the file names, and the check of the resolved path.

#### The end-to-end encryption

* The Double Ratchet, with an X25519 DH step and an ML-KEM-768 step at
  every ratchet step.
* The hybrid handshake, bound to the transcript of the exchange.
* The safety numbers, and the QR payloads, for the out-of-band verification
  of the identities.
* The serialisable state of the session, so that a conversation survives a
  restart.

#### The local PKI

* The creation of the authority, the issuance of the certificates, the
  revocation, the certificate revocation list, and the export in PEM and in
  DER.
* The mutual TLS and the certificate pinning.

#### The identities

* The Ed25519, X25519 and ML-KEM-768 identities, stored with the permissions
  `0600`.
* The encrypted export, with Argon2id and AES-256-GCM.
* The contact book, and the verification of the contacts.
* The resolution of a peer by its identifier, its fingerprint, its display
  name or its local nickname. An ambiguous query is refused, and the
  candidates are listed.
* The nickname of a contact is unique in the book, and the creation of an
  identity never replaces an existing one silently.
* The refusal of a conversation with a peer that was not verified, and the
  binding of the handshake of the session to the identity of the contact
  book, so that a relay that substitutes the key of the peer is rejected.

#### The first launch

* The detection of the first launch, and the offer to create an identity
  when the terminal is interactive. A pipe, a script or a continuous
  integration never triggers a prompt.
* The anonymous mode: the commands that do not need an identity work
  without one, and the state directory is created with the mode `0700`.
* The commands that need an identity fail with a clear message and the
  exit code `2`.
* The validation of the name of an identity, `[a-z0-9_-]{1,32}`, and the
  refusal of the silent replacement of an existing identity.
* The encrypted identity, with Argon2id and the AEAD of the project, asked
  again at every use.
* The contact book is a TOML document, that the user may read and edit: it
  holds the public part of the identities, the aliases, and the state of
  the verification.
* The alert when the key of a known contact changes, with the exit code
  `3`, like `known_hosts`.

#### The directories

* The directory of an organisation: the certificate authority binds a name
  to an identity, and signs the resulting document. The members verify the
  signature with the certificate of the authority before they trust the
  names.
* The optional federated directory of the control plane: it resolves a name
  into a public identity, refuses the takeover of a name, and is disabled by
  default because it is a point of trust.

#### The end-to-end encrypted conversations

* The hybrid handshake: an ephemeral X25519 Diffie-Hellman, an ML-KEM-768
  encapsulation, and the transcript that binds the two identities.
* The signature of the handshake, that rejects a relay that substitutes its
  own material.
* The double ratchet, with the post-quantum step at every message, and the
  skipped message keys.
* The `chat` command, which establishes the session with a contact and
  exchanges the messages: the relay only forwards an opaque payload.

#### The audit trail

* A hash chained and Ed25519 signed log, with a retention policy.
* The verification of the chain, that detects any modification, deletion or
  reordering.

#### The hardening

* The state of the control plane is persisted on the disk: it is written
  atomically, with the mode `0600`, and a corrupted state is never
  discarded silently.
* The endpoints of the control plane are protected by a token, in the JSON
  API and in the gRPC service, with a constant time comparison.
* The token can be held in a file with the mode `0600`, which is preferred
  over the environment variable in a shared environment.
* The body of a refused request is drained, with a bounded budget: a client
  that sends a huge body cannot turn the refusal into a denial of service.
* The payload of the frames of APQ-MP is encrypted with the AEAD of the
  session, with the header as the associated data. The relay, and any
  middlebox that terminates the TLS, never sees it in the clear.
* The comparisons of the digests are constant time.

#### The supply chain

* The SPDX 2.3 bill of materials, generated from the exact `Cargo.lock` that
  was compiled into the binary.
* The signed provenance manifests, with the SHA-256 digest of every
  artefact.

#### The compliance reports

* The GDPR, ISO/IEC 27001:2022, NIST CSF 2.0 and ANSSI reports, in text and
  in PDF, with the PDF writer implemented in the crate.

#### The control plane

* A Go service with a JSON API, a Prometheus endpoint and a gRPC service.
* The gRPC descriptor and the protobuf encoding are written by hand, so that
  the build does not need `protoc`.
* The nodes report themselves every ten seconds.
* The state is persisted on the disk: it is written atomically, with the
  mode `0600`, in a directory with the mode `0700`. A restart never loses
  the history of the platform, and a corrupted state is never discarded
  silently.
* The endpoints are protected by a token: every endpoint of the JSON API
  and of the gRPC service requires it, and the comparison is constant time.
  The nodes send it in `ACCESSPQ_CONTROL_TOKEN`, or in the configuration.
* The body of a conversation is never stored in the history of the relay:
  it keeps the topic, the publisher and the time.

#### The command line interface

* The seventeen commands: `serve`, `connect`, `transfer`, `bench`,
  `inspect`, `keygen`, `control`, `test`, `msg`, `chat`, `pki`, `identity`,
  `config`, `audit`, `sbom`, `compliance` and `version`.
* The `--allow-unverified` flag of `chat`, that bypasses the refusal of a
  peer that was not verified.
* The `--json` output, for every command.

#### The tests

* 177 unit tests, 11 integration tests and 8 property tests in Rust.
* 77 tests in Python: the end-to-end scenarios, the security properties,
  the identity model, the fuzzing campaigns of 10 000 iterations, and the
  performance measurements.
* The unit tests of the control plane, and the interoperability tests of the
  hand written protobuf codec.
* Three fuzzing campaigns, with `cargo fuzz`: the frames, the control
  messages and the sanitiser of the file names must never panic.

### Changed

* The configuration gained a `[transfer]` section, with the `compress`
  setting.
* The chunk encoding changed from CBOR to the compact binary format.

### Fixed

* The broadcast of a message encoded the frame with the keys of the
  publisher, and not with the keys of the receiver: every connection now
  authenticates the frames it receives with its own session keys.
* The server opened its own bidirectional stream instead of accepting the
  one of the client: the two peers wrote on two different streams, and no
  control message was ever exchanged.
* The server answered the end of a transfer before the last chunks arrived:
  it now waits for the transfer to be complete before it computes the global
  hash.
* The client stopped reading the chunks of a download as soon as it received
  the completion notice: it now waits for the announced number of bytes.
* The parser of the certificates read the `tbsCertificate` outside of the
  outer `SEQUENCE`, and skipped the first element of the validity: the
  validation of a valid certificate failed.
* The validator could panic on a malformed certificate: the parser now
  checks that every element fits in the buffer.

### Security

* The post-quantum requirement can no longer be disabled silently: a
  configuration with `tls.require_pq = false` is now refused.
* The `client.insecure` setting is reported as an error by the validator.

### Known deviations

* The `double-ratchet-2` crate is not used. Its only non-yanked release
  (0.3.6) pins `aes-gcm-siv ^0.10.3`, which pins `zeroize >=1, <1.4`, while
  the mandated `ed25519-dalek` and `ml-kem` require `zeroize ^1.5` and
  `^1.8`. The crate cannot be built together with the rest of the stack,
  and it has no ML-KEM support, which makes the mandated post-quantum
  ratchet impossible. The ratchet is implemented in `src/chat/ratchet.rs`,
  on the same audited primitives, and is checked against the official Signal
  test vectors. The details are in [docs/spec.md §11](docs/spec.md#11-the-dependency-policy).

## [0.1.0] — 2025-06-02

The first prototype: the QUIC transport, the TLS 1.3 handshake with the
hybrid key exchange, and a first version of the framing.
