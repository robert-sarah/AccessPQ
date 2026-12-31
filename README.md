# AccessPQ

**Post-quantum secure messaging and file transfer, from the command line.**

AccessPQ is a complete communication suite that runs on a single binary. It
speaks QUIC (RFC 9000) secured by TLS 1.3 (RFC 8446) with the
`X25519MLKEM768` hybrid key exchange, and implements two protocols on top of
it:

* **APQ-MP** — reliable application messaging with selective acknowledgements,
  deduplication, flow control and optional end-to-end encryption;
* **APQ-FT** — resumable, integrity-checked file transfer.

Everything runs locally: the certificate authority, the identities, the
signed audit trail, the software bill of materials and the compliance
reports are produced by the same binary, with no external service.

---

## Table of contents

- [Features](#features)
- [Installation](#installation)
- [Running the program](#running-the-program)
- [Quick start](#quick-start)
- [The commands](#the-commands)
- [Configuration](#configuration)
- [The first launch](#the-first-launch)
- [The names, and the collisions](#the-names-and-the-collisions)
- [The control plane](#the-control-plane)
- [Security model](#security-model)
- [Testing](#testing)
- [Repository layout](#repository-layout)
- [Documentation](#documentation)
- [Licence](#licence)

---

## Features

| Area | What AccessPQ does |
|---|---|
| Transport | QUIC v1 over UDP, TLS 1.3 only, `X25519MLKEM768` hybrid key exchange, TCP+TLS fallback |
| Authentication | Mutual TLS **on by default**: every client presents a certificate, and is refused — and told so — when it does not |
| Messaging | APQ-MP: framed protocol, selective ACKs, credit based flow control, rate limiting, deduplication |
| Transfer | APQ-FT: parallel chunk streams, zstd compression, BLAKE3 integrity, resumable transfers |
| File storage | One directory per client certificate, and no upload ever overwrites a stored file |
| Encryption | Application layer AEAD (AES-256-GCM or ChaCha20-Poly1305), Double Ratchet with an ML-KEM-768 step, safety numbers |
| PKI | Local X.509 authority: issuance, revocation, CRL, PEM/DER export, bounded validity |
| Identities | Ed25519 + X25519 + ML-KEM-768 identities, encrypted export, out-of-band verification |
| First launch | An identity is offered on an interactive terminal, and never imposed on a script |
| Directories | Local nicknames, the signed directory of an organisation (CA), and an optional federated directory (opt-in) |
| Audit | Hash chained, Ed25519 signed audit trail, with a signed anchor that makes a truncation visible |
| Compliance | GDPR, ISO/IEC 27001, NIST CSF and ANSSI reports, in text and in PDF |
| Supply chain | SPDX 2.3 bill of materials, signed provenance manifests |
| Observability | Prometheus metrics, JSON API and gRPC control plane (Go) |

---

## Installation

### The ready-made binaries

The distribution ships a self-contained executable for every platform, and
the control plane. **Nothing is downloaded at run time**: the cryptography,
the certificate authority, the compression and the transport are compiled
into the executable.

| Platform | Archive |
|---|---|
| Linux x86-64 | `accesspq-2.0.0-linux-x86_64.tar.gz` (glibc) and `accesspq-2.0.0-linux-x86_64-musl.tar.gz` (statically linked) |
| macOS Intel | `accesspq-2.0.0-macos-x86_64.tar.gz` |
| macOS Apple silicon | `accesspq-2.0.0-macos-arm64.tar.gz` |
| Windows x86-64 | `accesspq-2.0.0-windows-x86_64.zip` |
| The sources | `accesspq-2.0.0-source.tar.gz` |

```bash
tar -xzf accesspq-2.0.0-linux-x86_64-musl.tar.gz
cd accesspq-2.0.0-linux-x86_64-musl
./bin/accesspq version
```

On **Windows**, the archive is a zip, and the executable carries the
`.exe` extension:

```powershell
Expand-Archive accesspq-2.0.0-windows-x86_64.zip
cd accesspq-2.0.0-windows-x86_64
.\bin\accesspq.exe version
```

The `SHA256SUMS` file holds the digest of every archive, and every archive
holds the bill of materials of the binaries. The details — the quarantine of
macOS, the state of the node, the control plane — are in
[docs/distribution.md](docs/distribution.md).

### From the sources

```bash
git clone https://github.com/robert-sarah/accesspq
cd accesspq
cargo build --release
./target/release/accesspq version
```

The build needs a Rust toolchain (1.89 or later, edition 2024) and a C
compiler for the cryptographic backends.

On Windows, the same three commands build `target\release\accesspq.exe`:

```powershell
git clone https://github.com/robert-sarah/accesspq
cd accesspq
cargo build --release
.\target\release\accesspq.exe version
```

The Windows build needs, in addition, the *Visual Studio Build Tools* (the
MSVC linker) and NASM for the assembly of the cryptographic backend. The
gnu toolchain works too, and it is the one the released archive is built
with.

`scripts/build-release.sh` builds the node for every platform from a Linux
machine, and `.github/workflows/release.yml` builds the archives on native
runners — the way to publish a release.

### The control plane

```bash
cd control
go build -o bin/accesspq-control ./cmd/accesspq-control
```

---

## Running the program

AccessPQ is a single executable. There is no service to install, no registry
key to write and no runtime to deploy: the program is started from a
terminal, and its state lives in `~/.accesspq` — `%USERPROFILE%\.accesspq`
on Windows.

The only thing that changes from one platform to the next is **how a program
in the current directory is named and started**. The current directory is
never on the `PATH`, so the bare name `accesspq` is not enough: the shell has
to be told *where* the program is.

| Platform | The executable | How to run it |
|---|---|---|
| Linux | `accesspq` | `./accesspq version` |
| macOS | `accesspq` | `./accesspq version` |
| Windows, PowerShell | `accesspq.exe` | `.\accesspq.exe version` |
| Windows, `cmd.exe` | `accesspq.exe` | `accesspq.exe version` |

`./` and `.\` mean *in this directory*. They are required on Linux and macOS,
and on PowerShell; `cmd.exe` searches the current directory first, so the
prefix can be dropped there — but writing it always works, and it is what
the examples below do.

### Linux and macOS

```bash
tar -xzf accesspq-2.0.0-linux-x86_64-musl.tar.gz
cd accesspq-2.0.0-linux-x86_64-musl

./bin/accesspq version          # the ./ is not optional
./bin/accesspq --help
```

To drop the prefix, put the directory on the `PATH`:

```bash
export PATH="$PWD/bin:$PATH"      # for this shell
accesspq version

# or, for good:
sudo install -m 0755 bin/accesspq /usr/local/bin/accesspq
accesspq version
```

### Windows, PowerShell

PowerShell never runs a program from the current directory without an
explicit path — this is a deliberate security rule, not a bug. The prefix is
`.\`, and the extension `.exe` is part of the name:

```powershell
Expand-Archive accesspq-2.0.0-windows-x86_64.zip
cd accesspq-2.0.0-windows-x86_64

.\bin\accesspq.exe version     # the .\ is not optional
.\bin\accesspq.exe --help
```

Note that in PowerShell, `./bin/accesspq.exe` **also works**: PowerShell
accepts both separators. `cmd.exe` does not — use `\` there.

To drop the prefix, add the directory to the `PATH`, for this shell or for
good:

```powershell
$env:Path += ";$PWD\bin"                 # for this shell
.\bin\accesspq.exe version

[Environment]::SetEnvironmentVariable(      # for good, for this user
    "Path",
    [Environment]::GetEnvironmentVariable("Path", "User") + ";$PWD\bin",
    "User")
```

### Windows, `cmd.exe`

```bat
powershell -Command "Expand-Archive accesspq-2.0.0-windows-x86_64.zip ."
cd accesspq-2.0.0-windows-x86_64

.\bin\accesspq.exe version
set PATH=%PATH%;%CD%\bin
accesspq.exe version
```

### The paths, in the configuration file

The configuration accepts both separators on every platform, but a
backslash is an escape character inside a TOML string. Forward slashes work
everywhere and save the trouble:

```toml
# Windows — both forms are accepted
cert = "C:/Users/alice/.accesspq/pki/certs/server.crt"
cert = "C:\\Users\\alice\\.accesspq\\pki\\certs\\server.crt"

# A relative path is resolved from the directory the command runs in.
file_dir = "./incoming"
```

`~` is expanded to the home directory on every platform — `C:\Users\alice`
on Windows.

### Where the state lives

| Platform | The state directory |
|---|---|
| Linux, macOS | `~/.accesspq` |
| Windows | `%USERPROFILE%\.accesspq` |

It holds the identities, the certificate authority, the audit trail and the
resume state of the interrupted transfers. It is created at the first run,
with owner-only permissions.

### Running the server on Windows

```powershell
.\accesspq.exe --config .\accesspq.toml serve --listen 0.0.0.0:4433
```

Windows Defender Firewall asks for permission the first time a program
listens on a port: accept it for the private networks, or open the port
yourself. The transport is QUIC, so it is **UDP** port 4433 that has to be
allowed, and not TCP.

---

## Quick start

**Mutual TLS is enabled by default**: the server authenticates its clients,
so a deployment needs a client certificate as much as a server one. The four
steps below issue both, and they are the same on every platform — on
Windows, replace `accesspq` with `.\accesspq.exe`.

### 1. Create a certificate authority, a server certificate and a client certificate

```bash
accesspq pki init "My Organisation CA"
accesspq pki issue server.example.com --days 365 --san server.example.com
accesspq pki issue laptop --days 365 --usage client
```

`--usage client` gives the certificate the `clientAuth` extended key usage,
which is what a server asks of its clients. The default, `--usage both`,
suits a machine that serves and connects.

### 2. Write a configuration

```toml
# accesspq.toml
[server]
listen = "0.0.0.0:4433"
file_dir = "./incoming"
# One directory per client certificate, and no upload ever replaces a
# stored file. Both are the default; they are written here to be seen.
isolate_clients = true
refuse_overwrite = true

[tls]
cert = "~/.accesspq/pki/certs/server.example.com.crt"
key  = "~/.accesspq/pki/certs/server.example.com.key"
ca   = "~/.accesspq/pki/ca.crt"
# The server requires a certificate from every client.
mtls = true
require_pq = true
# The certificate this machine presents when *it* connects to a server.
client_cert = "~/.accesspq/pki/certs/laptop.crt"
client_key  = "~/.accesspq/pki/certs/laptop.key"

[client]
ca  = "~/.accesspq/pki/ca.crt"
sni = "server.example.com"
```

### 3. Start the server and talk to it

```bash
accesspq serve                       # in one terminal
accesspq connect --server 127.0.0.1:4433
accesspq msg publish --server 127.0.0.1:4433 --topic alerts --body "hello"
accesspq transfer upload --server 127.0.0.1:4433 --file report.pdf
accesspq transfer download --server 127.0.0.1:4433 --file report.pdf --output-dir ./downloads
```

The connection is authenticated on both sides, and `connect` says so:

```console
$ accesspq connect --server 127.0.0.1:4433
server          : 127.0.0.1:4433
alpn            : accesspq
key exchange    : X25519MLKEM768
session         : accepted by the server
client identity : laptop (authenticated by certificate)
```

A client with no certificate, or with one the authority did not sign, is
refused — and **it is told so**:

```console
$ accesspq connect --server 127.0.0.1:4433
accesspq: security violation: the server closed the connection before
accepting the session: check that it accepts your certificate
(mutual TLS is on by default)
```

The files that were sent are stored under the name of the client that sent
them, and sending a file under a name that is taken is refused:

```
incoming/
└── laptop/
    └── report.txt
```

### 4. Check the deployment

```bash
accesspq test                        # the built-in diagnostics
accesspq config validate             # the configuration audit
accesspq audit verify                # the audit trail and its anchor
accesspq compliance report --framework rgpd --format pdf --output report.pdf
```

---

## The commands

| Command | What it does |
|---|---|
| `serve` | Runs the QUIC server |
| `connect` | Connects to a server and reports the negotiated parameters |
| `transfer` | Sends or receives a file (`upload`, `download`, `list`) |
| `bench` | Measures the throughput against a server |
| `inspect` | Inspects a certificate, a frame, the authority or the configuration |
| `keygen` | Generates a hybrid, X25519, Ed25519 or audit key |
| `control` | Talks to the control plane (`status`, `clients`, `sessions`, `metrics`, `health`) |
| `test` | Runs the built-in diagnostics |
| `msg` | Publishes or subscribes to a topic (`publish`, `subscribe`, `history`, `stats`) |
| `chat` | Starts an end-to-end encrypted conversation |
| `pki` | Manages the certificate authority (`init`, `issue`, `revoke`, `list`, `crl`, `export`) |
| `identity` | Manages the identities (`create`, `list`, `show`, `export`, `import`, `delete`, `add`, `contacts`, `verify`, `trust`, `trusted`, `directory`) |
| `config` | Shows, validates or writes the configuration |
| `audit` | Verifies, shows or rotates the audit trail |
| `sbom` | Generates the bill of materials and the provenance manifests |
| `compliance` | Generates the compliance reports |
| `version` | Shows the version and the build information |

Every command accepts `--json`, so the output can be consumed by a script:

```bash
accesspq --json compliance report --framework nist | jq .controls
```

---

## The first launch

AccessPQ never creates an identity without your consent, and it never
blocks a script:

```console
$ accesspq
[AccessPQ] First launch detected.
[AccessPQ] Create an identity now? [Y/n]
Name: alice
[OK] Identity created:
     Identifier   : alice@f3a9b2c1d4e5f6a7
```

In a pipe, in a script or in a continuous integration, the first launch is
**silent** and the tool works in anonymous mode. The commands that need an
identity — `chat`, `identity verify`, `pki bind` — fail with a clear
message and the exit code `2`, never silently.

The details are in [docs/first-run.md](docs/first-run.md).

---

## The names, and the collisions

AccessPQ has **no central authority that attributes the names**: the name of
an identity is chosen by its owner, and no server validates that it is free.
Two people may therefore carry the same display name — the **fingerprint**
is what tells them apart, and the full identifier `name@fingerprint`
designates one identity without ambiguity.

A peer is designated by its identifier, its fingerprint, its display name, or
its local nickname. A query that designates several contacts is refused, and
the candidates are listed: a conversation is never established with the
wrong peer because of an ambiguous name.

```console
$ accesspq identity create alice
$ accesspq identity export bob --output bob.json
$ accesspq identity add --identity alice --input bob.json --nickname "Bob (work)"
$ accesspq identity contacts --identity alice
$ accesspq identity verify --identity alice --peer "Bob (work)"
```

**The verification is not optional.** A conversation with a contact that was
not verified is refused; `--allow-unverified` bypasses the refusal
explicitly.

An organisation that needs unique names inside its own perimeter uses its
own certificate authority as a **directory**:

```console
$ accesspq pki init --key-type ed25519 --root ./pki
$ accesspq pki bind --identity alice --name alice --root ./pki
$ accesspq pki directory --organization "Example Hospital" --output directory.json --root ./pki
$ accesspq identity trust --input directory.json --ca ./pki/ca.crt
```

The directory is signed by the authority, and the members verify the
signature before they trust the names. It proves that a name designates one
key inside the organisation — and nothing more: the safety number remains
the proof that the person behind the key is who they claim to be.

The control plane may also host an **optional federated directory**, which
resolves a name between peers that do not share an authority:

```console
$ accesspq-control --directory --directory-organization "Example"
$ accesspq identity directory publish --control http://127.0.0.1:9100
$ accesspq identity directory lookup --control http://127.0.0.1:9100 alice
```

It is **disabled by default**, because it is a point of trust: it is the
only component that holds the public identities of several peers.

The whole model is described in [docs/spec.md §6](docs/spec.md#6-the-identities-and-the-verification).

---

## Configuration

The configuration is a single TOML file. The lookup order is:

1. the `--config` option;
2. the `ACCESSPQ_CONFIG` environment variable;
3. `accesspq.toml` in the current directory;
4. `~/.accesspq/accesspq.toml`;
5. the built-in defaults.

An empty file is a valid configuration: every field has a safe default.
`accesspq config init` writes a documented file, and
`accesspq config validate` audits the deployment and reports every finding
with its remediation.

The sections are `[server]`, `[tls]`, `[client]`, `[control]`, `[logging]`,
`[audit]`, `[messaging]` and `[transfer]`. The reference is in
[`accesspq.example.toml`](accesspq.example.toml) and in
[docs/spec.md](docs/spec.md).

---

## The control plane

The control plane is an optional Go service that collects the state of the
nodes:

```bash
control/bin/accesspq-control --http 127.0.0.1:9100 --metrics 127.0.0.1:9101
```

It exposes:

* `GET /api/v1/status` — the state of the control plane;
* `GET /api/v1/clients` — the nodes that reported themselves;
* `GET /api/v1/sessions` — the sessions that are known;
* `POST /api/v1/clients` and `POST /api/v1/events` — the ingestion endpoints;
* `GET /metrics` — the Prometheus metrics;
* `GET /healthz` — the health probe;
* the gRPC service `accesspq.control.v1.Control` (`GetStatus`, `ListClients`,
  `ListSessions`, `ReportEvent`).

An AccessPQ node reports itself every ten seconds when `control.url` is
set.

### The state is persisted

The state of the control plane is written on the disk, so that a restart
never loses the history of the platform:

```console
$ accesspq-control --state ~/.accesspq-control/state.json
```

The file is written **atomically** (a temporary file, then a rename), with
the mode `0600`, in a directory with the mode `0700`. A corrupted file is
**never** discarded silently: the control plane refuses to start and asks
the operator to move it aside. The state holds no secret — the token of the
API is never written to the disk.

`--no-state` keeps the state in the memory only.

### The endpoints are protected

When a token is configured, **every** endpoint of the JSON API and of the
gRPC service requires it, in the `Authorization: Bearer …` header:

```console
$ accesspq-control --api-token "$(openssl rand -hex 32)"
```

The comparison is constant time. The gRPC service expects the same token in
the `authorization` metadata. The nodes send it in
`ACCESSPQ_CONTROL_TOKEN`, or in the `token` field of the `[control]` section
of their configuration — the environment takes precedence, because a secret
has no place in a file that is often shared.

---

## Security model

* **TLS 1.3 only.** TLS 1.2 and below are refused.
* **Mutual TLS by default.** Every client presents a certificate that the
  authority signed, and the server refuses the connection otherwise. The
  refusal is reported to the client, and not only written in the log of the
  server. Turning `tls.mtls` off is an explicit downgrade, and
  `accesspq config validate` reports it as a warning.
* **The files are isolated per client.** Every authenticated client has a
  directory of its own under `server.file_dir`, named after the common name
  of its certificate. The listing and the download are scoped the same way.
* **No anonymous overwrite.** An upload never replaces a file that is
  already stored — the file is opened with `create_new`, so two uploads
  racing for the same name cannot both win. The only exceptions concern the
  very file the transfer itself created: the resumption of the same
  transfer, and the restart of an interrupted one.
* **Post-quantum hybrid key exchange.** When `tls.require_pq` is set — and it
  is by default — the only offered group is `X25519MLKEM768`, so a completed
  handshake *proves* that the hybrid exchange was used. The setting cannot be
  disabled without the configuration being refused.
* **No custom cryptography.** The AEAD, the hashes, the key derivation and
  the signatures come from audited crates (`aes-gcm`, `chacha20poly1305`,
  `blake3`, `sha2`, `hkdf`, `ed25519-dalek`, `ml-kem`, `x25519-dalek`).
* **No FLIP.** The transport is QUIC and TLS, and nothing else.
* **No `--insecure` in production.** The client refuses to skip the
  certificate validation; the `client.insecure` setting is reported as an
  error by the validator.
* **End-to-end encryption.** The conversations use a Double Ratchet whose
  every step mixes an X25519 Diffie-Hellman with an ML-KEM-768 shared secret.
* **Audit trail.** Every security relevant event is appended to a hash
  chained, Ed25519 signed log. Each append also writes a **signed anchor**
  that states how many records the trail holds: a trail that was truncated
  is refused by `accesspq audit verify`, instead of being declared valid.
* **Path sanitisation.** Every file name that comes from the network is
  sanitised before it reaches the filesystem.
* **Bounded validity.** A certificate never outlives the authority that
  signed it, the announced validity is the one written in the certificate,
  and an absurd validity period is refused instead of being written.

The details, and the threats that are *not* covered, are described in
[SECURITY.md](SECURITY.md).

---

## Testing

```bash
# Rust: unit tests, integration tests and property tests
cargo test --all-targets

# Go: the control plane
cd control && go test ./...

# Python: the end-to-end, security, fuzzing and performance suites
pip install -r tests/requirements.txt
pytest tests/
```

The fuzzing campaigns run 10 000 iterations by default; the count is
configurable with `ACCESSPQ_FUZZ_ITERATIONS`.

Two live scenarios drive the real binaries, over a real server:

```bash
# the end-to-end encrypted conversation
make chat-e2e

# the identity model: the names, the collisions and the directories
make identity-e2e
```

The suite holds 192 unit tests, 13 integration tests and 8 property tests
in Rust, 101 tests in Python, and the unit tests of the control plane.

Some Python tests need something the machine may not have — `tcpdump`, the
right to capture network traffic, scapy, or the Go toolchain for the control
plane. They are **skipped with the reason** instead of failing, and the
header of the report says what was detected:

```console
accesspq capabilities: root=False capture=False tcpdump=no scapy=no go=no
SKIPPED [7] the control plane binary is not built and the Go toolchain was not found
SKIPPED [1] tcpdump is not installed: install it (apt-get install tcpdump) to run the capture tests
```

The protocol is fuzzed with `cargo fuzz`:

```bash
make fuzz-rust   # the frames, the control messages, the sanitiser
```

---

## Repository layout

```
accesspq/
├── Cargo.toml              the crate of the core and of the binary
├── src/
│   ├── apq_ft/             the file transfer protocol
│   ├── apq_mp/             the messaging protocol
│   ├── audit/              the signed audit trail
│   ├── chat/               the Double Ratchet and the conversations
│   ├── cli/                the command line interface
│   ├── compliance/         the compliance reports and the PDF writer
│   ├── config/             the configuration model and its validation
│   ├── constants.rs        the normative constants
│   ├── control/            the client of the control plane
│   ├── crypto/             the AEAD, the hashes, the KDF and the hybrid KEM
│   ├── error.rs            the error types
│   ├── identity/           the long term identities, their verification
│   │                       and the directories of the organisations
│   ├── pki/                the local certificate authority
│   ├── sbom/               the bill of materials and the provenance
│   ├── transport/          the QUIC and TCP servers and clients
│   └── util.rs             the filesystem and time helpers
├── control/                the Go control plane
├── docs/                   the specification and the guides
├── scripts/                the live scenarios
├── supply-chain/           the vetting store of the third-party crates
├── deny.toml               the policy of the dependencies
├── tests/                  the Python test suites
├── Cargo.lock              the exact dependency graph
└── .github/workflows/      the continuous integration
```

---

## Documentation

| Document | Content |
|---|---|
| [docs/spec.md](docs/spec.md) | The normative specification |
| [docs/apq-mp.md](docs/apq-mp.md) | The messaging protocol |
| [docs/apq-ft.md](docs/apq-ft.md) | The file transfer protocol |
| [docs/chat.md](docs/chat.md) | The end-to-end encryption |
| [docs/first-run.md](docs/first-run.md) | The first launch, and the profile of the user |
| [docs/pki.md](docs/pki.md) | The certificate authority |
| [SECURITY.md](SECURITY.md) | The security model and the reporting policy |
| [CHANGELOG.md](CHANGELOG.md) | The release notes |

---

## Licence

Licensed under either of [Apache License, Version 2.0](LICENSE-APACHE) or
[MIT license](LICENSE-MIT) at your option.
