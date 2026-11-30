# The distribution of AccessPQ

This document describes what is shipped, how to install it, and what — if
anything — has to be downloaded.

## The rule: nothing is downloaded at run time

AccessPQ is a **self-contained** program. Every cryptographic primitive, the
certificate authority, the compression, the transport and the protocol are
compiled into the executable. The binary does not load a shared library of
the project, does not run an installer, and does not reach the network to
fetch a component.

| Artefact | Nature | Runtime dependencies |
|---|---|---|
| `accesspq` | Rust | the C library of the system, and nothing else |
| `accesspq-control` | Go, `CGO_ENABLED=0` | none |

The dependencies of the project are therefore **build-time** dependencies:
they are declared with exact versions in `Cargo.lock` and `control/go.sum`,
they are vetted in `supply-chain/`, and they are listed in the SBOM that
ships with the binaries. They are not downloaded when the program runs.

The exception is the **local certificate authority**: the keys of the
certificate authority, the identities and the audit trail are created in
`~/.accesspq` (on Windows, `%USERPROFILE%\.accesspq`) at the first run. They
are generated locally, never downloaded.

## The archives

| Archive | Platform |
|---|---|
| `accesspq-2.0.0-linux-x86_64.tar.gz` | Linux x86-64, glibc |
| `accesspq-2.0.0-linux-x86_64-musl.tar.gz` | Linux x86-64, statically linked (Alpine, and every other distribution) |
| `accesspq-2.0.0-macos-x86_64.tar.gz` | macOS Intel |
| `accesspq-2.0.0-macos-arm64.tar.gz` | macOS Apple silicon |
| `accesspq-2.0.0-windows-x86_64.zip` | Windows x86-64 |
| `accesspq-2.0.0-source.tar.gz` | The complete project |

The `SHA256SUMS` file holds the digest of every archive. Verify it before
using an archive:

```console
$ sha256sum --check SHA256SUMS
```

## The layout of an archive

```
bin/accesspq              the node
bin/accesspq-control      the control plane (optional)
accesspq.example.toml     an example of the configuration
docs/                     the specification and the guides
examples/                 the live scenarios
SBOM.spdx.json            the bill of materials of the binaries
provenance.json           the signed manifest of the artefacts
```

## Linux

```console
$ tar -xzf accesspq-2.0.0-linux-x86_64-musl.tar.gz
$ cd accesspq-2.0.0-linux-x86_64-musl
$ ./bin/accesspq version
```

The `musl` archive is statically linked: it runs on every distribution, from
Alpine to Ubuntu, without a C library of a particular version. The other
archive is built against the glibc of the build machine and runs on any
distribution with a glibc at least as recent.

The static build is linked **without the position independence** (`-C
relocation-model=static`): the default static-PIE of the musl target crashes
at the start with the C libraries of the dependencies.

## macOS

```console
$ tar -xzf accesspq-2.0.0-macos-arm64.tar.gz
$ cd accesspq-2.0.0-macos-arm64
$ ./bin/accesspq version
```

The two binaries are **not signed** with an Apple developer identity: macOS
will therefore refuse to run them the first time, because the quarantine
attribute is set on every downloaded file. Remove it explicitly:

```console
$ xattr -d com.apple.quarantine bin/accesspq
$ xattr -d com.apple.quarantine bin/accesspq-control
```

This is the expected behaviour of an unsigned binary, and not a defect of
the build.

The binaries are linked against `/usr/lib/libSystem.B.dylib` only — the same
single system library that a native build uses. They are **cross-compiled**,
without the Apple SDK: the stub of `libSystem` that [zig](https://ziglang.org)
carries is used as the system library, and `ld64.lld` writes the executable.
The result is a regular Mach-O executable, with every symbol resolved.

## Windows

```console
> Expand-Archive accesspq-2.0.0-windows-x86_64.zip
> cd accesspq-2.0.0-windows-x86_64
> .\bin\accesspq.exe version
```

The executable is built with the GNU toolchain and linked statically: it
does not need the MinGW runtime to be installed on the machine. The only
libraries it imports are the ones of Windows itself — `KERNEL32`,
`msvcrt`, `ntdll`, `ws2_32` and `bcryptprimitives` — so it runs on
Windows 10 and 11 without anything else.

The paths of the configuration accept both separators, `C:\Users\…` and
`C:/Users/…`.

The first run asks for a passphrase, that protects the private identities.
There is no service to install and no registry key to write: the node is a
program, and its state lives in `%USERPROFILE%\.accesspq`.

## The control plane

The control plane is optional: the node works without it. It exposes the
HTTP API, the metrics of Prometheus, and the gRPC service of the
administration.

```console
$ ./bin/accesspq-control --help
```

It reads its state from `~/.accesspq-control/state.json`, and it refuses to
start when that file is corrupted.

## Rebuilding from the sources

```console
$ tar -xzf accesspq-2.0.0-source.tar.gz
$ cd accesspq-2.0.0-source
$ cargo build --release --locked       # the node
$ cd control && go build ./cmd/accesspq-control
```

The toolchain is pinned: Rust 1.89 or later, edition 2024, and Go 1.25. The
versions of every dependency are exact, in `Cargo.lock` and `go.sum`.

The scripts of the `scripts/` directory run the live scenarios of the
project, and the `Makefile` drives the whole validation:

```console
$ make ci                # the formatting, the lints, the tests
$ make chat-e2e          # the end-to-end encrypted conversation
$ make identity-e2e      # the identity model
```

### Building every platform from a Linux machine

```console
$ bash scripts/build-release.sh
```

The script installs the toolchains it needs — mingw-w64, NASM, musl and
zig — and builds the node for Linux, Windows and macOS, then the control
plane for every platform. The macOS binaries are linked without the Apple
SDK, as described above.

### Building every platform natively

The workflow of `.github/workflows/release.yml` builds the archives on a
native runner of every platform — macOS 13 and 14, Windows and Ubuntu — and
runs the tests there. **A native build is the one to publish**: it is
compiled by the compiler of Apple and of Microsoft, and it can be signed and
notarised.

## The supply chain

Every dependency is pinned, and the vetting of each one is recorded in
`supply-chain/`:

* `cargo audit` — no known vulnerability,
* `cargo deny` — the licences, the bans and the sources,
* `cargo vet` — the build scripts of the dependencies are audited.

The bill of materials of the binaries is shipped with them, and the manifest
of the artefacts is signed with an Ed25519 key.
