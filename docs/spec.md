# AccessPQ specification

Version 2.0.0 — normative.

This document describes the wire formats and the behaviour of AccessPQ. The
key words **MUST**, **MUST NOT**, **SHOULD** and **MAY** are to be
interpreted as in RFC 2119.

---

## 1. Overview

AccessPQ is a secure communication suite built on two standards:

* **QUIC v1** (RFC 9000) for the transport, with the extension of RFC 9221
  for the datagrams;
* **TLS 1.3** (RFC 8446) for the security, with the hybrid key exchange
  `X25519MLKEM768` (draft-ietf-tls-ecdhe-mlkem).

Two application protocols run on top of it:

* **APQ-MP**, the messaging protocol, described in [apq-mp.md](apq-mp.md);
* **APQ-FT**, the file transfer protocol, described in
  [apq-ft.md](apq-ft.md).

The following choices are normative.

| # | Rule |
|---|---|
| 1.1 | The transport **MUST** be QUIC v1 over UDP. A TCP+TLS fallback **MAY** be offered. |
| 1.2 | Only TLS 1.3 **MUST** be negotiated. TLS 1.2 and below **MUST** be refused. |
| 1.3 | When the post-quantum requirement is enabled — the default — the only key exchange group **MUST** be `X25519MLKEM768`. |
| 1.4 | 0-RTT **MUST** be disabled by default. When it is enabled, it **MUST** be restricted to idempotent operations. |
| 1.5 | The cryptography **MUST NOT** be re-implemented: it **MUST** come from audited libraries. |
| 1.6 | The transport **MUST NOT** use FLIP, and **MUST NOT** implement a key exchange of its own. |
| 1.7 | The dependency graph **MUST** pin every version exactly. |

---

## 2. Constants

| Constant | Value |
|---|---|
| `PROTOCOL_NAME` | `accesspq` (the ALPN token) |
| `APQ_MP_MAGIC` | `0x41 0x50` (`AP`) |
| `APQ_MP_VERSION` | `0x01` |
| `FRAME_HEADER_LEN` | 37 |
| `FRAME_MAC_LEN` | 16 |
| `DEFAULT_MTU` | 1452 |
| `DEFAULT_IDLE_TIMEOUT_MS` | 30 000 |
| `DEFAULT_MAX_CONNECTIONS` | 10 000 |
| `DEFAULT_MSG_MAX_SIZE` | 1 048 576 |
| `DEFAULT_CREDIT_WINDOW` | 1 048 576 |
| `FILE_CHUNK_SIZE` | 65 536 |
| `MAX_FILE_SIZE` | 8 GiB (8 589 934 592) |
| `MAX_CHUNKS_PER_FILE` | 131 072 |
| `DEFAULT_AUDIT_RETENTION_DAYS` | 365 |
| `DEFAULT_KEY_ROTATION_DAYS` | 90 |

---

## 3. The transport

### 3.1 The endpoint

The server **MUST** bind a UDP socket. The client **MUST** use an ephemeral
port. The server **MUST** accept the connections until its endpoint is
closed.

### 3.2 The key exchange

The TLS provider **MUST** be restricted to the `X25519MLKEM768` group when
`tls.require_pq` is set:

```
X25519 (32 bytes) ‖ ML-KEM-768 encapsulation key (1184 bytes)
```

The group is provided by rustls through `aws-lc-rs`. AccessPQ **MUST NOT**
implement a key exchange of its own.

Because the provider only offers that group, a completed handshake proves
that the hybrid exchange was used: the peer had no other group to fall back
to.

### 3.3 The application layer AEAD

The application layer uses:

* **AES-256-GCM** when the CPU offers AES-NI and PCLMULQDQ;
* **ChaCha20-Poly1305** otherwise.

The detection is performed once, at the start of the process, and the choice
is identical on both peers.

### 3.4 The session keys

The TLS exporter of RFC 5705 is **not** symmetric in practice: rustls
prefixes the label with `EXPORTER-Channel-0` on the client and
`EXPORTER-Channel-1` on the server (RFC 9266). The two peers therefore
derive different values from the same handshake.

To obtain a shared secret, the client **MUST** send, as the first bytes of
the control stream, the 32 byte value it exports with the label
`accesspq session v1`. The server **MUST** read it before anything else.

```
material = TLS-Exporter(client, "accesspq session v1", "accesspq")[0..32]
mac_key  = HKDF-Expand(Extract(material), "accesspq mac key v1", 32)
aead_key = HKDF-Expand(Extract(material), "accesspq aead key v1", 32)
```

The material is fresh for every connection, never leaves the encrypted
channel and cannot be modified: the TLS handshake already authenticated both
peers.

---

## 4. APQ-MP: the framing

### 4.1 The frame layout

```
 0                   1                   2                   3
 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|                       Magic ('AP')                           |   0
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|    Version    |    Type      |     Flags    |  Message ID (16)  |   4
|                          (UUIDv7)                            |   8
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|                                                               |  16
|                     Timestamp (ms, BE)                        |  20
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|                                                               |  24
|                    Sequence number (BE)                      |  28
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|                     Payload length (BE)                      |  32
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|                    Nonce (12)                                |  36
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|                                                               |
|                     Ciphertext                                |
|                                                               |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|                    Authentication tag (16)                    |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
```

* the **magic** is `AP` (`0x41 0x50`);
* the **version** is `0x01`;
* the **type** is one of the values of §4.2;
* the **flags** are the bits of §4.3;
* the **message identifier** is a UUIDv7, so the frames are time ordered;
* the **timestamp** is in milliseconds since the Unix epoch;
* the **sequence number** increases by one per frame, per direction;
* the **payload length** is the number of bytes of the **clear** payload;
* the **nonce** is 12 random bytes, one per frame;
* the **ciphertext** is the payload, encrypted with the AEAD of the session
  (§3.3), with the header as the associated data;
* the **authentication tag** is the first 16 bytes of
  `HMAC-SHA-256(mac_key, header || nonce || ciphertext)`.

The header is 37 bytes long, the nonce is 12 bytes long, the tag is 16 bytes
long.

The payload is therefore **never in the clear** on the wire of the
application: a relay, or a middlebox that terminates the TLS, only ever
sees ciphertext. The header is authenticated twice: by the MAC of the
frame, and by the AEAD, which refuses a frame whose header was modified.

### 4.2 The frame types

| Value | Name | Content |
|---|---|---|
| `0x01` | `DATA` | An application or control message |
| `0x02` | `ACK` | A cumulative acknowledgement and a selective bitmap |
| `0x03` | `NACK` | A retransmission request |
| `0x04` | `PING` | A keepalive, or a `pong` answer |
| `0x05` | `SUBSCRIBE` | A subscription, or an unsubscription |
| `0x06` | `CHUNK` | A fragment of a file |
| `0x07` | `ERROR` | An application error |
| `0x08` | `CLOSE` | A clean shutdown |

### 4.3 The flags

| Bit | Name | Meaning |
|---|---|---|
| `0x01` | `COMPRESSED` | The payload is compressed with zstd |
| `0x02` | `E2EE` | The payload is encrypted end to end |
| `0x04` | `REQUIRE_ACK` | The sender expects an acknowledgement |
| `0x08` | `IDEMPOTENT` | The operation may be sent in 0-RTT |

### 4.4 The acknowledgement

An `ACK` frame carries the highest sequence number that has been received
(`cumulative`) and a bitmap of the frames that are missing below it.

The bitmap is stored in little endian bytes: the bit `i` of the bitmap
corresponds to the sequence number `cumulative + i + 1`. A set bit means the
frame is missing.

```
cumulative: u32 BE
bitmap_len: u16 BE
bitmap:     bitmap_len bytes
```

### 4.5 The control messages

The payload of a `DATA` frame carries a control message, encoded with CBOR
(RFC 8949). The messages are described in [apq-mp.md](apq-mp.md).

---

## 5. APQ-FT: the file transfer

See [apq-ft.md](apq-ft.md) for the details.

The identifier of a transfer **MUST** be derived from the file it carries
— the name, the size and the digest — and **MUST NOT** be random. An
upload that is interrupted and that is attempted again therefore resumes the
previous transfer, instead of starting a new one.

When the receiver already holds part of the file, it **MUST** answer the
offer with the list of the chunks that are missing. The sender **MUST**
send only those chunks.

The receiver **MUST** write the state of the resume periodically — every
8 chunks — and at the end of the transfer. A transfer that is interrupted
therefore keeps the chunks that were received.

---

## 6. The identities and the verification

An identity holds three public keys:

* an **Ed25519** key, for the signatures;
* an **X25519** key, for the Diffie-Hellman;
* an **ML-KEM-768** encapsulation key, for the post-quantum key exchange.

The identifier of an identity is `name@fingerprint`, where the fingerprint is
the first eight bytes of the SHA-256 digest of the public identity, in
hexadecimal.

The verification string is symmetric: both peers compute the same value from
the two identities, and comparing it over a second channel proves that no
man in the middle substituted the keys.

```
SAS = SHA-256("accesspq sas v1" || identity_a || identity_b)
```

The first ten bytes are rendered as five groups of five digits.

### 6.1 The names and the collisions

AccessPQ has **no central authority that attributes the names**. The name of
an identity is chosen by its owner, and it is not validated by any server.
This is a deliberate choice: a name service would be a point of control, and
a point of failure.

The consequences **MUST** be handled as follows.

| Rule | Statement |
|---|---|
| Uniqueness | The **fingerprint** is unique by construction. The name is not. |
| Collision | Two identities **MAY** carry the same display name. They are then designated by their full identifier, `name@fingerprint`. |
| Resolution | A query **MAY** be an identifier, a fingerprint, a display name, or a local nickname. A query that designates several contacts **MUST** be refused, and the candidates **MUST** be listed. |
| Nickname | The nickname of a contact **MUST** be unique in the contact book: an alias that designates two contacts cannot be resolved. |
| Creation | The creation of an identity **MUST NOT** replace an existing identity of the same name. The replacement **MUST** be explicit. |
| Trust | A contact that was not verified **MUST NOT** be used for a conversation, unless the refusal is explicitly bypassed. |
| Scope | The contact book belongs to the **user**, not to an identity: the identities of a device share it, exactly like a keyring. |

The verification of the peer is therefore not a formality: it is the only
thing that binds a name to a person. The handshake of the conversation is
signed, and the signature is checked against **the identity of the contact
book**, not against the identity carried by the handshake: a relay that
substitutes its own material establishes a session that neither peer
accepts.

### 6.2 The directory of an organisation

An organisation that needs unique names inside its own perimeter — a
hospital, a city hall, a company — **MAY** use its own certificate authority
as a directory.

The authority **MAY** bind a name to an identity:

```
binding = (name, fingerprint, public_identity)
```

A name **MUST** designate one identity inside the authority: binding a name
that is already bound to another identity **MUST** be refused.

The authority then produces a **directory**, a signed document that holds the
bindings:

```
directory = {
    version, organization, authority, authority_fingerprint, issued_at,
    entries: [ (name, fingerprint, identifier, public_identity) ],
    signature
}
```

The signature is an Ed25519 signature, computed with the key of the
authority, over the canonical serialisation of the document. The members
**MUST** verify it with the certificate of the authority before they trust
the names; a document that was modified, or that was signed by another
authority, **MUST** be refused.

The directory proves that a name designates one key inside the
organisation. It does **not** prove that the person behind the key is who
they claim to be: that remains the role of the safety number.

### 6.3 The optional federated directory

The control plane **MAY** host an identity directory. It is **opt-in**: the
directory is disabled by default, and it **MUST** be enabled explicitly.

```
accesspq-control --directory --directory-organization "Example"
```

The directory resolves a name into a public identity:

* `POST /api/v1/directory/identities` publishes an identity. The name
  **MUST** be free, or already owned by the same fingerprint: a name
  **MUST NOT** be taken over by another identity. The answer is `409
  Conflict` in that case.
* `GET /api/v1/directory/identities?name=…` resolves a name.
* `GET /api/v1/directory/identities` lists the entries.

The scope of the names is imposed by the server: a client **MUST NOT**
publish an identity in the scope of another organisation.

A federated directory is a **point of trust**: it is the only component of
AccessPQ that holds the public identities of several peers, and it resolves
the names. It **MUST** be chosen explicitly, and its operator **MUST** be
trusted as much as the peers themselves.

---

### 6.4 The first launch

AccessPQ **MUST NOT** create an identity without the consent of the user.

The first launch is detected when the state directory does not exist, or
when it holds no identity. The behaviour then depends on the context:

| Context | Condition | Behaviour |
|---|---|---|
| Interactive | the standard input and the output are terminals | The identity is offered |
| Not interactive | the standard input is not a terminal | Silent, anonymous mode |
| Machine readable | `--json` or `--quiet` | Silent, anonymous mode |
| Forced | `ACCESSPQ_NONINTERACTIVE=1` | Silent, anonymous mode |

A prompt **MUST NOT** be written when the standard input is not a
terminal, when the output is machine readable, or when the environment
forces the anonymous mode.

The state directory **MUST** be created with the mode `0700`, in every
case, including the anonymous mode.

The name of an identity **MUST** match `[a-z0-9_-]{1,32}`. The creation
**MUST NOT** replace an existing identity of the same name: the
replacement **MUST** be explicit.

The commands that need an identity **MUST** fail with a clear message and
the exit code `2` when there is none. The change of the key of a known
contact **MUST** be refused with the exit code `3`: it is a security
event, and not a usage error.

The contact book **MUST** be a local document, that holds the public part
of the identities only. An alias **MUST** be unique in the book, and a
display name **MUST NOT** be.

The details are in [first-run.md](first-run.md).

---

## 7. The audit trail

Every record is a JSON document, one per line:

```json
{"version":1,"sequence":42,"timestamp":1730000000000,"event":"transfer.completed",
 "detail":"id=… hash_verified=true","previous":"<sha256 of the previous record>","signature":"<hex>"}
```

The `previous` field holds the digest of the signed bytes of the previous
record, so the trail is a hash chain. The signature is an Ed25519 signature
over the signed bytes of the record, the signature excluded.

The verification **MUST** fail as soon as one record is modified, removed or
reordered.

---

## 8. The bill of materials

The bill of materials is an SPDX 2.3 document, generated from the exact
`Cargo.lock` that was compiled into the binary. It therefore always describes
the artefacts that are running.

The provenance manifest lists the SHA-256 digest of every artefact of a
release, and **MAY** be signed with an Ed25519 key.

---

## 9. The configuration

The configuration is a TOML document with the sections `[server]`, `[tls]`,
`[client]`, `[control]`, `[logging]`, `[audit]`, `[messaging]` and
`[transfer]`. Unknown fields **MUST** be rejected.

The validator reports every finding with a severity:

| Prefix | Severity | Meaning |
|---|---|---|
| `[OK]` | informational | The setting is correct |
| `[WARN]` | warning | The setting is risky |
| `[ERR]` | error | The setting prevents a safe start |

The following settings **MUST** be reported as errors:

* `tls.require_pq = false`;
* `client.insecure = true`;
* a certificate without a matching private key;
* a private key that is readable by anybody else;
* a certificate that expired.

---

## 10. The control plane

The control plane is optional. It exposes a JSON API, a Prometheus endpoint
and a gRPC service. The endpoints are described in
[the README](../README.md#the-control-plane).

A node **MAY** report itself with `POST /api/v1/clients` every ten seconds.
A failure to report **MUST NOT** interrupt the node.

The state of the control plane **MUST** be persisted on the disk, so that a
restart never loses the history of the platform. The file **MUST** be
written atomically, with the mode `0600`, in a directory with the mode
`0700`. A corrupted file **MUST NOT** be discarded silently: the control
plane **MUST** refuse to start. The persisted state **MUST NOT** hold a
secret.

When a token is configured, every endpoint of the JSON API and of the gRPC
service **MUST** require it, and the comparison **MUST** be constant time.
The gRPC service **MUST** expect the token in the `authorization` metadata.

---

## 11. The dependency policy

Every dependency is pinned with an exact version. A range, and especially a
wildcard, is forbidden: a build that is not reproducible cannot be audited.

The exceptions are documented in the `Cargo.toml` and in the changelog:

* the `double-ratchet-2` crate is **not** used. Its only non-yanked release
  (0.3.6) pins `aes-gcm-siv ^0.10.3`, which pins `zeroize >=1, <1.4`, while
  the mandated `ed25519-dalek` and `ml-kem` require `zeroize ^1.5` and
  `^1.8`. The crate cannot be built together with the rest of the stack, and
  it has no ML-KEM support at all, which makes the mandated post-quantum
  ratchet impossible. The ratchet is therefore implemented in
  `src/chat/ratchet.rs`, on the same audited primitives, and is checked
  against the official Signal test vectors.

The policy is enforced by `deny.toml`, and checked on every pull request:

* `cargo audit` refuses the known advisories;
* `cargo deny check advisories bans licenses sources` refuses the
  copyleft licences, the wildcards, the unknown registries, and the crates
  that would break the post-quantum stack — `double-ratchet-2`, `ring` and
  the classical-only post-quantum crates.

The third-party crates are vetted with `cargo vet`: the store of the
`supply-chain` directory records, for every crate, the criteria that were
reviewed. The continuous integration runs `cargo audit`, `cargo deny` and
`cargo vet` on every pull request.

---

## 12. The measurements

The performance figures are always given with their context:

* the **throughput** is the number of bytes of the payload divided by the
  wall clock duration of the transfer, the client and the server running on
  the same machine included;
* the **round trip time** is the value that QUIC estimates, smoothed with
  its own algorithm;
* the **GSO/GRO** figures are measured on a kernel that supports the
  segmentation and the generic receive offload; when the kernel does not,
  the figures are the ones of the software path and **MUST** be reported as
  such.

A measurement **MUST NOT** be compared with another one taken on a different
kernel, a different CPU or a different link.
