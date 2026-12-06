# The end-to-end encryption

Version 2.0.0.

The conversations of AccessPQ are encrypted end to end: the relay forwards
the ciphertexts and never sees the clear text. The design follows the
**Double Ratchet** of the Signal protocol, with a post-quantum step.

---

## 1. The identities

An identity holds three public keys:

| Key | Algorithm | Usage |
|---|---|---|
| `ed25519` | Ed25519 | The signatures of the transcript |
| `x25519` | X25519 | The Diffie-Hellman of the ratchet |
| `mlkem` | ML-KEM-768 | The post-quantum encapsulation |

The private keys never leave the device: they are stored in the identity
file, with owner-only permissions, and can be exported encrypted with a
passphrase (Argon2id and AES-256-GCM).

---

## 2. The hybrid handshake

The two peers establish a shared secret before the conversation starts:

```
initiator                                  responder
   |                                          |
   |  ek_i = ML-KEM-768 encapsulation key      |
   |  ct = ML-KEM-768.Encapsulate(ek_r)       |
   |  dh  = X25519(eph_i, pk_r)                |
   |----------------------------------------->|
   |  ct, eph_i                               |
   |                                          |  ss_kem = ML-KEM-768.Decapsulate(ct)
   |                                          |  dh    = X25519(eph_i, pk_r)
   |  shared = KDF(ss_kem || dh || transcript) |  shared = KDF(…)
```

The transcript binds the whole exchange, including the identities, so that
neither peer can be substituted afterwards.

The handshake is **signed** with the Ed25519 key of the sender:

```
signature = Ed25519(identity, "accesspq chat handshake v1" || session
                    || identity || eph_i || ek_i || ct)
```

The responder checks the signature before it uses the material. It answers
with its own handshake, which carries **no ciphertext** — the responder does
not encapsulate — and **no message**: the client never speaks for its user,
and the conversation starts silently. The answer is signed the same way.
The initiator checks that the
answer refers to the same session and to the same peer, and that it is
signed by the key of that peer. A relay that substitutes its own material
therefore obtains a session that neither peer accepts.

The shared secret is the input of the root key of the ratchet.

---

## 3. The Double Ratchet

The ratchet is a **Double Ratchet**: a symmetric key ratchet, that provides
the forward secrecy, and a Diffie-Hellman ratchet, that provides the post
compromise security.

### 3.1 The root key

```
root = HKDF-Expand(Extract(shared_secret), "accesspq root v1", 32)
```

### 3.2 The chain keys

The root key gives the first chain key of each direction:

```
CK_initiator = HKDF-Expand(Extract(root), "accesspq chain initiator v1", 32)
CK_responder = HKDF-Expand(Extract(root), "accesspq chain responder v1", 32)
```

The initiator sends with the initiator chain, and receives with the responder
chain; the responder does the opposite.

### 3.3 The step

Each message advances the chain:

```
(MK, CK_next) = HKDF-Expand(Extract(CK), "accesspq message key v1", 64)
```

The first 32 bytes are the message key, the last 32 bytes are the next chain
key.

### 3.4 The post-quantum step

**Every thirty messages**, and at every ratchet step, the chain is mixed
with a post-quantum secret:

```
(MK, CK_next) = HKDF-Expand(Extract(CK || ss_pq), "accesspq pq step v1", 64)
```

where `ss_pq` is the ML-KEM-768 shared secret, obtained by encapsulating
against the public key of the recipient. The ciphertext travels with the
message.

This step is what makes the ratchet post-quantum: the secrecy of the
conversation no longer depends on the hardness of the discrete logarithm
problem.

### 3.5 The header ratchet

Each message carries:

| Field | Size | Content |
|---|---|---|
| `ratchet_key` | 32 bytes | The public X25519 key of the sender |
| `counter` | 8 bytes | The number of messages of the chain |
| `previous_length` | 4 bytes | The length of the previous message |
| `kem_ct` | 1088 bytes | The ML-KEM-768 ciphertext, when there is one |

The header is authenticated: it is the associated data of the AEAD.

When the header key of the peer changes, the receiver performs a DH ratchet
step: it computes the new shared secret with the X25519 key of the sender,
derives a new root key, and installs the new chains.

---

## 4. The encryption of a message

```
nonce = HKDF-Expand(Extract(MK), "accesspq nonce v1", 12)
ciphertext = AEAD(nonce, header, plaintext)
```

The AEAD is the one of the session: AES-256-GCM or ChaCha20-Poly1305.

The header is the associated data: it cannot be modified without breaking the
authentication.

---

## 5. The skipped messages

When a message is lost, the receiver cannot decrypt it: the chain key has
advanced. The implementation therefore keeps the **previous chain key** and
the length of the previous message, and can decrypt the messages that were
skipped, up to a limit of 1000 messages.

Beyond that limit, the session **MUST** be restarted: the skipped messages
are lost forever, which is the price of the forward secrecy.

---

## 6. The verification of the identities

The double ratchet alone does not authenticate the peers: an attacker in the
middle can establish two sessions. The verification is therefore done out of
band, with the **safety number**:

```
SAS = SHA-256("accesspq sas v1" || identity_a || identity_b)
```

The first ten bytes are rendered as five groups of five digits, for example
`38472 51903 74628 10559 28391`. Both peers compute the same value; reading
it over the telephone proves that the two identities are the ones they
expect.

The **QR payload** carries the same information in a form that a phone can
scan:

```
accesspq://identity/<fingerprint>?ed25519=…&x25519=…&mlkem=…&checksum=…
```

The checksum is the first four bytes of the SHA-256 digest of the payload.

---

## 6.1 The names, and the collisions

The name of a peer is chosen by its owner: there is no authority that
attributes the names, and two peers may share the same display name. The
**fingerprint** is what tells them apart, and the full identifier
`name@fingerprint` designates one identity without any ambiguity.

A peer is designated, on the command line, by:

* its identifier, `alice@f3a9c1d2e4b5a697`;
* its fingerprint, `f3a9c1d2e4b5a697`;
* its display name, `alice`;
* its local nickname, `Alice (work)`.

When the query designates several contacts — two contacts share the display
name, for instance — the resolution fails and the candidates are listed. A
conversation is never established with the wrong peer because of an
ambiguous name.

The nickname of a contact is unique in the contact book: an alias that
designates two contacts cannot be resolved, and it is refused at the time it
is added.

The contact book belongs to the **user**, not to an identity: the identities
of a device share it, exactly like a keyring. The `--identity` option
selects the identity that signs, not the book that is read.

When the peer is not a contact, the directories of the organisations are
searched: a name that a trusted directory certifies designates one key, and
the contact is added to the book with the certification of the organisation.

**The verification is not optional.** A conversation with a contact that was
not verified is refused, unless `--allow-unverified` is given explicitly:

```console
$ accesspq chat --server 127.0.0.1:9443 --identity alice \
      --peer bob@72b6b7f0de2b9dd7 --conversation team --message "hello"
accesspq: security violation: the peer bob@72b6b7f0de2b9dd7 is not verified: …
```

The handshake of the conversation is signed, and the signature is checked
against the identity of the **contact book**, not against the identity that
the handshake carries: a relay that substitutes its own material
establishes a session that neither peer accepts.

---

## 7. The state of the session

The state of the ratchet is serialisable, so that a conversation survives
the restart of the client. It holds:

* the root key;
* the send and receive chain keys;
* the send and receive counters;
* the public ratchet keys of both peers;
* the skipped message keys.

The state **MUST** be stored with owner-only permissions: it holds the keys
of the conversation.

---

## 8. The guarantees

| Property | How |
|---|---|
| Confidentiality | The AEAD, with a key that never repeats |
| Forward secrecy | The chain keys are derived from a one way function, and are replaced at every step |
| Post compromise security | The DH ratchet re-establishes the secrecy after a compromise |
| Post-quantum security | The ML-KEM-768 step at every ratchet step |
| Authentication | The identity signatures and the out-of-band safety number |
| No replay | The counter and the chain key reject the replayed messages |
| Metadata | The relay sees the topic, the size and the timing, and nothing else |

---

## 9. The command line

Two identities exchange messages through the relay:

```console
$ accesspq identity create alice
$ accesspq identity create bob
$ accesspq identity export bob --output bob.json
$ accesspq identity add --identity alice --input bob.json

$ accesspq chat --server 127.0.0.1:9443 --identity bob \
      --peer alice@f3a9c1d2e4b5a697 --conversation team --duration 60
$ accesspq chat --server 127.0.0.1:9443 --identity alice \
      --peer bob@72b6b7f0de2b9dd7 --conversation team \
      --message "the eagle lands at dawn" --duration 10
```

The peer **MUST** be a contact of the local identity: the public material of
the peer is what establishes the session. The conversation is carried by the
control channel, in the `chat:<conversation>` topic, as a `ChatSecure`
control message that holds the opaque payload and, for the first message of
a session, the handshake.

The relay stores and forwards that opaque payload: the clear text never
leaves the two peers.

The safety number of the peer is computed by:

```console
$ accesspq identity verify --identity alice --peer bob@72b6b7f0de2b9dd7
```

---

## 10. The deviations from the upstream libraries

The `double-ratchet-2` crate is **not** used, for the reasons given in
[spec.md §11](spec.md#11-the-dependency-policy). The ratchet of this
implementation:

* follows the same construction as the Signal protocol;
* mixes an ML-KEM-768 secret into the chain, which the upstream library does
  not do;
* is checked against the official Signal test vectors, in
  `src/chat/ratchet.rs`.

The library is otherwise compatible with the Signal protocol for the
classical part: the chain derivation, the skipped message handling and the
header format follow the same rules.
