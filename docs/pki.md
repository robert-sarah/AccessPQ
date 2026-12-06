# The certificate authority

Version 2.0.0.

AccessPQ ships a small, self-contained certificate authority, so that an
organisation can issue the certificates of its own devices without any
external dependency, and without asking a public authority for a name.

The authority is a real X.509 authority: it produces a certificate revocation
list, it honours the key usage extensions, and it stores everything with
owner-only permissions.

---

## 1. The layout of the authority

```
~/.accesspq/pki/
├── ca.key           the private key of the authority (0600)
├── ca.crt           the certificate of the authority (0600)
├── crl.pem          the certificate revocation list
├── index.json       the description of the issued certificates
└── certs/
    ├── <name>.crt   the issued certificates (0600)
    └── <name>.key   the private keys (0600)
```

The root can be changed with the `--root` option of every command.

---

## 2. The creation of the authority

```bash
accesspq pki init "My Organisation CA"
```

The key type is either `ed25519` (the default: the signed directory of an
organisation requires an Ed25519 authority) or `p256` (ECDSA P-256,
accepted by every legacy client).

The authority certificate:

* is a CA, with the `basicConstraints` extension set to `CA:TRUE`;
* carries the `keyCertSign`, `cRLSign` and `digitalSignature` key usages;
* is valid for ten years.

The private key is written with the permissions `0600`, and the directory
with `0700`.

---

## 3. The issuance of a certificate

```bash
accesspq pki issue server.example.com --days 365 \
    --san server.example.com --san 192.0.2.10
```

The command:

* sanitises the common name, so that it cannot escape the directory;
* creates the private key with the permissions `0600`;
* issues a certificate that is valid for the requested number of days;
* records the serial number, the fingerprint, the validity and the subject
  alternative names in the index;
* refreshes the revocation list.

The certificate **MUST NOT** be a CA certificate: it is meant for a server
or a client.

---

## 4. The revocation

```bash
accesspq pki revoke server.example.com --reason "the device was lost"
accesspq pki crl
```

The revocation marks the certificate in the index and refreshes the CRL, that
holds the serial numbers of the revoked certificates with their dates and
their reasons.

The CRL is a PEM file, that can be distributed to the clients.

---

## 5. The export

```bash
accesspq pki export --format pem
accesspq pki export --format der
```

The export gives the certificate of the authority, in the PEM or in the DER
form. It never gives the private key.

---

## 6. The trust

The client trusts the authority with the `client.ca` setting, or with the
`tls.ca` setting on the server side for the validation of the client
certificates.

```toml
[client]
ca = "~/.accesspq/pki/ca.crt"
```

The certificate of the peer is validated by rustls and webpki, during the
handshake: the validation is never delegated to AccessPQ.

---

## 7. The mutual TLS

```toml
[tls]
mtls = true
ca = "~/.accesspq/pki/ca.crt"
```

With `mtls` enabled, the server **MUST** receive a certificate that is
signed by the authority, and it refuses the connection otherwise.

---

## 8. The pinning

```toml
[tls]
pin = "sha256:1f2e3d…"
```

The pin is the SHA-256 digest of the leaf certificate of the peer, in
hexadecimal. When it is set, the peer **MUST** present exactly that
certificate; the usual validation of the chain still applies.

The fingerprint of a certificate is shown by:

```bash
accesspq inspect certificate --file ~/.accesspq/pki/certs/server.local.crt
```

---

## 9. The rotation

The certificates are issued for a limited duration. The recommended practice
is to issue them for one year and to rotate them every six months, with the
revocation of the previous one.

The `compliance` report checks the remaining validity of the certificate and
reports an error when it has expired.

---

## 10. The directory of the organisation

The authority of an organisation can act as a **directory**: it binds a name
to an identity, and it guarantees that the name designates one identity
inside its perimeter.

```console
$ accesspq pki init --key-type ed25519 --root ./pki
$ accesspq pki bind --identity alice --name alice --root ./pki
$ accesspq pki directory --organization "Example Hospital" --output directory.json --root ./pki
```

The authority must be an **Ed25519** authority: the directory is signed with
the key of the authority, and the members verify the signature with the
certificate of the authority. A P-256 authority cannot sign a directory.

The bindings are recorded in the index of the authority. A name that is
already bound to another identity is refused: the name **MUST** designate
one identity.

The directory is a JSON document that holds the names, the fingerprints, the
identifiers and the public keys, and the signature of the authority. The
members of the organisation import it:

```console
$ accesspq identity trust --input directory.json --ca ./pki/ca.crt
$ accesspq identity trusted
```

The signature is verified **before** the names are trusted: a document that
was modified, or that was signed by another authority, is refused.

The directory of the organisation is a **point of trust**, like the
authority itself: it proves that a name designates one key, and nothing
more. The authenticity of the person behind the key is still established by
the safety number, as described in [chat.md §6](chat.md#6-the-verification-of-the-identities).

---

## 11. The limits

| Limit | Reason |
|---|---|
| The common name is sanitised | It becomes a file name |
| The certificate is not a CA | It identifies a host, not an authority |
| The private key is `0600` | It must not be readable by anybody else |
| The authority never issues a certificate for itself | The chain would loop |
| The CRL is refreshed at every revocation | The clients must see the revocations |

---

## 12. The relationship with the system trust store

The local authority is **independent** from the system trust store: a
certificate that the system trusts is not trusted by AccessPQ unless its
authority is configured explicitly, and the other way around.

This is deliberate: the trust of a deployment must be auditable, and must
not depend on the state of the machine.
