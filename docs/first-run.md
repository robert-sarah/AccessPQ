# The first launch and the profile of the user

Version 2.0.0.

AccessPQ has a **hybrid model**: it is interactive when it can be, and it
never blocks a script. No identity is ever created without the consent of
the user.

---

## 1. The principles

| Rule | Statement |
|---|---|
| Consent | No identity is created without the consent of the user. |
| Silence | A tool that is piped, redirected, or run in a continuous integration never asks a question. |
| Clarity | A command that needs an identity fails with a clear message, never silently. |
| Isolation | The state directory is created with the owner-only permissions, in every case, including the anonymous mode. |

---

## 2. The detection of the first launch

The first launch is detected when the state directory does not exist, or
when it holds no identity:

```rust
pub fn is_first_run() -> bool {
    let root = crate::util::config_root();
    if !root.exists() {
        return true;
    }
    let identities = root.join("identities");
    if !identities.exists() {
        return true;
    }
    match std::fs::read_dir(&identities) {
        Ok(entries) => entries.filter_map(|e| e.ok()).count() == 0,
        Err(_) => true,
    }
}
```

The state directory is `~/.accesspq`, and it is created with the mode
`0700` at the first execution, even in the anonymous mode.

---

## 3. The interactive and the anonymous modes

| Context | Detection | Behaviour |
|---|---|---|
| Interactive terminal | `stdin.is_terminal()` and `stdout.is_terminal()` | The identity is offered |
| Pipe or redirection | `!stdin.is_terminal()` | Silent, anonymous mode |
| Script or CI | `--json`, `--quiet` | Silent, anonymous mode |
| Forced | `ACCESSPQ_NONINTERACTIVE=1` | Silent, anonymous mode |

The rules are absolute: **a prompt is never written when the standard input
is not a terminal**, and never when the output is machine readable, when the
quiet mode is on, or when the environment forces the anonymous mode.

---

## 4. The interactive flow

```console
$ accesspq
[AccessPQ] First launch detected.
[AccessPQ] Create an identity now? [Y/n]
Name: alice
[OK] Identity created:
     Name         : alice
     Identifier   : alice@f3a9b2c1d4e5f6a7
     Private key  : ~/.accesspq/identities/alice.identity (mode 0600)
     Public key   : ~/.accesspq/identities/alice.pub (mode 0644)
[INFO] Share your full identifier, with the fingerprint, so that
       the other peers can reach you.
[INFO] Always verify the fingerprint out of band (SAS or QR) when
       you meet a peer for the first time.
[OK] Ready.
```

* The name is validated: `[a-z0-9_-]{1,32}`. No space, no `@`, no
  uppercase.
* A name that is already taken is refused.
* The identifier is `name@fingerprint`, the fingerprint being the first
  eight bytes of the SHA-256 digest of the public identity, in hexadecimal.
* The private key is written with the mode `0600`, the public key with the
  mode `0644`.

The answer `n` leaves the tool in the anonymous mode:

```console
[AccessPQ] All right, anonymous mode.
[INFO] You can create an identity later with `accesspq identity create`.
[INFO] Some commands (chat, identity verify) need one.
```

The answer `q` cancels the operation, and the process exits with the code
`130`, like the usual convention of the shell.

---

## 5. The commands that need an identity

| Command | Why |
|---|---|
| `chat` | The conversation is signed, and the peer must be resolved |
| `identity verify` | The safety number is computed with the local identity |
| `identity trust` | The directory is bound to the local identity |
| `pki bind` | The binding of a name signs with the local key |
| `pki issue` | The certificate is bound to a local identity |

When there is no identity, they fail with the standardised message and the
exit code `2`:

```console
$ accesspq chat --peer bob@f3a9b2c1d4e5f6a7
accesspq: No identity is configured.
Create one with: accesspq identity create --name <you>
Or use --anonymous if the command allows it.
$ echo $?
2
```

The commands that do **not** need an identity work in the anonymous mode:
`inspect`, `connect`, `bench`, `serve` (without mutual TLS), `msg`,
`transfer` (without mutual TLS), `config`, `sbom`, `compliance`, `version`
and `--help`.

---

## 6. The storage

```
~/.accesspq/
├── identities/
│   ├── alice.identity     the private material, and the public part (0600)
│   ├── alice.pub          the public part only (0644)
│   └── bob.identity
├── contacts.toml          the contact book (0600)
├── directories/           the trusted directories of the organisations
├── pki/                   the local certificate authority
├── resume/                the state of the resumable transfers
├── audit/                 the signed audit trail
└── accesspq.toml          the configuration
```

| Path | Mode |
|---|---|
| `~/.accesspq/` | `0700` |
| `~/.accesspq/identities/` | `0700` |
| `*.identity` | `0600` |
| `*.pub` | `0644` |
| `contacts.toml` | `0600` |

### 6.1 The encrypted identity

The identity file holds the secret material of the three key pairs. By
default it is protected by the permissions of the filesystem. It **MAY** be
encrypted with a passphrase:

```console
$ accesspq identity create alice --encrypt
passphrase for the new identity: ********
passphrase for the new identity: ********
```

The envelope uses Argon2id for the derivation of the key, and the AEAD of
the project for the encryption: AES-256-GCM when the processor holds
AES-NI and PCLMULQDQ, ChaCha20-Poly1305 otherwise. The passphrase is asked
again every time the identity is used, unless it is given in the
environment, in `ACCESSPQ_IDENTITY_PASSPHRASE`, for the scripts.

The passphrase is **never** written to the disk.

### 6.2 The contact book

The contact book is a TOML document, that the user may read, edit and
diff. It holds the **public** part of the identities only:

```toml
version = 1

[[contacts]]
aliases = ["Alice (work)", "alice"]
name = "alice"
identifier = "alice@f3a9b2c1d4e5f6a7"
fingerprint = "f3a9b2c1d4e5f6a7"
verified = true
verified_at = "2026-11-05T14:22:01Z"
verified_method = "sas"
added_at = 1762342921000
ed25519 = "4a2877cc…"
x25519 = "24546db3…"
mlkem = "6af7ca00…"
notes = "Met at the GDPR conference"
```

The rules:

* an **alias** is unique in the book, and a contact may hold several of
  them;
* a **display name** is not unique: two people may share it, and the
  fingerprint is what tells them apart;
* the book is **local**: it is never synchronised automatically;
* an **alias that designates another key** is a security event: the tool
  refuses the contact and exits with the code `3`, like `known_hosts` does
  when the key of a host changes.

---

## 7. The standardised messages

| Situation | Message | Code |
|---|---|---|
| First launch, interactive | The prompt of the section 4 | `0` |
| First launch, not interactive | Nothing | `0` |
| A command that needs an identity | `No identity is configured.` | `2` |
| Invalid name | `invalid name: only the lowercase letters, …` | `2` |
| Name already taken | `an identity named "alice" already exists` | `2` |
| The key of a contact changed | `the fingerprint of "Alice (work)" changed!` | `3` |
| The user cancelled | `Cancelled.` | `130` |

The exit code `3` is reserved for the security events: it is not a usage
error, and a script must be able to tell them apart.

---

## 8. The management of the contacts

```console
$ accesspq identity export bob --output bob.json
$ accesspq identity add --identity alice --input bob.json --alias "Bob (work)"
$ accesspq identity add --identity alice --peer "Bob (work)" --alias "Bob (boulot)"
$ accesspq identity contacts --identity alice
$ accesspq identity remove --identity alice "Bob (boulot)"
```

The identifier alone does not carry the public key: the key comes from a
file, from a directory, or from the peer itself. An identifier that is
already known may receive an alias.

---

## 9. The interoperability with the other tools

The behaviour follows the conventions of the Unix tools:

| Tool | Convention | AccessPQ |
|---|---|---|
| `ssh` | `~/.ssh/known_hosts`, the key of a host may change | The contact book, the key of a peer may change |
| `gpg` | The keyring of the user, the key is imported | The identities of the user, the key is imported |
| `git` | The configuration of the user, never imposed | The configuration of the user, never imposed |
| `curl` | The silent mode in a script | The anonymous mode |

The contact book belongs to the **user**, not to an identity: the
identities of a device share it, exactly like a keyring.
