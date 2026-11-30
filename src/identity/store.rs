//! Storage of the user identities and of the contact book.
//!
//! Identities are stored as JSON documents with owner-only permissions. The
//! secret keys can be encrypted with a passphrase (Argon2id + AES-256-GCM) so
//! that an exported identity can safely travel on a USB stick.

use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::error::{Error, Result};
use crate::identity::{ContactBook, Identity, IdentityPublic, IdentityRecord};

/// Version of the encrypted identity envelope.
pub const ENVELOPE_VERSION: u8 = 1;

/// Parameters of the key derivation function.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct KdfParams {
    /// Name of the algorithm.
    pub algorithm: String,
    /// Memory cost, in kibibytes.
    pub memory_kib: u32,
    /// Number of iterations.
    pub iterations: u32,
    /// Degree of parallelism.
    pub parallelism: u32,
    /// Length of the derived key, in bytes.
    pub key_length: u32,
}

impl Default for KdfParams {
    fn default() -> Self {
        KdfParams {
            algorithm: "argon2id".to_string(),
            memory_kib: 65_536,
            iterations: 3,
            parallelism: 1,
            key_length: 32,
        }
    }
}

/// An encrypted identity file.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Envelope {
    /// Format version.
    pub version: u8,
    /// The key derivation parameters.
    pub kdf: KdfParams,
    /// The salt used by the key derivation.
    pub salt: String,
    /// The AEAD nonce.
    pub nonce: String,
    /// The AEAD algorithm.
    pub cipher: String,
    /// The ciphertext.
    pub ciphertext: String,
}

/// The store of the user identities.
pub struct IdentityStore {
    root: PathBuf,
}

impl std::fmt::Debug for IdentityStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("IdentityStore")
            .field("root", &self.root)
            .finish()
    }
}

impl IdentityStore {
    /// Open the store rooted at `root`.
    pub fn open(root: &Path) -> Result<Self> {
        Ok(IdentityStore {
            root: root.to_path_buf(),
        })
    }

    /// Open the default store (`~/.accesspq/identities`).
    pub fn default_location() -> Result<Self> {
        IdentityStore::open(&crate::util::identity_root())
    }

    /// The root directory of the store.
    pub fn root(&self) -> &Path {
        &self.root
    }

    /// The path of the contact book.
    ///
    /// The book holds the public part of the identities only: it is a
    /// human readable TOML document, that the user may edit.
    pub fn contacts_path(&self) -> PathBuf {
        // The book lives next to the identities, in the state directory:
        // `~/.accesspq/contacts.toml`.
        if self.root.file_name().and_then(|name| name.to_str()) == Some("identities") {
            return self
                .root
                .parent()
                .unwrap_or(&self.root)
                .join("contacts.toml");
        }
        self.root.join("contacts.toml")
    }

    /// The path of the identity file.
    pub fn identity_path(&self, name: &str) -> PathBuf {
        self.root.join(format!("{name}.identity"))
    }

    /// The path of the public part of an identity.
    ///
    /// The public part is not a secret: it may be read by anybody, and it is
    /// the file that is shared with the peers.
    pub fn public_path(&self, name: &str) -> PathBuf {
        self.root.join(format!("{name}.pub"))
    }

    /// Create a new identity and store it.
    ///
    /// The creation refuses to replace an existing identity: the keys of an
    /// identity are the anchor of every session, and replacing them
    /// silently would break the trust of the contacts. The `force` flag
    /// makes the replacement explicit.
    pub fn create(&self, name: &str) -> Result<Identity> {
        self.create_with(name, false)
    }

    /// Create a new identity, optionally replacing an existing one.
    pub fn create_with(&self, name: &str, force: bool) -> Result<Identity> {
        self.create_internal(name, force, None)
    }

    /// Create a new identity, whose private material is encrypted with a
    /// passphrase.
    ///
    /// The file of the identity holds an envelope: the secret is protected
    /// by Argon2id and by the AEAD of the project, and the passphrase is
    /// asked again every time the identity is used.
    pub fn create_encrypted(&self, name: &str, passphrase: &str) -> Result<Identity> {
        if passphrase.is_empty() {
            return Err(Error::usage("the passphrase of the identity is empty"));
        }
        self.create_internal(name, false, Some(passphrase))
    }

    /// The implementation of the creation.
    fn create_internal(
        &self,
        name: &str,
        force: bool,
        passphrase: Option<&str>,
    ) -> Result<Identity> {
        let name = validate_name(name)?;
        let path = self.identity_path(&name);
        if path.exists() && !force {
            let existing = self.load(&name)?;
            return Err(Error::usage(format!(
                "an identity named {name:?} already exists: {}. Use --force to replace it.",
                existing.public.identifier()
            )));
        }
        let identity = Identity::generate(name.clone())?;
        let record = identity.to_record();

        let text = match passphrase {
            Some(passphrase) => {
                let envelope = seal(&record, passphrase)?;
                serde_json::to_string_pretty(&envelope)
                    .map_err(|e| Error::Other(format!("cannot serialise the envelope: {e}")))?
            }
            None => serde_json::to_string_pretty(&record)
                .map_err(|e| Error::Other(format!("cannot serialise the identity: {e}")))?,
        };
        crate::util::ensure_private_dir(&self.root)?;
        crate::util::atomic_write(&path, text.as_bytes())?;
        crate::util::set_private_permissions(&path)?;

        // The public part is written aside: it is not a secret, and it is
        // the file that is shared.
        self.write_public(&identity.public)?;
        Ok(identity)
    }

    /// Write the public part of an identity.
    fn write_public(&self, public: &IdentityPublic) -> Result<()> {
        let path = self.public_path(&public.name);
        let document = serde_json::json!({
            "name": public.name,
            "identifier": public.identifier(),
            "fingerprint": public.fingerprint(),
            "ed25519": hex::encode(public.ed25519),
            "x25519": hex::encode(public.x25519),
            "mlkem": hex::encode(&public.mlkem),
        });
        let text = serde_json::to_string_pretty(&document)
            .map_err(|e| Error::Other(format!("cannot serialise the public identity: {e}")))?;
        crate::util::atomic_write(&path, text.as_bytes())?;
        crate::util::set_public_permissions(&path)?;
        Ok(())
    }

    /// Load an identity by name.
    ///
    /// When the identity is encrypted, the passphrase is asked on the
    /// terminal, or read from the environment.
    pub fn load(&self, name: &str) -> Result<Identity> {
        let path = self.identity_path(name);
        let text = crate::util::read_to_string(&path)
            .map_err(|_| Error::NotFound(format!("no identity named {name}")))?;

        // A file may hold a record, or an envelope.
        let record = match serde_json::from_str::<IdentityRecord>(&text) {
            Ok(record) => record,
            Err(_) => {
                let envelope: Envelope = serde_json::from_str(&text).map_err(|e| {
                    Error::Other(format!("invalid identity file {}: {e}", path.display()))
                })?;
                let passphrase = read_passphrase(name)?;
                open(&envelope, &passphrase)?
            }
        };
        Identity::from_record(&record)
    }

    /// List the identities of the store.
    pub fn list(&self) -> Result<Vec<IdentityPublic>> {
        let mut identities = Vec::new();
        if !self.root.exists() {
            return Ok(identities);
        }
        for entry in
            std::fs::read_dir(&self.root).map_err(|e| Error::io("cannot list the identities", e))?
        {
            let entry = entry.map_err(|e| Error::io("cannot list the identities", e))?;
            let path = entry.path();
            if path.extension().and_then(|e| e.to_str()) != Some("identity") {
                continue;
            }
            if let Ok(identity) = self.load(&path.file_stem().unwrap_or_default().to_string_lossy())
            {
                identities.push(identity.public.clone());
            }
        }
        Ok(identities)
    }

    /// Delete an identity.
    pub fn delete(&self, name: &str) -> Result<()> {
        let path = self.identity_path(name);
        if !path.exists() {
            return Err(Error::NotFound(format!("no identity named {name}")));
        }
        std::fs::remove_file(&path).map_err(|e| Error::io("cannot delete the identity", e))?;
        Ok(())
    }

    /// Export an identity to a file, optionally encrypted with a passphrase.
    pub fn export(&self, name: &str, destination: &Path, passphrase: Option<&str>) -> Result<()> {
        let identity = self.load(name)?;
        let record = identity.to_record();

        match passphrase {
            None => {
                let text = serde_json::to_string_pretty(&record)
                    .map_err(|e| Error::Other(format!("cannot serialise the identity: {e}")))?;
                crate::util::atomic_write(destination, text.as_bytes())?;
            }
            Some(passphrase) => {
                let envelope = seal(&record, passphrase)?;
                let text = serde_json::to_string_pretty(&envelope)
                    .map_err(|e| Error::Other(format!("cannot serialise the envelope: {e}")))?;
                crate::util::atomic_write(destination, text.as_bytes())?;
            }
        }
        crate::util::set_private_permissions(destination)?;
        Ok(())
    }

    /// Import an identity from a file.
    pub fn import(&self, source: &Path) -> Result<Identity> {
        let text = crate::util::read_to_string(source)?;
        let record: IdentityRecord = match serde_json::from_str(&text) {
            Ok(record) => record,
            Err(_) => {
                let envelope: Envelope = serde_json::from_str(&text).map_err(|e| {
                    Error::Other(format!(
                        "the file is neither an identity nor an envelope: {e}"
                    ))
                })?;
                return Err(Error::security(format!(
                    "the identity is encrypted: a passphrase is required ({})",
                    envelope.kdf.algorithm
                )));
            }
        };
        let identity = Identity::from_record(&record)?;
        let name = identity.public.name.clone();
        let serialised = serde_json::to_string_pretty(&identity.to_record())
            .map_err(|e| Error::Other(format!("cannot serialise the identity: {e}")))?;
        crate::util::ensure_private_dir(&self.root)?;
        crate::util::atomic_write(&self.identity_path(&name), serialised.as_bytes())?;
        Ok(identity)
    }

    /// Import an encrypted identity with a passphrase.
    pub fn import_encrypted(&self, source: &Path, passphrase: &str) -> Result<Identity> {
        let text = crate::util::read_to_string(source)?;
        let envelope: Envelope = serde_json::from_str(&text)
            .map_err(|e| Error::Other(format!("the file is not an encrypted identity: {e}")))?;
        let record = open(&envelope, passphrase)?;
        let identity = Identity::from_record(&record)?;
        let name = identity.public.name.clone();
        let serialised = serde_json::to_string_pretty(&identity.to_record())
            .map_err(|e| Error::Other(format!("cannot serialise the identity: {e}")))?;
        crate::util::ensure_private_dir(&self.root)?;
        crate::util::atomic_write(&self.identity_path(&name), serialised.as_bytes())?;
        Ok(identity)
    }

    /// The contacts of the store.
    ///
    /// The book is a TOML document, that the user may read and edit. The
    /// legacy JSON book is migrated on the first read.
    pub fn contacts(&self) -> Result<ContactBook> {
        let path = self.contacts_path();
        if !path.exists() {
            return Ok(self.migrate_contacts());
        }
        let text = crate::util::read_to_string(&path)?;
        ContactBook::from_toml(&text)
    }

    /// Migrate the legacy JSON contact book, when it exists.
    fn migrate_contacts(&self) -> ContactBook {
        let legacy = self.root.join("contacts.json");
        if !legacy.exists() {
            return ContactBook::default();
        }
        let book = crate::util::read_to_string(&legacy)
            .ok()
            .and_then(|text| serde_json::from_str::<ContactBook>(&text).ok())
            .unwrap_or_default();
        let _ = self.save_contacts(&book);
        book
    }

    /// Save the contacts of the store.
    pub fn save_contacts(&self, contacts: &ContactBook) -> Result<()> {
        let text = contacts.to_toml()?;
        crate::util::ensure_private_dir(
            self.contacts_path()
                .parent()
                .unwrap_or_else(|| std::path::Path::new(".")),
        )?;
        crate::util::atomic_write(&self.contacts_path(), text.as_bytes())?;
        crate::util::set_private_permissions(&self.contacts_path())?;
        Ok(())
    }

    /// Add a contact.
    ///
    /// The alias of a contact must be unique inside the book: an alias that
    /// designates two contacts cannot be resolved. The display name of a
    /// contact is **not** unique — two people may share a name, and the
    /// fingerprint is what tells them apart.
    pub fn add_contact(&self, public: IdentityPublic, nickname: Option<String>) -> Result<()> {
        self.add_certified_contact(public, nickname, None)
    }

    /// Add a contact that was certified by an organisation.
    pub fn add_certified_contact(
        &self,
        public: IdentityPublic,
        nickname: Option<String>,
        certified_by: Option<String>,
    ) -> Result<()> {
        let mut contacts = self.contacts()?;
        let fingerprint = public.fingerprint();

        // The display name of a contact is **not** unique: two people may
        // share it. The alias is what is unique, and it is the alias that
        // detects the change of a key.

        // An alias that designates another key is a security event: the
        // peer that was known under this alias has changed. It is the
        // behaviour of `known_hosts`.
        if let Some(nickname) = &nickname
            && let Some(existing) = contacts
                .by_nickname(nickname)
                .into_iter()
                .find(|contact| contact.public.fingerprint() != fingerprint)
        {
            return Err(Error::identity_changed(format!(
                "the fingerprint of {nickname:?} changed!\n  old: {}\n  new: {}\n  the peer \
                 may have been replaced, or the key was rotated: verify it again before \
                 using it",
                existing.public.fingerprint(),
                fingerprint
            )));
        }
        contacts.add_certified(public, nickname, certified_by);
        self.save_contacts(&contacts)
    }

    /// Add an alias to a contact that is already known.
    pub fn add_alias(&self, identifier: &str, alias: &str) -> Result<()> {
        let mut contacts = self.contacts()?;
        let contact = contacts.resolve(identifier)?.clone();
        if contacts
            .by_nickname(alias)
            .iter()
            .any(|contact| contact.public.fingerprint() != contact.public.fingerprint())
        {
            return Err(Error::identity_changed(format!(
                "the fingerprint of {alias:?} changed!\n  the alias now designates another key: \
                 verify it again before using it"
            )));
        }
        let fingerprint = contact.public.fingerprint();
        if let Some(entry) = contacts.contacts.get_mut(&fingerprint)
            && !entry.aliases.iter().any(|value| value == alias)
        {
            entry.aliases.push(alias.to_string());
        }
        self.save_contacts(&contacts)
    }

    /// Remove a contact, or one of its aliases.
    pub fn remove_contact(&self, query: &str) -> Result<bool> {
        let mut contacts = self.contacts()?;
        let contact = contacts.resolve(query)?.clone();
        let fingerprint = contact.public.fingerprint();
        let removed = contacts.contacts.remove(&fingerprint);
        self.save_contacts(&contacts)?;
        Ok(removed.is_some())
    }

    /// Mark a contact as verified.
    pub fn verify_contact(&self, identifier: &str, method: &str) -> Result<bool> {
        let mut contacts = self.contacts()?;
        let updated = contacts.verify(identifier, method);
        self.save_contacts(&contacts)?;
        Ok(updated)
    }
}

/// Validate the display name of an identity.
///
/// The name is short, lowercase, and holds no separator that could be
/// confused with the identifier: `a-z`, `0-9`, `_` and `-`, up to 32
/// characters.
pub fn validate_name(name: &str) -> Result<String> {
    let name = name.trim();
    if name.is_empty() {
        return Err(Error::usage("the name of the identity is empty"));
    }
    if name.len() > 32 {
        return Err(Error::usage(
            "the name of the identity is longer than 32 characters",
        ));
    }
    if !name
        .chars()
        .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_' || c == '-')
    {
        return Err(Error::usage(
            "invalid name: only the lowercase letters, the digits, the underscore \
             and the dash are allowed, up to 32 characters",
        ));
    }
    Ok(name.to_string())
}

/// Read the passphrase of an identity that is being created.
///
/// The passphrase is asked twice, so that a typo is caught before the
/// identity is written.
pub fn read_passphrase_for_creation() -> Result<String> {
    let first = read_passphrase("the new identity")?;
    let second = read_passphrase("the new identity")?;
    if first != second {
        return Err(Error::usage("the two passphrases do not match"));
    }
    if first.is_empty() {
        return Err(Error::usage("the passphrase of the identity is empty"));
    }
    Ok(first)
}

/// Read the passphrase of an encrypted identity.
///
/// The passphrase comes from the environment when it is set, otherwise it
/// is asked on the terminal. It is never written to the disk.
pub fn read_passphrase(name: &str) -> Result<String> {
    if let Some(passphrase) = std::env::var_os(crate::cli::firstrun::PASSPHRASE_ENV) {
        let passphrase = passphrase.to_string_lossy().to_string();
        if !passphrase.is_empty() {
            return Ok(passphrase);
        }
    }

    use std::io::Write;
    eprint!("passphrase for {name}: ");
    std::io::stderr().flush().ok();
    let mut passphrase = String::new();
    std::io::stdin()
        .read_line(&mut passphrase)
        .map_err(|e| Error::io("cannot read the passphrase", e))?;
    Ok(passphrase.trim_end_matches(['\r', '\n']).to_string())
}

/// Encrypt an identity record with a passphrase.
pub fn seal(record: &IdentityRecord, passphrase: &str) -> Result<Envelope> {
    let params = KdfParams::default();
    let salt = crate::crypto::random::random_array::<16>();
    let nonce = crate::crypto::random::random_array::<12>();

    let key = derive_key(passphrase, &salt, &params)?;
    let plaintext = serde_json::to_vec(record)
        .map_err(|e| Error::Other(format!("cannot serialise the identity: {e}")))?;

    let cipher =
        crate::crypto::aead::Aead::from_bytes(crate::crypto::aead::AeadAlgorithm::Aes256Gcm, key);
    let ciphertext = cipher.encrypt(&nonce, b"accesspq identity v1", &plaintext)?;

    Ok(Envelope {
        version: ENVELOPE_VERSION,
        kdf: params,
        salt: hex::encode(salt),
        nonce: hex::encode(nonce),
        cipher: "aes-256-gcm".to_string(),
        ciphertext: hex::encode(ciphertext),
    })
}

/// Decrypt an identity record with a passphrase.
pub fn open(envelope: &Envelope, passphrase: &str) -> Result<IdentityRecord> {
    if envelope.version != ENVELOPE_VERSION {
        return Err(Error::crypto(format!(
            "unsupported envelope version {}",
            envelope.version
        )));
    }
    let salt = hex::decode(&envelope.salt)
        .map_err(|_| Error::crypto("invalid salt in the envelope".to_string()))?;
    let nonce = hex::decode(&envelope.nonce)
        .map_err(|_| Error::crypto("invalid nonce in the envelope".to_string()))?;
    let ciphertext = hex::decode(&envelope.ciphertext)
        .map_err(|_| Error::crypto("invalid ciphertext in the envelope".to_string()))?;
    if nonce.len() != 12 {
        return Err(Error::crypto("invalid nonce length".to_string()));
    }

    let key = derive_key(passphrase, &salt, &envelope.kdf)?;
    let mut nonce_array = [0u8; 12];
    nonce_array.copy_from_slice(&nonce);

    let cipher =
        crate::crypto::aead::Aead::from_bytes(crate::crypto::aead::AeadAlgorithm::Aes256Gcm, key);
    let plaintext = cipher
        .decrypt(&nonce_array, b"accesspq identity v1", &ciphertext)
        .map_err(|_| Error::security("the passphrase is wrong, or the file was modified"))?;

    serde_json::from_slice(&plaintext)
        .map_err(|e| Error::Other(format!("invalid identity in the envelope: {e}")))
}

/// Derive the encryption key from a passphrase.
fn derive_key(passphrase: &str, salt: &[u8], _params: &KdfParams) -> Result<[u8; 32]> {
    use argon2::Argon2;

    let argon2 = Argon2::default();
    let mut key = [0u8; 32];
    argon2
        .hash_password_into(passphrase.as_bytes(), salt, &mut key)
        .map_err(|e| Error::crypto(format!("cannot derive the key: {e}")))?;
    Ok(key)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn identities_are_stored_and_reloaded() {
        let dir = tempfile::tempdir().unwrap();
        let store = IdentityStore::open(dir.path()).unwrap();
        let identity = store.create("alice").unwrap();
        let loaded = store.load("alice").unwrap();
        assert_eq!(loaded.public, identity.public);
        assert_eq!(store.list().unwrap().len(), 1);
    }

    #[test]
    fn an_identity_is_never_replaced_silently() {
        let dir = tempfile::tempdir().unwrap();
        let store = IdentityStore::open(dir.path()).unwrap();
        let first = store.create("alice").unwrap();

        // The creation refuses to replace the identity.
        let error = store.create("alice").unwrap_err().to_string();
        assert!(error.contains("already exists"), "{error}");

        // The keys are untouched.
        let loaded = store.load("alice").unwrap();
        assert_eq!(loaded.public, first.public);

        // The replacement is explicit.
        let second = store.create_with("alice", true).unwrap();
        assert_ne!(second.public.fingerprint(), first.public.fingerprint());
        assert_eq!(store.list().unwrap().len(), 1);
    }

    #[test]
    fn an_alias_cannot_designate_two_contacts() {
        let dir = tempfile::tempdir().unwrap();
        let store = IdentityStore::open(dir.path()).unwrap();
        let alice = store.create("alice").unwrap();
        let bob = store.create("bob").unwrap();

        store
            .add_contact(alice.public.clone(), Some("Work".to_string()))
            .unwrap();

        // The same nickname cannot be taken by another contact.
        let error = store
            .add_contact(bob.public.clone(), Some("Work".to_string()))
            .unwrap_err()
            .to_string();
        // The alias now designates another key: it is a security event,
        // not a usage error.
        assert!(error.contains("fingerprint"), "{error}");

        // The contact itself may be added again with its nickname.
        store
            .add_contact(alice.public.clone(), Some("Work".to_string()))
            .unwrap();

        // The display name is not unique: two contacts may share it.
        let first = Identity::generate("carol").unwrap();
        let second = Identity::generate("carol").unwrap();
        store.add_contact(first.public.clone(), None).unwrap();
        store.add_contact(second.public.clone(), None).unwrap();
        let contacts = store.contacts().unwrap();
        assert_eq!(contacts.by_name("carol").len(), 2);
    }

    #[test]
    fn an_encrypted_identity_holds_an_envelope() {
        let dir = tempfile::tempdir().unwrap();
        let store = IdentityStore::open(dir.path()).unwrap();
        store.create_encrypted("alice", "a passphrase").unwrap();

        let path = dir.path().join("alice.identity");
        let content = std::fs::read_to_string(&path).unwrap();
        assert!(content.contains("ciphertext"));
        assert!(!content.contains("ed25519_secret"));

        // The envelope is opened with the right passphrase.
        let envelope: Envelope = serde_json::from_str(&content).unwrap();
        let record = open(&envelope, "a passphrase").unwrap();
        assert_eq!(record.public.name, "alice");

        // And it is refused with the wrong one.
        assert!(open(&envelope, "another passphrase").is_err());
    }

    #[test]
    fn the_public_part_is_written_beside_the_identity() {
        let dir = tempfile::tempdir().unwrap();
        let store = IdentityStore::open(dir.path()).unwrap();
        let identity = store.create("alice").unwrap();

        let path = dir.path().join("alice.pub");
        assert!(path.exists());
        assert_eq!(crate::util::permission_mode(&path), Some(0o644));

        let document = std::fs::read_to_string(&path).unwrap();
        assert!(document.contains(&identity.public.identifier()));
        // The public file holds no secret.
        assert!(!document.contains("ed25519_secret"));
    }

    #[test]
    fn the_contact_book_is_a_toml_document() {
        let dir = tempfile::tempdir().unwrap();
        let store = IdentityStore::open(dir.path()).unwrap();
        let alice = store.create("alice").unwrap();
        let bob = store.create("bob").unwrap();

        store
            .add_contact(bob.public.clone(), Some("Bob (work)".to_string()))
            .unwrap();

        let path = store.contacts_path();
        let text = std::fs::read_to_string(&path).unwrap();
        assert!(text.contains("[[contacts]]"));
        assert!(text.contains("aliases = [\"Bob (work)\"]"));
        assert!(text.contains(&bob.public.identifier()));

        // The book is reloaded without any loss.
        let contacts = store.contacts().unwrap();
        assert_eq!(contacts.len(), 1);
        let contact = contacts.get(&bob.public.fingerprint()).unwrap();
        assert_eq!(contact.aliases, vec!["Bob (work)".to_string()]);
        assert_eq!(contact.public, bob.public);
        // The book holds the public part of the identity, and nothing more.
        assert_ne!(contact.public, alice.public);
    }

    #[test]
    fn an_alias_that_changes_key_is_a_security_event() {
        let dir = tempfile::tempdir().unwrap();
        let store = IdentityStore::open(dir.path()).unwrap();
        let first = Identity::generate("bob").unwrap();
        let second = Identity::generate("bob").unwrap();

        store
            .add_contact(first.public.clone(), Some("Bob (work)".to_string()))
            .unwrap();

        // The same alias, another key: the tool refuses, like known_hosts.
        let error = store
            .add_contact(second.public.clone(), Some("Bob (work)".to_string()))
            .unwrap_err();
        assert!(matches!(error, Error::IdentityChanged(_)), "{error}");
    }

    #[test]
    fn the_identity_file_is_private() {
        let dir = tempfile::tempdir().unwrap();
        let store = IdentityStore::open(dir.path()).unwrap();
        store.create("alice").unwrap();
        let path = dir.path().join("alice.identity");
        assert_eq!(crate::util::permission_mode(&path), Some(0o600));
    }

    #[test]
    fn identities_roundtrip_through_an_export() {
        let dir = tempfile::tempdir().unwrap();
        let store = IdentityStore::open(dir.path()).unwrap();
        let identity = store.create("alice").unwrap();
        let export = dir.path().join("alice.identity");
        store.export("alice", &export, None).unwrap();

        let other = IdentityStore::open(&dir.path().join("other")).unwrap();
        let imported = other.import(&export).unwrap();
        assert_eq!(imported.public, identity.public);
    }

    #[test]
    fn encrypted_identities_need_the_right_passphrase() {
        let dir = tempfile::tempdir().unwrap();
        let store = IdentityStore::open(dir.path()).unwrap();
        let identity = store.create("alice").unwrap();
        let export = dir.path().join("alice.enc");
        store
            .export("alice", &export, Some("correct horse"))
            .unwrap();

        let other = IdentityStore::open(&dir.path().join("other")).unwrap();
        assert!(other.import(&export).is_err());
        assert!(other.import_encrypted(&export, "wrong").is_err());
        let imported = other.import_encrypted(&export, "correct horse").unwrap();
        assert_eq!(imported.public, identity.public);
    }

    #[test]
    fn the_contact_book_is_persisted() {
        let dir = tempfile::tempdir().unwrap();
        let store = IdentityStore::open(dir.path()).unwrap();
        let contact = Identity::generate("bob").unwrap();
        store
            .add_contact(contact.public.clone(), Some("Bob".into()))
            .unwrap();
        let contacts = store.contacts().unwrap();
        assert_eq!(contacts.len(), 1);
        assert!(
            store
                .verify_contact(&contact.public.identifier(), "sas")
                .unwrap()
        );
    }
}
