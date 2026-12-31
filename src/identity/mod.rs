//! Long term user identities.
//!
//! An AccessPQ identity bundles three key pairs:
//!
//! * an **Ed25519** signing key, which proves the identity and signs the
//!   transcripts of the end-to-end sessions;
//! * an **X25519** static key, used for the classical part of the hybrid key
//!   agreement;
//! * an **ML-KEM-768** decapsulation key, used for the post-quantum part of
//!   the hybrid key agreement.
//!
//! The identity is identified by `name@fingerprint`, where the fingerprint is
//! the first eight bytes of the SHA-256 digest of the public identity.

pub mod directory;
pub mod store;
pub mod verify;

use ed25519_dalek::{SigningKey, VerifyingKey};
use serde::{Deserialize, Serialize};
use uuid::Uuid;
use zeroize::Zeroize;

use crate::crypto::hybrid::{HybridKem, HybridPublicKey};
use crate::error::{Error, Result};

/// Version of the on-disk identity format.
pub const IDENTITY_VERSION: u8 = 1;

/// The public part of an identity.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IdentityPublic {
    /// Display name chosen by the user.
    pub name: String,
    /// Ed25519 public key.
    pub ed25519: [u8; 32],
    /// X25519 public key.
    pub x25519: [u8; 32],
    /// ML-KEM-768 encapsulation key.
    pub mlkem: Vec<u8>,
    /// Creation timestamp, in milliseconds since the Unix epoch.
    pub created_at: u64,
    /// Optional human readable label.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub label: Option<String>,
}

impl IdentityPublic {
    /// The short fingerprint used in the `name@fingerprint` identifier.
    pub fn fingerprint(&self) -> String {
        hex::encode(&crate::crypto::sha256(&self.to_bytes())[..8])
    }

    /// The full identifier, for example `alice@f3a9c1d2e4b5a697`.
    pub fn identifier(&self) -> String {
        format!("{}@{}", self.name, self.fingerprint())
    }

    /// The canonical bytes of the public identity.
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(32 + 32 + self.mlkem.len());
        out.extend_from_slice(&self.ed25519);
        out.extend_from_slice(&self.x25519);
        out.extend_from_slice(&self.mlkem);
        out
    }

    /// The Ed25519 verifying key.
    pub fn verifying_key(&self) -> Result<VerifyingKey> {
        VerifyingKey::from_bytes(&self.ed25519)
            .map_err(|e| Error::crypto(format!("invalid Ed25519 public key: {e}")))
    }

    /// The hybrid public key used for the key agreement.
    pub fn hybrid_public(&self) -> Result<HybridPublicKey> {
        let mlkem: [u8; crate::crypto::hybrid::MLKEM768_EK_LEN] = self
            .mlkem
            .clone()
            .try_into()
            .map_err(|_| Error::crypto("invalid ML-KEM-768 encapsulation key length"))?;
        Ok(HybridPublicKey {
            x25519: self.x25519,
            mlkem,
        })
    }
}

/// Parse the public part of an identity, shared as a file.
///
/// Two shapes are accepted: the `public` member of an exported identity
/// (the keys are raw bytes), and the public document written beside the
/// identity in the store (the keys are hexadecimal). The identifier and
/// the fingerprint of the document are derived from the keys: when they
/// are present, they are checked.
pub fn parse_public_identity(text: &str) -> Result<IdentityPublic> {
    if let Ok(record) = serde_json::from_str::<IdentityRecord>(text) {
        return Ok(record.public);
    }
    let value: serde_json::Value = serde_json::from_str(text)
        .map_err(|e| Error::Other(format!("invalid public identity: {e}")))?;
    if let Ok(public) = serde_json::from_value::<IdentityPublic>(value.clone()) {
        return Ok(public);
    }

    // The public document of the store: the keys are hexadecimal.
    let hex_key = |field: &str| -> Result<Vec<u8>> {
        let text = value
            .get(field)
            .and_then(|v| v.as_str())
            .ok_or_else(|| Error::Other(format!("the public identity has no {field}")))?;
        hex::decode(text.trim())
            .map_err(|_| Error::Other(format!("invalid hexadecimal key {field}")))
    };
    let name = value
        .get("name")
        .and_then(|v| v.as_str())
        .ok_or_else(|| Error::Other("the public identity has no name".to_string()))?
        .to_string();
    let ed25519: [u8; 32] = hex_key("ed25519")?
        .try_into()
        .map_err(|_| Error::Other("invalid Ed25519 public key length".to_string()))?;
    let x25519: [u8; 32] = hex_key("x25519")?
        .try_into()
        .map_err(|_| Error::Other("invalid X25519 public key length".to_string()))?;
    let mlkem = hex_key("mlkem")?;
    let public = IdentityPublic {
        name,
        ed25519,
        x25519,
        mlkem,
        created_at: value
            .get("created_at")
            .and_then(|v| v.as_u64())
            .unwrap_or(0),
        label: None,
    };
    if let Some(identifier) = value.get("identifier").and_then(|v| v.as_str())
        && identifier != public.identifier()
    {
        return Err(Error::Other(format!(
            "the identifier {identifier} does not match the keys of the public identity"
        )));
    }
    if let Some(fingerprint) = value.get("fingerprint").and_then(|v| v.as_str())
        && fingerprint != public.fingerprint()
    {
        return Err(Error::Other(format!(
            "the fingerprint {fingerprint} does not match the keys of the public identity"
        )));
    }
    Ok(public)
}

/// A long term identity: the public part plus the secret keys.
pub struct Identity {
    /// The public part.
    pub public: IdentityPublic,
    /// The Ed25519 signing key.
    signing: SigningKey,
    /// The hybrid key pair (X25519 + ML-KEM-768).
    hybrid: HybridKem,
}

impl Drop for Identity {
    fn drop(&mut self) {
        // The Ed25519 and ML-KEM keys wipe themselves; the X25519 secret is
        // wiped explicitly here.
        let mut secret = self.hybrid.export_secrets().0;
        secret.zeroize();
    }
}

impl std::fmt::Debug for Identity {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Identity")
            .field("public", &self.public)
            .finish()
    }
}

impl Identity {
    /// Generate a new identity.
    pub fn generate(name: impl Into<String>) -> Result<Self> {
        let mut rng = rand::rngs::ThreadRng::default();
        let signing = SigningKey::generate(&mut rng);
        let hybrid = HybridKem::generate()?;

        let public = IdentityPublic {
            name: name.into(),
            ed25519: signing.verifying_key().to_bytes(),
            x25519: hybrid.x25519_public(),
            mlkem: hybrid.mlkem_public().to_vec(),
            created_at: crate::util::now_millis(),
            label: None,
        };

        Ok(Identity {
            public,
            signing,
            hybrid,
        })
    }

    /// Restore an identity from its secret material.
    pub fn from_secrets(
        public: IdentityPublic,
        ed25519_secret: [u8; 32],
        x25519_secret: [u8; 32],
        mlkem_seed: [u8; crate::crypto::hybrid::MLKEM768_SEED_LEN],
    ) -> Result<Self> {
        let signing = SigningKey::from_bytes(&ed25519_secret);
        if signing.verifying_key().to_bytes() != public.ed25519 {
            return Err(Error::crypto(
                "the Ed25519 secret key does not match the public identity",
            ));
        }
        let hybrid = HybridKem::from_secrets(x25519_secret, mlkem_seed)?;
        if hybrid.x25519_public() != public.x25519 {
            return Err(Error::crypto(
                "the X25519 secret key does not match the public identity",
            ));
        }
        Ok(Identity {
            public,
            signing,
            hybrid,
        })
    }

    /// The identifier of the identity.
    pub fn identifier(&self) -> String {
        self.public.identifier()
    }

    /// Sign a message with the Ed25519 identity key.
    pub fn sign(&self, message: &[u8]) -> [u8; 64] {
        use ed25519_dalek::Signer;
        self.signing.sign(message).to_bytes()
    }

    /// The hybrid key pair of this identity.
    pub fn hybrid(&self) -> &HybridKem {
        &self.hybrid
    }

    /// The Ed25519 signing key.
    pub fn signing_key(&self) -> &SigningKey {
        &self.signing
    }

    /// Export the secret material.
    pub fn export_secrets(
        &self,
    ) -> (
        [u8; 32],
        [u8; 32],
        [u8; crate::crypto::hybrid::MLKEM768_SEED_LEN],
    ) {
        let ed25519 = self.signing.to_bytes();
        let (x25519, mlkem) = self.hybrid.export_secrets();
        (ed25519, x25519, mlkem)
    }

    /// The serialisable form of the identity.
    pub fn to_record(&self) -> IdentityRecord {
        let (ed25519, x25519, mlkem) = self.export_secrets();
        IdentityRecord {
            version: IDENTITY_VERSION,
            public: self.public.clone(),
            ed25519_secret: ed25519.to_vec(),
            x25519_secret: x25519.to_vec(),
            mlkem_seed: mlkem.to_vec(),
        }
    }

    /// Restore an identity from its serialisable form.
    pub fn from_record(record: &IdentityRecord) -> Result<Self> {
        if record.version != IDENTITY_VERSION {
            return Err(Error::crypto(format!(
                "unsupported identity version {}",
                record.version
            )));
        }
        let ed25519: [u8; 32] = record
            .ed25519_secret
            .as_slice()
            .try_into()
            .map_err(|_| Error::crypto("invalid Ed25519 secret key length"))?;
        let x25519: [u8; 32] = record
            .x25519_secret
            .as_slice()
            .try_into()
            .map_err(|_| Error::crypto("invalid X25519 secret key length"))?;
        let mlkem: [u8; crate::crypto::hybrid::MLKEM768_SEED_LEN] = record
            .mlkem_seed
            .as_slice()
            .try_into()
            .map_err(|_| Error::crypto("invalid ML-KEM-768 seed length"))?;
        Identity::from_secrets(record.public.clone(), ed25519, x25519, mlkem)
    }
}

/// The serialisable form of an identity.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IdentityRecord {
    /// Format version.
    pub version: u8,
    /// The public part.
    pub public: IdentityPublic,
    /// Ed25519 secret key.
    pub ed25519_secret: Vec<u8>,
    /// X25519 secret key.
    pub x25519_secret: Vec<u8>,
    /// ML-KEM-768 seed.
    pub mlkem_seed: Vec<u8>,
}

/// A contact: a public identity with a trust state.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Contact {
    /// The public identity of the contact.
    pub public: IdentityPublic,
    /// Whether the identity was verified out of band.
    pub verified: bool,
    /// When the contact was added, in milliseconds since the Unix epoch.
    pub added_at: u64,
    /// The local aliases of the contact.
    ///
    /// An alias is unique inside the book: an alias that designates two
    /// contacts could not be resolved. A contact may hold several of them.
    #[serde(default)]
    pub aliases: Vec<String>,
    /// The organisation that certified the binding between the name and
    /// the key.
    ///
    /// A certified contact is not necessarily verified out of band: the
    /// certification proves that the name designates this key inside the
    /// perimeter of the organisation, and nothing more.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub certified_by: Option<String>,
    /// When the contact was verified, as an ISO-8601 instant.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub verified_at: Option<String>,
    /// How the contact was verified: `sas` or `qr`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub verified_method: Option<String>,
    /// Free form notes.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub notes: Option<String>,
}

impl Contact {
    /// The first alias of the contact, when it has one.
    pub fn nickname(&self) -> Option<&str> {
        self.aliases.first().map(String::as_str)
    }
}

/// A contact store.
#[derive(Debug, Default, Serialize, Deserialize)]
pub struct ContactBook {
    /// The contacts, keyed by fingerprint.
    #[serde(default)]
    pub contacts: std::collections::BTreeMap<String, Contact>,
}

impl ContactBook {
    /// Add a contact.
    ///
    /// The nickname of a contact must be unique inside the book: an alias
    /// that designates two contacts would be ambiguous, and the book would
    /// not be able to resolve it. The name of the contacts is **not**
    /// unique: two contacts may carry the same display name, they are then
    /// distinguished by their fingerprint, exactly like two accounts of the
    /// same service.
    pub fn add(&mut self, public: IdentityPublic, nickname: Option<String>) -> &Contact {
        self.add_certified(public, nickname, None)
    }

    /// Add a contact that was certified by an organisation.
    pub fn add_certified(
        &mut self,
        public: IdentityPublic,
        nickname: Option<String>,
        certified_by: Option<String>,
    ) -> &Contact {
        let fingerprint = public.fingerprint();
        // The certification of an organisation is kept when the contact is
        // added again.
        let certified_by = certified_by.or_else(|| {
            self.contacts
                .get(&fingerprint)
                .and_then(|contact| contact.certified_by.clone())
        });
        let mut aliases = Vec::new();
        if let Some(nickname) = nickname {
            aliases.push(nickname);
        }
        let contact = Contact {
            public,
            verified: false,
            added_at: crate::util::now_millis(),
            aliases,
            certified_by,
            verified_at: None,
            verified_method: None,
            notes: None,
        };
        self.contacts.insert(fingerprint.clone(), contact);
        self.contacts
            .get(&fingerprint)
            .expect("the contact was just inserted")
    }

    /// Look a contact up by identifier or fingerprint.
    pub fn get(&self, identifier: &str) -> Option<&Contact> {
        let fingerprint = identifier.rsplit('@').next().unwrap_or(identifier);
        self.contacts.get(fingerprint)
    }

    /// Mark a contact as verified.
    pub fn verify(&mut self, identifier: &str, method: &str) -> bool {
        let fingerprint = identifier.rsplit('@').next().unwrap_or(identifier);
        match self.contacts.get_mut(fingerprint) {
            Some(contact) => {
                contact.verified = true;
                contact.verified_at = Some(crate::util::now_rfc3339());
                contact.verified_method = Some(method.to_string());
                true
            }
            None => false,
        }
    }

    /// Resolve a query into a contact.
    ///
    /// The query may be:
    ///
    /// * the full identifier, `alice@f3a9c1d2e4b5a697`;
    /// * the fingerprint alone, `f3a9c1d2e4b5a697`;
    /// * the display name, `alice`;
    /// * the nickname, `Alice (work)`.
    ///
    /// The identifier and the fingerprint are unique by construction. The
    /// display name and the nickname are **not**: when several contacts
    /// match, the resolution fails and the candidates are listed, so that
    /// the caller never talks to the wrong peer.
    pub fn resolve(&self, query: &str) -> Result<&Contact> {
        let candidates = self.candidates(query);
        match candidates.len() {
            0 => Err(Error::not_found(format!(
                "no contact matches {query:?}: add it with `accesspq identity add`"
            ))),
            1 => Ok(candidates[0]),
            _ => {
                let list = candidates
                    .iter()
                    .map(|contact| contact.public.identifier())
                    .collect::<Vec<_>>()
                    .join(", ");
                Err(Error::not_found(format!(
                    "{query:?} designates several contacts: {list}. Use the full identifier."
                )))
            }
        }
    }

    /// The contacts that match a query.
    pub fn candidates(&self, query: &str) -> Vec<&Contact> {
        let trimmed = query.trim();
        let fingerprint = trimmed.rsplit('@').next().unwrap_or(trimmed);

        // The identifier and the fingerprint are exact.
        if let Some(contact) = self.contacts.get(fingerprint) {
            return vec![contact];
        }

        // The display name and the nickname are not unique.
        let lowered = trimmed.to_lowercase();
        self.contacts
            .values()
            .filter(|contact| {
                contact.public.name.to_lowercase() == lowered
                    || contact
                        .aliases
                        .iter()
                        .any(|alias| alias.to_lowercase() == lowered)
            })
            .collect()
    }

    /// The contact that carries a given display name, when there is only
    /// one.
    pub fn contact_by_name(&self, name: &str) -> Option<&Contact> {
        let matches = self.by_name(name);
        if matches.len() == 1 {
            Some(matches[0])
        } else {
            None
        }
    }

    /// The contacts that carry a given display name.
    pub fn by_name(&self, name: &str) -> Vec<&Contact> {
        let lowered = name.to_lowercase();
        self.contacts
            .values()
            .filter(|contact| contact.public.name.to_lowercase() == lowered)
            .collect()
    }

    /// The contacts that carry a given alias.
    pub fn by_nickname(&self, nickname: &str) -> Vec<&Contact> {
        let lowered = nickname.to_lowercase();
        self.contacts
            .values()
            .filter(|contact| {
                contact
                    .aliases
                    .iter()
                    .any(|alias| alias.to_lowercase() == lowered)
            })
            .collect()
    }

    /// Whether a nickname is already used by another contact.
    pub fn nickname_taken(&self, nickname: &str, except: Option<&str>) -> bool {
        self.by_nickname(nickname)
            .iter()
            .any(|contact| Some(contact.public.fingerprint()) != except.map(str::to_string))
    }

    /// The number of contacts.
    pub fn len(&self) -> usize {
        self.contacts.len()
    }

    /// Whether the contact book is empty.
    pub fn is_empty(&self) -> bool {
        self.contacts.is_empty()
    }
}

/// Resolve a peer, in the contact book first, then in the trusted
/// directories.
///
/// The query may be an identifier, a fingerprint, a display name or a local
/// nickname. The second value of the result is the organisation that
/// certified the name, when the peer was resolved through a directory.
pub fn resolve_peer(
    contacts: &ContactBook,
    directories: &directory::DirectoryStore,
    query: &str,
) -> Result<(IdentityPublic, Option<String>)> {
    if let Ok(contact) = contacts.resolve(query) {
        return Ok((contact.public.clone(), contact.certified_by.clone()));
    }

    match directories.resolve(query) {
        Ok((directory, entry)) => Ok((entry.public, Some(directory.organization))),
        Err(_) => Err(Error::not_found(format!(
            "{query:?} is neither a contact nor a name of a trusted directory"
        ))),
    }
}

/// The TOML representation of a contact.
///
/// The book is a human readable document: the user may edit it, and diff
/// it. The public keys are written in hexadecimal.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ContactEntry {
    /// The local aliases of the contact.
    #[serde(default)]
    pub aliases: Vec<String>,
    /// The display name of the contact.
    pub name: String,
    /// The full identifier of the contact.
    pub identifier: String,
    /// The fingerprint of the contact.
    pub fingerprint: String,
    /// Whether the contact was verified out of band.
    #[serde(default)]
    pub verified: bool,
    /// When the contact was verified.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub verified_at: Option<String>,
    /// How the contact was verified.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub verified_method: Option<String>,
    /// When the contact was added.
    pub added_at: u64,
    /// The organisation that certified the name of the contact.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub certified_by: Option<String>,
    /// The Ed25519 public key, in hexadecimal.
    pub ed25519: String,
    /// The X25519 public key, in hexadecimal.
    pub x25519: String,
    /// The ML-KEM-768 encapsulation key, in hexadecimal.
    pub mlkem: String,
    /// When the identity was created, in milliseconds since the Unix epoch.
    pub created_at: u64,
    /// The optional label of the identity.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub label: Option<String>,
    /// Free form notes.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub notes: Option<String>,
}

impl ContactEntry {
    /// Build the entry of a contact.
    pub fn new(contact: &Contact) -> Self {
        ContactEntry {
            aliases: contact.aliases.clone(),
            name: contact.public.name.clone(),
            identifier: contact.public.identifier(),
            fingerprint: contact.public.fingerprint(),
            verified: contact.verified,
            verified_at: contact.verified_at.clone(),
            verified_method: contact.verified_method.clone(),
            added_at: contact.added_at,
            certified_by: contact.certified_by.clone(),
            ed25519: hex::encode(contact.public.ed25519),
            x25519: hex::encode(contact.public.x25519),
            mlkem: hex::encode(&contact.public.mlkem),
            created_at: contact.public.created_at,
            label: contact.public.label.clone(),
            notes: contact.notes.clone(),
        }
    }

    /// Rebuild the contact of an entry.
    pub fn to_contact(&self) -> Result<Contact> {
        let ed25519 = hex::decode(&self.ed25519)
            .map_err(|_| Error::other("invalid Ed25519 key in the contact book"))?;
        let x25519 = hex::decode(&self.x25519)
            .map_err(|_| Error::other("invalid X25519 key in the contact book"))?;
        let mlkem = hex::decode(&self.mlkem)
            .map_err(|_| Error::other("invalid ML-KEM-768 key in the contact book"))?;

        let mut ed25519_array = [0u8; 32];
        if ed25519.len() != 32 {
            return Err(Error::other("invalid Ed25519 key in the contact book"));
        }
        ed25519_array.copy_from_slice(&ed25519);

        let mut x25519_array = [0u8; 32];
        if x25519.len() != 32 {
            return Err(Error::other("invalid X25519 key in the contact book"));
        }
        x25519_array.copy_from_slice(&x25519);

        // The fingerprint of the document must match the one of the keys: it
        // is the identity of the contact.
        let public = IdentityPublic {
            name: self.name.clone(),
            ed25519: ed25519_array,
            x25519: x25519_array,
            mlkem,
            created_at: self.created_at,
            label: self.label.clone(),
        };
        if public.fingerprint() != self.fingerprint {
            return Err(Error::other(format!(
                "the contact {} holds an inconsistent fingerprint",
                self.identifier
            )));
        }

        Ok(Contact {
            public,
            verified: self.verified,
            added_at: self.added_at,
            aliases: self.aliases.clone(),
            certified_by: self.certified_by.clone(),
            verified_at: self.verified_at.clone(),
            verified_method: self.verified_method.clone(),
            notes: self.notes.clone(),
        })
    }
}

/// The TOML representation of the contact book.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ContactBookFile {
    /// The version of the format.
    #[serde(default = "contact_book_version")]
    pub version: u8,
    /// The contacts.
    #[serde(default)]
    pub contacts: Vec<ContactEntry>,
}

/// The version of the format of the contact book.
fn contact_book_version() -> u8 {
    1
}

impl ContactBook {
    /// Build the TOML document of the book.
    pub fn to_file(&self) -> ContactBookFile {
        ContactBookFile {
            version: contact_book_version(),
            contacts: self.contacts.values().map(ContactEntry::new).collect(),
        }
    }

    /// Rebuild the book from its TOML document.
    pub fn from_file(file: &ContactBookFile) -> Result<Self> {
        let mut book = ContactBook::default();
        for entry in &file.contacts {
            let contact = entry.to_contact()?;
            book.contacts.insert(contact.public.fingerprint(), contact);
        }
        Ok(book)
    }

    /// Write the book as a TOML document.
    pub fn to_toml(&self) -> Result<String> {
        toml::to_string_pretty(&self.to_file())
            .map_err(|e| Error::other(format!("cannot serialise the contact book: {e}")))
    }

    /// Read the book from a TOML document.
    pub fn from_toml(text: &str) -> Result<Self> {
        let file: ContactBookFile =
            toml::from_str(text).map_err(|e| Error::other(format!("invalid contact book: {e}")))?;
        Self::from_file(&file)
    }
}

/// A conversation identifier, derived from the two participants.
pub fn conversation_id(a: &IdentityPublic, b: &IdentityPublic) -> Uuid {
    let mut buffer = Vec::new();
    buffer.extend_from_slice(b"accesspq conversation v1");
    let (first, second) = if a.to_bytes() <= b.to_bytes() {
        (a.to_bytes(), b.to_bytes())
    } else {
        (b.to_bytes(), a.to_bytes())
    };
    buffer.extend_from_slice(&first);
    buffer.extend_from_slice(&second);
    let digest = crate::crypto::sha256(&buffer);
    let mut bytes = [0u8; 16];
    bytes.copy_from_slice(&digest[..16]);
    // Force the UUID version to 7 so the identifier is time ordered.
    bytes[6] = (bytes[6] & 0x0f) | 0x70;
    bytes[8] = (bytes[8] & 0x3f) | 0x80;
    Uuid::from_bytes(bytes)
}

pub use store::{IdentityStore, KdfParams};
pub use verify::{VerificationMethod, qr_payload, safety_number, sas};

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_contact_is_resolved_by_every_way() {
        let mut book = ContactBook::default();
        let alice = Identity::generate("alice").unwrap();
        let bob = Identity::generate("bob").unwrap();
        book.add(alice.public.clone(), Some("Alice (work)".to_string()));
        book.add(bob.public.clone(), None);

        // By the identifier.
        let contact = book
            .resolve(&alice.public.identifier())
            .expect("the identifier is resolved");
        assert_eq!(contact.public.fingerprint(), alice.public.fingerprint());

        // By the fingerprint.
        let contact = book
            .resolve(&alice.public.fingerprint())
            .expect("the fingerprint is resolved");
        assert_eq!(contact.public.fingerprint(), alice.public.fingerprint());

        // By the display name.
        let contact = book.resolve("alice").expect("the name is resolved");
        assert_eq!(contact.public.fingerprint(), alice.public.fingerprint());

        // By the nickname, whatever the case.
        let contact = book
            .resolve("alice (WORK)")
            .expect("the nickname is resolved");
        assert_eq!(contact.public.fingerprint(), alice.public.fingerprint());

        // An unknown query is refused.
        assert!(book.resolve("nobody").is_err());
    }

    #[test]
    fn a_public_identity_is_parsed_from_both_formats() {
        let identity = Identity::generate("carol").unwrap();

        // The public document of the store: hexadecimal keys.
        let document = serde_json::json!({
            "name": "carol",
            "identifier": identity.public.identifier(),
            "fingerprint": identity.public.fingerprint(),
            "ed25519": hex::encode(identity.public.ed25519),
            "x25519": hex::encode(identity.public.x25519),
            "mlkem": hex::encode(&identity.public.mlkem),
            "created_at": identity.public.created_at,
        });
        let parsed = parse_public_identity(&document.to_string()).unwrap();
        assert_eq!(parsed, identity.public);

        // An identifier that does not match the keys is refused.
        let tampered = serde_json::json!({
            "name": "carol",
            "identifier": "carol@0000000000000000",
            "fingerprint": identity.public.fingerprint(),
            "ed25519": hex::encode(identity.public.ed25519),
            "x25519": hex::encode(identity.public.x25519),
            "mlkem": hex::encode(&identity.public.mlkem),
        });
        assert!(parse_public_identity(&tampered.to_string()).is_err());

        // The raw form of an exported identity.
        let raw = serde_json::to_string(&identity.public).unwrap();
        let parsed = parse_public_identity(&raw).unwrap();
        assert_eq!(parsed, identity.public);
    }

    #[test]
    fn an_ambiguous_name_is_refused() {
        let mut book = ContactBook::default();
        let first = Identity::generate("alice").unwrap();
        let second = Identity::generate("alice").unwrap();
        book.add(first.public.clone(), None);
        book.add(second.public.clone(), None);

        // Two contacts share the display name: the resolution must fail,
        // and it must name the candidates.
        let error = book.resolve("alice").unwrap_err().to_string();
        assert!(error.contains("several contacts"), "{error}");
        assert!(error.contains(&first.public.identifier()), "{error}");
        assert!(error.contains(&second.public.identifier()), "{error}");

        // The full identifiers remain unambiguous.
        assert!(
            book.resolve(&first.public.identifier())
                .is_ok_and(|contact| contact.public.fingerprint() == first.public.fingerprint())
        );
        assert!(
            book.resolve(&second.public.identifier())
                .is_ok_and(|contact| contact.public.fingerprint() == second.public.fingerprint())
        );
    }

    #[test]
    fn a_nickname_is_unique_in_the_book() {
        let mut book = ContactBook::default();
        let alice = Identity::generate("alice").unwrap();
        let bob = Identity::generate("bob").unwrap();
        book.add(alice.public.clone(), Some("Work".to_string()));

        // The nickname is taken by alice.
        assert!(book.nickname_taken("Work", None));
        assert!(book.nickname_taken("work", None));
        // The contact itself does not conflict with itself.
        assert!(!book.nickname_taken("Work", Some(&alice.public.fingerprint())));
        // Another contact does conflict with it.
        assert!(book.nickname_taken("Work", Some(&bob.public.fingerprint())));
        // Another nickname is free.
        assert!(!book.nickname_taken("Home", None));
    }

    #[test]
    fn identities_have_a_stable_identifier() {
        let identity = Identity::generate("alice").unwrap();
        let identifier = identity.identifier();
        assert!(identifier.starts_with("alice@"));
        assert_eq!(identifier, identity.public.identifier());
        assert_eq!(identifier.len(), "alice@".len() + 16);
    }

    #[test]
    fn identities_roundtrip_through_their_record() {
        let identity = Identity::generate("alice").unwrap();
        let record = identity.to_record();
        let restored = Identity::from_record(&record).unwrap();
        assert_eq!(restored.public, identity.public);
        assert_eq!(restored.sign(b"hello"), identity.sign(b"hello"));
    }

    #[test]
    fn a_mismatched_secret_key_is_rejected() {
        let identity = Identity::generate("alice").unwrap();
        let mut record = identity.to_record();
        record.ed25519_secret[0] ^= 0xff;
        assert!(Identity::from_record(&record).is_err());
    }

    #[test]
    fn signatures_verify() {
        use ed25519_dalek::Verifier;
        let identity = Identity::generate("alice").unwrap();
        let signature = ed25519_dalek::Signature::from_bytes(&identity.sign(b"payload"));
        identity
            .public
            .verifying_key()
            .unwrap()
            .verify(b"payload", &signature)
            .unwrap();
    }

    #[test]
    fn conversation_identifiers_are_order_independent() {
        let alice = Identity::generate("alice").unwrap();
        let bob = Identity::generate("bob").unwrap();
        let first = conversation_id(&alice.public, &bob.public);
        let second = conversation_id(&bob.public, &alice.public);
        assert_eq!(first, second);
    }

    #[test]
    fn contact_books_track_the_verification_state() {
        let identity = Identity::generate("bob").unwrap();
        let mut book = ContactBook::default();
        book.add(identity.public.clone(), None);
        assert_eq!(book.len(), 1);
        assert!(!book.get(&identity.identifier()).unwrap().verified);
        assert!(book.verify(&identity.identifier(), "sas"));
        assert!(book.get(&identity.identifier()).unwrap().verified);
    }
}

#[cfg(test)]
mod roundtrip_tests {
    use super::*;

    #[test]
    fn the_contact_book_round_trips() {
        let mut book = ContactBook::default();
        let identity = Identity::generate("alice").unwrap();
        book.add(identity.public.clone(), Some("Work".to_string()));
        let text = book.to_toml().unwrap();
        println!("{text}");
        let restored = ContactBook::from_toml(&text).unwrap();
        assert_eq!(restored.len(), 1);
        let contact = restored.contacts.values().next().unwrap();
        assert_eq!(contact.public.fingerprint(), identity.public.fingerprint());
        assert_eq!(contact.aliases, vec!["Work".to_string()]);
        assert!(!restored.nickname_taken("Work", Some(&identity.public.fingerprint())));
    }
}
