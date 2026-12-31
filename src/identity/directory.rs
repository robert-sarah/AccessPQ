//! The directory of an organization.
//!
//! The default model of AccessPQ is decentralised: there is no authority
//! that attributes the names, and two peers may share the same display name.
//! The **fingerprint** is what tells them apart.
//!
//! An organisation that needs unique names inside its own perimeter — a
//! hospital, a city hall, a company — can use its own certificate authority
//! as a directory. The authority binds a name to the fingerprint of an
//! identity, and signs the resulting directory. The members of the
//! organisation import that signed directory, and resolve the names through
//! it.
//!
//! The directory is a **point of trust**: it guarantees that a name
//! designates one identity inside the organisation, and nothing more. The
//! authenticity of the person behind the key is still established by the
//! safety number, or by the signature of the handshake.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use serde::{Deserialize, Serialize};

use crate::error::{Error, Result};
use crate::identity::IdentityPublic;

/// The version of the format of the directory.
pub const DIRECTORY_VERSION: u8 = 1;

/// An entry of the directory: a name bound to an identity.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DirectoryEntry {
    /// The name of the member, unique inside the organisation.
    pub name: String,
    /// The fingerprint of the public identity.
    pub fingerprint: String,
    /// The full identifier of the identity.
    pub identifier: String,
    /// The public part of the identity.
    pub public: IdentityPublic,
    /// When the binding was created.
    pub bound_at: u64,
}

/// The directory of an organisation.
///
/// The document is signed by the authority: the members of the organisation
/// verify the signature with the certificate of the authority before they
/// trust the names.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OrganizationDirectory {
    /// The version of the format.
    pub version: u8,
    /// The name of the organisation.
    pub organization: String,
    /// The common name of the authority.
    pub authority: String,
    /// The SHA-256 digest of the certificate of the authority, in
    /// hexadecimal.
    pub authority_fingerprint: String,
    /// When the directory was produced, in seconds since the Unix epoch.
    pub issued_at: u64,
    /// The entries, sorted by name.
    pub entries: Vec<DirectoryEntry>,
    /// The signature of the authority, in hexadecimal.
    #[serde(default)]
    pub signature: String,
}

impl OrganizationDirectory {
    /// Build a directory from its entries.
    pub fn new(
        organization: &str,
        authority: &str,
        authority_fingerprint: &str,
        entries: Vec<DirectoryEntry>,
    ) -> Self {
        let mut directory = OrganizationDirectory {
            version: DIRECTORY_VERSION,
            organization: organization.to_string(),
            authority: authority.to_string(),
            authority_fingerprint: authority_fingerprint.to_string(),
            issued_at: crate::util::now_secs(),
            entries,
            signature: String::new(),
        };
        directory.sort();
        directory
    }

    /// Sort the entries by name.
    pub fn sort(&mut self) {
        self.entries.sort_by_key(|entry| entry.name.to_lowercase());
    }

    /// The bytes that are signed.
    ///
    /// The signature covers the whole directory: the names, the
    /// fingerprints and the public keys. The serialisation is explicit and
    /// deterministic, so that both sides compute the same bytes.
    pub fn canonical_bytes(&self) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(b"accesspq organization directory v1");
        out.push(self.version);
        push_field(&mut out, self.organization.as_bytes());
        push_field(&mut out, self.authority.as_bytes());
        push_field(&mut out, self.authority_fingerprint.as_bytes());
        out.extend_from_slice(&self.issued_at.to_be_bytes());
        out.extend_from_slice(&(self.entries.len() as u32).to_be_bytes());
        for entry in &self.entries {
            push_field(&mut out, entry.name.as_bytes());
            push_field(&mut out, entry.fingerprint.as_bytes());
            push_field(&mut out, entry.identifier.as_bytes());
            push_field(&mut out, &entry.public.to_bytes());
        }
        out
    }

    /// Sign the directory with the key of the authority.
    pub fn sign(&mut self, key: &SigningKey) -> Result<()> {
        let bytes = self.canonical_bytes();
        let signature = key.sign(&bytes);
        self.signature = hex::encode(signature.to_bytes());
        Ok(())
    }

    /// Verify the signature of the directory against a certificate of the
    /// authority.
    ///
    /// The authority must be an Ed25519 authority: the signature is
    /// verified with the public key of the certificate.
    pub fn verify(&self, ca_certificate_pem: &str) -> Result<()> {
        let der = CertificateDer::from_pem_slice(ca_certificate_pem.as_bytes()).map_err(|e| {
            Error::pki(format!("cannot read the certificate of the authority: {e}"))
        })?;

        // The digest of the certificate must be the one of the directory.
        let digest = hex::encode(crate::crypto::sha256(der.as_ref()));
        if digest != self.authority_fingerprint {
            return Err(Error::security(format!(
                "the directory was signed by another authority: {} instead of {}",
                self.authority_fingerprint, digest
            )));
        }

        let key = ed25519_public_key(der.as_ref())?;
        let signature = Signature::from_slice(&hex::decode(&self.signature).map_err(|_| {
            Error::security("the signature of the directory is not valid hexadecimal".to_string())
        })?)
        .map_err(|_| Error::security("the signature of the directory is malformed".to_string()))?;

        key.verify(&self.canonical_bytes(), &signature)
            .map_err(|_| {
                Error::security("the signature of the directory is invalid".to_string())
            })?;
        Ok(())
    }

    /// Resolve a name.
    pub fn lookup(&self, name: &str) -> Option<&DirectoryEntry> {
        let lowered = name.trim().to_lowercase();
        self.entries
            .iter()
            .find(|entry| entry.name.to_lowercase() == lowered)
    }

    /// The names that the directory holds.
    pub fn names(&self) -> Vec<String> {
        self.entries
            .iter()
            .map(|entry| entry.name.clone())
            .collect()
    }
}

/// Append a length prefixed field.
fn push_field(out: &mut Vec<u8>, field: &[u8]) {
    out.extend_from_slice(&(field.len() as u32).to_be_bytes());
    out.extend_from_slice(field);
}

/// Extract the Ed25519 public key of a certificate.
///
/// The SubjectPublicKeyInfo of an Ed25519 key holds the 32 bytes of the
/// public key, after the algorithm identifier.
pub fn ed25519_public_key(der: &[u8]) -> Result<VerifyingKey> {
    let info = crate::config::validate::parse_certificate(der)
        .ok_or_else(|| Error::pki("the certificate cannot be parsed".to_string()))?;

    let spki = info.spki;
    if spki.len() < 32 {
        return Err(Error::pki(
            "the SubjectPublicKeyInfo of the certificate is too short".to_string(),
        ));
    }

    // The algorithm identifier of Ed25519 is the OID 1.3.101.112, encoded
    // as 06 03 2b 65 70.
    let algorithm = spki
        .windows(5)
        .any(|window| window == [0x06, 0x03, 0x2b, 0x65, 0x70]);
    if !algorithm {
        return Err(Error::pki(
            "the authority is not an Ed25519 authority: the directory of an organisation \
             requires one"
                .to_string(),
        ));
    }

    let mut key = [0u8; 32];
    key.copy_from_slice(&spki[spki.len() - 32..]);
    VerifyingKey::from_bytes(&key)
        .map_err(|_| Error::pki("the public key of the authority is invalid".to_string()))
}

/// The local store of the trusted directories.
#[derive(Debug, Default)]
pub struct DirectoryStore {
    root: PathBuf,
}

impl DirectoryStore {
    /// Open the store rooted at `root`.
    pub fn open(root: &Path) -> Self {
        DirectoryStore {
            root: root.to_path_buf(),
        }
    }

    /// Open the default store (`~/.accesspq/directories`).
    pub fn default_location() -> Self {
        DirectoryStore::open(&crate::util::config_root().join("directories"))
    }

    /// The root directory of the store.
    pub fn root(&self) -> &Path {
        &self.root
    }

    fn path_of(&self, authority_fingerprint: &str) -> PathBuf {
        self.root.join(format!("{authority_fingerprint}.json"))
    }

    /// Save a directory.
    pub fn save(&self, directory: &OrganizationDirectory) -> Result<()> {
        crate::util::ensure_private_dir(&self.root)?;
        let text = serde_json::to_string_pretty(directory)
            .map_err(|e| Error::other(format!("cannot serialise the directory: {e}")))?;
        crate::util::atomic_write(
            &self.path_of(&directory.authority_fingerprint),
            text.as_bytes(),
        )?;
        Ok(())
    }

    /// The trusted directories, indexed by the fingerprint of their
    /// authority.
    pub fn list(&self) -> Result<BTreeMap<String, OrganizationDirectory>> {
        let mut out = BTreeMap::new();
        if !self.root.exists() {
            return Ok(out);
        }
        for entry in std::fs::read_dir(&self.root)
            .map_err(|e| Error::io("cannot list the directories", e))?
        {
            let entry = entry.map_err(|e| Error::io("cannot list the directories", e))?;
            if entry.path().extension().and_then(|e| e.to_str()) != Some("json") {
                continue;
            }
            let text = crate::util::read_to_string(&entry.path())?;
            let directory: OrganizationDirectory = serde_json::from_str(&text).map_err(|e| {
                Error::other(format!("invalid directory {}: {e}", entry.path().display()))
            })?;
            out.insert(directory.authority_fingerprint.clone(), directory);
        }
        Ok(out)
    }

    /// Resolve a name in the trusted directories.
    ///
    /// The name must designate one identity in one directory: when several
    /// directories hold the same name, the resolution fails and the
    /// candidates are listed.
    pub fn resolve(&self, name: &str) -> Result<(OrganizationDirectory, DirectoryEntry)> {
        let directories = self.list()?;
        let matches: Vec<&OrganizationDirectory> = directories
            .values()
            .filter(|directory| directory.lookup(name).is_some())
            .collect();

        match matches.len() {
            0 => Err(Error::not_found(format!(
                "no directory holds the name {name:?}"
            ))),
            1 => {
                let directory = matches[0].clone();
                let entry = directory
                    .lookup(name)
                    .expect("the directory holds the name")
                    .clone();
                Ok((directory, entry))
            }
            _ => {
                let list = matches
                    .iter()
                    .map(|directory| directory.organization.as_str())
                    .collect::<Vec<_>>()
                    .join(", ");
                Err(Error::not_found(format!(
                    "the name {name:?} is held by several organisations: {list}"
                )))
            }
        }
    }
}

/// An entry published in the optional federated directory.
///
/// The directory is a point of trust: it resolves a name into a public
/// identity, and it guarantees that a name designates one identity inside
/// its scope. It does **not** prove that the person behind the key is who
/// they claim to be: that is the role of the safety number.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FederatedEntry {
    /// The name of the publisher.
    pub name: String,
    /// The fingerprint of the public identity.
    pub fingerprint: String,
    /// The full identifier of the identity.
    pub identifier: String,
    /// The public part of the identity.
    pub public: IdentityPublic,
    /// The scope of the name, for the organisations that host several
    /// directories.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub organization: Option<String>,
}

impl FederatedEntry {
    /// Build an entry from a public identity.
    pub fn new(public: IdentityPublic, organization: Option<String>) -> Self {
        FederatedEntry {
            name: public.name.clone(),
            fingerprint: public.fingerprint(),
            identifier: public.identifier(),
            public,
            organization,
        }
    }

    /// Read an entry returned by the directory.
    pub fn from_value(value: &serde_json::Value) -> Result<Self> {
        serde_json::from_value(value.clone())
            .map_err(|e| Error::other(format!("invalid entry of the directory: {e}")))
    }
}

/// The DER certificate, imported here to keep the module self contained.
use rustls::pki_types::CertificateDer;
use rustls_pki_types::pem::PemObject;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::identity::Identity;

    /// A directory of its own for every fixture.
    ///
    /// The tests used to name their directory after the clock
    /// (`accesspq-directory-test-<milliseconds>`): two tests that started in
    /// the same millisecond — which is exactly what `cargo test` does, since
    /// it runs them in parallel — shared the same directory, initialised the
    /// same authority at the same time, and one of them removed the
    /// directory the other one was using. The failures were random, and they
    /// disappeared with `--test-threads=1`.
    ///
    /// `tempfile::tempdir()` gives a unique directory, and removes it when
    /// the value is dropped: every test is now independent of the others,
    /// whatever the number of threads.
    struct Fixture {
        directory: OrganizationDirectory,
        certificate: String,
        // Kept alive for the whole test: dropping it deletes the directory.
        _root: tempfile::TempDir,
    }

    impl Fixture {
        fn new() -> Self {
            let root = tempfile::tempdir().expect("a temporary directory");
            let pki = crate::pki::Pki::open(root.path()).unwrap();
            pki.init("Test Authority", crate::pki::KeyType::Ed25519)
                .unwrap();

            let alice = Identity::generate("alice").unwrap();
            let bob = Identity::generate("bob").unwrap();

            let mut directory = OrganizationDirectory::new(
                "Test Organisation",
                "Test Authority",
                &hex::encode(crate::crypto::sha256(&pki.ca_der().unwrap())),
                vec![
                    DirectoryEntry {
                        name: "alice".to_string(),
                        fingerprint: alice.public.fingerprint(),
                        identifier: alice.public.identifier(),
                        public: alice.public.clone(),
                        bound_at: 1,
                    },
                    DirectoryEntry {
                        name: "bob".to_string(),
                        fingerprint: bob.public.fingerprint(),
                        identifier: bob.public.identifier(),
                        public: bob.public.clone(),
                        bound_at: 2,
                    },
                ],
            );

            let key = pki.ca_signing_key().unwrap();
            directory.sign(&key).unwrap();
            Fixture {
                directory,
                certificate: pki.ca_certificate().unwrap(),
                _root: root,
            }
        }
    }

    /// Build a signed directory and its authority certificate.
    fn fixture() -> (OrganizationDirectory, String) {
        let fixture = Fixture::new();
        (fixture.directory, fixture.certificate)
    }

    #[test]
    fn a_signed_directory_is_verified() {
        let (directory, certificate) = fixture();
        directory.verify(&certificate).unwrap();
    }

    #[test]
    fn a_tampered_directory_is_rejected() {
        let (mut directory, certificate) = fixture();
        directory.entries[0].name = "mallory".to_string();
        assert!(directory.verify(&certificate).is_err());
    }

    #[test]
    fn another_authority_is_rejected() {
        let fixture = Fixture::new();

        // A second authority, in a directory of its own: it never shares a
        // path with the fixture, nor with another test running at the same
        // time.
        let other = tempfile::tempdir().expect("a temporary directory");
        let pki = crate::pki::Pki::open(other.path()).unwrap();
        pki.init("Other Authority", crate::pki::KeyType::Ed25519)
            .unwrap();

        assert!(
            fixture
                .directory
                .verify(&pki.ca_certificate().unwrap())
                .is_err()
        );
    }

    #[test]
    fn a_name_is_resolved() {
        let (directory, _certificate) = fixture();
        let entry = directory.lookup("alice").expect("the name is resolved");
        assert_eq!(entry.public.name, "alice");
        assert!(directory.lookup("nobody").is_none());
    }

    /// The fixtures of the tests never collide, whatever the number of
    /// threads: two fixtures built at the same instant live in two different
    /// directories.
    #[test]
    fn two_fixtures_never_share_a_directory() {
        let first = Fixture::new();
        let second = Fixture::new();
        assert_ne!(
            first.directory.authority_fingerprint,
            second.directory.authority_fingerprint,
            "two fixtures built at the same time must not share an authority"
        );
        first.directory.verify(&first.certificate).unwrap();
        second.directory.verify(&second.certificate).unwrap();
    }
}
