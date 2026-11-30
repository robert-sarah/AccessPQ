//! Signed, hash-chained audit trail (specification, phase 5).
//!
//! Every record is signed with an Ed25519 key and contains the digest of the
//! previous record, so the log forms a chain: removing, reordering or editing
//! a record breaks the verification of every following record.

use std::path::{Path, PathBuf};

use ed25519_dalek::pkcs8::{DecodePrivateKey, EncodePrivateKey};
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use serde::{Deserialize, Serialize};

use crate::constants::ARTIFACT_VERSION;
use crate::error::{Error, Result};

/// A sink for audit events.
pub trait EventSink: Send + Sync {
    /// Record an event.
    fn record(&self, event: &str, detail: &str);
}

/// An audit record.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuditRecord {
    /// Format version.
    pub version: u8,
    /// Monotonic sequence number.
    pub sequence: u64,
    /// Timestamp, in milliseconds since the Unix epoch.
    pub timestamp: u64,
    /// Event name, for example `connection.accepted`.
    pub event: String,
    /// Free form detail.
    pub detail: String,
    /// Digest of the previous record, or 64 zeros for the first one.
    pub previous: String,
    /// Ed25519 signature over the canonical serialisation of the record.
    pub signature: String,
}

impl AuditRecord {
    /// The bytes covered by the signature.
    pub fn signing_bytes(&self) -> Vec<u8> {
        let mut buffer = Vec::new();
        ciborium::into_writer(
            &(
                self.version,
                self.sequence,
                self.timestamp,
                &self.event,
                &self.detail,
                &self.previous,
            ),
            &mut buffer,
        )
        .expect("the audit record is serialisable");
        buffer
    }
}

/// A signed audit log.
pub struct AuditLog {
    path: PathBuf,
    key: SigningKey,
    /// Sequence number and chain link, guarded so that the log can be appended
    /// to through a shared reference.
    state: std::sync::Mutex<(u64, String)>,
}

impl std::fmt::Debug for AuditLog {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AuditLog")
            .field("path", &self.path)
            .field(
                "sequence",
                &self.state.lock().map(|s| s.0).unwrap_or_default(),
            )
            .finish()
    }
}

impl AuditLog {
    /// Open (or create) an audit log at `path`, signing with `key`.
    ///
    /// When the file already exists, its last record is loaded so the chain
    /// continues where it stopped.
    pub fn open(path: &Path, key: SigningKey) -> Result<Self> {
        if let Some(parent) = path.parent() {
            crate::util::ensure_private_dir(parent)?;
        }
        let log = AuditLog {
            path: path.to_path_buf(),
            key,
            state: std::sync::Mutex::new((0, "0".repeat(64))),
        };

        if path.exists() {
            let records = read_records(path)?;
            if let Some(last) = records.last() {
                *log.state.lock().unwrap_or_else(|e| e.into_inner()) =
                    (last.sequence + 1, last.signing_bytes_hash());
            }
        }
        Ok(log)
    }

    /// Append an event to the log.
    pub fn append(&self, event: &str, detail: &str) -> Result<()> {
        let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let (sequence, previous) = state.clone();

        let record = AuditRecord {
            version: ARTIFACT_VERSION,
            sequence,
            timestamp: crate::util::now_millis(),
            event: event.to_string(),
            detail: detail.to_string(),
            previous,
            signature: String::new(),
        };
        let signature = self.key.sign(&record.signing_bytes());
        let mut signed = record;
        signed.signature = hex::encode(signature.to_bytes());

        let line = serde_json::to_vec(&signed)
            .map_err(|e| Error::Other(format!("cannot serialise the audit record: {e}")))?;
        // The helper adds the line separator: the record must not carry
        // one, or the log holds an empty line between the records.
        crate::util::append_line(&self.path, &String::from_utf8_lossy(&line))?;

        *state = (sequence + 1, signed.signing_bytes_hash());
        Ok(())
    }

    /// The path of the log file.
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// The public key that verifies this log.
    pub fn verifying_key(&self) -> VerifyingKey {
        self.key.verifying_key()
    }
}

impl AuditRecord {
    /// The digest of the signed bytes, used as the chain link.
    pub fn signing_bytes_hash(&self) -> String {
        hex::encode(crate::crypto::sha256(&self.signing_bytes()))
    }
}

impl EventSink for AuditLog {
    fn record(&self, event: &str, detail: &str) {
        if let Err(e) = self.append(event, detail) {
            tracing::error!(event, detail, error = %e, "cannot append to the audit log");
        }
    }
}

/// Read every record of an audit log.
pub fn read_records(path: &Path) -> Result<Vec<AuditRecord>> {
    let content = crate::util::read_to_string(path)?;
    let mut records = Vec::new();
    for (index, line) in content.lines().enumerate() {
        if line.trim().is_empty() {
            continue;
        }
        let record: AuditRecord = serde_json::from_str(line).map_err(|e| {
            Error::Other(format!("invalid audit record on line {}: {e}", index + 1))
        })?;
        records.push(record);
    }
    Ok(records)
}

/// Verify the signature and the chain of an audit log.
///
/// Returns the number of records that were verified.
pub fn verify(path: &Path, key: &VerifyingKey) -> Result<usize> {
    let records = read_records(path)?;
    let mut previous = "0".repeat(64);
    for (index, record) in records.iter().enumerate() {
        if record.previous != previous {
            return Err(Error::security(format!(
                "the chain is broken at record {}: the previous digest does not match",
                index + 1
            )));
        }
        let signature_bytes = hex::decode(&record.signature)
            .map_err(|_| Error::security(format!("invalid signature on record {}", index + 1)))?;
        let signature = Signature::from_slice(&signature_bytes)
            .map_err(|_| Error::security(format!("invalid signature on record {}", index + 1)))?;
        key.verify(&record.signing_bytes(), &signature)
            .map_err(|e| {
                Error::security(format!(
                    "the signature of record {} is invalid: {e}",
                    index + 1
                ))
            })?;
        previous = record.signing_bytes_hash();
    }
    Ok(records.len())
}

/// Generate a new audit signing key and store it with owner-only permissions.
pub fn generate_key(path: &Path) -> Result<VerifyingKey> {
    let mut rng = rand::rngs::ThreadRng::default();
    let key = SigningKey::generate(&mut rng);
    let pem = key
        .to_pkcs8_pem(ed25519_dalek::pkcs8::spki::der::pem::LineEnding::LF)
        .map_err(|e| Error::crypto(format!("cannot serialise the audit key: {e}")))?;
    crate::util::atomic_write(path, pem.as_bytes())?;
    crate::util::set_private_permissions(path)?;
    Ok(key.verifying_key())
}

/// Load a signing key from a PKCS#8 PEM file.
pub fn load_key(path: &Path) -> Result<SigningKey> {
    let pem = crate::util::read_to_string(path)?;
    let key = SigningKey::from_pkcs8_pem(&pem)
        .map_err(|e| Error::crypto(format!("cannot load the audit key: {e}")))?;
    Ok(key)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn records_form_a_verifiable_chain() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("audit.log");
        let mut rng = rand::rngs::ThreadRng::default();
        let key = SigningKey::generate(&mut rng);

        let log = AuditLog::open(&path, key.clone()).unwrap();
        log.append("server.start", "listening").unwrap();
        log.append("connection.accepted", "peer=127.0.0.1").unwrap();

        let verifying = key.verifying_key();
        assert_eq!(verify(&path, &verifying).unwrap(), 2);
    }

    #[test]
    fn a_modified_record_breaks_the_verification() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("audit.log");
        let mut rng = rand::rngs::ThreadRng::default();
        let key = SigningKey::generate(&mut rng);

        let log = AuditLog::open(&path, key.clone()).unwrap();
        log.append("server.start", "listening").unwrap();

        let mut content = crate::util::read_to_string(&path).unwrap();
        content = content.replace("listening", "listeningX");
        crate::util::atomic_write(&path, content.as_bytes()).unwrap();

        let verifying = key.verifying_key();
        assert!(verify(&path, &verifying).is_err());
    }

    #[test]
    fn a_log_can_be_reopened_and_continued() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("audit.log");
        let mut rng = rand::rngs::ThreadRng::default();
        let key = SigningKey::generate(&mut rng);

        {
            let log = AuditLog::open(&path, key.clone()).unwrap();
            log.append("a", "1").unwrap();
        }
        {
            let log = AuditLog::open(&path, key.clone()).unwrap();
            log.append("b", "2").unwrap();
        }
        let verifying = key.verifying_key();
        assert_eq!(verify(&path, &verifying).unwrap(), 2);
    }

    #[test]
    fn the_generated_key_can_be_reloaded() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("audit.key");
        let verifying = generate_key(&path).unwrap();
        let loaded = load_key(&path).unwrap();
        assert_eq!(loaded.verifying_key(), verifying);
    }
}
