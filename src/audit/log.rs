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
    /// Fingerprint of the verifying key that checks the signature.
    ///
    /// The records that predate the key rotation carry no identifier:
    /// they are verified against every key of the keyring.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub key_id: String,
}

impl AuditRecord {
    /// The bytes covered by the signature.
    ///
    /// The records that predate the key rotation carry no key identifier:
    /// their signature covers the six original fields, unchanged. On the
    /// newer records the identifier is signed too, so it cannot designate
    /// another key than the one that signed the record.
    pub fn signing_bytes(&self) -> Vec<u8> {
        let mut buffer = Vec::new();
        if self.key_id.is_empty() {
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
        } else {
            ciborium::into_writer(
                &(
                    self.version,
                    self.sequence,
                    self.timestamp,
                    &self.event,
                    &self.detail,
                    &self.previous,
                    &self.key_id,
                ),
                &mut buffer,
            )
        }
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

/// The anchor of an audit trail: a signed statement of how many records the
/// trail holds, and of the digest of its last record.
///
/// The hash chain of the records proves that no record was *modified* or
/// *reordered*. It cannot, by itself, prove that records were not *removed
/// from the end*: a trail of three lines whose chain is intact is
/// indistinguishable from a complete trail of three lines. The anchor is
/// what makes the difference visible — it is written after every append, in
/// a separate file, and it states the length the trail had the last time it
/// was written.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuditAnchor {
    /// Format version.
    pub version: u8,
    /// Number of records the trail held when the anchor was written.
    pub records: u64,
    /// Sequence number of the last record.
    pub sequence: u64,
    /// Digest of the signed bytes of the last record.
    pub head: String,
    /// Fingerprint of the key that signed the anchor.
    #[serde(default)]
    pub key_id: String,
    /// Ed25519 signature over the canonical serialisation of the anchor.
    pub signature: String,
}

impl AuditAnchor {
    /// The bytes covered by the signature.
    pub fn signing_bytes(&self) -> Vec<u8> {
        let mut buffer = Vec::new();
        ciborium::into_writer(
            &(
                self.version,
                self.records,
                self.sequence,
                &self.head,
                &self.key_id,
            ),
            &mut buffer,
        )
        .expect("the audit anchor is serialisable");
        buffer
    }
}

/// The path of the anchor of a trail: `audit.log` → `audit.log.anchor`.
pub fn anchor_path(log_path: &Path) -> PathBuf {
    let mut name = log_path.file_name().unwrap_or_default().to_os_string();
    name.push(".anchor");
    log_path.with_file_name(name)
}

/// Read the anchor of a trail. A trail that has none returns `None`.
pub fn read_anchor(log_path: &Path) -> Result<Option<AuditAnchor>> {
    let path = anchor_path(log_path);
    if !path.exists() {
        return Ok(None);
    }
    let content = crate::util::read_to_string(&path)?;
    let anchor: AuditAnchor = serde_json::from_str(&content).map_err(|e| {
        Error::security(format!(
            "the anchor {} of the audit trail is unreadable: {e}",
            path.display()
        ))
    })?;
    Ok(Some(anchor))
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
            // The trail that is reopened must still agree with its anchor: a
            // trail that was shortened while the program was stopped is
            // refused, instead of quietly continued — which would make the
            // truncation permanent and invisible.
            let head = records
                .last()
                .map(|record| record.signing_bytes_hash())
                .unwrap_or_else(|| "0".repeat(64));
            match read_anchor(path)? {
                Some(anchor) => {
                    // The anchor is a checkpoint: it states that the trail
                    // held `records` records whose last one hashed to `head`.
                    // A trail that holds *more* records is the normal case of
                    // a process that was stopped between the write of a
                    // record and the write of its anchor — the records are
                    // signed and chained, so they cannot be forged. A trail
                    // that holds *fewer* records was truncated.
                    let head_at_anchor = records
                        .get((anchor.records as usize).saturating_sub(1))
                        .map(|record| record.signing_bytes_hash())
                        .unwrap_or_else(|| "0".repeat(64));
                    let consistent = if anchor.records == 0 {
                        true
                    } else {
                        (records.len() as u64) >= anchor.records && head_at_anchor == anchor.head
                    };
                    if !consistent {
                        return Err(Error::security(format!(
                            "the audit trail {} does not match its anchor: it holds {} record(s) \
                             and the anchor states {}. The trail was truncated or modified; \
                             it is not extended.",
                            path.display(),
                            records.len(),
                            anchor.records
                        )));
                    }
                    // The anchor is brought up to date: the records that
                    // were written after it are signed and chained, and the
                    // new checkpoint covers them.
                    if anchor.records < records.len() as u64 {
                        log.write_anchor(records.len() as u64, &head)?;
                    }
                }
                None if !records.is_empty() => {
                    // A trail written before the anchors existed. The anchor
                    // is created from the current state, and the event is
                    // recorded so that the moment it happened is traceable.
                    tracing::warn!(
                        path = %path.display(),
                        records = records.len(),
                        "the audit trail had no anchor; one is created from the current state"
                    );
                    log.write_anchor(records.len() as u64, &head)?;
                }
                None => {}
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
            key_id: key_fingerprint(&self.key.verifying_key()),
        };
        let signature = self.key.sign(&record.signing_bytes());
        let mut signed = record;
        signed.signature = hex::encode(signature.to_bytes());

        let line = serde_json::to_vec(&signed)
            .map_err(|e| Error::Other(format!("cannot serialise the audit record: {e}")))?;
        // The helper adds the line separator: the record must not carry
        // one, or the log holds an empty line between the records.
        crate::util::append_line(&self.path, &String::from_utf8_lossy(&line))?;

        let head = signed.signing_bytes_hash();
        *state = (sequence + 1, head.clone());
        // The anchor follows every record: it is what makes a removal from
        // the end of the trail visible at the next verification.
        self.write_anchor(sequence + 1, &head)?;
        Ok(())
    }

    /// Write the signed anchor of the trail, atomically.
    fn write_anchor(&self, records: u64, head: &str) -> Result<()> {
        let key_id = key_fingerprint(&self.key.verifying_key());
        let mut anchor = AuditAnchor {
            version: ARTIFACT_VERSION,
            records,
            sequence: records.saturating_sub(1),
            head: head.to_string(),
            key_id,
            signature: String::new(),
        };
        let signature = self.key.sign(&anchor.signing_bytes());
        anchor.signature = hex::encode(signature.to_bytes());
        let text = serde_json::to_string(&anchor)
            .map_err(|e| Error::Other(format!("cannot serialise the audit anchor: {e}")))?;
        let path = anchor_path(&self.path);
        crate::util::atomic_write(&path, text.as_bytes())?;
        crate::util::set_private_permissions(&path)?;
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

/// What the verification of an audit trail established.
#[derive(Debug, Clone, Serialize)]
pub struct VerifyReport {
    /// Number of records that were verified.
    pub records: usize,
    /// Whether the trail carries a signed anchor.
    pub anchored: bool,
    /// The number of records the anchor states, when there is one.
    pub expected_records: Option<u64>,
    /// The sequence number of the last record.
    pub last_sequence: Option<u64>,
    /// Whether the completeness of the trail was established.
    pub complete: bool,
}

/// How strict the verification of a trail is.
#[derive(Debug, Clone, Copy, Default)]
pub struct VerifyOptions {
    /// Verify the chain only, and accept a trail that carries no anchor.
    ///
    /// Without it, a trail with no anchor is refused: the chain alone cannot
    /// tell a complete trail from a trail whose last records were removed.
    pub allow_unanchored: bool,
    /// The number of records the trail must hold, when the caller knows it.
    pub expect_records: Option<u64>,
}

/// Verify the signature and the chain of an audit log.
///
/// Every record is checked against the key its `key_id` designates. The
/// records that carry no identifier predate the key rotation: they are
/// accepted when one of `keys` verifies them. The chain itself is checked
/// in every case, and so are the sequence numbers: they start at zero and
/// increase by exactly one, so a record removed from the *front* of the
/// trail is caught too.
///
/// Returns the number of records that were verified.
///
/// The completeness of the trail is checked against its signed anchor. See
/// [`verify_report`] for the details, and [`VerifyOptions::allow_unanchored`]
/// to check the chain alone.
pub fn verify(path: &Path, keys: &[VerifyingKey]) -> Result<usize> {
    Ok(verify_report(path, keys, VerifyOptions::default())?.records)
}

/// Verify an audit trail and report what was established.
///
/// Three things are checked, and each of them fails the verification with a
/// message that says which one broke:
///
/// 1. **The signatures** — every record is signed by a key of the keyring.
/// 2. **The chain and the sequence numbers** — every record carries the
///    digest of the previous one, and the sequence numbers start at zero and
///    never skip. Removing, reordering or editing a record breaks one of the
///    two.
/// 3. **The anchor** — the signed statement of how many records the trail
///    held when it was last written. A trail that holds fewer records than
///    its anchor was **truncated**, and it is refused. This is the only
///    check that catches the removal of records from the *end* of the file:
///    the chain of the remaining records stays perfectly valid.
pub fn verify_report(
    path: &Path,
    keys: &[VerifyingKey],
    options: VerifyOptions,
) -> Result<VerifyReport> {
    if keys.is_empty() {
        return Err(Error::security(
            "no verifying key: the audit trail cannot be checked",
        ));
    }
    let records = read_records(path)?;
    let mut previous = "0".repeat(64);
    for (index, record) in records.iter().enumerate() {
        // The sequence numbers are part of the chain: they start at zero
        // and increase by one. A trail whose first records were deleted has
        // an intact chain but a sequence that does not start at zero.
        if record.sequence != index as u64 {
            return Err(Error::security(format!(
                "the audit trail is incomplete: record {} carries the sequence number {}, \
                 so {} record(s) before it are missing",
                index + 1,
                record.sequence,
                record.sequence.saturating_sub(index as u64)
            )));
        }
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
        let candidates: Vec<&VerifyingKey> = if record.key_id.is_empty() {
            keys.iter().collect()
        } else {
            keys.iter()
                .filter(|key| key_fingerprint(key) == record.key_id)
                .collect()
        };
        if candidates.is_empty() {
            return Err(Error::security(format!(
                "the signature of record {} cannot be checked: the key {} is not in the \
                 keyring of the trail",
                index + 1,
                record.key_id
            )));
        }
        let valid = candidates
            .iter()
            .any(|key| key.verify(&record.signing_bytes(), &signature).is_ok());
        if !valid {
            return Err(Error::security(format!(
                "the signature of record {} is invalid: signature error",
                index + 1
            )));
        }
        previous = record.signing_bytes_hash();
    }

    // The anchor: the signed statement of the length of the trail.
    let head = previous;
    let anchor = read_anchor(path)?;
    let (anchored, expected_records, complete) = match &anchor {
        Some(anchor) => {
            // The anchor is signed like the records: an anchor that anybody
            // could rewrite would prove nothing.
            let signature_bytes = hex::decode(&anchor.signature)
                .map_err(|_| Error::security("the signature of the audit anchor is malformed"))?;
            let signature = Signature::from_slice(&signature_bytes)
                .map_err(|_| Error::security("the signature of the audit anchor is malformed"))?;
            let candidates: Vec<&VerifyingKey> = if anchor.key_id.is_empty() {
                keys.iter().collect()
            } else {
                keys.iter()
                    .filter(|key| key_fingerprint(key) == anchor.key_id)
                    .collect()
            };
            if candidates.is_empty()
                || !candidates
                    .iter()
                    .any(|key| key.verify(&anchor.signing_bytes(), &signature).is_ok())
            {
                return Err(Error::security(
                    "the signature of the audit anchor is invalid: the trail was truncated or \
                     replaced, and its anchor with it",
                ));
            }
            if (records.len() as u64) < anchor.records {
                return Err(Error::security(format!(
                    "the audit trail was TRUNCATED: it holds {} record(s) but its anchor \
                     states {}. {} record(s) were removed from the end of the trail.",
                    records.len(),
                    anchor.records,
                    anchor.records - records.len() as u64
                )));
            }
            // The anchor is a checkpoint, and not an equality: a process that
            // was stopped between the write of a record and the write of its
            // anchor leaves a trail that is *longer* than its anchor. Those
            // extra records are signed and chained, so they cannot have been
            // forged — but the record the anchor signed must still be there,
            // at the very place it was.
            if anchor.records > 0 {
                let checkpoint = records
                    .get(anchor.records as usize - 1)
                    .map(|record| record.signing_bytes_hash())
                    .unwrap_or_default();
                if checkpoint != anchor.head {
                    return Err(Error::security(format!(
                        "the audit trail was rewritten: record {} is not the one its anchor \
                         signed",
                        anchor.records
                    )));
                }
            }
            if anchor.head != head && (records.len() as u64) == anchor.records {
                return Err(Error::security(
                    "the last record of the audit trail is not the one its anchor signed: the \
                     trail was rewritten",
                ));
            }
            (true, Some(anchor.records), true)
        }
        None => {
            if !options.allow_unanchored {
                return Err(Error::security(format!(
                    "the audit trail carries no anchor ({} not found): the chain of {} record(s) \
                     is valid, but nothing proves that records were not removed from the end of \
                     the trail. Verify it with --allow-unanchored to check the chain only.",
                    anchor_path(path).display(),
                    records.len()
                )));
            }
            (false, None, false)
        }
    };

    // The caller may know how many records the trail must hold — a number
    // published elsewhere, in a monitoring system for example.
    if let Some(expected) = options.expect_records
        && records.len() as u64 != expected
    {
        return Err(Error::security(format!(
            "the audit trail holds {} record(s) but {expected} were expected: it was truncated \
             or extended",
            records.len()
        )));
    }

    Ok(VerifyReport {
        records: records.len(),
        anchored,
        expected_records,
        last_sequence: records.last().map(|record| record.sequence),
        complete: complete
            && options
                .expect_records
                .is_none_or(|n| n == records.len() as u64),
    })
}

/// The fingerprint of a verifying key, the one `keygen audit` shows.
pub fn key_fingerprint(key: &VerifyingKey) -> String {
    hex::encode(crate::crypto::sha256(key.as_bytes()))
}

/// The path of the keyring that holds the retired public keys.
///
/// The keyring sits next to the signing key: `audit.key` → `audit.keys`.
pub fn keyring_path(key_path: &Path) -> PathBuf {
    key_path.with_extension("keys")
}

/// The keyring of the retired keys: the public keys that signed the trail
/// before the rotations.
#[derive(Debug, Default, Serialize, Deserialize)]
struct Keyring {
    version: u8,
    keys: Vec<KeyringEntry>,
}

/// A retired key of the keyring.
#[derive(Debug, Serialize, Deserialize)]
struct KeyringEntry {
    /// Fingerprint of the key, checked when the keyring is loaded.
    key_id: String,
    /// Raw bytes of the Ed25519 public key, in hexadecimal.
    key: String,
}

/// Load the retired keys of a keyring. A missing keyring holds no key.
pub fn load_keyring(path: &Path) -> Result<Vec<VerifyingKey>> {
    if !path.exists() {
        return Ok(Vec::new());
    }
    let content = crate::util::read_to_string(path)?;
    let keyring: Keyring = serde_json::from_str(&content)
        .map_err(|e| Error::Other(format!("invalid audit keyring {}: {e}", path.display())))?;
    let mut keys = Vec::new();
    for entry in &keyring.keys {
        let bytes = hex::decode(&entry.key).map_err(|_| {
            Error::Other(format!(
                "invalid key in the audit keyring {}",
                path.display()
            ))
        })?;
        let array: [u8; 32] = bytes.as_slice().try_into().map_err(|_| {
            Error::Other(format!(
                "invalid key in the audit keyring {}",
                path.display()
            ))
        })?;
        let key = VerifyingKey::from_bytes(&array).map_err(|e| {
            Error::Other(format!(
                "invalid key in the audit keyring {}: {e}",
                path.display()
            ))
        })?;
        if key_fingerprint(&key) != entry.key_id {
            return Err(Error::Other(format!(
                "the key {} of the audit keyring {} does not match its fingerprint",
                entry.key_id,
                path.display()
            )));
        }
        keys.push(key);
    }
    Ok(keys)
}

/// Archive a public key in the keyring: the records it signed stay
/// verifiable after the key is rotated. Archiving the same key twice is a
/// no-op.
pub fn archive_key(path: &Path, key: &VerifyingKey) -> Result<()> {
    let mut keyring = if path.exists() {
        let content = crate::util::read_to_string(path)?;
        serde_json::from_str::<Keyring>(&content)
            .map_err(|e| Error::Other(format!("invalid audit keyring {}: {e}", path.display())))?
    } else {
        Keyring {
            version: 1,
            keys: Vec::new(),
        }
    };
    let key_id = key_fingerprint(key);
    if keyring.keys.iter().any(|entry| entry.key_id == key_id) {
        return Ok(());
    }
    keyring.keys.push(KeyringEntry {
        key_id,
        key: hex::encode(key.as_bytes()),
    });
    let content = serde_json::to_string_pretty(&keyring)
        .map_err(|e| Error::Other(format!("cannot serialise the audit keyring: {e}")))?;
    if let Some(parent) = path.parent() {
        crate::util::ensure_private_dir(parent)?;
    }
    crate::util::atomic_write(path, content.as_bytes())?;
    crate::util::set_private_permissions(path)?;
    Ok(())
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
        assert_eq!(verify(&path, &[verifying]).unwrap(), 2);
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
        assert!(verify(&path, &[verifying]).is_err());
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
        assert_eq!(verify(&path, &[verifying]).unwrap(), 2);
    }

    #[test]
    fn the_generated_key_can_be_reloaded() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("audit.key");
        let verifying = generate_key(&path).unwrap();
        let loaded = load_key(&path).unwrap();
        assert_eq!(loaded.verifying_key(), verifying);
    }

    #[test]
    fn a_rotation_keeps_the_trail_verifiable() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("audit.log");
        let ring = keyring_path(&dir.path().join("audit.key"));
        let mut rng = rand::rngs::ThreadRng::default();

        // The log is written with a first key, then the key is rotated.
        let old = SigningKey::generate(&mut rng);
        let log = AuditLog::open(&path, old.clone()).unwrap();
        log.append("server.start", "listening").unwrap();
        archive_key(&ring, &old.verifying_key()).unwrap();

        let new = SigningKey::generate(&mut rng);
        let log = AuditLog::open(&path, new.clone()).unwrap();
        log.append("server.stop", "goodbye").unwrap();

        // The key of the day alone does not verify the retired records.
        assert!(verify(&path, &[new.verifying_key()]).is_err());
        // With the keyring, the whole trail verifies across the rotation.
        let mut keys = vec![new.verifying_key()];
        keys.extend(load_keyring(&ring).unwrap());
        assert_eq!(verify(&path, &keys).unwrap(), 2);
    }

    #[test]
    fn a_legacy_record_without_key_id_still_verifies() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("audit.log");
        let mut rng = rand::rngs::ThreadRng::default();
        let key = SigningKey::generate(&mut rng);

        // A record of the old format: no key identifier, the signature
        // covers the six original fields.
        let record = AuditRecord {
            version: ARTIFACT_VERSION,
            sequence: 0,
            timestamp: crate::util::now_millis(),
            event: "server.start".to_string(),
            detail: "listening".to_string(),
            previous: "0".repeat(64),
            signature: String::new(),
            key_id: String::new(),
        };
        let signature = key.sign(&record.signing_bytes());
        let mut signed = record;
        signed.signature = hex::encode(signature.to_bytes());
        let line = serde_json::to_vec(&signed).unwrap();
        crate::util::append_line(&path, &String::from_utf8_lossy(&line)).unwrap();

        // A trail written by an older version carries no anchor: the chain is
        // still checked, but the caller has to say that the chain alone is
        // what it wants — the length of the trail cannot be established
        // without an anchor.
        assert!(
            verify(&path, &[key.verifying_key()]).is_err(),
            "a trail without an anchor must not be declared valid by default"
        );

        let options = VerifyOptions {
            allow_unanchored: true,
            expect_records: None,
        };
        let report = verify_report(&path, &[key.verifying_key()], options).unwrap();
        assert_eq!(report.records, 1);
        assert!(!report.anchored);
        assert!(!report.complete);
    }

    #[test]
    fn archiving_the_same_key_twice_is_a_no_op() {
        let dir = tempfile::tempdir().unwrap();
        let ring = dir.path().join("audit.keys");
        let mut rng = rand::rngs::ThreadRng::default();
        let key = SigningKey::generate(&mut rng);
        archive_key(&ring, &key.verifying_key()).unwrap();
        archive_key(&ring, &key.verifying_key()).unwrap();
        assert_eq!(load_keyring(&ring).unwrap().len(), 1);
    }
}
