//! Signed audit trail.

pub mod log;

pub use log::{
    AuditLog, AuditRecord, EventSink, archive_key, generate_key, key_fingerprint, keyring_path,
    load_key, load_keyring, read_records, verify,
};
