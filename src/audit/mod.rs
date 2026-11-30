//! Signed audit trail.

pub mod log;

pub use log::{AuditLog, AuditRecord, EventSink, generate_key, load_key, read_records, verify};
