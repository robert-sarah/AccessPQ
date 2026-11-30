//! The record of an identity must never panic.
//!
//! The record holds the private material of the user: it comes from the
//! disk, and it may be corrupted.

#![no_main]

use libfuzzer_sys::fuzz_target;

use accesspq::identity::IdentityRecord;

fuzz_target!(|data: &[u8]| {
    let _ = serde_json::from_slice::<IdentityRecord>(data);
});
