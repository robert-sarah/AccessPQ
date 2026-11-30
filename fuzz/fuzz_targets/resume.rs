//! The state of the resume must never panic, whatever the bytes it holds.
//!
//! The state comes from the disk: it may be truncated, corrupted, or
//! crafted by an attacker who can write in the state directory.

#![no_main]

use libfuzzer_sys::fuzz_target;

use accesspq::apq_ft::resume::ResumeState;

fuzz_target!(|data: &[u8]| {
    // The decoder of a state.
    let _ = ResumeState::decode(data);

    // The decoder never panics, and never allocates an unbounded amount of
    // memory.
    if let Ok(state) = ResumeState::decode(data) {
        // The accessors are safe on any state.
        let _ = state.is_complete();
        let _ = state.missing();
        let _ = state.progress();
        let _ = state.received_count();
        let _ = state.encode();
    }
});
