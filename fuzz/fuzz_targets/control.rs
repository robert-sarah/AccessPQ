//! The decoder of the control messages must never panic.
//!
//! The control messages come from the network, and they hold the commands
//! of the protocol: a malformed message must be refused.

#![no_main]

use libfuzzer_sys::fuzz_target;

use accesspq::apq_mp::control::ControlMessage;

fuzz_target!(|data: &[u8]| {
    let _ = ControlMessage::decode(data);
});
