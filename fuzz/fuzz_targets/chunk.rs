//! The codec of the chunks must never panic.
//!
//! A chunk carries the data of a file: it comes from the network, and it
//! is reassembled before it is written on the disk.

#![no_main]

use libfuzzer_sys::fuzz_target;

use accesspq::apq_ft::chunk::FileChunk;

fuzz_target!(|data: &[u8]| {
    let _ = FileChunk::decode(data);

    if let Ok(chunk) = FileChunk::decode(data) {
        // The verification and the decompression never panic.
        let _ = chunk.verify();
        let _ = chunk.decoded();
    }
});
