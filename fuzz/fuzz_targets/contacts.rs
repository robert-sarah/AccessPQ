//! The contact book must never panic, whatever the document it holds.
//!
//! The document is a TOML file that the user may edit: it may be
//! truncated, or hand-edited.

#![no_main]

use libfuzzer_sys::fuzz_target;

use accesspq::identity::ContactBook;

fuzz_target!(|data: &[u8]| {
    if let Ok(text) = std::str::from_utf8(data) {
        if let Ok(book) = ContactBook::from_toml(text) {
            // The resolution never panics.
            let _ = book.candidates("alice");
            let _ = book.resolve("alice");
            let _ = book.by_name("alice");
            let _ = book.by_nickname("alice");
            let _ = book.to_toml();
        }
    }
});
