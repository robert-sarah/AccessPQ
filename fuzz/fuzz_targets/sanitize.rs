//! The sanitiser of the file names must never panic, and must never accept
//! a path that escapes the directory.

#![no_main]

use libfuzzer_sys::fuzz_target;

use accesspq::apq_ft::sanitize::sanitize_filename;

fuzz_target!(|data: &[u8]| {
    if let Ok(text) = std::str::from_utf8(data) {
        if let Ok(name) = sanitize_filename(text) {
            // The name never holds a separator, and it never starts with a
            // dot.
            assert!(!name.contains('/'));
            assert!(!name.contains('\\'));
            assert!(!name.starts_with('.'));
        }
    }
});
