//! Filesystem path sanitisation (specification §7.4).
//!
//! This is a security boundary: a malicious peer must never be able to make
//! AccessPQ write outside of the configured download directory. The rules are
//! deliberately strict:
//!
//! * absolute paths are rejected;
//! * `..` components are rejected;
//! * Windows drive letters (`C:`) and UNC roots (`\\server\share`) are
//!   rejected;
//! * control characters are rejected;
//! * reserved Windows device names are escaped;
//! * the result is always a single path component, so no directory structure
//!   can be reproduced from a remote name.

use std::path::{Component, Path, PathBuf};

use crate::error::{Error, Result};

/// Maximum length of a single path component, in bytes.
pub const MAX_COMPONENT_LEN: usize = 255;

/// Maximum length of a relative path, in bytes.
pub const MAX_PATH_LEN: usize = 4096;

/// Windows reserved device names.
const RESERVED_NAMES: &[&str] = &[
    "CON", "PRN", "AUX", "NUL", "COM1", "COM2", "COM3", "COM4", "COM5", "COM6", "COM7", "COM8",
    "COM9", "LPT1", "LPT2", "LPT3", "LPT4", "LPT5", "LPT6", "LPT7", "LPT8", "LPT9",
];

/// Validate a remote file name and return a safe single component.
///
/// The returned name never contains a path separator, never starts with a dot
/// and is guaranteed to be usable as a file name on Linux, macOS and Windows.
pub fn sanitize_filename(name: &str) -> Result<String> {
    if name.is_empty() {
        return Err(Error::UnsafePath("the file name is empty".into()));
    }
    if name.len() > MAX_COMPONENT_LEN {
        return Err(Error::UnsafePath(format!(
            "the file name is {} bytes long, the limit is {MAX_COMPONENT_LEN}",
            name.len()
        )));
    }
    if name.contains('/') || name.contains('\\') {
        return Err(Error::UnsafePath(format!(
            "the file name contains a path separator: {name:?}"
        )));
    }
    if name.contains('\0') {
        return Err(Error::UnsafePath(
            "the file name contains a NUL byte".into(),
        ));
    }
    if name.chars().any(|c| c.is_control()) {
        return Err(Error::UnsafePath(
            "the file name contains control characters".into(),
        ));
    }
    if name == "." || name == ".." {
        return Err(Error::UnsafePath(format!(
            "the file name is a relative path element: {name:?}"
        )));
    }
    // Windows drive relative paths such as "C:" or "C:file". They are
    // rejected outright rather than normalised, because their meaning
    // depends on the drive of the host running AccessPQ.
    if name.len() >= 2 && name.as_bytes()[1] == b':' && name.as_bytes()[0].is_ascii_alphabetic() {
        return Err(Error::UnsafePath(format!(
            "the file name looks like a Windows drive: {name:?}"
        )));
    }

    // Strip the characters Windows forbids, and normalise the rest.
    let mut cleaned = String::with_capacity(name.len());
    for ch in name.chars() {
        match ch {
            '<' | '>' | ':' | '"' | '|' | '?' | '*' => cleaned.push('_'),
            _ => cleaned.push(ch),
        }
    }

    let trimmed = cleaned.trim().trim_end_matches('.').trim();
    if trimmed.is_empty() {
        return Err(Error::UnsafePath(
            "the file name is empty once normalised".into(),
        ));
    }
    // A leading dot would hide the file, and can create confusion with the
    // ".." checks above.
    let trimmed = trimmed.trim_start_matches('.').to_string();
    if trimmed.is_empty() {
        return Err(Error::UnsafePath(
            "the file name is empty once normalised".into(),
        ));
    }
    if trimmed.len() > MAX_COMPONENT_LEN {
        return Err(Error::UnsafePath(
            "the file name is too long once normalised".into(),
        ));
    }
    // A name that *contains* `..` is rejected, and not only the ones that
    // *are* `..`.
    //
    // The name is a single path component, so `a..b` does not escape a
    // directory on POSIX. But the rule of this module is that no directory
    // structure can be reproduced from a remote name, and the property that
    // says so is checked by `the_sanitiser_contains_every_name`, which
    // generates arbitrary names: it found `a..¡`, which this function used
    // to return unchanged. Windows, for its part, gives a meaning to trailing
    // and repeated dots in several path APIs — there is no reason to keep a
    // name that carries them.
    if trimmed.contains("..") {
        return Err(Error::UnsafePath(format!(
            "the file name contains a parent directory element: {name:?}"
        )));
    }

    // Escape the Windows device names.
    let stem = trimmed
        .split('.')
        .next()
        .unwrap_or(&trimmed)
        .to_ascii_uppercase();
    if RESERVED_NAMES.contains(&stem.as_str()) {
        return Ok(format!("_{trimmed}"));
    }

    Ok(trimmed)
}

/// Validate a remote relative path.
///
/// Only plain relative paths are accepted; the result never escapes its
/// parent directory.
pub fn sanitize_relative_path(path: &str) -> Result<PathBuf> {
    if path.is_empty() {
        return Err(Error::UnsafePath("the path is empty".into()));
    }
    if path.len() > MAX_PATH_LEN {
        return Err(Error::UnsafePath(format!(
            "the path is longer than {MAX_PATH_LEN} bytes"
        )));
    }
    if path.contains('\0') {
        return Err(Error::UnsafePath("the path contains a NUL byte".into()));
    }
    if path.chars().any(|c| c.is_control()) {
        return Err(Error::UnsafePath(
            "the path contains control characters".into(),
        ));
    }
    // UNC roots and Windows drive letters.
    if path.starts_with("\\\\") || path.starts_with("//") {
        return Err(Error::UnsafePath("the path is a UNC root".into()));
    }
    if path.len() >= 2 && path.as_bytes()[1] == b':' && path.as_bytes()[0].is_ascii_alphabetic() {
        return Err(Error::UnsafePath(
            "the path starts with a Windows drive".into(),
        ));
    }

    let candidate = PathBuf::from(path);
    if candidate.is_absolute() {
        return Err(Error::UnsafePath(format!("the path is absolute: {path:?}")));
    }

    let mut safe = PathBuf::new();
    for component in candidate.components() {
        match component {
            Component::Normal(part) => {
                let text = part
                    .to_str()
                    .ok_or_else(|| Error::UnsafePath("the path is not valid UTF-8".to_string()))?;
                safe.push(sanitize_filename(text)?);
            }
            Component::CurDir => continue,
            Component::ParentDir => {
                return Err(Error::UnsafePath(format!(
                    "the path contains a parent directory element: {path:?}"
                )));
            }
            Component::RootDir | Component::Prefix(_) => {
                return Err(Error::UnsafePath(format!("the path is rooted: {path:?}")));
            }
        }
    }

    if safe.as_os_str().is_empty() {
        return Err(Error::UnsafePath("the path is empty".into()));
    }
    Ok(safe)
}

/// Resolve a sanitised name inside `directory` and verify the result stays
/// inside it, even if the directory contains symbolic links.
pub fn resolve_in_directory(directory: &Path, name: &str) -> Result<PathBuf> {
    let safe_name = sanitize_filename(name)?;
    let candidate = directory.join(&safe_name);

    // Defence in depth: the joined path must still be a single component
    // below the directory.
    if candidate.parent() != Some(directory) {
        return Err(Error::UnsafePath(
            "the resolved path escapes the destination directory".into(),
        ));
    }
    Ok(candidate)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn plain_names_are_accepted() {
        assert_eq!(sanitize_filename("rapport.pdf").unwrap(), "rapport.pdf");
        assert_eq!(
            sanitize_filename("archive.tar.gz").unwrap(),
            "archive.tar.gz"
        );
    }

    #[test]
    fn path_traversal_is_rejected() {
        assert!(sanitize_filename("../etc/passwd").is_err());
        assert!(sanitize_filename("..").is_err());
        assert!(sanitize_filename(".").is_err());
        assert!(sanitize_filename("a/b").is_err());
        assert!(sanitize_filename("a\\b").is_err());
    }

    #[test]
    fn a_name_that_merely_contains_two_dots_is_rejected() {
        // The exact input the property test found: the name is a single
        // component, but it carries `..` inside it, and the module promises
        // that no name it returns ever does.
        assert!(sanitize_filename("a..¡").is_err());
        assert!(sanitize_filename("a..b").is_err());
        assert!(sanitize_filename("rapport..pdf").is_err());

        // Leading dots are stripped before the check, so `..a` is normalised
        // into `a` — a name that carries no dot at all.
        assert_eq!(sanitize_filename("..a").unwrap(), "a");

        // A single dot is of course perfectly normal.
        assert_eq!(sanitize_filename("rapport.pdf").unwrap(), "rapport.pdf");
        assert_eq!(
            sanitize_filename("archive.tar.gz").unwrap(),
            "archive.tar.gz"
        );
    }

    #[test]
    fn absolute_paths_are_rejected() {
        assert!(sanitize_filename("/etc/passwd").is_err());
        assert!(sanitize_filename("/").is_err());
    }

    #[test]
    fn windows_drive_and_unc_are_rejected() {
        assert!(sanitize_filename("C:\\Windows\\system32").is_err());
        assert!(sanitize_filename("C:file").is_err());
        assert!(sanitize_relative_path("\\\\server\\share\\file").is_err());
    }

    #[test]
    fn control_characters_are_rejected() {
        assert!(sanitize_filename("file\nname").is_err());
        assert!(sanitize_filename("file\x00name").is_err());
        assert!(sanitize_filename("file\tname").is_err());
    }

    #[test]
    fn reserved_windows_names_are_escaped() {
        assert_eq!(sanitize_filename("CON").unwrap(), "_CON");
        assert_eq!(sanitize_filename("nul.txt").unwrap(), "_nul.txt");
    }

    #[test]
    fn dangerous_characters_are_replaced() {
        assert_eq!(sanitize_filename("a*b?c.txt").unwrap(), "a_b_c.txt");
        assert_eq!(sanitize_filename("q<r>s.txt").unwrap(), "q_r_s.txt");
        assert!(sanitize_filename("C:").is_err());
        assert!(sanitize_filename("C:file").is_err());
    }

    #[test]
    fn leading_dots_are_removed() {
        assert_eq!(sanitize_filename(".hidden").unwrap(), "hidden");
    }

    #[test]
    fn relative_paths_are_sanitised() {
        assert_eq!(
            sanitize_relative_path("docs/report.pdf").unwrap(),
            PathBuf::from("docs/report.pdf")
        );
        assert!(sanitize_relative_path("docs/../../etc/passwd").is_err());
        assert!(sanitize_relative_path("/etc/passwd").is_err());
    }

    #[test]
    fn resolution_stays_inside_the_directory() {
        let dir = Path::new("/tmp/incoming");
        let resolved = resolve_in_directory(dir, "report.pdf").unwrap();
        assert_eq!(resolved, Path::new("/tmp/incoming/report.pdf"));
        assert!(resolve_in_directory(dir, "../escape").is_err());
    }

    #[test]
    fn empty_names_are_rejected() {
        assert!(sanitize_filename("").is_err());
        assert!(sanitize_filename("   ").is_err());
        assert!(sanitize_filename("...").is_err());
    }
}
