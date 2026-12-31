//! Small helpers shared across the crate: atomic writes, safe paths, time.

use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use crate::error::{Error, Result};

/// Milliseconds since the Unix epoch.
pub fn now_millis() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or_default()
}

/// Seconds since the Unix epoch.
pub fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or_default()
}

/// RFC 3339 / ISO-8601 timestamp (UTC) for the current time.
pub fn now_rfc3339() -> String {
    format_rfc3339(now_secs())
}

/// Format a Unix timestamp as an ISO-8601 UTC instant.
pub fn format_rfc3339(secs: u64) -> String {
    // Days since epoch → civil date (Howard Hinnant's algorithm).
    let days = (secs / 86_400) as i64;
    let rem = secs % 86_400;
    let (y, m, d) = civil_from_days(days);
    format!(
        "{y:04}-{m:02}-{d:02}T{:02}:{:02}:{:02}Z",
        rem / 3600,
        (rem % 3600) / 60,
        rem % 60
    )
}

/// The calendar year of a Unix timestamp.
pub fn year_of(secs: u64) -> i32 {
    civil_from_days((secs / 86_400) as i64).0 as i32
}

/// Convert days since the Unix epoch into a `(year, month, day)` civil date.
fn civil_from_days(z: i64) -> (i64, u32, u32) {
    let z = z + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    (if m <= 2 { y + 1 } else { y }, m, d)
}

/// The user home directory, falling back to the current directory.
pub fn home_dir() -> PathBuf {
    std::env::var_os("HOME")
        .map(PathBuf::from)
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| PathBuf::from("."))
}

/// Root of the AccessPQ state directory (`~/.accesspq`).
pub fn config_root() -> PathBuf {
    home_dir().join(".accesspq")
}

/// Directory holding resumable transfers.
pub fn resume_root() -> PathBuf {
    config_root().join("resume")
}

/// Directory holding user identities.
pub fn identity_root() -> PathBuf {
    config_root().join("identities")
}

/// Directory holding the local PKI.
pub fn pki_root() -> PathBuf {
    config_root().join("pki")
}

/// Directory holding signed audit logs.
pub fn audit_root() -> PathBuf {
    config_root().join("audit")
}

/// A directory of its own for a test, unique in the whole process.
///
/// The unit tests run in parallel, in the same process. Two tests that name
/// their scratch directory after the clock, or after the process identifier,
/// end up sharing it: they then delete each other's files and fail at
/// random. This helper gives every caller a directory nobody else can reach.
#[cfg(test)]
pub fn unique_temp_dir(prefix: &str) -> PathBuf {
    use std::sync::atomic::{AtomicU64, Ordering};
    static COUNTER: AtomicU64 = AtomicU64::new(0);

    let unique = COUNTER.fetch_add(1, Ordering::Relaxed);
    let path = std::env::temp_dir().join(format!(
        "accesspq-{prefix}-{}-{unique}-{}",
        std::process::id(),
        now_millis()
    ));
    let _ = fs::remove_dir_all(&path);
    fs::create_dir_all(&path).expect("a temporary directory");
    path
}

/// Create a directory (and parents) with owner-only permissions.
pub fn ensure_private_dir(path: &Path) -> Result<()> {
    if !path.exists() {
        fs::create_dir_all(path)
            .map_err(|e| Error::io(format!("create directory {}", path.display()), e))?;
    }
    set_private_permissions(path)?;
    Ok(())
}

/// Restrict a path to owner read/write/execute (0700 for dirs, 0600 for files).
#[cfg(unix)]
pub fn set_private_permissions(path: &Path) -> Result<()> {
    use std::os::unix::fs::PermissionsExt;
    let metadata =
        fs::metadata(path).map_err(|e| Error::io(format!("stat {}", path.display()), e))?;
    let mode = if metadata.is_dir() { 0o700 } else { 0o600 };
    fs::set_permissions(path, fs::Permissions::from_mode(mode))
        .map_err(|e| Error::io(format!("chmod {}", path.display()), e))
}

/// On non-Unix platforms this is a no-op.
#[cfg(not(unix))]
pub fn set_private_permissions(_path: &Path) -> Result<()> {
    Ok(())
}

/// Make a path readable by everybody (0644 for the files).
///
/// It is used for the public part of an identity: it holds no secret, and
/// it is meant to be shared.
#[cfg(unix)]
pub fn set_public_permissions(path: &Path) -> Result<()> {
    use std::os::unix::fs::PermissionsExt;
    let metadata =
        fs::metadata(path).map_err(|e| Error::io(format!("stat {}", path.display()), e))?;
    let mode = if metadata.is_dir() { 0o755 } else { 0o644 };
    fs::set_permissions(path, fs::Permissions::from_mode(mode))
        .map_err(|e| Error::io(format!("chmod {}", path.display()), e))
}

/// On non-Unix platforms this is a no-op.
#[cfg(not(unix))]
pub fn set_public_permissions(_path: &Path) -> Result<()> {
    Ok(())
}

/// Report the permission bits of a path (Unix only), as an octal string.
#[cfg(unix)]
pub fn permission_mode(path: &Path) -> Option<u32> {
    use std::os::unix::fs::PermissionsExt;
    fs::metadata(path)
        .ok()
        .map(|m| m.permissions().mode() & 0o777)
}

/// On non-Unix platforms permissions are not introspectable.
#[cfg(not(unix))]
pub fn permission_mode(_path: &Path) -> Option<u32> {
    None
}

/// Write `contents` to `path` atomically: write to a temporary file in the same
/// directory, `fsync` it, then rename over the destination.
///
/// A crash therefore leaves either the previous content or the new content,
/// never a partially written file.
pub fn atomic_write(path: &Path, contents: &[u8]) -> Result<()> {
    let parent = path.parent().unwrap_or_else(|| Path::new("."));
    fs::create_dir_all(parent)
        .map_err(|e| Error::io(format!("create directory {}", parent.display()), e))?;
    let file_name = path
        .file_name()
        .map(|n| n.to_string_lossy().to_string())
        .unwrap_or_else(|| "accesspq".to_string());
    let tmp = parent.join(format!(".{file_name}.tmp.{}", std::process::id()));

    {
        let mut file =
            File::create(&tmp).map_err(|e| Error::io(format!("create {}", tmp.display()), e))?;
        file.write_all(contents)
            .map_err(|e| Error::io(format!("write {}", tmp.display()), e))?;
        file.sync_all()
            .map_err(|e| Error::io(format!("fsync {}", tmp.display()), e))?;
    }
    set_private_permissions(&tmp)?;
    fs::rename(&tmp, path).map_err(|e| {
        let _ = fs::remove_file(&tmp);
        Error::io(format!("rename into {}", path.display()), e)
    })?;
    // fsync the directory so the rename itself is durable.
    if let Ok(dir) = File::open(parent) {
        let _ = dir.sync_all();
    }
    Ok(())
}

/// Read a file, returning a contextual error.
pub fn read_file(path: &Path) -> Result<Vec<u8>> {
    let mut buf = Vec::new();
    File::open(path)
        .map_err(|e| Error::io(format!("open {}", path.display()), e))?
        .read_to_end(&mut buf)
        .map_err(|e| Error::io(format!("read {}", path.display()), e))?;
    Ok(buf)
}

/// Read a file as UTF-8 text.
pub fn read_to_string(path: &Path) -> Result<String> {
    String::from_utf8(read_file(path)?)
        .map_err(|_| Error::Other(format!("{} is not valid UTF-8", path.display())))
}

/// Append a line to a file, creating it when needed.
pub fn append_line(path: &Path, line: &str) -> Result<()> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)
            .map_err(|e| Error::io(format!("create directory {}", parent.display()), e))?;
    }
    let mut file = OpenOptions::new()
        .create(true)
        .append(true)
        .open(path)
        .map_err(|e| Error::io(format!("open {}", path.display()), e))?;
    file.write_all(line.as_bytes())
        .map_err(|e| Error::io(format!("append to {}", path.display()), e))?;
    file.write_all(b"\n")
        .map_err(|e| Error::io(format!("append to {}", path.display()), e))?;
    Ok(())
}

/// Copy a file, preserving permissions and creating parent directories.
pub fn copy_file(src: &Path, dst: &Path) -> Result<u64> {
    if let Some(parent) = dst.parent() {
        fs::create_dir_all(parent)
            .map_err(|e| Error::io(format!("create directory {}", parent.display()), e))?;
    }
    fs::copy(src, dst)
        .map_err(|e| Error::io(format!("copy {} -> {}", src.display(), dst.display()), e))
}

/// Human readable byte size (SI units).
pub fn human_bytes(bytes: u64) -> String {
    const UNITS: [&str; 6] = ["B", "kB", "MB", "GB", "TB", "PB"];
    let mut value = bytes as f64;
    let mut unit = 0usize;
    while value >= 1000.0 && unit + 1 < UNITS.len() {
        value /= 1000.0;
        unit += 1;
    }
    if unit == 0 {
        format!("{bytes} B")
    } else {
        format!("{value:.2} {}", UNITS[unit])
    }
}

/// Format a duration in milliseconds for human consumption.
pub fn human_duration_ms(ms: f64) -> String {
    if ms < 1.0 {
        format!("{ms:.3} ms")
    } else if ms < 1000.0 {
        format!("{ms:.1} ms")
    } else {
        format!("{:.2} s", ms / 1000.0)
    }
}

/// Split a `host:port` string into its parts, accepting bracketed IPv6.
pub fn split_addr(addr: &str) -> Result<(String, u16)> {
    if let Some(rest) = addr.strip_prefix('[') {
        let (host, tail) = rest
            .split_once(']')
            .ok_or_else(|| Error::config(format!("malformed IPv6 address: {addr}")))?;
        let port = tail
            .strip_prefix(':')
            .ok_or_else(|| Error::config(format!("missing port in address: {addr}")))?;
        let port = port
            .parse::<u16>()
            .map_err(|_| Error::config(format!("invalid port in address: {addr}")))?;
        return Ok((host.to_string(), port));
    }
    let (host, port) = addr
        .rsplit_once(':')
        .ok_or_else(|| Error::config(format!("address must be host:port, got: {addr}")))?;
    if host.is_empty() {
        return Err(Error::config(format!("missing host in address: {addr}")));
    }
    let port = port
        .parse::<u16>()
        .map_err(|_| Error::config(format!("invalid port in address: {addr}")))?;
    Ok((host.to_string(), port))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rfc3339_epoch() {
        assert_eq!(format_rfc3339(0), "1970-01-01T00:00:00Z");
    }

    #[test]
    fn rfc3339_known_instants() {
        assert_eq!(format_rfc3339(1_700_000_000), "2023-11-14T22:13:20Z");
        assert_eq!(format_rfc3339(951_782_400), "2000-02-29T00:00:00Z");
    }

    #[test]
    fn address_splitting() {
        assert_eq!(
            split_addr("127.0.0.1:4433").unwrap(),
            ("127.0.0.1".into(), 4433)
        );
        assert_eq!(split_addr("[::1]:9").unwrap(), ("::1".into(), 9));
        assert!(split_addr("nope").is_err());
        assert!(split_addr("host:notaport").is_err());
    }

    #[test]
    fn byte_formatting() {
        assert_eq!(human_bytes(512), "512 B");
        assert_eq!(human_bytes(2048), "2.05 kB");
    }
}
