//! Configuration validation.
//!
//! `accesspq config validate` runs every check below and prints one line per
//! finding, using the `[OK]`, `[WARN]` and `[ERR]` prefixes from the
//! specification (§9.14).

use std::path::Path;

use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use rustls_pki_types::pem::PemObject;

use crate::config::model::Config;
use crate::constants::{PQ_KX_GROUP, PROTOCOL_NAME};

/// Severity of a validation finding.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Severity {
    /// Informational: the setting is correct.
    Ok,
    /// The setting works but is risky or worth reviewing.
    Warn,
    /// The setting prevents a safe start.
    Error,
}

impl Severity {
    /// The prefix used when rendering the finding.
    pub fn label(self) -> &'static str {
        match self {
            Severity::Ok => "[OK]",
            Severity::Warn => "[WARN]",
            Severity::Error => "[ERR]",
        }
    }
}

/// A single validation result.
#[derive(Debug, Clone)]
pub struct Finding {
    /// How serious the finding is.
    pub severity: Severity,
    /// Human readable description.
    pub message: String,
    /// Suggested remediation.
    pub remediation: Option<String>,
}

impl Finding {
    /// Create an informational finding.
    pub fn ok(message: impl Into<String>) -> Self {
        Finding {
            severity: Severity::Ok,
            message: message.into(),
            remediation: None,
        }
    }

    /// Create a warning.
    pub fn warn(message: impl Into<String>) -> Self {
        Finding {
            severity: Severity::Warn,
            message: message.into(),
            remediation: None,
        }
    }

    /// Create a warning with a remediation hint.
    pub fn warn_with(message: impl Into<String>, remediation: impl Into<String>) -> Self {
        Finding {
            severity: Severity::Warn,
            message: message.into(),
            remediation: Some(remediation.into()),
        }
    }

    /// Create an error.
    pub fn err(message: impl Into<String>) -> Self {
        Finding {
            severity: Severity::Error,
            message: message.into(),
            remediation: None,
        }
    }

    /// Create an error with a remediation hint.
    pub fn err_with(message: impl Into<String>, remediation: impl Into<String>) -> Self {
        Finding {
            severity: Severity::Error,
            message: message.into(),
            remediation: Some(remediation.into()),
        }
    }
}

/// Run every validation check against `config`.
pub fn validate(config: &Config) -> Vec<Finding> {
    let mut findings = Vec::new();
    validate_tls(config, &mut findings);
    validate_server(config, &mut findings);
    validate_transport(config, &mut findings);
    validate_messaging(config, &mut findings);
    validate_transfer(config, &mut findings);
    validate_storage(config, &mut findings);
    validate_audit(config, &mut findings);
    validate_client(config, &mut findings);
    findings
}

/// True when no finding has the [`Severity::Error`] severity.
pub fn is_acceptable(findings: &[Finding]) -> bool {
    !findings.iter().any(|f| f.severity == Severity::Error)
}

fn validate_tls(config: &Config, findings: &mut Vec<Finding>) {
    let tls = &config.tls;

    match (&tls.cert, &tls.key) {
        (Some(cert), Some(key)) => {
            match validate_certificate_pair(cert, key) {
                Ok(cert_report) => {
                    findings.push(Finding::ok(format!(
                        "Certificate valid until {}",
                        cert_report.not_after
                    )));
                    if cert_report.days_remaining < 30 {
                        findings.push(Finding::warn_with(
                            format!(
                                "Certificate expires in {} day(s)",
                                cert_report.days_remaining
                            ),
                            "rotate it with `accesspq pki issue` or `accesspq keygen`",
                        ));
                    }
                    if cert_report.is_ca {
                        findings.push(Finding::err(
                            "The configured certificate is a CA certificate; use a leaf certificate for the server",
                        ));
                    }
                }
                Err(message) => findings.push(Finding::err(message)),
            }

            // Private key permissions: secrets must not be world readable.
            if let Some(mode) = crate::util::permission_mode(key) {
                if mode & 0o077 != 0 {
                    findings.push(Finding::err_with(
                        format!("Private key is readable by others (mode {mode:o})"),
                        format!("run `chmod 600 {}`", key.display()),
                    ));
                } else {
                    findings.push(Finding::ok("Private key permissions are restrictive"));
                }
            }
        }
        (Some(_), None) => findings.push(Finding::err(
            "A certificate is configured but no private key; both are required",
        )),
        (None, Some(_)) => findings.push(Finding::err(
            "A private key is configured but no certificate; both are required",
        )),
        (None, None) => findings.push(Finding::warn(
            "No certificate configured; the server will refuse to start without one",
        )),
    }

    // Post-quantum key exchange.
    if tls.require_pq {
        findings.push(Finding::ok(format!(
            "Post-quantum key exchange required ({PQ_KX_GROUP})"
        )));
    } else {
        // The post-quantum hybrid group is mandatory: the configuration is
        // refused, not merely reported.
        findings.push(Finding::err_with(
            "Post-quantum key exchange is not required",
            "set `tls.require_pq = true` to refuse the non hybrid handshakes",
        ));
    }

    // 0-RTT.
    if tls.enable_0rtt {
        if !tls.zero_rtt_idempotent_only {
            findings.push(Finding::warn(
                "0-RTT is enabled without an idempotent-only restriction; 0-RTT data can be replayed",
            ));
        } else {
            findings.push(Finding::ok("0-RTT is restricted to idempotent operations"));
        }
        findings.push(Finding::warn(
            "0-RTT traffic has no forward secrecy; keep it limited to reads",
        ));
    } else {
        findings.push(Finding::ok("0-RTT is disabled (recommended)"));
    }

    // ALPN.
    if tls.alpn == PROTOCOL_NAME {
        findings.push(Finding::ok(format!("ALPN token is \"{PROTOCOL_NAME}\"")));
    } else {
        findings.push(Finding::err_with(
            format!(
                "ALPN token is \"{}\" but must be \"{PROTOCOL_NAME}\"",
                tls.alpn
            ),
            "set `tls.alpn = \"accesspq\"`",
        ));
    }

    // AEAD selection.
    match crate::crypto::aead::AeadAlgorithm::parse(&tls.aead) {
        Ok(_) => {
            let detected = crate::crypto::aead::AeadAlgorithm::detect();
            findings.push(Finding::ok(format!(
                "AEAD policy \"{}\" (hardware detected: {})",
                tls.aead, detected
            )));
        }
        Err(e) => findings.push(Finding::err(e.to_string())),
    }

    // Mutual TLS.
    //
    // The clients are authenticated by default: a node that holds a
    // certificate must be able to check the certificate of its clients.
    if tls.mtls {
        match &tls.ca {
            Some(_) => findings.push(Finding::ok(if tls.allow_unauthenticated_clients {
                "Mutual TLS is enabled, but unauthenticated clients are accepted too".to_string()
            } else {
                "Mutual TLS is enabled and client certificates are mandatory".to_string()
            })),
            None => {
                // An unprovisioned configuration — the empty document, or a
                // configuration no certificate was added to yet — is not an
                // error: it cannot start a server anyway. As soon as the node
                // holds a certificate, a missing authority *is* an error,
                // because the server would have no way to authenticate the
                // clients that connect to it.
                if tls.cert.is_some() || tls.key.is_some() {
                    findings.push(Finding::err_with(
                        "Mutual TLS is enabled but no certificate authority is configured",
                        "set `tls.ca` to the CA bundle used to validate client certificates, \
                         and issue the client certificates with `accesspq pki issue`",
                    ));
                } else {
                    findings.push(Finding::warn_with(
                        "Mutual TLS is enabled but no certificate authority is configured yet",
                        "set `tls.ca` to the CA bundle used to validate client certificates; \
                         the server refuses to start without it",
                    ));
                }
            }
        }
        if tls.allow_unauthenticated_clients {
            findings.push(Finding::warn_with(
                "Clients without a certificate are accepted",
                "set `tls.allow_unauthenticated_clients = false`: an anonymous client has no \
                 identity, so its files cannot be isolated from the files of the others",
            ));
        }
    } else {
        findings.push(Finding::warn_with(
            "Mutual TLS is disabled: the clients are not authenticated",
            "set `tls.mtls = true` and configure `tls.ca`; without it any peer that reaches \
             the listener can deposit and read files",
        ));
    }

    // The certificate this node presents when it acts as a client.
    match (&tls.client_cert, &tls.client_key) {
        (Some(cert), Some(key)) => {
            if !cert.exists() {
                findings.push(Finding::err(format!(
                    "The client certificate {} does not exist",
                    cert.display()
                )));
            }
            if !key.exists() {
                findings.push(Finding::err(format!(
                    "The client private key {} does not exist",
                    key.display()
                )));
            }
        }
        (Some(_), None) | (None, Some(_)) => findings.push(Finding::err_with(
            "The client certificate and its private key go together",
            "set both `tls.client_cert` and `tls.client_key`",
        )),
        (None, None) => {}
    }

    // Certificate pinning.
    if let Some(pin) = &tls.pin {
        let normalised = pin.trim().trim_start_matches("sha256:").replace(':', "");
        if normalised.len() == 16 || normalised.len() == 64 {
            if normalised.chars().all(|c| c.is_ascii_hexdigit()) {
                findings.push(Finding::ok("Certificate pin is well formed"));
            } else {
                findings.push(Finding::err(
                    "Certificate pin contains non hexadecimal characters",
                ));
            }
        } else {
            findings.push(Finding::err_with(
                format!(
                    "Certificate pin must be 16 or 64 hexadecimal characters, got {}",
                    normalised.len()
                ),
                "use the fingerprint reported by `accesspq inspect`",
            ));
        }
    }
}

fn validate_server(config: &Config, findings: &mut Vec<Finding>) {
    let server = &config.server;

    if server.max_connections == 0 {
        findings.push(Finding::err(
            "server.max_connections must be greater than zero",
        ));
    } else if server.max_connections > 1_000_000 {
        findings.push(Finding::warn(
            "server.max_connections is unusually large; the server may exhaust memory",
        ));
    } else {
        findings.push(Finding::ok(format!(
            "Maximum concurrent connections: {}",
            server.max_connections
        )));
    }

    if server.idle_timeout_ms < 1_000 {
        findings.push(Finding::warn(
            "server.idle_timeout_ms is very short; connections will drop during bursts",
        ));
    }

    if server.idle_timeout_ms > 3_600_000 {
        findings.push(Finding::warn(
            "server.idle_timeout_ms exceeds one hour; long-lived idle connections consume resources",
        ));
    }
}

fn validate_transport(config: &Config, findings: &mut Vec<Finding>) {
    let server = &config.server;

    // QUIC mandates a minimum path MTU of 1200 bytes (RFC 9000 §14).
    if server.mtu < 1200 {
        findings.push(Finding::err_with(
            format!(
                "server.mtu is {} but QUIC requires at least 1200",
                server.mtu
            ),
            "use 1452 for a 1500 byte Ethernet path",
        ));
    } else if server.mtu > 1500 {
        findings.push(Finding::warn(
            "server.mtu is above 1500; most paths will fragment the datagram",
        ));
    } else {
        findings.push(Finding::ok(format!("QUIC MTU is {}", server.mtu)));
    }

    if server.gso_gro {
        findings.push(Finding::ok(
            "Kernel GSO/GRO requested; the server refuses to start when unsupported",
        ));
    }

    if let Some(fallback) = &server.tcp_fallback {
        findings.push(Finding::ok(format!(
            "TCP+TLS fallback enabled on {fallback}"
        )));
        if config.tls.require_pq && config.tls.cert.is_none() {
            findings.push(Finding::err(
                "TCP fallback requires a certificate to keep TLS 1.3 post-quantum guarantees",
            ));
        }
    }

    // Exposing a listener without mutual TLS is a common misconfiguration.
    let public = server.listen.starts_with("0.0.0.0") || server.listen.starts_with("[::]");
    if public && !config.tls.mtls {
        findings.push(Finding::warn_with(
            "The listener is exposed on all interfaces without mutual TLS",
            "enable `tls.mtls = true` or bind to a specific address",
        ));
    }
}

fn validate_messaging(config: &Config, findings: &mut Vec<Finding>) {
    let messaging = &config.messaging;

    if messaging.max_size == 0 {
        findings.push(Finding::err("messaging.max_size must be greater than zero"));
    } else if messaging.max_size > 64 * 1024 * 1024 {
        findings.push(Finding::warn(
            "messaging.max_size is very large; messages will be split in many chunks",
        ));
    } else {
        findings.push(Finding::ok(format!(
            "Maximum message size: {} bytes",
            messaging.max_size
        )));
    }

    if messaging.credit_window < 4096 {
        findings.push(Finding::warn(
            "messaging.credit_window is very small; throughput will suffer",
        ));
    }

    if let Some(rate) = messaging.rate_limit {
        if rate <= 0.0 {
            findings.push(Finding::err(
                "messaging.rate_limit must be strictly positive",
            ));
        } else {
            findings.push(Finding::ok(format!("Message rate limited to {rate} msg/s")));
        }
    }
}

fn validate_transfer(config: &Config, findings: &mut Vec<Finding>) {
    let transfer = &config.transfer;

    if transfer.chunk_size < 4096 {
        findings.push(Finding::err_with(
            format!(
                "transfer.chunk_size is {} which is too small",
                transfer.chunk_size
            ),
            "use at least 4096 bytes",
        ));
    } else if transfer.chunk_size > 1024 * 1024 {
        findings.push(Finding::warn(
            "transfer.chunk_size exceeds 1 MiB; head-of-line blocking increases on lossy links",
        ));
    } else if !transfer.chunk_size.is_multiple_of(1024) {
        findings.push(Finding::warn(
            "transfer.chunk_size is not a multiple of 1024 bytes",
        ));
    } else {
        findings.push(Finding::ok(format!(
            "File chunk size: {} bytes",
            transfer.chunk_size
        )));
    }

    if transfer.chunks == 0 {
        findings.push(Finding::err("transfer.chunks must be greater than zero"));
    } else if transfer.chunks > 256 {
        findings.push(Finding::warn(
            "transfer.chunks is very high; this may exhaust file descriptors",
        ));
    }

    if !transfer.verify {
        findings.push(Finding::warn(
            "Integrity verification is disabled; corrupted transfers will not be detected",
        ));
    } else {
        findings.push(Finding::ok("File integrity is verified with BLAKE3"));
    }
}

fn validate_storage(config: &Config, findings: &mut Vec<Finding>) {
    for (label, path) in [
        ("server.file_dir", &config.server.file_dir),
        ("server.resume_dir", &config.server.resume_dir),
    ] {
        if path.as_os_str().is_empty() {
            findings.push(Finding::err(format!("{label} is empty")));
            continue;
        }
        match std::fs::create_dir_all(path) {
            Ok(()) => {
                let probe = path.join(".accesspq-write-probe");
                match std::fs::write(&probe, b"") {
                    Ok(()) => {
                        let _ = std::fs::remove_file(&probe);
                        findings.push(Finding::ok(format!(
                            "{label} is writable ({})",
                            path.display()
                        )));
                    }
                    Err(e) => findings.push(Finding::err(format!(
                        "{label} is not writable ({}): {e}",
                        path.display()
                    ))),
                }
            }
            Err(e) => findings.push(Finding::err(format!(
                "{label} cannot be created ({}): {e}",
                path.display()
            ))),
        }
    }
}

fn validate_audit(config: &Config, findings: &mut Vec<Finding>) {
    let audit = &config.audit;

    if !audit.enabled {
        findings.push(Finding::warn(
            "The audit trail is disabled; compliance exports will be incomplete",
        ));
        return;
    }

    findings.push(Finding::ok(format!(
        "Audit trail enabled with a {}-day retention",
        audit.retention_days
    )));

    match &audit.signing_key {
        Some(path) => {
            if path.exists() {
                if let Some(mode) = crate::util::permission_mode(path)
                    && mode & 0o077 != 0 {
                        findings.push(Finding::err_with(
                            format!("Audit signing key is readable by others (mode {mode:o})"),
                            format!("run `chmod 600 {}`", path.display()),
                        ));
                    }
            } else {
                findings.push(Finding::warn_with(
                    "The audit signing key does not exist yet; it will be generated on first use",
                    format!("run `accesspq audit rotate` to create {}", path.display()),
                ));
            }
        }
        None => findings.push(Finding::warn(
            "No audit signing key configured; an ephemeral key will be used, which breaks long term verification",
        )),
    }
}

fn validate_client(config: &Config, findings: &mut Vec<Finding>) {
    let client = &config.client;

    if client.insecure {
        findings.push(Finding::err(
            "client.insecure disables certificate validation; this must never be used in production",
        ));
    }

    if client.timeout_ms < 100 {
        findings.push(Finding::warn("client.timeout_ms is very short"));
    }
}

/// Certificate metadata extracted during validation.
struct CertificateReport {
    not_after: String,
    days_remaining: i64,
    is_ca: bool,
}

/// Parse a certificate/key pair and compare their public keys.
fn validate_certificate_pair(cert: &Path, key: &Path) -> Result<CertificateReport, String> {
    let cert_bytes =
        crate::util::read_file(cert).map_err(|e| format!("cannot read {}: {e}", cert.display()))?;
    let key_bytes =
        crate::util::read_file(key).map_err(|e| format!("cannot read {}: {e}", key.display()))?;

    let certs = CertificateDer::pem_slice_iter(&cert_bytes)
        .collect::<std::result::Result<Vec<_>, _>>()
        .map_err(|e| format!("invalid certificate {}: {e}", cert.display()))?;
    let leaf = certs
        .into_iter()
        .next()
        .ok_or_else(|| format!("{} contains no certificate", cert.display()))?;

    let key_der = PrivateKeyDer::from_pem_slice(&key_bytes)
        .map_err(|e| format!("invalid private key {}: {e}", key.display()))?;

    // The private key must be usable by the TLS stack.
    let signing_key = rustls::crypto::aws_lc_rs::sign::any_supported_type(&key_der)
        .map_err(|e| format!("unsupported private key {}: {e}", key.display()))?;

    // Compare the SubjectPublicKeyInfo of the key with the one in the
    // certificate: they must be identical for the pair to be usable.
    let key_spki = signing_key
        .public_key()
        .ok_or_else(|| "the private key type does not expose a public key".to_string())?;

    let info = parse_certificate(leaf.as_ref())
        .ok_or_else(|| format!("cannot parse the certificate {}", cert.display()))?;

    // The SubjectPublicKeyInfo of the key is the whole element, tag and
    // length included.
    if info.spki != key_spki.as_ref() {
        return Err(format!(
            "the private key {} does not match the certificate {}",
            key.display(),
            cert.display()
        ));
    }

    let now = crate::util::now_secs() as i64;
    let days = (info.not_after - now).div_euclid(86_400);

    Ok(CertificateReport {
        not_after: crate::util::format_rfc3339(info.not_after as u64),
        days_remaining: days,
        is_ca: info.is_ca,
    })
}

/// Information extracted from a DER certificate.
pub(crate) struct CertInfo {
    /// `notBefore`, as a Unix timestamp.
    pub(crate) not_before: i64,
    /// `notAfter`, as a Unix timestamp.
    pub(crate) not_after: i64,
    /// Whether the certificate carries the `basicConstraints` CA flag.
    is_ca: bool,
    /// The raw SubjectPublicKeyInfo of the certificate.
    pub(crate) spki: Vec<u8>,
    /// The `commonName` of the subject, when it carries one.
    ///
    /// The server uses it to name the directory that holds the files of an
    /// authenticated client. It is only read from a certificate that the
    /// authority signed and that the TLS handshake verified.
    pub(crate) subject_cn: Option<String>,
}

/// Parse the fields AccessPQ needs from a DER certificate.
///
/// This is a deliberately small parser: it only reads the validity window,
/// the basic constraints flag and the SubjectPublicKeyInfo. It never takes
/// security decisions — the authoritative validation is performed by
/// rustls/webpki during the handshake.
pub(crate) fn parse_certificate(der: &[u8]) -> Option<CertInfo> {
    let mut offset = 0usize;
    // Certificate ::= SEQUENCE { tbsCertificate, signatureAlgorithm, signature }
    let (_, content_start, _) = read_tlv(der, &mut offset)?;
    // The signed part is the first element of the sequence.
    let mut offset = content_start;
    let (_, tbs_start, tbs_end) = read_tlv(der, &mut offset)?; // tbsCertificate

    let mut inner = tbs_start;
    // Each element is kept with the offset of its tag, so that the exact
    // bytes of the SubjectPublicKeyInfo can be compared with the ones of the
    // private key.
    let mut elements: Vec<(u8, usize, usize, usize)> = Vec::new();
    while inner < tbs_end {
        let element_start = inner;
        let (tag, content_start, content_end) = read_tlv(der, &mut inner)?;
        elements.push((tag, element_start, content_start, content_end));
    }

    // tbsCertificate ::= SEQUENCE {
    //   version [0] EXPLICIT, serialNumber, signature, issuer,
    //   validity, subject, subjectPublicKeyInfo, ... }
    let validity_index = elements
        .iter()
        .position(|(_, _, start, end)| parse_validity_sequence(&der[*start..*end]).is_some())?;

    let spki_index = validity_index + 2;
    let (_, spki_element, _, spki_end) = *elements.get(spki_index)?;
    let (not_before, not_after) =
        parse_validity_sequence(&der[elements[validity_index].2..elements[validity_index].3])?;

    // The subject sits between the validity and the SubjectPublicKeyInfo.
    let subject_cn = elements
        .get(validity_index + 1)
        .and_then(|(_, _, start, end)| common_name(&der[*start..*end]));

    Some(CertInfo {
        not_before,
        not_after,
        is_ca: basic_constraints_ca(der),
        // The whole element, tag and length included, is the
        // SubjectPublicKeyInfo of the certificate.
        spki: der[spki_element..spki_end].to_vec(),
        subject_cn,
    })
}

/// Read the `commonName` (OID 2.5.4.3) from the content of a `Name`.
///
/// `Name ::= SEQUENCE OF SET OF SEQUENCE { type, value }`. The walk is
/// deliberately tolerant: it looks for the encoded OID `06 03 55 04 03`
/// inside the subject and reads the string that follows it. A certificate
/// whose subject cannot be read simply carries no common name.
fn common_name(subject: &[u8]) -> Option<String> {
    // OID 2.5.4.3 (id-at-commonName), encoded as 06 03 55 04 03.
    const OID: [u8; 5] = [0x06, 0x03, 0x55, 0x04, 0x03];

    let mut index = 0usize;
    while index + OID.len() < subject.len() {
        if subject[index..index + OID.len()] == OID {
            let mut offset = index + OID.len();
            let (tag, start, end) = read_tlv(subject, &mut offset)?;
            // The value is a DirectoryString: UTF8String, PrintableString,
            // IA5String, TeletexString or BMPString. Only the ASCII friendly
            // ones are read; anything else is reported as absent rather
            // than guessed.
            if matches!(tag, 0x0C | 0x13 | 0x16 | 0x14) {
                let value = std::str::from_utf8(&subject[start..end]).ok()?;
                let value = value.trim().to_string();
                if !value.is_empty() {
                    return Some(value);
                }
            }
            return None;
        }
        index += 1;
    }
    None
}

/// Read a DER tag-length-value, returning `(tag, content_start, content_end)`.
fn read_tlv(buf: &[u8], offset: &mut usize) -> Option<(u8, usize, usize)> {
    let tag = *buf.get(*offset)?;
    *offset += 1;
    let (len, _) = read_length(buf, offset)?;
    let start = *offset;
    let end = start.checked_add(len)?;
    // The element must fit in the buffer: a malformed certificate must never
    // make the validator panic.
    if end > buf.len() {
        return None;
    }
    *offset = end;
    Some((tag, start, end))
}

/// Parse the content of a `Validity` SEQUENCE (`notBefore`, `notAfter`).
///
/// The slice is the content of the sequence, so it starts with the first
/// time.
fn parse_validity_sequence(inner: &[u8]) -> Option<(i64, i64)> {
    let mut offset = 0usize;
    let mut times = Vec::new();
    for _ in 0..2 {
        let (tag, start, end) = read_tlv(inner, &mut offset)?;
        times.push(parse_asn1_time(tag, &inner[start..end])?);
    }
    match times.as_slice() {
        [not_before, not_after] => Some((*not_before, *not_after)),
        _ => None,
    }
}

/// Parse an ASN.1 UTCTime or GeneralizedTime into a Unix timestamp.
fn parse_asn1_time(tag: u8, value: &[u8]) -> Option<i64> {
    let text = std::str::from_utf8(value).ok()?;
    let (year, rest) = match tag {
        // UTCTime: YYMMDDHHMMSSZ
        0x17 => {
            if text.len() < 13 {
                return None;
            }
            let yy: i64 = text[0..2].parse().ok()?;
            let year = if yy >= 50 { 1900 + yy } else { 2000 + yy };
            (year, &text[2..])
        }
        // GeneralizedTime: YYYYMMDDHHMMSSZ
        0x18 => {
            if text.len() < 15 {
                return None;
            }
            let year: i64 = text[0..4].parse().ok()?;
            (year, &text[4..])
        }
        _ => return None,
    };

    let month: i64 = rest.get(0..2)?.parse().ok()?;
    let day: i64 = rest.get(2..4)?.parse().ok()?;
    let hour: i64 = rest.get(4..6)?.parse().ok()?;
    let minute: i64 = rest.get(6..8)?.parse().ok()?;
    let second: i64 = rest.get(8..10).unwrap_or("0").parse().unwrap_or(0);

    Some(days_from_civil(year, month, day) * 86_400 + hour * 3600 + minute * 60 + second)
}

/// Days between the Unix epoch and a civil date.
fn days_from_civil(y: i64, m: i64, d: i64) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = y - era * 400;
    let mp = (m + 9) % 12;
    let doy = (153 * mp + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

/// Detect the `basicConstraints` CA flag in a DER certificate.
///
/// The extension is looked up by its OID (2.5.29.19) and the boolean is read
/// at its exact place: `SEQUENCE { BOOLEAN TRUE }` inside the OCTET STRING
/// that wraps the value of the extension. A leaf certificate carries
/// `BOOLEAN FALSE`, or no boolean at all.
///
/// The parser walks complete tag-length-value elements. It used to skip a
/// fixed two bytes for the `critical` flag, which is three bytes long
/// (`01 01 FF`): the walk landed on the value of the flag instead of on the
/// OCTET STRING, and the function answered `false` for *every* real
/// authority certificate. The check that refuses a CA certificate used as a
/// server certificate therefore never fired.
fn basic_constraints_ca(der: &[u8]) -> bool {
    // OID 2.5.29.19, encoded as 06 03 55 1D 13.
    const OID: [u8; 5] = [0x06, 0x03, 0x55, 0x1D, 0x13];

    let mut index = 0usize;
    while index + OID.len() <= der.len() {
        if der[index..index + OID.len()] == OID {
            let mut offset = index + OID.len();

            // The extension may carry the "critical" flag, as a complete
            // `BOOLEAN` element: tag, length and value.
            if der.get(offset) == Some(&0x01) {
                let mut probe = offset;
                if read_tlv(der, &mut probe).is_some() {
                    offset = probe;
                }
            }

            // The value of the extension is wrapped in an OCTET STRING,
            // whose content is `SEQUENCE { cA BOOLEAN DEFAULT FALSE,
            // pathLenConstraint INTEGER OPTIONAL }`.
            let mut probe = offset;
            if let Some((0x04, start, end)) = read_tlv(der, &mut probe) {
                let content = &der[start..end];
                let mut inner = 0usize;
                if let Some((0x30, sequence_start, sequence_end)) = read_tlv(content, &mut inner) {
                    let sequence = &content[sequence_start..sequence_end];
                    let mut field = 0usize;
                    if let Some((0x01, value_start, value_end)) = read_tlv(sequence, &mut field) {
                        // DER encodes TRUE as 0xFF; any non zero byte is
                        // accepted here, the decision is a refusal.
                        return value_end == value_start + 1 && sequence[value_start] != 0;
                    }
                }
                // The extension is present and carries no boolean: `cA`
                // defaults to FALSE.
                return false;
            }
        }
        index += 1;
    }
    false
}

/// The validity window written in a DER certificate: `(notBefore, notAfter)`,
/// as Unix timestamps.
///
/// This is what the certificate *says*, and it is the only thing the tool
/// should ever announce. A validity computed on the side, and printed
/// without reading the certificate back, is how a command came to announce
/// an authority valid until the year 24461 while the certificate it had just
/// written expired in 2036.
pub(crate) fn declared_validity(der: &[u8]) -> Option<(i64, i64)> {
    let info = parse_certificate(der)?;
    Some((info.not_before, info.not_after))
}

/// The validity window written in a PEM encoded certificate.
pub(crate) fn declared_validity_of_pem(pem: &str) -> Option<(i64, i64)> {
    let der = CertificateDer::from_pem_slice(pem.as_bytes()).ok()?;
    declared_validity(der.as_ref())
}

fn read_length(buf: &[u8], offset: &mut usize) -> Option<(usize, usize)> {
    let first = *buf.get(*offset)?;
    *offset += 1;
    if first & 0x80 == 0 {
        return Some((first as usize, 1));
    }
    let count = (first & 0x7f) as usize;
    if count == 0 || count > 4 {
        return None;
    }
    let mut len = 0usize;
    for _ in 0..count {
        let byte = *buf.get(*offset)?;
        *offset += 1;
        len = (len << 8) | byte as usize;
    }
    Some((len, count + 1))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_configuration_has_no_error() {
        let mut config = Config::default();
        let scratch = crate::util::unique_temp_dir("validate");
        config.server.file_dir = scratch.join("incoming");
        config.server.resume_dir = scratch.join("resume");
        let findings = validate(&config);
        assert!(is_acceptable(&findings), "unexpected errors: {findings:#?}");
    }

    #[test]
    fn missing_certificate_is_reported() {
        let mut config = Config::default();
        let scratch = crate::util::unique_temp_dir("validate");
        config.server.file_dir = scratch.join("incoming");
        config.server.resume_dir = scratch.join("resume");
        config.tls.cert = Some("/nonexistent/cert.pem".into());
        config.tls.key = Some("/nonexistent/key.pem".into());
        let findings = validate(&config);
        assert!(findings.iter().any(|f| f.severity == Severity::Error));
    }

    #[test]
    fn wrong_alpn_is_an_error() {
        let mut config = Config::default();
        let scratch = crate::util::unique_temp_dir("validate");
        config.server.file_dir = scratch.join("incoming");
        config.server.resume_dir = scratch.join("resume");
        config.tls.alpn = "http/1.1".into();
        let findings = validate(&config);
        assert!(findings.iter().any(|f| f.severity == Severity::Error));
    }

    #[test]
    fn zero_rtt_without_restriction_warns() {
        let mut config = Config::default();
        let scratch = crate::util::unique_temp_dir("validate");
        config.server.file_dir = scratch.join("incoming");
        config.server.resume_dir = scratch.join("resume");
        config.tls.enable_0rtt = true;
        config.tls.zero_rtt_idempotent_only = false;
        let findings = validate(&config);
        assert!(
            findings
                .iter()
                .any(|f| f.severity == Severity::Warn && f.message.contains("0-RTT"))
        );
    }

    #[test]
    fn mtls_without_ca_is_an_error() {
        // A provisioned node — one that holds a certificate — must be able
        // to authenticate its clients: without an authority, the server
        // would accept nobody, or worse, everybody.
        let mut config = Config::default();
        let scratch = crate::util::unique_temp_dir("validate");
        config.server.file_dir = scratch.join("incoming");
        config.server.resume_dir = scratch.join("resume");
        config.tls.mtls = true;
        config.tls.cert = Some("/nonexistent/cert.pem".into());
        config.tls.key = Some("/nonexistent/key.pem".into());
        let findings = validate(&config);
        assert!(
            findings.iter().any(|f| f.severity == Severity::Error
                && f.message
                    .contains("Mutual TLS is enabled but no certificate authority")),
            "unexpected findings: {findings:#?}"
        );
    }

    #[test]
    fn the_default_configuration_authenticates_its_clients() {
        // The empty document stays usable — it reports a warning, not an
        // error — but it already asks for mutual TLS.
        let mut config = Config::default();
        let scratch = crate::util::unique_temp_dir("validate");
        config.server.file_dir = scratch.join("incoming");
        config.server.resume_dir = scratch.join("resume");
        assert!(config.tls.mtls);
        let findings = validate(&config);
        assert!(is_acceptable(&findings), "unexpected errors: {findings:#?}");
        assert!(
            findings.iter().any(|f| f.message.contains("Mutual TLS")),
            "the state of the mutual TLS must be reported: {findings:#?}"
        );
    }

    #[test]
    fn disabling_the_mutual_tls_is_reported() {
        let mut config = Config::default();
        let scratch = crate::util::unique_temp_dir("validate");
        config.server.file_dir = scratch.join("incoming");
        config.server.resume_dir = scratch.join("resume");
        config.tls.mtls = false;
        let findings = validate(&config);
        assert!(
            findings
                .iter()
                .any(|f| f.severity == Severity::Warn
                    && f.message.contains("Mutual TLS is disabled")),
            "unexpected findings: {findings:#?}"
        );
    }

    #[test]
    fn civil_date_conversion() {
        assert_eq!(days_from_civil(1970, 1, 1), 0);
        assert_eq!(days_from_civil(2000, 2, 29), 11016);
    }
}
