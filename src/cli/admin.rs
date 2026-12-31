//! The administrative commands: `inspect`, `control`, `config`, `audit`,
//! `sbom`, `compliance` and `version`.

use std::path::PathBuf;

use clap::{Args, Subcommand};
use serde::Serialize;

use crate::config::model::Config;
use crate::error::{Error, Result};

/// Arguments of `accesspq inspect`.
#[derive(Debug, Args)]
pub struct InspectArgs {
    /// The object to inspect.
    #[command(subcommand)]
    pub action: InspectAction,
}

/// The objects that can be inspected.
#[derive(Debug, Subcommand)]
pub enum InspectAction {
    /// Inspect a certificate.
    Certificate {
        /// Path of the PEM encoded certificate.
        #[arg(short, long)]
        file: PathBuf,
    },
    /// Inspect a frame, given as a hexadecimal string.
    Frame {
        /// The hexadecimal representation of the frame.
        #[arg(long = "hex")]
        hex: String,
    },
    /// Inspect the state of the local certificate authority.
    Pki {
        /// Directory of the authority.
        #[arg(short, long)]
        root: Option<PathBuf>,
    },
    /// Inspect the configuration.
    Config,
}

/// The summary of an APQ-MP frame.
#[derive(Debug, Serialize)]
pub struct FrameSummary {
    /// The type of the frame.
    pub frame_type: String,
    /// The raw flag bits.
    pub flags: u8,
    /// The sequence number.
    pub sequence: u32,
    /// The creation timestamp.
    pub timestamp: u64,
    /// The identifier of the message.
    pub message_id: String,
    /// The length of the payload.
    pub payload_len: usize,
    /// The payload, in hexadecimal.
    pub payload: String,
}

/// The description of a certificate.
#[derive(Debug, Serialize)]
pub struct CertificateInfo {
    /// The SHA-256 fingerprint.
    pub fingerprint: String,
    /// The PEM representation.
    pub pem: String,
    /// The number of bytes of the DER representation.
    pub der_length: usize,
}

/// Inspect an object.
pub fn inspect(args: InspectArgs, config: &Config, json: bool) -> Result<i32> {
    match args.action {
        InspectAction::Certificate { file } => {
            let pem = crate::util::read_to_string(&file)?;
            let certificates = crate::transport::tls::load_certs(&file)?;
            let der = certificates
                .first()
                .map(|cert| cert.as_ref())
                .unwrap_or(&[]);
            let info = CertificateInfo {
                fingerprint: hex::encode(crate::crypto::sha256(der)),
                pem,
                der_length: der.len(),
            };
            crate::cli::output(json, &info, |value| {
                println!("fingerprint     : {}", value.fingerprint);
                println!("der length      : {}", value.der_length);
                println!("-----");
                print!("{}", value.pem);
            });
            Ok(0)
        }
        InspectAction::Frame { hex } => {
            let bytes = hex::decode(hex.trim())
                .map_err(|_| Error::config("the frame must be a hexadecimal string".to_string()))?;
            let frame = crate::apq_mp::frame::Frame::decode_unverified(&bytes)
                .map_err(|e| Error::protocol(format!("invalid frame: {e}")))?;
            let summary = FrameSummary {
                frame_type: format!("{:?}", frame.header.frame_type),
                flags: frame.header.flags.bits(),
                sequence: frame.header.seq,
                timestamp: frame.header.timestamp,
                message_id: frame.header.msg_id.to_string(),
                payload_len: frame.header.payload_len as usize,
                payload: hex::encode(&frame.payload),
            };
            crate::cli::output(json, &summary, |value| {
                println!("type            : {}", value.frame_type);
                println!("flags           : 0x{:02x}", value.flags);
                println!("sequence        : {}", value.sequence);
                println!("message id      : {}", value.message_id);
                println!("timestamp       : {}", value.timestamp);
                println!("payload length  : {}", value.payload_len);
                println!("payload         : {}", value.payload);
            });
            Ok(0)
        }
        InspectAction::Pki { root } => {
            let pki = match root {
                Some(root) => crate::pki::Pki::open(&root)?,
                None => crate::pki::Pki::default_location()?,
            };
            let index = pki.index()?;
            // The validity of the authority is read from the certificate of
            // the authority, never recomputed from the index: the certificate
            // is what the peers check, and the only date worth printing.
            let validity = pki.authority_validity().ok();
            let expired = pki.authority_has_expired().unwrap_or(false);
            crate::cli::output(json, &index, |value| {
                println!("authority       : {}", value.ca.name);
                println!("key type        : {}", value.ca.key_type);
                println!("fingerprint     : {}", value.ca.fingerprint);
                println!("created         : {}", value.ca.created_at);
                match validity {
                    Some((not_before, not_after)) => {
                        println!(
                            "valid from      : {}",
                            crate::util::format_rfc3339(not_before)
                        );
                        println!(
                            "valid until     : {}{}",
                            crate::util::format_rfc3339(not_after),
                            if expired { "  (EXPIRED)" } else { "" }
                        );
                    }
                    None => println!("valid until     : unknown (the certificate is unreadable)"),
                }
                println!("certificates    : {}", value.certificates.len());
                if expired {
                    println!(
                        "warning         : the certificate of the authority has expired; the \
                         certificates it issued are no longer accepted"
                    );
                }
            });
            Ok(0)
        }
        InspectAction::Config => {
            let text = config.to_toml()?;
            crate::cli::output(json, config, |_| print!("{text}"));
            Ok(0)
        }
    }
}

/// Arguments of `accesspq control`.
#[derive(Debug, Args)]
pub struct ControlArgs {
    /// The operation to perform.
    #[command(subcommand)]
    pub action: ControlAction,
}

/// The operations of `accesspq control`.
#[derive(Debug, Subcommand)]
pub enum ControlAction {
    /// Show the status of the control plane.
    Status {
        /// Address of the control plane.
        #[arg(long)]
        url: Option<String>,
    },
    /// List the connected clients.
    Clients {
        /// Address of the control plane.
        #[arg(long)]
        url: Option<String>,
    },
    /// List the sessions.
    Sessions {
        /// Address of the control plane.
        #[arg(long)]
        url: Option<String>,
    },
    /// Show the Prometheus metrics.
    Metrics {
        /// Address of the Prometheus metrics endpoint.
        ///
        /// Defaults to `control.metrics_addr`, where the metrics live: the
        /// JSON API of the control plane does not serve them.
        #[arg(long)]
        url: Option<String>,
    },
    /// Check that the control plane is alive.
    Health {
        /// Address of the control plane.
        #[arg(long)]
        url: Option<String>,
    },
}

/// Talk to the control plane.
pub fn control(args: ControlArgs, config: &Config, json: bool) -> Result<i32> {
    let url = match &args.action {
        // The Prometheus metrics live on their own endpoint
        // (`control.metrics_addr`): the JSON API of the control plane does
        // not serve them.
        ControlAction::Metrics { url: Some(value) } => value.clone(),
        ControlAction::Metrics { url: None } => {
            if !config.control.metrics {
                return Err(Error::config(
                    "the metrics endpoint is disabled: set `control.metrics = true`, or pass --url",
                ));
            }
            config.control.metrics_addr.clone()
        }
        ControlAction::Status { url }
        | ControlAction::Clients { url }
        | ControlAction::Sessions { url }
        | ControlAction::Health { url } => {
            url.clone().unwrap_or_else(|| config.control.url.clone())
        }
    };

    let client = crate::control::ControlClient::new(&url)?.with_config_token(config);

    match args.action {
        ControlAction::Status { .. } => {
            let status = client.status()?;
            crate::cli::output(json, &status, |value| {
                println!(
                    "{}",
                    serde_json::to_string_pretty(value).unwrap_or_default()
                );
            });
        }
        ControlAction::Clients { .. } => {
            let clients = client.clients()?;
            crate::cli::output(json, &clients, |value| {
                println!(
                    "{}",
                    serde_json::to_string_pretty(value).unwrap_or_default()
                );
            });
        }
        ControlAction::Sessions { .. } => {
            let sessions = client.sessions()?;
            crate::cli::output(json, &sessions, |value| {
                println!(
                    "{}",
                    serde_json::to_string_pretty(value).unwrap_or_default()
                );
            });
        }
        ControlAction::Metrics { .. } => {
            let metrics = client.metrics()?;
            print!("{metrics}");
        }
        ControlAction::Health { .. } => {
            let health = client.health()?;
            crate::cli::output(json, &health, |value| {
                println!(
                    "{}",
                    serde_json::to_string_pretty(value).unwrap_or_default()
                );
            });
        }
    }
    Ok(0)
}

/// Arguments of `accesspq config`.
#[derive(Debug, Args)]
pub struct ConfigArgs {
    /// The operation to perform.
    #[command(subcommand)]
    pub action: ConfigAction,
}

/// The operations of `accesspq config`.
#[derive(Debug, Subcommand)]
pub enum ConfigAction {
    /// Show the effective configuration.
    Show,
    /// Validate the configuration.
    Validate,
    /// Write a configuration file with the default values.
    Init {
        /// Path of the file.
        #[arg(short, long, default_value = "accesspq.toml")]
        output: PathBuf,
        /// Overwrite an existing file.
        #[arg(long)]
        force: bool,
    },
}

/// The result of the validation.
#[derive(Debug, Serialize)]
pub struct ValidationResult {
    /// Whether the configuration is valid.
    pub valid: bool,
    /// The findings of the validation.
    pub findings: Vec<ValidationFinding>,
}

/// A single finding of the validation.
#[derive(Debug, Serialize)]
pub struct ValidationFinding {
    /// The severity, `[OK]`, `[WARN]` or `[ERR]`.
    pub severity: String,
    /// The description of the finding.
    pub message: String,
    /// The suggested remediation.
    pub remediation: Option<String>,
}

/// Show or validate the configuration.
pub fn config(args: ConfigArgs, config: &Config, json: bool) -> Result<i32> {
    match args.action {
        ConfigAction::Show => {
            let text = config.to_toml()?;
            crate::cli::output(json, config, |_| print!("{text}"));
            Ok(0)
        }
        ConfigAction::Validate => {
            let findings = crate::config::validate::validate(config);
            let result = ValidationResult {
                valid: crate::config::validate::is_acceptable(&findings),
                findings: findings
                    .iter()
                    .map(|finding| ValidationFinding {
                        severity: finding.severity.label().to_string(),
                        message: finding.message.clone(),
                        remediation: finding.remediation.clone(),
                    })
                    .collect(),
            };
            crate::cli::output(json, &result, |value| {
                if value.valid {
                    println!("the configuration is valid");
                } else {
                    println!("the configuration is invalid:");
                }
                for finding in &value.findings {
                    println!(
                        "{} {}{}",
                        finding.severity,
                        finding.message,
                        finding
                            .remediation
                            .as_ref()
                            .map(|r| format!(" — {r}"))
                            .unwrap_or_default()
                    );
                }
            });
            Ok(if result.valid { 0 } else { 1 })
        }
        ConfigAction::Init { output, force } => {
            if output.exists() && !force {
                return Err(Error::config(format!(
                    "{} already exists, use --force to overwrite it",
                    output.display()
                )));
            }
            let mut config = Config::default();
            config.resolve_paths();
            let text = config.to_toml()?;
            crate::util::atomic_write(&output, text.as_bytes())?;
            println!("wrote {}", output.display());
            Ok(0)
        }
    }
}

/// Arguments of `accesspq audit`.
#[derive(Debug, Args)]
pub struct AuditArgs {
    /// The operation to perform.
    #[command(subcommand)]
    pub action: AuditAction,
}

/// The operations of `accesspq audit`.
#[derive(Debug, Subcommand)]
pub enum AuditAction {
    /// Verify the hash chain and the signatures.
    Verify {
        /// Path of the audit trail.
        #[arg(short, long)]
        file: Option<PathBuf>,
        /// Verify the chain only, and accept a trail that carries no anchor.
        ///
        /// Without it, a trail whose anchor is missing is refused: the chain
        /// alone cannot tell a complete trail from a truncated one.
        #[arg(long)]
        allow_unanchored: bool,
        /// The number of records the trail must hold.
        ///
        /// Use it when the length of the trail is published somewhere else,
        /// in a monitoring system for example: a trail that holds another
        /// number of records is refused.
        #[arg(long, value_name = "N")]
        expect_records: Option<u64>,
    },
    /// Show the last records of the trail.
    Show {
        /// Path of the audit trail.
        #[arg(short, long)]
        file: Option<PathBuf>,
        /// Number of records to show.
        #[arg(long, default_value_t = 20)]
        limit: usize,
    },
    /// Rotate the signing key.
    Rotate {
        /// Path of the audit trail.
        #[arg(short, long)]
        file: Option<PathBuf>,
    },
}

/// The result of the verification.
#[derive(Debug, Serialize)]
pub struct AuditVerification {
    /// The number of records.
    pub records: usize,
    /// Whether the chain is valid.
    pub valid: bool,
    /// The path of the trail.
    pub path: String,
    /// Whether the trail carries a signed anchor.
    pub anchored: bool,
    /// Whether the completeness of the trail was established.
    pub complete: bool,
    /// The number of records the anchor states, when there is one.
    pub expected_records: Option<u64>,
    /// The reason of the failure, when the trail did not verify.
    pub error: Option<String>,
}

/// Inspect the audit trail.
pub fn audit(args: AuditArgs, config: &Config, json: bool) -> Result<i32> {
    let (trail, key_path) = match &args.action {
        AuditAction::Verify { file, .. }
        | AuditAction::Show { file, .. }
        | AuditAction::Rotate { file } => (
            file.clone().unwrap_or_else(|| default_trail(config)),
            config
                .audit
                .signing_key
                .clone()
                .unwrap_or_else(|| default_trail(config).with_extension("key")),
        ),
    };

    match args.action {
        AuditAction::Verify {
            allow_unanchored,
            expect_records,
            ..
        } => {
            // The trail is verified against the key of the day and, for
            // the records that were signed before the rotations, against
            // the retired keys of the keyring.
            let current = load_key(&key_path)?;
            let mut keys = vec![current];
            keys.extend(crate::audit::log::load_keyring(
                &crate::audit::log::keyring_path(&key_path),
            )?);

            // A trail that fails the verification is reported as INVALID,
            // with the reason, instead of being reported as an error of the
            // command: the answer of the tool must be "this trail is not
            // intact", not "something went wrong".
            let options = crate::audit::log::VerifyOptions {
                allow_unanchored,
                expect_records,
            };
            let outcome = crate::audit::log::verify_report(&trail, &keys, options);
            let result = match outcome {
                Ok(report) => AuditVerification {
                    records: report.records,
                    valid: report.records > 0 && (report.complete || allow_unanchored),
                    path: trail.display().to_string(),
                    anchored: report.anchored,
                    complete: report.complete,
                    expected_records: report.expected_records,
                    error: None,
                },
                Err(error) => AuditVerification {
                    records: crate::audit::log::read_records(&trail)
                        .map(|records| records.len())
                        .unwrap_or(0),
                    valid: false,
                    path: trail.display().to_string(),
                    anchored: crate::audit::log::anchor_path(&trail).exists(),
                    complete: false,
                    expected_records: None,
                    error: Some(error.to_string()),
                },
            };
            crate::cli::output(json, &result, |value| {
                println!("trail           : {}", value.path);
                println!("records         : {}", value.records);
                println!(
                    "anchor          : {}",
                    match (value.anchored, value.expected_records) {
                        (true, Some(expected)) => format!("{expected} record(s) announced"),
                        (true, None) => "present".to_string(),
                        (false, _) =>
                            "MISSING — the length of the trail cannot be proven".to_string(),
                    }
                );
                println!(
                    "status          : {}",
                    if value.valid { "valid" } else { "INVALID" }
                );
                if let Some(error) = &value.error {
                    println!("reason          : {error}");
                } else if !value.complete {
                    println!(
                        "warning         : the chain is valid, but the completeness of the trail \
                         was not established"
                    );
                }
            });
            Ok(if result.valid { 0 } else { 1 })
        }
        AuditAction::Show { limit, .. } => {
            let records = crate::audit::log::read_records(&trail)?;
            let selected: Vec<_> = records
                .iter()
                .rev()
                .take(limit)
                .collect::<Vec<_>>()
                .into_iter()
                .rev()
                .collect();
            crate::cli::output(json, &selected, |values| {
                for record in values {
                    println!(
                        "{:>8}  {}  {}  {}",
                        record.sequence,
                        crate::util::format_rfc3339(record.timestamp / 1000),
                        record.event,
                        record.detail
                    );
                }
            });
            Ok(0)
        }
        AuditAction::Rotate { .. } => {
            if let Some(parent) = key_path.parent() {
                crate::util::ensure_private_dir(parent)?;
            }
            // The key that signs the trail today is archived before it is
            // replaced: the records it signed stay verifiable.
            if key_path.exists() {
                let retiring = crate::audit::log::load_key(&key_path)?;
                crate::audit::log::archive_key(
                    &crate::audit::log::keyring_path(&key_path),
                    &retiring.verifying_key(),
                )?;
            }
            crate::audit::log::generate_key(&key_path)?;
            println!("rotated the audit signing key ({})", key_path.display());
            Ok(0)
        }
    }
}

/// The default path of the audit trail.
fn default_trail(config: &Config) -> PathBuf {
    config
        .audit
        .signing_key
        .clone()
        .map(|key| key.with_extension("log"))
        .unwrap_or_else(|| crate::util::audit_root().join("audit.log"))
}

/// Load the audit signing key.
fn load_key(path: &std::path::Path) -> Result<ed25519_dalek::VerifyingKey> {
    let signing = crate::audit::log::load_key(path)?;
    Ok(signing.verifying_key())
}

/// Arguments of `accesspq sbom`.
#[derive(Debug, Args)]
pub struct SbomArgs {
    /// The operation to perform.
    #[command(subcommand)]
    pub action: SbomAction,
}

/// The operations of `accesspq sbom`.
#[derive(Debug, Subcommand)]
pub enum SbomAction {
    /// Generate the SPDX bill of materials.
    Generate {
        /// Write the bill of materials in this file.
        #[arg(short, long)]
        output: Option<PathBuf>,
    },
    /// Generate a signed manifest of the artefacts.
    Provenance {
        /// The artefacts to include in the manifest.
        #[arg(required = true)]
        artifacts: Vec<PathBuf>,
        /// Path of the manifest.
        #[arg(short, long, default_value = "provenance.json")]
        output: PathBuf,
        /// Path of the signing key.
        ///
        /// A provenance manifest is always signed: the key is required.
        #[arg(long)]
        key: PathBuf,
    },
    /// Verify a signed manifest.
    Verify {
        /// Path of the manifest.
        #[arg(short, long)]
        manifest: PathBuf,
        /// Directory holding the artefacts.
        #[arg(long, default_value = ".")]
        directory: PathBuf,
    },
}

/// Generate the bill of materials.
pub fn sbom(args: SbomArgs, config: &Config, json: bool) -> Result<i32> {
    let _ = config;
    match args.action {
        SbomAction::Generate { output } => {
            let document = crate::sbom::spdx_document()?;
            let text = serde_json::to_string_pretty(&document)
                .map_err(|e| Error::other(format!("cannot serialise the SBOM: {e}")))?;
            match output {
                Some(path) => {
                    crate::util::atomic_write(&path, text.as_bytes())?;
                    println!("wrote {}", path.display());
                }
                None => print!("{text}"),
            }
            Ok(0)
        }
        SbomAction::Provenance {
            artifacts,
            output,
            key,
        } => {
            let mut manifest = crate::sbom::Manifest::new("accesspq", crate::VERSION, &artifacts)?;

            // A manifest is signed, or it proves nothing: the command
            // refuses to write an unsigned one.
            let signing = crate::audit::log::load_key(&key)?;
            manifest.sign(&signing);

            let text = serde_json::to_string_pretty(&manifest)
                .map_err(|e| Error::other(format!("cannot serialise the manifest: {e}")))?;
            crate::util::atomic_write(&output, text.as_bytes())?;
            println!("wrote {}", output.display());
            Ok(0)
        }
        SbomAction::Verify {
            manifest,
            directory,
        } => {
            let text = crate::util::read_to_string(&manifest)?;
            let manifest: crate::sbom::Manifest = serde_json::from_str(&text)
                .map_err(|e| Error::other(format!("invalid manifest: {e}")))?;

            let signed = manifest.verify();
            let failures = crate::sbom::verify_artifacts(&manifest, &directory)?;
            let unsigned = manifest.signature.is_none() || manifest.public_key.is_none();

            crate::cli::output(json, &(signed, &failures), |(signed, failures)| {
                println!(
                    "signature       : {}",
                    if *signed {
                        "valid"
                    } else if unsigned {
                        "UNSIGNED"
                    } else {
                        "INVALID"
                    }
                );
                for failure in failures.iter() {
                    println!("  failure : {failure}");
                }
            });

            Ok(if signed && failures.is_empty() { 0 } else { 1 })
        }
    }
}

/// Arguments of `accesspq compliance`.
#[derive(Debug, Args)]
pub struct ComplianceArgs {
    /// The operation to perform.
    #[command(subcommand)]
    pub action: ComplianceAction,
}

/// The operations of `accesspq compliance`.
#[derive(Debug, Subcommand)]
pub enum ComplianceAction {
    /// Generate a compliance report.
    Report {
        /// The framework: `rgpd`, `iso27001`, `nist` or `anssi`.
        #[arg(long, default_value = "rgpd")]
        framework: String,
        /// The output format: `text` or `pdf`.
        #[arg(long, default_value = "text")]
        format: String,
        /// Write the report in this file.
        #[arg(short, long)]
        output: Option<PathBuf>,
    },
}

/// Generate a compliance report.
pub fn compliance(args: ComplianceArgs, config: &Config, json: bool) -> Result<i32> {
    match args.action {
        ComplianceAction::Report {
            framework,
            format,
            output,
        } => {
            let framework = crate::compliance::Framework::parse(&framework)?;
            let report = crate::compliance::build(framework, config)?;

            match format.as_str() {
                "text" => {
                    let text = report.to_text();
                    match output {
                        Some(path) => {
                            crate::util::atomic_write(&path, text.as_bytes())?;
                            println!("wrote {}", path.display());
                        }
                        None => print!("{text}"),
                    }
                }
                "pdf" => {
                    let bytes = report.to_pdf();
                    match output {
                        Some(path) => {
                            crate::util::atomic_write(&path, &bytes)?;
                            println!("wrote {}", path.display());
                        }
                        None => {
                            use std::io::Write;
                            std::io::stdout().write_all(&bytes)?;
                        }
                    }
                }
                other => {
                    return Err(Error::config(format!(
                        "unknown output format: {other} (expected text or pdf)"
                    )));
                }
            }

            if json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&report)
                        .map_err(|e| Error::other(format!("cannot serialise: {e}")))?
                );
            }
            Ok(0)
        }
    }
}

/// Arguments of `accesspq version`.
#[derive(Debug, Args)]
pub struct VersionArgs {
    /// Show the details of the build.
    #[arg(long = "details")]
    pub details: bool,
}

/// The build information.
#[derive(Debug, Serialize)]
pub struct VersionInfo {
    /// The version of AccessPQ.
    pub version: String,
    /// The name of the crate.
    pub crate_name: String,
    /// The Rust edition.
    pub edition: String,
    /// The minimum supported Rust version.
    pub msrv: String,
    /// The negotiated key exchange group.
    pub kx_group: String,
    /// The TLS versions accepted.
    pub tls: String,
    /// The application level AEAD.
    pub aead: String,
    /// The number of packages in the dependency tree.
    pub dependencies: usize,
}

/// Show the version.
pub fn version(args: VersionArgs, config: &Config, json: bool, verbose: u8) -> Result<i32> {
    let info = VersionInfo {
        version: crate::VERSION.to_string(),
        crate_name: crate::CRATE_NAME.to_string(),
        edition: "2024".to_string(),
        msrv: "1.89".to_string(),
        kx_group: crate::transport::tls::offered_kx_groups(config.tls.require_pq).join(", "),
        tls: "TLS 1.3 only".to_string(),
        aead: crate::crypto::aead::AeadAlgorithm::parse(&config.tls.aead)?.to_string(),
        dependencies: crate::sbom::package_count().unwrap_or(0),
    };

    crate::cli::output(json, &info, |value| {
        println!("{} {}", value.crate_name, value.version);
        if args.details || verbose > 0 {
            println!("edition         : {}", value.edition);
            println!("rust            : {}", value.msrv);
            println!("tls             : {}", value.tls);
            println!("key exchange    : {}", value.kx_group);
            println!("application AEAD: {}", value.aead);
            println!("dependencies    : {}", value.dependencies);
        }
    });
    Ok(0)
}
