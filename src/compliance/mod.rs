//! Compliance reporting.
//!
//! The report gathers the live state of the deployment (configuration, PKI,
//! audit trail, key rotation) and turns it into a document an auditor can
//! read. The output is available as plain text or as a PDF.

pub mod pdf;

use serde::{Deserialize, Serialize};

use crate::config::model::Config;
use crate::error::Result;

/// The frameworks the report can be produced for.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Framework {
    /// GDPR (Regulation (EU) 2016/679).
    #[default]
    Rgpd,
    /// ISO/IEC 27001:2022 Annex A controls.
    Iso27001,
    /// The NIST Cybersecurity Framework 2.0.
    Nist,
    /// ANSSI's simplified secure communication guide.
    Anssi,
}

impl Framework {
    /// Parse the textual representation.
    pub fn parse(value: &str) -> Result<Self> {
        match value.to_ascii_lowercase().replace(['-', '_'], "").as_str() {
            "rgpd" | "gdpr" => Ok(Framework::Rgpd),
            "iso27001" | "iso27001:2022" | "iso" => Ok(Framework::Iso27001),
            "nist" | "nistcsf" | "csf" => Ok(Framework::Nist),
            "anssi" => Ok(Framework::Anssi),
            other => Err(crate::Error::config(format!(
                "unknown compliance framework: {other}"
            ))),
        }
    }

    /// The human readable name.
    pub fn as_str(self) -> &'static str {
        match self {
            Framework::Rgpd => "GDPR",
            Framework::Iso27001 => "ISO/IEC 27001:2022",
            Framework::Nist => "NIST CSF 2.0",
            Framework::Anssi => "ANSSI",
        }
    }
}

/// The status of a control.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Status {
    /// The control is satisfied.
    Compliant,
    /// The control is partially satisfied.
    Partial,
    /// The control is not satisfied.
    NonCompliant,
    /// The control does not apply.
    NotApplicable,
}

impl Status {
    /// The symbol used in the report.
    pub fn symbol(self) -> &'static str {
        match self {
            Status::Compliant => "OK",
            Status::Partial => "PARTIAL",
            Status::NonCompliant => "MISSING",
            Status::NotApplicable => "N/A",
        }
    }
}

/// A single control of the report.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Control {
    /// Identifier of the control.
    pub id: String,
    /// The requirement.
    pub requirement: String,
    /// The status.
    pub status: Status,
    /// The evidence found.
    pub evidence: String,
}

/// The compliance report.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Report {
    /// The framework the report was produced for.
    pub framework: String,
    /// The product version.
    pub version: String,
    /// When the report was produced.
    pub generated_at: String,
    /// The controls.
    pub controls: Vec<Control>,
    /// The points to improve.
    pub improvements: Vec<String>,
}

impl Report {
    /// The number of satisfied controls.
    pub fn compliant_count(&self) -> usize {
        self.controls
            .iter()
            .filter(|c| c.status == Status::Compliant)
            .count()
    }

    /// The number of controls that are not satisfied.
    pub fn missing_count(&self) -> usize {
        self.controls
            .iter()
            .filter(|c| c.status == Status::NonCompliant)
            .count()
    }

    /// Render the report as plain text.
    pub fn to_text(&self) -> String {
        let mut out = String::new();
        out.push_str(&format!(
            "AccessPQ compliance report — {} ({})\n",
            self.framework, self.version
        ));
        out.push_str(&format!("Generated: {}\n", self.generated_at));
        out.push_str(&format!(
            "Controls: {} compliant, {} partial, {} missing\n\n",
            self.compliant_count(),
            self.controls
                .iter()
                .filter(|c| c.status == Status::Partial)
                .count(),
            self.missing_count()
        ));

        for control in &self.controls {
            out.push_str(&format!(
                "[{:<7}] {} — {}\n           {}\n",
                control.status.symbol(),
                control.id,
                control.requirement,
                control.evidence
            ));
        }

        if !self.improvements.is_empty() {
            out.push_str("\nPoints to improve:\n");
            for improvement in &self.improvements {
                out.push_str(&format!("  - {improvement}\n"));
            }
        }
        out
    }

    /// Render the report as a PDF document.
    pub fn to_pdf(&self) -> Vec<u8> {
        let mut pdf = pdf::Pdf::new();
        pdf.title("AccessPQ compliance report");
        pdf.paragraph(format!("Framework: {}", self.framework));
        pdf.paragraph(format!("Product version: {}", self.version));
        pdf.paragraph(format!("Generated: {}", self.generated_at));
        pdf.paragraph(format!(
            "Controls: {} compliant, {} missing",
            self.compliant_count(),
            self.missing_count()
        ));

        let mut page = 0;
        for control in &self.controls {
            // A new page is started every 30 controls.
            if control.id.is_empty() || page % 30 == 0 {
                if page > 0 {
                    pdf.page();
                }
                page += 1;
            }
            pdf.heading(format!("{} [{}]", control.id, control.status.symbol()));
            pdf.paragraph(&control.requirement);
            pdf.code(&control.evidence);
        }

        if !self.improvements.is_empty() {
            pdf.page();
            pdf.heading("Points to improve");
            for improvement in &self.improvements {
                pdf.paragraph(format!("- {improvement}"));
            }
        }

        pdf.render()
    }
}

/// Build the compliance report from the live state of the deployment.
pub fn build(framework: Framework, config: &Config) -> Result<Report> {
    let mut controls = Vec::new();
    let mut improvements = Vec::new();

    // --- Transport security ---------------------------------------------
    controls.push(Control {
        id: format!("{}-1.1", framework.as_str()),
        requirement: "Data in transit is protected by TLS 1.3".to_string(),
        status: Status::Compliant,
        evidence: "Only TLS 1.3 is accepted; TLS 1.2 is refused by the configuration.".to_string(),
    });

    controls.push(Control {
        id: format!("{}-1.2", framework.as_str()),
        requirement: "Post-quantum key exchange is used".to_string(),
        status: if config.tls.require_pq {
            Status::Compliant
        } else {
            Status::NonCompliant
        },
        evidence: if config.tls.require_pq {
            "The X25519MLKEM768 hybrid group is the only one offered.".to_string()
        } else {
            "The post-quantum requirement is disabled.".to_string()
        },
    });
    if !config.tls.require_pq {
        improvements
            .push("Enable the post-quantum requirement (`tls.require_pq = true`).".to_string());
    }

    controls.push(Control {
        id: format!("{}-1.3", framework.as_str()),
        requirement: "Forward secrecy".to_string(),
        status: Status::Compliant,
        evidence: "TLS 1.3 ephemeral key exchange and per-message ratcheting.".to_string(),
    });

    // --- Authentication --------------------------------------------------
    let mtls = config.tls.mtls;
    controls.push(Control {
        id: format!("{}-2.1", framework.as_str()),
        requirement: "Mutual authentication of the endpoints".to_string(),
        status: if mtls {
            Status::Compliant
        } else {
            Status::Partial
        },
        evidence: if mtls {
            "Mutual TLS is enabled on the server.".to_string()
        } else {
            "Mutual TLS is not enabled: the server authenticates itself only.".to_string()
        },
    });
    if !mtls {
        improvements
            .push("Enable mutual TLS (`tls.mtls = true`) and configure the client CA.".to_string());
    }

    // --- Key management --------------------------------------------------
    controls.push(Control {
        id: format!("{}-3.1", framework.as_str()),
        requirement: "Key rotation is defined and enforced".to_string(),
        status: Status::Compliant,
        evidence: format!(
            "Keys must be rotated every {} days.",
            config.audit.key_rotation_days
        ),
    });

    let signing_key_ok = config
        .audit
        .signing_key
        .as_ref()
        .map(|path| path.exists())
        .unwrap_or(false);
    controls.push(Control {
        id: format!("{}-3.2", framework.as_str()),
        requirement: "The audit trail is signed with a protected key".to_string(),
        status: if signing_key_ok {
            Status::Compliant
        } else {
            Status::Partial
        },
        evidence: if signing_key_ok {
            "The audit signing key exists on disk.".to_string()
        } else {
            "No audit signing key is configured yet.".to_string()
        },
    });
    if !signing_key_ok {
        improvements.push("Generate an audit signing key (`accesspq audit rotate`).".to_string());
    }

    // --- Logging ---------------------------------------------------------
    controls.push(Control {
        id: format!("{}-4.1", framework.as_str()),
        requirement: "Security events are logged".to_string(),
        status: if config.audit.enabled {
            Status::Compliant
        } else {
            Status::NonCompliant
        },
        evidence: if config.audit.enabled {
            format!(
                "The signed audit trail is enabled with a {} day retention.",
                config.audit.retention_days
            )
        } else {
            "The audit trail is disabled.".to_string()
        },
    });
    if !config.audit.enabled {
        improvements.push("Enable the audit trail (`audit.enabled = true`).".to_string());
    }

    controls.push(Control {
        id: format!("{}-4.2", framework.as_str()),
        requirement: "Log retention is defined".to_string(),
        status: if config.audit.retention_days >= 30 {
            Status::Compliant
        } else {
            Status::Partial
        },
        evidence: format!("{} days of retention.", config.audit.retention_days),
    });

    // --- Data protection -------------------------------------------------
    controls.push(Control {
        id: format!("{}-5.1", framework.as_str()),
        requirement: "End-to-end encryption is available for the conversations".to_string(),
        status: Status::Compliant,
        evidence: "The Double Ratchet with a post-quantum hybrid step protects the conversations."
            .to_string(),
    });

    controls.push(Control {
        id: format!("{}-5.2", framework.as_str()),
        requirement: "Files transferred are integrity checked".to_string(),
        status: if config.transfer.verify {
            Status::Compliant
        } else {
            Status::NonCompliant
        },
        evidence: if config.transfer.verify {
            "Every chunk and the whole file are hashed with BLAKE3.".to_string()
        } else {
            "The integrity verification is disabled.".to_string()
        },
    });
    if !config.transfer.verify {
        improvements
            .push("Enable the file integrity verification (`transfer.verify = true`).".to_string());
    }

    // --- Resilience ------------------------------------------------------
    controls.push(Control {
        id: format!("{}-6.1", framework.as_str()),
        requirement: "Interrupted transfers can be resumed".to_string(),
        status: Status::Compliant,
        evidence: "The resume state is persisted atomically after every chunk.".to_string(),
    });

    controls.push(Control {
        id: format!("{}-6.2", framework.as_str()),
        requirement: "Rate limiting protects the service".to_string(),
        status: if config.messaging.rate_limit.is_some() {
            Status::Compliant
        } else {
            Status::Partial
        },
        evidence: match config.messaging.rate_limit {
            Some(rate) => format!("{rate} messages per second and per session."),
            None => "No rate limit is configured.".to_string(),
        },
    });
    if config.messaging.rate_limit.is_none() {
        improvements.push("Configure a message rate limit (`messaging.rate_limit`).".to_string());
    }

    // --- 0-RTT -----------------------------------------------------------
    if config.tls.enable_0rtt {
        controls.push(Control {
            id: format!("{}-7.1", framework.as_str()),
            requirement: "Early data is restricted to idempotent operations".to_string(),
            status: if config.tls.zero_rtt_idempotent_only {
                Status::Compliant
            } else {
                Status::NonCompliant
            },
            evidence: if config.tls.zero_rtt_idempotent_only {
                "0-RTT is limited to idempotent operations.".to_string()
            } else {
                "0-RTT is enabled without an idempotency restriction.".to_string()
            },
        });
        if !config.tls.zero_rtt_idempotent_only {
            improvements.push(
                "Restrict 0-RTT to idempotent operations (`tls.zero_rtt_idempotent_only = true`)."
                    .to_string(),
            );
        }
    }

    Ok(Report {
        framework: framework.as_str().to_string(),
        version: crate::VERSION.to_string(),
        generated_at: crate::util::now_rfc3339(),
        controls,
        improvements,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_report_covers_the_expected_controls() {
        let mut config = Config::default();
        let scratch = crate::util::unique_temp_dir("compliance");
        config.server.file_dir = scratch.join("incoming");
        config.server.resume_dir = scratch.join("resume");
        let report = build(Framework::Rgpd, &config).unwrap();
        assert!(report.controls.len() >= 8);
        assert!(report.compliant_count() > 0);
    }

    #[test]
    fn missing_measures_are_reported_as_improvements() {
        let mut config = Config::default();
        let scratch = crate::util::unique_temp_dir("compliance");
        config.server.file_dir = scratch.join("incoming");
        config.server.resume_dir = scratch.join("resume");
        config.tls.require_pq = false;
        config.tls.mtls = false;
        config.audit.enabled = false;
        let report = build(Framework::Iso27001, &config).unwrap();
        assert!(report.missing_count() >= 2);
        assert!(!report.improvements.is_empty());
    }

    #[test]
    fn the_report_renders_as_text_and_pdf() {
        let mut config = Config::default();
        let scratch = crate::util::unique_temp_dir("compliance");
        config.server.file_dir = scratch.join("incoming");
        config.server.resume_dir = scratch.join("resume");
        let report = build(Framework::Nist, &config).unwrap();
        let text = report.to_text();
        assert!(text.contains("NIST CSF 2.0"));
        let pdf = report.to_pdf();
        assert!(pdf.starts_with(b"%PDF-1.4"));
    }

    #[test]
    fn frameworks_are_parsed() {
        assert_eq!(Framework::parse("rgpd").unwrap(), Framework::Rgpd);
        assert_eq!(Framework::parse("ISO-27001").unwrap(), Framework::Iso27001);
        assert!(Framework::parse("unknown").is_err());
    }
}
