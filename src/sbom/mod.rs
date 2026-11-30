//! Software bill of materials and build provenance.
//!
//! The bill of materials is generated from the exact `Cargo.lock` file that
//! was compiled into the binary, so it always describes the artefacts that
//! are actually running — not a list that could drift.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use crate::error::{Error, Result};

/// The `Cargo.lock` of the build, embedded at compile time.
pub const LOCK_FILE: &str = include_str!("../../Cargo.lock");

/// A package of the dependency tree.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[allow(non_snake_case)]
pub struct SpdxPackage {
    /// Name of the package.
    pub name: String,
    /// Unique identifier inside the document.
    #[serde(rename = "SPDXID")]
    pub spdx_id: String,
    /// Version of the package.
    pub versionInfo: String,
    /// Where the package can be obtained.
    pub downloadLocation: String,
    /// SHA-256 of the package, when known.
    #[serde(rename = "checksum")]
    pub checksum: Option<String>,
    /// The licence of the package.
    pub licenseConcluded: String,
    /// The declared licence.
    pub licenseDeclared: String,
    /// The copyright notice.
    pub copyrightText: String,
    /// Whether the files were analysed.
    pub filesAnalyzed: bool,
    /// External references, such as the crates.io identifier.
    #[serde(rename = "externalRefs", skip_serializing_if = "Vec::is_empty")]
    pub external_refs: Vec<ExternalRef>,
}

/// An external reference of a package.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[allow(non_snake_case)]
pub struct ExternalRef {
    /// Category of the reference.
    pub referenceCategory: String,
    /// Type of the reference.
    pub referenceType: String,
    /// The locator.
    pub referenceLocator: String,
}

/// A relationship between two packages.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[allow(non_snake_case)]
pub struct Relationship {
    /// Identifier of the source.
    pub spdxElementId: String,
    /// Type of the relationship.
    pub relationshipType: String,
    /// Identifier of the target.
    pub relatedSpdxElement: String,
}

/// The SPDX document.
///
/// The field names are the ones of the SPDX specification, and not the Rust
/// conventions: they are the names of the JSON document.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[allow(non_snake_case)]
pub struct SpdxDocument {
    /// The SPDX version.
    pub spdxVersion: String,
    /// The licence of the document itself.
    pub dataLicense: String,
    /// The identifier of the document.
    #[serde(rename = "SPDXID")]
    pub spdx_id: String,
    /// The name of the document.
    pub name: String,
    /// The namespace of the document.
    pub documentNamespace: String,
    /// Who created the document, and when.
    pub creationInfo: CreationInfo,
    /// The packages.
    pub packages: Vec<SpdxPackage>,
    /// The relationships.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub relationships: Vec<Relationship>,
}

/// The creation information of an SPDX document.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[allow(non_snake_case)]
pub struct CreationInfo {
    /// When the document was created.
    pub created: String,
    /// Who created it.
    pub creators: Vec<String>,
}

/// A package of the dependency tree, as parsed from `Cargo.lock`.
#[derive(Debug, Clone)]
struct LockPackage {
    name: String,
    version: String,
    source: Option<String>,
    checksum: Option<String>,
    dependencies: Vec<String>,
}

/// Parse the embedded lock file.
fn parse_lock() -> Result<Vec<LockPackage>> {
    let mut packages = Vec::new();
    for block in LOCK_FILE.split("[[package]]") {
        let block = block.trim();
        if block.is_empty() {
            continue;
        }
        let mut name = None;
        let mut version = None;
        let mut source = None;
        let mut checksum = None;
        let mut dependencies = Vec::new();
        let mut in_dependencies = false;

        for line in block.lines() {
            let line = line.trim();
            if line == "dependencies = [" {
                in_dependencies = true;
                continue;
            }
            if in_dependencies {
                if line == "]" {
                    in_dependencies = false;
                    continue;
                }
                let value = line.trim().trim_matches(',').trim_matches('"');
                if !value.is_empty() {
                    dependencies.push(value.to_string());
                }
                continue;
            }
            if let Some(value) = line.strip_prefix("name = ") {
                name = Some(value.trim().trim_matches('"').to_string());
            } else if let Some(value) = line.strip_prefix("version = ") {
                version = Some(value.trim().trim_matches('"').to_string());
            } else if let Some(value) = line.strip_prefix("source = ") {
                source = Some(value.trim().trim_matches('"').to_string());
            } else if let Some(value) = line.strip_prefix("checksum = ") {
                checksum = Some(value.trim().trim_matches('"').to_string());
            }
        }

        if let (Some(name), Some(version)) = (name, version) {
            packages.push(LockPackage {
                name,
                version,
                source,
                checksum,
                dependencies,
            });
        }
    }
    Ok(packages)
}

/// Generate the SPDX document of the build.
pub fn spdx_document() -> Result<SpdxDocument> {
    let packages = parse_lock()?;
    let mut spdx_packages = Vec::new();
    let mut relationships = Vec::new();

    for package in &packages {
        let spdx_id = format!("SPDXRef-Package-{}", package.name);
        let mut external_refs = Vec::new();
        if let Some(source) = &package.source {
            external_refs.push(ExternalRef {
                referenceCategory: "PACKAGE-MANAGER".to_string(),
                referenceType: "purl".to_string(),
                referenceLocator: format!("pkg:cargo/{}@{}", package.name, package.version),
            });
            let _ = source;
        }

        spdx_packages.push(SpdxPackage {
            name: package.name.clone(),
            spdx_id: spdx_id.clone(),
            versionInfo: package.version.clone(),
            downloadLocation: package
                .source
                .clone()
                .unwrap_or_else(|| "NOASSERTION".to_string()),
            checksum: package.checksum.clone(),
            licenseConcluded: "NOASSERTION".to_string(),
            licenseDeclared: "NOASSERTION".to_string(),
            copyrightText: "NOASSERTION".to_string(),
            filesAnalyzed: false,
            external_refs,
        });

        for dependency in &package.dependencies {
            let name = dependency.split_whitespace().next().unwrap_or(dependency);
            relationships.push(Relationship {
                spdxElementId: spdx_id.clone(),
                relationshipType: "DEPENDS_ON".to_string(),
                relatedSpdxElement: format!("SPDXRef-Package-{name}"),
            });
        }
    }

    // The root package depends on every direct dependency.
    let root = "SPDXRef-Package-accesspq-core".to_string();
    for package in &packages {
        if package.name == "accesspq-core" {
            for dependency in &package.dependencies {
                let name = dependency.split_whitespace().next().unwrap_or(dependency);
                relationships.push(Relationship {
                    spdxElementId: root.clone(),
                    relationshipType: "DEPENDS_ON".to_string(),
                    relatedSpdxElement: format!("SPDXRef-Package-{name}"),
                });
            }
        }
    }

    Ok(SpdxDocument {
        spdxVersion: "SPDX-2.3".to_string(),
        dataLicense: "CC0-1.0".to_string(),
        spdx_id: "SPDXRef-DOCUMENT".to_string(),
        name: format!("accesspq-core-{}", env!("CARGO_PKG_VERSION")),
        documentNamespace: format!(
            "https://github.com/accesspq/accesspq/spdx/{}",
            env!("CARGO_PKG_VERSION")
        ),
        creationInfo: CreationInfo {
            created: crate::util::now_rfc3339(),
            creators: vec![format!("Tool: accesspq-{}", env!("CARGO_PKG_VERSION"))],
        },
        packages: spdx_packages,
        relationships,
    })
}

/// Render the SPDX document as JSON.
pub fn spdx_json() -> Result<String> {
    let document = spdx_document()?;
    serde_json::to_string_pretty(&document)
        .map_err(|e| Error::Other(format!("cannot serialise the SBOM: {e}")))
}

/// The number of packages of the dependency tree.
pub fn package_count() -> Result<usize> {
    Ok(parse_lock()?.len())
}

/// A build manifest, listing the artefacts of a release.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Manifest {
    /// The product name.
    pub product: String,
    /// The product version.
    pub version: String,
    /// The artefacts, with their SHA-256 digest.
    pub artifacts: BTreeMap<String, String>,
    /// When the manifest was created.
    pub created_at: String,
    /// The public key that verifies the manifest.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub public_key: Option<String>,
    /// The Ed25519 signature of the manifest.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signature: Option<String>,
}

impl Manifest {
    /// Build a manifest from a list of artefacts.
    pub fn new(product: &str, version: &str, artifacts: &[std::path::PathBuf]) -> Result<Self> {
        let mut map = BTreeMap::new();
        for artifact in artifacts {
            let bytes = crate::util::read_file(artifact)?;
            let name = artifact
                .file_name()
                .map(|n| n.to_string_lossy().to_string())
                .unwrap_or_else(|| artifact.to_string_lossy().to_string());
            map.insert(name, hex::encode(crate::crypto::sha256(&bytes)));
        }
        Ok(Manifest {
            product: product.to_string(),
            version: version.to_string(),
            artifacts: map,
            created_at: crate::util::now_rfc3339(),
            public_key: None,
            signature: None,
        })
    }

    /// The canonical bytes covered by the signature.
    pub fn signing_bytes(&self) -> Vec<u8> {
        let mut buffer = Vec::new();
        ciborium::into_writer(
            &(
                &self.product,
                &self.version,
                &self.artifacts,
                &self.created_at,
            ),
            &mut buffer,
        )
        .expect("the manifest is serialisable");
        buffer
    }

    /// Sign the manifest with an Ed25519 key.
    pub fn sign(&mut self, key: &ed25519_dalek::SigningKey) {
        use ed25519_dalek::Signer;
        self.public_key = Some(hex::encode(key.verifying_key().to_bytes()));
        self.signature = Some(hex::encode(key.sign(&self.signing_bytes()).to_bytes()));
    }

    /// Verify the signature of the manifest.
    pub fn verify(&self) -> bool {
        let (Some(public_key), Some(signature)) = (&self.public_key, &self.signature) else {
            return false;
        };
        let Ok(public_bytes) = hex::decode(public_key) else {
            return false;
        };
        let Ok(signature_bytes) = hex::decode(signature) else {
            return false;
        };
        let Ok(bytes) = <[u8; 32]>::try_from(public_bytes.as_slice()) else {
            return false;
        };
        let Ok(key) = ed25519_dalek::VerifyingKey::from_bytes(&bytes) else {
            return false;
        };
        let Ok(sig) = ed25519_dalek::Signature::from_slice(&signature_bytes) else {
            return false;
        };
        use ed25519_dalek::Verifier;
        key.verify(&self.signing_bytes(), &sig).is_ok()
    }
}

/// Verify the artefacts of a manifest against the files on disk.
pub fn verify_artifacts(manifest: &Manifest, directory: &std::path::Path) -> Result<Vec<String>> {
    let mut failures = Vec::new();
    for (name, expected) in &manifest.artifacts {
        let path = directory.join(name);
        match crate::util::read_file(&path) {
            Ok(bytes) => {
                let actual = hex::encode(crate::crypto::sha256(&bytes));
                if &actual != expected {
                    failures.push(format!("{name}: digest mismatch"));
                }
            }
            Err(e) => failures.push(format!("{name}: {e}")),
        }
    }
    Ok(failures)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_lock_file_is_embedded() {
        assert!(LOCK_FILE.contains("[[package]]"));
        assert!(package_count().unwrap() > 20);
    }

    #[test]
    fn the_spdx_document_is_valid() {
        let document = spdx_document().unwrap();
        assert_eq!(document.spdxVersion, "SPDX-2.3");
        assert!(document.packages.iter().any(|p| p.name == "quinn"));
        assert!(document.packages.iter().any(|p| p.name == "rustls"));
        let json = spdx_json().unwrap();
        assert!(json.contains("SPDXRef-Package-quinn"));
    }

    #[test]
    fn a_manifest_can_be_signed_and_verified() {
        let dir = tempfile::tempdir().unwrap();
        let artifact = dir.path().join("accesspq");
        crate::util::atomic_write(&artifact, b"binary content").unwrap();

        let mut manifest =
            Manifest::new("accesspq", "2.0.0", std::slice::from_ref(&artifact)).unwrap();
        assert!(!manifest.verify());

        let mut rng = rand::rngs::ThreadRng::default();
        let key = ed25519_dalek::SigningKey::generate(&mut rng);
        manifest.sign(&key);
        assert!(manifest.verify());

        let failures = verify_artifacts(&manifest, dir.path()).unwrap();
        assert!(failures.is_empty());

        // A modified artefact is detected.
        crate::util::atomic_write(&artifact, b"tampered").unwrap();
        let failures = verify_artifacts(&manifest, dir.path()).unwrap();
        assert_eq!(failures.len(), 1);
    }
}
