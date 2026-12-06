//! The local certificate authority.
//!
//! AccessPQ ships a small, self-contained PKI so that an organisation can
//! issue certificates for its own devices without any external dependency.
//! The authority is a real X.509 CA: it produces a certificate revocation
//! list, honours the key usage extensions and stores everything with owner
//! only permissions.

use std::path::{Path, PathBuf};

use rustls::pki_types::CertificateDer;
use rustls_pki_types::pem::PemObject;

use rcgen::{
    BasicConstraints, CertificateParams, CertificateRevocationListParams, DnType, DnValue, IsCa,
    KeyPair, KeyUsagePurpose, SerialNumber,
};
use serde::{Deserialize, Serialize};

use crate::error::{Error, Result};

/// The algorithm used for the certificate keys.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum KeyType {
    /// ECDSA P-256, the default: supported everywhere.
    #[default]
    P256,
    /// Ed25519, smaller and faster, but not accepted by every client.
    Ed25519,
}

impl KeyType {
    /// Parse the textual representation.
    pub fn parse(value: &str) -> Result<Self> {
        match value.to_ascii_lowercase().as_str() {
            "p256" | "p-256" | "ecdsa" | "ecdsa-p256" => Ok(KeyType::P256),
            "ed25519" | "eddsa" => Ok(KeyType::Ed25519),
            other => Err(Error::config(format!("unknown key type: {other}"))),
        }
    }

    /// The textual representation.
    pub fn as_str(self) -> &'static str {
        match self {
            KeyType::P256 => "p256",
            KeyType::Ed25519 => "ed25519",
        }
    }

    /// The rcgen signature algorithm.
    fn algorithm(self) -> &'static rcgen::SignatureAlgorithm {
        match self {
            KeyType::P256 => &rcgen::PKCS_ECDSA_P256_SHA256,
            KeyType::Ed25519 => &rcgen::PKCS_ED25519,
        }
    }
}

/// Description of a certificate stored in the authority.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CertificateRecord {
    /// Common name of the certificate.
    pub common_name: String,
    /// Subject alternative names.
    pub sans: Vec<String>,
    /// Serial number, in hexadecimal.
    pub serial: String,
    /// Validity start, as an ISO-8601 instant.
    pub not_before: String,
    /// Validity end, as an ISO-8601 instant.
    pub not_after: String,
    /// Whether the certificate has been revoked.
    pub revoked: bool,
    /// Reason of the revocation.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub revoked_reason: Option<String>,
    /// When the certificate was revoked, as an ISO-8601 instant.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub revoked_at: Option<String>,
    /// SHA-256 fingerprint of the certificate.
    pub fingerprint: String,
}

/// Description of the authority itself.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct CaInfo {
    /// Name of the authority.
    #[serde(default)]
    pub name: String,
    /// Key type of the authority.
    #[serde(default)]
    pub key_type: String,
    /// Distinguished name of the authority, as `(attribute, value)` pairs.
    #[serde(default)]
    pub distinguished_name: Vec<(String, String)>,
    /// Key usages granted to the authority.
    #[serde(default)]
    pub key_usages: Vec<String>,
    /// SHA-256 fingerprint of the authority certificate.
    #[serde(default)]
    pub fingerprint: String,
    /// When the authority was created, as an ISO-8601 instant.
    #[serde(default)]
    pub created_at: String,
}

/// The content of the authority index.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct PkiIndex {
    /// Description of the authority.
    #[serde(default)]
    pub ca: CaInfo,
    /// Certificates issued by the authority.
    #[serde(default)]
    pub certificates: Vec<CertificateRecord>,
    /// The identities bound to a name by the authority.
    #[serde(default)]
    pub identities: Vec<IdentityBinding>,
}

/// A binding between a name and an identity.
///
/// The bindings are the directory of the organisation: the authority
/// guarantees that a name designates one identity inside its perimeter.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IdentityBinding {
    /// The name of the member, unique inside the organisation.
    pub name: String,
    /// The fingerprint of the public identity.
    pub fingerprint: String,
    /// The full identifier of the identity.
    pub identifier: String,
    /// The public part of the identity.
    pub public: crate::identity::IdentityPublic,
    /// When the binding was created, in seconds since the Unix epoch.
    pub bound_at: u64,
}

/// The local certificate authority.
pub struct Pki {
    root: PathBuf,
}

impl std::fmt::Debug for Pki {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Pki").field("root", &self.root).finish()
    }
}

impl Pki {
    /// Open the authority stored in `root`.
    pub fn open(root: &Path) -> Result<Self> {
        Ok(Pki {
            root: root.to_path_buf(),
        })
    }

    /// Open the default authority (`~/.accesspq/pki`).
    pub fn default_location() -> Result<Self> {
        Pki::open(&crate::util::pki_root())
    }

    /// The root directory of the authority.
    pub fn root(&self) -> &Path {
        &self.root
    }

    fn ca_key_path(&self) -> PathBuf {
        self.root.join("ca.key")
    }

    fn ca_cert_path(&self) -> PathBuf {
        self.root.join("ca.crt")
    }

    fn index_path(&self) -> PathBuf {
        self.root.join("index.json")
    }

    fn crl_path(&self) -> PathBuf {
        self.root.join("crl.pem")
    }

    fn cert_path(&self, common_name: &str) -> PathBuf {
        self.root.join("certs").join(format!("{common_name}.crt"))
    }

    fn key_path(&self, common_name: &str) -> PathBuf {
        self.root.join("certs").join(format!("{common_name}.key"))
    }

    /// Whether the authority has already been initialised.
    pub fn is_initialised(&self) -> bool {
        self.ca_key_path().exists() && self.ca_cert_path().exists()
    }

    /// Create the authority.
    pub fn init(&self, name: &str, key_type: KeyType) -> Result<CertificateRecord> {
        if self.is_initialised() {
            return Err(Error::pki(
                "the authority is already initialised; remove the directory to start over"
                    .to_string(),
            ));
        }
        crate::util::ensure_private_dir(&self.root)?;
        crate::util::ensure_private_dir(&self.root.join("certs"))?;

        let key = KeyPair::generate_for(key_type.algorithm())
            .map_err(|e| Error::pki(format!("cannot generate the authority key: {e}")))?;

        let mut params = CertificateParams::default();
        params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        let (serial, serial_hex) = random_serial_hex();
        params.serial_number = Some(serial);
        params.distinguished_name.push(DnType::CommonName, name);
        params
            .distinguished_name
            .push(DnType::OrganizationName, name);
        params.key_usages = vec![
            KeyUsagePurpose::KeyCertSign,
            KeyUsagePurpose::CrlSign,
            KeyUsagePurpose::DigitalSignature,
        ];
        let now = crate::util::now_secs();
        let not_after = now + 365 * 10 * 86_400;
        params.not_before = timestamp(now);
        params.not_after = timestamp(not_after);

        let certificate = params
            .self_signed(&key)
            .map_err(|e| Error::pki(format!("cannot self-sign the authority certificate: {e}")))?;

        crate::util::atomic_write(&self.ca_key_path(), key.serialize_pem().as_bytes())?;
        crate::util::atomic_write(&self.ca_cert_path(), certificate.pem().as_bytes())?;

        let index = PkiIndex {
            ca: CaInfo {
                name: name.to_string(),
                key_type: key_type.as_str().to_string(),
                distinguished_name: vec![
                    ("CommonName".to_string(), name.to_string()),
                    ("OrganizationName".to_string(), name.to_string()),
                ],
                key_usages: vec![
                    "KeyCertSign".to_string(),
                    "CrlSign".to_string(),
                    "DigitalSignature".to_string(),
                ],
                fingerprint: hex::encode(crate::crypto::sha256(certificate.der().as_ref())),
                created_at: crate::util::now_rfc3339(),
            },
            certificates: Vec::new(),
            identities: Vec::new(),
        };
        self.save_index(&index)?;

        Ok(CertificateRecord {
            common_name: name.to_string(),
            sans: Vec::new(),
            serial: serial_hex,
            not_before: crate::util::format_rfc3339(now),
            not_after: crate::util::format_rfc3339(not_after),
            revoked: false,
            revoked_reason: None,
            revoked_at: None,
            fingerprint: hex::encode(crate::crypto::sha256(certificate.der().as_ref())),
        })
    }

    /// The DER encoding of the certificate of the authority.
    pub fn ca_der(&self) -> Result<Vec<u8>> {
        let pem = self.ca_certificate()?;
        let der = CertificateDer::from_pem_slice(pem.as_bytes()).map_err(|e| {
            Error::pki(format!("cannot read the certificate of the authority: {e}"))
        })?;
        Ok(der.as_ref().to_vec())
    }

    /// The signing key of the authority.
    ///
    /// The directory of an organisation requires an Ed25519 authority: the
    /// signature of the directory is an Ed25519 signature, verified by the
    /// members with the certificate of the authority.
    pub fn ca_signing_key(&self) -> Result<ed25519_dalek::SigningKey> {
        let index = self.index()?;
        let key_type = KeyType::parse(&index.ca.key_type).unwrap_or(KeyType::P256);
        if key_type != KeyType::Ed25519 {
            return Err(Error::pki(
                "the directory of an organisation requires an Ed25519 authority; \
                 the authority of this directory uses another key type. Create it \
                 with `accesspq pki init --key-type ed25519`",
            ));
        }
        let pem = crate::util::read_to_string(&self.ca_key_path())?;
        let key = KeyPair::from_pem_and_sign_algo(&pem, KeyType::Ed25519.algorithm())
            .map_err(|e| Error::pki(format!("cannot load the key of the authority: {e}")))?;
        let der = key.serialize_der();
        let seed = ed25519_seed(&der)?;
        Ok(ed25519_dalek::SigningKey::from_bytes(&seed))
    }

    /// Bind a name to an identity.
    ///
    /// The name is unique inside the authority: binding a name that is
    /// already used by another identity is refused. The binding is the
    /// entry of the directory of the organisation.
    pub fn bind_identity(
        &self,
        name: &str,
        public: &crate::identity::IdentityPublic,
    ) -> Result<IdentityBinding> {
        if !self.is_initialised() {
            return Err(Error::pki(
                "the authority is not initialised; run `accesspq pki init` first".to_string(),
            ));
        }
        let name = crate::apq_ft::sanitize::sanitize_filename(name)?;
        if name.is_empty() {
            return Err(Error::pki("the name is empty".to_string()));
        }

        let mut index = self.index()?;
        let fingerprint = public.fingerprint();
        if let Some(existing) = index.identities.iter().find(|binding| binding.name == name)
            && existing.fingerprint != fingerprint
        {
            return Err(Error::pki(format!(
                "the name {name:?} is already bound to {}",
                existing.identifier
            )));
        }

        let binding = IdentityBinding {
            name: name.clone(),
            fingerprint: fingerprint.clone(),
            identifier: public.identifier(),
            public: public.clone(),
            bound_at: crate::util::now_secs(),
        };
        index.identities.retain(|item| item.name != name);
        index.identities.push(binding.clone());
        index.identities.sort_by(|a, b| a.name.cmp(&b.name));
        self.save_index(&index)?;

        // The member also receives a certificate, that the organisation may
        // use for the mutual TLS.
        if !index
            .certificates
            .iter()
            .any(|record| record.common_name == name)
        {
            let key_type = KeyType::parse(&index.ca.key_type).unwrap_or(KeyType::P256);
            self.issue(&name, 365, &[], key_type)?;
        }

        Ok(binding)
    }

    /// The identities bound by the authority.
    pub fn bindings(&self) -> Result<Vec<IdentityBinding>> {
        Ok(self.index()?.identities)
    }

    /// Build the directory of the organisation, signed by the authority.
    pub fn directory(
        &self,
        organization: &str,
    ) -> Result<crate::identity::directory::OrganizationDirectory> {
        if !self.is_initialised() {
            return Err(Error::pki(
                "the authority is not initialised; run `accesspq pki init` first".to_string(),
            ));
        }
        let index = self.index()?;
        let entries = index
            .identities
            .iter()
            .map(|binding| crate::identity::directory::DirectoryEntry {
                name: binding.name.clone(),
                fingerprint: binding.fingerprint.clone(),
                identifier: binding.identifier.clone(),
                public: binding.public.clone(),
                bound_at: binding.bound_at,
            })
            .collect();
        let mut directory = crate::identity::directory::OrganizationDirectory::new(
            organization,
            &index.ca.name,
            &hex::encode(crate::crypto::sha256(&self.ca_der()?)),
            entries,
        );
        let key = self.ca_signing_key()?;
        directory.sign(&key)?;
        Ok(directory)
    }

    /// Load the index of the authority.
    pub fn index(&self) -> Result<PkiIndex> {
        if !self.index_path().exists() {
            return Ok(PkiIndex::default());
        }
        let text = crate::util::read_to_string(&self.index_path())?;
        serde_json::from_str(&text)
            .map_err(|e| Error::pki(format!("cannot read the authority index: {e}")))
    }

    fn save_index(&self, index: &PkiIndex) -> Result<()> {
        let text = serde_json::to_string_pretty(index)
            .map_err(|e| Error::pki(format!("cannot serialise the authority index: {e}")))?;
        crate::util::atomic_write(&self.index_path(), text.as_bytes())
    }

    /// The PEM encoded authority certificate.
    pub fn ca_certificate(&self) -> Result<String> {
        crate::util::read_to_string(&self.ca_cert_path())
    }

    /// The PEM encoded certificate revocation list.
    pub fn crl(&self) -> Result<String> {
        crate::util::read_to_string(&self.crl_path())
    }

    /// Issue a leaf certificate.
    pub fn issue(
        &self,
        common_name: &str,
        days: i64,
        sans: &[String],
        key_type: KeyType,
    ) -> Result<CertificateRecord> {
        if !self.is_initialised() {
            return Err(Error::pki(
                "the authority is not initialised; run `accesspq pki init` first".to_string(),
            ));
        }
        let common_name = crate::apq_ft::sanitize::sanitize_filename(common_name)?;
        if common_name.is_empty() {
            return Err(Error::pki("the common name is empty".to_string()));
        }

        let ca_key_pem = crate::util::read_to_string(&self.ca_key_path())?;
        let ca_cert_pem = crate::util::read_to_string(&self.ca_cert_path())?;
        let index = self.index()?;
        let ca_key_type = KeyType::parse(&index.ca.key_type).unwrap_or(KeyType::P256);

        let ca_key = KeyPair::from_pem_and_sign_algo(&ca_key_pem, ca_key_type.algorithm())
            .map_err(|e| Error::pki(format!("cannot load the authority key: {e}")))?;

        let key = KeyPair::generate_for(key_type.algorithm())
            .map_err(|e| Error::pki(format!("cannot generate the leaf key: {e}")))?;

        let mut params = CertificateParams::default();
        params.subject_alt_names.push(rcgen::SanType::DnsName(
            common_name
                .clone()
                .try_into()
                .map_err(|_| Error::pki("invalid common name".to_string()))?,
        ));
        for san in sans {
            if let Ok(ip) = san.parse::<std::net::IpAddr>() {
                params.subject_alt_names.push(rcgen::SanType::IpAddress(ip));
            } else {
                params.subject_alt_names.push(rcgen::SanType::DnsName(
                    san.clone().try_into().map_err(|_| {
                        Error::pki(format!("invalid subject alternative name: {san}"))
                    })?,
                ));
            }
        }
        params
            .distinguished_name
            .push(DnType::CommonName, common_name.clone());
        if !index.ca.name.is_empty() {
            params
                .distinguished_name
                .push(DnType::OrganizationName, index.ca.name.clone());
        }
        let (serial, serial_hex) = random_serial_hex();
        params.serial_number = Some(serial);
        params.is_ca = IsCa::ExplicitNoCa;
        params.key_usages = vec![
            KeyUsagePurpose::DigitalSignature,
            KeyUsagePurpose::KeyEncipherment,
        ];
        params.extended_key_usages = vec![rcgen::ExtendedKeyUsagePurpose::ServerAuth];
        let now = crate::util::now_secs() as i64;
        params.not_before = timestamp(now as u64);
        params.not_after = timestamp((now + days * 86_400) as u64);

        // The issuer is rebuilt from the description stored in the index: the
        // authority certificate itself is only needed for the distribution.
        let mut ca_params = CertificateParams::default();
        for (attribute, value) in &index.ca.distinguished_name {
            let dn_type = match attribute.as_str() {
                "CommonName" => DnType::CommonName,
                "OrganizationName" => DnType::OrganizationName,
                "OrganizationalUnitName" => DnType::OrganizationalUnitName,
                "CountryName" => DnType::CountryName,
                "LocalityName" => DnType::LocalityName,
                "StateOrProvinceName" => DnType::StateOrProvinceName,
                _ => continue,
            };
            ca_params
                .distinguished_name
                .push(dn_type, DnValue::Utf8String(value.clone()));
        }
        ca_params.key_usages = index
            .ca
            .key_usages
            .iter()
            .filter_map(|usage| match usage.as_str() {
                "KeyCertSign" => Some(KeyUsagePurpose::KeyCertSign),
                "CrlSign" => Some(KeyUsagePurpose::CrlSign),
                "DigitalSignature" => Some(KeyUsagePurpose::DigitalSignature),
                "KeyEncipherment" => Some(KeyUsagePurpose::KeyEncipherment),
                _ => None,
            })
            .collect();
        let issuer = rcgen::Issuer::from_params(&ca_params, ca_key);
        let _ = &ca_cert_pem;

        let certificate = params
            .signed_by(&key, &issuer)
            .map_err(|e| Error::pki(format!("cannot sign the certificate: {e}")))?;

        crate::util::atomic_write(&self.cert_path(&common_name), certificate.pem().as_bytes())?;
        crate::util::atomic_write(&self.key_path(&common_name), key.serialize_pem().as_bytes())?;

        let record = CertificateRecord {
            common_name: common_name.clone(),
            sans: sans.to_vec(),
            serial: serial_hex,
            not_before: crate::util::format_rfc3339(now as u64),
            not_after: crate::util::format_rfc3339((now + days * 86_400) as u64),
            revoked: false,
            revoked_reason: None,
            revoked_at: None,
            fingerprint: hex::encode(crate::crypto::sha256(certificate.der().as_ref())),
        };

        let mut index = self.index()?;
        index.certificates.retain(|c| c.common_name != common_name);
        index.certificates.push(record.clone());
        self.save_index(&index)?;
        self.refresh_crl()?;

        Ok(record)
    }

    /// Revoke a certificate.
    pub fn revoke(&self, common_name: &str, reason: &str) -> Result<()> {
        let mut index = self.index()?;
        let record = index
            .certificates
            .iter_mut()
            .find(|c| c.common_name == common_name)
            .ok_or_else(|| Error::NotFound(format!("no certificate named {common_name}")))?;

        record.revoked = true;
        record.revoked_reason = Some(reason.to_string());
        record.revoked_at = Some(crate::util::now_rfc3339());
        self.save_index(&index)?;
        self.refresh_crl()?;
        Ok(())
    }

    /// List the certificates issued by the authority.
    pub fn list(&self) -> Result<Vec<CertificateRecord>> {
        Ok(self.index()?.certificates)
    }

    /// The PEM encoded certificate of a common name.
    /// The validity window of an issued certificate.
    ///
    /// The window is an exact interval: a certificate issued at the end of
    /// the year does not expire at the first of January.
    pub fn certificate_validity(&self, common_name: &str) -> Result<(u64, u64)> {
        let pem = self.certificate(common_name)?;
        let der = CertificateDer::from_pem_slice(pem.as_bytes())
            .map_err(|e| Error::pki(format!("the certificate cannot be read: {e}")))?;
        let info = crate::config::validate::parse_certificate(der.as_ref())
            .ok_or_else(|| Error::pki("the certificate cannot be parsed".to_string()))?;
        let now = crate::util::now_millis() / 1000;
        Ok((now, info.not_after.max(0) as u64))
    }

    pub fn certificate(&self, common_name: &str) -> Result<String> {
        crate::util::read_to_string(&self.cert_path(common_name))
    }

    /// The PEM encoded private key of a common name.
    pub fn private_key(&self, common_name: &str) -> Result<String> {
        crate::util::read_to_string(&self.key_path(common_name))
    }

    /// Regenerate the certificate revocation list.
    pub fn refresh_crl(&self) -> Result<String> {
        if !self.is_initialised() {
            return Ok(String::new());
        }
        let index = self.index()?;
        let ca_key_pem = crate::util::read_to_string(&self.ca_key_path())?;
        let ca_key_type = KeyType::parse(&index.ca.key_type).unwrap_or(KeyType::P256);
        let ca_key = KeyPair::from_pem_and_sign_algo(&ca_key_pem, ca_key_type.algorithm())
            .map_err(|e| Error::pki(format!("cannot load the authority key: {e}")))?;

        let ca_params = self.ca_params(&index.ca);
        let issuer = rcgen::Issuer::from_params(&ca_params, ca_key);
        let now = crate::util::now_secs() as i64;
        let mut params = CertificateRevocationListParams {
            this_update: timestamp(now as u64),
            next_update: timestamp(now as u64 + 365 * 86_400),
            crl_number: random_serial(),
            issuing_distribution_point: None,
            revoked_certs: Vec::new(),
            key_identifier_method: rcgen::KeyIdMethod::Sha256,
        };

        for record in index.certificates.iter().filter(|c| c.revoked) {
            let serial = SerialNumber::from_slice(&hex::decode(&record.serial).unwrap_or_default());
            params.revoked_certs.push(rcgen::RevokedCertParams {
                serial_number: serial,
                revocation_time: timestamp(now as u64),
                reason_code: Some(rcgen::RevocationReason::KeyCompromise),
                invalidity_date: None,
            });
        }

        let crl = params
            .signed_by(&issuer)
            .map_err(|e| Error::pki(format!("cannot sign the revocation list: {e}")))?;
        let pem = crl
            .pem()
            .map_err(|e| Error::pki(format!("cannot serialise the revocation list: {e}")))?;
        crate::util::atomic_write(&self.crl_path(), pem.as_bytes())?;
        Ok(pem)
    }

    /// Rebuild the parameters of the authority from its description.
    fn ca_params(&self, ca: &CaInfo) -> CertificateParams {
        let mut params = CertificateParams::default();
        for (attribute, value) in &ca.distinguished_name {
            let dn_type = match attribute.as_str() {
                "CommonName" => DnType::CommonName,
                "OrganizationName" => DnType::OrganizationName,
                "OrganizationalUnitName" => DnType::OrganizationalUnitName,
                "CountryName" => DnType::CountryName,
                "LocalityName" => DnType::LocalityName,
                "StateOrProvinceName" => DnType::StateOrProvinceName,
                _ => continue,
            };
            params
                .distinguished_name
                .push(dn_type, DnValue::Utf8String(value.clone()));
        }
        params.key_usages = ca
            .key_usages
            .iter()
            .filter_map(|usage| match usage.as_str() {
                "KeyCertSign" => Some(KeyUsagePurpose::KeyCertSign),
                "CrlSign" => Some(KeyUsagePurpose::CrlSign),
                "DigitalSignature" => Some(KeyUsagePurpose::DigitalSignature),
                "KeyEncipherment" => Some(KeyUsagePurpose::KeyEncipherment),
                _ => None,
            })
            .collect();
        params
    }

    /// Export the authority in the requested format.
    pub fn export(&self, format: ExportFormat) -> Result<String> {
        match format {
            ExportFormat::Pem => self.ca_certificate(),
            ExportFormat::Der => {
                let pem = self.ca_certificate()?;
                let certs = CertificateDer::pem_slice_iter(pem.as_bytes())
                    .collect::<std::result::Result<Vec<_>, _>>()
                    .map_err(|e| Error::pki(format!("invalid authority certificate: {e}")))?;
                let der = certs
                    .first()
                    .ok_or_else(|| Error::pki("the authority certificate is empty".to_string()))?;
                Ok(hex::encode(der.as_ref()))
            }
            ExportFormat::Crl => self.crl(),
            ExportFormat::Json => {
                let text = serde_json::to_string_pretty(&self.index()?)
                    .map_err(|e| Error::pki(format!("cannot serialise the index: {e}")))?;
                Ok(text)
            }
        }
    }
}

/// The export formats supported by `accesspq pki export`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ExportFormat {
    /// PEM encoded certificate.
    #[default]
    Pem,
    /// Hexadecimal DER encoded certificate.
    Der,
    /// PEM encoded certificate revocation list.
    Crl,
    /// JSON index of the authority.
    Json,
}

impl ExportFormat {
    /// Parse the textual representation.
    pub fn parse(value: &str) -> Result<Self> {
        match value.to_ascii_lowercase().as_str() {
            "pem" => Ok(ExportFormat::Pem),
            "der" => Ok(ExportFormat::Der),
            "crl" => Ok(ExportFormat::Crl),
            "json" => Ok(ExportFormat::Json),
            other => Err(Error::config(format!("unknown export format: {other}"))),
        }
    }
}

/// Generate a random 128 bit serial number, and its hexadecimal form.
fn random_serial_hex() -> (SerialNumber, String) {
    let bytes = crate::crypto::random::random_array::<16>();
    (SerialNumber::from_slice(&bytes), hex::encode(bytes))
}

/// Generate a random 128 bit serial number.
fn random_serial() -> SerialNumber {
    random_serial_hex().0
}

/// Build a distinguished name from a common name and an organisation.
pub fn distinguished_name(common_name: &str, organisation: &str) -> rcgen::DistinguishedName {
    let mut dn = rcgen::DistinguishedName::new();
    dn.push(
        DnType::CommonName,
        DnValue::Utf8String(common_name.to_string()),
    );
    if !organisation.is_empty() {
        dn.push(
            DnType::OrganizationName,
            DnValue::Utf8String(organisation.to_string()),
        );
    }
    dn
}

/// Extract the seed of an Ed25519 key from its PKCS#8 encoding.
///
/// The private key of an Ed25519 key is the last element of the encoding:
/// an octet string of 32 bytes.
fn ed25519_seed(der: &[u8]) -> Result<[u8; 32]> {
    // The PKCS#8 encoding of an Ed25519 key holds the seed in an octet
    // string of 32 bytes, itself wrapped in the octet string of the
    // private key: 04 22 04 20 <seed>.
    let position = der
        .windows(4)
        .position(|window| window == [0x04, 0x22, 0x04, 0x20])
        .ok_or_else(|| Error::pki("the key of the authority is not an Ed25519 key".to_string()))?;
    let start = position + 4;
    if start + 32 > der.len() {
        return Err(Error::pki(
            "the key of the authority is malformed".to_string(),
        ));
    }
    let mut seed = [0u8; 32];
    seed.copy_from_slice(&der[start..start + 32]);
    Ok(seed)
}

/// Convert a Unix timestamp into the date type of the certificates.
///
/// The validity of a certificate is an exact instant: a certificate issued
/// at the end of the year must not expire at the first of January.
fn timestamp(seconds: u64) -> time::OffsetDateTime {
    time::OffsetDateTime::from_unix_timestamp(seconds as i64)
        .unwrap_or(time::OffsetDateTime::UNIX_EPOCH)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_authority_issues_and_revokes_certificates() {
        let dir = tempfile::tempdir().unwrap();
        let pki = Pki::open(dir.path()).unwrap();

        assert!(!pki.is_initialised());
        pki.init("AccessPQ Test CA", KeyType::P256).unwrap();
        assert!(pki.is_initialised());

        let record = pki
            .issue("device-42", 365, &["localhost".to_string()], KeyType::P256)
            .unwrap();
        assert_eq!(record.common_name, "device-42");
        assert!(!record.revoked);

        // The certificate and its key are stored with restrictive permissions.
        let key_path = pki.key_path("device-42");
        assert_eq!(crate::util::permission_mode(&key_path), Some(0o600));

        pki.revoke("device-42", "key compromised").unwrap();
        let list = pki.list().unwrap();
        assert!(list[0].revoked);
        assert!(pki.crl().unwrap().contains("BEGIN X509 CRL"));
    }

    #[test]
    fn issuing_without_an_authority_fails() {
        let dir = tempfile::tempdir().unwrap();
        let pki = Pki::open(dir.path()).unwrap();
        assert!(pki.issue("device", 365, &[], KeyType::P256).is_err());
    }

    #[test]
    fn the_authority_cannot_be_initialised_twice() {
        let dir = tempfile::tempdir().unwrap();
        let pki = Pki::open(dir.path()).unwrap();
        pki.init("CA", KeyType::P256).unwrap();
        assert!(pki.init("CA", KeyType::P256).is_err());
    }

    #[test]
    fn ed25519_certificates_are_supported() {
        let dir = tempfile::tempdir().unwrap();
        let pki = Pki::open(dir.path()).unwrap();
        pki.init("Ed25519 CA", KeyType::Ed25519).unwrap();
        let record = pki
            .issue(
                "device-ed",
                30,
                &["device-ed".to_string()],
                KeyType::Ed25519,
            )
            .unwrap();
        assert_eq!(record.common_name, "device-ed");
    }

    #[test]
    fn an_issued_certificate_is_not_expired() {
        let dir = tempfile::tempdir().unwrap();
        let pki = Pki::open(dir.path()).unwrap();
        pki.init("CA", KeyType::P256).unwrap();
        pki.issue("host.test", 30, &["host.test".to_string()], KeyType::P256)
            .unwrap();

        // The certificate must be valid now, whatever the date of the
        // issuance: a certificate issued at the end of the year used to
        // expire at the first of January.
        let (now, not_after) = pki.certificate_validity("host.test").unwrap();
        assert!(
            not_after > now,
            "the certificate expired: now={now} not_after={not_after}"
        );
    }

    #[test]
    fn a_name_is_bound_to_one_identity() {
        let dir = tempfile::tempdir().unwrap();
        let pki = Pki::open(dir.path()).unwrap();
        pki.init("Authority", KeyType::Ed25519).unwrap();

        let alice = crate::identity::Identity::generate("alice").unwrap();
        let bob = crate::identity::Identity::generate("bob").unwrap();

        let binding = pki.bind_identity("alice", &alice.public).unwrap();
        assert_eq!(binding.fingerprint, alice.public.fingerprint());
        assert_eq!(binding.identifier, alice.public.identifier());

        // The name cannot be taken over by another identity.
        let error = pki
            .bind_identity("alice", &bob.public)
            .unwrap_err()
            .to_string();
        assert!(error.contains("already bound"), "{error}");

        // The same identity may be bound again.
        pki.bind_identity("alice", &alice.public).unwrap();
        assert_eq!(pki.bindings().unwrap().len(), 1);
    }

    #[test]
    fn the_directory_of_the_organisation_is_signed() {
        let dir = tempfile::tempdir().unwrap();
        let pki = Pki::open(dir.path()).unwrap();
        pki.init("Authority", KeyType::Ed25519).unwrap();

        let alice = crate::identity::Identity::generate("alice").unwrap();
        pki.bind_identity("alice", &alice.public).unwrap();

        let directory = pki.directory("Test Organisation").unwrap();
        assert_eq!(directory.entries.len(), 1);
        assert_eq!(directory.entries[0].name, "alice");
        assert_eq!(directory.organization, "Test Organisation");

        // The signature is verified with the certificate of the authority.
        directory.verify(&pki.ca_certificate().unwrap()).unwrap();
    }

    #[test]
    fn a_p256_authority_cannot_sign_a_directory() {
        let dir = tempfile::tempdir().unwrap();
        let pki = Pki::open(dir.path()).unwrap();
        pki.init("Authority", KeyType::P256).unwrap();

        let alice = crate::identity::Identity::generate("alice").unwrap();
        pki.bind_identity("alice", &alice.public).unwrap();

        let error = pki.directory("Test Organisation").unwrap_err().to_string();
        assert!(error.contains("Ed25519"), "{error}");
    }

    #[test]
    fn revoking_an_unknown_certificate_fails() {
        let dir = tempfile::tempdir().unwrap();
        let pki = Pki::open(dir.path()).unwrap();
        pki.init("CA", KeyType::P256).unwrap();
        assert!(pki.revoke("nope", "test").is_err());
    }
}
