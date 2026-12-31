//! TLS configuration: TLS 1.3 only, post-quantum hybrid key exchange,
//! mutual TLS and certificate pinning.
//!
//! AccessPQ never implements a key exchange of its own: the post-quantum
//! hybrid group `X25519MLKEM768` is provided by rustls (draft-ietf-tls-ecdhe-mlkem).
//! When the post-quantum requirement is enabled, the TLS provider is
//! restricted to that single group, so a successful handshake *proves* that
//! the hybrid key exchange was used: the peer had no other group to fall back
//! to.

use std::path::Path;
use std::sync::Arc;

use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::{CryptoProvider, WebPkiSupportedAlgorithms};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName, UnixTime};
use rustls::server::danger::{ClientCertVerified, ClientCertVerifier};
use rustls::{DigitallySignedStruct, DistinguishedName, Error as TlsError, SignatureScheme};
use rustls_pki_types::pem::PemObject;

use crate::constants::{ALPN, tls13_only};
use crate::error::{Error, Result};

/// The name of the post-quantum hybrid key exchange group.
pub const PQ_KX_GROUP_NAME: &str = "X25519MLKEM768";

/// Build the crypto provider used by AccessPQ.
///
/// When `require_pq` is set, the only offered key exchange group is
/// `X25519MLKEM768` (X25519 + ML-KEM-768).
pub fn provider(require_pq: bool) -> Arc<CryptoProvider> {
    let mut provider = rustls::crypto::aws_lc_rs::default_provider();
    if require_pq {
        provider.kx_groups = vec![rustls::crypto::aws_lc_rs::kx_group::X25519MLKEM768];
    }
    Arc::new(provider)
}

/// The key exchange groups offered by the provider.
pub fn offered_kx_groups(require_pq: bool) -> Vec<&'static str> {
    provider(require_pq)
        .kx_groups
        .iter()
        .filter_map(|group| group.name().as_str())
        .collect()
}

/// Load a certificate chain from a PEM file.
pub fn load_certs(path: &Path) -> Result<Vec<CertificateDer<'static>>> {
    let data = crate::util::read_file(path)?;
    let certs = CertificateDer::pem_slice_iter(&data)
        .collect::<std::result::Result<Vec<_>, _>>()
        .map_err(|e| Error::pki(format!("invalid certificate file {}: {e}", path.display())))?;
    if certs.is_empty() {
        return Err(Error::pki(format!(
            "{} does not contain any certificate",
            path.display()
        )));
    }
    Ok(certs)
}

/// Load a private key from a PEM file.
pub fn load_private_key(path: &Path) -> Result<rustls::pki_types::PrivateKeyDer<'static>> {
    let data = crate::util::read_file(path)?;
    let key = PrivateKeyDer::from_pem_slice(&data)
        .map_err(|e| Error::pki(format!("invalid private key file {}: {e}", path.display())))?;
    Ok(key)
}

/// Load a certificate authority bundle from a PEM file.
pub fn load_roots(path: &Path) -> Result<rustls::RootCertStore> {
    let data = crate::util::read_file(path)?;
    let mut roots = rustls::RootCertStore::empty();
    let certs = CertificateDer::pem_slice_iter(&data)
        .collect::<std::result::Result<Vec<_>, _>>()
        .map_err(|e| Error::pki(format!("invalid CA file {}: {e}", path.display())))?;
    if certs.is_empty() {
        return Err(Error::pki(format!(
            "{} does not contain any certificate",
            path.display()
        )));
    }
    for cert in certs {
        roots
            .add(cert)
            .map_err(|e| Error::pki(format!("cannot trust the CA bundle: {e}")))?;
    }
    Ok(roots)
}

/// A server certificate verifier that also enforces a certificate pin.
///
/// The pin is the SHA-256 fingerprint of the leaf certificate, as reported by
/// `accesspq inspect`.
pub struct PinningServerVerifier {
    inner: Arc<rustls::client::WebPkiServerVerifier>,
    /// Expected SHA-256 digest of the leaf certificate.
    expected: Vec<u8>,
}

impl std::fmt::Debug for PinningServerVerifier {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PinningServerVerifier")
            .field("pin", &hex::encode(&self.expected))
            .finish()
    }
}

impl PinningServerVerifier {
    /// Wrap a standard verifier with a pin.
    pub fn new(inner: Arc<rustls::client::WebPkiServerVerifier>, expected_sha256: Vec<u8>) -> Self {
        PinningServerVerifier {
            inner,
            expected: expected_sha256,
        }
    }
}

impl ServerCertVerifier for PinningServerVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        server_name: &ServerName<'_>,
        ocsp_response: &[u8],
        now: UnixTime,
    ) -> std::result::Result<ServerCertVerified, TlsError> {
        self.inner.verify_server_cert(
            end_entity,
            intermediates,
            server_name,
            ocsp_response,
            now,
        )?;

        let digest = crate::crypto::sha256(end_entity.as_ref());
        if subtle::ConstantTimeEq::ct_eq(&digest[..], &self.expected[..]).unwrap_u8() != 1 {
            return Err(TlsError::General(format!(
                "certificate pin mismatch: the peer certificate digest is {}, expected {}",
                hex::encode(digest),
                hex::encode(&self.expected)
            )));
        }
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, TlsError> {
        self.inner.verify_tls12_signature(message, cert, dss)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, TlsError> {
        self.inner.verify_tls13_signature(message, cert, dss)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.inner.supported_verify_schemes()
    }
}

/// A server certificate verifier that accepts any certificate.
///
/// **This exists only for interoperability testing.** It is never enabled by
/// default and `accesspq` prints a loud warning when it is used.
pub struct InsecureServerVerifier {
    supported: WebPkiSupportedAlgorithms,
}

impl InsecureServerVerifier {
    /// Build the verifier.
    pub fn new(provider: &CryptoProvider) -> Self {
        InsecureServerVerifier {
            supported: provider.signature_verification_algorithms,
        }
    }
}

impl std::fmt::Debug for InsecureServerVerifier {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("InsecureServerVerifier")
    }
}

impl ServerCertVerifier for InsecureServerVerifier {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> std::result::Result<ServerCertVerified, TlsError> {
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, TlsError> {
        rustls::crypto::verify_tls12_signature(message, cert, dss, &self.supported)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, TlsError> {
        rustls::crypto::verify_tls13_signature(message, cert, dss, &self.supported)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.supported.supported_schemes()
    }
}

/// A client certificate verifier delegating to the standard webpki verifier
/// and recording the peer identity.
pub struct RecordingClientCertVerifier {
    inner: Arc<dyn ClientCertVerifier>,
}

impl std::fmt::Debug for RecordingClientCertVerifier {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("RecordingClientCertVerifier")
    }
}

impl RecordingClientCertVerifier {
    /// Wrap a standard verifier.
    pub fn new(inner: Arc<dyn ClientCertVerifier>) -> Self {
        RecordingClientCertVerifier { inner }
    }
}

impl ClientCertVerifier for RecordingClientCertVerifier {
    fn root_hint_subjects(&self) -> &[DistinguishedName] {
        self.inner.root_hint_subjects()
    }

    fn verify_client_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        now: UnixTime,
    ) -> std::result::Result<ClientCertVerified, TlsError> {
        self.inner
            .verify_client_cert(end_entity, intermediates, now)
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, TlsError> {
        self.inner.verify_tls12_signature(message, cert, dss)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, TlsError> {
        self.inner.verify_tls13_signature(message, cert, dss)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.inner.supported_verify_schemes()
    }

    fn offer_client_auth(&self) -> bool {
        self.inner.offer_client_auth()
    }

    fn client_auth_mandatory(&self) -> bool {
        self.inner.client_auth_mandatory()
    }
}

/// Settings shared by the client and the server.
#[derive(Debug, Clone, Default)]
pub struct TlsOptions {
    /// Server certificate chain, PEM encoded.
    pub cert: Option<std::path::PathBuf>,
    /// Server private key, PEM encoded.
    pub key: Option<std::path::PathBuf>,
    /// Client certificate presented for mutual TLS, PEM encoded.
    pub client_cert: Option<std::path::PathBuf>,
    /// Client private key presented for mutual TLS, PEM encoded.
    pub client_key: Option<std::path::PathBuf>,
    /// ALPN tokens to negotiate.
    pub alpn: Vec<Vec<u8>>,
    /// Require the post-quantum hybrid key exchange group.
    pub require_pq: bool,
    /// Require a client certificate.
    pub mtls: bool,
    /// Accept a client that presents no certificate, even when `mtls` is on.
    ///
    /// Off by default: with it, the server has no identity to attach to the
    /// connection, and the isolation of the files per client is lost.
    pub allow_unauthenticated_clients: bool,
    /// Trust anchor used to validate the peer.
    pub ca: Option<std::path::PathBuf>,
    /// Expected SHA-256 fingerprint of the peer leaf certificate.
    pub pin: Option<String>,
    /// Accept any certificate. Test use only.
    pub insecure: bool,
    /// Enable 0-RTT early data.
    pub enable_0rtt: bool,
}

impl TlsOptions {
    /// Build the options with the default ALPN.
    pub fn new() -> Self {
        TlsOptions {
            cert: None,
            key: None,
            client_cert: None,
            client_key: None,
            alpn: vec![ALPN.to_vec()],
            ..Default::default()
        }
    }

    /// Parse a pin into its raw digest bytes.
    pub fn pin_bytes(&self) -> Result<Option<Vec<u8>>> {
        match &self.pin {
            Some(pin) => {
                let normalised = pin.trim().trim_start_matches("sha256:").replace(':', "");
                let bytes = hex::decode(&normalised)
                    .map_err(|_| Error::config(format!("invalid certificate pin: {pin}")))?;
                if bytes.len() != 16 && bytes.len() != 32 {
                    return Err(Error::config(format!(
                        "a certificate pin must be 16 or 32 bytes, got {}",
                        bytes.len()
                    )));
                }
                Ok(Some(bytes))
            }
            None => Ok(None),
        }
    }
}

/// Build the server side TLS configuration.
pub fn server_config(
    cert_chain: Vec<CertificateDer<'static>>,
    key: rustls::pki_types::PrivateKeyDer<'static>,
    options: &TlsOptions,
) -> Result<rustls::ServerConfig> {
    let provider = provider(options.require_pq);

    let verifier: Arc<dyn ClientCertVerifier> = if options.mtls {
        let roots = match &options.ca {
            Some(path) => load_roots(path)?,
            None => {
                return Err(Error::config(
                    "mutual TLS is enabled but no certificate authority is configured",
                ));
            }
        };
        let builder = rustls::server::WebPkiClientVerifier::builder_with_provider(
            Arc::new(root_roots(roots)),
            provider.clone(),
        );
        // The client certificate is *mandatory* unless the operator asked
        // for the opposite in so many words. Without this, rustls would let
        // an anonymous peer complete the handshake, and the server would
        // have no identity to isolate its files with.
        let builder = if options.allow_unauthenticated_clients {
            builder.allow_unauthenticated()
        } else {
            builder
        };
        let builder = builder
            .build()
            .map_err(|e| Error::pki(format!("cannot build the client verifier: {e}")))?;
        Arc::new(RecordingClientCertVerifier::new(builder))
    } else {
        Arc::new(rustls::server::NoClientAuth)
    };

    let builder = rustls::ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(tls13_only())
        .map_err(|e| Error::config(format!("cannot restrict the TLS version: {e}")))?
        .with_client_cert_verifier(verifier);

    let mut config = builder
        .with_single_cert(cert_chain, key)
        .map_err(|e| Error::pki(format!("invalid certificate or private key: {e}")))?;

    config.alpn_protocols = options.alpn.clone();
    config.max_early_data_size = if options.enable_0rtt { u32::MAX } else { 0 };

    Ok(config)
}

/// Build the client side TLS configuration.
pub fn client_config(options: &TlsOptions) -> Result<rustls::ClientConfig> {
    let provider = provider(options.require_pq);

    let verifier: Arc<dyn ServerCertVerifier> = if options.insecure {
        Arc::new(InsecureServerVerifier::new(&provider))
    } else {
        let roots = match &options.ca {
            Some(path) => load_roots(path)?,
            None => {
                return Err(Error::config(
                    "no certificate authority configured; use --ca or set client.ca in the configuration file",
                ));
            }
        };
        let builder = rustls::client::WebPkiServerVerifier::builder_with_provider(
            Arc::new(root_roots(roots)),
            provider.clone(),
        )
        .build()
        .map_err(|e| Error::pki(format!("cannot build the server verifier: {e}")))?;

        match options.pin_bytes()? {
            Some(pin) => Arc::new(PinningServerVerifier::new(builder, pin)),
            None => builder,
        }
    };

    let builder = rustls::ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(tls13_only())
        .map_err(|e| Error::config(format!("cannot restrict the TLS version: {e}")))?
        .dangerous()
        .with_custom_certificate_verifier(verifier);

    let mut config = match (&options.client_cert, &options.client_key) {
        (Some(cert), Some(key)) => {
            let chain = load_certs(cert)?;
            let key = load_private_key(key)?;
            builder
                .with_client_auth_cert(chain, key)
                .map_err(|e| Error::pki(format!("invalid client certificate: {e}")))?
        }
        (None, None) => builder.with_no_client_auth(),
        _ => {
            return Err(Error::config(
                "a client certificate needs both the certificate and its private key",
            ));
        }
    };

    config.alpn_protocols = options.alpn.clone();
    config.enable_early_data = options.enable_0rtt;

    Ok(config)
}

/// Wrap a root store into an `Arc`, keeping the API of the rustls builders.
fn root_roots(roots: rustls::RootCertStore) -> rustls::RootCertStore {
    roots
}

/// The identity of an authenticated peer, taken from its certificate.
///
/// The server isolates the files of every client with it, so it must never
/// come from anything the peer simply *claims*: it is read from the
/// certificate that the authority signed and that the TLS handshake
/// verified.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PeerIdentity {
    /// Common name of the leaf certificate, when it carries one.
    pub common_name: Option<String>,
    /// SHA-256 fingerprint of the leaf certificate, in hexadecimal.
    pub fingerprint: String,
}

impl PeerIdentity {
    /// The name of the directory that holds the files of this client.
    ///
    /// The common name is preferred, because the authority issues one
    /// certificate per common name and the operator can read the result.
    /// When the certificate carries no usable common name, the fingerprint
    /// is used: it is unique by construction.
    pub fn directory_name(&self) -> String {
        if let Some(name) = &self.common_name {
            let sanitised: String = name
                .chars()
                .map(|c| {
                    if c.is_ascii_alphanumeric() || c == '-' || c == '_' || c == '.' {
                        c
                    } else {
                        '_'
                    }
                })
                .collect();
            let sanitised = sanitised.trim_matches('.').to_string();
            if !sanitised.is_empty() && sanitised.len() <= 64 {
                return sanitised;
            }
        }
        // 32 hexadecimal characters: long enough to avoid a collision, short
        // enough to stay readable.
        self.fingerprint.chars().take(32).collect()
    }
}

/// Read the identity of the peer of a QUIC connection.
///
/// The certificate chain is the one the TLS layer verified during the
/// handshake: when mutual TLS is mandatory, a connection that reached this
/// point carries a certificate that the authority signed. The function
/// returns `None` when the peer presented no certificate.
pub fn peer_identity(connection: &quinn::Connection) -> Option<PeerIdentity> {
    let identity = connection.peer_identity()?;
    let chain = identity
        .downcast_ref::<Vec<CertificateDer<'static>>>()?
        .clone();
    let leaf = chain.first()?;
    let fingerprint = hex::encode(crate::crypto::sha256(leaf.as_ref()));
    let common_name = crate::config::validate::parse_certificate(leaf.as_ref())
        .and_then(|info| info.subject_cn);
    Some(PeerIdentity {
        common_name,
        fingerprint,
    })
}

/// The identity given to a peer that presented no certificate.
///
/// It is only reachable when the operator explicitly enabled
/// `tls.allow_unauthenticated_clients`, or when mutual TLS is off. Such a
/// peer is confined to a directory of its own, so that it cannot reach the
/// files of the authenticated clients.
pub const ANONYMOUS_CLIENT: &str = "anonymous";

#[cfg(test)]
mod tests {
    use super::{PQ_KX_GROUP_NAME, offered_kx_groups};

    /// The post-quantum requirement is not opportunistic: the provider
    /// offers the hybrid group, and **only** the hybrid group.
    ///
    /// A client that cannot do ML-KEM is therefore refused, instead of
    /// falling back to a classical exchange.
    #[test]
    fn the_provider_offers_only_the_hybrid_group() {
        let groups = offered_kx_groups(true);
        assert_eq!(groups, vec![PQ_KX_GROUP_NAME]);
        assert_eq!(groups.len(), 1);
    }

    /// Without the requirement, the default groups are offered.
    #[test]
    fn the_default_groups_are_offered_without_the_requirement() {
        let groups = offered_kx_groups(false);
        assert!(groups.len() > 1);
        assert!(groups.contains(&PQ_KX_GROUP_NAME));
    }

    use super::*;

    #[test]
    fn provider_offers_the_hybrid_group_when_required() {
        let groups = offered_kx_groups(true);
        assert_eq!(groups, vec![PQ_KX_GROUP_NAME]);
    }

    #[test]
    fn provider_offers_several_groups_by_default() {
        let groups = offered_kx_groups(false);
        assert!(groups.len() > 1);
        assert!(groups.contains(&PQ_KX_GROUP_NAME));
    }

    #[test]
    fn pin_parsing_accepts_both_lengths() {
        let options = TlsOptions {
            pin: Some("00112233445566778899aabbccddeeff".into()),
            ..Default::default()
        };
        assert_eq!(options.pin_bytes().unwrap().unwrap().len(), 16);

        let options = TlsOptions {
            pin: Some(format!("sha256:{}", "ab".repeat(32))),
            ..Default::default()
        };
        assert_eq!(options.pin_bytes().unwrap().unwrap().len(), 32);
    }

    #[test]
    fn pin_parsing_rejects_invalid_values() {
        let options = TlsOptions {
            pin: Some("zz".into()),
            ..Default::default()
        };
        assert!(options.pin_bytes().is_err());

        let options = TlsOptions {
            pin: Some("abcd".into()),
            ..Default::default()
        };
        assert!(options.pin_bytes().is_err());
    }
}
