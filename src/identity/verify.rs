//! Out-of-band verification of an identity.
//!
//! Two users compare a **short authentication string** (SAS) or a **QR
//! payload** computed from both public identities. The string is symmetric:
//! both peers compute the same value, and comparing it out of band proves
//! that no man in the middle substituted the keys.

use crate::crypto::hash::sha256;
use crate::identity::IdentityPublic;

/// The verification method.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum VerificationMethod {
    /// A numeric short authentication string, read over the phone.
    #[default]
    Sas,
    /// A QR payload, scanned with a phone.
    Qr,
}

impl VerificationMethod {
    /// Parse the textual representation.
    pub fn parse(value: &str) -> crate::Result<Self> {
        match value.to_ascii_lowercase().as_str() {
            "sas" | "safety-number" | "numeric" => Ok(VerificationMethod::Sas),
            "qr" | "qrcode" => Ok(VerificationMethod::Qr),
            other => Err(crate::Error::config(format!(
                "unknown verification method: {other}"
            ))),
        }
    }

    /// The textual representation.
    pub fn as_str(self) -> &'static str {
        match self {
            VerificationMethod::Sas => "sas",
            VerificationMethod::Qr => "qr",
        }
    }
}

/// The context string of the verification derivation.
const SAS_CONTEXT: &[u8] = b"accesspq sas v1";

/// Compute the short authentication string of a pair of identities.
///
/// The result is five groups of five digits, for example
/// `38472 51903 74628 10559 28391`.
pub fn sas(local: &IdentityPublic, remote: &IdentityPublic) -> String {
    let (first, second) = ordered(local, remote);
    let mut buffer = Vec::with_capacity(SAS_CONTEXT.len() + first.len() + second.len());
    buffer.extend_from_slice(SAS_CONTEXT);
    buffer.extend_from_slice(&first);
    buffer.extend_from_slice(&second);

    let digest = sha256(&buffer);
    let mut groups = Vec::with_capacity(5);
    for index in 0..5usize {
        let chunk = &digest[index * 6..(index + 1) * 6];
        let mut value = 0u64;
        for byte in chunk {
            value = (value << 8) | *byte as u64;
        }
        groups.push(format!("{:05}", value % 100_000));
    }
    groups.join(" ")
}

/// Compute the safety number: a compact, checksummed representation of the
/// SAS that can be compared digit by digit.
pub fn safety_number(local: &IdentityPublic, remote: &IdentityPublic) -> String {
    let (first, second) = ordered(local, remote);
    let mut buffer = Vec::new();
    buffer.extend_from_slice(SAS_CONTEXT);
    buffer.extend_from_slice(&first);
    buffer.extend_from_slice(&second);
    let digest = sha256(&buffer);

    let mut digits = String::with_capacity(60);
    for index in 0..12usize {
        let chunk = &digest[index * 2..(index + 1) * 2];
        let value = u32::from(u16::from_be_bytes([chunk[0], chunk[1]]));
        digits.push_str(&format!("{:05}", value % 100_000));
    }

    // Append a two digit checksum so a transcription error is detected.
    let checksum = digest.iter().fold(0u32, |acc, byte| {
        acc.wrapping_mul(31).wrapping_add(*byte as u32)
    });
    format!("{digits}{:02}", checksum % 100)
}

/// Build the QR payload of an identity.
///
/// The payload carries the public key material and a checksum, so scanning it
/// and comparing the checksums proves that both peers hold the same identity.
pub fn qr_payload(identity: &IdentityPublic) -> String {
    let mut buffer = Vec::new();
    buffer.extend_from_slice(b"accesspq:identity:v1:");
    buffer.extend_from_slice(identity.name.as_bytes());
    buffer.push(b':');
    buffer.extend_from_slice(identity.fingerprint().as_bytes());
    buffer.push(b':');
    buffer.extend_from_slice(hex::encode(identity.ed25519).as_bytes());
    buffer.push(b':');
    buffer.extend_from_slice(hex::encode(identity.x25519).as_bytes());
    buffer.push(b':');
    buffer.extend_from_slice(hex::encode(&identity.mlkem).as_bytes());

    let checksum = sha256(&buffer);
    format!(
        "accesspq://identity/{}?ed25519={}&x25519={}&mlkem={}&checksum={}",
        identity.fingerprint(),
        hex::encode(identity.ed25519),
        hex::encode(identity.x25519),
        hex::encode(&identity.mlkem),
        hex::encode(&checksum[..4])
    )
}

/// Verify a QR payload against a known identity.
pub fn verify_qr_payload(payload: &str, expected: &IdentityPublic) -> bool {
    let expected_payload = qr_payload(expected);
    // Compare the parsed fields, so a reordering of the query parameters does
    // not break the verification.
    let extract = |p: &str, key: &str| -> Option<String> {
        p.split('?').nth(1)?.split('&').find_map(|pair| {
            let (name, value) = pair.split_once('=')?;
            if name == key {
                Some(value.to_string())
            } else {
                None
            }
        })
    };

    for key in ["ed25519", "x25519", "mlkem", "checksum"] {
        if extract(payload, key) != extract(&expected_payload, key) {
            return false;
        }
    }
    true
}

/// Order the two identities so that both peers compute the same value.
fn ordered(local: &IdentityPublic, remote: &IdentityPublic) -> (Vec<u8>, Vec<u8>) {
    let a = local.to_bytes();
    let b = remote.to_bytes();
    if a <= b { (a, b) } else { (b, a) }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::identity::Identity;

    #[test]
    fn the_sas_is_symmetric() {
        let alice = Identity::generate("alice").unwrap();
        let bob = Identity::generate("bob").unwrap();
        assert_eq!(
            sas(&alice.public, &bob.public),
            sas(&bob.public, &alice.public)
        );
    }

    #[test]
    fn the_sas_has_five_groups_of_five_digits() {
        let alice = Identity::generate("alice").unwrap();
        let bob = Identity::generate("bob").unwrap();
        let value = sas(&alice.public, &bob.public);
        let groups: Vec<&str> = value.split(' ').collect();
        assert_eq!(groups.len(), 5);
        for group in groups {
            assert_eq!(group.len(), 5);
            assert!(group.chars().all(|c| c.is_ascii_digit()));
        }
    }

    #[test]
    fn different_identities_give_different_strings() {
        let alice = Identity::generate("alice").unwrap();
        let bob = Identity::generate("bob").unwrap();
        let carol = Identity::generate("carol").unwrap();
        assert_ne!(
            sas(&alice.public, &bob.public),
            sas(&alice.public, &carol.public)
        );
    }

    #[test]
    fn the_safety_number_has_a_checksum() {
        let alice = Identity::generate("alice").unwrap();
        let bob = Identity::generate("bob").unwrap();
        let value = safety_number(&alice.public, &bob.public);
        assert_eq!(value.len(), 62);
        assert_eq!(value, safety_number(&bob.public, &alice.public));
    }

    #[test]
    fn the_qr_payload_can_be_verified() {
        let alice = Identity::generate("alice").unwrap();
        let payload = qr_payload(&alice.public);
        assert!(verify_qr_payload(&payload, &alice.public));
        assert!(!verify_qr_payload(
            &payload,
            &Identity::generate("bob").unwrap().public
        ));
    }
}
