//! HKDF helpers (RFC 5869) built on top of HMAC-SHA-256.

use hkdf::Hkdf;
use sha2::Sha256;

use crate::error::{Error, Result};

/// Extract a pseudo-random key from `ikm` and an optional salt.
pub fn hkdf_extract(salt: Option<&[u8]>, ikm: &[u8]) -> [u8; 32] {
    let (salt, _) = Hkdf::<Sha256>::extract(salt, ikm);
    let mut prk = [0u8; 32];
    prk.copy_from_slice(salt.as_slice());
    prk
}

/// HKDF-Extract followed by HKDF-Expand.
pub fn hkdf_extract_expand(
    salt: Option<&[u8]>,
    ikm: &[u8],
    info: &[u8],
    out: &mut [u8],
) -> Result<()> {
    let (prk, _) = Hkdf::<Sha256>::extract(salt, ikm);
    hkdf_expand(&prk, info, out)
}

/// HKDF-Expand only, from an already extracted pseudo-random key.
pub fn hkdf_expand(prk: &[u8], info: &[u8], out: &mut [u8]) -> Result<()> {
    Hkdf::<Sha256>::from_prk(prk)
        .map_err(|_| Error::crypto("invalid HKDF pseudo-random key length"))?
        .expand(info, out)
        .map_err(|_| Error::crypto("HKDF expansion failed"))
}

/// Derive a fixed size output key.
pub fn derive<const N: usize>(salt: Option<&[u8]>, ikm: &[u8], info: &[u8]) -> Result<[u8; N]> {
    let mut out = [0u8; N];
    hkdf_extract_expand(salt, ikm, info, &mut out)?;
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hkdf_matches_rfc5869_test_case_1() {
        // RFC 5869, Appendix A.1
        let ikm = [0x0bu8; 22];
        let salt: Vec<u8> = (0x00u8..=0x0c).collect();
        let info: Vec<u8> = (0xf0u8..=0xf9).collect();
        let mut okm = [0u8; 42];
        hkdf_extract_expand(Some(&salt), &ikm, &info, &mut okm).unwrap();

        assert_eq!(
            hex::encode(okm),
            "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865"
        );
    }

    #[test]
    fn hkdf_matches_rfc5869_test_case_3_empty_salt_and_info() {
        // RFC 5869, Appendix A.3
        let ikm = [0x0bu8; 22];
        let mut okm = [0u8; 42];
        hkdf_extract_expand(None, &ikm, b"", &mut okm).unwrap();
        assert_eq!(
            hex::encode(okm),
            "8da4e775a563c18f715f802a063c5a31b8a11f5c5ee1879ec3454e5f3c738d2d9d201395faa4b61a96c8"
        );
    }

    #[test]
    fn expansion_is_deterministic() {
        let a = derive::<32>(None, b"ikm", b"info").unwrap();
        let b = derive::<32>(None, b"ikm", b"info").unwrap();
        let c = derive::<32>(None, b"ikm", b"other").unwrap();
        assert_eq!(a, b);
        assert_ne!(a, c);
    }
}
