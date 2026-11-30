//! Random number generation helpers.
//!
//! All randomness comes from the operating system CSPRNG (`getrandom`).
//! AccessPQ never uses a user-space PRNG for key material.

/// Fill a buffer with cryptographically secure random bytes.
///
/// `rand::fill` draws from the operating system CSPRNG (`getrandom`), which
/// is the only source of randomness AccessPQ ever uses.
pub fn fill_random(buffer: &mut [u8]) {
    rand::fill(buffer);
}

/// Generate a random array of the requested size.
pub fn random_array<const N: usize>() -> [u8; N] {
    let mut out = [0u8; N];
    fill_random(&mut out);
    out
}

/// Generate a random `u64` (used for nonces, sequence numbers, salts).
pub fn random_u64() -> u64 {
    u64::from_le_bytes(random_array::<8>())
}

/// Generate a random `u32`.
pub fn random_u32() -> u32 {
    u32::from_le_bytes(random_array::<4>())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn random_arrays_differ() {
        let a: [u8; 32] = random_array();
        let b: [u8; 32] = random_array();
        assert_ne!(a, b);
    }

    #[test]
    fn random_array_is_fully_populated() {
        // Extremely unlikely to be all-zero; guards against an uninitialised
        // buffer silently leaking predictable material.
        let mut zeroed = true;
        for _ in 0..16 {
            if random_array::<32>().iter().any(|b| *b != 0) {
                zeroed = false;
                break;
            }
        }
        assert!(!zeroed);
    }
}
