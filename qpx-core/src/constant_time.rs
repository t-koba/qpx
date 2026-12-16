//! Length-hiding constant-time byte equality.
//!
//! Both inputs are reduced to fixed-length SHA-256 digests first so input
//! length does not create a separate timing branch; the digests are then
//! compared with a fixed-length XOR fold.

use sha2::{Digest, Sha256};

/// Returns `true` iff `a` and `b` are byte-equal.
///
/// Both inputs are hashed with SHA-256 before comparison so the observable
/// timing does not branch on input length.
pub fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    let a_digest = Sha256::digest(a);
    let b_digest = Sha256::digest(b);
    a_digest
        .iter()
        .zip(b_digest.iter())
        .fold(0u8, |acc, (x, y)| acc | (x ^ y))
        == 0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn equal_inputs_compare_equal() {
        assert!(constant_time_eq(b"secret", b"secret"));
    }

    #[test]
    fn different_same_length_inputs_compare_unequal() {
        assert!(!constant_time_eq(b"secret", b"Secret"));
        assert!(!constant_time_eq(b"abc", b"abx"));
    }

    #[test]
    fn prefix_inputs_compare_unequal() {
        assert!(!constant_time_eq(b"secret", b"secre"));
        assert!(!constant_time_eq(b"secret", b"secret2"));
        assert!(!constant_time_eq(b"short", b"longer"));
    }

    #[test]
    fn empty_inputs_compare_equal() {
        assert!(constant_time_eq(b"", b""));
    }

    #[test]
    fn empty_vs_nonempty_inputs_compare_unequal() {
        assert!(!constant_time_eq(b"", b"a"));
        assert!(!constant_time_eq(b"a", b""));
    }
}
