// SPDX-License-Identifier: AGPL-3.0-only
//! Token generation (CSPRNG 256-bit), SHA-256 hashing, and constant-time verification.

use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;

/// Generates a 256-bit CSPRNG token prefixed with `ic_`.
pub fn generate_token() -> Result<String, getrandom::Error> {
    let mut bytes = [0u8; 32];
    getrandom::fill(&mut bytes)?;
    Ok(format!("ic_{}", hex::encode(bytes)))
}

/// Computes lowercase hex SHA-256 digest of a raw bearer token.
#[must_use]
pub fn hash_token(token: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(token.as_bytes());
    hex::encode(hasher.finalize())
}

/// Verifies a raw bearer token against a stored SHA-256 hex hash in constant time.
#[must_use]
pub fn verify_token_hash(candidate_token: &str, expected_sha256_hex: &str) -> bool {
    let candidate_hash = hash_token(candidate_token);
    let expected = expected_sha256_hex.trim().to_ascii_lowercase();
    if candidate_hash.len() != expected.len() || expected.len() != 64 {
        return false;
    }
    candidate_hash.as_bytes().ct_eq(expected.as_bytes()).into()
}

/// Formats a DER certificate SHA-256 fingerprint as uppercase hex pairs separated by `:`.
#[must_use]
pub fn cert_fingerprint_sha256(der: &[u8]) -> String {
    let digest = Sha256::digest(der);
    let mut out = String::with_capacity(digest.len() * 3);
    for (idx, b) in digest.iter().enumerate() {
        if idx > 0 {
            out.push(':');
        }
        use std::fmt::Write;
        let _ = write!(out, "{b:02X}");
    }
    out
}

/// Normalizes a user-provided fingerprint (strips colons/spaces, lowercases).
#[must_use]
pub fn normalize_fingerprint(fp: &str) -> String {
    fp.chars()
        .filter(|c| c.is_ascii_hexdigit())
        .map(|c| c.to_ascii_lowercase())
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn token_roundtrip_and_reject() {
        let tok = generate_token().expect("csprng token");
        assert!(tok.starts_with("ic_"));
        assert_eq!(tok.len(), 3 + 64);

        let hash = hash_token(&tok);
        assert!(verify_token_hash(&tok, &hash));
        assert!(!verify_token_hash("ic_wrong", &hash));
        assert!(!verify_token_hash(&tok, "not_a_hash"));
    }

    #[test]
    fn fingerprint_normalization() {
        let fp = "AA:BB:cc:00:11";
        assert_eq!(normalize_fingerprint(fp), "aabbcc0011");
    }
}
