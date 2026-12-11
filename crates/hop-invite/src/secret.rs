//! Invite secrets and their stored verifiers.

use rand::RngCore;
use sha2::{Digest, Sha256};

const SHA256_PREFIX: &str = "sha256:";

/// 32 random bytes, hex-encoded (64 characters).
pub fn generate_secret_hex() -> String {
    let mut bytes = [0u8; 32];
    rand::rng().fill_bytes(&mut bytes);
    hex::encode(bytes)
}

/// Lowercase hex SHA-256 of `data`.
pub fn sha256_hex(data: &[u8]) -> String {
    hex::encode(Sha256::digest(data))
}

/// Storage form of a secret: `sha256:<hex>`. The secret has 256 bits of
/// entropy, so a fast hash is the right verifier; offline brute force is
/// bounded by the secret, online attempts by [`crate::AttemptLimiter`].
pub fn hash_secret(secret_hex: &str) -> String {
    format!("{SHA256_PREFIX}{}", sha256_hex(secret_hex.as_bytes()))
}

/// The short id an operator sees for an invite: first 8 hex chars of sha256(secret).
pub fn short_id_for_secret(secret_hex: &str) -> String {
    sha256_hex(secret_hex.as_bytes())[..8].to_string()
}

/// Constant-time equality for equal-length byte strings.
fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b) {
        diff |= std::hint::black_box(x ^ y);
    }
    std::hint::black_box(diff) == 0
}

/// Does `presented` match a stored verifier? `presented_sha` is
/// `sha256_hex(presented)`, computed once per attempt by the caller so a store
/// with many entries hashes once.
pub fn secret_matches(stored: &str, presented: &str, presented_sha: &str) -> bool {
    if let Some(h) = stored.strip_prefix(SHA256_PREFIX) {
        return ct_eq(h.as_bytes(), presented_sha.as_bytes());
    }
    #[cfg(feature = "legacy-argon2")]
    if stored.starts_with("$argon2") {
        use argon2::{Argon2, PasswordHash, PasswordVerifier};
        if let Ok(ph) = PasswordHash::new(stored) {
            return Argon2::default().verify_password(presented.as_bytes(), &ph).is_ok();
        }
    }
    #[cfg(not(feature = "legacy-argon2"))]
    let _ = presented;
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sha256_verifier_matches_only_its_secret() {
        let s = generate_secret_hex();
        assert_eq!(s.len(), 64);
        let stored = hash_secret(&s);
        assert!(stored.starts_with("sha256:"));
        assert!(secret_matches(&stored, &s, &sha256_hex(s.as_bytes())));
        assert!(!secret_matches(&stored, "wrong", &sha256_hex(b"wrong")));
        assert_eq!(short_id_for_secret(&s).len(), 8);
    }

    #[test]
    fn unknown_verifier_format_never_matches() {
        assert!(!secret_matches("md5:abc", "x", &sha256_hex(b"x")));
    }
}
