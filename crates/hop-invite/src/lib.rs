//! Invite primitives shared by `hop` and Slade.
//!
//! An invite is a 256-bit CSPRNG secret handed to one party out of band. The
//! issuer keeps only a SHA-256 verifier in a [`PendingStore`], alongside an
//! application payload `P` that says what redeeming it grants. Redemption is
//! atomic: the matching entry is consumed (or its use counter advanced) in the
//! same call that verifies it. Attempts are metered per remote identity by an
//! [`AttemptLimiter`].
//!
//! Nothing here touches the network or knows what the payload means.

pub mod limiter;
pub mod secret;
pub mod store;
pub mod token;

pub use limiter::AttemptLimiter;
pub use secret::{generate_secret_hex, hash_secret, secret_matches, sha256_hex, short_id_for_secret};
pub use store::{Consumed, Pending, PendingStore};
pub use token::{decode_token, encode_token};

/// Seconds since the Unix epoch (0 if the clock is before it).
pub fn unix_now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}
