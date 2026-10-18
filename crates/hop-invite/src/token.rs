//! Tokens are base64url (no padding) JSON, so they paste cleanly into a
//! terminal, a chat message, or a URL path segment.

use anyhow::{Context, Result};
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use serde::Serialize;
use serde::de::DeserializeOwned;

pub fn encode_token<T: Serialize>(token: &T) -> Result<String> {
    Ok(URL_SAFE_NO_PAD.encode(serde_json::to_vec(token)?))
}

pub fn decode_token<T: DeserializeOwned>(s: &str) -> Result<T> {
    let bytes = URL_SAFE_NO_PAD.decode(s.trim()).context("Invalid invite token encoding")?;
    serde_json::from_slice(&bytes).context("Invalid invite token format")
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde::Deserialize;

    #[derive(Debug, PartialEq, Serialize, Deserialize)]
    struct T {
        a: String,
    }

    #[test]
    fn round_trip_and_garbage() {
        let s = encode_token(&T { a: "x".into() }).unwrap();
        assert!(!s.contains('='));
        assert_eq!(decode_token::<T>(&s).unwrap(), T { a: "x".into() });
        assert!(decode_token::<T>("!!!").is_err());
    }
}
