//! The issuer-side store of pending invites.

use anyhow::Result;
use serde::{Deserialize, Serialize};
use std::ops::{Deref, DerefMut};
use std::path::Path;

use crate::secret::{generate_secret_hex, hash_secret, secret_matches, sha256_hex, short_id_for_secret};
use crate::unix_now;

/// One pending invite: the verifier, lifetime bookkeeping, and an application
/// payload `P` flattened into the same JSON object. Derefs to `P` so callers
/// read payload fields directly (`entry.tier`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Pending<P> {
    /// `sha256:<hex>` of the secret (or a legacy `$argon2id$…` PHC string).
    pub secret_hash: String,
    /// First 8 hex chars of sha256(secret); empty for very old entries.
    #[serde(default)]
    pub id: String,
    /// Unix seconds at mint time.
    pub created_at: u64,
    /// Max redemptions; `None` = single-use.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_uses: Option<u32>,
    /// Redemptions so far.
    #[serde(default)]
    pub uses: u32,
    /// Lifetime in seconds; `0` = governed only by the caller's prune age.
    #[serde(default)]
    pub expiry_secs: u64,
    #[serde(flatten)]
    pub payload: P,
}

impl<P> Deref for Pending<P> {
    type Target = P;
    fn deref(&self) -> &P {
        &self.payload
    }
}

impl<P> DerefMut for Pending<P> {
    fn deref_mut(&mut self) -> &mut P {
        &mut self.payload
    }
}

impl<P> Pending<P> {
    /// The lifetime this entry is judged by.
    pub fn limit_secs(&self, default_max_age: u64) -> u64 {
        if self.expiry_secs > 0 { self.expiry_secs } else { default_max_age }
    }

    /// Unix seconds at which this entry stops being honored.
    pub fn expires_at(&self, default_max_age: u64) -> u64 {
        self.created_at.saturating_add(self.limit_secs(default_max_age))
    }
}

/// A redeemed invite: its short id and a copy of its payload.
#[derive(Debug, Clone)]
pub struct Consumed<P> {
    pub id: String,
    pub payload: P,
}

/// Pending invites, serialized as `{"invites": [...]}`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(bound(serialize = "P: Serialize", deserialize = "P: Deserialize<'de>"))]
pub struct PendingStore<P> {
    pub invites: Vec<Pending<P>>,
}

impl<P> Default for PendingStore<P> {
    fn default() -> Self {
        Self { invites: Vec::new() }
    }
}

impl<P> PendingStore<P>
where
    P: Clone + Serialize + for<'de> Deserialize<'de>,
{
    /// Load from `path`; a missing file is an empty store.
    pub fn load(path: &Path) -> Result<Self> {
        if path.exists() {
            Ok(serde_json::from_str(&std::fs::read_to_string(path)?)?)
        } else {
            Ok(Self::default())
        }
    }

    /// Pretty JSON, for the caller to persist with whatever file permissions
    /// it needs.
    pub fn to_json(&self) -> Result<String> {
        Ok(serde_json::to_string_pretty(self)?)
    }

    /// Mint a new invite carrying `payload`. Returns the secret (hex) to hand
    /// out; only its verifier is stored.
    pub fn mint(&mut self, payload: P, expiry_secs: u64, max_uses: Option<u32>) -> String {
        let secret = generate_secret_hex();
        self.invites.push(Pending {
            secret_hash: hash_secret(&secret),
            id: short_id_for_secret(&secret),
            created_at: unix_now(),
            max_uses,
            uses: 0,
            expiry_secs,
            payload,
        });
        secret
    }

    /// Remove expired entries. An entry with its own `expiry_secs` is judged
    /// by that; others by `default_max_age`.
    pub fn prune_expired(&mut self, default_max_age: u64) {
        let now = unix_now();
        self.invites
            .retain(|inv| now.saturating_sub(inv.created_at) < inv.limit_secs(default_max_age));
    }

    /// Redeem by secret. Single-use entries are removed; reusable ones advance
    /// their counter and are removed once exhausted. A past-expiry entry is
    /// removed and not honored.
    pub fn try_consume(&mut self, presented: &[u8]) -> Option<Consumed<P>> {
        let presented = std::str::from_utf8(presented).ok()?;
        let presented_sha = sha256_hex(presented.as_bytes());
        let idx = self
            .invites
            .iter()
            .position(|inv| secret_matches(&inv.secret_hash, presented, &presented_sha))?;

        let expiry = self.invites[idx].expiry_secs;
        if expiry > 0 && unix_now().saturating_sub(self.invites[idx].created_at) >= expiry {
            self.invites.remove(idx);
            return None;
        }

        let inv = &mut self.invites[idx];
        // Guard against zero-use or already-exhausted entries (`max_uses == Some(0)`).
        if inv.max_uses.is_some_and(|max| max == 0 || inv.uses >= max) {
            self.invites.remove(idx);
            return None;
        }
        let consumed = Consumed { id: inv.id.clone(), payload: inv.payload.clone() };
        inv.uses += 1;
        if inv.max_uses.map(|max| inv.uses >= max).unwrap_or(true) {
            self.invites.remove(idx);
        }
        Some(consumed)
    }

    /// Remove one entry by id or unambiguous id prefix; returns the full id.
    /// Errors name the problem but not a command, so callers can add their own.
    pub fn revoke(&mut self, id_prefix: &str) -> std::result::Result<String, RevokeError> {
        if id_prefix.is_empty() {
            return Err(RevokeError::Empty);
        }
        let matches: Vec<usize> = self
            .invites
            .iter()
            .enumerate()
            .filter(|(_, inv)| !inv.id.is_empty() && inv.id.starts_with(id_prefix))
            .map(|(i, _)| i)
            .collect();
        match matches.as_slice() {
            [] => Err(RevokeError::NoMatch),
            [i] => Ok(self.invites.remove(*i).id),
            _ => Err(RevokeError::Ambiguous(matches.len())),
        }
    }
}

/// Why [`PendingStore::revoke`] removed nothing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RevokeError {
    Empty,
    NoMatch,
    Ambiguous(usize),
}

#[cfg(test)]
mod tests {
    use super::*;

    #[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
    struct Meta {
        #[serde(default)]
        tier: String,
    }

    fn meta(t: &str) -> Meta {
        Meta { tier: t.into() }
    }

    #[test]
    fn single_use_is_consumed_once() {
        let mut s = PendingStore::default();
        let secret = s.mint(meta("member"), 900, None);
        let c = s.try_consume(secret.as_bytes()).expect("first redemption");
        assert_eq!(c.payload, meta("member"));
        assert!(s.try_consume(secret.as_bytes()).is_none());
        assert!(s.invites.is_empty());
    }

    #[test]
    fn reusable_admits_n_then_exhausts() {
        let mut s = PendingStore::default();
        let secret = s.mint(meta("node"), 900, Some(3));
        for _ in 0..3 {
            assert!(s.try_consume(secret.as_bytes()).is_some());
        }
        assert!(s.try_consume(secret.as_bytes()).is_none());
    }

    #[test]
    fn wrong_secret_and_non_utf8_are_refused() {
        let mut s = PendingStore::default();
        s.mint(meta("a"), 900, None);
        assert!(s.try_consume(b"nope").is_none());
        assert!(s.try_consume(&[0xff, 0xfe]).is_none());
        assert_eq!(s.invites.len(), 1);
    }

    #[test]
    fn expired_entry_is_dropped_not_honored() {
        let mut s = PendingStore::default();
        let secret = s.mint(meta("a"), 60, None);
        s.invites[0].created_at -= 61;
        assert!(s.try_consume(secret.as_bytes()).is_none());
        assert!(s.invites.is_empty());
    }

    #[test]
    fn prune_uses_own_expiry_then_default() {
        let mut s = PendingStore::default();
        s.mint(meta("own"), 10, None);
        s.mint(meta("default"), 0, None);
        for inv in &mut s.invites {
            inv.created_at -= 30;
        }
        s.prune_expired(60);
        assert_eq!(s.invites.len(), 1);
        assert_eq!(s.invites[0].tier, "default");
    }

    #[test]
    fn revoke_by_prefix() {
        let mut s = PendingStore::default();
        s.mint(meta("a"), 900, None);
        let id = s.invites[0].id.clone();
        assert_eq!(s.revoke(""), Err(RevokeError::Empty));
        assert_eq!(s.revoke("zzzzzzzzz"), Err(RevokeError::NoMatch));
        assert_eq!(s.revoke(&id[..4]), Ok(id));
        assert!(s.invites.is_empty());
    }

    #[test]
    fn payload_is_flattened_and_round_trips_through_disk() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("pending.json");
        let mut s = PendingStore::default();
        let secret = s.mint(meta("admin"), 900, None);
        std::fs::write(&path, s.to_json().unwrap()).unwrap();
        let raw = std::fs::read_to_string(&path).unwrap();
        assert!(raw.contains(r#""tier": "admin""#), "payload flattened: {raw}");
        assert!(!raw.contains(&secret), "secret never stored");
        let mut back: PendingStore<Meta> = PendingStore::load(&path).unwrap();
        assert_eq!(back.try_consume(secret.as_bytes()).unwrap().payload.tier, "admin");
    }
}
