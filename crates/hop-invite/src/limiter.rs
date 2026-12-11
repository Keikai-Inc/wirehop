//! Per-identity metering of invite attempts.

use std::collections::HashMap;
use std::hash::Hash;
use std::time::{Duration, Instant};

/// Maximum number of tracked identities in [`AttemptLimiter`] to prevent
/// unbounded memory growth under a random-keypair flood.
pub const DEFAULT_MAX_ENTRIES: usize = 4096;

/// Token bucket per remote identity: `burst` attempts, refilled at
/// `refill_per_sec`, and a `ban` once spent. Quiet identities are forgotten
/// after `idle_forget` and the map is hard-capped at `max_entries` so memory
/// stays bounded under random-keypair floods.
#[derive(Debug)]
pub struct AttemptLimiter<K> {
    pub burst: f64,
    pub refill_per_sec: f64,
    pub ban: Duration,
    pub idle_forget: Duration,
    pub max_entries: usize,
    buckets: HashMap<K, Bucket>,
}

#[derive(Debug)]
struct Bucket {
    tokens: f64,
    last: Instant,
    banned_until: Option<Instant>,
}

impl<K: Hash + Eq + Clone> Default for AttemptLimiter<K> {
    /// hop's tuning: burst 5, 5 per minute sustained, 60 s ban, forget after 10 min.
    fn default() -> Self {
        Self::new(5.0, 1.0 / 12.0, Duration::from_secs(60), Duration::from_secs(600))
    }
}

impl<K: Hash + Eq + Clone> AttemptLimiter<K> {
    pub fn new(burst: f64, refill_per_sec: f64, ban: Duration, idle_forget: Duration) -> Self {
        Self {
            burst,
            refill_per_sec,
            ban,
            idle_forget,
            max_entries: DEFAULT_MAX_ENTRIES,
            buckets: HashMap::new(),
        }
    }

    /// Spend one attempt for `key` at `now`. `false` means refuse without
    /// looking at the invite store.
    pub fn allow(&mut self, key: &K, now: Instant) -> bool {
        let idle_forget = self.idle_forget;
        self.buckets.retain(|_, b| {
            now.duration_since(b.last) < idle_forget || b.banned_until.is_some_and(|t| t > now)
        });
        if !self.buckets.contains_key(key) && self.buckets.len() >= self.max_entries.max(1) {
            // Prefer evicting the oldest non-banned entry; if all entries are
            // actively banned, evict the oldest entry overall so memory never
            // grows past `max_entries`.
            let victim = self
                .buckets
                .iter()
                .filter(|(_, b)| !b.banned_until.is_some_and(|t| t > now))
                .min_by_key(|(_, b)| b.last)
                .or_else(|| self.buckets.iter().min_by_key(|(_, b)| b.last))
                .map(|(k, _)| k.clone());
            if let Some(v) = victim {
                self.buckets.remove(&v);
            }
        }
        let burst = self.burst;
        let bucket = self
            .buckets
            .entry(key.clone())
            .or_insert(Bucket { tokens: burst, last: now, banned_until: None });
        if let Some(until) = bucket.banned_until {
            if until > now {
                bucket.last = now;
                return false;
            }
            // The ban is over: one attempt, and no refill credit for time served.
            bucket.banned_until = None;
            bucket.tokens = 1.0;
            bucket.last = now;
        }
        let elapsed = now.duration_since(bucket.last).as_secs_f64();
        bucket.tokens = (bucket.tokens + elapsed * self.refill_per_sec).min(burst);
        bucket.last = now;
        if bucket.tokens >= 1.0 {
            bucket.tokens -= 1.0;
            true
        } else {
            bucket.banned_until = Some(now + self.ban);
            false
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn burst_then_ban_then_one_attempt() {
        let mut l: AttemptLimiter<u8> = AttemptLimiter::default();
        let t0 = Instant::now();
        for _ in 0..5 {
            assert!(l.allow(&1, t0));
        }
        assert!(!l.allow(&1, t0), "sixth attempt bans");
        assert!(!l.allow(&1, t0 + Duration::from_secs(30)), "still banned");
        assert!(l.allow(&1, t0 + Duration::from_secs(61)), "one attempt after ban");
        assert!(!l.allow(&1, t0 + Duration::from_secs(61)), "no credit for time served");
        assert!(l.allow(&2, t0), "other identities unaffected");
    }
}
