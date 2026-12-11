//! Who is on the network, as the data plane needs to know it.
//!
//! The caller owns membership; the data plane only reads these tables, once
//! per packet. Three maps plus this node's own address:
//!
//! | table | used by | meaning |
//! |---|---|---|
//! | `peers`: endpoint → address | ingress | the only source address a datagram from this endpoint may carry |
//! | `routes`: address → [`Route`] | egress | where to send a packet for this address |
//! | `members`: address → member id | reach check | who owns the address, handed to [`crate::VpnHooks::reach_allowed`] |
//!
//! A member removed from `peers` is dropped on ingress from the next datagram
//! on; removed from `routes`, nothing is sent to it. [`Roster::remove_member`]
//! does both.
//!
//! **Last-known-good.** A setter given an *empty* table while the current one
//! is not keeps the current one and returns `false`. An empty rebuild is
//! almost always a transient sync gap (entry keys replicated, blob content
//! not yet), and wiping a working table on it black-holed the whole VPN
//! (WireHop 552d110, 94abcb6). Taking members off is explicit:
//! [`Roster::remove_member`], [`Roster::retain_peers`] or [`Roster::clear`]. The data plane asks for a refresh ([`Roster::refreshed`]) when it
//! sees traffic the tables cannot place (a peer that just changed address);
//! the caller rebuilds the tables and calls the setters.

use std::collections::HashMap;
use std::net::Ipv4Addr;
use std::sync::RwLock;

use iroh::RelayUrl;
use tokio::sync::Notify;

use crate::EndpointId;

/// Where to send traffic for one address: the owner's endpoint and, if known,
/// its home relay (a dial hint).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Route {
    pub endpoint: EndpointId,
    pub relay: Option<RelayUrl>,
}

/// A complete set of roster tables, for [`Roster::replace`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RosterTable {
    pub peers: HashMap<EndpointId, Ipv4Addr>,
    pub routes: HashMap<Ipv4Addr, Route>,
    pub members: HashMap<Ipv4Addr, String>,
}

impl RosterTable {
    /// Add one member: `member` at `addr`, reachable at `endpoint` (via `relay`).
    pub fn insert(
        &mut self,
        member: impl Into<String>,
        addr: Ipv4Addr,
        endpoint: EndpointId,
        relay: Option<RelayUrl>,
    ) {
        self.peers.insert(endpoint, addr);
        self.routes.insert(addr, Route { endpoint, relay });
        self.members.insert(addr, member.into());
    }
}

/// The data plane's view of the network. Cheap to read; every setter replaces
/// a table atomically.
#[derive(Debug, Default)]
pub struct Roster {
    local: RwLock<Option<Ipv4Addr>>,
    peers: RwLock<HashMap<EndpointId, Ipv4Addr>>,
    routes: RwLock<HashMap<Ipv4Addr, Route>>,
    members: RwLock<HashMap<Ipv4Addr, String>>,
    ml_dsa_pubs: RwLock<HashMap<EndpointId, hop_net::pq::MlDsaPublicKey>>,
    refresh: Notify,
}

fn read<T: Clone>(l: &RwLock<T>) -> T {
    l.read().unwrap_or_else(|e| e.into_inner()).clone()
}

fn write<T>(l: &RwLock<T>, v: T) {
    *l.write().unwrap_or_else(|e| e.into_inner()) = v;
}

/// Replace a table unless that would empty a non-empty one (last-known-good).
fn replace_table<K, V>(l: &RwLock<HashMap<K, V>>, v: HashMap<K, V>, what: &str) -> bool {
    let mut cur = l.write().unwrap_or_else(|e| e.into_inner());
    if v.is_empty() && !cur.is_empty() {
        tracing::warn!(
            "vpn roster: refusing to replace {} known {what} entr(ies) with an empty table — keeping last-known-good",
            cur.len()
        );
        return false;
    }
    *cur = v;
    true
}

impl Roster {
    pub fn new() -> Self {
        Self::default()
    }

    /// This node's own address: the only destination ingress accepts (besides
    /// gateway routes). `None` while the VPN is off.
    pub fn set_local(&self, addr: Option<Ipv4Addr>) {
        write(&self.local, addr);
    }

    pub fn local(&self) -> Option<Ipv4Addr> {
        *self.local.read().unwrap_or_else(|e| e.into_inner())
    }

    /// Replace all three tables (each under the last-known-good rule).
    /// Returns whether every table was replaced.
    pub fn replace(&self, table: RosterTable) -> bool {
        let RosterTable {
            peers,
            routes,
            members,
        } = table;
        let p = self.set_peers(peers);
        let r = self.set_routes(routes);
        let m = self.set_members(members);
        p && r && m
    }

    /// Empty every table (the VPN is being turned off).
    pub fn clear(&self) {
        write(&self.peers, HashMap::new());
        write(&self.routes, HashMap::new());
        write(&self.members, HashMap::new());
    }

    /// A snapshot of all three tables.
    pub fn table(&self) -> RosterTable {
        RosterTable {
            peers: self.peers(),
            routes: read(&self.routes),
            members: read(&self.members),
        }
    }

    /// Replace the ingress table (endpoint → the address it must send from).
    pub fn set_peers(&self, peers: HashMap<EndpointId, Ipv4Addr>) -> bool {
        replace_table(&self.peers, peers, "ingress")
    }

    pub fn peers(&self) -> HashMap<EndpointId, Ipv4Addr> {
        read(&self.peers)
    }

    /// Keep only the ingress entries for which `keep(endpoint, addr)` holds.
    pub fn retain_peers(&self, mut keep: impl FnMut(&EndpointId, &Ipv4Addr) -> bool) {
        self.peers
            .write()
            .unwrap_or_else(|e| e.into_inner())
            .retain(|k, v| keep(k, v));
    }

    /// The address `endpoint` is allowed to send from, if it is on the roster.
    pub fn peer_addr(&self, endpoint: &EndpointId) -> Option<Ipv4Addr> {
        self.peers
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .get(endpoint)
            .copied()
    }

    pub fn peer_count(&self) -> usize {
        self.peers.read().unwrap_or_else(|e| e.into_inner()).len()
    }

    /// Pin or update a peer's expected `ML-DSA-65` public key for VPN dataplane
    /// PQ authentication.
    pub fn set_peer_ml_dsa_pub(&self, endpoint: EndpointId, pk: hop_net::pq::MlDsaPublicKey) {
        self.ml_dsa_pubs
            .write()
            .unwrap_or_else(|e| e.into_inner())
            .insert(endpoint, pk);
    }

    /// Replace the `EndpointId -> MlDsaPublicKey` map (last-known-good if new map is empty).
    pub fn replace_ml_dsa_pubs(
        &self,
        pubs: HashMap<EndpointId, hop_net::pq::MlDsaPublicKey>,
    ) {
        replace_table(&self.ml_dsa_pubs, pubs, "ml_dsa_pubs");
    }

    /// Expected `ML-DSA-65` public key for `endpoint`, if pinned on the roster.
    pub fn peer_ml_dsa_pub(&self, endpoint: &EndpointId) -> Option<hop_net::pq::MlDsaPublicKey> {
        self.ml_dsa_pubs
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .get(endpoint)
            .cloned()
    }

    /// Replace the egress table (address → route).
    pub fn set_routes(&self, routes: HashMap<Ipv4Addr, Route>) -> bool {
        replace_table(&self.routes, routes, "route")
    }

    pub fn route(&self, addr: Ipv4Addr) -> Option<Route> {
        self.routes
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .get(&addr)
            .cloned()
    }

    /// Replace the ownership table (address → member id).
    pub fn set_members(&self, members: HashMap<Ipv4Addr, String>) -> bool {
        replace_table(&self.members, members, "member")
    }

    pub fn member(&self, addr: Ipv4Addr) -> Option<String> {
        self.members
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .get(&addr)
            .cloned()
    }

    /// Take `member` off the network now: drop its ingress entries, routes and
    /// ownership. Its datagrams are dropped from the next one on.
    pub fn remove_member(&self, member: &str) {
        let addrs: Vec<Ipv4Addr> = self
            .members
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .iter()
            .filter(|(_, m)| m.as_str() == member)
            .map(|(a, _)| *a)
            .collect();
        self.members
            .write()
            .unwrap_or_else(|e| e.into_inner())
            .retain(|_, m| m != member);
        self.routes
            .write()
            .unwrap_or_else(|e| e.into_inner())
            .retain(|a, _| !addrs.contains(a));
        self.retain_peers(|_, a| !addrs.contains(a));
    }

    /// Ask the caller to rebuild the tables (coalesces).
    pub fn request_refresh(&self) {
        self.refresh.notify_one();
    }

    /// Resolves when the data plane has asked for a refresh. The caller's
    /// refresh loop awaits this and rebuilds the tables (rate-limit it: a flood
    /// of unplaceable datagrams must not become a flood of rebuilds).
    pub async fn refreshed(&self) {
        self.refresh.notified().await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key(n: u8) -> EndpointId {
        iroh::SecretKey::from_bytes(&[n; 32]).public()
    }

    #[test]
    fn replace_then_read_each_table() {
        let r = Roster::new();
        let mut t = RosterTable::default();
        t.insert("alice", Ipv4Addr::new(100, 64, 0, 1), key(1), None);
        t.insert("bob", Ipv4Addr::new(100, 64, 0, 2), key(2), None);
        r.replace(t.clone());
        assert_eq!(r.table(), t);
        assert_eq!(r.peer_addr(&key(2)), Some(Ipv4Addr::new(100, 64, 0, 2)));
        assert_eq!(
            r.route(Ipv4Addr::new(100, 64, 0, 1)).map(|r| r.endpoint),
            Some(key(1))
        );
        assert_eq!(
            r.member(Ipv4Addr::new(100, 64, 0, 2)).as_deref(),
            Some("bob")
        );
        assert_eq!(r.peer_count(), 2);
    }

    #[test]
    fn an_update_replaces_rather_than_merges() {
        let r = Roster::new();
        let mut t = RosterTable::default();
        t.insert("alice", Ipv4Addr::new(100, 64, 0, 1), key(1), None);
        r.replace(t);
        // Alice moved to a new address; the old one must stop authenticating.
        let mut t = RosterTable::default();
        t.insert("alice", Ipv4Addr::new(100, 64, 0, 9), key(1), None);
        r.replace(t);
        assert_eq!(r.peer_addr(&key(1)), Some(Ipv4Addr::new(100, 64, 0, 9)));
        assert_eq!(r.route(Ipv4Addr::new(100, 64, 0, 1)), None);
        assert_eq!(r.member(Ipv4Addr::new(100, 64, 0, 1)), None);
    }

    #[test]
    fn remove_member_drops_every_table_entry() {
        let r = Roster::new();
        let mut t = RosterTable::default();
        t.insert("alice", Ipv4Addr::new(100, 64, 0, 1), key(1), None);
        t.insert("bob", Ipv4Addr::new(100, 64, 0, 2), key(2), None);
        r.replace(t);
        r.remove_member("bob");
        assert_eq!(r.peer_addr(&key(2)), None);
        assert_eq!(r.route(Ipv4Addr::new(100, 64, 0, 2)), None);
        assert_eq!(r.member(Ipv4Addr::new(100, 64, 0, 2)), None);
        assert_eq!(r.peer_addr(&key(1)), Some(Ipv4Addr::new(100, 64, 0, 1)));
    }

    #[test]
    fn an_empty_rebuild_keeps_the_last_known_good_tables() {
        let r = Roster::new();
        let mut t = RosterTable::default();
        t.insert("alice", Ipv4Addr::new(100, 64, 0, 1), key(1), None);
        r.replace(t.clone());
        // A sync gap produced an empty rebuild: nothing changes.
        assert!(!r.replace(RosterTable::default()));
        assert!(!r.set_peers(HashMap::new()));
        assert_eq!(r.table(), t);
        // Shrinking to zero is explicit.
        r.remove_member("alice");
        assert_eq!(r.table(), RosterTable::default());
        r.replace(t.clone());
        r.clear();
        assert_eq!(r.table(), RosterTable::default());
        // From empty, an empty table is fine.
        assert!(r.replace(RosterTable::default()));
    }

    #[tokio::test]
    async fn a_refresh_request_wakes_the_caller() {
        let r = std::sync::Arc::new(Roster::new());
        r.request_refresh();
        tokio::time::timeout(std::time::Duration::from_secs(1), r.refreshed())
            .await
            .unwrap();
    }
}
