//! Wire protocol types for daemon socket communication.

use serde::{Deserialize, Serialize};

use super::types::{CronJob, CronRun, KvEntry, MetricPoint, TimeSeriesQuery};

/// Request from a client to the daemon's datastore.
// Variants vary in size, but this is a short-lived IPC message serialized by
// value over a Unix socket — boxing would add indirection for no real benefit.
#[allow(clippy::large_enum_variant)]
#[derive(Serialize, Deserialize)]
pub enum DsRequest {
    KvGet { ns: String, key: String },
    KvSet { ns: String, key: String, entry: KvEntry },
    KvDelete { ns: String, key: String },
    KvList { ns: String, prefix: String },
    TsInsert { metric: String, point: MetricPoint },
    TsInsertAt { metric: String, ts: u64, point: MetricPoint },
    TsQuery { query: TimeSeriesQuery },
    TsLatest { metric: String },
    CronAdd { job: CronJob },
    CronRemove { id: String },
    CronList,
    CronGet { id: String },
    CronFindByCatalogId { catalog_id: String },
    CronGetDue { now_ms: u64 },
    CronUpdateLastRun { id: String, ts: u64, next_run: u64 },
    CronPurgeCorrupt,
    SecretsGet { username: String, name: String },
    SecretsSet { username: String, name: String, value: Vec<u8> },
    SecretsDelete { username: String, name: String },
    SecretsList { username: String },
    /// Operator admin op handled by the daemon itself (privsep §6): the daemon
    /// owns the identity/netdoc, so the local operator CLI asks it to mint
    /// invites / report identity instead of reading `_hop`-owned config + needing
    /// root. The socket is group-restricted to the operator group.
    ///
    /// Carried as JSON inside the frame: admin types use `skip_serializing_if`
    /// and `serde_json::Value`, which bincode cannot round-trip (a role
    /// definition failed to decode, so `hop admin self role ...` broke).
    Admin(#[serde(with = "as_json")] Box<crate::proto::AdminRequest>),
    /// Read the data-plane (VPN forwarding) counters. Non-mutating; lets
    /// `hop debug net-stats` poll drop/queue/latency metrics from the worker.
    /// Appended last to keep existing variant discriminants stable.
    NetStats,
    /// Append a per-node audit/flow event. Appended last to keep existing
    /// variant discriminants stable.
    AuditAppend { event: Box<crate::audit::AuditEvent> },
    /// Query the per-node audit/flow log (most recent first).
    AuditQuery { query: crate::audit::AuditQuery },
    /// Recent runs of one cron job, newest first. Appended last.
    CronRuns { id: String, limit: u32 },
    /// Ask the daemon to restart itself (`hop recover` without root). The
    /// daemon answers `Ok`, checkpoints its sessions, exits cleanly, and its
    /// supervisor (privsep monitor / launchd / systemd) brings it back with a
    /// freshly bound endpoint. Gated by the socket's operator group, which is
    /// exactly the audience that needs it: the operator whose only path to
    /// the host *was* hop. Appended last.
    Restart,
    /// Read the health registry (`crate::health`). Answered with
    /// `DsResponse::Health`. Appended last.
    Health,
}

/// Response from the daemon's datastore to a client.
#[derive(Debug, Serialize, Deserialize)]
pub enum DsResponse {
    Ok,
    Bool(bool),
    Error(String),
    KvEntry(Option<KvEntry>),
    KvEntries(Vec<(String, KvEntry)>),
    TsPoints(Vec<(u64, MetricPoint)>),
    TsLatest(Option<(u64, MetricPoint)>),
    CronJob(Box<Option<CronJob>>),
    CronJobs(Vec<CronJob>),
    SecretValue(Option<Vec<u8>>),
    SecretNames(Vec<String>),
    StringList(Vec<String>),
    Admin(#[serde(with = "as_json")] Box<crate::proto::AdminResponse>),
    NetStats(Box<crate::netstats::NetStatsSnapshot>),
    AuditEvents(Vec<crate::audit::AuditEvent>),
    CronRuns(Vec<CronRun>),
    /// `crate::health::HealthSnapshot` as JSON, so the snapshot can gain
    /// fields without breaking a CLI that is newer or older than the daemon.
    /// Appended last.
    Health(String),
}

/// Serde adapter: a value as a JSON string (for the non-self-describing
/// bincode frame).
mod as_json {
    use serde::de::{DeserializeOwned, Error as _};
    use serde::ser::Error as _;
    use serde::{Deserialize, Deserializer, Serialize, Serializer};

    pub fn serialize<T: Serialize, S: Serializer>(v: &T, s: S) -> Result<S::Ok, S::Error> {
        serde_json::to_string(v).map_err(S::Error::custom)?.serialize(s)
    }

    pub fn deserialize<'de, T: DeserializeOwned, D: Deserializer<'de>>(d: D) -> Result<T, D::Error> {
        let s = String::deserialize(d)?;
        serde_json::from_str(&s).map_err(D::Error::custom)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::proto::{AdminRequest, AdminResponse, RoleDefinition};

    #[test]
    fn admin_role_definitions_cross_the_socket() {
        let def: RoleDefinition = serde_json::from_value(serde_json::json!({
            "name": "reach", "host_tags": ["*"], "user_mode": "individual", "sudo": false,
            "admin": false, "groups": [], "shell": null, "network_only": true,
        }))
        .unwrap();
        let req = DsRequest::Admin(Box::new(AdminRequest::CreateRole { definition: def }));
        let b = bincode::serde::encode_to_vec(&req, bincode::config::standard()).unwrap();
        let (back, _): (DsRequest, _) = bincode::serde::decode_from_slice(&b, bincode::config::standard()).unwrap();
        match back {
            DsRequest::Admin(a) => match *a {
                AdminRequest::CreateRole { definition } => assert!(definition.network_only),
                _ => panic!("wrong request"),
            },
            _ => panic!("wrong variant"),
        }
        let resp = DsResponse::Admin(Box::new(AdminResponse::Error { message: "x".into() }));
        let b = bincode::serde::encode_to_vec(&resp, bincode::config::standard()).unwrap();
        let (back, _): (DsResponse, _) = bincode::serde::decode_from_slice(&b, bincode::config::standard()).unwrap();
        assert!(matches!(back, DsResponse::Admin(_)));
    }
}
