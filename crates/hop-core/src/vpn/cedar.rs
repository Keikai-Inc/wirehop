//! Cedar-based reach engine (ACL Phase 1 — see
//! `docs/technical/acl-cedar-plan.md`).
//!
//! hop's `role → tag` reach is compiled to a Cedar policy set evaluated against
//! entities derived from the replicated network document. This is the standard,
//! analyzable policy engine; `role_reaches` (in `acl.rs`) remains the behavioral
//! oracle the parity tests check against.
//!
//! The role is flattened onto the `Peer` principal at build time (its
//! `reach_tags` + `wildcard`), so policies use only direct attributes — no
//! transitive entity-attribute access — and stay simple and fast.

use std::collections::HashMap;

use anyhow::{Context as _, Result};
use cedar_policy::{
    Authorizer, Context, Decision, Entities, EntityUid, PolicySet, Request,
};

use crate::config::Peer;
use crate::proto::RoleDefinition;

/// The generated default policy: encodes `role_reaches` (wildcard reaches all;
/// otherwise the role's tags must intersect the host's tags). Cedar is
/// deny-by-default, so the absence of a matching `permit` denies — matching
/// hop's default-deny posture.
pub const DEFAULT_REACH_POLICY: &str = r#"
permit ( principal, action == Action::"connect", resource )
when { principal.wildcard || principal.reach_tags.containsAny(resource.tags) };
"#;

/// Validate that `authored` parses as a Cedar policy set, combined with the default
/// reach policy exactly as `AclEngine::build` does. Used by `hop acl policy set` to
/// reject a malformed policy before it's saved/published.
pub fn validate_policy(authored: &str) -> Result<()> {
    let mut text = DEFAULT_REACH_POLICY.to_string();
    text.push('\n');
    text.push_str(authored);
    let _: PolicySet = text
        .parse()
        .map_err(|e| anyhow::anyhow!("parsing Cedar policy: {e}"))?;
    Ok(())
}

/// A compiled reach decision engine over a snapshot of warren membership.
pub struct AclEngine {
    policies: PolicySet,
    entities: Entities,
    authorizer: Authorizer,
    /// node_ids that have a `Peer` principal in `entities`. A reach query for a
    /// src not in this set cannot be evaluated (no principal → default-deny), so
    /// callers can distinguish "known principal, genuinely denied" from "principal
    /// absent because this node doesn't hold the roster" (a leaf member).
    peer_ids: std::collections::HashSet<String>,
    /// Each peer's flattened role reach-tags (`*` = wildcard), for tag-level reach
    /// queries that have no `Host` resource — e.g. gating a Tier 1 subnet route by
    /// the route's tags (`reaches_tags`).
    reach_by_node: HashMap<String, Vec<String>>,
}

impl AclEngine {
    /// Build the engine from a membership snapshot:
    /// - `peers`: authorized peers (carry `role_name`),
    /// - `roles`: role definitions (`host_tags`, `admin`),
    /// - `host_tags`: `node_id → tags` for every reachable host,
    /// - `authored`: optional additional Cedar policy text (Phase 3).
    pub fn build(
        peers: &[Peer],
        roles: &[RoleDefinition],
        host_tags: &HashMap<String, Vec<String>>,
        posture: &HashMap<String, std::collections::BTreeMap<String, String>>,
        authored: Option<&str>,
    ) -> Result<Self> {
        let role_by_name: HashMap<&str, &RoleDefinition> =
            roles.iter().map(|r| (r.name.as_str(), r)).collect();
        tracing::debug!(
            "reach engine: built from {} role(s): {:?}",
            roles.len(),
            roles.iter().map(|r| r.name.as_str()).collect::<Vec<_>>()
        );

        let mut ents: Vec<serde_json::Value> = Vec::with_capacity(peers.len() + host_tags.len() + 2);
        let mut reach_by_node: HashMap<String, Vec<String>> = HashMap::new();

        // Autogroups (Phase 7): membership groups authored policies can target
        // (`principal in Autogroup::"members"` / `"admin"`).
        ents.push(serde_json::json!({ "uid": { "type": "Autogroup", "id": "members" }, "attrs": {}, "parents": [] }));
        ents.push(serde_json::json!({ "uid": { "type": "Autogroup", "id": "admin" }, "attrs": {}, "parents": [] }));

        // Principals: each peer with its role flattened onto it, and made a
        // member of the relevant autogroups.
        for p in peers {
            let (reach_tags, wildcard, admin): (Vec<String>, bool, bool) = match &p.role_name {
                // Role assigned AND defined → use it (tag-scoped or wildcard).
                Some(name) if role_by_name.contains_key(name.as_str()) => {
                    let r = role_by_name[name.as_str()];
                    (r.host_tags.clone(), r.host_tags.iter().any(|t| t == "*"), r.admin)
                }
                // Role assigned but NOT defined/synced (e.g. role-sync lag, or a
                // warren seeded before the role existed) → reach the warren mesh by
                // default (wildcard, NOT admin/sudo). An admitted member must never
                // be silently isolated by a missing role definition — restriction
                // is opt-in via defined, tag-scoped roles (the arm above). This is
                // "members reach the warren by default"; the deny-by-default footgun
                // was the root of much debugging pain.
                Some(name) => {
                    tracing::debug!(
                        "reach engine: peer {} role {name:?} not in role set → warren-mesh default",
                        p.node_id
                    );
                    (vec!["*".to_string()], true, false)
                }
                // No role assigned at all → no reach.
                None => (Vec::new(), false, false),
            };
            reach_by_node.insert(p.node_id.clone(), reach_tags.clone());
            let mut parents = vec![serde_json::json!({ "type": "Autogroup", "id": "members" })];
            if admin {
                parents.push(serde_json::json!({ "type": "Autogroup", "id": "admin" }));
            }
            // Base attrs + any device-posture attributes (Phase 6: os, version, …)
            // so authored policies can gate on `principal.os == "linux"` etc.
            let mut attrs = serde_json::Map::new();
            attrs.insert("reach_tags".into(), serde_json::json!(reach_tags));
            attrs.insert("wildcard".into(), serde_json::json!(wildcard));
            attrs.insert("admin".into(), serde_json::json!(admin));
            if let Some(post) = posture.get(&p.node_id) {
                for (k, v) in post {
                    attrs.insert(k.clone(), serde_json::json!(v));
                }
            }
            ents.push(serde_json::json!({
                "uid": { "type": "Peer", "id": p.node_id },
                "attrs": attrs,
                "parents": parents
            }));
        }

        // Resources: each host with its tags.
        for (node, tags) in host_tags {
            ents.push(serde_json::json!({
                "uid": { "type": "Host", "id": node },
                "attrs": { "tags": tags },
                "parents": []
            }));
        }

        let entities = Entities::from_json_value(serde_json::Value::Array(ents), None)
            .context("building Cedar entities")?;

        let mut text = DEFAULT_REACH_POLICY.to_string();
        if let Some(extra) = authored {
            text.push('\n');
            text.push_str(extra);
        }
        let policies: PolicySet = text
            .parse()
            .map_err(|e| anyhow::anyhow!("parsing Cedar policies: {e}"))?;

        let peer_ids = peers.iter().map(|p| p.node_id.clone()).collect();
        Ok(Self { policies, entities, authorizer: Authorizer::new(), peer_ids, reach_by_node })
    }

    /// Whether `node_id`'s role reaches a resource tagged `tags` (the same
    /// reach_tags/wildcard semantics as the default policy, but for a tag set with
    /// no `Host` entity — e.g. a Tier 1 subnet route gated by its tags). A node
    /// not in the roster, or with no role, reaches nothing.
    pub fn reaches_tags(&self, node_id: &str, tags: &[String]) -> bool {
        self.reach_by_node
            .get(node_id)
            .is_some_and(|reach| super::acl::role_reaches(reach, tags))
    }

    /// Whether `node_id` has a `Peer` principal in this engine (i.e. it appears in
    /// the membership roster this engine was built from). `false` means a reach
    /// query with this node as src is unevaluable here — typically because this is
    /// a leaf member that doesn't hold the full peer roster.
    pub fn knows_peer(&self, node_id: &str) -> bool {
        self.peer_ids.contains(node_id)
    }

    /// May `src_node` (a Peer) reach `dst_node` (a Host) on `port`? The generated
    /// default policy ignores port (tag-level reach); authored/imported policies
    /// can scope on `context.port`.
    pub fn is_reach_allowed(&self, src_node: &str, dst_node: &str, port: Option<u16>) -> bool {
        match self.request(src_node, dst_node, port) {
            Some(req) => {
                self.authorizer
                    .is_authorized(&req, &self.policies, &self.entities)
                    .decision()
                    == Decision::Allow
            }
            None => false,
        }
    }

    /// Human-readable reach explanation (Phase 2 — `hop acl explain`): the
    /// decision plus the policy ids that determined it.
    pub fn explain(&self, src_node: &str, dst_node: &str, port: Option<u16>) -> String {
        let portstr = port.map(|p| format!(":{p}")).unwrap_or_default();
        let Some(req) = self.request(src_node, dst_node, port) else {
            return format!("DENY  {src_node} -> {dst_node}{portstr}  (unresolvable principal/resource)");
        };
        let resp = self.authorizer.is_authorized(&req, &self.policies, &self.entities);
        let reasons: Vec<String> = resp
            .diagnostics()
            .reason()
            .map(|id| id.to_string())
            .collect();
        match resp.decision() {
            Decision::Allow => format!(
                "ALLOW {src_node} -> {dst_node}{portstr}  (permitted by: {})",
                if reasons.is_empty() { "default reach".into() } else { reasons.join(", ") }
            ),
            Decision::Deny => format!(
                "DENY  {src_node} -> {dst_node}{portstr}  (no matching permit — default-deny)"
            ),
        }
    }

    fn request(&self, src_node: &str, dst_node: &str, port: Option<u16>) -> Option<Request> {
        let principal = format!(r#"Peer::"{src_node}""#).parse::<EntityUid>().ok()?;
        let action = r#"Action::"connect""#.parse::<EntityUid>().ok()?;
        let resource = format!(r#"Host::"{dst_node}""#).parse::<EntityUid>().ok()?;
        let context = match port {
            Some(p) => Context::from_json_value(serde_json::json!({ "port": p as i64 }), None).ok()?,
            None => Context::empty(),
        };
        Request::new(principal, action, resource, context, None).ok()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::PeerRole;
    use crate::sandbox::SandboxPolicy;

    fn role(name: &str, tags: &[&str]) -> RoleDefinition {
        RoleDefinition {
            name: name.into(),
            host_tags: tags.iter().map(|s| s.to_string()).collect(),
            user_mode: Default::default(),
            sudo: false,
            admin: name == "admin",
            network_only: false,
            groups: vec![],
            shell: None,
            sandbox: SandboxPolicy::default(),
            capabilities: Default::default(),
            exec_tags: vec![],
            search_tags: vec![],
        }
    }

    fn peer(node: &str, role_name: &str) -> Peer {
        Peer {
            node_id: node.into(),
            name: node.into(),
            authorized_at: "2026-01-01T00:00:00Z".into(),
            last_seen: None,
            username: None,
            role: PeerRole::Peer,
            role_name: Some(role_name.into()),
            netdoc_author: None,
            self_doc: None,
            vip: None,
            vpn_endpoint: None,
            site_id: None,
            sandbox: SandboxPolicy::default(),
            ml_dsa_pub: None,
        }
    }

    fn engine() -> AclEngine {
        let roles = vec![
            role("admin", &["*"]),
            role("developer", &["developer", "staging"]),
            role("member", &[]),
        ];
        let peers = vec![
            peer("nodeAdmin", "admin"),
            peer("nodeDev", "developer"),
            peer("nodeMember", "member"),
        ];
        let mut tags = HashMap::new();
        tags.insert("hostProd".to_string(), vec!["production".to_string()]);
        tags.insert("hostStaging".to_string(), vec!["staging".to_string(), "web".to_string()]);
        tags.insert("hostUntagged".to_string(), vec![]);
        AclEngine::build(&peers, &roles, &tags, &HashMap::new(), None).unwrap()
    }

    #[test]
    fn cedar_matches_role_reaches() {
        let e = engine();
        // admin (wildcard) reaches everything, including untagged.
        assert!(e.is_reach_allowed("nodeAdmin", "hostProd", None));
        assert!(e.is_reach_allowed("nodeAdmin", "hostUntagged", None));
        // developer reaches staging, not production.
        assert!(e.is_reach_allowed("nodeDev", "hostStaging", None));
        assert!(!e.is_reach_allowed("nodeDev", "hostProd", None));
        // developer does NOT reach an untagged host.
        assert!(!e.is_reach_allowed("nodeDev", "hostUntagged", None));
        // member (no tags) reaches nothing.
        assert!(!e.is_reach_allowed("nodeMember", "hostProd", None));
        assert!(!e.is_reach_allowed("nodeMember", "hostStaging", None));
        // Unknown principal → deny: attribute access on a missing entity errors,
        // so no `permit` matches (default-deny). (Unknown *resources* are denied
        // upstream at IP→node resolution before the engine is consulted; a
        // wildcard principal reaching any resource matches role_reaches(["*"], _).)
        assert!(!e.is_reach_allowed("ghost", "hostStaging", None));
    }

    #[test]
    fn authored_policy_with_autogroup_and_port() {
        // An authored Cedar policy: members may reach the lobby host on 80 only.
        let roles = vec![role("member", &[])];
        let peers = vec![peer("m1", "member")];
        let mut tags = HashMap::new();
        tags.insert("lobby".to_string(), vec!["lobby".to_string()]);
        let authored = r#"
            permit ( principal in Autogroup::"members", action == Action::"connect", resource )
            when { resource.tags.contains("lobby") && context.port == 80 };
        "#;
        let e = AclEngine::build(&peers, &roles, &tags, &HashMap::new(), Some(authored)).unwrap();
        // member normally reaches nothing, but the authored policy grants port 80.
        assert!(e.is_reach_allowed("m1", "lobby", Some(80)));
        // ...and only port 80.
        assert!(!e.is_reach_allowed("m1", "lobby", Some(443)));
    }

    #[test]
    fn authored_policy_gating_on_device_posture() {
        // Phase 6: a posture-gated authored policy. Use a non-wildcard admin role
        // (no reach by default) so reach to prod comes ONLY from the posture
        // policy — admins may reach production only from Linux devices.
        let roles = vec![RoleDefinition {
            name: "admin".into(),
            host_tags: vec![], // no default reach; the authored policy grants it
            user_mode: Default::default(),
            sudo: false,
            admin: true,
            network_only: false,
            groups: vec![],
            shell: None,
            sandbox: SandboxPolicy::default(),
            capabilities: Default::default(),
            exec_tags: vec![],
            search_tags: vec![],
        }];
        let peers = vec![peer("linuxAdmin", "admin"), peer("macAdmin", "admin")];
        let mut tags = HashMap::new();
        tags.insert("prod".to_string(), vec!["production".to_string()]);
        let mut posture = HashMap::new();
        posture.insert(
            "linuxAdmin".to_string(),
            std::collections::BTreeMap::from([("os".to_string(), "linux".to_string())]),
        );
        posture.insert(
            "macAdmin".to_string(),
            std::collections::BTreeMap::from([("os".to_string(), "macos".to_string())]),
        );
        let authored = r#"
            permit ( principal in Autogroup::"admin", action == Action::"connect", resource )
            when { resource.tags.contains("production") && principal.os == "linux" };
        "#;
        let e = AclEngine::build(&peers, &roles, &tags, &posture, Some(authored)).unwrap();
        assert!(e.is_reach_allowed("linuxAdmin", "prod", None), "linux admin permitted by posture policy");
        assert!(!e.is_reach_allowed("macAdmin", "prod", None), "mac admin denied by posture policy");
    }

    #[test]
    fn posture_disk_encryption_gate() {
        // The device-posture acceptance: a posture-gated policy ALLOWS an encrypted
        // node and DENIES an unencrypted one. Uses a no-reach role so reach to prod
        // comes ONLY from the disk_encrypted gate (matches the collector's
        // "true"/"false" values).
        let roles = vec![RoleDefinition {
            name: "locked".into(),
            host_tags: vec![], // no default reach; the gate is the only path
            user_mode: Default::default(),
            sudo: false,
            admin: false,
            network_only: false,
            groups: vec![],
            shell: None,
            sandbox: SandboxPolicy::default(),
            capabilities: Default::default(),
            exec_tags: vec![],
            search_tags: vec![],
        }];
        let peers = vec![peer("encrypted", "locked"), peer("plaintext", "locked")];
        let mut tags = HashMap::new();
        tags.insert("prodhost".to_string(), vec!["production".to_string()]);
        let mut posture = HashMap::new();
        posture.insert(
            "encrypted".to_string(),
            std::collections::BTreeMap::from([("disk_encrypted".to_string(), "true".to_string())]),
        );
        posture.insert(
            "plaintext".to_string(),
            std::collections::BTreeMap::from([("disk_encrypted".to_string(), "false".to_string())]),
        );
        let authored = r#"
            permit ( principal, action == Action::"connect", resource )
            when { resource.tags.contains("production") && principal.disk_encrypted == "true" };
        "#;
        let e = AclEngine::build(&peers, &roles, &tags, &posture, Some(authored)).unwrap();
        assert!(e.is_reach_allowed("encrypted", "prodhost", None), "encrypted node permitted");
        assert!(!e.is_reach_allowed("plaintext", "prodhost", None), "unencrypted node denied");
    }

    #[test]
    fn validate_policy_accepts_good_rejects_bad() {
        assert!(validate_policy(
            r#"permit ( principal, action == Action::"connect", resource ) when { principal.disk_encrypted == "true" };"#
        )
        .is_ok());
        assert!(validate_policy("this is not cedar {{{").is_err());
    }
}
