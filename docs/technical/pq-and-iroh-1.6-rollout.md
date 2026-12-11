# Zero-Downtime Rollout Runbook: Post-Quantum Auth/KEX & `iroh >= 1.6.0` (1.7.0)

This runbook specifies the exact zero-downtime upgrade sequence for migrating an existing WireHop fleet from `iroh 0.97.0` + classical Ed25519 auth to `iroh 1.7.0` (Relay Protocol v3, closing all 7 late-2026 advisories) and fail-closed post-quantum security (`X25519MLKEM768` KEX + `ML-DSA-65` FIPS 204 mutual auth + optional 256-bit Warren PSK).

---

## Security Advisories Closed

| Advisory | Severity | Summary | Fix in WireHop |
|---|---|---|---|
| `GHSA-6c8f-xpqm-ff3v` | HIGH | Relay challenge signature not bound to relay URL (cross-relay impersonation) | `iroh-relay 1.7.0` + `serverside_url_bound` + `ProtocolVersion::V3` enforced by default (`HOP_RELAY_MIN_PROTOCOL_VERSION=v3`) |
| `GHSA-rqw2-29g8-jwxw` | HIGH | WebSocket ping flood OOM DoS on relays & endpoints | `iroh 1.7.0` / `iroh-relay 1.7.0` bounded pong queue & ping throttling |
| `GHSA-2gf7-pq49-93p2` | HIGH | Non-reading client connections stuck indefinitely / shutdown hang | `iroh-relay 1.7.0` bounded write/drain shutdown |
| `GHSA-5c6r-mh39-9998` | MODERATE | Empty datagram targeted disconnect | `iroh-relay 1.7.0` ignores/rejects empty frames per-peer without dropping innocent peers |
| `GHSA-9mgr-cc4j-g7qv` | MODERATE | Oversized datagram targeted disconnect | `iroh-relay 1.7.0` strict frame size validation |
| `GHSA-9cgq-f6jg-g7w6` | MODERATE | Ignored WebSocket `close` stalls | `iroh-relay 1.7.0` immediate close-frame handling |
| `GHSA-9v2v-w4v3-3qqq` | LOW | HTTP proxy credentials (`Proxy-Authorization`) in debug logs | `iroh 1.7.0` / `iroh-relay 1.7.0` + `hop_core::pq::scrub_secrets` redaction across logs & audit |

---

## Policy Flags & Environment Overrides

| Setting | Config Key (`hop config set`) | Env Override | Default (New Hosts) | Migration Value |
|---|---|---|---|---|
| PQ peer auth | `pq_auth` | `HOP_PQ_AUTH` | `pq_required` | `hybrid_migrate` |
| PQ key exchange | `pq_kex` | `HOP_PQ_KEX` | `pq_required` | `pq_prefer` |
| Relay min protocol | — | `HOP_RELAY_MIN_PROTOCOL_VERSION` | `v3` | `v2` (temporary) |
| Netdoc author validation | — | `HOP_NETDOC_VALIDATION` | `enforce` (founder-anchored / new) | `observe` (legacy no-anchor only) |
| Warren symmetric PSK | `warren_psk.key` (`0600`) | `HOP_WARREN_PSK` (64 hex chars) | Optional (enforced when present) | Deploy before Step 4 |

---

## Zero-Downtime Upgrade Sequence

### Phase 0 — Pre-Flight Snapshot

1. Confirm all reachable members and current versions:
   ```bash
   hop fleet list --json
   hop doctor --json
   ```
2. Back up host configuration directories (`/Library/Application Support/hop` on macOS, `/etc/hop` on Linux, `~/.config/hop` for clients).
3. Verify relay URLs configured in `HOP_RELAY_PUBLIC_URLS` match the exact external `https://...` URLs clients dial (required by Relay Protocol v3 `serverside_url_bound`).

---

### Phase 1 — Upgrade Clients & Hosts in `hybrid_migrate` + `pq_prefer`

Upgrade all workstations, CLI clients, and warren host daemons while permitting mixed-version peers during the rolling window.

1. On each host **before restarting** into the new binary (or via service environment):
   ```bash
   hop config set pq_auth hybrid_migrate
   hop config set pq_kex pq_prefer
   ```
2. Upgrade the `hop` binary (`hop upgrade` or package install) and restart `hop host`.
   - On first start, each node automatically generates `identity_pq.json` (`0600`, FIPS 204 `ML-DSA-65`) alongside `identity.json`.
   - Upgraded pairs immediately negotiate `X25519MLKEM768` + `ML-DSA-65` and auto-pin peer `ml_dsa_pub` in `peers.json`, `known_hosts.json`, and the replicated netdoc.
   - Legacy `0.9.x` peers continue connecting classically without downtime while warnings are logged.
3. Optional: distribute a shared 256-bit symmetric Warren PSK (`warren_psk.key`, mode `0600`, 64 hex chars) to every warren host and authorized client if defense-in-depth symmetric authentication is desired alongside `ML-DSA-65`.

---

### Phase 2 — Upgrade Kiruna & BYO Relays to `iroh >= 1.6.0` (1.7.0) with Staged v3

1. Deploy `iroh-relay 1.7.0` / upgraded `hop host --relay` with **staged compatibility** first:
   ```bash
   export HOP_RELAY_PUBLIC_URLS="https://relay.keik.ai"
   export HOP_RELAY_MIN_PROTOCOL_VERSION="v2"
   ```
   - Upgraded `iroh 1.7.0` clients automatically negotiate **Protocol v3** (`iroh-relay-v3`, URL-bound challenge signatures).
   - Remaining un-upgraded clients continue operating on v2 during the transition window.
   - All DoS fixes (`GHSA-rqw2-29g8-jwxw`, `GHSA-2gf7-pq49-93p2`, `GHSA-5c6r-mh39-9998`, `GHSA-9mgr-cc4j-g7qv`, `GHSA-9cgq-f6jg-g7w6`) and credential masking (`GHSA-9v2v-w4v3-3qqq`) are active immediately.

---

### Phase 3 — Verify 100% Fleet Convergence on `X25519MLKEM768` + `ML-DSA-65`

Before locking down, verify every active host and peer has negotiated post-quantum KEX and post-quantum mutual authentication:

```bash
# On each host / workstation:
hop status --json
hop peers list --json
hop doctor --json

# Fleet-wide audit check for any remaining classical peers:
hop fleet grep all "hybrid_migrate" --source audit --since 24h
hop fleet grep all "kex=X25519," --source audit --since 24h
```

Confirm:
- `hop status` reports `kex=X25519MLKEM768` and `pq_auth=ML-DSA-65` (or `ML-DSA-65 + PSK`).
- `hop peers list` shows `pq` fingerprint (`ml_dsa_pub`) pinned for every active peer.
- Relay metrics/logs show 100% of active clients negotiating `iroh-relay-v3`.

---

### Phase 4 — Lock Down Relays to v3-Only & Fleet to Fail-Closed `pq_required`

1. **Lock down relays to Relay Protocol v3 only** (closes `GHSA-6c8f-xpqm-ff3v` completely):
   ```bash
   unset HOP_RELAY_MIN_PROTOCOL_VERSION   # defaults to v3
   # or explicitly:
   export HOP_RELAY_MIN_PROTOCOL_VERSION="v3"
   ```
   Restart relays. Any client attempting `iroh-relay-v1` or `iroh-relay-v2` is now rejected at WebSocket upgrade.

2. **Flip all hosts and clients to fail-closed `pq_required`:**
   ```bash
   hop config set pq_auth pq_required
   hop config set pq_kex pq_required
   ```
   Restart `hop host` and `hop agent stop` (clients auto-respawn the agent with `pq_required`).

3. **Confirm netdoc validation is enforcing:**
   Ensure `HOP_NETDOC_VALIDATION` is unset (defaults to `enforce` on all founder-anchored and newly created warrens) or explicitly `HOP_NETDOC_VALIDATION=enforce`.

4. **Final verification:**
   ```bash
   hop doctor --json
   hop status
   ```
   Expected posture:
   - `pq_kex = pq_required` (`X25519MLKEM768` only; classical `X25519` rejected)
   - `pq_auth = pq_required` (`ML-DSA-65` + optional Warren PSK bound to QUIC TLS 1.3 exporter secret; classical Ed25519-only rejected)
   - Relay `min_protocol_version = V3` (`iroh-relay-v3` URL-bound only)
   - Netdoc `validation_mode = Enforce` (with `pqsig/` companion `ML-DSA-65` signatures)

---

## Emergency Rollback (Single Node or Fleet)

If an un-upgraded critical peer must be reached temporarily during an incident:
1. Temporarily set `HOP_PQ_AUTH=hybrid_migrate` and `HOP_PQ_KEX=pq_prefer` (and on BYO relay `HOP_RELAY_MIN_PROTOCOL_VERSION=v2`) on the affected host.
2. Upgrade the lagging peer using `hop upgrade` or `hop fleet onboard <host> --profile <file> --allow-classical-migrate`.
3. Immediately restore `pq_required` and `v3`, then re-run `hop doctor`.

---

## Reproducible New Machine Onboarding

Provision new macOS/Linux machines strictly over PQ-authenticated `hop exec` and `hop cp` in one command:

```bash
hop fleet onboard my-new-mac --profile ./profiles/dev-workstation.toml
# Preview without mutating:
hop fleet onboard my-new-mac --profile ./profiles/dev-workstation.toml --dry-run --json
```
