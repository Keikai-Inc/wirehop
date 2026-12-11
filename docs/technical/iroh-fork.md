# The Vendored `iroh` Stack (`iroh 1.7.0`, `noq-proto 1.7.0`, `iroh-docs 0.101.0`)

WireHop runs lockstep upstream **`iroh 1.7.0`**, **`iroh-base 1.7.0`**, **`iroh-relay 1.7.0`**, **`iroh-dns 1.7.0`**, **`noq 1.7.0`**, **`noq-proto 1.7.0`**, **`iroh-docs 0.101.0`**, **`iroh-gossip 0.101.0`**, **`iroh-blobs 0.103.1`**, and **`iroh-mdns-address-lookup 0.6.1`** — closing all 7 late-2026 `iroh`/`iroh-relay` advisories (`GHSA-6c8f-xpqm-ff3v`, `GHSA-rqw2-29g8-jwxw`, `GHSA-2gf7-pq49-93p2`, `GHSA-5c6r-mh39-9998`, `GHSA-9mgr-cc4j-g7qv`, `GHSA-9cgq-f6jg-g7w6`, `GHSA-9v2v-w4v3-3qqq`) with **0 cargo-audit / cargo-deny vulnerabilities**.

Only three crates carry minimal, surgical patches via `[patch.crates-io]` in the root `Cargo.toml`:
- `vendor/iroh` (`1.7.0`)
- `vendor/noq-proto` (`1.7.0`)
- `vendor/iroh-docs` (`0.101.0`)

`iroh-base 1.7.0` and `iroh-relay 1.7.0` are **100% stock from crates.io** (unpatched).

---

## Patches Dropped During the `0.97.0 -> 1.7.0` Upgrade (Merged Upstream)

| Former Patch | Status in `1.7.0` / `0.101.0` |
|---|---|
| `iroh` `Builder::crypto_provider` | **Merged upstream** in `iroh 1.7.0` |
| `iroh` `close_all_active_relays` `join_next` drain (`closedrain`) | **Merged upstream** in `iroh 1.7.0` |
| `noq-proto` `510d910` sparse-gap leak | **Structurally fixed upstream** via `PacketMap<T>` in `noq-proto 1.7.0` |
| `iroh-docs` `src/actor.rs` `JoinSet::join_next` drain | **Merged upstream** in `iroh-docs 0.101.0` |
| `iroh-docs` `MAX_TIMESTAMP_FUTURE_SHIFT` µs unit fix | **Merged upstream** in `iroh-docs 0.101.0` |

---

## Remaining Surgical Patches

### 1. `vendor/iroh` (`1.7.0`)

| File | Patch | Why |
|---|---|---|
| `src/socket/transports/relay/actor.rs` | `hop-relay-fix`: ping instead of tearing down on `LocalIpInvalid`; 2 s reconnect delay after established drop; 5 s `REBIND_COOLDOWN` | Prevents macOS `AF_ROUTE` burst relay-eviction cascades (906–1620 evictions/hr on idle laptops) |
| `src/address_lookup.rs`, `src/socket.rs` | `ConcurrentAddressLookup::apply_filter` called in `Socket::store_direct_addresses` | Prevents WireHop from advertising its own `100.64.0.0/10` TUN overlay addresses as NAT-traversal candidates |
| `src/endpoint.rs`, `src/socket.rs`, `src/socket/remote_map/remote_state.rs` | `Endpoint::reset_node(EndpointId)` | Drops stale remote path state immediately on explicit recovery |
| `src/endpoint.rs` | `Builder::ca_crypto_provider(Arc<CryptoProvider>)` | Decouples P2P QUIC TLS (`pq_only_crypto_provider()` enforcing `X25519MLKEM768`-only under `pq_kex=pq_required`) from HTTPS/pkarr/relay CA TLS (`pq_crypto_provider()`) so external discovery stays reachable |
| `src/endpoint/connection.rs` | `Connection::negotiated_key_exchange_group(&self) -> Option<rustls::NamedGroup>` | Exposes the live TLS 1.3 KEX group (`X25519MLKEM768`) to `hop status`, `hop peers`, `hop doctor`, and audit records |

### 2. `vendor/noq-proto` (`1.7.0`)

| File | Patch | Why |
|---|---|---|
| `src/connection/spaces.rs`, `src/connection/mod.rs` | `LargestAckedPns(TinyVec<[(PathId, u64); 2]>)` | Eliminates per-packet heap allocation on multipath ACK tracking |
| `src/connection/mod.rs` | Initial-packet GSO batch alignment (`d092f9a`) | Prevents `X25519MLKEM768` two-datagram Initial packets from overrunning a short-segment GSO batch |
| `src/connection/mod.rs` | `lose_path_packets` on `abandon_path` (`96346a9`) | Immediately resends in-flight data when a path is abandoned |
| `src/connection/mod.rs` | Overdue PTO re-armed from `now` (`95b4c8f`) | Prevents `handle_timeout` spin loop after laptop sleep/resume |

### 3. `vendor/iroh-docs` (`0.101.0`)

| File | Patch | Why |
|---|---|---|
| `src/sync.rs` | 3 atomic counters (`REJECTED_TOO_FAR_IN_FUTURE`, `REJECTED_MAX_LEAD_MICROS`, `REJECTED_LAST_AT_MICROS`) | Feeds `hop status` and `hop doctor` clock-skew diagnostics when a peer's clock runs > 10 minutes ahead |

---

## Relay Protocol v3 & Advisory Verification

`crates/hop-core/src/net/relay.rs` spawns stock `iroh-relay 1.7.0` with:
- `MemberAccessControl` implementing `iroh_relay::server::AccessControl` (admits warren members only),
- `min_protocol_version = ProtocolVersion::V3` by default (staged override via `HOP_RELAY_MIN_PROTOCOL_VERSION`),
- `relay_urls = Some(build_relay_urls(...))` enabling `serverside_url_bound` challenge verification (`GHSA-6c8f-xpqm-ff3v`).

Automated regression coverage lives in `crates/hop-core/tests/security_adversarial.rs` (`adversarial_4_relay_v1_v2_rejected_and_ws_dos_survived_without_dropping_innocent_peer`).

See [pq-and-iroh-1.6-rollout.md](pq-and-iroh-1.6-rollout.md) for the staged zero-downtime upgrade runbook.
