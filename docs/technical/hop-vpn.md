# `hop-vpn` and `hop-privhelper`

The VPN data plane and its privileged helper, as library crates. hop runs on
both (its warren document fills the roster); Slade runs `hop-vpn` on its own
iroh endpoint with its workspace view as the roster. Neither crate knows about
sessions, PTYs, exec, transfer, tunnels, warren documents, invites or roles.

## `hop-vpn`

| Module | What |
|---|---|
| `lib.rs` | `VPN_ALPN` (`hop/vpn/1`), `VPN_KEEPALIVE`, `VPN_MTU`, packet parsing, CIDR and 4via6 helpers |
| `Roster` | the tables the data plane reads per packet (below) |
| `DataPlane` | ingress (`VpnInbound`, a `ProtocolHandler`), egress loop, keepalive, dead-path recovery, `probe`, MagicDNS server loop |
| `VpnHooks` | what the caller decides: reach, miss resolution, gateway routes, health, names |
| `device` | `PacketDevice` (TUN or test channel), `create_tun` (privileged), `tun_from_fd` (helper fd), `udp_from_fd`, warren route enforcer |
| `dns`, `siit`, `magicdns` | MagicDNS wire format and loop, 4via6 translation |
| `stats` | `NET_STATS` counters (`hop debug net-stats`) |

### Roster

| Table | Read by | Meaning |
|---|---|---|
| `peers`: endpoint id → address | ingress, per datagram | the only source a datagram from that endpoint may carry |
| `routes`: address → `Route { endpoint, relay }` | egress, per packet | where a packet for that address goes |
| `members`: address → member id | egress reach check | the ids handed to `VpnHooks::reach_allowed` |
| `local` | ingress | this node's address, the only accepted destination (plus gateway routes) |

- Subnet routes: `VpnHooks::accepted_routes` is re-read every 15 s and at
  once on `DataPlane::refresh_routes()`; the gateway side is
  `DataPlane::gateway_routes()` (ingress delivers a datagram for a LAN address
  only when an entry covers it and admits the sender's address).
- Setters replace a table atomically. **Last-known-good:** an empty table
  never replaces a non-empty one (returns `false`); an empty rebuild is almost
  always a sync gap (552d110, 94abcb6). Shrinking to zero is explicit:
  `remove_member`, `retain_peers`, `clear`.
- `request_refresh` / `refreshed`: the data plane asks for a rebuild when it
  sees traffic it cannot place (unknown endpoint, a source that does not
  match, an unrouted member). Requests coalesce; the caller's loop should
  also rate-limit (hop: one rebuild per second).

### Mounting on an endpoint

```rust
let dp = hop_vpn::DataPlane::new(endpoint.clone());          // or with_alpn(..)
let router = Router::builder(endpoint).accept(hop_vpn::VPN_ALPN, dp.inbound()).spawn();
dp.roster().set_local(Some(addr));
dp.roster().replace(table);
dp.start(Arc::new(tun), Arc::new(MyHooks));                   // attach + egress loop
```

Bind the endpoint with `hop_net::bind`, or install
`hop_net::overlay_addr_filter()` yourself: the endpoint must never advertise
its own `100.64/10` address as a path (1284b6a). The egress loop warns once if
it does.

### Behaviour kept from hop (each pinned by a test in `dataplane/tests.rs`)

| Behaviour | Origin |
|---|---|
| Ingress: roster endpoint, source = its address, destination = us or a permitted gateway route | 1a044d2 |
| Per-datagram lookup, refresh on a miss | 809d6a8 |
| Accept seeds `last_rx`; `last_datagram` only on data | 68df8ff, 6c7efb5 |
| Newest inbound connection per peer wins; the lower id drops its own dial | 3eac3de |
| Liveness only from received datagrams; 5 s keepalive; no teardown on a transient send error | 36ffef1, ccbea25 |
| Stale path closed before redial; per-peer `reset_node` cooldown | 9185f7a, 68df8ff |
| `send_datagram_wait` with a 100 ms cap | 4081600 |
| `STALE_AFTER` = `DIAL_GRACE` = 12 s, keepalive 5 s, dial 8 s (`timing`) | 68df8ff |
| Reach fails open while an address is unplaced; delivery still needs a route | 36ffef1 |
| A removed member is dropped from the next datagram | 1a28fbe |

### Self-repair

`DataPlane::probe(route, timeout)` dials a peer's VPN ALPN. A failed probe
alone means nothing; pair it with a witness that the peer is up by another
path. hop's witness is the peer's host endpoint (`NetDoc::vpn_probe_round`,
`VpnLadder`); a node that shares one endpoint for VPN and documents can use
"this peer completed a docs or gossip exchange recently".

## `hop-privhelper`

A root process that does three things for one uid, over a unix socket:

| Request | Accepted when | Returns |
|---|---|---|
| `CreateTun { addr, prefix }` | `addr` and the whole block `addr/prefix` inside the allowed range (default `100.64.0.0/10`); at most 16 per client | TUN fd; the block is routed to it (macOS `route add`, Linux from the netmask) |
| `BindDns { addr }` | port 53, `addr` is one of this client's TUN addresses or loopback | UDP socket fd |
| `AddRoute { tun, net, prefix }` / `DelRoute` | `tun` is this client's TUN; the range is RFC 1918 (10/8, 172.16/12, 192.168/16) with host bits clear and covers none of this host's own addresses; at most 64 per client | `Ok`; `ip route replace <range> dev <tun>` (macOS `route add -interface`) |
| `Forward { tun, routes }` | `tun` is this client's TUN; RFC 1918 ranges only, at most 64; Linux | `Ok`; replaces this TUN's forwarding (empty stops it) |

- The binary: `hop-privhelper --socket <path> --uid <uid> [--range <cidr>]`.
  The socket is chowned to the uid, mode 0600; the peer uid is checked on
  every connection (`SO_PEERCRED` / `getpeereid`).
- Devices live as long as the client's connection; routes and forwarding set
  for them are undone when it closes.
- **Forwarding** (a gateway for a LAN, `routes.rs`): IPv4 forwarding is turned
  on (and back off when the last forwarding TUN goes, if the helper turned it
  on; a read-only `/proc/sys` with forwarding already on is fine), then an
  nftables table pair `hop_ph_<tun>`: `inet` forward accepts only packets from
  the TUN's block to the named ranges and the established/related replies,
  drops every other packet in or out of that TUN (a LAN host cannot open a
  connection to a member), clamps TCP MSS to the route MTU, and an `ip`
  postrouting chain masquerades the TUN block's sources to those ranges (NAT
  in an `inet` table silently does nothing on older kernels, as hop's gateway
  learned). Needs `nft` (nftables). Tools are run from `/usr/sbin`, `/sbin`,
  `/usr/bin`, `/bin` only, never from `PATH`.
- Client: `hop_privhelper::Client::connect(path)?.create_tun(addr, 16)?`, then
  `hop_vpn::device::tun_from_fd(fd)`.
- hop's privsep monitor uses the same validation, device creation, DNS bind
  and fd framing (`privsep::monitor_create_tun` etc. call into it); its wire
  protocol with the worker is unchanged.

## Concurrent admin writes (fixed with this extraction)

`vpn-three-node.sh` (in the gate) brings up a founder and two members that
ask for their node-tier invites and redeem them at the same time, as Slade's
first driver did. Before the fix it lost a member in 5 of 12 runs (Slade saw
about one in three), by two routes with one cause, an unlocked
load-modify-save of the daemon's JSON stores:

| Route | Evidence (founder's log, `hop debug net-stats`) |
|---|---|
| Two `fleet-invite`s served in the same millisecond on parallel blocking threads each loaded `pending_invites.json`, added one invite and saved; one invite vanished | `Fleet invite created` twice at .683649/.683659, then `Invalid invite from peer <c>`; c founded a warren of its own |
| Two redemptions each loaded `peers.json` when their connection arrived and saved it with only themselves added; the next admin mutation reconciled the dropped member out (revoked), so its addresses left every roster | `peers.json` holds one member; `Authorized peer <b> via netdoc replica`; after `role create`, `in_drop_unknown_peer` climbs on every node and b reaches nobody |

`config::with_store_lock` (an `flock` on `<config>/.<store>.lock`) now
serialises every read-modify-write of `pending_invites.json` (mint, redeem,
revoke) and `peers.json` (redeem, last-seen, rename, role, remove) across
threads and processes, through `PendingInvitesStore::update` and
`PeersStore::update`. Unit tests race 16–24 writers and fail without the lock.
