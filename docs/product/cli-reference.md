# CLI Reference

```
hop [--config <PATH>] [-v...] [--json] <command>
hop --version
```

| Global flag | Description |
|---|---|
| `--config <PATH>` | Override config directory |
| `-v`, `--verbose` | Increase log verbosity (repeat for more) |
| `--json` | Machine-readable output (see below). Also enabled by `HOP_JSON=1` |
| `-V`, `--version` | Print the hop version and exit |

## Machine-readable output (`--json`)

`--json` (or `HOP_JSON=1`) switches supporting commands to emit exactly one
JSON document on **stdout**. Progress/diagnostics stay on stderr. Commands
with structured output:

| Command | JSON shape |
|---|---|
| `hop id` | `{"node_id"}` |
| `hop invite` | `{"token","connect_command","tier","expires_in_secs","max_uses","read_only","no_network"}` |
| `hop peers` | `{"authorized_peers":[{node_id,name,role,username,authorized_at,last_seen}],"known_hosts":[...]}` |
| `hop warren status` | `{"namespace","pending_join","vpn_enabled"}` |
| `hop fleet status` | `{"namespace","members","roles","snapshot_age_secs"}` |
| `hop fleet list` | `{"namespace","members":[{node_id,name,role,online,vip,tags,this_node}],"known_hosts":[...]}` |
| `hop cron list` | `{"jobs":[{id,name,enabled,schedule,targets,tags,last_run,next_run}]}` |
| `hop cp` / `hop sync` | `{"files_transferred","files_skipped","files_deleted","dirs_created","bytes_transferred","bytes_saved","elapsed_ms","errors","files_removed","deletes_withheld"}` (one object per source/leg) |
| `hop audit` | one JSON object per line (OTel-aligned export schema) |
| `hop fleet grep` / `hop fleet search` | one aggregated JSON object |
| `hop debug net-stats` | raw counters snapshot |

`hop exec` intentionally has no JSON wrapper: it streams the remote command's
stdout/stderr verbatim and **exits with the remote command's exit code** —
already machine-consumable.

### Structured errors

With `--json`, a failed command prints one error envelope on **stderr** and
exits non-zero:

```json
{"error":{"code":"host_unreachable","message":"Connection timed out after 30s...",
          "chain":["...","..."],"retryable":true,"hint":"host may be offline..."}}
```

| `code` | Meaning | `retryable` |
|---|---|---|
| `host_unreachable` | dial timed out / host offline / relay unreachable | yes |
| `connection_lost` | established connection dropped mid-operation | yes |
| `auth_rejected` | peer refused authorization | no |
| `unknown_target` | not a NodeId, invite token, or known host alias | no |
| `frame_too_large` | one side predates chunked listings (upgrade both ends) | no |
| `permission_denied` | local or remote filesystem permission | no |
| `not_found` | file or resource missing | no |
| `error` | unclassified — read `message`/`chain` | no |

### Exit codes

| Code | Meaning |
|---|---|
| `0` | Success |
| `1` | Any hop error (see the JSON envelope for the class) |
| `2` | CLI usage error (bad flags/arguments) |
| `N` | `hop exec` / interactive sessions: the remote command's own exit code, passed through |

---

## Connection

### `hop host`

Start hosting (listen for incoming connections).

| Flag | Description |
|---|---|
| `--quiet` | Suppress interactive output (for daemon/LaunchAgent use) |
| `--relay` | Also run a **member-only BYO relay** on this host (see below) |
| `--relay-port <PORT>` | HTTP port for `--relay` (default `3340`) |

```bash
hop host
hop host --quiet              # systemd/launchd mode
hop host --relay              # also serve a member-only relay on :3340
hop host --relay --relay-port 8443
```

**BYO relay (`--relay`).** Runs a member-only [iroh](https://iroh.computer) relay
on this host so your warren never depends on the public relay for NAT traversal /
fallback transport. Only warren **members** (the roster + this host) may use it —
the relay rejects any other endpoint at the handshake, so it is not free transport
for strangers who learn the URL ("the open-relay problem"). The relay is blind
regardless: every byte it carries is end-to-end encrypted by iroh, so it only ever
sees ciphertext; gating controls *who may use the transport*, not confidentiality.
Members opt in by pointing `HOP_RELAY_URL` at `http://<this-host>:<port>`. The
admit-set refreshes from the roster every `HOP_RELAY_REFRESH_SECS` (default 15s), so
a freshly-joined member becomes admittable within that window. **Caveat:** a node
that has not joined yet is not a member, so joins must use a fallback/public relay
or a direct path — see [run-your-own-relay.md](run-your-own-relay.md). No TLS on the
relay's HTTP endpoint by default (HTTPS/ACME for an internet-facing relay is a
follow-up); +0.8 MB to the binary.

**Warren VPN (on by default).** A new host brings up the warren VPN by default (a
TUN device with a `100.64.0.0/10` virtual IP, role-gated reach), so a member
reaches peers by name without an extra step. Opt out with `--host --no-vpn` or
`hop config set vpn off`. (It was off by default in v0.6.37–v0.9.15 as the interim
mitigation for the warren write-authorization trust gap; that gap is now closed by
anchor-conditional author-validation **enforce** — a founder-anchored warren
rejects forged `vpn/ip/name` bindings — so the default is safe to restore. See
[security.md](security.md) and the C1 note in
[../technical/security.md](../technical/security.md).) **Backward-compat:** a host
config that predates the `vpn_enabled` field stays off, so upgrading an existing
host never silently enables the VPN. Bringup is best-effort and never blocks core
access: if a TUN can't be created (no privilege / no `/dev/net/tun`) or the CGNAT
range is already in use by another overlay (e.g. Tailscale), the VPN is skipped and
`hop exec`/shell/transfer work exactly as before.

| Control | Effect |
|---|---|
| *(default, new host)* | **VPN on** — core access (shell/exec/transfer) unaffected either way |
| `--host --no-vpn` (installer / node setup) | Opts this machine OUT of the warren VPN |
| host config predating `vpn_enabled` | **VPN off** — no silent change on upgrade |
| `vpn_enabled = true` in host config (`hop config set vpn on`) | VPN on, auto — skips on TUN failure or `100.64.0.0/10` conflict |
| `HOP_VPN=1` (env) | VPN on, **forced** past the conflict guard (overrides config) |
| `HOP_VPN=0` (env) | VPN off (overrides config; also a recovery escape hatch) |
| `HOP_VPN_JOIN_TICKET=<ticket>` (env) | Join an existing warren's namespace (federation) |

### `hop connect <target>`

Connect to a host by NodeId, invite token, or known host alias. **`hop connect`
is also how you join a warren** — there is no separate `hop warren join` (removed;
folded into `connect`).

| Flag | Description |
|---|---|
| `--name <NAME>` | Override the name saved in known_hosts |
| `--read-only` | Request read-only filesystem access |
| `--no-network` | Request blocking outbound network access |
| `--scope <PATH>` | Restrict filesystem to these paths (repeatable) |
| `--allow-command <CMD>` | Only allow these commands (repeatable) |
| `--preset <PRESET>` | Sandbox preset: `monitor`, `audit`, `deploy` |
| `-y, --yes` | Consent to the privileged node setup without prompting (headless) |
| `--on-warren-conflict <ACTION>` | Resolve a conflict with a different, populated warren: `replace` (switch), `abort` (keep) |
| `--warren` | Join the warren from the **stored** ticket (no target/invite) |
| `--view <SESSION>` | Watch an existing session (id or unique prefix from `hop sessions`) without being able to type; `q` leaves |
| `--session <SESSION>` | Attach to one of your own existing sessions (id or unique prefix) instead of starting a new one |

```bash
hop connect <invite-token>          # connect + (if the invite carries a warren) join it
hop connect <invite-token> --yes    # headless: also do the node setup without prompting
hop connect --warren                # put this machine on the warren from a stored ticket
hop connect myhost
hop connect myhost --read-only --scope /var/log
```

**Joining a warren.** If the invite carries a warren (any `node`/`admin`/
`warren-only` invite — not a plain `client` invite), `hop connect <invite>` puts
this machine on the warren and brings up the **node** (a daemon running as root,
for the TUN). Concretely it writes the join ticket, then:

- if a daemon is **already installed**, it **restarts it** (via sudo) so the new
  warren is imported — you're on the warren;
- if there's **no daemon yet**, it offers to set one up with sudo (interactive),
  or pass `--yes` to do it non-interactively;
- a plain `client` invite is reach-only and never joins.

Bringing up a node needs privilege (sudo / a TTY). With neither — a headless run
without `--yes`, or a declined/failed sudo — the join ticket is saved and the
shell still opens, but the machine isn't on the warren yet; finish with
`hop connect --warren --yes` or `install.sh --host`. If you're already on a
*different* warren, the invite's warren is adopted only when the current one is
solo (no other members); a populated warren is never switched without
`--on-warren-conflict replace` (or an interactive choice).

### `hop <target>` (catch-all)

Unknown subcommands are treated as connect targets.

```bash
hop myhost              # equivalent to: hop connect myhost
```

### `hop invite`

Generate a one-time invite token/URL.

| Flag | Description |
|---|---|
| `--user <USER>` | Unix username the invited peer will log in as |
| `--role <ROLE>` | Named role for the invited peer (e.g. `developer`, `ops`). Defaults to the host's configured `default_role` (`member`) |
| `--tier <TIER>` | Capability tier: `client`, `warren-only`, `node`, `admin`. Default: inferred (`node` if this host has a warren, else `client`). Warren tiers require a warren on this host |
| `--name <NAME>` | Human-readable name for this host |
| `--read-only` | Restrict to read-only filesystem access |
| `--no-network` | Block outbound network access |
| `--scope <PATH>` | Restrict filesystem to these paths (repeatable) |
| `--allow-command <CMD>` | Only allow these commands (repeatable) |
| `--preset <PRESET>` | Sandbox preset: `monitor`, `audit`, `deploy` |

```bash
hop invite --user jason
hop invite --role developer            # role decides warren reach (tags)
hop invite --tier client               # reach this host only — no warren, no daemon, no sudo
hop invite --tier warren-only          # VPN reach only — cannot open host sessions
hop invite --tier node                 # warren member + reachable (self-upgrades to a daemon)
hop invite --tier admin                # node + warren admin (mint/grant); redeems as creator
hop invite --user guest --read-only --scope /var/log
hop invite --preset monitor
```

**Tiers** (orthogonal axes — session reach, warren membership, admin — collapsed
into four): a `client` invite reaches only the issuing host and can never
self-upgrade. `warren-only` puts the machine on the VPN (vIP/MagicDNS) but
refuses host sessions (`network_only` role). `node` is a full warren member.
`admin` redeems with creator access. The tier is recorded with the pending
invite on the host; the matching grant (the warren's **read** ticket for
`node`/`warren-only`, the **write** ticket for `admin`, plus the founder trust
anchor) is handed to the client **after** the secret verifies, over the
authenticated connection. The token itself carries only the host's node id, the
secret, a relay hint and the tier, so a used or expired token is inert.

**What the token contains:** `node_id`, `secret`, `relay_url`, `tier`, and
`host_name` only if you passed `--name`. Username, role and sandbox stay on the
host. (Tokens minted by hop ≤ 0.9.37 embedded the warren ticket and metadata;
they still redeem against any host.)

#### `hop invite list` / `hop invite revoke <id>`

```bash
hop invite list            # pending invites: id, tier, user, uses, time left
hop invite list --json
hop invite revoke 3f9a1c2b # by id or unambiguous prefix
```

Pending invites expire on their own (15 minutes by default); `revoke` is for
cancelling one early. Attempts to redeem are metered per connecting node
(5 in a burst, then 5 per minute, with a 60-second cool-off), so a stray node
id cannot make the host do unbounded work.

The invited peer joins with the given role; the role's host tags decide what it
can reach over the warren VPN (default-deny). Elevate later with `hop admin
<host> grant` (below) — no re-invite needed.

> **`hop invite --creator`** prints this host's standing creator invite (admin
> tier) instead of minting a new one — useful for headless/Docker bootstrap.
> (This replaces the former `hop creator-invite` command.)

---

### `hop sessions [<target>] [--all] [--json] [--watch [--interval SECS]]`

List persistent shell sessions: on this machine's daemon (no argument), on one
host, or across every reachable warren member and known host (`--all`). Shows
user, state, idle time, bells rung since the last attach, and the app's
window title. `--watch` keeps polling and raises a desktop notification when
a detached session rings the bell.

```bash
hop sessions
hop sessions myserver
hop sessions --all --json
hop sessions --all --watch --interval 10
```

### `hop sessions checkpoint [--json]`

Write the daemon's session checkpoint now (it also writes one every minute and
on a clean shutdown). Records, per live session, the owning peer, the user, the
working directory and the foreground command. Runs against this machine's daemon.

### `hop sessions restore [--dry-run] [--json]`

Start every checkpointed session again after a host restart: same user, same
directory, same command, under the owning peer's current sandbox policy.
`claude`/`pi` resume with `--continue`. Skips sessions that are still running
and peers the host no longer knows. `--dry-run` shows what would start.

```bash
hop sessions restore --dry-run
hop sessions restore
```

---

## Execution

### `hop exec <target> -- <command...>`

Execute a command on a remote host.

| Flag | Description |
|---|---|
| `--read-only` | Request read-only filesystem access |
| `--no-network` | Request blocking outbound network access |
| `--scope <PATH>` | Restrict filesystem to these paths (repeatable) |
| `--allow-command <CMD>` | Only allow these commands (repeatable) |
| `--preset <PRESET>` | Sandbox preset: `monitor`, `audit`, `deploy` |

```bash
hop exec myhost -- uname -a
hop exec myhost -- systemctl status nginx
hop exec myhost --read-only -- cat /etc/passwd
echo "data" | hop exec myhost -- wc -l
```

---

## Transfer

### `hop cp [-r] <sources...> <dest>`

Copy files to/from a remote host, scp-style. Use `host:path` syntax for remote paths.

| Form | Behaviour |
|---|---|
| `hop cp f host:/tmp/` | `f` lands in `/tmp/` |
| `hop cp f host:/tmp/new.txt` | `f` is written **as** `new.txt` when that is not an existing directory |
| `hop cp host:/etc/hosts ./myhosts` | the file is written as `./myhosts` |
| `hop cp -r dir host:/x` / `dir/` | `/x/dir/...` / contents of `dir` in `/x` (trailing slash = contents) |
| `hop cp 'host:/var/log/*.log' ./logs/` | remote glob in the last component (quote it); directories need `-r` |
| `hop cp host-a:/f host-b:/g` | remote to remote, relayed through this machine (`scp -3`) |
| `hop cp host:/a host:/b ./dir/` | several remote sources |

| Flag | Description |
|---|---|
| `-r`, `--recursive` | Copy directories recursively |
| `-l <KBITS>` | scp-style bandwidth limit in Kbit/s |
| `-q`, `--quiet` | No per-file progress |
| filtering, size, backup, `-L`, `-x`, `--bwlimit`, `--remove-source-files` | same as `hop sync`, below |

Hidden scp compatibility flags (no-ops): `-p` (modes and times are always kept), `-C` (always compressed), `-3`.

```bash
hop cp localfile.txt myhost:/tmp/
hop cp myhost:/var/log/app.log ./
hop cp -r ./project myhost:~/backup/ --exclude target/ --exclude .git/
```

### `hop sync <sources...> <dest>`

Sync directories with a remote host (rsync-style with delta transfer). Either
side may be remote, or both (relayed through this machine). Several sources
may precede the destination.

| Flag | Description |
|---|---|
| `--delete` | Delete extraneous files from destination |
| `--delete-excluded` | Also delete excluded files from destination (implies `--delete`) |
| `--max-delete <N>` | Delete at most N paths |
| `-n`, `--dry-run` | Show what would be transferred without doing it |
| `-i`, `--itemize-changes` | Show itemized list of changes per file |
| `--stats` | Show detailed transfer statistics |
| `--no-progress`, `-q` | Suppress per-file progress (show only filenames) |
| `-u`, `--update` | Skip files that are newer on the receiver |
| `--existing` | Only update files that already exist on the receiver |
| `--ignore-existing` | Skip files that already exist on the receiver |
| `--size-only` | Files of equal size are unchanged |
| `-I`, `--ignore-times` | Transfer every file |
| `-W`, `--whole-file` | No delta algorithm |
| `-C`, `--cvs-exclude` | Exclude the CVS/VCS file set and honour `.cvsignore` |

Shared with `hop cp`:

| Flag | Description |
|---|---|
| `--exclude <PATTERN>` | Skip matching paths (repeatable) |
| `--include <PATTERN>` | Don't skip matching paths (repeatable) |
| `--exclude-from <FILE>` / `--include-from <FILE>` | Patterns from a file (`-` = stdin) |
| `-f`, `--filter <RULE>` | rsync rule: `- pat`, `+ pat`, `P pat` (protect), `: FILE` / `:- FILE` (per-directory merge), `. FILE` (merge), `!` (clear) |
| `-F` | Per-directory `.rsync-filter` files; `-FF` also excludes them |
| `--files-from <FILE>` | Transfer only the listed paths (relative to the source) |
| `--max-size` / `--min-size <SIZE>` | Skip files outside the range (`500K`, `10M`, `1G`) |
| `-b`, `--backup` | Keep replaced/deleted files as `name~` |
| `--backup-dir <DIR>` | Keep them under DIR instead (relative = inside the destination; protected from `--delete`) |
| `--suffix <S>` | Backup suffix |
| `-L`, `--copy-links` | Send what symlinks point at |
| `-x`, `--one-file-system` | Don't cross mount points |
| `--bwlimit <RATE>` | Send at most RATE (KiB/s by default; `2M` etc.) |
| `--remove-source-files` | Delete each source file after the receiver confirms it |

Patterns follow rsync: `name` matches at any depth, `/name` only at the root,
a trailing `/` matches directories only, `*` stays within a path component,
`**` crosses them, `dir/***` matches a directory and everything in it. Rules
apply in command-line order and the first match wins. Excluded destination
files are never deleted unless `--delete-excluded`.

Hidden compatibility flags (no-ops): `-a`/`--archive`, `-z`/`--compress`, `-P`, `--progress`, `-H`/`--human-readable`, `-c`/`--checksum` (contents are always hashed), `-r`, `-l`, `-p`, `-t`, `-o`, `-g`, `-D`; `--delete-before/-during/-after/-delay` imply `--delete`.

Filters, selection, `-L`, `-x`, `--bwlimit` and `--remove-source-files` on a
**pull**, and backups / `-W` on a **push**, need the host to run a hop that
speaks transfer features v3; an older host is refused with an "upgrade hop on
the host" error rather than silently ignoring the option.

```bash
hop sync ./src myhost:~/project/src
hop sync --delete myhost:~/data ./local-data
hop sync -n ./src myhost:~/src          # dry run
hop sync -i ./src myhost:~/src          # itemize changes
hop sync --stats ./src myhost:~/src     # detailed stats
hop sync --exclude target/ --exclude node_modules --filter ':- .gitignore' ./repo/ myhost:~/repo
hop sync --delete --backup-dir .old ./site/ web-1:/srv/site
```

See [rsync / scp parity](rsync-scp-parity.md) for the full feature comparison.

---

## Port forwarding

### `hop tunnel <target> <spec>`

Forward a local TCP port to a port on a remote host, like `ssh -L`, over the
encrypted P2P link (works through NAT with no router config). Binds
`localhost:<localport>` and bridges each connection to the host's
`127.0.0.1:<remoteport>`; runs until Ctrl-C. One QUIC stream per TCP connection.

| Spec | Effect |
|---|---|
| `<port>` | `localhost:<port>` → host's `127.0.0.1:<port>` |
| `<localport>:<remoteport>` | `localhost:<localport>` → host's `127.0.0.1:<remoteport>` |

```bash
hop tunnel myserver 3000           # reach the host's :3000 at localhost:3000
hop tunnel myserver 8080:3000      # reach the host's :3000 at localhost:8080
```

Authorization is the same as `hop exec`: the peer must be authorized, and a tunnel
is **denied if the peer's session sandbox blocks network** (`--no-network`). The
target is the host's own loopback (`127.0.0.1`); reverse forwards, third-party
targets, and `--reverse` are planned.

---

## Administration

### `hop config [set <key> <value>] | path`

View or update host configuration (`host_config.json`), or print the resolved
config directory.

| Key | Values | Description |
|---|---|---|
| `session_timeout` | duration (`3600`, `1h`, `1d`) | Detached PTY session lifetime |
| `max_sessions` | integer | Max detached PTY sessions |
| `vpn` | `on` / `off` | Warren VPN data plane (default `on`) |
| `tags` | comma-separated | Host tags (drive role→tag reach + MagicDNS); empty clears |
| `default_role` | role name | Role for invites that don't specify one (default `member`) |
| `require_explicit_access` | `true` / `false` | "Lock" this host (G23): only roles **explicitly** granted its tags may open exec/shell/transfer/search sessions; admins exempt. Default `false` (open within the warren) |
| `notify` | `on` / `off` | Relay attention events (a detached session rang the bell) to attached clients. Default `on`; applies to sessions started afterwards |

```bash
hop config                          # show current config
hop config set session_timeout 3600
hop config set max_sessions 10
hop config set vpn off              # disable the warren VPN
hop config set tags production,web  # tag this host
hop config set default_role developer
hop config set require_explicit_access true   # lock: explicit grants only
hop config set notify off           # no attention relays from this host
hop config path                     # print the host config directory
```

Changes take effect on the next `hop host` / daemon restart.

### `hop acl policy [set|show|test]`

Author the warren's **Cedar reach policy** — the rules that decide who reaches what,
including **device-posture gates**. The default is open (members reach the warren);
authored rules *tighten* it (progressive hardening). `set` saves the policy locally
to `acl_policy.cedar`; the daemon publishes it to the replicated `acl/cedar` on
(re)start, where C1 author-validation restricts the write to an **admin** author.

| Subcommand | Effect |
|---|---|
| `set [<file>]` | Validate + save the authored Cedar policy (from a file, or stdin). Restart the host/daemon to publish + apply. |
| `show` | Print the locally-saved authored policy. |
| `test --role <r> --tag <t>... --posture k=v...` | **Offline dry-run:** evaluate a principal (role + posture) reaching a tagged host, print `ALLOW`/`DENY`. No daemon needed. |

**Device posture.** Each host publishes a signed "health card" — `os`, `os_version`,
`disk_encrypted`, `firewall`, `screen_lock` (booleans are `true`/`false`/`unknown`),
collected best-effort on macOS + Linux and author-validated (tamper-evident). A
policy gates reach on these as principal attributes:

```bash
# Reach production only from an encrypted, current box.
hop acl policy set <<'EOF'
permit ( principal, action == Action::"connect", resource )
when { resource.tags.contains("production") && principal.disk_encrypted == "true" };
EOF

# Dry-run before rolling it out:
hop acl policy test --role ops --tag production --posture disk_encrypted=true   # ALLOW
hop acl policy test --role ops --tag production --posture disk_encrypted=false  # DENY
```

(`hop acl` also has `import` / `check` / `show` / `caps` for role↔tag reach; see
`hop acl --help`.) See the [device-posture how-to](posture.md).

### `hop warren [status|leave]`

Inspect or tear down this machine's warren membership. **Joining is done with
[`hop connect`](#hop-connect-target)** (there is no `hop warren join`).

| Subcommand | Description |
|---|---|
| `status` | Show this machine's warren namespace membership and VPN state. |
| `leave` | Tear down this machine's warren state (namespace, tickets, store, vIP) after a backup. Does not uninstall the daemon. |

```bash
hop connect <invite>       # join a warren (the invite carries it)
hop connect --warren       # join from a stored ticket (no new invite)
hop warren status
hop warren leave
```

> A **client** install reaches hosts it's invited to with no VPN. Consuming a
> warren invite with `hop connect` upgrades it to a **node** on the warren (needs
> sudo to bring up the TUN; on a fresh machine, `install.sh --host` does the
> privileged setup). See [`hop connect`](#hop-connect-target) for the full join
> behavior and flags.

**Already on a warren?** Consuming an invite for a *different* warren resolves as:
> - **Not on a warren, or the current one is solo** (no other members) → the
>   invite's warren is **adopted automatically** — no prompt.
> - **Has other members** → it is **never switched silently**. Interactively you
>   choose **Keep** (default) or **Switch**; non-interactively you must pass
>   `--on-warren-conflict replace` (switch) or `abort`. Switching leaves the
>   current warren (backed up to `.warren-backup-*`) and joins the new one.
>   Running both at once (multi-home) is planned.

### `hop peers [remove|rename|readmit]`

List authorized peers or known hosts.

| Subcommand | Description |
|---|---|
| *(none)* | List all peers/known hosts |
| `remove <id>` | Remove an authorized peer by NodeId |
| `rename <id> <name>` | Rename a peer or known host |
| `readmit <id>` | Undo a removal/prune: clear the peer's replicated revocation and restore its roster entry |

```bash
hop peers
hop peers remove abc123
hop peers rename abc123 my-server
hop peers readmit abc123
```

**When to use `readmit`.** `remove` and `hop fleet prune` write a revocation
tombstone into the warren document, and that tombstone **overrides the local
`peers.json` entry on every host** — that is what makes a removal stick warren-wide.
So a peer that was removed and then re-invited on an older build appears in
`hop peers` yet is refused on every connection, with this in the host log:

```
WARN hop_core::auth: Peer <id> rejected: revoked in network document (overrides local entry)
```

`hop peers readmit <id>` clears the tombstone and puts the roster entry back.
Redeeming a fresh invite now clears it too, so `readmit` is for the case where you
do **not** want to spend an invite. It needs the host daemon running (the
revocation lives in the replicated document) and resolves `<id>` against this
host's `peers.json`; a peer that is no longer in the roster at all needs a new
invite instead.

### `hop admin <target> <action>`

Remote administration (requires creator role).

**Local mode (self-admin).** When `<target>` resolves to *this* node — the
literal `self`, `local`, or `localhost`, or a prefix of the local node id — the
mutation is routed through the daemon's local datastore socket instead of dialing
the warren (mux can't connect to itself). The admin node can therefore manage its
own roster: `hop admin self grant <id> ops`, `hop admin self remove-peer <id>`,
etc. Local mutations run the same post-mutation reconcile as the network path
(revocation tombstones, netdoc peer/role upsert, `refresh_admin_authors`, warren
snapshot re-export), so changes propagate to every member immediately. This is
what lets a **sole-admin warren** revoke a stale peer or elevate a member without
a second admin node.

| Subcommand | Description |
|---|---|
| `invite` | Create an invite on the remote host |
| `peers` | List authorized peers on the remote host |
| `remove-peer <id>` | Remove a peer from the remote host |
| `create-user <username>` | Create a Unix user on the remote host |
| `status` | Get status of the remote host |
| `fleet-invite` | Create a fleet invite token (orchestrator) |
| `fleet-list` | List fleet members (orchestrator) |
| `fleet-remove <id>` | Remove a fleet member (orchestrator) |
| `fleet-tag <id>` | Update tags on a fleet member (orchestrator) |
| `grant <id> <role>` | Change a peer's named role (elevation/demotion) |

#### `hop admin <target> invite`

| Flag | Description |
|---|---|
| `--user <USER>` | Unix username for the invited peer |
| `--role <ROLE>` | Named role for the invited peer (e.g. `developer`, `ops`) |
| `--creator` | Create a creator invite (admin access; sugar for the `admin` role) |
| `--read-only` | Restrict to read-only filesystem access |
| `--no-network` | Block outbound network access |
| `--scope <PATH>` | Restrict filesystem to these paths (repeatable) |
| `--allow-command <CMD>` | Only allow these commands (repeatable) |
| `--preset <PRESET>` | Sandbox preset: `monitor`, `audit`, `deploy` |

```bash
hop admin myhost invite --user alice
hop admin myhost invite --role developer
hop admin myhost invite --creator
```

#### `hop admin <target> grant <id> <role>`

Change an existing peer's named role without re-inviting. The new role's host
tags re-resolve the peer's warren reach network-wide.

```bash
hop admin myhost grant abc123 developer   # elevate
hop admin myhost grant abc123 admin       # full reach (tags ["*"])
hop admin myhost grant abc123 member      # demote to default-deny
```

#### `hop admin <target> create-user <username>`

| Flag | Description |
|---|---|
| `--sudo` | Grant sudo access |
| `--admin` | macOS admin group membership |
| `--groups <GROUPS>` | Extra Unix groups (comma-separated) |
| `--shell <SHELL>` | Override default shell |
| `--invite` | Also generate an invite for this user |

```bash
hop admin myhost create-user bob --sudo --invite
hop admin myhost create-user alice --groups docker,www-data
```

#### `hop admin <target> fleet-invite`

| Flag | Description |
|---|---|
| `--tags <TAGS>` | Tags for fleet members (comma-separated) |
| `--max-uses <N>` | Maximum number of uses (0 = unlimited, default: 0) |
| `--expiry <SECS>` | Expiry in seconds (default: 86400) |
| `--tier <TIER>` | Capability tier for redeemers: `client`, `warren-only`, `node`, `admin`. Default: `admin` (legacy). Warren tiers require a warren on the host |

```bash
hop admin orch fleet-invite --tags web,staging
hop admin orch fleet-invite --tags db --max-uses 5
hop admin orch fleet-invite --tags web --tier node   # provision servers as nodes, not admins
```

The `--tier` mirrors `hop invite --tier`: `node`/`warren-only` redeemers join the
warren without admin rights; `client` strips the warren ticket; `admin` (default)
keeps the legacy orchestrator-trusted behaviour.

#### `hop admin <target> fleet-list`

| Flag | Description |
|---|---|
| `--tag <TAG>` | Filter by tag |

```bash
hop admin orch fleet-list
hop admin orch fleet-list --tag web
```

#### `hop admin <target> fleet-remove <id>`

```bash
hop admin orch fleet-remove abc123
```

#### `hop admin <target> fleet-tag <id>`

| Flag | Description |
|---|---|
| `--add <TAGS>` | Tags to add (comma-separated) |
| `--remove <TAGS>` | Tags to remove (comma-separated) |

```bash
hop admin orch fleet-tag abc123 --add production --remove staging
```

#### `hop admin <target> role <action>`

| Subcommand | Description |
|---|---|
| `create <name>` | Create a new role |
| `list` | List all roles |
| `update <name>` | Update an existing role |
| `delete <name>` | Delete a role |

**`role create` flags:**

| Flag | Description |
|---|---|
| `--tags <TAGS>` | Host tags this role can access (comma-separated) |
| `--shared` | Use shared Unix accounts (default: individual) |
| `--sudo` | Grant sudo access |
| `--admin` | macOS admin group membership |
| `--groups <GROUPS>` | Extra Unix groups (comma-separated) |
| `--shell <SHELL>` | Override default shell |
| `--exec-tags <TAGS>` | Host-tags this role may shell/exec/transfer on (empty = open, `*` = all) — G23 capability scoping |
| `--search-tags <TAGS>` | Host-tags this role may **read-only search** on (`hop fleet grep`/audit) — the tier between `network-only` and full exec |

```bash
hop admin orch role create developer --tags developer,staging --shared
hop admin orch role create developer --exec-tags dev --search-tags dev,staging
hop admin orch role list
hop admin orch role update developer --exec-tags dev --search-tags dev,staging,prod
hop admin orch role delete intern
```

**`role update` flags:** `--add-tags`, `--remove-tags`, `--sudo <bool>`, `--admin <bool>`, `--exec-tags <TAGS>`, `--search-tags <TAGS>`

**Capability scoping (G23).** `exec_tags` / `search_tags` scope *which* hosts (by tag)
a role may open mutating sessions (`exec`) vs read-only searches (`search`) on — not
just whether it's a member. Empty `exec_tags` = open (today's behavior; a small team
just works); set to restrict. `network_only` roles get no sessions unless granted
`search_tags`. A host can require explicit grants with
`hop config set require_explicit_access true` (admins are never locked out). Every
denial is audited (`hop audit --category reach`). See
[federated-observability.md](federated-observability.md#who-can-search-access-control).

---

## Fleet

### `hop fleet <action>`

Fleet management (host-side).

| Subcommand | Description |
|---|---|
| `status` | Show fleet registration status |
| `list [group]` | List warren members (node-id, name, role, **online/offline**, vIP) + known hosts. Members show their **hostname**; this node is marked `(this node)`. When every other member looks offline, a note points at `hop status`: that is more often this node's own warren link than all of them at once. |
| `search <group> [pattern]` | **Federated log search** — interactive fzf-style filter in a TTY, one-shot/JSON when piped. Defaults to the **OS system logs** (see below) |
| `sources [group]` | **Discover** what logs are searchable on each machine (resolved per-OS) |
| `exec <group> -- <command...>` | Execute a command on all **online** hosts in a group |
| `grep <group> <pattern>` | Federated search of the **structured audit log** (older form; `search` is the general front door) |
| `prune [--older-than DUR]` | Remove warren members not seen for a while (admin-gated, replicated revocation) |
| `add <name> --tags <TAGS>` | Add a known host to the daemon's fleet store |

```bash
hop fleet status
hop fleet list                                           # members with online/offline
hop fleet sources                                        # what logs can I search, on which machines?
hop fleet search web "failed password"                   # interactive search of the OS logs
hop fleet search all error --source audit                # search hop's own audit events instead
hop fleet search web rejected --json | jq                # one-shot structured (agents/pipes)
hop fleet exec developer -- apt update                   # skips offline members
hop fleet prune --older-than 30d --dry-run               # preview stale members
hop fleet add my-server --tags web,production
```

**`fleet status` flag:** `--fleet <NAME>` (required only if registered with multiple fleets)

#### `hop fleet search` — interactive federated log search

Fans a **read-only** search across the warren's **online** members; each node resolves
its OWN source per-OS and matches **in-process** (fast, smart-case), so you never shell
`grep` or learn a per-OS log path. Results carry `node · source · time` provenance.

| Flag | Default | Description |
|---|---|---|
| `--source <id>` | `system` | What to search per node — see sources below, or `hop fleet sources` |
| `--since <DUR>` | `1h` | Time window for time-bounded sources (`30m`, `1h`, `7d`) |
| `--limit <N>` | `2000` | Max matching lines per node |
| `--json` | — | One-shot aggregated JSON (forces non-interactive; what agents/MCP use) |
| `--include-offline` / `--stale-after <DUR>` | — / `15m` | Target offline members / set the liveness window |

**Two modes, chosen automatically:**
- **Interactive (a TTY):** opens a live, fzf-style filter — the fan-out streams once into
  a local buffer and you filter it **instantly as you type** (no per-keystroke network).
  Keys: type to filter, `↑/↓` `PgUp/PgDn` `Home/End` scroll, `Ctrl-U` clear, `Enter` print
  the selected line (pipe-friendly), `Esc`/`Ctrl-C` quit. The status bar shows
  `matches/total · nodes scanned`.
- **One-shot (piped or `--json`):** collect and print with provenance — for scripts, pipes,
  and agents.

**`--source` resolves per-OS** (the default `system` is what people mean by "the logs"):

| Source | macOS | Linux |
|---|---|---|
| `system` *(default)* | the **unified log** (`log show`) | `journalctl`, else `/var/log/{syslog,messages}` |
| `audit` | hop's structured audit log (`hop audit`) — identical on every OS | same |
| `<name>` | a well-known file if present (`nginx`, `auth`, …) | same |
| `<path>` | that file (`--source /var/log/nginx/access.log`) | same |

#### `hop fleet sources` — discover searchable logs

Lists, per machine, what `--source` values are available (resolved to the real command or
file path, with a `✗` for anything unreadable) — so the menu of logs is discoverable
instead of a guessed flag.

```bash
hop fleet sources                 # this node + every online member
hop fleet search web nginx --source nginx   # then search one you found
```

#### Liveness, offline-skip & pruning (roster hygiene)

A member is **online** when its last contact — the later of a control-plane connection
and a VPN data-plane datagram (the founder receives each active member's keepalive
every ~5s) — is within the **liveness window** (`--stale-after`, default **15m**).

| Command/flag | Effect |
|---|---|
| `hop fleet list` | shows `online`/`offline` per member; this node is always `online` |
| `--stale-after <DUR>` | the freshness window for `list`/`exec`/`grep` (e.g. `15m`, `1h`, `7d`) |
| `hop fleet exec` / `grep` | target only **online** members by default (offline ones would just time out); the count of skipped offline members is reported |
| `--include-offline` | also target members that look offline |
| `hop fleet prune [--older-than DUR]` | revoke (replicated tombstone) every member whose last contact is older than `--older-than` (default **30d**). Never removes this node or a member with **no recorded contact** (a fresh, never-connected invite). `--dry-run` previews; prompts unless `--yes` |

**Auto-evict TTL.** Set `hop config set prune_after 30d` so the **founder's** daemon
auto-prunes members idle longer than the TTL on its periodic sweep (the automated
form of `hop fleet prune`); `hop config set prune_after off` disables it (default).

**Name backfill.** A member admitted without a bound username shows as `peer-XXXX`
until its self-registered hostname replicates; the founder then backfills the roster
name to the real hostname automatically (no action needed).

`hop fleet prune` runs against **this** host's daemon over the local operator socket
(admin-gated, like `hop admin self`), so the sole admin can prune its own warren.

#### `hop fleet grep <selector> <pattern>`

Federated log search: fans a **read-only** search across the warren members matching
`selector` (a role, tag, or known-host group), each node resolving its **own** source
locally, and reduces the per-node matches into one answer — **no central collector**.

| Flag | Default | Description |
|---|---|---|
| `--source <name>` | `audit` | Where each node searches (see tiers below) |
| `--since <DURATION>` | `24h` | Time window for `audit`/`system` (e.g. `1h`, `7d`) |
| `--limit <N>` | `100` | Max matching lines kept per node |
| `--concurrency <N>` | `8` | Max nodes queried at once |
| `--json` | — | Emit one aggregated JSON object (`{pattern, source, total, nodes:[…]}`) |

**Source tiers** (each node resolves locally, so cross-platform is handled at the edge):

| `--source` | What each node searches |
|---|---|
| `audit` *(default)* | the structured hop audit log (`hop audit --json`) — **identical on macOS + Linux**; the pattern is filtered over its events |
| `system` | well-known system logs, resolved per-OS: `journalctl` on systemd, `/var/log/{syslog,auth.log,messages}` on other Linux, `/var/log/system.log` on macOS |
| `<path>` (contains `/`) | an operator-named file, e.g. `--source /var/log/nginx/access.log` |

**Read-only + safe.** The search runs under the `audit` sandbox preset (`read_only` +
`no_network`), requested via `RequestExecV2` and merged *stricter* by each host — so a
node **cannot be mutated** regardless of its invite. The pattern is single-quoted into
the command (treated as data, never shell code), and a per-node timeout keeps one slow
node from stalling the search. Access is gated by each host's authorization (a node
that hasn't admitted the caller is reported as unreachable, not searched).

For an **AI-summarized** answer across the fleet, use the `log-insights` capability
(`hop cap run log-insights --targets <group> --param query=<pattern>`), which runs this
search and reduces the matches with Claude.

---

## Capabilities

### `hop cap <action>`

Manage built-in capabilities (health monitoring, log search, security baseline).

| Subcommand | Description |
|---|---|
| `list` | List available capabilities |
| `enable <id>` | Enable a capability (creates a cron job) |
| `disable <id>` | Disable a capability (removes its cron job) |
| `status` | Show status of enabled capabilities |
| `run <id>` | Run a capability once (on-demand) |
| `deploy <id>` | Deploy a capability to remote nodes |

```bash
hop cap list
hop cap enable health --targets web
hop cap enable health --schedule "0 */10 * * * *"
hop cap run log-search --targets web --param query=error
hop cap deploy health --targets production
hop cap disable health
hop cap status
```

**`cap enable` flags:** `--targets <TAG>`, `--schedule <CRON>`
**`cap run` flags:** `--targets <TAG>`, `--param <KEY=VALUE>` (repeatable)
**`cap deploy` flags:** `--targets <TAG>` (required)

---

## Datastore

### `hop kv <action>`

Read/write key-value data from the daemon datastore.

| Subcommand | Description |
|---|---|
| `get <key>` | Get a value by key |
| `list [prefix]` | List keys matching an optional prefix |
| `set <key> <value>` | Set a key-value pair |

```bash
hop kv set mykey "hello world"
hop kv get mykey
hop kv get mykey --raw           # output raw value (for piping)
hop kv list
hop kv list "config:"
```

### `hop secrets <action>`

Manage encrypted secrets in the daemon datastore.

| Subcommand | Description |
|---|---|
| `get <name>` | Get a secret's value |
| `set <name> [value]` | Set a secret (reads from stdin if value omitted) |
| `list` | List all secret names |
| `delete <name>` | Delete a secret |

```bash
hop secrets set API_KEY sk-xxx123
hop secrets set DB_PASSWORD          # enter interactively
hop secrets get API_KEY
hop secrets list
hop secrets delete API_KEY
```

### `hop ts <action>`

Query time-series data from the daemon datastore.

| Subcommand | Description |
|---|---|
| `latest <metric>` | Get the most recent data point |
| `query <metric>` | Query time-series data for a metric |

```bash
hop ts latest health.load
hop ts query health.mem_pct --last 1h
hop ts query health.disk_pct --last 7d
```

**`ts query` flag:** `--last <DURATION>` (e.g., `1h`, `30m`, `7d`; default: `1h`)

### `hop audit`

Query this node's **per-node audit & flow log** — its own append-only logbook of
who connected, what ran, what flowed, and what membership/config changed. The log
lives in this machine's datastore (read over the daemon socket); there is **no
central collector**. Out-of-the-box export to external log/metric/SIEM systems
(Datadog, Splunk, Grafana/OTLP) is a planned layer on top (roadmap G22) — `--json`
already emits the OTel-aligned schema it will ship.

| Flag | Description |
|---|---|
| `--since <DURATION>` | How far back (e.g. `1h`, `30m`, `7d`). Default: `24h` |
| `--category <CAT>` | One of `connection`, `session`, `exec`, `transfer`, `reach`, `flow`, `membership`, `config` |
| `--actor <STR>` | Filter by acting node-id or username (substring) |
| `--limit <N>` | Max rows, most recent first. Default: `100` |
| `--json` | One JSON object per line (the OTel-aligned export schema) |

```bash
hop audit                                  # last 24h, all categories
hop audit --since 7d --category exec       # commands run in the last week
hop audit --actor alice --json             # alice's events, machine-readable
```

**Verbosity (config-gated).** What gets recorded is set by `audit_level` in the
host config (or `HOP_AUDIT_LEVEL`), default `connections`:

| Level | Records |
|---|---|
| `off` | nothing |
| `security` | auth rejections, reach denials, membership + config changes |
| `connections` *(default)* | the above **plus** accepted connections, sessions, exec, transfers |
| `flows` | the above **plus** periodic per-node flow summaries (bytes over the VPN) and reach *allows* |

Retention: events older than `HOP_AUDIT_RETENTION_DAYS` (default `30`) are purged
hourly. (Per-packet reach decisions are **not** recorded — that's the VPN hot path;
denials surface in aggregate via the flow summary's drop counts.)

### `hop cron <action>`

Manage cron jobs on the daemon.

| Subcommand | Description |
|---|---|
| `list` | List all cron jobs with state, next run, and how the last run ended |
| `get <id>` | Show full details of a cron job, with its 5 most recent runs |
| `logs <id>` | Run history, newest first (`--limit N`, default 20; `--json`) |
| `create` | Create a new cron job |
| `delete <id>` | Delete a cron job |
| `enable <id>` | Enable a cron job |
| `disable <id>` | Disable a cron job |
| `run <id>` | Trigger immediate execution |

**`cron create` flags:**

| Flag | Description |
|---|---|
| `--name <NAME>` | Job name (required) |
| `--schedule <CRON>` | Cron schedule expression (required) |
| `--script <JS>` | Inline JavaScript source |
| `--file <PATH>` | Read script from a file |
| `--targets <TAG>` | Fleet target tag (injected as `hop.targets`) |
| `--tags <TAGS>` | Tags for this job (comma-separated) |
| `--timeout <SECS>` | Wall-clock limit for one run (default 300) |

```bash
hop cron list
hop cron create --name "health" --schedule "0 */5 * * * *" --script "hop.log('ok')"
hop cron create --name "backup" --schedule "0 0 3 * * *" --file backup.js --targets web
hop cron get abc123
hop cron logs abc123 --limit 50
hop cron run abc123
hop cron disable abc123
hop cron delete abc123
```

---

## System

### `hop id`

Print this node's identity (NodeId).

```bash
hop id
```

### `hop status [--json]`

Is this node healthy, and if not, which part is broken. Reads the host daemon's
health over its socket and the client agent's `agent-health.json`.

| Line | Meaning |
|---|---|
| `inbound` | When a client last reached this host, and handshakes ok / aborted / stalled since start |
| `vpn` | Warren peers reachable over the VPN, and the last VPN probe round (self-repair ladder) |
| `mux pool` / `Client agent` | Pooled connections and how many degraded ones were replaced |
| `memory` | Resident memory and its growth rate over the last 24 h of 5-minute samples |

Problems it reports: a peer that is up but refuses this node's VPN; VPN dials
failing; the VPN self-repair ladder climbing; a pooled connection judged slow or
unanswered; memory growing steadily faster than 20 MB/h for 3 h or more; three
or more stalled inbound handshakes; a wrong clock — this node's reads before
2026 (booted without a real-time clock, not yet synced), or warren updates were
refused in the last 30 min for timestamps more than 10 minutes ahead of it
(this clock is behind, or a peer's is ahead; fix NTP — `hop doctor` cannot). **Exit status 1 when there is a problem**,
so it works as a container `HEALTHCHECK` or a cron/monitoring probe. `--json`
gives `{healthy, problems, host, host_daemon, agent}`. A daemon older than the
health registry reports "too old to report its health".

```bash
hop status
hop status --json | jq .problems
```

### `hop doctor [--fix]`

`hop status`'s findings, each with what to do about it. With `--fix` it applies
the safe remedies itself:

| Problem | Remedy |
|---|---|
| This node's VPN refused by reachable peers, self-repair climbing | restart the host daemon (as `hop recover`, over its socket; shells survive it) |
| A client agent connection judged slow / unanswered | stop the client agent; the next connection starts a fresh one |
| A connection in the daemon's own mux pool degraded | restart the host daemon |
| Daemon memory climbing steadily | restart the host daemon |
| Host daemon too old to report health | advice only: upgrade it, then `hop recover` |

Exit status 1 while anything is wrong. A current daemon repairs the VPN and
connection cases on its own within minutes; `doctor` is for doing it now, or
for a daemon too old to heal itself.

### `hop recover [--quiet]`

Unwedge hop on this machine: kill stray user agents, remove their stale
sockets, and restart the host daemon.

```bash
hop recover          # asks the daemon to restart itself over its socket (operator group, no root)
sudo hop recover     # restarts the service directly (launchctl / systemctl)
```

Without root, the restart goes over the daemon socket (`DsRequest::Restart`):
the daemon checkpoints its sessions, exits cleanly, and its supervisor brings
it back with a fresh endpoint. That works from any operator shell, including
one reached over hop. A daemon older than 0.9.38 ignores the request; the
command then says to re-run with `sudo`.

The daemon also restarts itself without being asked when its inbound
liveness probe fails four times in a row (about 20 minutes unreachable
through a relay that answers HTTPS). See
[host-resilience.md](../technical/host-resilience.md).

### `hop mcp`

Start MCP server (Model Context Protocol) for AI agent integration. Communicates over stdio using JSON-RPC 2.0.

```bash
hop mcp
```

### `hop agent [--daemon] [--config <PATH>]`

Manage the connection multiplexer agent.

| Subcommand | Description |
|---|---|
| *(none)* | Start the agent |
| `stop` | Stop the running agent |
| `status` | Check agent status, and the quality of each pooled host connection |

| Flag | Description |
|---|---|
| `--daemon` | Start agent in background (daemon mode) |
| `--config <PATH>` | Override config directory |

```bash
hop agent --daemon
hop agent status
hop agent stop
```

**Connection quality.** The agent probes every pooled hop/4 connection about
every 15 s (`HOP_AGENT_PROBE_SECS`, jittered ±20 %), in use or idle, with a
`Ping` round trip through the host, and notes whether the path is direct or via
the relay. Each probe is judged against that connection's own best recent round
trip. Three bad probes in a row (no answer; at least 3× the baseline and 250 ms
over it; on the relay after a direct path worked; or 30 % or more of the packets
sent since the last probe lost) mark it degraded. The agent
then dials a fresh connection and pings it. If it is clearly better it replaces
the old one, whose sessions resume on the new one within seconds; if not, the
path itself is slow and the old one is kept as the new normal. At most one
attempt per host every 2 min. `hop agent status` shows it:

```
Agent is running (PID 93539).
  Connections (probed every ~15s):
    b6b6f845b1  rtt 48 ms (baseline 41 ms), direct, Good
      last action: replaced degraded connection (Slow (1450 ms vs 41 ms baseline)); new one answered in 52 ms
  Degraded connections replaced: 1
```

The agent logs a WARN for each replacement (`mux: <host>: replaced degraded
connection …`). This is what `hop agent stop` used to be needed for.

---

## Debugging

Profiling tools for the host daemon. They use each platform's **native** profiler,
so they work on the normal release binary and (for CPU) on the running daemon
without a restart. Run with `sudo` (they inspect the system daemon).

### `hop debug cpu-profile [--secs N] [--pid P] [--out F]`

Sample the running host daemon's CPU and render a **function-level flame graph
SVG** plus a hottest-functions text report. No restart needed — run it *while* the
daemon is busy. Auto-targets the busiest `hop host` process (the privsep worker).

| Flag | Description |
|---|---|
| `--secs <N>` | Seconds to sample (default: 10) |
| `--pid <P>` | Profile this PID instead of auto-detecting |
| `--out <F>` | Report path (default: `/tmp/hop-cpu-<pid>-<ts>.txt`; SVG alongside) |

Sampler: `sample(1)` on macOS, `perf record`/`perf script` on Linux; folded to SVG
in-process via [inferno](https://github.com/jonhoo/inferno).

```bash
sudo hop debug cpu-profile --secs 15   # writes /tmp/hop-cpu-<pid>-<ts>.{txt,svg}
```

### `hop debug mem-profile <on | snapshot | off>`

Heap-profile the daemon to find a leak. `on` restarts it in profiling mode (the
native allocator profiler armed: `MallocStackLogging` on macOS, jemalloc `prof` on
Linux), as a single root process at full speed that serves traffic normally; a
self-restoring watchdog brings the normal daemon back after a deadline regardless.

| Subcommand | Description |
|---|---|
| `on` | Restart the daemon in memory-profiling mode |
| `snapshot [--out F]` | Sorted, symbolized heap report from the **live** daemon (repeatable) |
| `off` | Restore the normal privsep daemon |

`snapshot` runs `malloc_history -allBySize` + `leaks` (macOS) or `prof.dump` +
`jeprof` (Linux). It tracks only `malloc`, so mmap'd redb/blob memory is excluded.
`SIGUSR2` on the daemon also writes a snapshot (`kill -USR2 <pid>`).

```bash
sudo hop debug mem-profile on        # restart in profiling mode (serves traffic)
# ... reproduce the leak (e.g. a VNC session) ...
sudo hop debug mem-profile snapshot  # repeat as RSS grows
sudo hop debug mem-profile off       # restore the normal daemon
```

### `hop debug net-stats [--watch] [--interval N] [--json]`

Show the **VPN data-plane counters** from the running daemon — the live forwarding
pipeline, with no restart. Answers three operational questions:

- **Are packets being dropped?** — a counter at every drop site (reach-denied, no
  route/endpoint, send conn-closed, unknown peer, source-spoofed, wrong
  destination, TUN-write error), as totals and (with `--watch`) per-second rates.
- **Are queues filling / backing up?** — egress send-backpressure counters: how
  often and how long the forwarder waited for QUIC datagram send-buffer space.
  Zero = the pipe keeps up.
- **How long do we hold a packet?** — a log2 histogram of per-packet handling
  latency (TUN→send on egress, recv→TUN on ingress) with p50/p99.
- **Can we reach each peer at all?** — a `VPN DIALS` section: dials completed and
  failed, and per peer VPN endpoint either `ok` with the age of the last dial or
  `FAILING` with the streak length, how long it has lasted, and the last error.
  A failed dial is also counted under `DROP no route/endpoint`; this section says
  which peer and why. The daemon also logs a WARN on the first failure of a
  streak and every 5 min while it lasts (`vpn: dial to <peer> failed …`), and an
  INFO when it recovers. Omitted when the running daemon predates it.

**VPN peer probe (self-repair).** Every ~60 s the daemon dials each warren peer
whose VPN has been quiet for 30 s twice: its host endpoint (is it up?) and its
VPN endpoint. If every peer that is up refuses this node's VPN, the fault is
this node's: after 3 such rounds the daemon forces re-discovery on its VPN
endpoint (WARN `vpn: every reachable peer … forcing re-discovery`), after 5 it
restarts its worker for fresh endpoints (ERROR `… restarting the worker`), at
most once per ~30 min. Peers that are simply offline never trigger it. The last
round per peer is under `health.vpn_probes` in `--json`, the ladder under
`health.vpn_ladder`.

The counters are always-on, lock-free atomics in the worker (no measurable cost),
served over the daemon socket. An operator-group user can read them **without
sudo** (the socket is group-restricted, like other operator-admin ops).

| Flag | Description |
|---|---|
| `--watch` | Refresh continuously, showing per-second rates (Ctrl-C to stop) |
| `--interval <N>` | Seconds between refreshes in `--watch` mode (default: 2) |
| `--json` | Emit the raw snapshot as JSON instead of the formatted report; the health registry (VPN dials, the daemon mux pool's connection quality) is under `health` |

```bash
hop debug net-stats              # one-shot totals + latency histograms
hop debug net-stats --watch      # live drop/throughput rates, refreshed every 2s
hop debug net-stats --json       # machine-readable snapshot
```

---

## Internal Commands

These commands are hidden from `--help` and used internally by hop.

| Command | Description |
|---|---|
| `__sandbox-shell --policy <JSON> -- <shell_args...>` | Apply sandbox policy and exec a shell (Linux PTY sandboxing) |
| `__ps` | List processes without setuid (works inside macOS sandbox) |
| `__transfer-helper --mode <MODE> --dest <PATH> [--compression <SPEC>] [--chunk-size <N>] [--features-version <N>] [--dry-run]` | Privilege-separated transfer helper (runs as target user) |

**`__transfer-helper` modes:** `receive`, `send`, `send-recursive`, `sync-receive`, `sync-send`, `sync-send-delete`

*Last updated: v0.6.33*
