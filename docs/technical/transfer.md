# File Transfer

## Session Dispatch

The host-side handler `host_transfer_session()` in `crates/hop-core/src/transfer/mod.rs` dispatches based on a mode x direction matrix. Each cell runs one generic `serve_*` function — the same code whether the daemon runs it in-process or the privsep helper runs it over its stdio:

| Mode | Direction | Host Role | Helper Mode |
|---|---|---|---|
| `Copy` | `Push` (client->host) | Receive files | `"receive"` |
| `Copy` | `Pull` (host->client) | Send files | `"send"` or `"send-recursive"` |
| `Sync` | `Push` (client->host) | Receive sync | `"sync-receive"` |
| `Sync` | `Pull` (host->client) | Send sync | `"sync-send"` or `"sync-send-delete"` (+ `--dry-run`) |

| Cell | Function |
|---|---|
| Copy push | `serve_receive` |
| Copy pull | `serve_send` |
| Sync push | `serve_sync_receive` |
| Sync pull | `serve_sync_send` |

### Privilege Separation

When the daemon runs as root with a bound username, file I/O is delegated to a child process running as the target user via `helper::proxy_via_helper()`. This provides kernel-enforced file permissions (like sshd's scp/sftp model).

### Session Negotiation

For `hop/1+` connections, the host and client exchange capabilities:

```rust
TransferMsg::Capabilities {
    compression: Vec<String>,   // e.g., ["zstd"]
    max_chunk_size: u32,
    features_version: u32,
}

TransferMsg::Negotiated {
    compression: Option<String>, // e.g., Some("zstd")
    chunk_size: u32,
    zstd_level: Option<i32>,
}
```

For `hop/0`, `NegotiatedParams::legacy()` is used: no compression, 64 KiB chunks.

#### Transfer options (features version 3)

At `features_version >= 3` the client sends exactly one
`TransferMsg::Options(String)` right after negotiation, in every mode. The
payload is JSON of `transfer::options::TransferOptions`:

| Group | Fields | Applied by |
|---|---|---|
| Filtering | `filters` (rsync rule text, `. FILE` merges expanded by the client), `delete_excluded`, `files_from` | whoever walks a tree |
| Selection | `max_size`, `min_size`, `update`, `existing`, `ignore_existing`, `size_only`, `ignore_times`, `whole_file`, `max_delete` | whoever computes the sync plan |
| Receiver | `backup`, `backup_dir`, `suffix`, `dest_may_be_file` | the receiver |
| Sender | `copy_links`, `one_file_system`, `bwlimit`, `remove_source_files` | the sender |

JSON, not a bincode struct, because bincode cannot grow fields. Defaults are
omitted (`{}` for a plain transfer) and the host parses with
`deny_unknown_fields`, so a host that does not know a new option refuses the
transfer instead of ignoring the option. No further features-version bump is
needed to add options.

Host handling, in order:

1. Read `Options`, validate (`backup_dir` without `..`, `suffix` without `/`,
   rules that compile).
2. Sandbox policy: `remove_source_files` on a pull is a write and is denied
   under `read_only`; an absolute `backup_dir` must be inside `allowed_paths`.
3. A `remote_path` ending in `/` clears `dest_may_be_file`.
4. Attach to `NegotiatedParams::opts` (and build the `--bwlimit` limiter).
5. On the privsep path, re-encode the message and hand it to
   `proxy_via_helper` as a stdin **prelude**; the helper reads it as its first
   message, exactly as the in-process path did.

Older peers: the client sends nothing below v3 and checks
`TransferOptions::needs_host_support(push)`. Options the client applies on its
own (push-side walking and planning, pull-side receiving) still work; the rest
fail with an "upgrade hop on the host" error. `dest_may_be_file` is dropped
silently, keeping the old "file goes inside the path" behaviour.

### Filters

`transfer/filter.rs` implements rsync's FILTER RULES (wildcards, anchoring,
dir-only, `***`, first match wins, `!` clear) plus per-directory merge files.
Each side filters the tree it walks (`listing::Walker`), so an excluded
directory is never read or hashed:

| Rule | Sender walk | Receiver walk |
|---|---|---|
| `-` exclude | skipped | hidden (so never planned for deletion) unless `delete_excluded` |
| `+` include | kept | kept |
| `P` protect | ignored | hidden, even with `delete_excluded` |
| `: FILE` / `:- FILE` | rules read from FILE in each directory walked, scoped to it | same, from the receiver's own tree |

The planner also re-filters the peer's listing with the global rules
(`Walker::filter_listing`), so a host that predates options cannot get an
excluded path deleted. Backups inside the destination get an automatic
protect rule (`P /<backup_dir>/***` or `P *<suffix>`).

### Acks and `--remove-source-files`

A sender removes a source file only after the receiver's `FileAck { success:
true }` for it. `progress::AckTracker` wraps the progress reporter and records
confirmations from every ack path, including the delta sender's reader task.
The sync-pull host reads acks until the client's `Done` instead of counting
them: the delta reader may already have consumed some.

### Dry-run pull and old helpers

Before v3 the privsep `sync-send` helper always planned with `dry_run =
false`, so `hop sync -n host:dir ./` transferred for real when the daemon ran
as root. The helper now takes `--dry-run`, and the client answers a plan it
asked to dry-run with `PlanAck { proceed: host_dry_run }`: a host that ignored
the flag gets `proceed: false` and sends nothing.

#### Features Version

`features_version` gates the listing encoding. Each side sends its own value and
reads the peer's, so both independently compute `min(ours, theirs)` — no extra
wire field is needed (bincode ignores `#[serde(default)]`, so existing messages
must never grow fields).

| Version | Listing encoding |
|---|---|
| `1` | Single uncompressed `FileList` / `TransferPlan` frame |
| `2` | zstd-compressed `FileListChunk` / `TransferPlanChunk` batches of `LIST_CHUNK_ENTRIES` (5,000) |
| `3` | as `2`, plus one `Options` message from the client after negotiation |

Version 1 caps a transfer at whatever fits in one frame: `MAX_FRAME_LEN` is
16 MiB, roughly 140k entries. Past that the receiver rejects the frame and the
sender sees only a broken pipe. A Rust checkout with its `target/` directory
reaches this easily. Version 2 bounds frame size for any tree.

Readers accept **both** encodings regardless of what was negotiated, so a version
mismatch degrades to working rather than `expected FileList, got FileListChunk`.
The privsep transfer helper receives the negotiated value via
`--features-version` (default `1`).

## TransferMsg Enum

See [Architecture & Protocol](architecture.md) for the full `TransferMsg` definition. Key message flows:

### Copy Push (client -> host)

```
Client                          Host
  |-- FileHeader(path,size) -->  |
  |-- FileData(chunk)       -->  |  (repeat)
  |-- FileEnd               -->  |
  |<-- FileAck(path,ok)     ---|
  |-- Done                  -->  |
```

### Sync Push

```
Client                          Host
  |-- FileList(entries)     -->  |  (client's listing)
  |<-- FileList(entries)    ---|  (host's listing)
  |  (compute_sync_plan)        |
  |-- TransferPlan(...)     -->  |
  |<-- PlanAck { proceed }  ---|
  |-- FileHeader/Data/End   -->  |  (send changed files)
  |<-- FileAck              ---|
  |-- Done                  -->  |
```

At `features_version >= 2` each `FileList` / `TransferPlan` above is instead a
run of compressed `FileListChunk` / `TransferPlanChunk` messages, the final one
carrying `last: true`. An empty listing still sends exactly one terminating
chunk — otherwise the reader would block waiting for `last`.

## Back-pressure: draining acks mid-send

The host acks every file **inline** as it lands (`receiver::receive_files` →
`send_ack`). The client therefore MUST read that reverse stream *while* it is
still sending, not only after. If it does not, the host's un-read `FileAck`s
accumulate in the client's per-stream QUIC receive window
(`STREAM_RWND` in `net/mod.rs`, ~1.25 MB ≈ 11–13k acks); once it fills, the host
blocks writing the next ack, stops reading file data, and both sides park until
the helper's 600 s idle watchdog kills the session. This is a silent hang, not
an error — the client just freezes partway through a large tree.

Every push path guards against this the same way:

| Path | Guard |
|---|---|
| `client_push_copy` (copy push) | send in `BATCH_SIZE` (100) chunks, `drain_pending_acks` between batches |
| `client_push_sync_transfer`, non-delta | same batched send + `drain_pending_acks` |
| `client_push_sync_transfer`, delta (`send_files_with_delta`) | a reader task pulls `recv` continuously into an **unbounded** channel; it forwards `BlockSignatures` to the main loop and drains `FileAck`s straight to the progress reporter, so it never has to stop reading |

The delta reader's channel is unbounded on purpose: a bounded one lets the reader
block once the main loop is busy sending a large file, which reintroduces the
same deadlock a burst of trailing acks (or up-front signatures) can trigger.

Regression coverage: `sync_push_large_tree_no_deadlock` and
`sync_push_delta_then_many_small_no_deadlock` in `transfer/mod.rs` run a full
roundtrip over an 8 KiB duplex and fail (via timeout) if either guard regresses.

## Delta Algorithm

Implemented in `crates/hop-core/src/transfer/delta.rs`. An rsync-style block-matching algorithm that minimizes data transfer for files that have partially changed.

### Overview

1. **Receiver** computes per-block signatures of the existing file
2. **Sender** rolls through the new file, matching blocks against signatures
3. **Sender** emits `DeltaOp` stream: `CopyBlock` (reuse old block) or `Literal` (new data)
4. **Receiver** reconstructs the new file from old file blocks + literal data

### Rolling Checksum (Adler32-variant)

```rust
pub struct RollingChecksum {
    a: u32,   // Sum of bytes
    b: u32,   // Weighted sum
    count: usize,
}
```

- `update(data)`: compute checksum of a full block. `a = sum(bytes)`, `b = sum((len-i) * byte)`.
- `roll(old_byte, new_byte)`: O(1) update when sliding window by one byte.
- `digest()`: returns `(b << 16) | (a & 0xffff)`.

### Block Signature Computation

```rust
pub fn compute_block_signatures(path: &Path, block_size: usize) -> Result<Vec<BlockSignature>>
```

For each block of the existing file, computes:
- `rolling: u32` -- Adler32-variant rolling checksum
- `strong: u64` -- xxHash3-64 of the block data
- `index: u32` -- sequential block index

### Delta Computation

```rust
pub fn compute_delta(new_file_path, signatures, block_size) -> Result<Vec<DeltaOperation>>
```

Algorithm:

1. Build a `HashMap<u32, Vec<(u64, u32)>>` from rolling checksum to `(strong_hash, block_index)`.
2. Initialize rolling checksum on first `block_size` bytes of new file.
3. At each position:
   - If `rolling.digest()` matches a signature's rolling hash:
     - Compute strong hash (xxh3-64) of the window
     - If strong hash matches: emit `CopyBlock { index }`, advance by `block_size`, reinitialize rolling checksum
   - If no match: emit byte to literal buffer, advance by 1, roll the checksum forward
4. Flush remaining bytes as `Literal`.
5. Files smaller than `block_size`: all `Literal`.
6. Empty signatures (new file to old): all `Literal`.

### Reconstruction

```rust
pub fn reconstruct_file(old_path, output_path, ops, block_size) -> Result<u64>
```

Reads old file into memory, applies operations sequentially:
- `CopyBlock { index }`: write `old_data[index*block_size..(index+1)*block_size]`
- `Literal(data)`: write literal bytes

### Constants

```rust
const DELTA_BLOCK_SIZE: usize  = 64 * 1024;   // 64 KiB (same as TRANSFER_CHUNK_SIZE)
const DELTA_MIN_FILE_SIZE: u64 = 64 * 1024;   // Don't bother with delta for small files
```

## Negotiation

`crates/hop-core/src/transfer/negotiation.rs` defines session parameters.

### NegotiatedParams

```rust
pub struct NegotiatedParams {
    pub compression: Option<Compression>,  // Zstd { level: i32 }
    pub max_chunk_size: usize,
    pub features_version: u32,             // min(ours, peer's)
}
```

Factory methods:
- `legacy()`: no compression, 64 KiB chunks, features version 1 (hop/0)
- `v1_default()`: zstd level 3, 1 MiB max chunk, features version 1 (hop/1+)
- `from_negotiated(compression, chunk_size, zstd_level, peer_features_version)`: from wire values, chunk size clamped to `[MIN_CHUNK_SIZE, MAX_CHUNK_SIZE]` and features version clamped to `TRANSFER_FEATURES_VERSION`

`chunked_listing()` returns `features_version >= 2` — the single switch deciding
which listing encoding the writers emit.

### Adaptive Chunk Sizing

```rust
pub struct ChunkSizer {
    current_size: usize,
    min_size: usize,       // MIN_CHUNK_SIZE (64 KiB)
    max_size: usize,       // up to MAX_CHUNK_SIZE (1 MiB)
    bytes_since_check: u64,
    last_check: Instant,
}
```

Re-evaluates every 2 MiB of data:
- Measures throughput in MB/s over the interval
- Scales chunk size: at 10 MB/s use 128 KiB, at 100 MB/s use 1 MiB
- **Dampened shrinks**: never drops below 50% of current size in one step to prevent oscillation from transient jitter

## Listing

`crates/hop-core/src/transfer/listing.rs` provides directory walking and sync comparison.

### walk_directory()

```rust
pub fn walk_directory(root: &Path) -> Result<Vec<FileEntry>>
```

- Recursively walks the directory tree
- Returns `FileEntry` structs with paths relative to `root`
- Computes `content_hash` (xxh3-64) for regular files, `None` for dirs/symlinks
- Sorts entries by path for deterministic ordering
- Gracefully skips unreadable directories (macOS TCC, permission denied) with a warning

### Sync Plan Computation

`compute_sync_plan_with(source, dest, delete, opts)` compares source and destination file lists (`compute_sync_plan` = default options):
- Files with matching path + size + mtime + content_hash: skip
- Files present in source but not destination: send
- Files present in destination but not source: delete (if `delete_extraneous`)
- Changed files (different size, mtime, or content_hash): send
- Delta candidates: existing files >= `DELTA_MIN_FILE_SIZE` that are present on both sides
- Selection options: `size_only` stops at the size check, `ignore_times` sends everything, `update` skips files newer on the receiver, `existing` / `ignore_existing` restrict by presence on the receiver, `max_size` / `min_size` skip regular files (still part of the source, so never deleted), `whole_file` empties the delta candidates, `max_delete` truncates deletions and records `deletes_withheld`
- Symlinks with no hash compare by target and mtime

## Helper: Privilege Separation

`crates/hop-core/src/transfer/helper.rs` implements the privilege-separated transfer model.

### proxy_via_helper()

```rust
pub async fn proxy_via_helper(
    quic_send, quic_recv, dest, username, params, mode
) -> Result<()>
```

Spawns a child process running as the target user:

1. Build command: `hop __transfer-helper --mode <mode> --dest <path> [--compression zstd:level] --chunk-size <size>`
2. Spawn as the target user:
   - **macOS**: wrap in `/usr/bin/login -fpq <user> <hop-exe> <args>`. `login` sets up a full user session (fresh audit session id via `setaudit_addr`, `setlogin`, PAM) before exec'ing hop. A bare `setuid` from launchd's root audit session is not sufficient — macOS denies filesystem access to user-owned files without a proper user audit session, even when POSIX permissions would allow it. `-q` suppresses the "Last login" banner that would otherwise corrupt stdout IPC framing.
   - **Linux**: spawn directly with `.uid(uid).gid(gid)` and a `pre_exec` hook that calls `initgroups()` for supplementary groups. Linux has no audit-session axis, so this is sufficient.
3. Bidirectional proxy: `quic_recv -> child stdin`, `child stdout -> quic_send`. Uses `select!` so that the session tears down as soon as the helper's stdout closes, rather than waiting on `quic_recv` (which would stall for the full watchdog timeout when the helper exits early).
4. Wait for child exit; fail if non-zero

### Helper Modes

| Mode | Function |
|---|---|
| `receive` | `serve_receive` |
| `send` | `serve_send` (single file) |
| `send-recursive` | `serve_send` (directory tree) |
| `sync-receive` | `serve_sync_receive` |
| `sync-send` | `serve_sync_send` |
| `sync-send-delete` | `serve_sync_send` with `delete_extraneous` |

`--dry-run` passes the client's dry-run flag to `sync-send`. At features
version >= 3 the helper first reads the replayed `Options` message from stdin.

### Entry Point

`run_transfer_helper()` runs in the child process. It reads from stdin (pipe from parent) and writes to stdout (pipe to parent), using the same transfer protocol as direct QUIC streams.

## Sender

`crates/hop-core/src/transfer/sender.rs` streams files over a QUIC stream.

```rust
pub async fn send_files(send, base_dir, files, progress, params) -> Result<u64>
```

For each `FileEntry`:
- **Symlinks**: `CreateSymlink { path, target }`
- **Directories**: `CreateDirectory(DirEntry { path, mode, mtime })`
- **Regular files**: `FileHeader` -> `FileData` chunks -> `FileEnd`

File data is read in chunks sized by `ChunkSizer`, optionally zstd-compressed. A reusable read buffer is allocated once at max chunk size. With `--bwlimit`, every data chunk and delta literal is paced through `NegotiatedParams::throttle` (a shared `RateLimiter`).

## Receiver

`crates/hop-core/src/transfer/receiver.rs` writes received files to disk.

```rust
pub async fn receive_files(send, recv, dest_dir, progress, params) -> Result<u64>
```

- Writes each file to a temp file, then renames atomically for crash safety
- With `--backup`, moves the file being replaced (or deleted) to its backup path first
- `rename_single_file` (local-only option) writes the one top-level file under the destination's name (`hop cp f host:newname`, `hop cp host:f ./newname`)
- Sets file permissions (`mode`) and modification time (`mtime`) after write
- Path traversal protection via `safe_join()` -- rejects `..` components
- Sends `FileAck { path, success, error }` for each completed file/directory/delete
- Handles `CreateDirectory`, `CreateSymlink`, `DeletePath`, and delta reconstruction

## Hashing

`crates/hop-core/src/transfer/hashing.rs` provides content hashing for sync comparison.

```rust
pub fn hash_file_content(path: &Path) -> Result<u64>
```

Uses xxHash3-64 in streaming mode (64 KiB read buffer) to hash file contents without loading the entire file into memory. The hash is stored in `FileEntry.content_hash` for sync comparison.

*Last updated: v0.9.40 (transfer features v3)*
