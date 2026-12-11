# rsync / scp parity

What `hop sync` (rsync-style) and `hop cp` (scp-style) support compared with
rsync and scp. Flags keep their rsync/scp names so scripts and agents can reuse
what they already know. See [CLI reference](cli-reference.md#transfer) for usage.

Legend: **yes** = supported, **always** = hop does this by default (flag
accepted as a no-op), **n/a** = does not apply to hop's model, **(Planned)** =
not built yet.

## Filtering

| rsync | hop sync | hop cp | Notes |
|---|---|---|---|
| `--exclude` / `--include` | yes | yes | rsync pattern rules, command-line order, first match wins |
| `--exclude-from` / `--include-from` | yes | yes | `-` reads stdin; `+ `/`- ` prefixes honoured |
| `--filter` / `-f` | yes | yes | `-`, `+`, `P`, `: FILE`, `:- FILE`, `. FILE`, `!` |
| `--filter=':- .gitignore'` | yes | yes | gitignore conventions: `!` re-includes, inner `/` anchors |
| `-F` / `-FF` | yes | yes | per-directory `.rsync-filter` |
| `-C` / `--cvs-exclude` | yes | `--cvs-exclude` | `hop cp -C` is scp's compression flag (no-op) |
| `--delete-excluded` | yes | n/a | |
| `--files-from` | yes | yes | listed directories are sent recursively (rsync needs `-r` for that) |
| `--max-size` / `--min-size` | yes | yes | |
| risk/hide/show rules, `--filter` modifiers (`-/`, `+!`, ...) | (Planned) | (Planned) | |

## Choosing what to send

| rsync | hop sync | Notes |
|---|---|---|
| `-c` / `--checksum` | always | contents are always hashed (xxh3) |
| `--size-only` | yes | |
| `-I` / `--ignore-times` | yes | |
| `-u` / `--update` | yes | |
| `--existing` / `--ignore-existing` | yes | |
| `-W` / `--whole-file` | yes | |
| `--max-delete` | yes | warns instead of rsync's exit code 25 |
| `--delete` | yes | |
| `--delete-before/-during/-after/-delay` | yes (timing ignored) | hop always deletes after sending |
| `--modify-window` | (Planned) | |
| `--compare-dest` / `--copy-dest` / `--link-dest` | (Planned) | |
| `--fuzzy` | (Planned) | |

## Safety

| rsync | hop | Notes |
|---|---|---|
| `-n` / `--dry-run` | yes | also fixed: a dry-run *pull* through the privsep helper used to transfer for real |
| `-b` / `--backup`, `--backup-dir`, `--suffix` | yes (cp + sync) | covers replaced and deleted files; an in-tree backup dir is protected from `--delete` |
| `--remove-source-files` | yes (cp + sync) | only after the receiver acknowledges the file; refused on a read-only sandbox |
| `--partial` / `--partial-dir` / `--append` / `--inplace` | (Planned) | an interrupted large file restarts (the delta pass reuses what the old copy had) |
| `--delay-updates` / `--temp-dir` | (Planned) | each file is already written to a temp name and renamed |

## Files, links and metadata

| rsync / scp | hop | Notes |
|---|---|---|
| `-r` / `-a` / `-t` / `-p` / scp `-p` | always | sync is recursive; mode and mtime are kept |
| `-l` (keep symlinks) | always | links that escape the destination are refused |
| `-L` / `--copy-links` | yes | loops and dangling links are skipped with a warning |
| `-x` / `--one-file-system` | yes | |
| `-o` / `-g` / `--chown` / `--usermap` / `--numeric-ids` | n/a | the privsep helper writes as the bound user, so files are owned by that user |
| `-D` (devices, specials) | n/a | |
| `-H` (hard links) | (Planned) | linked files are sent as separate copies |
| `-A` (ACLs) / `-X` (xattrs) | (Planned) | |
| `--chmod` | (Planned) | |
| `--sparse` / `--preallocate` | (Planned) | |
| `-R` / `--relative` | (Planned) | |
| `--copy-unsafe-links` / `--safe-links` | always safe | unsafe links are skipped, not copied |

## Endpoints and paths

| rsync / scp | hop | Notes |
|---|---|---|
| several sources | yes (cp + sync) | sync refuses `--delete` when sources merge into one destination |
| trailing `/` = contents | yes (cp + sync) | |
| scp `file host:newname` | yes | needs a host that speaks transfer features v3; older hosts put it in `newname/` |
| scp `host:file ./newname` | yes | |
| remote glob (`scp 'host:*.log' .`) | yes (cp) | last path component only |
| remote to remote (`scp -3`) | yes (cp + sync) | relayed through a local scratch dir; `--remove-source-files` refused |
| `--mkpath` | always | missing destination directories are created |
| `-e` / `--rsync-path` / scp `-P`/`-i`/`-o`/`-J` | n/a | hop dials by node id over its own transport |

## Throughput and output

| rsync / scp | hop | Notes |
|---|---|---|
| `-z` / scp `-C` | always | zstd, negotiated |
| `--compress-level` / `--skip-compress` | (Planned) | |
| `--bwlimit` / scp `-l` | yes | rsync units (KiB/s) for `--bwlimit`, Kbit/s for `hop cp -l` |
| `--timeout` / `--contimeout` | (Planned) | a stalled peer is detected by hop's own deadlines |
| `-P` / `--progress` / `--info=progress2` | always | |
| `-i` / `--itemize-changes` | yes (sync) | |
| `--stats` | yes (sync) | |
| `-q` | yes | |
| `-v` | yes | global log verbosity |
| `--out-format` / `--log-file` | (Planned) | use `--json` for machine-readable summaries |
| batch mode (`--write-batch`), `--iconv`, `--daemon` | n/a | |

## Compatibility

Options travel to the host in a `TransferMsg::Options` message (transfer
features v3). Against an older host, options the client can apply alone keep
working (push-side filters, selection, `-L`, `-x`, `--bwlimit`,
`--remove-source-files`, pull-side backups). Options that need the host
(pull-side filters and selection, push-side backups and `-W`) fail with an
"upgrade hop on the host" error instead of being silently ignored.

*Last updated: v0.9.40*
