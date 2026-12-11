//! Directory walking and sync comparison logic.

use std::collections::{HashMap, HashSet};
use std::path::Path;
use std::time::UNIX_EPOCH;

use anyhow::{Context, Result};

use crate::proto::{FileEntry, DELTA_MIN_FILE_SIZE};
use super::filter::{FilterSet, MergeFrame, Side};
use super::hashing;
use super::options::{FilesFrom, TransferOptions};

/// Recursively walk a directory and return a flat list of entries with paths
/// relative to `root`. Computes content hashes for regular files.
pub fn walk_directory(root: &Path) -> Result<Vec<FileEntry>> {
    Walker::default().walk(root)
}

/// A directory walker that applies transfer options while it walks, so an
/// excluded tree (a `target/` or `node_modules/`) is never read or hashed.
#[derive(Debug, Clone)]
pub struct Walker {
    pub filters: FilterSet,
    pub files_from: Option<FilesFrom>,
    pub side: Side,
    pub delete_excluded: bool,
    /// `-L`: follow symlinks (sender only).
    pub copy_links: bool,
    /// `-x`: list a mount point but do not descend into it.
    pub one_file_system: bool,
}

impl Default for Walker {
    fn default() -> Self {
        Self {
            filters: FilterSet::default(),
            files_from: None,
            side: Side::Sender,
            delete_excluded: false,
            copy_links: false,
            one_file_system: false,
        }
    }
}

impl Walker {
    /// Walk `root`, returning entries sorted by path.
    pub fn walk(&self, root: &Path) -> Result<Vec<FileEntry>> {
        let mut entries = Vec::new();
        let root = root
            .canonicalize()
            .with_context(|| format!("cannot resolve path: {}", root.display()))?;
        let root_dev = device_of(&root);
        let mut frames = Vec::new();
        let mut visited = HashSet::new();
        visited.insert(root.clone());
        self.walk_recursive(&root, "", root_dev, &mut frames, &mut visited, &mut entries)?;
        entries.sort_by(|a, b| a.path.cmp(&b.path));
        Ok(entries)
    }

    /// Whether `path` should be left out. `frames` are the per-directory
    /// merge rules in effect.
    fn skip(&self, path: &str, is_dir: bool, frames: &[MergeFrame]) -> bool {
        if let Some(ff) = &self.files_from
            && !ff.contains(path)
        {
            return true;
        }
        self.filters.excluded(path, is_dir, self.side, self.delete_excluded, frames)
    }

    /// Drop entries of a listing walked elsewhere (by a peer that may not
    /// have applied these rules). Per-directory merge files are not visible
    /// here, so only the global rules apply. An excluded directory takes its
    /// contents with it.
    pub fn filter_listing(&self, entries: Vec<FileEntry>) -> Vec<FileEntry> {
        if self.filters.is_empty() && self.files_from.is_none() {
            return entries;
        }
        let mut dropped_dirs: Vec<String> = Vec::new();
        let mut out = Vec::with_capacity(entries.len());
        // Entries are path-sorted, so a directory precedes its contents.
        let mut sorted = entries;
        sorted.sort_by(|a, b| a.path.cmp(&b.path));
        for e in sorted {
            if dropped_dirs.iter().any(|d| e.path.strip_prefix(d.as_str()).is_some_and(|r| r.starts_with('/'))) {
                continue;
            }
            let is_dir = e.is_dir && !e.is_symlink;
            if self.skip(&e.path, is_dir, &[]) {
                if is_dir {
                    dropped_dirs.push(e.path.clone());
                }
                continue;
            }
            out.push(e);
        }
        out
    }

    #[allow(clippy::too_many_arguments)]
    fn walk_recursive(
        &self,
        current: &Path,
        current_rel: &str,
        root_dev: Option<u64>,
        frames: &mut Vec<MergeFrame>,
        visited: &mut HashSet<std::path::PathBuf>,
        entries: &mut Vec<FileEntry>,
    ) -> Result<()> {
        let read_dir = match std::fs::read_dir(current) {
            Ok(rd) => rd,
            Err(e) => {
                // Skip directories we can't read (macOS TCC restrictions, permission
                // denied, etc.) rather than aborting the entire walk.
                tracing::warn!("skipping unreadable directory {}: {e}", current.display());
                return Ok(());
            }
        };

        // Per-directory merge files (`:- .gitignore`) found here apply to
        // this directory and everything below it.
        let pushed = if self.filters.has_dir_merge() {
            let new = self.filters.frames_for_dir(current, current_rel);
            let n = new.len();
            frames.extend(new);
            n
        } else {
            0
        };

        for entry in read_dir {
            let entry = match entry {
                Ok(e) => e,
                Err(e) => {
                    tracing::warn!("skipping entry in {}: {e}", current.display());
                    continue;
                }
            };
            let full_path = entry.path();
            let name = entry.file_name().to_string_lossy().to_string();
            let rel_path = if current_rel.is_empty() {
                name
            } else {
                format!("{current_rel}/{name}")
            };

            let symlink_meta = match std::fs::symlink_metadata(&full_path) {
                Ok(m) => m,
                Err(e) => {
                    tracing::warn!("skipping {}: {e}", full_path.display());
                    continue;
                }
            };
            let mut is_symlink = symlink_meta.file_type().is_symlink();
            let mut metadata = symlink_meta;
            if is_symlink && self.copy_links {
                // -L: describe what the link points at.
                match std::fs::metadata(&full_path) {
                    Ok(m) => {
                        metadata = m;
                        is_symlink = false;
                    }
                    Err(e) => {
                        tracing::warn!("skipping dangling symlink {}: {e}", full_path.display());
                        continue;
                    }
                }
            }
            let is_dir = metadata.is_dir() && !is_symlink;

            if self.skip(&rel_path, is_dir, frames) {
                continue;
            }

            let symlink_target = if is_symlink {
                std::fs::read_link(&full_path)
                    .ok()
                    .map(|p| p.to_string_lossy().to_string())
            } else {
                None
            };

            let mtime = metadata
                .modified()
                .unwrap_or(UNIX_EPOCH)
                .duration_since(UNIX_EPOCH)
                .unwrap_or_default()
                .as_secs();

            let mode = file_mode(&metadata);

            // Compute content hash for regular files (not dirs/symlinks)
            let content_hash = if metadata.is_file() && !is_symlink {
                hashing::hash_file_content(&full_path).ok()
            } else {
                None
            };

            entries.push(FileEntry {
                path: rel_path.clone(),
                size: if metadata.is_file() && !is_symlink {
                    metadata.len()
                } else {
                    0
                },
                mtime,
                mode,
                is_dir,
                is_symlink,
                symlink_target,
                content_hash,
            });

            if is_dir {
                if self.one_file_system && root_dev.is_some() && device_of(&full_path) != root_dev {
                    continue; // -x: list the mount point, don't enter it
                }
                if self.copy_links {
                    // Following links can loop (a -> ..); enter each real
                    // directory once.
                    let Ok(canon) = full_path.canonicalize() else { continue };
                    if !visited.insert(canon) {
                        tracing::warn!("skipping symlink loop at {}", full_path.display());
                        continue;
                    }
                }
                self.walk_recursive(&full_path, &rel_path, root_dev, frames, visited, entries)?;
            }
        }

        frames.truncate(frames.len() - pushed);
        Ok(())
    }
}

#[cfg(unix)]
fn device_of(path: &Path) -> Option<u64> {
    use std::os::unix::fs::MetadataExt;
    std::fs::metadata(path).ok().map(|m| m.dev())
}

#[cfg(not(unix))]
fn device_of(_path: &Path) -> Option<u64> {
    None
}

#[cfg(unix)]
fn file_mode(metadata: &std::fs::Metadata) -> u32 {
    use std::os::unix::fs::PermissionsExt;
    metadata.permissions().mode()
}

#[cfg(not(unix))]
fn file_mode(_metadata: &std::fs::Metadata) -> u32 {
    0o644
}

/// Public wrapper for getting file mode from metadata.
pub fn file_mode_from_metadata(metadata: &std::fs::Metadata) -> u32 {
    file_mode(metadata)
}

/// Result of comparing source and destination file lists for sync.
pub struct SyncPlan {
    /// Files that need to be transferred (new or changed).
    pub files_to_send: Vec<FileEntry>,
    /// Paths to delete on the destination (only populated when delete_extraneous is true).
    pub files_to_delete: Vec<String>,
    /// Files existing on both sides that are candidates for delta transfer
    /// (both sizes >= DELTA_MIN_FILE_SIZE and content differs).
    pub delta_candidates: Vec<String>,
    /// Deletions left out because of `--max-delete`.
    pub deletes_withheld: usize,
}

/// Compare source and destination file listings to determine what needs to be
/// transferred, with default options.
pub fn compute_sync_plan(
    source: &[FileEntry],
    dest: &[FileEntry],
    delete_extraneous: bool,
) -> SyncPlan {
    compute_sync_plan_with(source, dest, delete_extraneous, &TransferOptions::default())
}

/// Compare source and destination file listings to determine what needs to be
/// transferred.
///
/// Default comparison for files existing on both sides:
/// 1. Size differs → transfer
/// 2. Both have content_hash → compare hash (skip if equal even with different mtime)
/// 3. Fallback → compare mtime
///
/// `opts` selection flags change that the way their rsync namesakes do:
/// `--size-only` stops at (1), `--ignore-times` always transfers, `-u` skips
/// files newer on the receiver, `--existing` / `--ignore-existing` restrict to
/// files that do / do not exist there, `--max-size` / `--min-size` skip
/// regular files outside the range (they are still part of the source, so
/// never deleted), `-W` disables delta, `--max-delete` caps deletions.
pub fn compute_sync_plan_with(
    source: &[FileEntry],
    dest: &[FileEntry],
    delete_extraneous: bool,
    opts: &TransferOptions,
) -> SyncPlan {
    let dest_map: HashMap<&str, &FileEntry> = dest.iter().map(|e| (e.path.as_str(), e)).collect();
    let source_map: HashMap<&str, &FileEntry> =
        source.iter().map(|e| (e.path.as_str(), e)).collect();

    let mut files_to_send = Vec::new();
    let mut delta_candidates = Vec::new();

    for src_entry in source {
        let dst = dest_map.get(src_entry.path.as_str());
        if src_entry.is_dir {
            // Directories are always created (cheap to send as CreateDirectory),
            // except that --existing creates nothing new.
            if !(opts.existing && dst.is_none()) {
                files_to_send.push(src_entry.clone());
            }
            continue;
        }
        if !src_entry.is_symlink
            && (opts.max_size.is_some_and(|m| src_entry.size > m)
                || opts.min_size.is_some_and(|m| src_entry.size < m))
        {
            continue;
        }
        let Some(dst) = dst else {
            // File only on source — needs transfer
            if !opts.existing {
                files_to_send.push(src_entry.clone());
            }
            continue;
        };
        if opts.ignore_existing {
            continue;
        }
        if opts.update && dst.mtime > src_entry.mtime {
            continue;
        }
        let both_big = src_entry.size >= DELTA_MIN_FILE_SIZE && dst.size >= DELTA_MIN_FILE_SIZE;
        let changed = if opts.ignore_times || src_entry.size != dst.size {
            true
        } else if opts.size_only {
            false
        } else if let (Some(src_hash), Some(dst_hash)) = (src_entry.content_hash, dst.content_hash) {
            // If hashes match, skip (even if mtime differs)
            src_hash != dst_hash
        } else if src_entry.is_symlink || dst.is_symlink {
            src_entry.symlink_target != dst.symlink_target || src_entry.mtime != dst.mtime
        } else {
            // Fallback: mtime comparison
            src_entry.mtime != dst.mtime
        };
        if changed {
            files_to_send.push(src_entry.clone());
            if both_big && !opts.whole_file && !src_entry.is_symlink {
                delta_candidates.push(src_entry.path.clone());
            }
        }
    }

    let mut files_to_delete = Vec::new();
    let mut deletes_withheld = 0;
    if delete_extraneous {
        for dst_entry in dest {
            if !source_map.contains_key(dst_entry.path.as_str()) {
                files_to_delete.push(dst_entry.path.clone());
            }
        }
        // Delete deepest paths first (children before parents)
        files_to_delete.sort_by(|a, b| b.len().cmp(&a.len()).then_with(|| b.cmp(a)));
        if let Some(max) = opts.max_delete {
            let max = max as usize;
            if files_to_delete.len() > max {
                deletes_withheld = files_to_delete.len() - max;
                files_to_delete.truncate(max);
            }
        }
    }

    SyncPlan {
        files_to_send,
        files_to_delete,
        delta_candidates,
        deletes_withheld,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn file_entry(path: &str, size: u64, mtime: u64, hash: Option<u64>) -> FileEntry {
        FileEntry {
            path: path.to_string(),
            size,
            mtime,
            mode: 0o644,
            is_dir: false,
            is_symlink: false,
            symlink_target: None,
            content_hash: hash,
        }
    }

    fn dir_entry(path: &str) -> FileEntry {
        FileEntry {
            path: path.to_string(),
            size: 0,
            mtime: 1000,
            mode: 0o755,
            is_dir: true,
            is_symlink: false,
            symlink_target: None,
            content_hash: None,
        }
    }

    #[test]
    fn empty_source_and_dest() {
        let plan = compute_sync_plan(&[], &[], false);
        assert!(plan.files_to_send.is_empty());
        assert!(plan.files_to_delete.is_empty());
        assert!(plan.delta_candidates.is_empty());
    }

    #[test]
    fn new_file_on_source() {
        let source = vec![file_entry("a.txt", 100, 1000, Some(111))];
        let dest = vec![];
        let plan = compute_sync_plan(&source, &dest, false);
        assert_eq!(plan.files_to_send.len(), 1);
        assert_eq!(plan.files_to_send[0].path, "a.txt");
    }

    #[test]
    fn file_only_on_dest_with_delete() {
        let source = vec![];
        let dest = vec![file_entry("old.txt", 100, 1000, None)];
        let plan = compute_sync_plan(&source, &dest, true);
        assert!(plan.files_to_send.is_empty());
        assert_eq!(plan.files_to_delete, vec!["old.txt"]);
    }

    #[test]
    fn file_only_on_dest_without_delete() {
        let source = vec![];
        let dest = vec![file_entry("old.txt", 100, 1000, None)];
        let plan = compute_sync_plan(&source, &dest, false);
        assert!(plan.files_to_delete.is_empty());
    }

    #[test]
    fn identical_files_skipped() {
        let source = vec![file_entry("a.txt", 100, 1000, Some(111))];
        let dest = vec![file_entry("a.txt", 100, 1000, Some(111))];
        let plan = compute_sync_plan(&source, &dest, false);
        assert!(plan.files_to_send.is_empty());
    }

    #[test]
    fn size_differs_triggers_transfer() {
        let source = vec![file_entry("a.txt", 200, 1000, Some(111))];
        let dest = vec![file_entry("a.txt", 100, 1000, Some(222))];
        let plan = compute_sync_plan(&source, &dest, false);
        assert_eq!(plan.files_to_send.len(), 1);
    }

    #[test]
    fn hash_match_skips_even_with_different_mtime() {
        let source = vec![file_entry("a.txt", 100, 2000, Some(111))];
        let dest = vec![file_entry("a.txt", 100, 1000, Some(111))];
        let plan = compute_sync_plan(&source, &dest, false);
        // Same size, same hash → skip (even though mtime differs)
        assert!(plan.files_to_send.is_empty());
    }

    #[test]
    fn hash_differs_triggers_transfer() {
        let source = vec![file_entry("a.txt", 100, 1000, Some(111))];
        let dest = vec![file_entry("a.txt", 100, 1000, Some(222))];
        let plan = compute_sync_plan(&source, &dest, false);
        assert_eq!(plan.files_to_send.len(), 1);
    }

    #[test]
    fn no_hash_falls_back_to_mtime() {
        // Same size, no hashes, different mtime → transfer
        let source = vec![file_entry("a.txt", 100, 2000, None)];
        let dest = vec![file_entry("a.txt", 100, 1000, None)];
        let plan = compute_sync_plan(&source, &dest, false);
        assert_eq!(plan.files_to_send.len(), 1);
    }

    #[test]
    fn no_hash_same_mtime_skipped() {
        let source = vec![file_entry("a.txt", 100, 1000, None)];
        let dest = vec![file_entry("a.txt", 100, 1000, None)];
        let plan = compute_sync_plan(&source, &dest, false);
        assert!(plan.files_to_send.is_empty());
    }

    #[test]
    fn directories_always_sent() {
        let source = vec![dir_entry("subdir")];
        let dest = vec![dir_entry("subdir")];
        let plan = compute_sync_plan(&source, &dest, false);
        assert_eq!(plan.files_to_send.len(), 1);
        assert!(plan.files_to_send[0].is_dir);
    }

    #[test]
    fn delta_candidate_large_files_both_sides() {
        let big = 128 * 1024; // > DELTA_MIN_FILE_SIZE (64 KiB)
        let source = vec![file_entry("big.bin", big as u64, 2000, Some(111))];
        let dest = vec![file_entry("big.bin", big as u64, 1000, Some(222))];
        let plan = compute_sync_plan(&source, &dest, false);
        assert_eq!(plan.files_to_send.len(), 1);
        assert_eq!(plan.delta_candidates, vec!["big.bin"]);
    }

    #[test]
    fn delta_candidate_not_for_small_files() {
        let small = 1024u64; // < DELTA_MIN_FILE_SIZE
        let source = vec![file_entry("small.txt", small, 2000, None)];
        let dest = vec![file_entry("small.txt", small, 1000, None)];
        let plan = compute_sync_plan(&source, &dest, false);
        assert_eq!(plan.files_to_send.len(), 1);
        assert!(plan.delta_candidates.is_empty());
    }

    #[test]
    fn delete_order_deepest_first() {
        let source = vec![];
        let dest = vec![
            dir_entry("a"),
            file_entry("a/b/c.txt", 10, 1000, None),
            dir_entry("a/b"),
        ];
        let plan = compute_sync_plan(&source, &dest, true);
        // Deepest paths first
        assert_eq!(plan.files_to_delete[0], "a/b/c.txt");
        assert_eq!(plan.files_to_delete[1], "a/b");
        assert_eq!(plan.files_to_delete[2], "a");
    }

    fn plan_with(src: &[FileEntry], dst: &[FileEntry], delete: bool, o: TransferOptions) -> SyncPlan {
        compute_sync_plan_with(src, dst, delete, &o)
    }

    fn sent(p: &SyncPlan) -> Vec<&str> {
        p.files_to_send.iter().map(|e| e.path.as_str()).collect()
    }

    #[test]
    fn update_skips_newer_on_receiver() {
        let src = vec![file_entry("a", 10, 100, Some(1)), file_entry("b", 10, 300, Some(1))];
        let dst = vec![file_entry("a", 10, 200, Some(2)), file_entry("b", 10, 200, Some(2))];
        let p = plan_with(&src, &dst, false, TransferOptions { update: true, ..Default::default() });
        assert_eq!(sent(&p), vec!["b"]);
    }

    #[test]
    fn existing_and_ignore_existing() {
        let src = vec![dir_entry("d"), file_entry("old", 1, 1, Some(1)), file_entry("new", 1, 1, Some(1))];
        let dst = vec![file_entry("old", 1, 1, Some(2))];
        let p = plan_with(&src, &dst, false, TransferOptions { existing: true, ..Default::default() });
        assert_eq!(sent(&p), vec!["old"]);
        let p = plan_with(&src, &dst, false, TransferOptions { ignore_existing: true, ..Default::default() });
        assert_eq!(sent(&p), vec!["d", "new"]);
    }

    #[test]
    fn size_only_and_ignore_times() {
        let src = vec![file_entry("a", 10, 1, Some(1))];
        let dst = vec![file_entry("a", 10, 1, Some(2))];
        assert_eq!(sent(&plan_with(&src, &dst, false, TransferOptions { size_only: true, ..Default::default() })).len(), 0);
        let same = vec![file_entry("a", 10, 1, Some(1))];
        assert_eq!(sent(&plan_with(&src, &same, false, TransferOptions { ignore_times: true, ..Default::default() })), vec!["a"]);
    }

    #[test]
    fn size_limits_skip_but_do_not_delete() {
        let src = vec![file_entry("big", 1000, 1, Some(1)), file_entry("small", 5, 1, Some(1))];
        let dst = vec![file_entry("big", 1, 1, Some(9))];
        let p = plan_with(&src, &dst, true, TransferOptions { max_size: Some(100), ..Default::default() });
        assert_eq!(sent(&p), vec!["small"]);
        assert!(p.files_to_delete.is_empty());
        let p = plan_with(&src, &dst, true, TransferOptions { min_size: Some(100), ..Default::default() });
        assert_eq!(sent(&p), vec!["big"]);
    }

    #[test]
    fn whole_file_disables_delta() {
        let big = DELTA_MIN_FILE_SIZE * 2;
        let src = vec![file_entry("f", big, 1, Some(1))];
        let dst = vec![file_entry("f", big, 1, Some(2))];
        let p = plan_with(&src, &dst, false, TransferOptions { whole_file: true, ..Default::default() });
        assert_eq!(sent(&p), vec!["f"]);
        assert!(p.delta_candidates.is_empty());
    }

    #[test]
    fn max_delete_caps_and_reports() {
        let dst = vec![file_entry("a", 1, 1, None), file_entry("b", 1, 1, None), file_entry("c", 1, 1, None)];
        let p = plan_with(&[], &dst, true, TransferOptions { max_delete: Some(1), ..Default::default() });
        assert_eq!(p.files_to_delete.len(), 1);
        assert_eq!(p.deletes_withheld, 2);
    }

    fn walk_with(root: &Path, o: TransferOptions, side: Side) -> Vec<String> {
        o.walker(side).unwrap().walk(root).unwrap().into_iter().map(|e| e.path).collect()
    }

    #[test]
    fn walker_prunes_excluded_dirs_and_honours_gitignore() {
        let t = tempfile::tempdir().unwrap();
        let r = t.path();
        std::fs::create_dir_all(r.join("src")).unwrap();
        std::fs::create_dir_all(r.join("target/debug")).unwrap();
        std::fs::create_dir_all(r.join("node_modules/x")).unwrap();
        std::fs::write(r.join("src/main.rs"), "x").unwrap();
        std::fs::write(r.join("src/gen.tmp"), "x").unwrap();
        std::fs::write(r.join("target/debug/hop"), "x").unwrap();
        std::fs::write(r.join("node_modules/x/i.js"), "x").unwrap();
        std::fs::write(r.join(".gitignore"), "*.tmp\n").unwrap();
        let o = TransferOptions {
            filters: vec!["- target/".into(), "- node_modules".into(), ":- .gitignore".into()],
            ..Default::default()
        };
        assert_eq!(walk_with(r, o, Side::Sender), vec![".gitignore", "src", "src/main.rs"]);
    }

    #[test]
    fn walker_receiver_protects_excluded_unless_delete_excluded() {
        let t = tempfile::tempdir().unwrap();
        std::fs::write(t.path().join("keep.log"), "x").unwrap();
        std::fs::write(t.path().join("a.txt"), "x").unwrap();
        let o = TransferOptions { filters: vec!["- *.log".into()], ..Default::default() };
        assert_eq!(walk_with(t.path(), o.clone(), Side::Receiver), vec!["a.txt"]);
        let o = TransferOptions { delete_excluded: true, ..o };
        assert_eq!(walk_with(t.path(), o, Side::Receiver), vec!["a.txt", "keep.log"]);
    }

    #[test]
    fn walker_files_from() {
        let t = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(t.path().join("a/b")).unwrap();
        std::fs::write(t.path().join("a/b/f"), "x").unwrap();
        std::fs::write(t.path().join("a/g"), "x").unwrap();
        std::fs::write(t.path().join("h"), "x").unwrap();
        let o = TransferOptions { files_from: Some(vec!["a/b/f".into()]), ..Default::default() };
        assert_eq!(walk_with(t.path(), o, Side::Sender), vec!["a", "a/b", "a/b/f"]);
    }

    #[cfg(unix)]
    #[test]
    fn walker_copy_links_follows_and_survives_loops() {
        let t = tempfile::tempdir().unwrap();
        let r = t.path();
        std::fs::create_dir(r.join("d")).unwrap();
        std::fs::write(r.join("d/f"), "hello").unwrap();
        std::os::unix::fs::symlink("d/f", r.join("link")).unwrap();
        std::os::unix::fs::symlink("..", r.join("d/up")).unwrap();
        std::os::unix::fs::symlink("nowhere", r.join("dangling")).unwrap();
        let plain = Walker::default().walk(r).unwrap();
        assert!(plain.iter().any(|e| e.path == "link" && e.is_symlink));
        let o = TransferOptions { copy_links: true, ..Default::default() };
        let followed = o.walker(Side::Sender).unwrap().walk(r).unwrap();
        let link = followed.iter().find(|e| e.path == "link").unwrap();
        assert!(!link.is_symlink && link.size == 5);
        assert!(!followed.iter().any(|e| e.path == "dangling"));
    }

    #[test]
    fn filter_listing_drops_excluded_dir_contents() {
        let w = TransferOptions { filters: vec!["- build/".into()], ..Default::default() }
            .walker(Side::Receiver)
            .unwrap();
        let listing = vec![dir_entry("build"), file_entry("build/x", 1, 1, None), file_entry("y", 1, 1, None)];
        let kept: Vec<String> = w.filter_listing(listing).into_iter().map(|e| e.path).collect();
        assert_eq!(kept, vec!["y"]);
    }
}
