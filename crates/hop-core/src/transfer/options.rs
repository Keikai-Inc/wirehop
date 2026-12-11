//! Per-transfer options: filters, selection, receiver and sender behaviour.
//!
//! Sent once by the client as [`crate::proto::TransferMsg::Options`] (JSON)
//! when both peers are at transfer features version >= 3. Fields left at their
//! default are omitted on the wire, and the host rejects fields it does not
//! know, so adding an option later never needs a wire bump and an older host
//! refuses rather than silently ignores it.

use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};

use super::filter::{FilterSet, Side};

fn is_false(b: &bool) -> bool {
    !*b
}

/// Options for one transfer. Everything defaults to hop's historical
/// behaviour, so `TransferOptions::default()` is a plain copy or sync.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct TransferOptions {
    // -- Filtering (both sides walk with these) --
    /// rsync filter rules in text form, in command-line order, `. FILE`
    /// merges already expanded by the client.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub filters: Vec<String>,
    /// `--delete-excluded`: excluded files on the receiver are deleted too.
    #[serde(skip_serializing_if = "is_false")]
    pub delete_excluded: bool,
    /// `--files-from`: transfer only these paths (relative to the source
    /// root) plus the directories leading to them.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub files_from: Option<Vec<String>>,

    // -- Selection (whoever computes the sync plan applies these) --
    #[serde(skip_serializing_if = "Option::is_none")]
    pub max_size: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub min_size: Option<u64>,
    /// `-u`: skip files that are newer on the receiver.
    #[serde(skip_serializing_if = "is_false")]
    pub update: bool,
    /// `--existing`: only update files that already exist on the receiver.
    #[serde(skip_serializing_if = "is_false")]
    pub existing: bool,
    /// `--ignore-existing`: skip files that already exist on the receiver.
    #[serde(skip_serializing_if = "is_false")]
    pub ignore_existing: bool,
    /// `--size-only`: a file is unchanged when its size matches.
    #[serde(skip_serializing_if = "is_false")]
    pub size_only: bool,
    /// `-I`: send every file, even unchanged ones.
    #[serde(skip_serializing_if = "is_false")]
    pub ignore_times: bool,
    /// `-W`: never use the delta algorithm.
    #[serde(skip_serializing_if = "is_false")]
    pub whole_file: bool,
    /// `--max-delete`: delete at most this many paths.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub max_delete: Option<u64>,

    // -- Receiver --
    /// `-b`: keep the old copy of a replaced or deleted file.
    #[serde(skip_serializing_if = "is_false")]
    pub backup: bool,
    /// `--backup-dir`: put backups here (relative = under the destination).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub backup_dir: Option<String>,
    /// `--suffix`: backup suffix (default `~`, or none with `--backup-dir`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub suffix: Option<String>,
    /// Copy push of exactly one regular file: if the destination is not an
    /// existing directory, write the file *as* the destination (scp/cp
    /// `file host:newname`).
    #[serde(skip_serializing_if = "is_false")]
    pub dest_may_be_file: bool,

    // -- Sender --
    /// `-L`: send what symlinks point at instead of the links.
    #[serde(skip_serializing_if = "is_false")]
    pub copy_links: bool,
    /// `-x`: do not cross filesystem boundaries.
    #[serde(skip_serializing_if = "is_false")]
    pub one_file_system: bool,
    /// `--bwlimit`, bytes per second.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub bwlimit: Option<u64>,
    /// `--remove-source-files`: delete each sent regular file once the
    /// receiver has acknowledged it.
    #[serde(skip_serializing_if = "is_false")]
    pub remove_source_files: bool,

    // -- Local only (never on the wire) --
    /// Receiver writes the single incoming file under this name.
    #[serde(skip)]
    pub rename_single_file: Option<String>,
    /// Receiver only honors `TransferMsg::DeletePath` when this is true
    /// (sync mode with `--delete` enabled). Never accepted from wire options.
    #[serde(skip)]
    pub allow_delete: bool,
}

impl TransferOptions {
    pub fn is_default(&self) -> bool {
        *self == Self::default()
    }

    pub fn to_wire(&self) -> Result<String> {
        Ok(serde_json::to_string(self)?)
    }

    pub fn from_wire(json: &str) -> Result<Self> {
        let opts: Self = serde_json::from_str(json).map_err(|e| {
            anyhow::anyhow!("this host's hop does not support a requested transfer option ({e}); upgrade hop on the host")
        })?;
        opts.validate()?;
        Ok(opts)
    }

    /// Reject option values that could escape the destination.
    pub fn validate(&self) -> Result<()> {
        if let Some(dir) = &self.backup_dir
            && Path::new(dir).components().any(|c| matches!(c, std::path::Component::ParentDir))
        {
            bail!("--backup-dir must not contain '..'");
        }
        if let Some(s) = &self.suffix
            && (s.contains('/') || s.contains('\\'))
        {
            bail!("--suffix must not contain a path separator");
        }
        if let Some(name) = &self.rename_single_file
            && (name.is_empty() || name.contains('/') || name == "..")
        {
            bail!("invalid destination file name {name:?}");
        }
        // Compile once to surface bad rules before any I/O.
        self.filter_set()?;
        Ok(())
    }

    /// Whether this transfer deletes or moves anything on the *sending* side.
    pub fn writes_on_sender(&self) -> bool {
        self.remove_source_files
    }

    /// The first option that only works when the host understands
    /// [`crate::proto::TransferMsg::Options`] (features version >= 3), for
    /// an error message. `push` = the client sends.
    pub fn needs_host_support(&self, push: bool) -> Option<&'static str> {
        let d = Self::default();
        if push {
            // The client walks, plans and sends; the host only receives.
            if self.backup || self.backup_dir.is_some() || self.suffix.is_some() {
                return Some("--backup");
            }
            if self.whole_file {
                return Some("--whole-file");
            }
            return None;
        }
        // Pull: the host walks, plans and sends.
        let checks: [(&'static str, bool); 15] = [
            ("--exclude/--include/--filter", self.filters != d.filters),
            ("--files-from", self.files_from.is_some()),
            ("--max-size", self.max_size.is_some()),
            ("--min-size", self.min_size.is_some()),
            ("--update", self.update),
            ("--existing", self.existing),
            ("--ignore-existing", self.ignore_existing),
            ("--size-only", self.size_only),
            ("--ignore-times", self.ignore_times),
            ("--whole-file", self.whole_file),
            ("--max-delete", self.max_delete.is_some()),
            ("--copy-links", self.copy_links),
            ("--one-file-system", self.one_file_system),
            ("--bwlimit", self.bwlimit.is_some()),
            ("--remove-source-files", self.remove_source_files),
        ];
        checks.into_iter().find(|(_, set)| *set).map(|(name, _)| name)
    }

    /// The compiled filter rules, with protect rules for in-tree backups.
    pub fn filter_set(&self) -> Result<FilterSet> {
        let mut rules = Vec::new();
        if self.backup || self.backup_dir.is_some() {
            match &self.backup_dir {
                // A relative backup dir lives inside the destination: never
                // delete it, and never treat it as part of the tree.
                Some(dir) if !Path::new(dir).is_absolute() => {
                    rules.push(format!("P /{}/***", dir.trim_matches('/')));
                }
                Some(_) => {}
                None => rules.push(format!("P *{}", self.backup_suffix())),
            }
        }
        rules.extend(self.filters.iter().cloned());
        FilterSet::compile(&rules)
    }

    pub fn backup_suffix(&self) -> String {
        match (&self.suffix, &self.backup_dir) {
            (Some(s), _) => s.clone(),
            (None, Some(_)) => String::new(),
            (None, None) => "~".to_string(),
        }
    }

    /// Where the old copy of `rel` (under `dest_root`) goes, or `None` when
    /// backups are off.
    pub fn backup_path(&self, dest_root: &Path, rel: &str) -> Option<PathBuf> {
        if !self.backup && self.backup_dir.is_none() {
            return None;
        }
        let name = format!("{rel}{}", self.backup_suffix());
        Some(match &self.backup_dir {
            Some(dir) => {
                let dir = Path::new(dir);
                let base = if dir.is_absolute() { dir.to_path_buf() } else { dest_root.join(dir) };
                base.join(name)
            }
            None => dest_root.join(name),
        })
    }

    /// The `--files-from` set, if any.
    pub fn files_from_set(&self) -> Option<FilesFrom> {
        self.files_from.as_ref().map(|list| FilesFrom::new(list))
    }

    /// A walker for `side` configured from these options.
    pub fn walker(&self, side: Side) -> Result<super::listing::Walker> {
        Ok(super::listing::Walker {
            filters: self.filter_set()?,
            files_from: self.files_from_set(),
            side,
            delete_excluded: self.delete_excluded,
            copy_links: self.copy_links && side == Side::Sender,
            one_file_system: self.one_file_system,
        })
    }
}

/// Parsed `--files-from` list.
#[derive(Debug, Clone, Default)]
pub struct FilesFrom {
    listed: HashSet<String>,
    ancestors: HashSet<String>,
}

impl FilesFrom {
    pub fn new(list: &[String]) -> Self {
        let mut listed = HashSet::new();
        let mut ancestors = HashSet::new();
        for raw in list {
            let p = normalize_rel(raw);
            if p.is_empty() {
                continue;
            }
            let mut end = 0;
            while let Some(i) = p[end..].find('/') {
                ancestors.insert(p[..end + i].to_string());
                end += i + 1;
            }
            listed.insert(p);
        }
        Self { listed, ancestors }
    }

    /// Whether `path` is part of the transfer: listed, a directory leading to
    /// a listed path, or inside a listed directory.
    pub fn contains(&self, path: &str) -> bool {
        if self.listed.contains(path) || self.ancestors.contains(path) {
            return true;
        }
        let mut end = 0;
        while let Some(i) = path[end..].find('/') {
            if self.listed.contains(&path[..end + i]) {
                return true;
            }
            end += i + 1;
        }
        false
    }
}

/// Strip `./`, leading and trailing `/` from a listed path.
fn normalize_rel(raw: &str) -> String {
    let mut p = raw.trim();
    while let Some(rest) = p.strip_prefix("./") {
        p = rest;
    }
    p.trim_matches('/').to_string()
}

/// Read a `--files-from` / `--exclude-from` style list: one entry per line,
/// blank lines and `#`/`;` comments skipped. `-` reads stdin.
pub fn read_list_file(path: &str) -> Result<Vec<String>> {
    let text = if path == "-" {
        let mut s = String::new();
        std::io::Read::read_to_string(&mut std::io::stdin(), &mut s)?;
        s
    } else {
        std::fs::read_to_string(path).with_context(|| format!("reading {path}"))?
    };
    Ok(text
        .lines()
        .map(|l| l.trim_end_matches('\r'))
        .filter(|l| !l.trim().is_empty() && !l.starts_with('#') && !l.starts_with(';'))
        .map(str::to_string)
        .collect())
}

/// Parse an rsync `--bwlimit` / `--max-size` style size. A bare number means
/// `default_unit` bytes; suffixes K/M/G (powers of 1024), KB/MB/GB (powers of
/// 1000) and B are accepted, case-insensitively.
pub fn parse_size(s: &str, default_unit: u64) -> Result<u64> {
    let t = s.trim();
    let split = t.find(|c: char| !(c.is_ascii_digit() || c == '.')).unwrap_or(t.len());
    let (num, unit) = t.split_at(split);
    let n: f64 = num.parse().with_context(|| format!("invalid size {s:?}"))?;
    let mult: u64 = match unit.to_ascii_lowercase().as_str() {
        "" => default_unit,
        "b" => 1,
        "k" | "kib" => 1 << 10,
        "m" | "mib" => 1 << 20,
        "g" | "gib" => 1 << 30,
        "kb" => 1_000,
        "mb" => 1_000_000,
        "gb" => 1_000_000_000,
        other => bail!("unknown size unit {other:?} in {s:?}"),
    };
    Ok((n * mult as f64) as u64)
}

/// Simple pacing limiter for `--bwlimit`: callers report bytes written and
/// sleep until the average rate since the start is back under the limit.
#[derive(Debug)]
pub struct RateLimiter {
    bytes_per_sec: u64,
    state: Mutex<(Instant, u64)>,
}

impl RateLimiter {
    pub fn new(bytes_per_sec: u64) -> Arc<Self> {
        Arc::new(Self { bytes_per_sec: bytes_per_sec.max(1), state: Mutex::new((Instant::now(), 0)) })
    }

    pub async fn consume(&self, n: u64) {
        let wait = {
            let mut s = self.state.lock().unwrap_or_else(|e| e.into_inner());
            s.1 += n;
            let due = Duration::from_secs_f64(s.1 as f64 / self.bytes_per_sec as f64);
            due.saturating_sub(s.0.elapsed())
        };
        if wait > Duration::from_millis(1) {
            tokio::time::sleep(wait).await;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_serializes_empty_and_roundtrips() {
        let d = TransferOptions::default();
        assert_eq!(d.to_wire().unwrap(), "{}");
        let o = TransferOptions { filters: vec!["- *.o".into()], update: true, ..Default::default() };
        assert_eq!(TransferOptions::from_wire(&o.to_wire().unwrap()).unwrap(), o);
    }

    #[test]
    fn unknown_fields_are_refused() {
        let err = TransferOptions::from_wire(r#"{"future_option":true}"#).unwrap_err();
        assert!(format!("{err:#}").contains("upgrade hop on the host"));
    }

    #[test]
    fn validation_blocks_escapes() {
        assert!(TransferOptions::from_wire(r#"{"backup_dir":"../x"}"#).is_err());
        assert!(TransferOptions::from_wire(r#"{"suffix":"/x"}"#).is_err());
        assert!(TransferOptions::from_wire(r#"{"filters":["bogus rule"]}"#).is_err());
    }

    #[test]
    fn host_support_requirements() {
        let o = TransferOptions { filters: vec!["- x".into()], ..Default::default() };
        assert_eq!(o.needs_host_support(true), None); // push filters run client-side
        assert!(o.needs_host_support(false).is_some());
        let b = TransferOptions { backup: true, ..Default::default() };
        assert!(b.needs_host_support(true).is_some());
        assert_eq!(b.needs_host_support(false), None); // pull backups are local
    }

    #[test]
    fn backup_paths() {
        let root = Path::new("/d");
        let o = TransferOptions { backup: true, ..Default::default() };
        assert_eq!(o.backup_path(root, "a/b.txt").unwrap(), Path::new("/d/a/b.txt~"));
        let o = TransferOptions { backup: true, backup_dir: Some("old".into()), ..Default::default() };
        assert_eq!(o.backup_path(root, "a/b.txt").unwrap(), Path::new("/d/old/a/b.txt"));
        let o = TransferOptions { backup_dir: Some("/bk".into()), suffix: Some(".1".into()), ..Default::default() };
        assert_eq!(o.backup_path(root, "f").unwrap(), Path::new("/bk/f.1"));
        assert!(TransferOptions::default().backup_path(root, "f").is_none());
    }

    #[test]
    fn files_from_membership() {
        let f = FilesFrom::new(&["./src/main.rs".into(), "docs/".into()]);
        assert!(f.contains("src"));
        assert!(f.contains("src/main.rs"));
        assert!(!f.contains("src/lib.rs"));
        assert!(f.contains("docs"));
        assert!(f.contains("docs/a/b.md"));
        assert!(!f.contains("README.md"));
    }

    #[test]
    fn sizes() {
        assert_eq!(parse_size("100", 1024).unwrap(), 102_400);
        assert_eq!(parse_size("1.5M", 1).unwrap(), 1_572_864);
        assert_eq!(parse_size("2kb", 1).unwrap(), 2_000);
        assert_eq!(parse_size("10B", 1024).unwrap(), 10);
        assert!(parse_size("1x", 1).is_err());
    }
}
