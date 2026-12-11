//! rsync-compatible include/exclude filter rules.
//!
//! Rules are kept in their rsync text form (`- *.o`, `+ /src/`, `P keep/`,
//! `:- .gitignore`) so they cross the wire as plain strings inside
//! [`super::options::TransferOptions`] and each side compiles them itself.
//!
//! Semantics follow rsync's FILTER RULES section:
//!
//! | Pattern | Matches |
//! |---|---|
//! | `foo` (no `/`) | the final path component, at any depth |
//! | `/foo` | `foo` at the transfer root only |
//! | `foo/` | directories only |
//! | `a/b` (inner `/`) | the full path or any trailing run of components |
//! | `*` / `?` / `[a-z]` | any run / any char / a class, never crossing `/` |
//! | `**` | any run, crossing `/` |
//! | `dir/***` | `dir` itself and everything beneath it |
//!
//! The first matching rule wins; a path no rule matches is included. An
//! excluded directory is not descended into, so `--include='*.rs'
//! --exclude='*'` also excludes directories, exactly like rsync.
//!
//! Rule kinds:
//!
//! | Rule | Sender (what is sent) | Receiver (what is protected from `--delete`) |
//! |---|---|---|
//! | `+` include | included | included |
//! | `-` exclude | skipped | hidden from the listing, so never deleted (unless `--delete-excluded`) |
//! | `P` protect | ignored | hidden from the listing, so never deleted, even with `--delete-excluded` |
//!
//! Per-directory merge rules (`: FILE`, `:- FILE`) are read from each side's
//! own tree while walking it. `:- FILE` reads FILE as one exclude pattern per
//! line with gitignore conventions (`#` comments, `!` re-includes, an inner
//! `/` anchors to the file's directory), so `--filter=':- .gitignore'` honours
//! a repository's ignore files.

use std::path::Path;

use anyhow::{Context, Result, bail};

/// Kind of a pattern rule.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RuleKind {
    Include,
    Exclude,
    Protect,
}

/// Which side of a transfer is evaluating the rules.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Side {
    /// Walking the tree whose contents are sent.
    Sender,
    /// Walking the destination tree to decide what may be deleted.
    Receiver,
}

/// Format of a per-directory merge file.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MergeFormat {
    /// Each line is an rsync rule (`- pat`, `+ pat`, ...).
    Rules,
    /// Each line is an exclude pattern, gitignore style (`!` re-includes).
    ExcludeLines,
}

/// rsync's default `--cvs-exclude` list.
pub const CVS_EXCLUDES: &[&str] = &[
    "RCS", "SCCS", "CVS", "CVS.adm", "RCSLOG", "cvslog.*", "tags", "TAGS", ".make.state",
    ".nse_depinfo", "*~", "#*", ".#*", ",*", "_$*", "*$", "*.old", "*.bak", "*.BAK", "*.orig",
    "*.rej", ".del-*", "*.a", "*.olb", "*.o", "*.obj", "*.so", "*.exe", "*.Z", "*.elc", "*.ln",
    "core", ".svn/", ".git/", ".hg/", ".bzr/",
];

/// A compiled wildcard pattern.
#[derive(Debug, Clone)]
pub struct Pattern {
    /// Pattern text without a leading `/`, trailing `/` or trailing `/***`.
    glob: String,
    anchored: bool,
    dir_only: bool,
    /// Match against the whole path (pattern has an inner `/` or `**`) rather
    /// than the final component.
    full_path: bool,
    /// Trailing `/***`: match the directory and everything under it.
    with_contents: bool,
}

impl Pattern {
    /// Compile an rsync pattern.
    pub fn new(raw: &str) -> Result<Self> {
        Self::compile(raw, false)
    }

    /// Compile a gitignore-style pattern: an inner `/` anchors it to the
    /// directory holding the ignore file.
    fn new_gitignore(raw: &str) -> Result<Self> {
        Self::compile(raw, true)
    }

    fn compile(raw: &str, gitignore: bool) -> Result<Self> {
        if raw.is_empty() {
            bail!("empty filter pattern");
        }
        let mut p = raw;
        let mut anchored = false;
        if let Some(rest) = p.strip_prefix('/') {
            anchored = true;
            p = rest;
        }
        let mut with_contents = false;
        if let Some(rest) = p.strip_suffix("/***") {
            with_contents = true;
            p = rest;
        }
        let mut dir_only = false;
        if let Some(rest) = p.strip_suffix('/') {
            dir_only = true;
            p = rest;
        }
        if p.is_empty() {
            // `/` or `/***`: the root itself — matches everything beneath.
            return Ok(Self {
                glob: "**".into(),
                anchored: true,
                dir_only: false,
                full_path: true,
                with_contents: false,
            });
        }
        let has_inner_slash = p.contains('/');
        if gitignore && has_inner_slash && !p.starts_with("**/") {
            anchored = true;
        }
        Ok(Self {
            full_path: has_inner_slash || p.contains("**"),
            glob: p.to_string(),
            anchored,
            dir_only,
            with_contents,
        })
    }

    /// Whether `path` (relative, `/`-separated, no leading `/`) matches.
    pub fn matches(&self, path: &str, is_dir: bool) -> bool {
        if self.with_contents {
            // The directory itself, or anything with it as an ancestor.
            if self.matches_one(path, is_dir) {
                return true;
            }
            let mut end = 0;
            while let Some(i) = path[end..].find('/') {
                let ancestor = &path[..end + i];
                if self.matches_one(ancestor, true) {
                    return true;
                }
                end += i + 1;
            }
            return false;
        }
        self.matches_one(path, is_dir)
    }

    fn matches_one(&self, path: &str, is_dir: bool) -> bool {
        if self.dir_only && !is_dir {
            return false;
        }
        if self.anchored {
            return wildmatch(self.glob.as_bytes(), path.as_bytes());
        }
        if self.full_path {
            // The full path, or any suffix that starts at a component boundary.
            if wildmatch(self.glob.as_bytes(), path.as_bytes()) {
                return true;
            }
            for (i, b) in path.bytes().enumerate() {
                if b == b'/' && wildmatch(self.glob.as_bytes(), &path.as_bytes()[i + 1..]) {
                    return true;
                }
            }
            return false;
        }
        let name = path.rsplit('/').next().unwrap_or(path);
        wildmatch(self.glob.as_bytes(), name.as_bytes())
    }
}

/// rsync-style wildcard match. `*` and `?` never cross `/`; `**` does.
fn wildmatch(pat: &[u8], text: &[u8]) -> bool {
    let mut p = 0;
    let mut t = 0;
    while p < pat.len() {
        match pat[p] {
            b'*' => {
                let double = pat.get(p + 1) == Some(&b'*');
                let mut rest = p + if double { 2 } else { 1 };
                // Collapse any further stars into this one.
                while pat.get(rest) == Some(&b'*') {
                    rest += 1;
                }
                // `**/` also matches zero directories (`a/**/b` matches `a/b`).
                if double && pat.get(rest) == Some(&b'/') && wildmatch(&pat[rest + 1..], &text[t..]) {
                    return true;
                }
                let mut i = t;
                loop {
                    if wildmatch(&pat[rest..], &text[i..]) {
                        return true;
                    }
                    if i >= text.len() || (!double && text[i] == b'/') {
                        return false;
                    }
                    i += 1;
                }
            }
            b'?' => {
                if t >= text.len() || text[t] == b'/' {
                    return false;
                }
                p += 1;
                t += 1;
            }
            b'[' => {
                if t >= text.len() || text[t] == b'/' {
                    return false;
                }
                match match_class(&pat[p..], text[t]) {
                    Some((ok, used)) => {
                        if !ok {
                            return false;
                        }
                        p += used;
                        t += 1;
                    }
                    // Unterminated class: treat `[` literally.
                    None => {
                        if text[t] != b'[' {
                            return false;
                        }
                        p += 1;
                        t += 1;
                    }
                }
            }
            b'\\' if p + 1 < pat.len() => {
                if t >= text.len() || text[t] != pat[p + 1] {
                    return false;
                }
                p += 2;
                t += 1;
            }
            c => {
                if t >= text.len() || text[t] != c {
                    return false;
                }
                p += 1;
                t += 1;
            }
        }
    }
    t == text.len()
}

/// Match a `[...]` class at the start of `pat` against `c`. Returns
/// `(matched, bytes consumed)` or `None` when the class is unterminated.
fn match_class(pat: &[u8], c: u8) -> Option<(bool, usize)> {
    let mut i = 1;
    let negate = matches!(pat.get(i), Some(b'!') | Some(b'^'));
    if negate {
        i += 1;
    }
    let mut matched = false;
    let mut first = true;
    while i < pat.len() {
        if pat[i] == b']' && !first {
            return Some((matched != negate, i + 1));
        }
        first = false;
        let lo = pat[i];
        if pat.get(i + 1) == Some(&b'-') && pat.get(i + 2).is_some_and(|&b| b != b']') {
            let hi = pat[i + 2];
            if lo <= c && c <= hi {
                matched = true;
            }
            i += 3;
        } else {
            if lo == c {
                matched = true;
            }
            i += 1;
        }
    }
    None
}

/// One compiled rule.
#[derive(Debug, Clone)]
enum Rule {
    Pattern { kind: RuleKind, pattern: Pattern },
    /// Per-directory merge file, looked up in every directory walked.
    DirMerge { file: String, format: MergeFormat },
}

/// A parsed rule line before compilation.
enum Parsed {
    Rule(Rule),
    /// `. FILE` — merge FILE's rules here (resolved on the client only).
    Merge(String),
    /// `!` — clear the rules so far.
    Clear,
}

fn parse_rule_line(line: &str) -> Result<Parsed> {
    let line = line.trim_end_matches(['\r', '\n']);
    if line == "!" {
        return Ok(Parsed::Clear);
    }
    let (head, arg) = match line.split_once(' ') {
        Some((h, a)) => (h, a),
        None => match line.split_once('_') {
            // rsync accepts `-_pat` as well as `- pat`.
            Some((h, a)) if h.len() <= 2 => (h, a),
            _ => bail!("cannot parse filter rule {line:?} (expected e.g. \"- *.o\" or \"+ src/\")"),
        },
    };
    let pattern = |kind| -> Result<Parsed> {
        Ok(Parsed::Rule(Rule::Pattern { kind, pattern: Pattern::new(arg)? }))
    };
    // A per-directory merge file is looked up inside every directory walked,
    // on whichever side walks. It is named by the peer, so it must be a plain
    // file name: never a path that could read outside the tree.
    let merge_name = |arg: &str| -> Result<String> {
        let name = arg.trim_start_matches('/');
        if name.is_empty() || name == "." || name == ".." || name.contains('/') || name.contains('\\') {
            bail!("per-directory merge file must be a plain file name, got {arg:?}");
        }
        Ok(name.to_string())
    };
    match head {
        "-" | "exclude" => pattern(RuleKind::Exclude),
        "+" | "include" => pattern(RuleKind::Include),
        "P" | "protect" => pattern(RuleKind::Protect),
        ":" | "dir-merge" => Ok(Parsed::Rule(Rule::DirMerge {
            file: merge_name(arg)?,
            format: MergeFormat::Rules,
        })),
        ":-" | "dir-merge,-" => Ok(Parsed::Rule(Rule::DirMerge {
            file: merge_name(arg)?,
            format: MergeFormat::ExcludeLines,
        })),
        "." | "merge" => Ok(Parsed::Merge(arg.to_string())),
        other => bail!("unsupported filter rule type {other:?} in {line:?}"),
    }
}

/// Lines of a rule file, skipping blanks and `#`/`;` comments.
fn rule_file_lines(text: &str) -> impl Iterator<Item = &str> {
    text.lines()
        .map(|l| l.trim_end_matches('\r'))
        .filter(|l| !l.trim().is_empty() && !l.starts_with('#') && !l.starts_with(';'))
}

/// Expand client-side rule sources into the wire rule list: resolves
/// `. FILE` merges by reading the local file. Run on the client before the
/// rules are sent; the host never reads a merge file named by the peer.
pub fn expand_merges(rules: &[String]) -> Result<Vec<String>> {
    let mut out = Vec::new();
    for r in rules {
        expand_one(r, &mut out, 0)?;
    }
    Ok(out)
}

fn expand_one(rule: &str, out: &mut Vec<String>, depth: usize) -> Result<()> {
    if depth > 16 {
        bail!("filter merge files nest too deeply");
    }
    match parse_rule_line(rule)? {
        Parsed::Merge(file) => {
            let text = std::fs::read_to_string(&file)
                .with_context(|| format!("reading filter merge file {file}"))?;
            for line in rule_file_lines(&text) {
                expand_one(line, out, depth + 1)?;
            }
        }
        _ => out.push(rule.to_string()),
    }
    Ok(())
}

/// A compiled rule list.
#[derive(Debug, Clone, Default)]
pub struct FilterSet {
    rules: Vec<Rule>,
}

impl FilterSet {
    /// Compile wire rules. `. FILE` merges must already be expanded.
    pub fn compile(rules: &[String]) -> Result<Self> {
        let mut compiled = Vec::new();
        for r in rules {
            match parse_rule_line(r)? {
                Parsed::Rule(rule) => compiled.push(rule),
                Parsed::Clear => compiled.clear(),
                Parsed::Merge(f) => bail!("merge rule \". {f}\" must be expanded on the client"),
            }
        }
        Ok(Self { rules: compiled })
    }

    pub fn is_empty(&self) -> bool {
        self.rules.is_empty()
    }

    /// Whether any per-directory merge rule is present.
    pub fn has_dir_merge(&self) -> bool {
        self.rules.iter().any(|r| matches!(r, Rule::DirMerge { .. }))
    }

    /// Decide whether `path` is filtered out for `side`. `frames` holds the
    /// per-directory merge rules in effect (outermost first); pass an empty
    /// slice when evaluating a listing that was not walked here.
    pub fn excluded(
        &self,
        path: &str,
        is_dir: bool,
        side: Side,
        delete_excluded: bool,
        frames: &[MergeFrame],
    ) -> bool {
        for (idx, rule) in self.rules.iter().enumerate() {
            let verdict = match rule {
                Rule::Pattern { kind, pattern } => {
                    if pattern.matches(path, is_dir) {
                        Some(*kind)
                    } else {
                        None
                    }
                }
                Rule::DirMerge { .. } => {
                    // Deepest directory's rules take precedence.
                    frames
                        .iter()
                        .rev()
                        .filter(|f| f.rule_index == idx)
                        .find_map(|f| f.verdict(path, is_dir))
                }
            };
            if let Some(kind) = verdict {
                // The first matching rule *of a kind that applies to this side*
                // decides. Protect is receiver-only, so the sender skips it and
                // keeps looking, like rsync's per-side rules.
                match (kind, side) {
                    (RuleKind::Protect, Side::Sender) => continue,
                    (RuleKind::Protect, Side::Receiver) => return true,
                    (RuleKind::Include, _) => return false,
                    (RuleKind::Exclude, Side::Sender) => return true,
                    (RuleKind::Exclude, Side::Receiver) => return !delete_excluded,
                }
            }
        }
        false
    }

    /// Load the merge frames for directory `dir_rel` ("" for the root) found
    /// at `dir_abs`. Unreadable merge files are skipped with a warning.
    pub fn frames_for_dir(&self, dir_abs: &Path, dir_rel: &str) -> Vec<MergeFrame> {
        let mut out = Vec::new();
        for (idx, rule) in self.rules.iter().enumerate() {
            let Rule::DirMerge { file, format } = rule else { continue };
            let path = dir_abs.join(file);
            let Ok(text) = std::fs::read_to_string(&path) else { continue };
            let mut rules = Vec::new();
            for line in rule_file_lines(&text) {
                let parsed = match format {
                    MergeFormat::ExcludeLines => {
                        let (kind, pat) = match line.strip_prefix('!') {
                            Some(p) => (RuleKind::Include, p),
                            None => (RuleKind::Exclude, line.strip_prefix('\\').unwrap_or(line)),
                        };
                        Pattern::new_gitignore(pat.trim_end()).map(|pattern| (kind, pattern))
                    }
                    MergeFormat::Rules => match parse_rule_line(line) {
                        Ok(Parsed::Rule(Rule::Pattern { kind, pattern })) => Ok((kind, pattern)),
                        Ok(_) => continue, // nested merges inside merge files are not supported
                        Err(e) => Err(e),
                    },
                };
                match parsed {
                    Ok(r) => rules.push(r),
                    Err(e) => tracing::warn!("{}: skipping rule {line:?}: {e:#}", path.display()),
                }
            }
            if matches!(format, MergeFormat::ExcludeLines) {
                // gitignore: the last matching line wins, so evaluate in reverse.
                rules.reverse();
            }
            out.push(MergeFrame { rule_index: idx, dir: dir_rel.to_string(), rules });
        }
        out
    }
}

/// Rules from one per-directory merge file, scoped to its directory.
#[derive(Debug, Clone)]
pub struct MergeFrame {
    rule_index: usize,
    /// Directory holding the merge file, relative to the transfer root.
    dir: String,
    rules: Vec<(RuleKind, Pattern)>,
}

impl MergeFrame {
    fn verdict(&self, path: &str, is_dir: bool) -> Option<RuleKind> {
        let rel = if self.dir.is_empty() {
            path
        } else {
            path.strip_prefix(&self.dir)?.strip_prefix('/')?
        };
        self.rules
            .iter()
            .find(|(_, p)| p.matches(rel, is_dir))
            .map(|(k, _)| *k)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn set(rules: &[&str]) -> FilterSet {
        FilterSet::compile(&rules.iter().map(|s| s.to_string()).collect::<Vec<_>>()).unwrap()
    }

    fn ex(fs: &FilterSet, path: &str, is_dir: bool) -> bool {
        fs.excluded(path, is_dir, Side::Sender, false, &[])
    }

    #[test]
    fn wildcards() {
        assert!(wildmatch(b"*.rs", b"main.rs"));
        assert!(!wildmatch(b"*.rs", b"src/main.rs"));
        assert!(wildmatch(b"**.rs", b"src/main.rs"));
        assert!(wildmatch(b"a/**/b", b"a/b"));
        assert!(wildmatch(b"a/**/b", b"a/x/y/b"));
        assert!(wildmatch(b"f?o", b"foo"));
        assert!(!wildmatch(b"f?o", b"f/o"));
        assert!(wildmatch(b"[a-c]x", b"bx"));
        assert!(!wildmatch(b"[!a-c]x", b"bx"));
        assert!(wildmatch(b"\\*", b"*"));
        assert!(!wildmatch(b"\\*", b"a"));
    }

    #[test]
    fn basename_patterns_match_at_any_depth() {
        let fs = set(&["- target", "- *.o"]);
        assert!(ex(&fs, "target", true));
        assert!(ex(&fs, "crates/x/target", true));
        assert!(ex(&fs, "a/b/c.o", false));
        assert!(!ex(&fs, "a/b/c.rs", false));
    }

    #[test]
    fn anchored_and_dir_only() {
        let fs = set(&["- /build/", "- logs/"]);
        assert!(ex(&fs, "build", true));
        assert!(!ex(&fs, "sub/build", true));
        assert!(!ex(&fs, "build", false)); // a file named build is kept
        assert!(ex(&fs, "x/logs", true));
        assert!(!ex(&fs, "x/logs", false));
    }

    #[test]
    fn inner_slash_matches_trailing_components() {
        let fs = set(&["- foo/bar"]);
        assert!(ex(&fs, "foo/bar", false));
        assert!(ex(&fs, "x/foo/bar", false));
        assert!(!ex(&fs, "xfoo/bar", false));
    }

    #[test]
    fn first_match_wins_and_include_then_exclude_all() {
        let fs = set(&["+ *.rs", "+ */", "- *"]);
        assert!(!ex(&fs, "src", true));
        assert!(!ex(&fs, "src/main.rs", false));
        assert!(ex(&fs, "README.md", false));
    }

    #[test]
    fn triple_star() {
        let fs = set(&["+ /keep/***", "- *"]);
        assert!(!ex(&fs, "keep", true));
        assert!(!ex(&fs, "keep/a/b.txt", false));
        assert!(ex(&fs, "other.txt", false));
    }

    #[test]
    fn clear_rule() {
        let fs = set(&["- *.o", "!", "- *.a"]);
        assert!(!ex(&fs, "x.o", false));
        assert!(ex(&fs, "x.a", false));
    }

    #[test]
    fn protect_is_receiver_only_and_survives_delete_excluded() {
        let fs = set(&["P keep.txt", "- *.log"]);
        assert!(!fs.excluded("keep.txt", false, Side::Sender, false, &[]));
        assert!(fs.excluded("keep.txt", false, Side::Receiver, true, &[]));
        // An excluded file is hidden from the receiver listing (protected)
        // unless --delete-excluded.
        assert!(fs.excluded("a.log", false, Side::Receiver, false, &[]));
        assert!(!fs.excluded("a.log", false, Side::Receiver, true, &[]));
    }

    #[test]
    fn gitignore_dir_merge() {
        let tmp = tempfile::tempdir().unwrap();
        std::fs::write(tmp.path().join(".gitignore"), "# c\n*.log\n!keep.log\n/dist\nsub/gen\n").unwrap();
        let fs = set(&[":- .gitignore"]);
        let frames = fs.frames_for_dir(tmp.path(), "");
        let e = |p: &str, d: bool| fs.excluded(p, d, Side::Sender, false, &frames);
        assert!(e("a.log", false));
        assert!(e("deep/a.log", false));
        assert!(!e("keep.log", false));
        assert!(e("dist", true));
        assert!(!e("x/dist", true)); // anchored
        assert!(e("sub/gen", true)); // inner slash anchors in gitignore mode
        assert!(!e("x/sub/gen", true));
        assert!(!e("main.rs", false));
    }

    #[test]
    fn nested_frame_is_scoped_to_its_dir() {
        let tmp = tempfile::tempdir().unwrap();
        std::fs::create_dir(tmp.path().join("sub")).unwrap();
        std::fs::write(tmp.path().join("sub/.gitignore"), "*.tmp\n").unwrap();
        let fs = set(&[":- .gitignore"]);
        let frames = fs.frames_for_dir(&tmp.path().join("sub"), "sub");
        assert!(fs.excluded("sub/a.tmp", false, Side::Sender, false, &frames));
        assert!(!fs.excluded("a.tmp", false, Side::Sender, false, &frames));
    }

    #[test]
    fn rule_parse_errors() {
        assert!(FilterSet::compile(&["x foo".into()]).is_err());
        assert!(FilterSet::compile(&[". local-file".into()]).is_err());
        assert!(FilterSet::compile(&["-_*.o".into()]).is_ok());
        assert!(FilterSet::compile(&[":- ../../etc/passwd".into()]).is_err());
        assert!(FilterSet::compile(&[": sub/.rules".into()]).is_err());
        assert!(FilterSet::compile(&[": /.rsync-filter".into()]).is_ok());
    }

    #[test]
    fn merge_expansion_reads_local_file() {
        let tmp = tempfile::tempdir().unwrap();
        let f = tmp.path().join("rules");
        std::fs::write(&f, "# comment\n- *.o\n+ keep/\n").unwrap();
        let out = expand_merges(&[format!(". {}", f.display()), "- *.a".into()]).unwrap();
        assert_eq!(out, vec!["- *.o", "+ keep/", "- *.a"]);
    }
}
