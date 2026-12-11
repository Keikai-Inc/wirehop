//! Declarative, idempotent, post-quantum-authenticated machine onboarding.
//!
//! `hop fleet onboard <host> --profile <file>` (and top-level alias
//! `hop onboard`) provisions a macOS or Linux machine from a TOML profile
//! strictly over PQ-authenticated `hop exec` and `hop cp`, with:
//! - strict input validation (blocks shell/argument injection & path traversal),
//! - idempotency guards on every package, toolchain, repo, file, and step,
//! - fail-closed `pq_required` enforcement by default,
//! - secret scrubbing on every output and structured JSON report.

use std::path::{Component, Path, PathBuf};

use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};

/// Declarative onboarding profile loaded from TOML.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OnboardProfile {
    /// Human-readable profile name (e.g. `"dev-workstation"`).
    pub name: String,
    /// Optional description.
    #[serde(default)]
    pub description: Option<String>,
    /// Target OS filter: `"auto"` (default), `"macos"`, or `"linux"`.
    #[serde(default = "default_os")]
    pub os: String,
    /// WireHop binary, PQ posture, peer enrollment, and doctor checks.
    #[serde(default)]
    pub hop: HopOnboardSpec,
    /// OS / language packages to install idempotently.
    #[serde(default)]
    pub packages: PackagesSpec,
    /// Language toolchains to verify/install.
    #[serde(default)]
    pub toolchains: Vec<ToolchainSpec>,
    /// Git repositories to clone or fast-forward.
    #[serde(default)]
    pub repos: Vec<RepoSpec>,
    /// Local files to copy to the remote machine over PQ-authenticated `hop cp`.
    #[serde(default)]
    pub files: Vec<FileCopySpec>,
    /// Custom idempotent shell steps (each guarded by an optional `check`).
    #[serde(default)]
    pub steps: Vec<CustomStepSpec>,
}

fn default_os() -> String {
    "auto".to_string()
}

fn default_true() -> bool {
    true
}

fn default_pq_required() -> String {
    "pq_required".to_string()
}

/// WireHop-specific onboarding actions.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HopOnboardSpec {
    /// Optional minimum `hop` version (e.g. `"0.10.0"`).
    #[serde(default)]
    pub min_version: Option<String>,
    /// Run `hop upgrade` if remote binary is older than `min_version` (or always if no min_version and true).
    #[serde(default)]
    pub upgrade: bool,
    /// Target `pq_auth` policy on the onboarded host (`"pq_required"` default).
    #[serde(default = "default_pq_required")]
    pub pq_auth: String,
    /// Target `pq_kex` policy on the onboarded host (`"pq_required"` default).
    #[serde(default = "default_pq_required")]
    pub pq_kex: String,
    /// Verify & pin the remote host's `ML-DSA-65` identity in local `known_hosts`.
    #[serde(default = "default_true")]
    pub enroll_pq_peer: bool,
    /// Run `hop doctor --json` verification on the remote host at the end.
    #[serde(default = "default_true")]
    pub doctor: bool,
}

impl Default for HopOnboardSpec {
    fn default() -> Self {
        Self {
            min_version: None,
            upgrade: false,
            pq_auth: default_pq_required(),
            pq_kex: default_pq_required(),
            enroll_pq_peer: true,
            doctor: true,
        }
    }
}

/// Package lists per package manager.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PackagesSpec {
    /// Homebrew formulae (macOS / Linuxbrew).
    #[serde(default)]
    pub brew: Vec<String>,
    /// Debian/Ubuntu apt packages (Linux).
    #[serde(default)]
    pub apt: Vec<String>,
    /// Rust cargo crates installed via `cargo install`.
    #[serde(default)]
    pub cargo: Vec<String>,
}

/// A toolchain to ensure is installed.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ToolchainSpec {
    /// Toolchain identifier (e.g. `"rust"`, `"node"`, `"python"`, `"go"`).
    pub name: String,
    /// Optional version/channel hint (e.g. `"stable"`, `"22"`).
    #[serde(default)]
    pub channel: Option<String>,
    /// Idempotency check command; if exit 0, installation is skipped.
    #[serde(default)]
    pub check_cmd: Option<String>,
    /// Optional explicit install command (built-in defaults exist for `rust`).
    #[serde(default)]
    pub install_cmd: Option<String>,
}

/// A Git repository to clone or update idempotently.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RepoSpec {
    pub url: String,
    pub dest: String,
    #[serde(default)]
    pub branch: Option<String>,
}

/// A local file copied to the remote machine over PQ-authenticated `hop cp`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FileCopySpec {
    pub src: String,
    pub dest: String,
    /// Optional Unix octal mode (e.g. `"0600"` or `"0644"`).
    #[serde(default)]
    pub mode: Option<String>,
}

/// An idempotent custom provisioning step.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CustomStepSpec {
    pub name: String,
    /// Idempotency check command: if exit 0, `run` is skipped.
    #[serde(default)]
    pub check: Option<String>,
    /// Provisioning command to execute if `check` is absent or exits non-zero.
    pub run: String,
}

/// Remote platform detected during preflight.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum RemoteOs {
    Macos,
    Linux,
    Unknown,
}

impl RemoteOs {
    pub fn from_uname(s: &str) -> Self {
        match s.trim().to_ascii_lowercase().as_str() {
            "darwin" | "macos" => Self::Macos,
            "linux" => Self::Linux,
            _ => Self::Unknown,
        }
    }
}

/// One deterministic step in the onboarding execution plan.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum PlannedStep {
    PreflightVerify,
    HopUpgrade {
        min_version: Option<String>,
    },
    ConfigurePqPolicy {
        pq_auth: String,
        pq_kex: String,
    },
    InstallPackages {
        manager: String,
        packages: Vec<String>,
    },
    InstallToolchain {
        name: String,
        check_cmd: String,
        install_cmd: String,
    },
    SyncRepo {
        url: String,
        dest: String,
        branch: Option<String>,
    },
    CopyFile {
        src: PathBuf,
        dest: String,
        mode: Option<String>,
    },
    CustomStep {
        name: String,
        check: Option<String>,
        run: String,
    },
    EnrollPqPeer,
    DoctorVerify,
}

impl PlannedStep {
    pub fn label(&self) -> String {
        match self {
            Self::PreflightVerify => "preflight: verify PQ session & remote OS".into(),
            Self::HopUpgrade { min_version } => match min_version {
                Some(v) => format!("hop: ensure version >= {v}"),
                None => "hop: upgrade binary".into(),
            },
            Self::ConfigurePqPolicy { pq_auth, pq_kex } => {
                format!("hop: enforce pq_auth={pq_auth}, pq_kex={pq_kex}")
            }
            Self::InstallPackages { manager, packages } => {
                format!("packages({manager}): {}", packages.join(", "))
            }
            Self::InstallToolchain { name, .. } => format!("toolchain: {name}"),
            Self::SyncRepo { dest, .. } => format!("repo: {dest}"),
            Self::CopyFile { src, dest, .. } => {
                format!("file: {} -> {dest}", src.display())
            }
            Self::CustomStep { name, .. } => format!("step: {name}"),
            Self::EnrollPqPeer => "pq: verify & pin host ML-DSA-65 identity".into(),
            Self::DoctorVerify => "doctor: verify remote health & PQ posture".into(),
        }
    }
}

/// Outcome of a single planned step.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StepStatus {
    Planned,
    SkippedAlreadySatisfied,
    Changed,
    Verified,
    Failed,
}

/// Recorded execution result for a single step (all outputs secret-scrubbed).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StepOutcome {
    pub label: String,
    pub status: StepStatus,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
}

/// Complete machine-readable report emitted by `hop fleet onboard --json`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OnboardReport {
    pub profile: String,
    pub host: String,
    pub remote_os: RemoteOs,
    pub dry_run: bool,
    pub check_only: bool,
    pub pq_enforced: bool,
    pub ok: bool,
    pub steps: Vec<StepOutcome>,
}

/// POSIX single-quote shell escaping (injection-safe).
pub fn shell_quote(s: &str) -> String {
    format!("'{}'", s.replace('\'', "'\\''"))
}

/// Validate a package identifier (blocks shell metacharacters & leading-dash flag injection).
pub fn validate_package_name(pkg: &str) -> Result<()> {
    if pkg.is_empty() || pkg.len() > 128 {
        bail!("invalid package name length: {pkg:?}");
    }
    if pkg.starts_with('-') {
        bail!("package name must not start with '-': {pkg:?}");
    }
    if !pkg
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'@' | b'.' | b'_' | b'+' | b'/' | b'-'))
    {
        bail!("package name contains disallowed characters: {pkg:?}");
    }
    Ok(())
}

/// Validate a git repository URL (no whitespace, control chars, or shell injection).
pub fn validate_repo_url(url: &str) -> Result<()> {
    if url.is_empty() || url.len() > 512 {
        bail!("invalid repo url length");
    }
    let allowed_scheme = url.starts_with("https://")
        || url.starts_with("ssh://")
        || url.starts_with("git@");
    if !allowed_scheme {
        bail!("repo url must start with https://, ssh://, or git@: {url:?}");
    }
    if url.bytes().any(|b| b.is_ascii_control() || b.is_ascii_whitespace() || matches!(b, b';' | b'|' | b'&' | b'`' | b'$' | b'\'' | b'"')) {
        bail!("repo url contains disallowed characters: {url:?}");
    }
    Ok(())
}

/// Validate a git branch/tag name.
pub fn validate_branch_name(branch: &str) -> Result<()> {
    if branch.is_empty() || branch.len() > 128 || branch.starts_with('-') || branch.contains("..") {
        bail!("invalid git branch name: {branch:?}");
    }
    if !branch
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'/' | b'-'))
    {
        bail!("git branch contains disallowed characters: {branch:?}");
    }
    Ok(())
}

/// Validate a remote destination path (rejects `..` traversal and control characters).
pub fn validate_remote_path(path: &str) -> Result<()> {
    if path.is_empty() || path.len() > 512 {
        bail!("invalid remote path length");
    }
    if path.bytes().any(|b| b.is_ascii_control() || matches!(b, b'\0' | b'`' | b'$' | b';' | b'|' | b'&')) {
        bail!("remote path contains disallowed characters: {path:?}");
    }
    if Path::new(path)
        .components()
        .any(|c| matches!(c, Component::ParentDir))
    {
        bail!("remote path must not contain '..': {path:?}");
    }
    Ok(())
}

/// Validate an octal Unix file mode (e.g. `"0600"` or `"755"`).
pub fn validate_octal_mode(mode: &str) -> Result<()> {
    if !(3..=4).contains(&mode.len()) || !mode.bytes().all(|b| (b'0'..=b'7').contains(&b)) {
        bail!("invalid Unix octal mode: {mode:?}");
    }
    Ok(())
}

impl OnboardProfile {
    /// Parse and strictly validate a TOML onboarding profile from a string.
    pub fn from_toml_str(input: &str) -> Result<Self> {
        let profile: Self = toml::from_str(input).context("failed to parse onboarding profile TOML")?;
        profile.validate()?;
        Ok(profile)
    }

    /// Load and validate a TOML onboarding profile from disk.
    pub fn load(path: &Path) -> Result<Self> {
        let content = std::fs::read_to_string(path)
            .with_context(|| format!("failed to read onboarding profile {}", path.display()))?;
        Self::from_toml_str(&content)
    }

    /// Strictly validate every field of the profile before any network or remote action.
    pub fn validate(&self) -> Result<()> {
        if self.name.trim().is_empty() {
            bail!("profile name must not be empty");
        }
        match self.os.as_str() {
            "auto" | "macos" | "linux" => {}
            other => bail!("unsupported profile os {other:?} (expected auto, macos, or linux)"),
        }
        match self.hop.pq_auth.as_str() {
            "pq_required" | "hybrid_migrate" => {}
            other => bail!("invalid hop.pq_auth {other:?} (expected pq_required or hybrid_migrate)"),
        }
        match self.hop.pq_kex.as_str() {
            "pq_required" | "pq_prefer" => {}
            other => bail!("invalid hop.pq_kex {other:?} (expected pq_required or pq_prefer)"),
        }
        if let Some(ref v) = self.hop.min_version
            && !v.bytes().all(|b| b.is_ascii_digit() || b == b'.')
        {
            bail!("invalid hop.min_version {v:?}");
        }
        for pkg in &self.packages.brew {
            validate_package_name(pkg)?;
        }
        for pkg in &self.packages.apt {
            validate_package_name(pkg)?;
        }
        for pkg in &self.packages.cargo {
            validate_package_name(pkg)?;
        }
        for tc in &self.toolchains {
            if tc.name.trim().is_empty() {
                bail!("toolchain name must not be empty");
            }
            if tc.name != "rust" && tc.install_cmd.is_none() {
                bail!(
                    "toolchain {:?} requires an explicit install_cmd (built-in default exists for 'rust')",
                    tc.name
                );
            }
            if let Some(ref ch) = tc.channel
                && !ch.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_'))
            {
                bail!("invalid toolchain channel {ch:?}");
            }
        }
        for repo in &self.repos {
            validate_repo_url(&repo.url)?;
            validate_remote_path(&repo.dest)?;
            if let Some(ref b) = repo.branch {
                validate_branch_name(b)?;
            }
        }
        for f in &self.files {
            if f.src.trim().is_empty() || f.src.contains('\0') {
                bail!("invalid file copy src {:?}", f.src);
            }
            validate_remote_path(&f.dest)?;
            if let Some(ref m) = f.mode {
                validate_octal_mode(m)?;
            }
        }
        for step in &self.steps {
            if step.name.trim().is_empty() {
                bail!("custom step name must not be empty");
            }
            if step.run.trim().is_empty() {
                bail!("custom step {:?} run command must not be empty", step.name);
            }
        }
        Ok(())
    }

    /// Build the ordered, idempotent execution plan for a detected remote OS.
    pub fn build_plan(&self, profile_dir: &Path, remote_os: RemoteOs) -> Result<Vec<PlannedStep>> {
        self.validate()?;
        if self.os == "macos" && remote_os == RemoteOs::Linux {
            bail!("profile '{}' targets macOS, but remote host is Linux", self.name);
        }
        if self.os == "linux" && remote_os == RemoteOs::Macos {
            bail!("profile '{}' targets Linux, but remote host is macOS", self.name);
        }

        let mut steps = vec![PlannedStep::PreflightVerify];

        if self.hop.upgrade || self.hop.min_version.is_some() {
            steps.push(PlannedStep::HopUpgrade {
                min_version: self.hop.min_version.clone(),
            });
        }

        steps.push(PlannedStep::ConfigurePqPolicy {
            pq_auth: self.hop.pq_auth.clone(),
            pq_kex: self.hop.pq_kex.clone(),
        });

        if !self.packages.brew.is_empty() && matches!(remote_os, RemoteOs::Macos | RemoteOs::Unknown) {
            steps.push(PlannedStep::InstallPackages {
                manager: "brew".into(),
                packages: self.packages.brew.clone(),
            });
        }
        if !self.packages.apt.is_empty() && matches!(remote_os, RemoteOs::Linux | RemoteOs::Unknown) {
            steps.push(PlannedStep::InstallPackages {
                manager: "apt".into(),
                packages: self.packages.apt.clone(),
            });
        }
        if !self.packages.cargo.is_empty() {
            steps.push(PlannedStep::InstallPackages {
                manager: "cargo".into(),
                packages: self.packages.cargo.clone(),
            });
        }

        for tc in &self.toolchains {
            let (check_cmd, install_cmd) = if tc.name == "rust" {
                let channel = tc.channel.as_deref().unwrap_or("stable");
                let check = tc
                    .check_cmd
                    .clone()
                    .unwrap_or_else(|| "command -v rustc >/dev/null 2>&1 && command -v cargo >/dev/null 2>&1".into());
                let install = tc.install_cmd.clone().unwrap_or_else(|| {
                    format!(
                        "curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh -s -- -y --default-toolchain {}",
                        shell_quote(channel)
                    )
                });
                (check, install)
            } else {
                let check = tc
                    .check_cmd
                    .clone()
                    .unwrap_or_else(|| format!("command -v {} >/dev/null 2>&1", shell_quote(&tc.name)));
                let install = tc
                    .install_cmd
                    .clone()
                    .ok_or_else(|| anyhow::anyhow!("missing install_cmd for toolchain {}", tc.name))?;
                (check, install)
            };
            steps.push(PlannedStep::InstallToolchain {
                name: tc.name.clone(),
                check_cmd,
                install_cmd,
            });
        }

        for repo in &self.repos {
            steps.push(PlannedStep::SyncRepo {
                url: repo.url.clone(),
                dest: repo.dest.clone(),
                branch: repo.branch.clone(),
            });
        }

        for f in &self.files {
            let src_path = Path::new(&f.src);
            let resolved = if src_path.is_absolute() {
                src_path.to_path_buf()
            } else {
                profile_dir.join(src_path)
            };
            steps.push(PlannedStep::CopyFile {
                src: resolved,
                dest: f.dest.clone(),
                mode: f.mode.clone(),
            });
        }

        for s in &self.steps {
            steps.push(PlannedStep::CustomStep {
                name: s.name.clone(),
                check: s.check.clone(),
                run: s.run.clone(),
            });
        }

        if self.hop.enroll_pq_peer {
            steps.push(PlannedStep::EnrollPqPeer);
        }
        if self.hop.doctor {
            steps.push(PlannedStep::DoctorVerify);
        }

        Ok(steps)
    }
}

/// Build the idempotent shell command for installing packages via `brew`, `apt`, or `cargo`.
/// Returns `(check_cmd, install_cmd)` so `--check-only` can inspect without mutating.
pub fn package_commands(manager: &str, packages: &[String]) -> Result<(String, String)> {
    for p in packages {
        validate_package_name(p)?;
    }
    let quoted: Vec<String> = packages.iter().map(|p| shell_quote(p)).collect();
    let list = quoted.join(" ");
    match manager {
        "brew" => {
            let check = format!(
                "for p in {list}; do brew list --formula \"$p\" >/dev/null 2>&1 || exit 1; done"
            );
            let install = format!(
                "missing=''; for p in {list}; do brew list --formula \"$p\" >/dev/null 2>&1 || missing=\"$missing $p\"; done; \
                 if [ -n \"$missing\" ]; then brew install $missing; fi"
            );
            Ok((check, install))
        }
        "apt" => {
            let check = format!(
                "for p in {list}; do dpkg -s \"$p\" >/dev/null 2>&1 || exit 1; done"
            );
            let install = format!(
                "missing=''; for p in {list}; do dpkg -s \"$p\" >/dev/null 2>&1 || missing=\"$missing $p\"; done; \
                 if [ -n \"$missing\" ]; then sudo -n DEBIAN_FRONTEND=noninteractive apt-get update -qq && sudo -n DEBIAN_FRONTEND=noninteractive apt-get install -y $missing; fi"
            );
            Ok((check, install))
        }
        "cargo" => {
            let check = format!(
                "installed=$(cargo install --list 2>/dev/null || true); \
                 for p in {list}; do printf '%s\\n' \"$installed\" | grep -qE \"^$p v\" || exit 1; done"
            );
            let install = format!(
                "installed=$(cargo install --list 2>/dev/null || true); \
                 for p in {list}; do printf '%s\\n' \"$installed\" | grep -qE \"^$p v\" || cargo install --locked \"$p\"; done"
            );
            Ok((check, install))
        }
        other => bail!("unsupported package manager: {other}"),
    }
}

/// Build the idempotent shell commands for syncing a git repo (`(check_cmd, sync_cmd)`).
pub fn repo_commands(url: &str, dest: &str, branch: Option<&str>) -> Result<(String, String)> {
    validate_repo_url(url)?;
    validate_remote_path(dest)?;
    if let Some(b) = branch {
        validate_branch_name(b)?;
    }
    // Expand leading `~/` safely inside double quotes on the remote shell.
    let dest_expr = if let Some(rest) = dest.strip_prefix("~/") {
        format!("\"$HOME/\"{}", shell_quote(rest))
    } else if dest == "~" {
        "\"$HOME\"".to_string()
    } else {
        shell_quote(dest)
    };
    let url_q = shell_quote(url);
    let check = format!("test -d {dest_expr}/.git");
    let sync = match branch {
        Some(b) => {
            let b_q = shell_quote(b);
            format!(
                "DEST={dest_expr}; \
                 if [ -d \"$DEST/.git\" ]; then \
                   git -C \"$DEST\" fetch --prune origin && git -C \"$DEST\" checkout {b_q} && git -C \"$DEST\" pull --ff-only origin {b_q}; \
                 else \
                   mkdir -p \"$(dirname \"$DEST\")\" && git clone --branch {b_q} -- {url_q} \"$DEST\"; \
                 fi"
            )
        }
        None => format!(
            "DEST={dest_expr}; \
             if [ -d \"$DEST/.git\" ]; then \
               git -C \"$DEST\" fetch --prune && git -C \"$DEST\" pull --ff-only; \
             else \
               mkdir -p \"$(dirname \"$DEST\")\" && git clone -- {url_q} \"$DEST\"; \
             fi"
        ),
    };
    Ok((check, sync))
}

/// Compare two dotted numeric semver strings (`actual >= required`).
pub fn version_at_least(actual: &str, required: &str) -> bool {
    let parse = |s: &str| -> Vec<u64> {
        s.trim()
            .trim_start_matches("hop ")
            .trim_start_matches('v')
            .split(|c: char| !c.is_ascii_digit() && c != '.')
            .next()
            .unwrap_or("")
            .split('.')
            .filter_map(|p| p.parse::<u64>().ok())
            .collect()
    };
    let a = parse(actual);
    let r = parse(required);
    if a.is_empty() || r.is_empty() {
        return false;
    }
    let len = a.len().max(r.len());
    for i in 0..len {
        let av = *a.get(i).unwrap_or(&0);
        let rv = *r.get(i).unwrap_or(&0);
        if av != rv {
            return av > rv;
        }
    }
    true
}

#[cfg(test)]
mod tests {
    use super::*;

    const SAMPLE_PROFILE: &str = r#"
name = "dev-workstation"
description = "Standard WireHop dev workstation"
os = "auto"

[hop]
min_version = "0.10.0"
upgrade = true
pq_auth = "pq_required"
pq_kex = "pq_required"
enroll_pq_peer = true
doctor = true

[packages]
brew = ["ripgrep", "jq"]
apt = ["ripgrep", "jq"]
cargo = ["cargo-audit"]

[[toolchains]]
name = "rust"
channel = "stable"

[[repos]]
url = "https://github.com/kiruna-labs/wirehop.git"
dest = "~/git-projects/wirehop"
branch = "main"

[[files]]
src = "dotfiles/gitconfig"
dest = "~/.gitconfig"
mode = "0644"

[[steps]]
name = "verify-git"
check = "command -v git"
run = "echo ok"
"#;

    #[test]
    fn parses_valid_profile_and_builds_os_specific_plan() {
        let profile = OnboardProfile::from_toml_str(SAMPLE_PROFILE).unwrap();
        let mac_plan = profile.build_plan(Path::new("/tmp"), RemoteOs::Macos).unwrap();
        assert!(mac_plan.iter().any(|s| matches!(s, PlannedStep::InstallPackages { manager, .. } if manager == "brew")));
        assert!(!mac_plan.iter().any(|s| matches!(s, PlannedStep::InstallPackages { manager, .. } if manager == "apt")));
        assert!(mac_plan.iter().any(|s| matches!(s, PlannedStep::ConfigurePqPolicy { pq_auth, pq_kex } if pq_auth == "pq_required" && pq_kex == "pq_required")));
        assert!(mac_plan.iter().any(|s| matches!(s, PlannedStep::EnrollPqPeer)));
        assert!(mac_plan.iter().any(|s| matches!(s, PlannedStep::DoctorVerify)));

        let linux_plan = profile.build_plan(Path::new("/tmp"), RemoteOs::Linux).unwrap();
        assert!(linux_plan.iter().any(|s| matches!(s, PlannedStep::InstallPackages { manager, .. } if manager == "apt")));
        assert!(!linux_plan.iter().any(|s| matches!(s, PlannedStep::InstallPackages { manager, .. } if manager == "brew")));
    }

    #[test]
    fn rejects_shell_injection_and_path_traversal() {
        assert!(validate_package_name("ripgrep; rm -rf /").is_err());
        assert!(validate_package_name("--evil-flag").is_err());
        assert!(validate_package_name("$(whoami)").is_err());
        assert!(validate_repo_url("http://insecure.example/repo.git").is_err());
        assert!(validate_repo_url("https://github.com/a/b.git;id").is_err());
        assert!(validate_remote_path("/tmp/../../etc/passwd").is_err());
        assert!(validate_remote_path("~/.ssh/$(id)").is_err());
        assert!(validate_octal_mode("0999").is_err());
        assert!(validate_octal_mode("0600").is_ok());
    }

    #[test]
    fn version_comparison_handles_hop_prefix() {
        assert!(version_at_least("hop 0.10.0", "0.10.0"));
        assert!(version_at_least("hop 1.0.0", "0.10.0"));
        assert!(!version_at_least("hop 0.9.43", "0.10.0"));
    }

    #[test]
    fn rejects_os_mismatch() {
        let mut profile = OnboardProfile::from_toml_str(SAMPLE_PROFILE).unwrap();
        profile.os = "macos".into();
        assert!(profile.build_plan(Path::new("/tmp"), RemoteOs::Linux).is_err());
    }
}
