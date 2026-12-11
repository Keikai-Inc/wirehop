//! Reproducible, idempotent, post-quantum-authenticated machine onboarding.
//!
//! Drives `hop fleet onboard <host> --profile <file>` (and `hop onboard`)
//! strictly over PQ-authenticated `hop exec` and `hop cp` sessions.

use std::path::Path;
use std::time::Duration;

use anyhow::{Context, Result, bail};

use hop_core::config::KnownHostsStore;
use hop_core::onboard::{
    OnboardProfile, OnboardReport, PlannedStep, RemoteOs, StepOutcome, StepStatus,
    package_commands, repo_commands, shell_quote, version_at_least,
};
use hop_core::pq::{PqAuthMode, PqKexMode, scrub_secrets};
use hop_core::proto::{ClientMessage, TransferDirection, TransferMode, TransferRequest};
use hop_core::transfer::{self, options::TransferOptions, progress::SilentProgress};

use crate::mux;

const STEP_EXEC_TIMEOUT: Duration = Duration::from_secs(600);
const PREFLIGHT_TIMEOUT: Duration = Duration::from_secs(30);

/// Run a single remote command over the PQ-authenticated mux agent and capture
/// `(stdout_and_stderr, exit_code)`. All captured output is secret-scrubbed.
async fn remote_exec(
    user_config_dir: &Path,
    host: &str,
    command: &str,
    timeout: Duration,
) -> Result<(String, i32)> {
    let msg = ClientMessage::RequestExec {
        command: command.to_string(),
    };
    let res = tokio::time::timeout(timeout, async {
        let (_resolved, _send, recv) = mux::connect_to_host(user_config_dir, host, None, &msg).await?;
        let (out, code) = hop_core::shell::client_exec_capture(recv).await?;
        anyhow::Ok((scrub_secrets(&out), code))
    })
    .await
    .map_err(|_| anyhow::anyhow!("remote exec timed out after {}s", timeout.as_secs()))??;
    Ok(res)
}

/// Push a single local file to a remote destination over PQ-authenticated `hop cp`.
async fn remote_copy_file(
    user_config_dir: &Path,
    host: &str,
    src: &Path,
    dest: &str,
) -> Result<()> {
    if !src.exists() {
        bail!("local file to copy does not exist: {}", src.display());
    }
    let recursive = src.is_dir();
    let opts = TransferOptions {
        dest_may_be_file: !recursive,
        ..Default::default()
    };
    let request = TransferRequest {
        mode: TransferMode::Copy { recursive },
        direction: TransferDirection::Push,
        remote_path: dest.to_string(),
        delete_extraneous: false,
        dry_run: false,
    };
    let (mut send, mut recv, params) =
        crate::open_transfer(user_config_dir, host, request, opts).await?;
    let local_paths = vec![src.to_path_buf()];
    let contents_only = vec![false];
    transfer::client_push_copy(
        &mut send,
        &mut recv,
        &local_paths,
        &contents_only,
        &SilentProgress,
        &params,
    )
    .await?;
    Ok(())
}

/// Execute `hop fleet onboard <host> --profile <file>`.
#[allow(clippy::too_many_arguments)]
pub async fn run(
    user_config_dir: &Path,
    host: &str,
    profile_path: &Path,
    dry_run: bool,
    check_only: bool,
    allow_classical_migrate: bool,
    json: bool,
) -> Result<()> {
    let profile = OnboardProfile::load(profile_path)?;
    let profile_dir = profile_path.parent().unwrap_or_else(|| Path::new("."));

    // Fail-closed PQ posture gate: refuse to onboard unless local policy
    // enforces `pq_required` for both KEX and auth (unless explicitly overridden
    // for rolling migration).
    let local_pq_auth = hop_core::pq::effective_pq_auth_mode(user_config_dir);
    let local_pq_kex = hop_core::pq::effective_pq_kex_mode(user_config_dir);
    let pq_enforced =
        local_pq_auth == PqAuthMode::PqRequired && local_pq_kex == PqKexMode::PqRequired;
    if !pq_enforced && !allow_classical_migrate {
        bail!(
            "refusing to run onboarding with weakened local PQ posture \
             (pq_auth={}, pq_kex={}); set both to pq_required \
             or pass --allow-classical-migrate explicitly",
            local_pq_auth.as_str(),
            local_pq_kex.as_str(),
        );
    }
    if (profile.hop.pq_auth != "pq_required" || profile.hop.pq_kex != "pq_required")
        && !allow_classical_migrate
    {
        bail!(
            "profile '{}' weakens PQ posture (pq_auth={}, pq_kex={}); \
             pass --allow-classical-migrate to permit non-pq_required profiles",
            profile.name,
            profile.hop.pq_auth,
            profile.hop.pq_kex
        );
    }

    // Dry-run builds and renders the plan without touching the network.
    if dry_run {
        let assumed_os = match profile.os.as_str() {
            "macos" => RemoteOs::Macos,
            "linux" => RemoteOs::Linux,
            _ => RemoteOs::Unknown,
        };
        let plan = profile.build_plan(profile_dir, assumed_os)?;
        let steps: Vec<StepOutcome> = plan
            .iter()
            .map(|s| StepOutcome {
                label: s.label(),
                status: StepStatus::Planned,
                detail: None,
            })
            .collect();
        let report = OnboardReport {
            profile: profile.name,
            host: host.to_string(),
            remote_os: assumed_os,
            dry_run: true,
            check_only,
            pq_enforced,
            ok: true,
            steps,
        };
        return emit_report(&report, json);
    }

    // Step 1: Preflight — detect remote OS & `hop --version` strictly over a
    // PQ-authenticated mux session.
    let (preflight_out, preflight_code) = remote_exec(
        user_config_dir,
        host,
        "uname -s; hop --version 2>/dev/null || echo 'hop unknown'",
        PREFLIGHT_TIMEOUT,
    )
    .await
    .context("preflight PQ-authenticated exec failed")?;
    if preflight_code != 0 {
        bail!(
            "preflight exec failed on '{host}' (exit {preflight_code}): {}",
            scrub_secrets(preflight_out.trim())
        );
    }
    let mut lines = preflight_out.lines();
    let uname = lines.next().unwrap_or("unknown").trim();
    let remote_os = RemoteOs::from_uname(uname);
    let remote_hop_ver = lines.next().unwrap_or("hop unknown").trim().to_string();

    let plan = profile.build_plan(profile_dir, remote_os)?;
    let mut outcomes = Vec::with_capacity(plan.len());
    let mut all_ok = true;

    for step in plan {
        let label = step.label();
        let outcome = match step {
            PlannedStep::PreflightVerify => StepOutcome {
                label,
                status: StepStatus::Verified,
                detail: Some(format!("os={uname}, {remote_hop_ver}")),
            },
            PlannedStep::HopUpgrade { min_version } => {
                let already_ok = min_version
                    .as_deref()
                    .is_some_and(|req| version_at_least(&remote_hop_ver, req));
                if already_ok && !profile.hop.upgrade {
                    StepOutcome {
                        label,
                        status: StepStatus::SkippedAlreadySatisfied,
                        detail: Some(remote_hop_ver.clone()),
                    }
                } else if check_only {
                    StepOutcome {
                        label,
                        status: if already_ok {
                            StepStatus::SkippedAlreadySatisfied
                        } else {
                            StepStatus::Planned
                        },
                        detail: Some(remote_hop_ver.clone()),
                    }
                } else {
                    match remote_exec(user_config_dir, host, "hop upgrade", STEP_EXEC_TIMEOUT).await {
                        Ok((out, 0)) => StepOutcome {
                            label,
                            status: StepStatus::Changed,
                            detail: first_line_opt(&out),
                        },
                        Ok((out, code)) => {
                            all_ok = false;
                            StepOutcome {
                                label,
                                status: StepStatus::Failed,
                                detail: Some(format!("exit {code}: {}", scrub_secrets(out.trim()))),
                            }
                        }
                        Err(e) => {
                            all_ok = false;
                            StepOutcome {
                                label,
                                status: StepStatus::Failed,
                                detail: Some(scrub_secrets(&format!("{e:#}"))),
                            }
                        }
                    }
                }
            }
            PlannedStep::ConfigurePqPolicy { pq_auth, pq_kex } => {
                let cmd = format!(
                    "hop config set pq_auth {} && hop config set pq_kex {}",
                    shell_quote(&pq_auth),
                    shell_quote(&pq_kex)
                );
                if check_only {
                    StepOutcome {
                        label,
                        status: StepStatus::Planned,
                        detail: Some(format!("pq_auth={pq_auth}, pq_kex={pq_kex}")),
                    }
                } else {
                    match remote_exec(user_config_dir, host, &cmd, PREFLIGHT_TIMEOUT).await {
                        Ok((_, 0)) => StepOutcome {
                            label,
                            status: StepStatus::Changed,
                            detail: Some(format!("pq_auth={pq_auth}, pq_kex={pq_kex}")),
                        },
                        Ok((out, code)) => {
                            all_ok = false;
                            StepOutcome {
                                label,
                                status: StepStatus::Failed,
                                detail: Some(format!("exit {code}: {}", scrub_secrets(out.trim()))),
                            }
                        }
                        Err(e) => {
                            all_ok = false;
                            StepOutcome {
                                label,
                                status: StepStatus::Failed,
                                detail: Some(scrub_secrets(&format!("{e:#}"))),
                            }
                        }
                    }
                }
            }
            PlannedStep::InstallPackages { manager, packages } => {
                let (check_cmd, install_cmd) = package_commands(&manager, &packages)?;
                run_idempotent_step(
                    user_config_dir,
                    host,
                    label,
                    Some(&check_cmd),
                    &install_cmd,
                    check_only,
                    &mut all_ok,
                )
                .await
            }
            PlannedStep::InstallToolchain {
                name: _,
                check_cmd,
                install_cmd,
            } => {
                run_idempotent_step(
                    user_config_dir,
                    host,
                    label,
                    Some(&check_cmd),
                    &install_cmd,
                    check_only,
                    &mut all_ok,
                )
                .await
            }
            PlannedStep::SyncRepo { url, dest, branch } => {
                let (check_cmd, sync_cmd) = repo_commands(&url, &dest, branch.as_deref())?;
                run_idempotent_step(
                    user_config_dir,
                    host,
                    label,
                    Some(&check_cmd),
                    &sync_cmd,
                    check_only,
                    &mut all_ok,
                )
                .await
            }
            PlannedStep::CopyFile { src, dest, mode } => {
                if check_only {
                    StepOutcome {
                        label,
                        status: StepStatus::Planned,
                        detail: Some(format!("would copy {} -> {dest}", src.display())),
                    }
                } else {
                    match remote_copy_file(user_config_dir, host, &src, &dest).await {
                        Ok(()) => {
                            if let Some(m) = mode {
                                let dest_expr = if let Some(rest) = dest.strip_prefix("~/") {
                                    format!("\"$HOME/\"{}", shell_quote(rest))
                                } else {
                                    shell_quote(&dest)
                                };
                                let chmod_cmd = format!("chmod {} {dest_expr}", shell_quote(&m));
                                let _ = remote_exec(
                                    user_config_dir,
                                    host,
                                    &chmod_cmd,
                                    PREFLIGHT_TIMEOUT,
                                )
                                .await;
                            }
                            StepOutcome {
                                label,
                                status: StepStatus::Changed,
                                detail: Some(format!("copied to {dest}")),
                            }
                        }
                        Err(e) => {
                            all_ok = false;
                            StepOutcome {
                                label,
                                status: StepStatus::Failed,
                                detail: Some(scrub_secrets(&format!("{e:#}"))),
                            }
                        }
                    }
                }
            }
            PlannedStep::CustomStep {
                name: _,
                check,
                run,
            } => {
                run_idempotent_step(
                    user_config_dir,
                    host,
                    label,
                    check.as_deref(),
                    &run,
                    check_only,
                    &mut all_ok,
                )
                .await
            }
            PlannedStep::EnrollPqPeer => {
                // Verify the host's ML-DSA-65 public key is pinned in local
                // known_hosts (pinned automatically during our PQ handshake!).
                let pinned = KnownHostsStore::load(user_config_dir)
                    .ok()
                    .and_then(|kh| {
                        let node_id = kh.resolve_alias(host).unwrap_or(host);
                        let pk: iroh::PublicKey = node_id.parse().ok()?;
                        kh.host_ml_dsa_pub(&pk).map(String::from)
                    })
                    .and_then(|b64| hop_core::pq::MlDsaPublicKey::from_b64(&b64).ok());
                match pinned {
                    Some(pk) => StepOutcome {
                        label,
                        status: StepStatus::Verified,
                        detail: Some(format!("ml-dsa-65 fp={}", pk.fingerprint())),
                    },
                    None => {
                        all_ok = false;
                        StepOutcome {
                            label,
                            status: StepStatus::Failed,
                            detail: Some(
                                "host ML-DSA-65 identity not pinned in known_hosts".to_string(),
                            ),
                        }
                    }
                }
            }
            PlannedStep::DoctorVerify => {
                match remote_exec(user_config_dir, host, "hop doctor --json", PREFLIGHT_TIMEOUT)
                    .await
                {
                    Ok((out, 0)) => StepOutcome {
                        label,
                        status: StepStatus::Verified,
                        detail: first_line_opt(&out),
                    },
                    Ok((out, code)) => {
                        all_ok = false;
                        StepOutcome {
                            label,
                            status: StepStatus::Failed,
                            detail: Some(format!("doctor exit {code}: {}", scrub_secrets(out.trim()))),
                        }
                    }
                    Err(e) => {
                        all_ok = false;
                        StepOutcome {
                            label,
                            status: StepStatus::Failed,
                            detail: Some(scrub_secrets(&format!("{e:#}"))),
                        }
                    }
                }
            }
        };
        if !json {
            let tag = match outcome.status {
                StepStatus::Planned => "PLAN",
                StepStatus::SkippedAlreadySatisfied => "OK  ",
                StepStatus::Changed => "DONE",
                StepStatus::Verified => "PASS",
                StepStatus::Failed => "FAIL",
            };
            match &outcome.detail {
                Some(d) if !d.is_empty() => println!("  [{tag}] {} ({d})", outcome.label),
                _ => println!("  [{tag}] {}", outcome.label),
            }
        }
        outcomes.push(outcome);
    }

    let report = OnboardReport {
        profile: profile.name,
        host: host.to_string(),
        remote_os,
        dry_run: false,
        check_only,
        pq_enforced,
        ok: all_ok,
        steps: outcomes,
    };
    emit_report(&report, json)?;
    if !all_ok {
        bail!("onboarding finished with one or more failed steps");
    }
    Ok(())
}

async fn run_idempotent_step(
    user_config_dir: &Path,
    host: &str,
    label: String,
    check_cmd: Option<&str>,
    run_cmd: &str,
    check_only: bool,
    all_ok: &mut bool,
) -> StepOutcome {
    if let Some(check) = check_cmd {
        match remote_exec(user_config_dir, host, check, PREFLIGHT_TIMEOUT).await {
            Ok((_, 0)) => {
                return StepOutcome {
                    label,
                    status: StepStatus::SkippedAlreadySatisfied,
                    detail: Some("already satisfied".to_string()),
                };
            }
            Ok((_, _)) => {}
            Err(e) => {
                *all_ok = false;
                return StepOutcome {
                    label,
                    status: StepStatus::Failed,
                    detail: Some(format!("check failed: {}", scrub_secrets(&format!("{e:#}")))),
                };
            }
        }
    }
    if check_only {
        return StepOutcome {
            label,
            status: StepStatus::Planned,
            detail: Some("would apply".to_string()),
        };
    }
    match remote_exec(user_config_dir, host, run_cmd, STEP_EXEC_TIMEOUT).await {
        Ok((out, 0)) => StepOutcome {
            label,
            status: StepStatus::Changed,
            detail: first_line_opt(&out),
        },
        Ok((out, code)) => {
            *all_ok = false;
            StepOutcome {
                label,
                status: StepStatus::Failed,
                detail: Some(format!("exit {code}: {}", scrub_secrets(out.trim()))),
            }
        }
        Err(e) => {
            *all_ok = false;
            StepOutcome {
                label,
                status: StepStatus::Failed,
                detail: Some(scrub_secrets(&format!("{e:#}"))),
            }
        }
    }
}

fn first_line_opt(s: &str) -> Option<String> {
    s.lines()
        .map(str::trim)
        .find(|l| !l.is_empty())
        .map(|l| scrub_secrets(l).chars().take(160).collect())
}

fn emit_report(report: &OnboardReport, json: bool) -> Result<()> {
    if json {
        crate::agent_out::emit(report);
    } else if report.dry_run {
        println!(
            "Dry-run onboarding plan for '{}' using profile '{}' (pq_enforced={}):",
            report.host, report.profile, report.pq_enforced
        );
        for s in &report.steps {
            println!("  [PLAN] {}", s.label);
        }
    } else {
        println!(
            "Onboarding '{}' with profile '{}': {}",
            report.host,
            report.profile,
            if report.ok { "OK" } else { "FAILED" }
        );
    }
    Ok(())
}
