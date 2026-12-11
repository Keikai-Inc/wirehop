//! MCP audit trail logging.
//!
//! Appends JSON lines to mcp_audit.jsonl for every tool invocation.

use std::io::Write;
use std::path::Path;

use serde::Serialize;

/// A single audit log entry.
#[derive(Debug, Serialize)]
pub struct AuditEntry {
    pub timestamp: String,
    pub tool: String,
    pub host: Option<String>,
    pub arguments: serde_json::Value,
    pub result_summary: String,
    pub duration_ms: u64,
    pub success: bool,
}

/// Append a secret-scrubbed audit entry to the audit log (`0600` on Unix).
pub fn log_entry(config_dir: &Path, entry: &AuditEntry) {
    let path = config_dir.join("mcp_audit.jsonl");
    let raw_line = match serde_json::to_string(entry) {
        Ok(l) => l,
        Err(e) => {
            tracing::warn!("Failed to serialize audit entry: {e}");
            return;
        }
    };
    let line = hop_core::pq::scrub_secrets(&raw_line);

    let mut opts = std::fs::OpenOptions::new();
    opts.create(true).append(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }

    if let Ok(mut file) = opts.open(&path) {
        let _ = writeln!(file, "{line}");
    } else {
        tracing::warn!("Failed to open audit log: {}", path.display());
    }
}
