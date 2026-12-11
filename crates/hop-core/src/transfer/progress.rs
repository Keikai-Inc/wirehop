//! Progress reporting for file transfers.

use std::fmt;
use std::time::Duration;

/// Trait for reporting transfer progress to the UI.
pub trait ProgressReporter: Send + Sync {
    /// Called when starting to send/receive a file.
    fn file_started(&self, path: &str, size: u64);
    /// Called as data chunks are transferred.
    fn file_progress(&self, path: &str, bytes_transferred: u64, total: u64);
    /// Called when a file is fully transferred.
    fn file_done(&self, path: &str);
    /// Called when a file is skipped (unchanged in sync mode).
    fn file_skipped(&self, path: &str);
    /// Called when a file/directory is deleted (sync --delete).
    fn file_deleted(&self, path: &str);
    /// Called when a directory is created.
    fn dir_created(&self, path: &str);
    /// Called on error for a specific file.
    fn file_error(&self, path: &str, error: &str);
    /// Called when the remote host confirms receipt of a file (ack received).
    /// Default no-op — only meaningful for push transfers on the client side.
    fn file_confirmed(&self, _path: &str) {}
}

/// Summary of a completed transfer.
#[derive(Debug, Default)]
pub struct TransferSummary {
    pub files_transferred: u64,
    pub files_skipped: u64,
    pub files_deleted: u64,
    pub dirs_created: u64,
    pub bytes_transferred: u64,
    pub bytes_saved: u64,
    pub errors: Vec<String>,
    pub elapsed: Duration,
    /// Source files deleted by `--remove-source-files` (this side only).
    pub files_removed: u64,
    /// Deletions skipped because of `--max-delete` (when this side planned).
    pub deletes_withheld: u64,
}

impl fmt::Display for TransferSummary {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let has_work = self.files_transferred > 0
            || self.dirs_created > 0
            || self.bytes_transferred > 0
            || self.files_deleted > 0;
        if has_work {
            // Build a compact summary: "transferred 2 file(s), 1 dir(s), 3.0 KB in 0.1s"
            write!(f, "transferred {} file(s)", self.files_transferred)?;
            if self.dirs_created > 0 {
                write!(f, ", {} dir(s)", self.dirs_created)?;
            }
            write!(
                f,
                ", {} in {:.1}s",
                format_bytes(self.bytes_transferred),
                self.elapsed.as_secs_f64(),
            )?;
        } else {
            write!(f, "nothing to transfer")?;
        }
        if self.files_skipped > 0 {
            write!(f, ", {} skipped", self.files_skipped)?;
        }
        if self.files_deleted > 0 && self.files_transferred == 0 && self.dirs_created == 0 {
            // Only show "deleted" standalone when nothing was transferred
            write!(f, "deleted {} file(s)", self.files_deleted)?;
        } else if self.files_deleted > 0 {
            write!(f, ", {} deleted", self.files_deleted)?;
        }
        if !self.errors.is_empty() {
            write!(f, ", {} error(s)", self.errors.len())?;
        }
        Ok(())
    }
}

impl TransferSummary {
    /// Format the summary in rsync-compatible style.
    pub fn format_rsync(&self) -> String {
        let has_work = self.files_transferred > 0
            || self.dirs_created > 0
            || self.bytes_transferred > 0
            || self.files_deleted > 0;
        if has_work {
            format!(
                "\ntotal size is {}  {} file(s) in {:.1}s",
                format_bytes_comma(self.bytes_transferred),
                self.files_transferred,
                self.elapsed.as_secs_f64(),
            )
        } else {
            "\nAlready up to date.".to_string()
        }
    }

    /// Format detailed transfer statistics (for --stats flag).
    pub fn format_stats(&self) -> String {
        let elapsed_secs = self.elapsed.as_secs_f64();
        let speed = if elapsed_secs > 0.0 {
            self.bytes_transferred as f64 / elapsed_secs
        } else {
            0.0
        };

        let mut lines = Vec::new();
        lines.push(format!(
            "Number of regular files transferred: {}",
            self.files_transferred
        ));
        lines.push(format!(
            "Number of files deleted: {}",
            self.files_deleted
        ));
        lines.push(format!(
            "Number of directories created: {}",
            self.dirs_created
        ));
        lines.push(format!(
            "Total bytes transferred: {}",
            format_bytes_comma(self.bytes_transferred)
        ));
        if self.bytes_saved > 0 {
            lines.push(format!(
                "Bytes saved by delta: {}",
                format_bytes_comma(self.bytes_saved)
            ));
        }
        lines.push(format!(
            "Transfer speed: {}/s",
            format_bytes_comma(speed as u64)
        ));

        lines.join("\n")
    }
}

/// Format a byte count with comma separators (e.g. `3,085`).
pub fn format_bytes_comma(n: u64) -> String {
    let s = n.to_string();
    let mut result = String::with_capacity(s.len() + s.len() / 3);
    for (i, c) in s.chars().enumerate() {
        if i > 0 && (s.len() - i).is_multiple_of(3) {
            result.push(',');
        }
        result.push(c);
    }
    result
}

fn format_bytes(bytes: u64) -> String {
    const KB: u64 = 1024;
    const MB: u64 = 1024 * KB;
    const GB: u64 = 1024 * MB;
    if bytes >= GB {
        format!("{:.1} GB", bytes as f64 / GB as f64)
    } else if bytes >= MB {
        format!("{:.1} MB", bytes as f64 / MB as f64)
    } else if bytes >= KB {
        format!("{:.1} KB", bytes as f64 / KB as f64)
    } else {
        format!("{bytes} B")
    }
}

/// A no-op progress reporter (for host-side use where we don't display progress).
pub struct SilentProgress;

impl ProgressReporter for SilentProgress {
    fn file_started(&self, _path: &str, _size: u64) {}
    fn file_progress(&self, _path: &str, _bytes_transferred: u64, _total: u64) {}
    fn file_done(&self, _path: &str) {}
    fn file_skipped(&self, _path: &str) {}
    fn file_deleted(&self, _path: &str) {}
    fn dir_created(&self, _path: &str) {}
    fn file_error(&self, _path: &str, _error: &str) {}
}

/// Wraps a reporter and records every path the peer confirmed, so
/// `--remove-source-files` deletes only what the receiver acknowledged.
pub struct AckTracker<'a> {
    inner: &'a dyn ProgressReporter,
    confirmed: std::sync::Mutex<std::collections::HashSet<String>>,
}

impl<'a> AckTracker<'a> {
    pub fn new(inner: &'a dyn ProgressReporter) -> Self {
        Self { inner, confirmed: Default::default() }
    }

    pub fn confirmed(&self) -> std::collections::HashSet<String> {
        self.confirmed.lock().unwrap_or_else(|e| e.into_inner()).clone()
    }
}

impl ProgressReporter for AckTracker<'_> {
    fn file_started(&self, path: &str, size: u64) {
        self.inner.file_started(path, size)
    }
    fn file_progress(&self, path: &str, bytes_transferred: u64, total: u64) {
        self.inner.file_progress(path, bytes_transferred, total)
    }
    fn file_done(&self, path: &str) {
        self.inner.file_done(path)
    }
    fn file_skipped(&self, path: &str) {
        self.inner.file_skipped(path)
    }
    fn file_deleted(&self, path: &str) {
        self.inner.file_deleted(path)
    }
    fn dir_created(&self, path: &str) {
        self.inner.dir_created(path)
    }
    fn file_error(&self, path: &str, error: &str) {
        self.inner.file_error(path, error)
    }
    fn file_confirmed(&self, path: &str) {
        self.confirmed.lock().unwrap_or_else(|e| e.into_inner()).insert(path.to_string());
        self.inner.file_confirmed(path)
    }
}
