//! File-transfer algorithms shared by `hop` and Slade.
//!
//! [`delta`] is rsync-style block matching: the receiver signs the blocks of
//! the file it has, the sender rolls a checksum over the new file and emits
//! copy-block or literal operations, and the receiver reconstructs. [`hashing`]
//! hashes file contents for change detection. The wire framing, sessions and
//! back-pressure handling stay in `hop-core::transfer`.

pub mod delta;
pub mod hashing;

pub use delta::{BlockSignature, DeltaOperation};

/// Block size for delta transfer (64 KiB, same as hop's transfer chunk).
pub const DELTA_BLOCK_SIZE: usize = 64 * 1024;
/// Files smaller than this are always sent whole.
pub const DELTA_MIN_FILE_SIZE: u64 = 64 * 1024;
