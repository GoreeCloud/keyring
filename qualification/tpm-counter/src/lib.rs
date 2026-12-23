//! Generation counter whose latest state is fixed by one TPM value.
//!
//! The positions of all stores are kept in an ordinary file. The TPM holds only
//! the SHA-256 digest of that file, so restoring older files, disks or backups
//! cannot bring an older state back. One TPM value covers every store.
//!
//! Qualification only, against a simulated TPM. See `README.md` for limits.
#![forbid(unsafe_code)]

pub mod device;
pub mod ledger;
pub mod tpm;

pub type Digest = [u8; 32];

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CellError {
    /// The value does not exist: never set up, or the TPM was cleared.
    Missing,
    /// No trustworthy answer. A requested write may or may not have happened.
    Unavailable,
}

/// One small value that restoring files cannot change.
pub trait Cell {
    fn read(&mut self) -> Result<Digest, CellError>;
    fn write(&mut self, value: &Digest) -> Result<(), CellError>;
}
