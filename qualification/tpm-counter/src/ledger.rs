//! The counter: rules from Keyring, details in a file, truth in the cell.
//!
//! A change writes the new state to its own file first and then replaces the
//! cell's digest. That one replacement is the moment the change happens. Before
//! it the old file is current, after it the new one is; both exist meanwhile.

use crate::{Cell, CellError, Digest};
use keyring_core::generation::{CounterModel, Entry, Mark, Position, Refusal, StoreLabel};
use ring::digest::{digest, SHA256};
use std::fs::{self, File, OpenOptions, TryLockError};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};

const MAGIC: &[u8; 8] = b"GCKCNT01";
const ENTRY: usize = 16 + 8 + 32 + 1 + 32;
const MAX_FILE: u64 = 1 << 20;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum LedgerError {
    /// The rules refuse this request. Nothing changed.
    Refused(Refusal),
    /// The state named by the cell is not here: old, damaged or missing files.
    StateMissing,
    /// The cell does not exist. Setting up again must be a person's decision.
    CellMissing,
    /// No trustworthy answer. Reopen to learn whether the change happened.
    Unavailable,
    InUse,
    AlreadySetUp,
    /// The disk or the TPM refused, and the previous state is still current.
    NothingChanged,
}

impl From<Refusal> for LedgerError {
    fn from(refusal: Refusal) -> Self {
        Self::Refused(refusal)
    }
}

impl From<CellError> for LedgerError {
    fn from(error: CellError) -> Self {
        match error {
            CellError::Missing => Self::CellMissing,
            CellError::Unavailable => Self::Unavailable,
        }
    }
}

fn hash(bytes: &[u8]) -> Digest {
    let mut out = [0; 32];
    out.copy_from_slice(digest(&SHA256, bytes).as_ref());
    out
}

fn encode(model: &CounterModel) -> Vec<u8> {
    let mut out = MAGIC.to_vec();
    let put = |out: &mut Vec<u8>, mark: Mark| {
        out.extend(mark.generation.to_be_bytes());
        out.extend(mark.save);
    };
    for (label, entry) in model.entries() {
        out.extend(label.0);
        out.extend(entry.owner.to_be_bytes());
        put(&mut out, entry.position.current);
        out.push(entry.position.pending.is_some().into());
        let none = Mark {
            generation: 0,
            save: [0; 24],
        };
        put(&mut out, entry.position.pending.unwrap_or(none));
    }
    out
}

fn decode(bytes: &[u8]) -> Option<CounterModel> {
    let body = bytes.strip_prefix(MAGIC)?;
    if body.len() % ENTRY != 0 {
        return None;
    }
    let mark = |at: &[u8]| -> Option<Mark> {
        Some(Mark {
            generation: u64::from_be_bytes(at[..8].try_into().ok()?),
            save: at[8..32].try_into().ok()?,
        })
    };
    let entries: Option<Vec<_>> = body
        .as_chunks::<ENTRY>()
        .0
        .iter()
        .map(|chunk| {
            let pending = match chunk[56] {
                0 => None,
                1 => Some(mark(&chunk[57..])?),
                _ => return None,
            };
            let entry = Entry {
                owner: u64::from_be_bytes(chunk[16..24].try_into().ok()?),
                position: Position {
                    current: mark(&chunk[24..56])?,
                    pending,
                },
            };
            Some((StoreLabel(chunk[..16].try_into().ok()?), entry))
        })
        .collect();
    let model = CounterModel::from_entries(entries?).ok()?;
    // One state has one form, so its digest cannot name two meanings.
    (encode(&model) == bytes).then_some(model)
}

fn file_name(digest: &Digest) -> String {
    let hex: String = digest.iter().map(|byte| format!("{byte:02x}")).collect();
    format!("state-{hex}")
}

pub struct Ledger<C: Cell> {
    dir: PathBuf,
    cell: C,
    model: CounterModel,
    digest: Digest,
    /// False after an unclear change. Only reopening can clear it.
    certain: bool,
    _lock: File,
}

fn lock(dir: &Path) -> Result<File, LedgerError> {
    let file = OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(false)
        .open(dir.join("lock"))
        .map_err(|_| LedgerError::NothingChanged)?;
    match file.try_lock() {
        Ok(()) => Ok(file),
        Err(TryLockError::WouldBlock) => Err(LedgerError::InUse),
        Err(TryLockError::Error(_)) => Err(LedgerError::NothingChanged),
    }
}

impl<C: Cell> Ledger<C> {
    /// Start an empty counter. The caller must have created an unused cell.
    /// Refused if any state is present, so it cannot replace a counter.
    pub fn set_up(dir: &Path, mut cell: C) -> Result<Self, LedgerError> {
        let lock = lock(dir)?;
        let present = fs::read_dir(dir)
            .map_err(|_| LedgerError::NothingChanged)?
            .filter_map(Result::ok)
            .any(|entry| entry.file_name().to_string_lossy().starts_with("state-"));
        if present || cell.read() != Err(CellError::Missing) {
            return Err(LedgerError::AlreadySetUp);
        }
        let model = CounterModel::new();
        let bytes = encode(&model);
        let digest = hash(&bytes);
        let ledger = Self {
            dir: dir.to_owned(),
            cell,
            model,
            digest,
            certain: true,
            _lock: lock,
        };
        ledger
            .store(&digest, &bytes)
            .map_err(|_| LedgerError::NothingChanged)?;
        let mut ledger = ledger;
        ledger.cell.write(&digest)?;
        Ok(ledger)
    }

    pub fn open(dir: &Path, mut cell: C) -> Result<Self, LedgerError> {
        let lock = lock(dir)?;
        let digest = cell.read()?;
        let mut bytes = Vec::new();
        File::open(dir.join(file_name(&digest)))
            .and_then(|file| file.take(MAX_FILE).read_to_end(&mut bytes))
            .map_err(|_| LedgerError::StateMissing)?;
        let model = (hash(&bytes) == digest)
            .then(|| decode(&bytes))
            .flatten()
            .ok_or(LedgerError::StateMissing)?;
        let ledger = Self {
            dir: dir.to_owned(),
            cell,
            model,
            digest,
            certain: true,
            _lock: lock,
        };
        ledger.sweep();
        Ok(ledger)
    }

    /// Durable before returning: contents, then the name.
    fn store(&self, digest: &Digest, bytes: &[u8]) -> io::Result<()> {
        let partial = self.dir.join("partial");
        let mut file = File::create(&partial)?;
        file.write_all(bytes)?;
        file.sync_all()?;
        fs::rename(&partial, self.dir.join(file_name(digest)))?;
        File::open(&self.dir)?.sync_all()
    }

    /// Remove states the cell no longer names. Failure is harmless.
    fn sweep(&self) {
        let keep = file_name(&self.digest);
        for entry in fs::read_dir(&self.dir).into_iter().flatten().flatten() {
            let name = entry.file_name();
            let name = name.to_string_lossy();
            if name == "partial" || (name.starts_with("state-") && name != keep) {
                let _ = fs::remove_file(entry.path());
            }
        }
    }

    pub fn read(&mut self, caller: u64, store: StoreLabel) -> Result<Position, LedgerError> {
        if !self.certain {
            return Err(LedgerError::Unavailable);
        }
        Ok(self.model.read(caller, store)?)
    }

    pub fn register(
        &mut self,
        caller: u64,
        store: StoreLabel,
        first: Mark,
    ) -> Result<(), LedgerError> {
        self.change(|model| model.register(caller, store, first))
    }

    pub fn prepare(
        &mut self,
        caller: u64,
        store: StoreLabel,
        current: Mark,
        next: Mark,
    ) -> Result<(), LedgerError> {
        self.change(|model| model.prepare(caller, store, current, next))
    }

    pub fn settle(
        &mut self,
        caller: u64,
        store: StoreLabel,
        landed: Mark,
    ) -> Result<(), LedgerError> {
        self.change(|model| model.settle(caller, store, landed))
    }

    fn change(
        &mut self,
        edit: impl FnOnce(&mut CounterModel) -> Result<(), Refusal>,
    ) -> Result<(), LedgerError> {
        if !self.certain {
            return Err(LedgerError::Unavailable);
        }
        let mut next = self.model.clone();
        edit(&mut next)?;
        let bytes = encode(&next);
        let digest = hash(&bytes);
        if digest == self.digest {
            return Ok(()); // nothing new to record, so do not wear the TPM
        }
        // Reading costs no wear, and notices a change made behind our back.
        if self.cell.read()? != self.digest {
            self.certain = false;
            return Err(LedgerError::Unavailable);
        }
        self.store(&digest, &bytes)
            .map_err(|_| LedgerError::NothingChanged)?;
        self.certain = false;
        if let Err(error) = self.cell.write(&digest) {
            // The reply was lost, not necessarily the write. Ask.
            match self.cell.read() {
                Ok(value) if value == digest => {}
                Ok(value) if value == self.digest => {
                    self.certain = true;
                    self.sweep();
                    return Err(LedgerError::NothingChanged);
                }
                _ => return Err(error.into()),
            }
        }
        self.model = next;
        self.digest = digest;
        self.certain = true;
        self.sweep();
        Ok(())
    }
}
