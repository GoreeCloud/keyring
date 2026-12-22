//! The counter: rules from Keyring, details in a file, truth in the cell.
//!
//! A change writes the new state to its own file first and then replaces the
//! cell's digest. That one replacement is the moment the change happens. Before
//! it the old file is current, after it the new one is; both exist meanwhile.
//!
//! The state also counts the cell's writes, because a TPM survives only so many.
//! The digest covers that count, so restoring files cannot lower it either.

use crate::{Cell, CellError, Digest};
use keyring_core::generation::{CounterModel, Entry, Mark, Refusal, StoreLabel};
use ring::digest::{digest, SHA256};
use std::fs::{self, File, OpenOptions, TryLockError};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};

const MAGIC: &[u8; 8] = b"GCKCNT03";
const ENTRY: usize = 16 + 8 + 32;
const MAX_FILE: u64 = 1 << 20;

/// 100 KB in 32-byte writes: the least that a PC Client TPM must survive.
pub const PROFILE_MINIMUM_WRITES: u64 = 100_000 / 32;

/// How many cell writes a counter may make, and when it starts to warn.
/// The right numbers depend on the TPM model, so the caller must choose.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct WriteLimit {
    warn: u64,
    stop: u64,
}

impl WriteLimit {
    /// `None` unless the warning comes before the stop.
    pub const fn new(warn: u64, stop: u64) -> Option<Self> {
        if warn < stop {
            Some(Self { warn, stop })
        } else {
            None
        }
    }

    /// For a TPM whose maker gives no figure. The warning leaves 625 writes,
    /// about a month at 20 saves a day.
    pub const fn profile_minimum() -> Self {
        Self {
            warn: 2_500,
            stop: PROFILE_MINIMUM_WRITES,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Wear {
    /// Cell writes made by this counter, including its set-up.
    pub writes: u64,
    /// Writes left before changes are refused.
    pub left: u64,
    /// The warning point is reached. Someone should be told.
    pub warn: bool,
}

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
    /// The write limit is reached. Reading still works; nothing changed.
    LimitReached,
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

fn encode(model: &CounterModel, writes: u64) -> Vec<u8> {
    let mut out = MAGIC.to_vec();
    out.extend(writes.to_be_bytes());
    for (label, entry) in model.entries() {
        out.extend(label.0);
        out.extend(entry.owner.to_be_bytes());
        out.extend(entry.current.generation.to_be_bytes());
        out.extend(entry.current.save);
    }
    out
}

fn decode(bytes: &[u8]) -> Option<(CounterModel, u64)> {
    let (writes, body) = bytes.strip_prefix(MAGIC)?.split_first_chunk::<8>()?;
    let writes = u64::from_be_bytes(*writes);
    // Naming a state takes a write, so no real state says zero.
    if writes == 0 || body.len() % ENTRY != 0 {
        return None;
    }
    let entries: Option<Vec<_>> = body
        .as_chunks::<ENTRY>()
        .0
        .iter()
        .map(|chunk| {
            let entry = Entry {
                owner: u64::from_be_bytes(chunk[16..24].try_into().ok()?),
                current: Mark {
                    generation: u64::from_be_bytes(chunk[24..32].try_into().ok()?),
                    save: chunk[32..].try_into().ok()?,
                },
            };
            Some((StoreLabel(chunk[..16].try_into().ok()?), entry))
        })
        .collect();
    let model = CounterModel::from_entries(entries?).ok()?;
    // One state has one form, so its digest cannot name two meanings.
    (encode(&model, writes) == bytes).then_some((model, writes))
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
    writes: u64,
    limit: WriteLimit,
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
    /// Refused if a state with any store is present, so it cannot replace a
    /// counter. If it stopped before its cell write, it left only the empty
    /// state behind, and can simply be repeated.
    pub fn set_up(dir: &Path, mut cell: C, limit: WriteLimit) -> Result<Self, LedgerError> {
        let lock = lock(dir)?;
        let model = CounterModel::new();
        let bytes = encode(&model, 1);
        let digest = hash(&bytes);
        let empty = file_name(&digest);
        for entry in fs::read_dir(dir).map_err(|_| LedgerError::NothingChanged)? {
            let name = entry.map_err(|_| LedgerError::NothingChanged)?.file_name();
            let name = name.to_string_lossy();
            if name.starts_with("state-") && name != empty {
                return Err(LedgerError::AlreadySetUp);
            }
        }
        if cell.read() != Err(CellError::Missing) {
            return Err(LedgerError::AlreadySetUp);
        }
        let ledger = Self {
            dir: dir.to_owned(),
            cell,
            model,
            digest,
            writes: 1,
            limit,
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

    pub fn open(dir: &Path, mut cell: C, limit: WriteLimit) -> Result<Self, LedgerError> {
        let lock = lock(dir)?;
        let digest = cell.read()?;
        let mut bytes = Vec::new();
        File::open(dir.join(file_name(&digest)))
            .and_then(|file| file.take(MAX_FILE).read_to_end(&mut bytes))
            .map_err(|_| LedgerError::StateMissing)?;
        let (model, writes) = (hash(&bytes) == digest)
            .then(|| decode(&bytes))
            .flatten()
            .ok_or(LedgerError::StateMissing)?;
        let ledger = Self {
            dir: dir.to_owned(),
            cell,
            model,
            digest,
            writes,
            limit,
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

    pub fn read(&mut self, caller: u64, store: StoreLabel) -> Result<Mark, LedgerError> {
        if !self.certain {
            return Err(LedgerError::Unavailable);
        }
        Ok(self.model.read(caller, store)?)
    }

    /// How many stores belong to `caller`.
    pub fn stores(&self, caller: u64) -> usize {
        let entries = self.model.entries();
        entries.filter(|(_, entry)| entry.owner == caller).count()
    }

    /// How worn the cell is by this counter. Costs nothing to ask.
    pub fn wear(&self) -> Wear {
        Wear {
            writes: self.writes,
            left: self.limit.stop.saturating_sub(self.writes),
            warn: self.writes >= self.limit.warn,
        }
    }

    pub fn register(
        &mut self,
        caller: u64,
        store: StoreLabel,
        first: Mark,
    ) -> Result<(), LedgerError> {
        self.change(|model| model.register(caller, store, first))
    }

    /// The one change that a Vault save needs, and one TPM write.
    pub fn advance(
        &mut self,
        caller: u64,
        store: StoreLabel,
        current: Mark,
        next: Mark,
    ) -> Result<(), LedgerError> {
        self.change(|model| model.advance(caller, store, current, next))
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
        if self.writes >= self.limit.stop {
            return Err(LedgerError::LimitReached);
        }
        let writes = self.writes + 1;
        let bytes = encode(&next, writes);
        let digest = hash(&bytes);
        // Reading costs no wear, and notices a change made behind our back.
        if self.cell.read()? != self.digest {
            self.certain = false;
            return Err(LedgerError::Unavailable);
        }
        self.store(&digest, &bytes)
            .map_err(|_| LedgerError::NothingChanged)?;
        self.certain = false;
        // Counted even if it fails: the TPM may have written without replying.
        self.writes = writes;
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
