//! The counter service with the TPM counter behind it.
//!
//! After an unclear TPM write the counter refuses everything until it is opened
//! again, because only the TPM knows what happened. This module opens it again
//! before the next request is answered, so no later question can be answered
//! with a state that then changes.
//!
//! Qualification only, against a simulated TPM.
#![forbid(unsafe_code)]

use keyring_core::generation::{Mark, StoreLabel};
use keyring_counter_service::{Counter, Fault};
use keyring_tpm_counter_qualification::ledger::{Ledger, LedgerError, WriteLimit};
use keyring_tpm_counter_qualification::tpm::{ConnectError, TpmCell};
use keyring_tpm_counter_qualification::CellError;
use std::fs::{self, DirBuilder, File, OpenOptions};
use std::io::{self, Read, Write};
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};

/// A number for tests. A real one must be chosen so that nothing else uses it.
pub const INDEX: u32 = 0x0180_4743;

/// A test program must not touch a real TPM, whoever runs it.
pub const ONLY_SIMULATED: &str = "There is no simulated TPM at this place. This test program \
     accepts no other.";

/// The disk was lost or replaced, but not the TPM.
pub const LOST: &str = "The TPM still holds a counter, but its files are not here. Nothing was \
     changed. If the files are gone for good, RECOVERY.md says what to do.";

pub struct TpmCounter {
    folder: PathBuf,
    tpm: String,
    limit: WriteLimit,
    ledger: Option<Ledger<TpmCell>>,
    /// The last trouble reported, so that one fault does not fill the log.
    told: String,
}

fn failed(what: &'static str) -> impl Fn(io::Error) -> String {
    move |error| format!("{what}: {error}")
}

/// What a person who runs the service should know.
fn explain(error: LedgerError) -> String {
    match error {
        LedgerError::StateMissing => {
            "The counter's files are older than the TPM says, damaged or missing. They may have \
             been restored from a backup. Nothing was changed."
        }
        LedgerError::CellMissing => {
            "The TPM does not hold this counter. It may have been cleared or replaced. Nothing \
             was changed."
        }
        LedgerError::AlreadySetUp => "There is a counter already. Nothing was changed.",
        LedgerError::InUse => "Another service uses this counter.",
        _ => "The TPM or the disk does not answer.",
    }
    .into()
}

/// The folder and everything in it must be out of other users' reach: whoever
/// has the secret can write to the TPM's value.
fn check(folder: &Path) -> Result<(), String> {
    let found = fs::symlink_metadata(folder).map_err(failed("The counter's folder"))?;
    let mine = found.uid() == rustix::process::geteuid().as_raw();
    if !found.is_dir() || !mine || found.mode() & 0o077 != 0 {
        return Err("Only the service may have access to the counter's folder.".into());
    }
    Ok(())
}

fn cell(folder: &Path, tpm: &str) -> Result<TpmCell, String> {
    let mut secret = [0; 32];
    let mut file =
        File::open(folder.join("secret")).map_err(failed("The counter's secret is missing"))?;
    file.read_exact(&mut secret)
        .map_err(failed("The counter's secret is damaged"))?;
    TpmCell::simulated(tpm, INDEX, &secret).map_err(|error| match error {
        ConnectError::NotASimulator => ONLY_SIMULATED.into(),
        ConnectError::Unavailable => "The TPM does not answer.".into(),
    })
}

impl TpmCounter {
    /// Make the counter, unless it is there already. If it is interrupted it
    /// can simply be repeated.
    pub fn set_up(home: &Path, tpm: &str, limit: WriteLimit) -> Result<(), String> {
        let folder = home.join("counter");
        match DirBuilder::new().mode(0o700).create(&folder) {
            Err(error) if error.kind() != io::ErrorKind::AlreadyExists => {
                return Err(failed("The counter's folder cannot be made")(error));
            }
            _ => check(&folder)?,
        }
        let path = folder.join("secret");
        let fresh = !path
            .try_exists()
            .map_err(failed("The counter's folder cannot be read"))?;
        if fresh {
            let mut secret = [0; 32];
            let next = folder.join("secret.next");
            let mut write = || {
                File::open("/dev/urandom")?.read_exact(&mut secret)?;
                let _ = fs::remove_file(&next);
                let mut options = OpenOptions::new();
                let mut file = options
                    .write(true)
                    .create_new(true)
                    .mode(0o600)
                    .open(&next)?;
                file.write_all(&secret)?;
                file.sync_all()?;
                fs::rename(&next, &path)?;
                File::open(&folder)?.sync_all()
            };
            write().map_err(failed("The counter's secret cannot be made"))?;
        }
        if fresh && cell(&folder, tpm)?.present() == Ok(true) {
            // A new secret cannot fit. Leave whatever else is in the folder.
            let _ = fs::remove_file(&path);
            let _ = fs::remove_dir(&folder);
            return Err(LOST.into());
        }
        if Ledger::open(&folder, cell(&folder, tpm)?, limit).is_ok() {
            return Ok(());
        }
        let mut cell = cell(&folder, tpm)?;
        // It may be there from an earlier try. If it is somebody else's, the
        // secret does not fit and the next step fails.
        let _ = cell.create();
        Ledger::set_up(&folder, cell, limit)
            .map(drop)
            .map_err(explain)
    }

    /// Delete the counter for good, in the TPM first and then its files. What
    /// relied on it can then only be opened after a deliberate recovery. If it
    /// is interrupted it can simply be repeated. Says how often it had written to
    /// the TPM, if that is known.
    pub fn forget(home: &Path, tpm: &str) -> Result<Option<u64>, String> {
        let folder = home.join("counter");
        check(&folder)?;
        let limit = WriteLimit::profile_minimum();
        let ledger = Ledger::open(&folder, cell(&folder, tpm)?, limit);
        let writes = ledger.ok().map(|ledger| ledger.wear().writes);
        match cell(&folder, tpm)?.remove() {
            Ok(()) | Err(CellError::Missing) => {}
            Err(CellError::Unavailable) => {
                return Err("The TPM did not remove the counter. Nothing was changed.".into());
            }
        }
        fs::remove_dir_all(&folder).map_err(failed("The counter's files cannot be removed"))?;
        Ok(writes)
    }

    /// Clear a counter from the TPM although its files and its secret are gone.
    pub fn discard_lost(tpm: &str) -> Result<(), String> {
        let cell = TpmCell::simulated(tpm, INDEX, &[0; 32]);
        match cell.map(|mut cell| cell.discard()) {
            Ok(Ok(())) => Ok(()),
            Ok(Err(CellError::Missing)) => Err("The TPM holds no counter.".into()),
            Ok(Err(CellError::Unavailable)) => Err(
                "This is not a counter of this service, or the TPM does not answer. \
                     Nothing was changed."
                    .into(),
            ),
            Err(ConnectError::NotASimulator) => Err(ONLY_SIMULATED.into()),
            Err(ConnectError::Unavailable) => Err("The TPM does not answer.".into()),
        }
    }

    pub fn open(home: &Path, tpm: &str, limit: WriteLimit) -> Result<Self, String> {
        let folder = home.join("counter");
        check(&folder)?;
        let mut counter = Self {
            folder,
            tpm: tpm.into(),
            limit,
            ledger: None,
            told: String::new(),
        };
        counter.reopen()?;
        Ok(counter)
    }

    fn reopen(&mut self) -> Result<(), String> {
        let cell = cell(&self.folder, &self.tpm)?;
        self.ledger = Some(Ledger::open(&self.folder, cell, self.limit).map_err(explain)?);
        Ok(())
    }

    fn with<T>(
        &mut self,
        act: impl FnOnce(&mut Ledger<TpmCell>) -> Result<T, LedgerError>,
    ) -> Result<T, Fault> {
        if self.ledger.is_none() {
            if let Err(message) = self.reopen() {
                if self.told != message {
                    eprintln!("{message}");
                    self.told = message;
                }
                return Err(Fault::Unavailable);
            }
            self.told.clear();
        }
        let ledger = self.ledger.as_mut().ok_or(Fault::Unavailable)?;
        act(ledger).map_err(|error| match error {
            LedgerError::Refused(refusal) => Fault::Refused(refusal),
            LedgerError::LimitReached => Fault::Exhausted,
            LedgerError::NothingChanged => Fault::NotDone,
            // Only opening it again can tell what is true now.
            _ => {
                self.ledger = None;
                Fault::Unavailable
            }
        })
    }
}

impl Counter for TpmCounter {
    fn read(&mut self, owner: u64, store: StoreLabel) -> Result<Mark, Fault> {
        self.with(|ledger| ledger.read(owner, store))
    }

    fn register(&mut self, owner: u64, store: StoreLabel, first: Mark) -> Result<(), Fault> {
        self.with(|ledger| ledger.register(owner, store, first))
    }

    fn advance(
        &mut self,
        owner: u64,
        store: StoreLabel,
        current: Mark,
        next: Mark,
    ) -> Result<(), Fault> {
        self.with(|ledger| ledger.advance(owner, store, current, next))
    }

    fn stores(&mut self, owner: u64) -> Result<usize, Fault> {
        self.with(|ledger| Ok(ledger.stores(owner)))
    }

    fn wear(&mut self) -> Result<Option<(u64, bool)>, Fault> {
        self.with(|ledger| {
            let wear = ledger.wear();
            Ok(Some((wear.left, wear.warn)))
        })
    }
}
