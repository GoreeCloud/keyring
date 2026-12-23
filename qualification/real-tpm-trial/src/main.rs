//! One short trial of the counter on a real TPM. Made-up data only.
//!
//! `trial.sh` runs this, and compares everything else in the TPM before and
//! after. This program only touches the counter's own value.
#![forbid(unsafe_code)]

use keyring_core::generation::{Mark, Refusal, StoreLabel};
use keyring_counter_service::{Counter, Fault};
use keyring_tpm_counter_qualification::ledger::WriteLimit;
use keyring_tpm_counter_qualification::tpm::TpmCell;
use keyring_tpm_service::{TpmCounter, INDEX};
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::Instant;

const OWNER: u64 = 1;
const STORE: StoreLabel = StoreLabel([7; 16]);
/// Saves before and after the restart. Set-up and registering write once each.
const FIRST: u64 = 12;
const SECOND: u64 = 4;
const WRITES: u64 = 1 + FIRST + SECOND;
/// A mistake in this program must not wear the TPM.
const STOP: u64 = 25;

struct Trial {
    folder: PathBuf,
    address: String,
}

fn mark(generation: u64) -> Mark {
    Mark {
        generation,
        save: [generation as u8; 24],
    }
}

fn check(truth: bool, what: &str) -> Result<(), String> {
    if truth {
        println!("  ok: {what}");
        Ok(())
    } else {
        Err(format!("NOT AS EXPECTED: {what}"))
    }
}

fn copy(from: &Path, to: &Path) -> Result<(), String> {
    let work = || {
        fs::create_dir(to)?;
        fs::set_permissions(to, fs::Permissions::from_mode(0o700))?;
        for entry in fs::read_dir(from)? {
            let path = entry?.path();
            fs::copy(&path, to.join(path.file_name().unwrap_or_default()))?;
        }
        Ok(())
    };
    work().map_err(|error: std::io::Error| format!("The files cannot be copied: {error}"))
}

impl Trial {
    /// Whether nothing is stored under the counter's number, whoever made it.
    fn free(&self) -> Result<bool, String> {
        TpmCell::simulated(&self.address, INDEX, &[0; 32])
            .ok()
            .and_then(|mut cell| cell.present().ok())
            .map(|present| !present)
            .ok_or_else(|| "The TPM does not answer.".into())
    }

    fn open(&self) -> Result<TpmCounter, String> {
        let limit = WriteLimit::new(STOP - 1, STOP).ok_or("limit")?;
        TpmCounter::open(&self.folder, &self.address, limit)
    }

    /// Save from one generation to another and say how long that took.
    fn save(&self, counter: &mut TpmCounter, from: u64, to: u64) -> Result<(), String> {
        let mut times = Vec::new();
        for generation in from..to {
            let start = Instant::now();
            counter
                .advance(OWNER, STORE, mark(generation), mark(generation + 1))
                .map_err(|fault| format!("save {} failed: {fault:?}", generation + 1))?;
            times.push(start.elapsed().as_millis());
        }
        times.sort_unstable();
        let middle = times[times.len() / 2];
        let longest = times[times.len() - 1];
        println!(
            "  {} saves, mostly {middle} ms, at most {longest} ms",
            times.len()
        );
        Ok(())
    }

    fn begin(&self) -> Result<(), String> {
        check(self.free()?, "the number is free")?;
        // From here on `cancel` may clear it: it is ours.
        fs::write(self.folder.join("ours"), "").map_err(|error| error.to_string())?;
        let limit = WriteLimit::new(STOP - 1, STOP).ok_or("limit")?;
        TpmCounter::set_up(&self.folder, &self.address, limit)?;
        check(!self.free()?, "the counter was made")?;
        let mut counter = self.open()?;
        let first = counter.register(OWNER, STORE, mark(1));
        check(first == Ok(()), "a made-up store is registered")?;
        self.save(&mut counter, 1, FIRST - 3)?;
        drop(counter);
        copy(&self.folder.join("counter"), &self.folder.join("old"))?;
        let mut counter = self.open()?;
        self.save(&mut counter, FIRST - 3, FIRST)?;
        let current = counter.read(OWNER, STORE);
        check(current == Ok(mark(FIRST)), "the newest save is current")
    }

    fn finish(&self) -> Result<(), String> {
        let (live, old) = (self.folder.join("counter"), self.folder.join("old"));
        let newest = self.folder.join("newest");
        let mut counter = self.open()?;
        let current = counter.read(OWNER, STORE);
        check(current == Ok(mark(FIRST)), "the counter survived")?;
        let again = counter.register(OWNER, STORE, mark(1));
        let refused = Err(Fault::Refused(Refusal::AlreadyRegistered));
        check(again == refused, "the store cannot be started again")?;
        let back = counter.advance(OWNER, STORE, mark(1), mark(2));
        let conflict = Err(Fault::Refused(Refusal::Conflict));
        check(back == conflict, "an old save cannot become current")?;
        self.save(&mut counter, FIRST, FIRST + SECOND)?;
        drop(counter);

        // Somebody puts back an older copy of the files.
        let rename = |from: &Path, to: &Path| fs::rename(from, to).map_err(|e| e.to_string());
        rename(&live, &newest)?;
        rename(&old, &live)?;
        let opened = self.open().map(drop);
        rename(&live, &old)?;
        rename(&newest, &live)?;
        let backup = opened.is_err_and(|why| why.contains("restored from a backup"));
        check(backup, "older files are refused")?;
        let current = self.open()?.read(OWNER, STORE);
        check(
            current == Ok(mark(FIRST + SECOND)),
            "the newest files still work",
        )?;

        let writes = TpmCounter::forget(&self.folder, &self.address)?;
        check(writes == Some(WRITES), "every write to the TPM was counted")?;
        println!("  {WRITES} writes in all");
        check(self.free()?, "the counter is gone from the TPM")
    }

    /// Whatever happened, take our value away. Never anybody else's.
    fn cancel(&self) -> Result<(), String> {
        if !self.folder.join("ours").exists() {
            return check(true, "nothing had been made");
        }
        if !self.free()? {
            let forgotten = TpmCounter::forget(&self.folder, &self.address);
            if forgotten.is_err() {
                // Without its files. The number was free when the trial began.
                TpmCounter::discard_lost(&self.address)?;
            }
        }
        check(self.free()?, "the counter is gone from the TPM")
    }
}

fn main() -> ExitCode {
    let words: Vec<String> = std::env::args().skip(1).collect();
    let words: Vec<&str> = words.iter().map(String::as_str).collect();
    let [task, folder, device] = words[..] else {
        eprintln!("Use trial.sh.");
        return ExitCode::FAILURE;
    };
    let trial = Trial {
        folder: folder.into(),
        address: format!("device:{device}"),
    };
    let done = match task {
        "begin" => trial.begin(),
        "finish" => trial.finish(),
        "cancel" => trial.cancel(),
        _ => Err("Use trial.sh.".into()),
    };
    if let Err(message) = done {
        println!("  {message}");
        return ExitCode::FAILURE;
    }
    ExitCode::SUCCESS
}
