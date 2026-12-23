//! The ledger against a simulated TPM (swtpm). Needs swtpm and tpm2-tools.
//! Tests named `limit_` record a weakness that was observed, not a success.
use keyring_core::generation::{Mark, Refusal, StoreLabel};
use keyring_tpm_counter_qualification::device::{name_of, Access};
use keyring_tpm_counter_qualification::ledger::{Ledger, LedgerError, WriteLimit};
use keyring_tpm_counter_qualification::tpm::{ConnectError, TpmCell};
use keyring_tpm_counter_qualification::{Cell, CellError, Digest};
use std::io::{BufRead, BufReader};
use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::Duration;

const INDEX: u32 = 0x0180_4743;
const SECRET: [u8; 32] = [0x41; 32];
const VAULT: u64 = 1;
const STORE: StoreLabel = StoreLabel([7; 16]);
/// Out of the way: the limit has its own tests.
const LIMIT: WriteLimit = WriteLimit::new(1_000_000, 2_000_000).unwrap();

/// Two neighbouring ports, because the TPM library also uses the next one up.
/// They are below those that Linux gives to outgoing connections. Otherwise one
/// of these could take the port while the simulator has no power.
fn ports() -> (TcpListener, TcpListener) {
    static NEXT: AtomicU32 = AtomicU32::new(0);
    loop {
        let own = std::process::id().wrapping_mul(64); // apart from a neighbour's
        let step = own.wrapping_add(NEXT.fetch_add(1, Ordering::Relaxed));
        let port = 20_000 + (step % 6_000) as u16 * 2;
        let bind = |port| TcpListener::bind(("127.0.0.1", port));
        if let (Ok(first), Ok(second)) = (bind(port), bind(port + 1)) {
            return (first, second);
        }
    }
}

/// Whether somebody listens there. Asking the kernel disturbs nobody, unlike a
/// connection.
fn listening(port: u16) -> bool {
    let place = format!(":{port:04X}");
    let table = std::fs::read_to_string("/proc/net/tcp").unwrap();
    table.lines().any(|line| {
        let mut words = line.split_whitespace().skip(1);
        words.next().is_some_and(|own| own.ends_with(&place)) && words.nth(1) == Some("0A")
    })
}

/// One simulated TPM with its own state and counter directory.
struct Sim {
    dir: PathBuf,
    port: u16,
    child: Option<Child>,
}

impl Sim {
    fn new() -> Self {
        static NEXT: AtomicU32 = AtomicU32::new(0);
        let name = format!(
            "keyring-tpm-test-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        );
        let dir = std::env::temp_dir().join(name);
        std::fs::create_dir_all(dir.join("tpm")).unwrap();
        std::fs::create_dir(dir.join("counter")).unwrap();
        let port = ports().0.local_addr().unwrap().port();
        let mut sim = Self {
            dir,
            port,
            child: None,
        };
        sim.start();
        sim
    }

    fn start(&mut self) {
        let mut said = String::new();
        // Its port can still be busy for a moment. That has nothing to do with
        // what is tested, so it may try again.
        for _ in 0..5 {
            let child = Command::new("swtpm")
                .args(["socket", "--tpm2", "--flags", "not-need-init,startup-clear"])
                .arg("--tpmstate")
                .arg(format!("dir={}", self.dir.join("tpm").display()))
                .arg("--server")
                .arg(format!("type=tcp,port={},disconnect", self.port))
                .arg("--ctrl")
                .arg(format!("type=tcp,port={}", self.port + 1))
                .stdout(Stdio::null())
                .stderr(Stdio::piped())
                .spawn()
                .unwrap();
            self.child = Some(child);

            for _ in 0..200 {
                if self.child.as_mut().unwrap().try_wait().unwrap().is_some() {
                    let done = self.child.take().unwrap().wait_with_output().unwrap();
                    said = String::from_utf8_lossy(&done.stderr).into_owned();
                    break;
                }
                // It opens them one after the other.
                if listening(self.port) && listening(self.port + 1) {
                    return;
                }
                std::thread::sleep(Duration::from_millis(10));
            }
            self.cut_power();
            std::thread::sleep(Duration::from_millis(50));
        }
        panic!("the simulator did not start: {said}");
    }

    /// Cut the power: no shutdown command, no warning.
    fn cut_power(&mut self) {
        if let Some(mut child) = self.child.take() {
            child.kill().unwrap();
            child.wait().unwrap();
        }
    }

    fn address(&self) -> String {
        format!("swtpm:host=127.0.0.1,port={}", self.port)
    }

    fn counter(&self) -> PathBuf {
        self.dir.join("counter")
    }

    fn cell(&self) -> TpmCell {
        TpmCell::simulated(&self.address(), INDEX, &SECRET).unwrap()
    }

    fn set_up(&self) -> Ledger<TpmCell> {
        let mut cell = self.cell();
        cell.create().unwrap();
        Ledger::set_up(&self.counter(), cell, LIMIT).unwrap()
    }

    fn open(&self) -> Result<Ledger<TpmCell>, LedgerError> {
        Ledger::open(&self.counter(), self.cell(), LIMIT)
    }

    fn tool(&self, name: &str, args: &[&str]) -> bool {
        Command::new(name)
            .args(["-T", &self.address()])
            .args(args)
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .unwrap()
            .success()
    }
}

impl Drop for Sim {
    fn drop(&mut self) {
        self.cut_power();
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

fn mark(generation: u64, save: u8) -> Mark {
    Mark {
        generation,
        save: [save; 24],
    }
}

/// What one Vault save asks of the counter.
fn save<C: Cell>(ledger: &mut Ledger<C>, generation: u64) -> Result<(), LedgerError> {
    let at = |n: u64| mark(n, n as u8);
    ledger.advance(VAULT, STORE, at(generation - 1), at(generation))
}

fn copy(from: &Path, to: &Path) {
    let _ = std::fs::remove_dir_all(to);
    std::fs::create_dir(to).unwrap();
    for entry in std::fs::read_dir(from).unwrap() {
        let path = entry.unwrap().path();
        std::fs::copy(&path, to.join(path.file_name().unwrap())).unwrap();
    }
}

fn error<T>(result: Result<T, LedgerError>) -> LedgerError {
    result.err().expect("expected a refusal")
}

#[test]
fn follows_the_shared_contract_cases_and_survives_restarts() {
    let mut sim = Sim::new();
    let mut ledger = Some(sim.set_up());
    let mut store = StoreLabel([0; 16]);
    let parse = |text: &str| {
        let (generation, save) = text.split_once(':').unwrap();
        mark(generation.parse().unwrap(), save.parse().unwrap())
    };
    let cases = include_str!("../../../tests/fixtures/counter-contract-v2.txt");
    let mut checked = 0;
    for line in cases
        .lines()
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
    {
        if line.starts_with("store ") {
            store.0[0] += 1;
            // Everything recorded so far must survive losing power.
            drop(ledger.take());
            sim.cut_power();
            sim.start();
            ledger = Some(sim.open().unwrap());
            continue;
        }
        let ledger = ledger.as_mut().unwrap();
        let (call, expected) = line.split_once(" => ").unwrap();
        let words: Vec<&str> = call.split(' ').collect();
        let done = |result: Result<(), LedgerError>| result.map(|()| "ok".to_string());
        let outcome = match words[0] {
            "read" => ledger
                .read(VAULT, store)
                .map(|current| format!("{}:{}", current.generation, current.save[0])),
            "register" => done(ledger.register(VAULT, store, parse(words[1]))),
            "advance" => done(ledger.advance(VAULT, store, parse(words[1]), parse(words[2]))),
            _ => panic!("unknown call: {line}"),
        };
        let shown = outcome.unwrap_or_else(|error| {
            match error {
                LedgerError::Refused(Refusal::Conflict) => "conflict",
                LedgerError::Refused(Refusal::AlreadyRegistered) => "exists",
                LedgerError::Refused(Refusal::Unknown) => "unknown",
                _ => "unexpected",
            }
            .into()
        });
        assert_eq!(shown, expected, "{line}");
        checked += 1;
    }
    assert_eq!(checked, 33);
}

#[test]
fn restoring_older_counter_files_is_refused() {
    let sim = Sim::new();
    let mut ledger = sim.set_up();
    ledger.register(VAULT, STORE, mark(1, 1)).unwrap();
    let backup = sim.dir.join("backup");
    copy(&sim.counter(), &backup);
    save(&mut ledger, 2).unwrap();
    drop(ledger);
    let newest = sim.dir.join("newest");
    copy(&sim.counter(), &newest);

    copy(&backup, &sim.counter());
    assert_eq!(error(sim.open()), LedgerError::StateMissing);
    copy(&newest, &sim.counter());
    let current = sim.open().unwrap().read(VAULT, STORE);
    assert_eq!(current, Ok(mark(2, 2)));
}

#[test]
fn changed_or_missing_files_are_refused() {
    let sim = Sim::new();
    let mut ledger = sim.set_up();
    ledger.register(VAULT, STORE, mark(1, 1)).unwrap();
    drop(ledger);
    let file = std::fs::read_dir(sim.counter())
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .find(|path| path.to_string_lossy().contains("state-"))
        .unwrap();
    let good = std::fs::read(&file).unwrap();
    for at in 0..good.len() {
        let mut bad = good.clone();
        bad[at] ^= 1;
        std::fs::write(&file, bad).unwrap();
        if at % 8 == 0 {
            assert_eq!(error(sim.open()), LedgerError::StateMissing, "byte {at}");
        }
    }
    std::fs::remove_file(&file).unwrap();
    assert_eq!(error(sim.open()), LedgerError::StateMissing);
}

/// A cleared or replaced TPM must never look like a fresh start.
#[test]
fn a_cleared_tpm_is_reported_and_never_reset() {
    let sim = Sim::new();
    let mut ledger = sim.set_up();
    ledger.register(VAULT, STORE, mark(1, 1)).unwrap();
    drop(ledger);
    assert!(sim.tool("tpm2_clear", &["-c", "p"]));
    assert_eq!(error(sim.open()), LedgerError::CellMissing);
    let mut cell = sim.cell();
    cell.create().unwrap();
    assert_eq!(cell.read(), Err(CellError::Missing), "created, not written");
    drop(cell);
    assert_eq!(error(sim.open()), LedgerError::CellMissing);
    let again = Ledger::set_up(&sim.counter(), sim.cell(), LIMIT);
    assert_eq!(error(again), LedgerError::AlreadySetUp);
}

#[test]
fn the_index_secret_is_required_and_never_locks_the_tpm() {
    let sim = Sim::new();
    drop(sim.set_up());
    for _ in 0..40 {
        let mut wrong = TpmCell::simulated(&sim.address(), INDEX, &[0x42; 32]).unwrap();
        assert_eq!(wrong.read(), Err(CellError::Unavailable));
        assert_eq!(wrong.write(&[0; 32]), Err(CellError::Unavailable));
    }
    assert!(sim.open().is_ok());
}

#[test]
fn only_a_simulator_address_is_accepted() {
    for address in [
        "device:/dev/tpmrm0",
        "device:/dev/null",
        "device:/dev/tpm0",
        "device:/dev/../dev/tpmrm0",
        "tabrmd:",
        "swtpm:host=10.0.0.1,port=1",
        "swtpm:host=127.0.0.1",
        "swtpm:host=127.0.0.1,",
        "swtpm:host=127.0.0.1,path=/dev/tpmrm0",
        "swtpm:host=127.0.0.1,host=10.0.0.1,port=1",
        "swtpm:host=127.0.0.1,port=1,host=10.0.0.1",
        "swtpm:host=127.0.0.1,port=1,path=/dev/tpmrm0",
        "swtpm:host=127.0.0.1,port=",
        "swtpm:host=127.0.0.1,port=0",
        "swtpm:host=127.0.0.1,port=+1",
        "swtpm:host=127.0.0.1,port= 1",
        "swtpm:host=127.0.0.1,port=65536",
        " swtpm:host=127.0.0.1,port=1",
    ] {
        let refused = TpmCell::simulated(address, INDEX, &SECRET).err();
        assert_eq!(refused, Some(ConnectError::NotASimulator), "{address}");
    }
}

#[test]
fn a_second_user_is_kept_out() {
    let sim = Sim::new();
    let ledger = sim.set_up();
    struct Never;
    impl Cell for Never {
        fn read(&mut self) -> Result<Digest, CellError> {
            unreachable!("the lock comes first")
        }
        fn write(&mut self, _: &Digest) -> Result<(), CellError> {
            unreachable!("the lock comes first")
        }
    }
    assert_eq!(
        error(Ledger::open(&sim.counter(), Never, LIMIT)),
        LedgerError::InUse
    );
    drop(ledger);
    assert!(sim.open().is_ok());
}

#[test]
fn a_counter_is_only_removed_with_its_own_secret() {
    let sim = Sim::new();
    drop(sim.set_up());
    let mut wrong = TpmCell::simulated(&sim.address(), INDEX, &[0x42; 32]).unwrap();
    assert_eq!(wrong.remove(), Err(CellError::Unavailable));
    drop(wrong);
    assert!(sim.open().is_ok());
    assert_eq!(sim.cell().remove(), Ok(()));
    assert_eq!(error(sim.open()), LedgerError::CellMissing);
    assert_eq!(sim.cell().remove(), Err(CellError::Missing));
    // One that was made but never written can be removed too.
    sim.cell().create().unwrap();
    assert_eq!(sim.cell().remove(), Ok(()));
    assert_eq!(sim.cell().create(), Ok(()));
}

/// Its secret is lost, for example with the disk. The TPM owner can still remove
/// it, but nothing that merely has the same number.
#[test]
fn a_counter_without_its_secret_can_be_discarded_deliberately() {
    let sim = Sim::new();
    let stranger = || TpmCell::simulated(&sim.address(), INDEX, &[0; 32]).unwrap();
    assert_eq!(stranger().present(), Ok(false));
    assert_eq!(stranger().discard(), Err(CellError::Missing));
    drop(sim.set_up());
    assert_eq!(stranger().present(), Ok(true));
    assert_eq!(stranger().discard(), Ok(()));
    assert_eq!(stranger().present(), Ok(false));
    // Made, but not written yet.
    sim.cell().create().unwrap();
    assert_eq!(stranger().discard(), Ok(()));

    let number = format!("{INDEX:#x}");
    let ours = "authread|authwrite|no_da";
    for (size, attributes) in [
        ("32", "authread|authwrite"),
        ("32", "authread|authwrite|no_da|ownerread"),
        ("8", ours),
    ] {
        let define = ["-C", "o", "-s", size, "-a", attributes, "-p", "x", &number];
        assert!(sim.tool("tpm2_nvdefine", &define));
        let refused = stranger().discard();
        assert_eq!(refused, Err(CellError::Unavailable), "{size} {attributes}");
        assert!(sim.tool("tpm2_nvundefine", &["-C", "o", &number]));
    }
    // The same command makes one that is accepted, so the refusals mean something.
    let define = ["-C", "o", "-s", "32", "-a", ours, "-p", "x", &number];
    assert!(sim.tool("tpm2_nvdefine", &define));
    assert_eq!(stranger().discard(), Ok(()));
}

/// A TPM with hardware behind it is only used if a person has named it, so the
/// name must belong to one TPM and stay with it.
#[test]
fn a_tpm_has_a_name_of_its_own_that_stays() {
    let (mut sim, other) = (Sim::new(), Sim::new());
    let name = name_of(&sim.address()).unwrap();
    let hex = name.strip_prefix("tpm-").unwrap();
    assert!(hex.len() == 16 && hex.bytes().all(|b| b.is_ascii_hexdigit()));
    assert_ne!(name_of(&other.address()).unwrap(), name);
    drop(sim.set_up());
    sim.cut_power();
    sim.start();
    // More often than the TPM has room for keys: none may stay behind.
    for _ in 0..8 {
        assert_eq!(name_of(&sim.address()).unwrap(), name);
    }
    assert!(sim.open().is_ok(), "asking changes nothing");
    assert!(sim.tool("tpm2_clear", &["-c", "p"]));
    assert_eq!(name_of(&sim.address()).unwrap(), name, "cleared");

    assert!(Access::named(&sim.address(), &name).is_ok());
    let refused = Err(ConnectError::OtherTpm);
    for wrong in ["", "tpm-", hex, &name[..19], &format!("{name}0")] {
        assert_eq!(Access::named(&sim.address(), wrong), refused, "{wrong}");
    }
    assert_eq!(Access::named(&other.address(), &name), refused);
    sim.cut_power();
    let gone = Access::named(&sim.address(), &name);
    assert_eq!(gone, Err(ConnectError::Unavailable));
    for no_tpm in ["device:/dev/null", "device:/dev/tpm0", "tabrmd:"] {
        let refused = Access::named(no_tpm, &name);
        assert_eq!(refused, Err(ConnectError::NotASimulator), "{no_tpm}");
    }
}

/// The measurement that matters for wear: TPM writes for each kind of request.
#[test]
fn only_real_changes_write_to_the_tpm() {
    struct Counting(TpmCell, std::rc::Rc<std::cell::Cell<u64>>);
    impl Cell for Counting {
        fn read(&mut self) -> Result<Digest, CellError> {
            self.0.read()
        }
        fn write(&mut self, value: &Digest) -> Result<(), CellError> {
            self.1.set(self.1.get() + 1);
            self.0.write(value)
        }
    }
    let sim = Sim::new();
    drop(sim.set_up());
    let count = std::rc::Rc::new(std::cell::Cell::new(0));
    let cell = Counting(sim.cell(), count.clone());
    let mut ledger = Ledger::open(&sim.counter(), cell, LIMIT).unwrap();
    let cost = |ledger: &mut Ledger<Counting>, act: &dyn Fn(&mut Ledger<Counting>)| {
        count.set(0);
        act(ledger);
        count.get()
    };
    assert_eq!(
        cost(&mut ledger, &|l| l
            .register(VAULT, STORE, mark(1, 1))
            .unwrap()),
        1
    );
    assert_eq!(
        cost(&mut ledger, &|l| save(l, 2).unwrap()),
        1,
        "one Vault save"
    );
    assert_eq!(
        cost(&mut ledger, &|l| {
            l.read(VAULT, STORE).unwrap();
        }),
        0
    );
    assert_eq!(
        cost(&mut ledger, &|l| assert!(save(l, 2).is_err())),
        0,
        "a refused request"
    );
    let ten = cost(&mut ledger, &|l| (3..=12).for_each(|n| save(l, n).unwrap()));
    assert_eq!(ten, 10, "ten Vault saves");
}

/// Kill the counter and cut the TPM's power at random moments. Every change
/// that was confirmed must survive, and nothing may be a mixture.
#[test]
fn sudden_death_of_either_side_keeps_every_confirmed_change() {
    let mut sim = Sim::new();
    let mut ledger = sim.set_up();
    ledger.register(VAULT, STORE, mark(1, 1)).unwrap();
    drop(ledger);
    let mut reached = 1;
    let mut unheard = 0;
    for round in 0..30_u64 {
        let mut child = Command::new(std::env::current_exe().unwrap())
            .args(["--exact", "crash_writer", "--nocapture"])
            .env("KEYRING_TPM_TEST_ADDRESS", sim.address())
            .env("KEYRING_TPM_TEST_DIR", sim.counter())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        let mut lines = BufReader::new(child.stdout.take().unwrap())
            .lines()
            .map_while(Result::ok)
            .filter_map(|line| line.strip_prefix("saved ")?.parse::<u64>().ok());
        let first = lines.next().expect("the writer made progress");
        std::thread::sleep(Duration::from_micros(1700 * round));
        if round % 2 == 0 {
            sim.cut_power();
            child.kill().unwrap();
        } else {
            child.kill().unwrap();
            sim.cut_power();
        }
        child.wait().unwrap();
        let confirmed = lines.last().unwrap_or(first);
        sim.start();
        let mut ledger = sim.open().unwrap();
        let current = ledger.read(VAULT, STORE).unwrap();
        let found = current.generation;
        assert_eq!(current, mark(found, found as u8));
        assert!(
            confirmed > reached && found >= confirmed,
            "a change was lost"
        );
        assert!(found <= confirmed + 1, "a change nobody asked for");
        // Set-up, registration and one write for each later save.
        assert_eq!(ledger.wear().writes, found + 1, "a write was not counted");
        unheard += found - confirmed;
        reached = found;
    }
    println!("reached {reached}; {unheard} of 30 stops fell between a change and its reply");
}

/// Helper process for the test above. Does nothing in an ordinary run.
#[test]
fn crash_writer() {
    let Ok(address) = std::env::var("KEYRING_TPM_TEST_ADDRESS") else {
        return;
    };
    let dir = std::env::var_os("KEYRING_TPM_TEST_DIR").unwrap();
    let cell = TpmCell::simulated(&address, INDEX, &SECRET).unwrap();
    let mut ledger = Ledger::open(Path::new(&dir), cell, LIMIT).unwrap();
    let mut generation = ledger.read(VAULT, STORE).unwrap().generation;
    loop {
        generation += 1;
        if save(&mut ledger, generation).is_err() {
            std::process::exit(3);
        }
        println!("\nsaved {generation}");
    }
}

/// Someone with the TPM owner's authority can remove the index and make a new
/// one holding an old digest. Files alone are not enough for this.
#[test]
fn limit_tpm_owner_and_index_secret_together_can_roll_back() {
    let sim = Sim::new();
    let mut ledger = sim.set_up();
    ledger.register(VAULT, STORE, mark(1, 1)).unwrap();
    let old = sim.dir.join("old");
    copy(&sim.counter(), &old);
    drop(ledger);
    let digest = sim.cell().read().unwrap();
    save(&mut sim.open().unwrap(), 2).unwrap();
    assert!(sim.tool("tpm2_nvundefine", &["-C", "o", &format!("{INDEX:#x}")]));
    let mut cell = sim.cell();
    cell.create().unwrap();
    cell.write(&digest).unwrap();
    drop(cell);
    copy(&old, &sim.counter());
    let current = sim.open().unwrap().read(VAULT, STORE);
    assert_eq!(current, Ok(mark(1, 1)), "the rollback is not noticed");
}

/// Power fails between the first file and the first TPM write.
#[test]
fn an_interrupted_set_up_can_be_repeated_after_power_returns() {
    struct Stopped(TpmCell);
    impl Cell for Stopped {
        fn read(&mut self) -> Result<Digest, CellError> {
            self.0.read()
        }
        fn write(&mut self, _: &Digest) -> Result<(), CellError> {
            Err(CellError::Unavailable)
        }
    }
    let mut sim = Sim::new();
    let mut cell = sim.cell();
    cell.create().unwrap();
    let stopped = Ledger::set_up(&sim.counter(), Stopped(cell), LIMIT);
    assert_eq!(error(stopped), LedgerError::Unavailable);
    sim.cut_power();
    sim.start();
    assert_eq!(error(sim.open()), LedgerError::CellMissing);
    let mut ledger = Ledger::set_up(&sim.counter(), sim.cell(), LIMIT).unwrap();
    ledger.register(VAULT, STORE, mark(1, 1)).unwrap();
    drop(ledger);
    assert_eq!(sim.open().unwrap().read(VAULT, STORE), Ok(mark(1, 1)));
}
