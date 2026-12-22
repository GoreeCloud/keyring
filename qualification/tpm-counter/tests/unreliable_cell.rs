//! The ledger against a cell that fails in every way a TPM link can.
use keyring_core::generation::{Mark, StoreLabel};
use keyring_tpm_counter_qualification::ledger::{Ledger, LedgerError, Wear, WriteLimit};
use keyring_tpm_counter_qualification::{Cell, CellError, Digest};
use std::cell::RefCell;
use std::path::PathBuf;
use std::rc::Rc;

#[derive(Clone, Copy, PartialEq)]
enum Fault {
    None,
    /// The write is lost.
    Dropped,
    /// The write happens, but the reply is lost.
    ReplyLost,
    /// As above, and nothing can be read afterwards either.
    DroppedThenSilent,
    ReplyLostThenSilent,
}

struct State {
    value: Option<Digest>,
    fault: Fault,
    silent: bool,
}

#[derive(Clone)]
struct Fake(Rc<RefCell<State>>);

impl Cell for Fake {
    fn read(&mut self) -> Result<Digest, CellError> {
        let state = self.0.borrow();
        if state.silent {
            return Err(CellError::Unavailable);
        }
        state.value.ok_or(CellError::Missing)
    }

    fn write(&mut self, value: &Digest) -> Result<(), CellError> {
        let mut state = self.0.borrow_mut();
        let fault = state.fault;
        if !matches!(fault, Fault::Dropped | Fault::DroppedThenSilent) {
            state.value = Some(*value);
        }
        state.silent = matches!(fault, Fault::DroppedThenSilent | Fault::ReplyLostThenSilent);
        match fault {
            Fault::None => Ok(()),
            _ => Err(CellError::Unavailable),
        }
    }
}

struct Setup {
    dir: PathBuf,
    cell: Fake,
}

impl Setup {
    fn new(name: &str) -> Self {
        let dir = std::env::temp_dir().join(format!("keyring-cell-{}-{name}", std::process::id()));
        std::fs::create_dir(&dir).unwrap();
        let cell = Fake(Rc::new(RefCell::new(State {
            value: None,
            fault: Fault::None,
            silent: false,
        })));
        Self { dir, cell }
    }

    fn open(&self) -> Result<Ledger<Fake>, LedgerError> {
        Ledger::open(&self.dir, self.cell.clone(), LIMIT)
    }

    fn states(&self) -> usize {
        let names = std::fs::read_dir(&self.dir).unwrap();
        names
            .filter(|e| e.as_ref().unwrap().file_name() != "lock")
            .count()
    }
}

impl Drop for Setup {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

const STORE: StoreLabel = StoreLabel([7; 16]);
const LIMIT: WriteLimit = WriteLimit::profile_minimum();

fn mark(n: u8) -> Mark {
    Mark {
        generation: n.into(),
        save: [n; 24],
    }
}

fn error<T>(result: Result<T, LedgerError>) -> LedgerError {
    result.err().expect("expected a refusal")
}

#[test]
fn every_failed_write_is_resolved_or_reported_as_unclear() {
    for (n, fault, answer, happened) in [
        (0, Fault::Dropped, Err(LedgerError::NothingChanged), false),
        (1, Fault::ReplyLost, Ok(()), true),
        (
            2,
            Fault::DroppedThenSilent,
            Err(LedgerError::Unavailable),
            false,
        ),
        (
            3,
            Fault::ReplyLostThenSilent,
            Err(LedgerError::Unavailable),
            true,
        ),
    ] {
        let setup = Setup::new(&format!("fault-{n}"));
        let mut ledger = Ledger::set_up(&setup.dir, setup.cell.clone(), LIMIT).unwrap();
        ledger.register(1, STORE, mark(1)).unwrap();
        setup.cell.0.borrow_mut().fault = fault;
        let landed = mark(if happened { 2 } else { 1 });
        let after = mark(if happened { 3 } else { 2 });
        assert_eq!(ledger.advance(1, STORE, mark(1), mark(2)), answer, "{n}");
        {
            let mut state = setup.cell.0.borrow_mut();
            state.fault = Fault::None;
            state.silent = false;
        }
        if answer == Err(LedgerError::Unavailable) {
            // Unclear: refuse everything, even reading, until reopened.
            assert_eq!(error(ledger.read(1, STORE)), LedgerError::Unavailable);
            let more = ledger.advance(1, STORE, landed, after);
            assert_eq!(error(more), LedgerError::Unavailable);
        } else {
            assert_eq!(ledger.read(1, STORE), Ok(landed), "{n}");
        }
        drop(ledger);
        let mut ledger = setup.open().unwrap();
        assert_eq!(ledger.read(1, STORE), Ok(landed), "{n}");
        assert_eq!(setup.states(), 1, "{n}: only the current state remains");
        ledger.advance(1, STORE, landed, after).unwrap();
    }
}

#[test]
fn a_change_behind_our_back_stops_the_ledger() {
    let setup = Setup::new("behind");
    let mut ledger = Ledger::set_up(&setup.dir, setup.cell.clone(), LIMIT).unwrap();
    ledger.register(1, STORE, mark(1)).unwrap();
    setup.cell.0.borrow_mut().value = Some([9; 32]);
    let refused = ledger.advance(1, STORE, mark(1), mark(2));
    assert_eq!(error(refused), LedgerError::Unavailable);
    assert_eq!(
        setup.cell.0.borrow().value,
        Some([9; 32]),
        "not overwritten"
    );
    drop(ledger);
    assert_eq!(error(setup.open()), LedgerError::StateMissing);
}

#[test]
fn setting_up_never_replaces_anything() {
    let setup = Setup::new("setup");
    assert_eq!(error(setup.open()), LedgerError::CellMissing);
    let mut ledger = Ledger::set_up(&setup.dir, setup.cell.clone(), LIMIT).unwrap();
    ledger.register(1, STORE, mark(1)).unwrap();
    drop(ledger);
    let again = Ledger::set_up(&setup.dir, setup.cell.clone(), LIMIT);
    assert_eq!(error(again), LedgerError::AlreadySetUp);

    // Files without a cell, and a cell without files.
    let value = setup.cell.0.borrow_mut().value.take();
    let files_only = Ledger::set_up(&setup.dir, setup.cell.clone(), LIMIT);
    assert_eq!(error(files_only), LedgerError::AlreadySetUp);
    setup.cell.0.borrow_mut().value = value;
    let empty = Setup::new("setup-empty");
    let cell_only = Ledger::set_up(&empty.dir, setup.cell.clone(), LIMIT);
    assert_eq!(error(cell_only), LedgerError::AlreadySetUp);
    setup.cell.0.borrow_mut().silent = true;
    let no_answer = Ledger::set_up(&empty.dir, setup.cell.clone(), LIMIT);
    assert_eq!(error(no_answer), LedgerError::AlreadySetUp);
}

/// The disk fails while the new state is written, before the cell changes.
#[test]
fn a_disk_failure_changes_nothing() {
    let setup = Setup::new("disk");
    let mut ledger = Ledger::set_up(&setup.dir, setup.cell.clone(), LIMIT).unwrap();
    ledger.register(1, STORE, mark(1)).unwrap();
    let before = setup.cell.0.borrow().value;
    std::fs::create_dir(setup.dir.join("partial")).unwrap();
    let refused = ledger.advance(1, STORE, mark(1), mark(2));
    assert_eq!(error(refused), LedgerError::NothingChanged);
    assert_eq!(setup.cell.0.borrow().value, before);
    std::fs::remove_dir(setup.dir.join("partial")).unwrap();
    ledger.advance(1, STORE, mark(1), mark(2)).unwrap();
}

/// Power can fail after the first file is written and before the cell is.
#[test]
fn an_interrupted_set_up_can_be_repeated_until_a_store_is_recorded() {
    let setup = Setup::new("interrupted");
    for fault in [Fault::Dropped, Fault::DroppedThenSilent] {
        setup.cell.0.borrow_mut().fault = fault;
        let stopped = Ledger::set_up(&setup.dir, setup.cell.clone(), LIMIT);
        assert_eq!(error(stopped), LedgerError::Unavailable);
        setup.cell.0.borrow_mut().silent = false;
        assert_eq!(setup.states(), 1, "the empty state was left behind");
        assert_eq!(error(setup.open()), LedgerError::CellMissing);
    }
    setup.cell.0.borrow_mut().fault = Fault::None;
    let mut ledger = Ledger::set_up(&setup.dir, setup.cell.clone(), LIMIT).unwrap();
    ledger.register(1, STORE, mark(1)).unwrap();
    drop(ledger);
    setup.cell.0.borrow_mut().value = None;
    let replaced = Ledger::set_up(&setup.dir, setup.cell.clone(), LIMIT);
    assert_eq!(error(replaced), LedgerError::AlreadySetUp);

    // The write happened and only the reply was lost: open it instead.
    let setup = Setup::new("interrupted-late");
    setup.cell.0.borrow_mut().fault = Fault::ReplyLost;
    let unclear = Ledger::set_up(&setup.dir, setup.cell.clone(), LIMIT);
    assert_eq!(error(unclear), LedgerError::Unavailable);
    let again = Ledger::set_up(&setup.dir, setup.cell.clone(), LIMIT);
    assert_eq!(error(again), LedgerError::AlreadySetUp);
    assert!(setup.open().is_ok());
}

#[test]
fn the_write_limit_warns_first_and_then_stops_changes_but_not_reading() {
    let setup = Setup::new("limit");
    let open = |warn, stop| {
        let limit = WriteLimit::new(warn, stop).unwrap();
        Ledger::open(&setup.dir, setup.cell.clone(), limit).unwrap()
    };
    let wear = |writes, left, warn| Wear { writes, left, warn };
    let limit = WriteLimit::new(3, 4).unwrap();
    let mut ledger = Ledger::set_up(&setup.dir, setup.cell.clone(), limit).unwrap();
    assert_eq!(ledger.wear(), wear(1, 3, false));
    ledger.register(1, STORE, mark(1)).unwrap();
    assert_eq!(ledger.wear(), wear(2, 2, false));
    ledger.advance(1, STORE, mark(1), mark(2)).unwrap();
    assert_eq!(ledger.wear(), wear(3, 1, true));
    ledger.advance(1, STORE, mark(2), mark(3)).unwrap();
    assert_eq!(ledger.wear(), wear(4, 0, true));

    let before = setup.cell.0.borrow().value;
    let refused = ledger.advance(1, STORE, mark(3), mark(4));
    assert_eq!(error(refused), LedgerError::LimitReached);
    assert_eq!(setup.cell.0.borrow().value, before, "no write was made");
    assert_eq!(setup.states(), 1, "no file was left");
    assert_eq!(ledger.read(1, STORE), Ok(mark(3)));
    drop(ledger);

    // Reopening does not forget, and a lower limit does not hide the data.
    for (warn, stop) in [(3, 4), (1, 2)] {
        let mut ledger = open(warn, stop);
        assert_eq!(ledger.wear(), wear(4, 0, true));
        let refused = ledger.advance(1, STORE, mark(3), mark(4));
        assert_eq!(error(refused), LedgerError::LimitReached);
        assert_eq!(ledger.read(1, STORE), Ok(mark(3)));
    }
    // Raising the limit is a deliberate choice by whoever opens it.
    let mut ledger = open(5, 6);
    assert_eq!(ledger.wear(), wear(4, 2, false));
    ledger.advance(1, STORE, mark(3), mark(4)).unwrap();
    assert_eq!(ledger.wear(), wear(5, 1, true));
}

#[test]
fn a_limit_must_warn_before_it_stops() {
    assert_eq!(WriteLimit::new(0, 0), None);
    assert_eq!(WriteLimit::new(5, 5), None);
    assert_eq!(WriteLimit::new(6, 5), None);
    assert!(WriteLimit::new(4, 5).is_some());
    assert_eq!(WriteLimit::new(2_500, 3_125), Some(LIMIT));
}

/// A write that fails may still have worn the TPM, so it is counted.
#[test]
fn failed_writes_are_counted() {
    let setup = Setup::new("attempts");
    let mut ledger = Ledger::set_up(&setup.dir, setup.cell.clone(), LIMIT).unwrap();
    ledger.register(1, STORE, mark(1)).unwrap();
    setup.cell.0.borrow_mut().fault = Fault::Dropped;
    for _ in 0..3 {
        let failed = ledger.advance(1, STORE, mark(1), mark(2));
        assert_eq!(error(failed), LedgerError::NothingChanged);
    }
    assert_eq!(ledger.wear().writes, 5);
    setup.cell.0.borrow_mut().fault = Fault::None;
    ledger.advance(1, STORE, mark(1), mark(2)).unwrap();
    drop(ledger);
    assert_eq!(setup.open().unwrap().wear().writes, 6);
}

/// The digest matches in every case here, so only the contents are judged.
#[test]
fn a_named_state_that_makes_no_sense_is_refused() {
    let setup = Setup::new("nonsense");
    drop(Ledger::set_up(&setup.dir, setup.cell.clone(), LIMIT).unwrap());
    let good = [b"GCKCNT03".as_slice(), &1_u64.to_be_bytes()].concat();
    let name = |bytes: &[u8]| {
        let digest = ring::digest::digest(&ring::digest::SHA256, bytes);
        let hex: String = digest.as_ref().iter().map(|b| format!("{b:02x}")).collect();
        std::fs::write(setup.dir.join(format!("state-{hex}")), bytes).unwrap();
        setup.cell.0.borrow_mut().value = Some(digest.as_ref().try_into().unwrap());
    };
    for bad in [
        [b"GCKCNT03".as_slice(), &0_u64.to_be_bytes()].concat(),
        [b"GCKCNT02".as_slice(), &1_u64.to_be_bytes()].concat(),
        [good.as_slice(), &[0]].concat(),
        good[..15].to_vec(),
        Vec::new(),
    ] {
        name(&bad);
        assert_eq!(error(setup.open()), LedgerError::StateMissing, "{bad:?}");
    }
    name(&good);
    assert!(setup.open().is_ok());
}
