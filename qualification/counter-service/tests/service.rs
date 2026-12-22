//! One user talking to the real socket, and several users in the rules.
//! `test_users.py` runs the program with different real users.

use keyring_core::generation::{CounterModel, Mark, Refusal, StoreLabel};
use keyring_counter_service::client::{Client, NoAnswer};
use keyring_counter_service::server::{Server, PATIENCE, SOCKET};
use keyring_counter_service::service::{Policy, Service};
use keyring_counter_service::wire::{Answer, Request, ANSWER, REQUEST};
use keyring_counter_service::{Counter, Fault};
use std::fs::{self, Permissions};
use std::io::{Read, Write};
use std::os::unix::fs::{symlink, PermissionsExt};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::{Duration, Instant};

const STORE: StoreLabel = StoreLabel([7; 16]);

fn mark(generation: u64, save: u8) -> Mark {
    Mark {
        generation,
        save: [save; 24],
    }
}

fn me() -> u32 {
    rustix::process::geteuid().as_raw()
}

struct Folder(PathBuf);

impl Folder {
    fn new() -> Self {
        static NEXT: AtomicU32 = AtomicU32::new(0);
        let number = NEXT.fetch_add(1, Ordering::Relaxed);
        let name = format!("counter-service-{}-{number}", std::process::id());
        let path = std::env::temp_dir().join(name);
        fs::create_dir(&path).unwrap();
        fs::set_permissions(&path, Permissions::from_mode(0o755)).unwrap();
        Self(path)
    }
}

impl Drop for Folder {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn policy() -> Policy {
    let mut policy = Policy::new([me()]).unwrap();
    policy.changes_at_once = 1_000;
    policy
}

/// A service on its own thread, until the test program ends.
fn serve<C: Counter + Send + 'static>(folder: &Folder, counter: C) -> Client {
    let mut server = Server::start(&folder.0, counter, policy()).unwrap();
    std::thread::spawn(move || loop {
        server.serve_one().unwrap();
    });
    Client::new(&folder.0, me())
}

#[test]
fn follows_the_shared_contract_cases_over_the_socket() {
    let folder = Folder::new();
    let client = serve(&folder, CounterModel::new());
    let parse = |text: &str| {
        let (generation, save) = text.split_once(':').unwrap();
        mark(generation.parse().unwrap(), save.parse().unwrap())
    };
    let mut store = StoreLabel([0; 16]);
    let mut checked = 0;
    let cases = include_str!("../../../tests/fixtures/counter-contract-v2.txt");
    for line in cases
        .lines()
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
    {
        if line.starts_with("store ") {
            store.0[0] += 1;
            continue;
        }
        let (call, expected) = line.split_once(" => ").unwrap();
        let words: Vec<_> = call.split(' ').collect();
        let request = match words[0] {
            "read" => Request::Read(store),
            "register" => Request::Register(store, parse(words[1])),
            _ => Request::Advance(store, parse(words[1]), parse(words[2])),
        };
        let shown = match client.ask(request).unwrap() {
            Answer::Done => "ok".into(),
            Answer::Current(m) => format!("{}:{}", m.generation, m.save[0]),
            Answer::Unknown => "unknown".into(),
            Answer::Exists => "exists".into(),
            Answer::Conflict => "conflict".into(),
            other => format!("{other:?}"),
        };
        assert_eq!(shown, expected, "{line}");
        checked += 1;
    }
    assert_eq!(checked, 33);
    assert_eq!(client.ask(Request::Wear), Ok(Answer::DoesNotWear));
}

#[test]
fn users_neither_see_nor_change_each_other() {
    let now = Instant::now();
    let mut service = Service::new(CounterModel::new(), Policy::new([1, 2]).unwrap());
    let mut ask = |user, request| service.answer(user, request, now);
    let next = Request::Advance(STORE, mark(1, 1), mark(2, 2));
    assert_eq!(ask(1, Request::Register(STORE, mark(1, 1))), Answer::Done);
    let never_made = Request::Read(StoreLabel([9; 16]));
    assert_eq!(ask(2, Request::Read(STORE)), ask(2, never_made));
    assert_eq!(ask(2, next), Answer::Unknown);
    assert_ne!(ask(2, Request::Register(STORE, mark(1, 5))), Answer::Done);
    assert_eq!(ask(1, Request::Read(STORE)), Answer::Current(mark(1, 1)));
    // A user who is not on the list learns nothing and changes nothing.
    for request in [Request::Read(STORE), next, Request::Wear] {
        assert_eq!(ask(3, request), Answer::Unknown);
    }
    let own = Request::Register(StoreLabel([3; 16]), mark(1, 1));
    assert_eq!(ask(3, own), Answer::Unknown);
    assert_eq!(ask(1, next), Answer::Done);
}

#[test]
fn a_policy_needs_users_that_can_be_told_apart() {
    assert!(Policy::new([]).is_none());
    assert!(Policy::new([1000, 65_534]).is_none());
    assert!(Policy::new([u32::MAX]).is_none());
    assert!(Policy::new([1000]).is_some());
}

/// A program that saves without end must not use up the hardware, and must not
/// hold up anybody else.
#[test]
fn too_many_changes_have_to_wait() {
    let start = Instant::now();
    let mut policy = Policy::new([1, 2]).unwrap();
    policy.changes_at_once = 3;
    policy.one_more_after = Duration::from_secs(60);
    let mut service = Service::new(CounterModel::new(), policy);
    let other = StoreLabel([8; 16]);
    let mut at = 0;
    let mut save = |service: &mut Service<_>, seconds| {
        let now = start + Duration::from_secs(seconds);
        let request = match at {
            0 => Request::Register(STORE, mark(1, 1)),
            _ => Request::Advance(STORE, mark(at, at as u8), mark(at + 1, at as u8 + 1)),
        };
        let answer = service.answer(1, request, now);
        at += u64::from(answer == Answer::Done);
        answer
    };
    for _ in 0..3 {
        assert_eq!(save(&mut service, 0), Answer::Done);
    }
    // Refused requests are free, and reading always works.
    let wrong = Request::Advance(STORE, mark(9, 9), mark(10, 10));
    assert_eq!(save(&mut service, 59), Answer::Later);
    assert_eq!(service.answer(1, wrong, start), Answer::Later);
    let current = Answer::Current(mark(3, 3));
    assert_eq!(service.answer(1, Request::Read(STORE), start), current);
    let register = Request::Register(other, mark(1, 1));
    assert_eq!(service.answer(2, register, start), Answer::Done);
    // One more each minute, and never more than three at once.
    assert_eq!(save(&mut service, 60), Answer::Done);
    assert_eq!(save(&mut service, 119), Answer::Later);
    let later = start + Duration::from_secs(120);
    for _ in 0..5 {
        assert_eq!(service.answer(1, wrong, later), Answer::Conflict);
    }
    assert_eq!(save(&mut service, 120), Answer::Done);
    for _ in 0..3 {
        assert_eq!(save(&mut service, 100_000), Answer::Done);
    }
    assert_eq!(save(&mut service, 100_059), Answer::Later);
    assert_eq!(save(&mut service, 100_060), Answer::Done);
}

#[test]
fn one_user_cannot_take_all_the_room() {
    let now = Instant::now();
    let mut policy = Policy::new([1, 2]).unwrap();
    policy.stores_per_user = 2;
    let mut service = Service::new(CounterModel::new(), policy);
    let register = |n| Request::Register(StoreLabel([n; 16]), mark(1, 1));
    assert_eq!(service.answer(1, register(1), now), Answer::Done);
    assert_eq!(service.answer(1, register(2), now), Answer::Done);
    assert_eq!(service.answer(1, register(3), now), Answer::Full);
    assert_eq!(service.answer(1, register(2), now), Answer::Exists);
    assert_eq!(service.answer(2, register(4), now), Answer::Done);
}

/// A counter with a write limit, or one that has stopped answering.
struct Worn(CounterModel, Fault);

impl Counter for Worn {
    fn read(&mut self, owner: u64, store: StoreLabel) -> Result<Mark, Fault> {
        Counter::read(&mut self.0, owner, store)
    }
    fn register(&mut self, owner: u64, store: StoreLabel, first: Mark) -> Result<(), Fault> {
        Counter::register(&mut self.0, owner, store, first)
    }
    fn advance(&mut self, _: u64, _: StoreLabel, _: Mark, _: Mark) -> Result<(), Fault> {
        Err(self.1)
    }
    fn stores(&mut self, owner: u64) -> Result<usize, Fault> {
        self.0.stores(owner)
    }
    fn wear(&mut self) -> Result<Option<(u64, bool)>, Fault> {
        Ok(Some((5, true)))
    }
}

#[test]
fn a_limit_and_an_unclear_outcome_are_passed_on() {
    for (fault, answer) in [
        (Fault::Exhausted, Answer::Exhausted),
        (Fault::NotDone, Answer::Later),
        (Fault::Unavailable, Answer::Unavailable),
    ] {
        let folder = Folder::new();
        let client = serve(&folder, Worn(CounterModel::new(), fault));
        client.ask(Request::Register(STORE, mark(1, 1))).unwrap();
        let next = Request::Advance(STORE, mark(1, 1), mark(2, 2));
        assert_eq!(client.ask(next), Ok(answer));
        assert_eq!(client.ask(Request::Wear), Ok(Answer::Wear(5, true)));
    }
    // An unclear change may have worn the hardware, so it counts. A refusal at
    // the limit did not.
    for (fault, last) in [
        (Fault::Exhausted, Answer::Exhausted),
        (Fault::Unavailable, Answer::Later),
        (Fault::Refused(Refusal::Conflict), Answer::Conflict),
    ] {
        let mut policy = Policy::new([1]).unwrap();
        policy.changes_at_once = 1;
        let mut service = Service::new(Worn(CounterModel::new(), fault), policy);
        let next = Request::Advance(STORE, mark(1, 1), mark(2, 2));
        let now = Instant::now();
        service.answer(1, next, now);
        assert_eq!(service.answer(1, next, now), last);
    }
}

/// How often the hardware was asked, by a counter whose writes all fail.
struct Failing(std::rc::Rc<std::cell::Cell<u32>>);

impl Counter for Failing {
    fn read(&mut self, _: u64, _: StoreLabel) -> Result<Mark, Fault> {
        Err(Fault::Refused(Refusal::Unknown))
    }
    fn register(&mut self, _: u64, _: StoreLabel, _: Mark) -> Result<(), Fault> {
        self.0.set(self.0.get() + 1);
        Err(Fault::NotDone)
    }
    fn advance(&mut self, _: u64, _: StoreLabel, _: Mark, _: Mark) -> Result<(), Fault> {
        unreachable!()
    }
    fn stores(&mut self, _: u64) -> Result<usize, Fault> {
        match self.0.get() {
            0..5 => Ok(0),
            _ => Err(Fault::Unavailable),
        }
    }
    fn wear(&mut self) -> Result<Option<(u64, bool)>, Fault> {
        Err(Fault::Unavailable)
    }
}

/// Writes that fail may still wear the hardware. And a counter that cannot be
/// asked must not look like one with room to spare.
#[test]
fn failing_writes_are_limited_and_nothing_is_guessed() {
    let tries = std::rc::Rc::new(std::cell::Cell::new(0));
    let mut policy = Policy::new([1]).unwrap();
    policy.changes_at_once = 3;
    let mut service = Service::new(Failing(tries.clone()), policy);
    let now = Instant::now();
    let register = Request::Register(STORE, mark(1, 1));
    for _ in 0..9 {
        assert_eq!(service.answer(1, register, now), Answer::Later);
    }
    assert_eq!(tries.get(), 3);
    tries.set(5);
    assert_eq!(service.answer(1, register, now), Answer::Unavailable);
    assert_eq!(service.answer(1, Request::Wear, now), Answer::Unavailable);
}

fn raw(folder: &Folder, bytes: &[u8]) -> Option<Answer> {
    let mut stream = UnixStream::connect(folder.0.join(SOCKET)).unwrap();
    stream.write_all(bytes).unwrap();
    let mut answer = [0; ANSWER];
    stream.read_exact(&mut answer).ok()?;
    Answer::from_bytes(&answer)
}

#[test]
fn malformed_requests_change_nothing() {
    let folder = Folder::new();
    let client = serve(&folder, CounterModel::new());
    client.ask(Request::Register(STORE, mark(1, 1))).unwrap();
    let good = Request::Advance(STORE, mark(1, 1), mark(2, 2)).to_bytes();
    for at in 0..8 {
        let mut bad = good;
        bad[at] ^= 0x40;
        assert_eq!(raw(&folder, &bad), Some(Answer::Bad), "byte {at}");
    }
    for (request, unused) in [
        (Request::Read(STORE), 24..REQUEST),
        (Request::Register(STORE, mark(1, 1)), 56..REQUEST),
        (Request::Wear, 8..REQUEST),
    ] {
        for at in unused {
            let mut bad = request.to_bytes();
            bad[at] = 1;
            assert_eq!(Request::from_bytes(&bad), None, "byte {at}");
        }
    }
    let current = Ok(Answer::Current(mark(1, 1)));
    assert_eq!(client.ask(Request::Read(STORE)), current);
}

#[test]
fn every_answer_survives_the_wire_and_damage_is_noticed() {
    let answers = [
        Answer::Done,
        Answer::Current(mark(3, 4)),
        Answer::Wear(9, true),
        Answer::Wear(9, false),
        Answer::DoesNotWear,
        Answer::Unknown,
        Answer::Exists,
        Answer::Conflict,
        Answer::Full,
        Answer::Exhausted,
        Answer::Later,
        Answer::Unavailable,
        Answer::Bad,
    ];
    for answer in answers {
        let bytes = answer.to_bytes();
        assert_eq!(Answer::from_bytes(&bytes), Some(answer));
        for at in [0, 4, 7] {
            let mut bad = bytes;
            bad[at] ^= 1;
            assert_eq!(Answer::from_bytes(&bad), None);
        }
    }
    let mut extra = Answer::Done.to_bytes();
    extra[20] = 1;
    assert_eq!(Answer::from_bytes(&extra), None);
}

/// Somebody who connects and then dawdles holds up the others only briefly, and
/// what they never finished asking is never done.
#[test]
fn a_slow_caller_is_cut_off() {
    let folder = Folder::new();
    let client = serve(&folder, CounterModel::new());
    client.ask(Request::Register(STORE, mark(1, 1))).unwrap();
    let bytes = Request::Advance(STORE, mark(1, 1), mark(2, 2)).to_bytes();
    let mut slow = UnixStream::connect(folder.0.join(SOCKET)).unwrap();
    let start = Instant::now();
    // A byte now and then must not start the clock again.
    let dripping = std::thread::spawn(move || {
        for byte in bytes {
            if slow.write_all(&[byte]).is_err() {
                return;
            }
            std::thread::sleep(PATIENCE / 10);
        }
    });
    std::thread::sleep(PATIENCE / 10);
    let current = Ok(Answer::Current(mark(1, 1)));
    assert_eq!(client.ask(Request::Read(STORE)), current);
    let waited = start.elapsed();
    assert!(waited > PATIENCE / 2, "it was not behind the slow caller");
    assert!(waited < PATIENCE * 3, "held up for {waited:?}");
    dripping.join().unwrap();
    assert_eq!(client.ask(Request::Read(STORE)), current);
}

/// A counter that takes its time, as a TPM does.
struct Slow(CounterModel);

impl Counter for Slow {
    fn read(&mut self, owner: u64, store: StoreLabel) -> Result<Mark, Fault> {
        Counter::read(&mut self.0, owner, store)
    }
    fn register(&mut self, owner: u64, store: StoreLabel, first: Mark) -> Result<(), Fault> {
        Counter::register(&mut self.0, owner, store, first)
    }
    fn advance(
        &mut self,
        owner: u64,
        store: StoreLabel,
        current: Mark,
        next: Mark,
    ) -> Result<(), Fault> {
        std::thread::sleep(Duration::from_millis(300));
        Counter::advance(&mut self.0, owner, store, current, next)
    }
    fn stores(&mut self, owner: u64) -> Result<usize, Fault> {
        self.0.stores(owner)
    }
    fn wear(&mut self) -> Result<Option<(u64, bool)>, Fault> {
        Ok(None)
    }
}

/// Vault deletes the save that is not current. If a change that it gave up on
/// could still happen after it asked what is current, the wrong one would go.
#[test]
fn a_change_never_happens_after_a_later_question_was_answered() {
    let folder = Folder::new();
    let mut client = serve(&folder, Slow(CounterModel::new()));
    client.ask(Request::Register(STORE, mark(1, 1))).unwrap();
    client.patience = Duration::from_millis(50);
    let given_up = client.ask(Request::Advance(STORE, mark(1, 1), mark(2, 2)));
    assert_eq!(given_up, Err(NoAnswer::Unclear));
    client.patience = Duration::from_secs(10);
    let told = client.ask(Request::Read(STORE));
    std::thread::sleep(Duration::from_millis(400));
    assert_eq!(client.ask(Request::Read(STORE)), told);
}

#[test]
fn only_the_expected_service_is_asked() {
    let folder = Folder::new();
    serve(&folder, CounterModel::new());
    let wrong = Client::new(&folder.0, me() + 1);
    let register = Request::Register(STORE, mark(1, 1));
    assert_eq!(wrong.ask(register), Err(NoAnswer::WrongServer));
    let right = Client::new(&folder.0, me());
    assert_eq!(right.ask(Request::Read(STORE)), Ok(Answer::Unknown));
    let nowhere = Client::new(Path::new("/nonexistent"), me());
    assert_eq!(nowhere.ask(register), Err(NoAnswer::Unreachable));
}

#[test]
fn the_socket_is_only_made_where_nobody_else_can_replace_it() {
    let start = |path: &Path| Server::start(path, CounterModel::new(), policy()).map(drop);
    let folder = Folder::new();
    for mode in [0o775, 0o757, 0o777] {
        fs::set_permissions(&folder.0, Permissions::from_mode(mode)).unwrap();
        assert!(start(&folder.0).is_err(), "{mode:o}");
    }
    fs::set_permissions(&folder.0, Permissions::from_mode(0o755)).unwrap();
    let link = folder.0.join("link");
    symlink(&folder.0, &link).unwrap();
    assert!(start(&link).is_err());
    if me() != 0 {
        assert!(start(Path::new("/usr")).is_err(), "somebody else's folder");
    }

    // A socket left behind is replaced, but never while its service runs.
    let running = Server::start(&folder.0, CounterModel::new(), policy()).unwrap();
    assert!(start(&folder.0).is_err());
    let path = running.path().to_owned();
    drop(running);
    assert!(path.exists());
    assert!(start(&folder.0).is_ok());
    fs::remove_file(&path).unwrap();
    fs::write(&path, "keep").unwrap();
    assert!(start(&folder.0).is_err());
    assert_eq!(fs::read_to_string(&path).unwrap(), "keep");
}
