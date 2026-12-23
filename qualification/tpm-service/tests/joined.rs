//! The service, its socket and a simulated TPM (swtpm) together.
//! `../counter-service/test_users.py` does the same with different real users.

use keyring_core::generation::{Mark, StoreLabel};
use keyring_counter_service::client::{Client, NoAnswer};
use keyring_counter_service::server::Server;
use keyring_counter_service::service::Policy;
use keyring_counter_service::wire::{Answer, Request};
use keyring_counter_service::Counter;
use keyring_tpm_counter_qualification::device::Access;
use keyring_tpm_counter_qualification::ledger::WriteLimit;
use keyring_tpm_service::TpmCounter;
use std::collections::BTreeSet;
use std::fs::{self, Permissions};
use std::io::{self, BufRead, BufReader, Read, Write};
use std::net::{Shutdown, TcpListener, TcpStream};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{mpsc, Arc, Mutex};
use std::thread;
use std::time::Duration;

const STORE: StoreLabel = StoreLabel([7; 16]);
const NV_WRITE: [u8; 4] = [0, 0, 1, 0x37];
const START_SESSION: [u8; 4] = [0, 0, 1, 0x76];
const FLUSH: [u8; 10] = [0x80, 1, 0, 0, 0, 14, 0, 0, 1, 0x65];

fn me() -> u32 {
    rustix::process::geteuid().as_raw()
}

fn mark(generation: u64) -> Mark {
    Mark {
        generation,
        save: [generation as u8; 24],
    }
}

fn save(next: u64) -> Request {
    Request::Advance(STORE, mark(next - 1), mark(next))
}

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

fn address(port: u16) -> Access {
    Access::simulated(&format!("swtpm:host=127.0.0.1,port={port}")).unwrap()
}

fn stop(child: &mut Option<Child>) {
    if let Some(mut child) = child.take() {
        child.kill().unwrap();
        child.wait().unwrap();
    }
}

/// A folder for the service, and a simulated TPM.
struct Sim {
    dir: PathBuf,
    port: u16,
    tpm: Option<Child>,
    service: Option<Child>,
}

impl Sim {
    fn new() -> Self {
        static NEXT: AtomicU32 = AtomicU32::new(0);
        let number = NEXT.fetch_add(1, Ordering::Relaxed);
        let name = format!("tpm-service-{}-{number}", std::process::id());
        let dir = std::env::temp_dir().join(name);
        fs::create_dir_all(dir.join("tpm")).unwrap();
        fs::create_dir(dir.join("home")).unwrap();
        fs::set_permissions(dir.join("home"), Permissions::from_mode(0o755)).unwrap();
        let port = ports().0.local_addr().unwrap().port();
        let mut sim = Self {
            dir,
            port,
            tpm: None,
            service: None,
        };
        sim.power_on();
        sim
    }

    fn home(&self) -> PathBuf {
        self.dir.join("home")
    }

    fn power_on(&mut self) {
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
            self.tpm = Some(child);

            for _ in 0..200 {
                if self.tpm.as_mut().unwrap().try_wait().unwrap().is_some() {
                    let done = self.tpm.take().unwrap().wait_with_output().unwrap();
                    said = String::from_utf8_lossy(&done.stderr).into_owned();
                    break;
                }
                // It opens them one after the other.
                if listening(self.port) && listening(self.port + 1) {
                    return;
                }
                thread::sleep(Duration::from_millis(10));
            }
            self.cut_power();
            thread::sleep(Duration::from_millis(50));
        }
        panic!("the simulator did not start: {said}");
    }

    fn cut_power(&mut self) {
        stop(&mut self.tpm);
    }

    fn signal(&self, signal: &str) {
        let pid = self.tpm.as_ref().unwrap().id().to_string();
        let done = Command::new("kill").args([signal, &pid]).status().unwrap();
        assert!(done.success());
    }

    /// The program itself, with the write limit given.
    fn program(&self, task: &str, limit: [u64; 2], users: &[u32]) -> Command {
        let mut command = Command::new(env!("CARGO_BIN_EXE_tpm-counter-service"));
        command.arg(task).arg(self.home());
        if task == "serve" {
            command.arg(self.home());
        }
        command.arg(self.port.to_string());
        command.args(limit.map(|n| n.to_string()));
        command.args(users.iter().map(u32::to_string));
        command
    }

    fn set_up(&self) -> bool {
        let mut command = self.program("set-up", [2_500, 3_125], &[]);
        command.output().unwrap().status.success()
    }

    fn start(&mut self) -> Client {
        self.start_with([2_500, 3_125])
    }

    fn start_with(&mut self, limit: [u64; 2]) -> Client {
        let mut child = self
            .program("serve", limit, &[me()])
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        let mut line = String::new();
        let out = child.stdout.take().unwrap();
        BufReader::new(out).read_line(&mut line).unwrap();
        self.service = Some(child);
        assert!(line.contains("Ready"), "{line:?}");
        Client::new(&self.home(), me())
    }

    /// Why the service will not start.
    fn refusal(&self) -> String {
        let mut command = self.program("serve", [2_500, 3_125], &[me()]);
        let child = command.stderr(Stdio::piped()).stdout(Stdio::piped());
        let mut child = child.spawn().unwrap();
        let mut line = String::new();
        let mut out = BufReader::new(child.stdout.take().unwrap());
        out.read_line(&mut line).unwrap();
        let _ = child.kill();
        assert_eq!(line, "", "it started");
        let done = child.wait_with_output().unwrap();
        String::from_utf8(done.stderr).unwrap()
    }
}

impl Drop for Sim {
    fn drop(&mut self) {
        stop(&mut self.service);
        self.cut_power();
        let _ = fs::remove_dir_all(&self.dir);
    }
}

fn copy(from: &Path, to: &Path) {
    let _ = fs::remove_dir_all(to);
    fs::create_dir(to).unwrap();
    fs::set_permissions(to, Permissions::from_mode(0o700)).unwrap();
    for entry in fs::read_dir(from).unwrap() {
        let path = entry.unwrap().path();
        fs::copy(&path, to.join(path.file_name().unwrap())).unwrap();
    }
}

#[test]
fn follows_the_shared_contract_cases_across_power_cuts() {
    let mut sim = Sim::new();
    assert!(sim.set_up());
    let mut client = sim.start();
    let parse = |text: &str| {
        let (generation, save) = text.split_once(':').unwrap();
        Mark {
            generation: generation.parse().unwrap(),
            save: [save.parse().unwrap(); 24],
        }
    };
    let mut store = StoreLabel([0; 16]);
    let mut before = Vec::new();
    let mut checked = 0;
    let cases = include_str!("../../../tests/fixtures/counter-contract-v2.txt");
    for line in cases
        .lines()
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
    {
        if line.starts_with("store ") {
            before.push((store, client.ask(Request::Read(store)).unwrap()));
            stop(&mut sim.service);
            sim.cut_power();
            sim.power_on();
            client = sim.start();
            for (store, known) in &before {
                assert_eq!(client.ask(Request::Read(*store)), Ok(*known));
            }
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
}

/// Kill the service and cut the TPM's power at many moments of a save.
#[test]
fn sudden_death_of_either_side_keeps_every_confirmed_change() {
    let mut sim = Sim::new();
    assert!(sim.set_up());
    let register = Request::Register(STORE, mark(1));
    assert_eq!(sim.start().ask(register), Ok(Answer::Done));
    stop(&mut sim.service);
    let mut reached = 1;
    let mut unheard = 0;
    for round in 0..30_u64 {
        let client = sim.start();
        let (tell, told) = mpsc::channel();
        let saver = thread::spawn(move || {
            let mut next = reached + 1;
            while client.ask(save(next)) == Ok(Answer::Done) {
                tell.send(next).unwrap();
                next += 1;
            }
        });
        let first = told.recv().expect("the saver made progress");
        thread::sleep(Duration::from_micros(1_300 * round));
        if round % 2 == 0 {
            sim.cut_power();
            stop(&mut sim.service);
        } else {
            stop(&mut sim.service);
            sim.cut_power();
        }
        saver.join().unwrap();
        let confirmed = told.iter().last().unwrap_or(first);
        sim.power_on();
        let client = sim.start();
        let Ok(Answer::Current(current)) = client.ask(Request::Read(STORE)) else {
            panic!("no answer after round {round}");
        };
        let found = current.generation;
        assert_eq!(current, mark(found), "a mixture");
        assert!(found >= confirmed, "a confirmed change was lost");
        assert!(found <= confirmed + 1, "a change nobody asked for");
        // Set-up, registration and one write for each save.
        let left = 3_125 - (found + 1);
        assert_eq!(client.ask(Request::Wear), Ok(Answer::Wear(left, false)));
        stop(&mut sim.service);
        unheard += found - confirmed;
        reached = found;
    }
    println!("reached {reached}; {unheard} of 30 stops fell between a change and its reply");
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
enum Lose {
    #[default]
    Command,
    Reply,
}

/// What happens on the way to the TPM.
#[derive(Default)]
struct Trouble {
    /// Commands to let through first, and what to lose then.
    cut: Option<(usize, Lose)>,
    /// Whether nothing gets through after that.
    stays: bool,
    down: bool,
    writes: usize,
    /// Clean up after a lost message, as the resource manager in Linux does
    /// when a program's connection ends. The bare simulator has none.
    manager: bool,
    sessions: BTreeSet<Vec<u8>>,
}

impl Trouble {
    fn clean(&mut self, tpm: u16) {
        if self.manager {
            for session in std::mem::take(&mut self.sessions) {
                let _ = pass([&FLUSH[..], &session].concat(), tpm);
            }
        }
    }
}

/// Between the service and the simulator, to lose one chosen message.
struct Line {
    port: u16,
    trouble: Arc<Mutex<Trouble>>,
}

fn message(stream: &mut TcpStream) -> io::Result<Vec<u8>> {
    let mut bytes = vec![0; 10];
    stream.read_exact(&mut bytes)?;
    let size = u32::from_be_bytes(bytes[2..6].try_into().unwrap());
    bytes.resize(size as usize, 0);
    stream.read_exact(&mut bytes[10..])?;
    Ok(bytes)
}

fn pass(command: Vec<u8>, tpm: u16) -> io::Result<Vec<u8>> {
    let mut tpm = TcpStream::connect(("127.0.0.1", tpm))?;
    tpm.write_all(&command)?;
    message(&mut tpm)
}

fn carry(mut from: TcpStream, to: u16, trouble: &Mutex<Trouble>) -> io::Result<()> {
    loop {
        let command = message(&mut from)?;
        let mut now = trouble.lock().unwrap();
        if now.down {
            return Ok(());
        }
        let lost = match now.cut {
            Some((0, what)) => {
                now.cut = None;
                now.down = now.stays;
                Some(what)
            }
            Some((n, what)) => {
                now.cut = Some((n - 1, what));
                None
            }
            None => None,
        };
        if lost == Some(Lose::Command) {
            now.clean(to);
            return Ok(());
        }
        now.writes += usize::from(command[6..10] == NV_WRITE);
        let starts = command[6..10] == START_SESSION;
        let reply = pass(command, to)?;
        if starts && reply[6..10] == [0; 4] {
            now.sessions.insert(reply[10..14].to_vec());
        }
        if lost == Some(Lose::Reply) {
            now.clean(to);
            return Ok(());
        }
        drop(now);
        from.write_all(&reply)?;
    }
}

fn pipe(from: &TcpStream, to: u16) -> io::Result<()> {
    let up = TcpStream::connect(("127.0.0.1", to))?;
    let (mut from_down, mut to_up) = (from.try_clone()?, up.try_clone()?);
    let asking = thread::spawn(move || {
        let _ = io::copy(&mut from_down, &mut to_up);
        let _ = to_up.shutdown(Shutdown::Write);
    });
    let _ = io::copy(&mut &up, &mut &*from);
    let _ = from.shutdown(Shutdown::Both);
    asking.join().unwrap();
    Ok(())
}

impl Line {
    fn to(tpm: u16) -> Self {
        let (commands, control) = ports();
        let port = commands.local_addr().unwrap().port();
        let trouble = Trouble {
            manager: true,
            ..Default::default()
        };
        let trouble = Arc::new(Mutex::new(trouble));
        let shared = trouble.clone();
        thread::spawn(move || {
            for stream in commands.incoming() {
                let _ = carry(stream.unwrap(), tpm, &shared);
            }
        });
        let shared = trouble.clone();
        thread::spawn(move || {
            for stream in control.incoming() {
                if !shared.lock().unwrap().down {
                    let _ = pipe(&stream.unwrap(), tpm + 1);
                }
            }
        });
        Self { port, trouble }
    }

    fn lose(&self, after: usize, what: Lose, stays: bool) {
        let mut trouble = self.trouble.lock().unwrap();
        trouble.cut = Some((after, what));
        trouble.stays = stays;
        trouble.writes = 0;
    }

    /// Everything works again. Says whether something had been lost.
    fn mend(&self) -> bool {
        let mut trouble = self.trouble.lock().unwrap();
        trouble.down = false;
        trouble.cut.take().is_none()
    }

    fn writes(&self) -> usize {
        self.trouble.lock().unwrap().writes
    }
}

/// The service on a thread, reaching the TPM over a line that can fail.
fn serve(sim: &Sim, line: &Line) -> Client {
    let (home, tpm) = (sim.home(), address(line.port));
    let (tell, told) = mpsc::channel();
    thread::spawn(move || {
        let limit = WriteLimit::new(100_000, 200_000).unwrap();
        let counter = TpmCounter::open(&home, &tpm, limit).unwrap();
        let mut policy = Policy::new([me()]).unwrap();
        policy.changes_at_once = 10_000;
        let mut server = Server::start(&home, counter, policy).unwrap();
        tell.send(()).unwrap();
        loop {
            server.serve_one().unwrap();
        }
    });
    told.recv().unwrap();
    Client::new(&sim.home(), me())
}

/// Lose every message of a save in turn: once the command, once the reply, once
/// for a moment and once until the line is mended. The service must recover by
/// itself, and must not say anything that turns out to be wrong.
#[test]
fn any_lost_message_is_survived_without_a_restart() {
    let sim = Sim::new();
    assert!(sim.set_up());
    let line = Line::to(sim.port);
    let client = serve(&sim, &line);
    let read = || match client.ask(Request::Read(STORE)) {
        Ok(Answer::Current(mark)) => Ok(mark.generation),
        other => Err(other),
    };
    let register = Request::Register(STORE, mark(1));
    assert_eq!(client.ask(register), Ok(Answer::Done));
    let mut at = 1;
    let mut seen = Vec::new();
    for stays in [false, true] {
        for what in [Lose::Command, Lose::Reply] {
            for after in 0.. {
                line.lose(after, what, stays);
                let answer = client.ask(save(at + 1)).unwrap();
                let writes = line.writes();
                if stays && answer == Answer::Unavailable {
                    // Still nothing to go by, so nothing is claimed.
                    for request in [Request::Read(STORE), Request::Wear, save(at + 1)] {
                        assert_eq!(client.ask(request), Ok(Answer::Unavailable));
                    }
                }
                let lost = line.mend();
                let now = read().unwrap_or_else(|got| {
                    panic!("{got:?} after {:?}", (stays, what, after, answer, writes))
                });
                match answer {
                    Answer::Done => assert_eq!(now, at + 1),
                    Answer::Later => assert_eq!(now, at),
                    Answer::Unavailable => assert!(now == at || now == at + 1),
                    other => panic!("{other:?}"),
                }
                assert!(writes <= 1, "written again without need");
                assert!(now == at || writes == 1, "a change without a write");
                assert_eq!(read(), Ok(now), "it changed after it was answered");
                assert_eq!(client.ask(save(now + 1)), Ok(Answer::Done));
                at = now + 1;
                if !lost {
                    break;
                }
                seen.push((stays, what, answer, writes));
            }
        }
    }
    println!("{} losses", seen.len());
    // The write itself was among them, lost before and after it happened. The
    // TPM library needs a new connection then, so the answer is "unclear".
    for stays in [false, true] {
        for (what, writes) in [(Lose::Command, 0), (Lose::Reply, 1)] {
            assert!(seen.contains(&(stays, what, Answer::Unavailable, writes)));
        }
    }
}

/// A weakness that was observed, not a success. Without a resource manager each
/// broken connection can leave a session in the TPM, and it has room for few.
/// Only a restart of the TPM helps then. Nothing wrong is said meanwhile.
#[test]
fn limit_without_a_resource_manager_broken_connections_fill_the_tpm() {
    let mut sim = Sim::new();
    assert!(sim.set_up());
    let line = Line::to(sim.port);
    line.trouble.lock().unwrap().manager = false;
    let client = serve(&sim, &line);
    let register = Request::Register(STORE, mark(1));
    assert_eq!(client.ask(register), Ok(Answer::Done));
    let mut losses = 0;
    // The fourth message of a save is the one that starts a session.
    while client.ask(Request::Read(STORE)) == Ok(Answer::Current(mark(1))) {
        line.lose(3, Lose::Reply, false);
        assert_eq!(client.ask(save(2)), Ok(Answer::Unavailable));
        losses += 1;
        assert!(losses < 10, "the weakness is gone");
    }
    println!("full after {losses} broken connections");
    assert_eq!(client.ask(Request::Read(STORE)), Ok(Answer::Unavailable));
    sim.cut_power();
    sim.power_on();
    let current = Ok(Answer::Current(mark(1)));
    assert_eq!(client.ask(Request::Read(STORE)), current);
    assert_eq!(client.ask(save(2)), Ok(Answer::Done));
}

/// The TPM alone loses power while the service goes on.
#[test]
fn the_service_outlives_its_tpm() {
    let mut sim = Sim::new();
    assert!(sim.set_up());
    let client = sim.start();
    let register = Request::Register(STORE, mark(1));
    assert_eq!(client.ask(register), Ok(Answer::Done));
    for next in 2..6 {
        sim.cut_power();
        assert_eq!(client.ask(save(next)), Ok(Answer::Unavailable));
        assert_eq!(client.ask(Request::Read(STORE)), Ok(Answer::Unavailable));
        sim.power_on();
        let current = Ok(Answer::Current(mark(next - 1)));
        assert_eq!(client.ask(Request::Read(STORE)), current);
        assert_eq!(client.ask(save(next)), Ok(Answer::Done));
    }
}

/// A caller gives up on a TPM that is stuck, and asks again. What it is told
/// then must stay true.
#[test]
fn a_change_never_happens_after_a_later_question_was_answered() {
    let mut sim = Sim::new();
    assert!(sim.set_up());
    let mut client = sim.start();
    let register = Request::Register(STORE, mark(1));
    assert_eq!(client.ask(register), Ok(Answer::Done));
    sim.signal("-STOP");
    client.patience = Duration::from_millis(200);
    assert_eq!(client.ask(save(2)), Err(NoAnswer::Unclear));
    assert_eq!(client.ask(Request::Read(STORE)), Err(NoAnswer::Unclear));
    sim.signal("-CONT");
    client.patience = Duration::from_secs(10);
    let told = client.ask(Request::Read(STORE));
    assert!(matches!(told, Ok(Answer::Current(_))), "{told:?}");
    thread::sleep(Duration::from_millis(300));
    assert_eq!(client.ask(Request::Read(STORE)), told);
}

#[test]
fn restored_or_damaged_files_stop_the_service_with_a_reason() {
    let mut sim = Sim::new();
    let counter = sim.home().join("counter");
    assert!(sim.set_up());
    let client = sim.start();
    client.ask(Request::Register(STORE, mark(1))).unwrap();
    let (old, newest) = (sim.dir.join("old"), sim.dir.join("newest"));
    copy(&counter, &old);
    assert_eq!(client.ask(save(2)), Ok(Answer::Done));
    stop(&mut sim.service);
    copy(&counter, &newest);

    copy(&old, &counter);
    assert!(sim.refusal().contains("restored from a backup"));
    assert!(!sim.set_up(), "it must not start afresh");
    copy(&newest, &counter);
    fs::write(counter.join("secret"), [1; 32]).unwrap();
    assert!(sim.refusal().contains("does not answer"));
    fs::write(counter.join("secret"), [1; 31]).unwrap();
    assert!(sim.refusal().contains("secret is damaged"));
    fs::remove_dir_all(&counter).unwrap();
    assert!(!sim.set_up(), "the TPM still holds the old counter");

    copy(&newest, &counter);
    for mode in [0o710, 0o701, 0o770] {
        fs::set_permissions(&counter, Permissions::from_mode(mode)).unwrap();
        assert!(sim.refusal().contains("Only the service"), "{mode:o}");
    }
    fs::set_permissions(&counter, Permissions::from_mode(0o700)).unwrap();
    let client = sim.start();
    let current = Ok(Answer::Current(mark(2)));
    assert_eq!(client.ask(Request::Read(STORE)), current);
}

/// Old files put in place while the service runs, just before the TPM fails.
#[test]
fn files_restored_under_a_running_service_are_noticed() {
    let mut sim = Sim::new();
    let counter = sim.home().join("counter");
    assert!(sim.set_up());
    let client = sim.start();
    client.ask(Request::Register(STORE, mark(1))).unwrap();
    let old = sim.dir.join("old");
    copy(&counter, &old);
    assert_eq!(client.ask(save(2)), Ok(Answer::Done));
    copy(&old, &counter);
    sim.cut_power();
    assert_eq!(client.ask(save(3)), Ok(Answer::Unavailable));
    sim.power_on();
    for request in [Request::Read(STORE), save(2), save(3)] {
        assert_eq!(client.ask(request), Ok(Answer::Unavailable));
    }
}

#[test]
fn setting_up_can_be_repeated_and_never_replaces_a_counter() {
    let mut sim = Sim::new();
    let counter = sim.home().join("counter");
    assert!(sim.refusal().contains("folder"));
    // Without a TPM it gets as far as the secret.
    sim.cut_power();
    assert!(!sim.set_up());
    let secret = fs::read(counter.join("secret")).unwrap();
    assert_eq!(secret.len(), 32);
    let mode = |path: &Path| fs::metadata(path).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode(&counter), 0o700);
    assert_eq!(mode(&counter.join("secret")), 0o600);
    sim.power_on();
    assert!(sim.set_up());
    let client = sim.start();
    let register = Request::Register(STORE, mark(1));
    assert_eq!(client.ask(register), Ok(Answer::Done));
    stop(&mut sim.service);
    assert!(sim.set_up(), "it is there already");
    assert_eq!(fs::read(counter.join("secret")).unwrap(), secret);
    let client = sim.start();
    let left = Ok(Answer::Wear(3_123, false));
    assert_eq!(client.ask(Request::Wear), left, "setting up again is free");
    // A second service on the same counter does not start.
    assert!(sim.refusal().contains("Another service"));
    assert_eq!(
        client.ask(Request::Read(STORE)),
        Ok(Answer::Current(mark(1)))
    );
}

/// Forgetting is for good, and only for the counter that the files belong to.
#[test]
fn a_forgotten_counter_leaves_nothing_behind() {
    let mut sim = Sim::new();
    let counter = sim.home().join("counter");
    assert!(sim.set_up());
    let client = sim.start();
    client.ask(Request::Register(STORE, mark(1))).unwrap();
    stop(&mut sim.service);
    let kept = sim.dir.join("kept");
    copy(&counter, &kept);
    let tpm = address(sim.port);
    fs::write(counter.join("secret"), [1; 32]).unwrap();
    assert!(TpmCounter::forget(&sim.home(), &tpm).is_err());
    copy(&kept, &counter);
    sim.cut_power();
    assert!(TpmCounter::forget(&sim.home(), &tpm).is_err());
    assert!(counter.exists());
    sim.power_on();
    assert_eq!(TpmCounter::forget(&sim.home(), &tpm), Ok(Some(2)));
    assert!(!counter.exists());
    // Stopped halfway: the TPM has forgotten, the files are still there.
    copy(&kept, &counter);
    assert!(sim.refusal().contains("does not hold this counter"));
    assert_eq!(TpmCounter::forget(&sim.home(), &tpm), Ok(None));
    assert!(sim.set_up(), "a new counter can be made");
    let client = sim.start();
    assert_eq!(client.ask(Request::Read(STORE)), Ok(Answer::Unknown));
}

/// The disk is lost and the TPM is not. Nobody has the secret any more.
#[test]
fn a_counter_whose_files_are_lost_can_be_replaced_deliberately() {
    let mut sim = Sim::new();
    let counter = sim.home().join("counter");
    let tpm = address(sim.port);
    assert!(sim.set_up());
    let client = sim.start();
    client.ask(Request::Register(STORE, mark(1))).unwrap();
    stop(&mut sim.service);
    // Only the secret is lost: the rest must stay, somebody may find a copy.
    let (secret, kept) = (counter.join("secret"), sim.dir.join("kept"));
    fs::rename(&secret, &kept).unwrap();
    let set_up = || {
        let mut command = sim.program("set-up", [2_500, 3_125], &[]);
        command.env("TSS2_LOG", "all+none"); // only what the program says
        String::from_utf8(command.output().unwrap().stderr).unwrap()
    };
    assert!(set_up().contains("its files are not here"));
    assert!(!secret.exists());
    fs::rename(&kept, &secret).unwrap();
    assert_eq!(set_up(), "", "nothing was lost");

    fs::remove_dir_all(&counter).unwrap();
    assert!(set_up().contains("its files are not here"));
    assert!(!counter.exists(), "no useless secret is left");
    sim.cut_power();
    assert!(TpmCounter::discard_lost(&tpm).is_err());
    sim.power_on();
    assert_eq!(TpmCounter::discard_lost(&tpm), Ok(()));
    assert!(TpmCounter::discard_lost(&tpm).is_err(), "there is none now");
    assert!(sim.set_up());
    let client = sim.start();
    // It knows nothing of the old one, so nobody is told that an old save is current.
    assert_eq!(client.ask(Request::Read(STORE)), Ok(Answer::Unknown));
    let register = Request::Register(StoreLabel([8; 16]), mark(1));
    assert_eq!(client.ask(register), Ok(Answer::Done));
}

#[test]
fn a_worn_tpm_is_announced_and_then_spared() {
    let mut sim = Sim::new();
    assert!(sim.set_up());
    let client = sim.start_with([3, 5]);
    let wear = |left, warn| Ok(Answer::Wear(left, warn));
    assert_eq!(client.ask(Request::Wear), wear(4, false));
    client.ask(Request::Register(STORE, mark(1))).unwrap();
    assert_eq!(client.ask(save(2)), Ok(Answer::Done));
    assert_eq!(client.ask(Request::Wear), wear(2, true));
    assert_eq!(client.ask(save(3)), Ok(Answer::Done));
    assert_eq!(client.ask(save(4)), Ok(Answer::Done));
    assert_eq!(client.ask(save(5)), Ok(Answer::Exhausted));
    assert_eq!(
        client.ask(Request::Read(STORE)),
        Ok(Answer::Current(mark(4)))
    );
}

/// The service limits how many stores each user may have.
#[test]
fn stores_are_counted_for_each_user() {
    let sim = Sim::new();
    assert!(sim.set_up());
    let limit = WriteLimit::new(100, 200).unwrap();
    let mut counter = TpmCounter::open(&sim.home(), &address(sim.port), limit).unwrap();
    for (owner, label) in [(1, 1), (2, 2), (1, 3)] {
        let store = StoreLabel([label; 16]);
        assert_eq!(counter.register(owner, store, mark(1)), Ok(()));
    }
    let counted = [1, 2, 3].map(|owner| counter.stores(owner));
    assert_eq!(counted, [Ok(2), Ok(1), Ok(0)]);
}

/// The disk is full, or cannot be written for another reason.
#[test]
fn a_change_that_cannot_be_prepared_may_be_tried_again() {
    let mut sim = Sim::new();
    let counter = sim.home().join("counter");
    assert!(sim.set_up());
    let client = sim.start();
    client.ask(Request::Register(STORE, mark(1))).unwrap();
    // A folder in the way works for root as well, unlike a permission.
    fs::create_dir(counter.join("partial")).unwrap();
    assert_eq!(client.ask(save(2)), Ok(Answer::Later));
    assert_eq!(
        client.ask(Request::Read(STORE)),
        Ok(Answer::Current(mark(1)))
    );
    fs::remove_dir(counter.join("partial")).unwrap();
    assert_eq!(client.ask(save(2)), Ok(Answer::Done));
}
