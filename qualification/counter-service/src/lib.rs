//! A local service that keeps Vault's generation counter for several users.
//!
//! The kernel says which user is asking. Each user sees only their own stores,
//! and a user who is not on the list gets no answer at all. Requests are taken
//! strictly one after another, so a request can never take effect after a later
//! one was answered.
//!
//! Qualification only. See `README.md` for what this does not protect from.
#![forbid(unsafe_code)]

pub mod client;
pub mod server;
pub mod service;
pub mod wire;

use keyring_core::generation::{CounterModel, Mark, Refusal, StoreLabel};
use std::io::{self, Read, Write};
use std::os::unix::net::UnixStream;
use std::time::{Duration, Instant};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Fault {
    Refused(Refusal),
    /// The write limit is reached. Nothing changed.
    Exhausted,
    /// The change could not be made. Nothing changed, and it may work later.
    NotDone,
    /// No trustworthy answer. The change may or may not have happened.
    Unavailable,
}

impl From<Refusal> for Fault {
    fn from(refusal: Refusal) -> Self {
        Self::Refused(refusal)
    }
}

/// What the service needs from a counter. `owner` is a verified user number.
pub trait Counter {
    fn read(&mut self, owner: u64, store: StoreLabel) -> Result<Mark, Fault>;
    fn register(&mut self, owner: u64, store: StoreLabel, first: Mark) -> Result<(), Fault>;
    fn advance(
        &mut self,
        owner: u64,
        store: StoreLabel,
        current: Mark,
        next: Mark,
    ) -> Result<(), Fault>;
    fn stores(&mut self, owner: u64) -> Result<usize, Fault>;
    /// Changes left and whether to warn, or `None` if it does not wear out.
    fn wear(&mut self) -> Result<Option<(u64, bool)>, Fault>;
}

/// In memory only: everything is forgotten when the service stops.
impl Counter for CounterModel {
    fn read(&mut self, owner: u64, store: StoreLabel) -> Result<Mark, Fault> {
        Ok(CounterModel::read(self, owner, store)?)
    }

    fn register(&mut self, owner: u64, store: StoreLabel, first: Mark) -> Result<(), Fault> {
        Ok(CounterModel::register(self, owner, store, first)?)
    }

    fn advance(
        &mut self,
        owner: u64,
        store: StoreLabel,
        current: Mark,
        next: Mark,
    ) -> Result<(), Fault> {
        Ok(CounterModel::advance(self, owner, store, current, next)?)
    }

    fn stores(&mut self, owner: u64) -> Result<usize, Fault> {
        Ok(self.entries().filter(|(_, e)| e.owner == owner).count())
    }

    fn wear(&mut self) -> Result<Option<(u64, bool)>, Fault> {
        Ok(None)
    }
}

/// The user at the other end, as the kernel recorded it when they connected.
fn peer(stream: &UnixStream) -> io::Result<u32> {
    let peer = rustix::net::sockopt::socket_peercred(stream)?;
    Ok(peer.uid.as_raw())
}

fn time_left(end: Instant) -> io::Result<Duration> {
    let left = end.saturating_duration_since(Instant::now());
    if left.is_zero() {
        return Err(io::ErrorKind::TimedOut.into());
    }
    Ok(left)
}

/// Fill `buffer` before `end`, however slowly the bytes arrive.
fn read_until(stream: &mut UnixStream, mut buffer: &mut [u8], end: Instant) -> io::Result<()> {
    while !buffer.is_empty() {
        stream.set_read_timeout(Some(time_left(end)?))?;
        match stream.read(buffer) {
            Ok(0) => return Err(io::ErrorKind::UnexpectedEof.into()),
            Ok(count) => buffer = &mut buffer[count..],
            Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
            Err(error) => return Err(error),
        }
    }
    Ok(())
}

fn write_until(stream: &mut UnixStream, bytes: &[u8], end: Instant) -> io::Result<()> {
    stream.set_write_timeout(Some(time_left(end)?))?;
    stream.write_all(bytes)
}
