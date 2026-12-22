//! Who may ask, how much, and what they are told.

use crate::wire::{Answer, Request};
use crate::{Counter, Fault};
use keyring_core::generation::Refusal;
use std::collections::{BTreeMap, BTreeSet};
use std::time::{Duration, Instant};

/// Linux shows this number for a user it cannot name here, for example one from
/// another container. It could be anybody, so it is never allowed.
const NOBODY: u32 = 65_534;

#[derive(Clone, Debug)]
pub struct Policy {
    allowed: BTreeSet<u32>,
    pub stores_per_user: usize,
    /// Changes a user can make at once, and how long until one more is allowed.
    /// A program that saves in an endless loop must not wear out the hardware.
    pub changes_at_once: u32,
    pub one_more_after: Duration,
}

impl Policy {
    /// `None` if the list is empty or names a user that cannot be told apart.
    pub fn new(allowed: impl IntoIterator<Item = u32>) -> Option<Self> {
        let allowed: BTreeSet<_> = allowed.into_iter().collect();
        let sound = !allowed.is_empty() && !allowed.iter().any(|&u| u == NOBODY || u == u32::MAX);
        sound.then_some(Self {
            allowed,
            stores_per_user: 64,
            changes_at_once: 30,
            one_more_after: Duration::from_secs(5 * 60),
        })
    }
}

struct Allowance {
    left: u32,
    since: Instant,
}

pub struct Service<C> {
    counter: C,
    policy: Policy,
    spent: BTreeMap<u32, Allowance>,
}

impl<C: Counter> Service<C> {
    pub fn new(counter: C, policy: Policy) -> Self {
        Self {
            counter,
            policy,
            spent: BTreeMap::new(),
        }
    }

    pub fn admits(&self, user: u32) -> bool {
        self.policy.allowed.contains(&user)
    }

    /// `user` must come from the kernel, never from the request.
    pub fn answer(&mut self, user: u32, request: Request, now: Instant) -> Answer {
        if !self.admits(user) {
            return Answer::Unknown;
        }
        let owner = u64::from(user);
        match request {
            Request::Read(store) => match self.counter.read(owner, store) {
                Ok(mark) => Answer::Current(mark),
                Err(fault) => refusal(fault),
            },
            Request::Wear => match self.counter.wear() {
                Ok(Some((left, warn))) => Answer::Wear(left, warn),
                Ok(None) => Answer::DoesNotWear,
                Err(fault) => refusal(fault),
            },
            Request::Register(store, first) => {
                let known = self.counter.read(owner, store).is_ok();
                match self.counter.stores(owner) {
                    Err(fault) => return refusal(fault),
                    Ok(n) if !known && n >= self.policy.stores_per_user => return Answer::Full,
                    Ok(_) => {}
                }
                self.change(user, now, |c| c.register(owner, store, first))
            }
            Request::Advance(store, current, next) => {
                self.change(user, now, |c| c.advance(owner, store, current, next))
            }
        }
    }

    fn change(
        &mut self,
        user: u32,
        now: Instant,
        act: impl FnOnce(&mut C) -> Result<(), Fault>,
    ) -> Answer {
        let policy = &self.policy;
        let allowance = self.spent.entry(user).or_insert(Allowance {
            left: policy.changes_at_once,
            since: now,
        });
        while allowance.left < policy.changes_at_once
            && now.saturating_duration_since(allowance.since) >= policy.one_more_after
        {
            allowance.left += 1;
            allowance.since += policy.one_more_after;
        }
        if allowance.left == policy.changes_at_once {
            allowance.since = now;
        }
        if allowance.left == 0 {
            return Answer::Later;
        }
        let outcome = act(&mut self.counter);
        // Only what may have worn the hardware is counted.
        if matches!(outcome, Ok(()) | Err(Fault::Unavailable | Fault::NotDone)) {
            allowance.left -= 1;
        }
        match outcome {
            Ok(()) => Answer::Done,
            Err(fault) => refusal(fault),
        }
    }
}

fn refusal(fault: Fault) -> Answer {
    match fault {
        // The same answer, so that nobody learns what others have.
        Fault::Refused(Refusal::Unknown | Refusal::NotOwner) => Answer::Unknown,
        Fault::Refused(Refusal::AlreadyRegistered) => Answer::Exists,
        Fault::Refused(Refusal::Conflict) => Answer::Conflict,
        Fault::Refused(Refusal::Full) => Answer::Full,
        Fault::Exhausted => Answer::Exhausted,
        Fault::NotDone => Answer::Later,
        Fault::Unavailable => Answer::Unavailable,
    }
}
