//! Synthetic model of the trusted generation counter that Vault needs.
//!
//! Vault authenticates a sealed chamber file; this counter says which save of
//! it is current. The rules are complete, but the state lives in memory only.
//! It is not durable, not protected from rollback and authenticates nobody, so
//! it must not be used as a real counter. See `docs/GENERATION-COUNTER.md`.
use std::collections::BTreeMap;

/// Most stores one model instance accepts.
pub const MAX_STORES: usize = 1024;

/// Random label of one Vault store. An identifier, not proof of access.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub struct StoreLabel(pub [u8; 16]);

/// One exact save: its number and a random label.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Mark {
    pub generation: u64,
    pub save: [u8; 24],
}

/// The current save, and at most one announced save that may have landed.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Position {
    pub current: Mark,
    pub pending: Option<Mark>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Refusal {
    AlreadyRegistered,
    Unknown,
    /// The store belongs to another caller. A real service should answer
    /// `Unknown` here, so that it does not confirm the store exists.
    NotOwner,
    /// The request does not follow from the recorded position.
    Conflict,
    Full,
}

/// One store as recorded, for keeping the model somewhere else.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Entry {
    pub owner: u64,
    pub position: Position,
}

/// In-memory rules only. Every refusal leaves the position unchanged.
#[derive(Clone, Default)]
pub struct CounterModel {
    entries: BTreeMap<StoreLabel, Entry>,
}

impl CounterModel {
    pub fn new() -> Self {
        Self::default()
    }

    /// Every store in label order. Names owners, so it is for storage only.
    pub fn entries(&self) -> impl Iterator<Item = (StoreLabel, Entry)> + '_ {
        self.entries.iter().map(|(label, entry)| (*label, *entry))
    }

    /// Rebuild a model from stored entries. The caller must already know that
    /// they are authentic and current; this checks only that they make sense.
    pub fn from_entries(
        entries: impl IntoIterator<Item = (StoreLabel, Entry)>,
    ) -> Result<Self, Refusal> {
        let mut model = Self::new();
        for (label, entry) in entries {
            let Position { current, pending } = entry.position;
            let follows = match pending {
                Some(next) => current.generation.checked_add(1) == Some(next.generation),
                None => true,
            };
            if current.generation == 0 || !follows {
                return Err(Refusal::Conflict);
            }
            if model.entries.len() >= MAX_STORES {
                return Err(Refusal::Full);
            }
            if model.entries.insert(label, entry).is_some() {
                return Err(Refusal::AlreadyRegistered);
            }
        }
        Ok(model)
    }

    /// `caller` is a synthetic label, not an authenticated identity.
    fn entry(&mut self, caller: u64, store: StoreLabel) -> Result<&mut Position, Refusal> {
        let entry = self.entries.get_mut(&store).ok_or(Refusal::Unknown)?;
        if entry.owner != caller {
            return Err(Refusal::NotOwner);
        }
        Ok(&mut entry.position)
    }

    pub fn read(&mut self, caller: u64, store: StoreLabel) -> Result<Position, Refusal> {
        self.entry(caller, store).map(|position| *position)
    }

    /// Start counting a new store at generation 1.
    pub fn register(&mut self, caller: u64, store: StoreLabel, first: Mark) -> Result<(), Refusal> {
        if self.entries.contains_key(&store) {
            return Err(Refusal::AlreadyRegistered);
        }
        if first.generation != 1 {
            return Err(Refusal::Conflict);
        }
        if self.entries.len() >= MAX_STORES {
            return Err(Refusal::Full);
        }
        let position = Position {
            current: first,
            pending: None,
        };
        let entry = Entry {
            owner: caller,
            position,
        };
        self.entries.insert(store, entry);
        Ok(())
    }

    /// Announce the next save before its file is written.
    pub fn prepare(
        &mut self,
        caller: u64,
        store: StoreLabel,
        current: Mark,
        next: Mark,
    ) -> Result<(), Refusal> {
        let position = self.entry(caller, store)?;
        let follows = current.generation.checked_add(1) == Some(next.generation);
        if position.current != current || position.pending.is_some() || !follows {
            return Err(Refusal::Conflict);
        }
        position.pending = Some(next);
        Ok(())
    }

    /// Record which save the file holds. Repeating the same call is harmless.
    pub fn settle(&mut self, caller: u64, store: StoreLabel, landed: Mark) -> Result<(), Refusal> {
        let position = self.entry(caller, store)?;
        if landed != position.current && Some(landed) != position.pending {
            return Err(Refusal::Conflict);
        }
        *position = Position {
            current: landed,
            pending: None,
        };
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const VAULT: u64 = 1;

    fn mark(generation: u64, save: u8) -> Mark {
        Mark {
            generation,
            save: [save; 24],
        }
    }

    fn parse(text: &str) -> Mark {
        let (generation, save) = text.split_once(':').unwrap();
        mark(generation.parse().unwrap(), save.parse().unwrap())
    }

    /// The same file is run by Vault's chamber store.
    #[test]
    fn follows_the_shared_contract_cases() {
        let cases = include_str!("../tests/fixtures/counter-contract-v1.txt");
        let mut model = CounterModel::new();
        let mut store = StoreLabel([0; 16]);
        let mut checked = 0;
        for line in cases.lines().map(str::trim) {
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            if line.starts_with("store ") {
                store.0[0] += 1;
                continue;
            }
            let (call, expected) = line.split_once(" => ").unwrap();
            let words: Vec<&str> = call.split(' ').collect();
            let outcome = match words[0] {
                "read" => model.read(VAULT, store).map(|position| {
                    let show = |m: Mark| format!("{}:{}", m.generation, m.save[0]);
                    let pending = position.pending.map_or("-".into(), show);
                    format!("{} {pending}", show(position.current))
                }),
                "register" => model
                    .register(VAULT, store, parse(words[1]))
                    .map(|()| "ok".into()),
                "prepare" => model
                    .prepare(VAULT, store, parse(words[1]), parse(words[2]))
                    .map(|()| "ok".into()),
                "settle" => model
                    .settle(VAULT, store, parse(words[1]))
                    .map(|()| "ok".into()),
                _ => panic!("unknown call: {line}"),
            };
            let shown = outcome.unwrap_or_else(|refusal| {
                match refusal {
                    Refusal::Conflict => "conflict",
                    Refusal::AlreadyRegistered => "exists",
                    Refusal::Unknown => "unknown",
                    Refusal::NotOwner => "not owner",
                    Refusal::Full => "full",
                }
                .into()
            });
            assert_eq!(shown, expected, "{line}");
            checked += 1;
        }
        assert_eq!(checked, 51);
    }

    #[test]
    fn another_caller_can_neither_read_nor_change_a_store() {
        let store = StoreLabel([7; 16]);
        let mut model = CounterModel::new();
        model.register(VAULT, store, mark(1, 1)).unwrap();
        model.prepare(VAULT, store, mark(1, 1), mark(2, 2)).unwrap();
        let before = model.read(VAULT, store).unwrap();
        let denied = Refusal::NotOwner;
        assert_eq!(model.read(2, store), Err(denied));
        assert_eq!(model.settle(2, store, mark(2, 2)), Err(denied));
        assert_eq!(model.prepare(2, store, mark(1, 1), mark(2, 3)), Err(denied));
        assert_eq!(
            model.register(2, store, mark(1, 9)),
            Err(Refusal::AlreadyRegistered)
        );
        assert_eq!(model.read(VAULT, store), Ok(before));
    }

    #[test]
    fn stores_do_not_affect_each_other() {
        let (a, b) = (StoreLabel([1; 16]), StoreLabel([2; 16]));
        let mut model = CounterModel::new();
        model.register(VAULT, a, mark(1, 1)).unwrap();
        model.register(VAULT, b, mark(1, 1)).unwrap();
        model.prepare(VAULT, a, mark(1, 1), mark(2, 2)).unwrap();
        model.settle(VAULT, a, mark(2, 2)).unwrap();
        assert_eq!(model.read(VAULT, b).unwrap().current, mark(1, 1));
        assert_eq!(model.settle(VAULT, b, mark(2, 2)), Err(Refusal::Conflict));
    }

    #[test]
    fn capacity_and_the_last_generation_are_bounded() {
        let mut model = CounterModel::new();
        for n in 0..MAX_STORES as u64 {
            let mut label = [0; 16];
            label[..8].copy_from_slice(&n.to_be_bytes());
            model
                .register(VAULT, StoreLabel(label), mark(1, 1))
                .unwrap();
        }
        let extra = StoreLabel([0xff; 16]);
        assert_eq!(model.register(VAULT, extra, mark(1, 1)), Err(Refusal::Full));
        let first = StoreLabel([0; 16]);
        let last = mark(u64::MAX, 1);
        model.entries.get_mut(&first).unwrap().position.current = last;
        assert_eq!(
            model.prepare(VAULT, first, last, mark(0, 2)),
            Err(Refusal::Conflict)
        );
    }

    #[test]
    fn stored_entries_rebuild_the_same_model_or_are_refused() {
        let (a, b) = (StoreLabel([1; 16]), StoreLabel([2; 16]));
        let mut model = CounterModel::new();
        model.register(VAULT, a, mark(1, 1)).unwrap();
        model.register(2, b, mark(1, 5)).unwrap();
        model.prepare(VAULT, a, mark(1, 1), mark(2, 2)).unwrap();
        let entries: Vec<_> = model.entries().collect();
        let mut again = CounterModel::from_entries(entries.clone()).unwrap();
        assert!(again.entries().eq(entries.iter().copied()));
        again.settle(VAULT, a, mark(2, 2)).unwrap();
        assert_eq!(again.read(VAULT, b), Err(Refusal::NotOwner));

        let refused = |change: fn(&mut Vec<(StoreLabel, Entry)>)| {
            let mut entries = entries.clone();
            change(&mut entries);
            CounterModel::from_entries(entries).is_err()
        };
        assert!(refused(|e| e.push(e[0])));
        assert!(refused(|e| e[1].1.position.current.generation = 0));
        assert!(refused(|e| e[0].1.position.pending = Some(mark(3, 2))));
        assert!(refused(|e| e[0].1.position.pending = Some(mark(1, 2))));
    }
}
