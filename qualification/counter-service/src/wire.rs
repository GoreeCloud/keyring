//! The messages. Every request and every answer has one fixed size, and parts
//! that are not used must be zero.

use keyring_core::generation::{Mark, StoreLabel};

pub const REQUEST: usize = 8 + 16 + 32 + 32;
pub const ANSWER: usize = 8 + 32 + 8;
const ASK: &[u8; 5] = b"GCKQ\x01";
const TELL: &[u8; 5] = b"GCKA\x01";

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Request {
    Read(StoreLabel),
    Register(StoreLabel, Mark),
    Advance(StoreLabel, Mark, Mark),
    Wear,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Answer {
    Done,
    Current(Mark),
    /// Changes left, and whether to warn.
    Wear(u64, bool),
    DoesNotWear,
    /// Also when the store belongs to somebody else.
    Unknown,
    Exists,
    Conflict,
    /// No room for another store.
    Full,
    /// The write limit is reached. Nothing changed.
    Exhausted,
    /// Too many changes in a short time, or the change could not be made just
    /// now. Nothing changed; try again later.
    Later,
    /// It is unclear whether the change happened.
    Unavailable,
    /// The request makes no sense. Nothing changed.
    Bad,
}

fn put(out: &mut [u8], mark: Mark) {
    out[..8].copy_from_slice(&mark.generation.to_be_bytes());
    out[8..].copy_from_slice(&mark.save);
}

fn mark(bytes: &[u8]) -> Option<Mark> {
    Some(Mark {
        generation: u64::from_be_bytes(bytes[..8].try_into().ok()?),
        save: bytes[8..].try_into().ok()?,
    })
}

impl Request {
    pub fn to_bytes(self) -> [u8; REQUEST] {
        let mut out = [0; REQUEST];
        out[..5].copy_from_slice(ASK);
        let (kind, store, first, second) = match self {
            Self::Read(store) => (1, Some(store), None, None),
            Self::Register(store, first) => (2, Some(store), Some(first), None),
            Self::Advance(store, now, next) => (3, Some(store), Some(now), Some(next)),
            Self::Wear => (4, None, None, None),
        };
        out[5] = kind;
        if let Some(store) = store {
            out[8..24].copy_from_slice(&store.0);
        }
        if let Some(first) = first {
            put(&mut out[24..56], first);
        }
        if let Some(second) = second {
            put(&mut out[56..], second);
        }
        out
    }

    pub fn from_bytes(bytes: &[u8; REQUEST]) -> Option<Self> {
        let store = StoreLabel(bytes[8..24].try_into().ok()?);
        let (first, second) = (mark(&bytes[24..56])?, mark(&bytes[56..])?);
        let request = match bytes[5] {
            1 => Self::Read(store),
            2 => Self::Register(store, first),
            3 => Self::Advance(store, first, second),
            4 => Self::Wear,
            _ => return None,
        };
        // Writing it again finds a wrong start and anything left over.
        (request.to_bytes() == *bytes).then_some(request)
    }
}

impl Answer {
    pub fn to_bytes(self) -> [u8; ANSWER] {
        let mut out = [0; ANSWER];
        out[..5].copy_from_slice(TELL);
        out[5] = match self {
            Self::Done => 1,
            Self::Current(_) => 2,
            Self::Wear(..) => 3,
            Self::DoesNotWear => 4,
            Self::Unknown => 5,
            Self::Exists => 6,
            Self::Conflict => 7,
            Self::Full => 8,
            Self::Exhausted => 9,
            Self::Later => 10,
            Self::Unavailable => 11,
            Self::Bad => 12,
        };
        match self {
            Self::Current(mark) => put(&mut out[8..40], mark),
            Self::Wear(left, warn) => {
                out[6] = warn.into();
                out[40..].copy_from_slice(&left.to_be_bytes());
            }
            _ => {}
        }
        out
    }

    pub fn from_bytes(bytes: &[u8; ANSWER]) -> Option<Self> {
        let left = u64::from_be_bytes(bytes[40..].try_into().ok()?);
        let answer = match bytes[5] {
            1 => Self::Done,
            2 => Self::Current(mark(&bytes[8..40])?),
            3 => Self::Wear(left, bytes[6] == 1),
            4 => Self::DoesNotWear,
            5 => Self::Unknown,
            6 => Self::Exists,
            7 => Self::Conflict,
            8 => Self::Full,
            9 => Self::Exhausted,
            10 => Self::Later,
            11 => Self::Unavailable,
            12 => Self::Bad,
            _ => return None,
        };
        (answer.to_bytes() == *bytes).then_some(answer)
    }
}
