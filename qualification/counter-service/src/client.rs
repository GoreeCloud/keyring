//! Asking the service, and making sure that it is the right one.

use crate::server::SOCKET;
use crate::wire::{Answer, Request, ANSWER};
use crate::{peer, read_until, write_until};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum NoAnswer {
    /// Nothing was asked, so nothing changed.
    Unreachable,
    /// The socket belongs to another user. Their counter could call an old save
    /// current. Nothing was asked.
    WrongServer,
    /// Asked, but not answered. A change may or may not have happened.
    Unclear,
}

pub struct Client {
    path: PathBuf,
    server: u32,
    pub patience: Duration,
}

impl Client {
    /// `server` is the user that the service must run as.
    pub fn new(folder: &Path, server: u32) -> Self {
        Self {
            path: folder.join(SOCKET),
            server,
            patience: Duration::from_secs(10),
        }
    }

    pub fn ask(&self, request: Request) -> Result<Answer, NoAnswer> {
        let unreachable = |_| NoAnswer::Unreachable;
        let mut stream = UnixStream::connect(&self.path).map_err(unreachable)?;
        if peer(&stream).map_err(unreachable)? != self.server {
            return Err(NoAnswer::WrongServer);
        }
        let end = Instant::now() + self.patience;
        let mut bytes = [0; ANSWER];
        write_until(&mut stream, &request.to_bytes(), end)
            .and_then(|()| read_until(&mut stream, &mut bytes, end))
            .map_err(|_| NoAnswer::Unclear)?;
        Answer::from_bytes(&bytes).ok_or(NoAnswer::Unclear)
    }
}
