//! The socket. One connection carries one request, and connections are served
//! in the order in which they were made.

use crate::service::{Policy, Service};
use crate::wire::{Answer, Request, REQUEST};
use crate::{peer, read_until, write_until, Counter};
use std::fs::{self, File, OpenOptions, Permissions};
use std::io;
use std::os::unix::fs::{FileTypeExt, MetadataExt, PermissionsExt};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

pub const SOCKET: &str = "counter.sock";
/// How long one connection may take to ask, and to take its answer. Everybody
/// else waits meanwhile.
pub const PATIENCE: Duration = Duration::from_millis(500);

pub struct Server<C> {
    listener: UnixListener,
    service: Service<C>,
    path: PathBuf,
    _lock: File,
}

fn failed(what: &'static str) -> impl Fn(io::Error) -> String {
    move |error| format!("{what}: {error}")
}

impl<C: Counter> Server<C> {
    /// `folder` must belong to this user, and nobody else may write to it. They
    /// could otherwise put their own socket in this one's place.
    pub fn start(folder: &Path, counter: C, policy: Policy) -> Result<Self, String> {
        let found = fs::symlink_metadata(folder).map_err(failed("The folder cannot be read"))?;
        let mine = found.uid() == rustix::process::geteuid().as_raw();
        if !found.is_dir() || !mine || found.mode() & 0o022 != 0 {
            return Err(
                "The folder must be this user's own, and only they may write to it.".into(),
            );
        }
        let lock = OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(false)
            .open(folder.join("lock"))
            .map_err(failed("The lock file cannot be opened"))?;
        lock.try_lock()
            .map_err(|_| "Another counter service uses this folder.")?;
        let path = folder.join(SOCKET);
        match fs::symlink_metadata(&path) {
            // Left by a service that has ended: this one holds the lock.
            Ok(old) if old.file_type().is_socket() => {
                fs::remove_file(&path).map_err(failed("The old socket cannot be removed"))?;
            }
            Ok(_) => return Err("Something else is in the socket's place.".into()),
            Err(_) => {}
        }
        let listener = UnixListener::bind(&path).map_err(failed("The socket cannot be made"))?;
        // Anyone may knock. Who is let in depends on the kernel's answer.
        fs::set_permissions(&path, Permissions::from_mode(0o666))
            .map_err(failed("The socket cannot be opened to others"))?;
        Ok(Self {
            listener,
            service: Service::new(counter, policy),
            path,
            _lock: lock,
        })
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Serve the next connection to the end. Whatever a caller does wrong ends
    /// only their own connection.
    pub fn serve_one(&mut self) -> io::Result<()> {
        let (stream, _) = self.listener.accept()?;
        let _ = self.serve(stream);
        Ok(())
    }

    fn serve(&mut self, mut stream: UnixStream) -> io::Result<()> {
        let user = peer(&stream)?;
        if !self.service.admits(user) {
            return Ok(()); // closed without a word
        }
        let mut bytes = [0; REQUEST];
        read_until(&mut stream, &mut bytes, Instant::now() + PATIENCE)?;
        let answer = match Request::from_bytes(&bytes) {
            Some(request) => self.service.answer(user, request, Instant::now()),
            None => Answer::Bad,
        };
        let end = Instant::now() + PATIENCE;
        write_until(&mut stream, &answer.to_bytes(), end)
    }
}
