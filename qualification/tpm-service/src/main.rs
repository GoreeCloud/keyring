use keyring_counter_service::server::Server;
use keyring_counter_service::service::Policy;
use keyring_tpm_counter_qualification::device::{name_of, Access};
use keyring_tpm_counter_qualification::ledger::WriteLimit;
use keyring_tpm_service::{why_not, TpmCounter};
use std::os::unix::net::UnixDatagram;
use std::path::Path;
use std::process::ExitCode;

const USAGE: &str = "TEST ONLY: for made-up data. Works with a simulated TPM on this machine.
  tpm-counter-service name <TPM>
  tpm-counter-service check <TPM>
  tpm-counter-service set-up <folder> <TPM> <warn at> <stop at>
  tpm-counter-service serve <folder> <socket folder> <TPM> <warn at> <stop at> <user number>...
  tpm-counter-service forget <folder> <TPM>
  tpm-counter-service discard-lost <TPM>
<TPM> is a port number of swtpm, or a device such as /dev/tpmrm0.
A TPM with hardware behind it is refused, except the one that its owner names with
  tpm-counter-service --real-tpm <name> <one of the above>
Ask it with `counter-service ask`.";

fn usage() -> String {
    USAGE.into()
}

fn limit(warn: &str, stop: &str) -> Result<WriteLimit, String> {
    let number = |text: &str| text.parse::<u64>().map_err(|_| usage());
    WriteLimit::new(number(warn)?, number(stop)?).ok_or_else(usage)
}

/// Tell systemd that the socket is there, so that `systemctl start` waits for it.
fn say_ready() {
    println!("TEST ONLY. Ready.");
    if let (Some(path), Ok(socket)) = (std::env::var_os("NOTIFY_SOCKET"), UnixDatagram::unbound()) {
        let _ = socket.send_to(b"READY=1", path);
    }
}

fn address(tpm: &str) -> String {
    match tpm.parse::<u16>() {
        Ok(port) => format!("swtpm:host=127.0.0.1,port={port}"),
        Err(_) => format!("device:{tpm}"),
    }
}

fn run(words: &[&str]) -> Result<(), String> {
    let (named, words) = match words {
        ["--real-tpm", name, words @ ..] => (Some(*name), words),
        _ => (None, words),
    };
    let access = |tpm: &str| {
        let address = address(tpm);
        let access = named.map_or_else(
            || Access::simulated(&address),
            |name| Access::named(&address, name),
        );
        access.map_err(why_not)
    };
    match words {
        ["name", tpm] => {
            println!("{}", name_of(&address(tpm)).map_err(why_not)?);
            Ok(())
        }
        ["check", tpm] => access(tpm).map(drop),
        ["set-up", folder, tpm, warn, stop] => {
            TpmCounter::set_up(Path::new(folder), &access(tpm)?, limit(warn, stop)?)?;
            println!("The counter is ready.");
            Ok(())
        }
        ["forget", folder, tpm] => {
            if let Some(writes) = TpmCounter::forget(Path::new(folder), &access(tpm)?)? {
                println!("The counter had written {writes} times to this TPM.");
            }
            Ok(())
        }
        ["discard-lost", tpm] => TpmCounter::discard_lost(&access(tpm)?),
        ["serve", folder, sockets, tpm, warn, stop, allowed @ ..] => {
            let allowed: Result<Vec<u32>, _> = allowed.iter().map(|u| u.parse()).collect();
            let policy = allowed.ok().and_then(Policy::new);
            let policy = policy.ok_or("Name the users that may ask.")?;
            let limit = limit(warn, stop)?;
            let counter = TpmCounter::open(Path::new(folder), &access(tpm)?, limit)?;
            let mut server = Server::start(Path::new(sockets), counter, policy)?;
            say_ready();
            loop {
                server.serve_one().map_err(|error| error.to_string())?;
            }
        }
        _ => Err(usage()),
    }
}

fn main() -> ExitCode {
    let words: Vec<String> = std::env::args().skip(1).collect();
    let words: Vec<&str> = words.iter().map(String::as_str).collect();
    match run(&words) {
        Ok(()) => ExitCode::SUCCESS,
        Err(message) => {
            eprintln!("{message}");
            ExitCode::FAILURE
        }
    }
}
