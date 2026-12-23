use keyring_counter_service::server::Server;
use keyring_counter_service::service::Policy;
use keyring_tpm_counter_qualification::device::simulated_only;
use keyring_tpm_counter_qualification::ledger::WriteLimit;
use keyring_tpm_service::{TpmCounter, ONLY_SIMULATED};
use std::os::unix::net::UnixDatagram;
use std::path::Path;
use std::process::ExitCode;

const USAGE: &str = "TEST ONLY: works with a simulated TPM on this machine, and with no other.
  tpm-counter-service check <TPM>
  tpm-counter-service set-up <folder> <TPM> <warn at> <stop at>
  tpm-counter-service serve <folder> <socket folder> <TPM> <warn at> <stop at> <user number>...
  tpm-counter-service forget <folder> <TPM>
  tpm-counter-service discard-lost <TPM>
<TPM> is a port number of swtpm, or a virtual device such as /dev/tpmrm1.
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

fn run(words: &[&str]) -> Result<(), String> {
    let address = |tpm: &str| {
        let address = match tpm.parse::<u16>() {
            Ok(port) => format!("swtpm:host=127.0.0.1,port={port}"),
            Err(_) => format!("device:{tpm}"),
        };
        simulated_only(&address).map_err(|_| ONLY_SIMULATED.to_string())
    };
    match words {
        ["check", tpm] => address(tpm).map(drop),
        ["set-up", folder, tpm, warn, stop] => {
            TpmCounter::set_up(Path::new(folder), &address(tpm)?, limit(warn, stop)?)?;
            println!("The counter is ready.");
            Ok(())
        }
        ["forget", folder, tpm] => {
            if let Some(writes) = TpmCounter::forget(Path::new(folder), &address(tpm)?)? {
                println!("The counter had written {writes} times to this TPM.");
            }
            Ok(())
        }
        ["discard-lost", tpm] => TpmCounter::discard_lost(&address(tpm)?),
        ["serve", folder, sockets, tpm, warn, stop, allowed @ ..] => {
            let allowed: Result<Vec<u32>, _> = allowed.iter().map(|u| u.parse()).collect();
            let policy = allowed.ok().and_then(Policy::new);
            let policy = policy.ok_or("Name the users that may ask.")?;
            let limit = limit(warn, stop)?;
            let counter = TpmCounter::open(Path::new(folder), &address(tpm)?, limit)?;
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
