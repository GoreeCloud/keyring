use keyring_counter_service::server::Server;
use keyring_counter_service::service::Policy;
use keyring_tpm_counter_qualification::ledger::WriteLimit;
use keyring_tpm_service::TpmCounter;
use std::path::Path;
use std::process::ExitCode;

const USAGE: &str = "TEST ONLY: works with a simulated TPM on this machine, and with no other.
  tpm-counter-service set-up <folder> <TPM port> <warn at> <stop at>
  tpm-counter-service serve <folder> <TPM port> <warn at> <stop at> <allowed user number>...
Ask it with `counter-service ask`.";

fn run(words: &[&str]) -> Result<(), String> {
    let usage = || USAGE.to_string();
    let [task, folder, port, warn, stop, allowed @ ..] = words else {
        return Err(usage());
    };
    let folder = Path::new(folder);
    let port = port.parse().map_err(|_| usage())?;
    let number = |text: &str| text.parse::<u64>().map_err(|_| usage());
    let limit = WriteLimit::new(number(warn)?, number(stop)?).ok_or_else(usage)?;
    match (*task, allowed) {
        ("set-up", []) => {
            TpmCounter::set_up(folder, port, limit)?;
            println!("The counter is ready.");
            Ok(())
        }
        ("serve", allowed) => {
            let allowed: Result<Vec<u32>, _> = allowed.iter().map(|u| u.parse()).collect();
            let policy = allowed.ok().and_then(Policy::new);
            let policy = policy.ok_or("Name the users that may ask.")?;
            let counter = TpmCounter::open(folder, port, limit)?;
            let mut server = Server::start(folder, counter, policy)?;
            println!("TEST ONLY. Ready.");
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
