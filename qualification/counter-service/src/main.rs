use keyring_core::generation::{CounterModel, Mark, StoreLabel};
use keyring_counter_service::client::Client;
use keyring_counter_service::server::Server;
use keyring_counter_service::service::Policy;
use keyring_counter_service::wire::Request;
use std::path::Path;
use std::process::ExitCode;

const USAGE: &str = "TEST ONLY: the counter is kept in memory and protects nothing.
  counter-service serve <folder> <allowed user number>...
  counter-service ask <folder> <service's user number> read <n>
  counter-service ask <folder> <service's user number> register <n> <save>
  counter-service ask <folder> <service's user number> advance <n> <generation> <save> <next save>
  counter-service ask <folder> <service's user number> wear";

fn mark(generation: u64, save: u8) -> Mark {
    Mark {
        generation,
        save: [save; 24],
    }
}

fn run(words: &[&str]) -> Result<(), String> {
    let usage = || USAGE.to_string();
    let small = |text: &str| text.parse::<u8>().map_err(|_| usage());
    let user = |text: &str| text.parse::<u32>().map_err(|_| usage());
    match words {
        ["serve", folder, allowed @ ..] => {
            let allowed: Vec<_> = allowed.iter().map(|u| user(u)).collect::<Result<_, _>>()?;
            let policy = Policy::new(allowed).ok_or("Name the users that may ask.")?;
            let mut server = Server::start(Path::new(folder), CounterModel::new(), policy)?;
            println!("TEST ONLY. Ready.");
            loop {
                server.serve_one().map_err(|error| error.to_string())?;
            }
        }
        ["ask", folder, server, rest @ ..] => {
            let store = |n: &str| Ok::<_, String>(StoreLabel([small(n)?; 16]));
            let request = match rest {
                ["read", n] => Request::Read(store(n)?),
                ["register", n, save] => Request::Register(store(n)?, mark(1, small(save)?)),
                ["advance", n, at, save, next] => {
                    let at: u64 = at.parse().map_err(|_| usage())?;
                    let after = at.checked_add(1).ok_or_else(usage)?;
                    let (now, next) = (mark(at, small(save)?), mark(after, small(next)?));
                    Request::Advance(store(n)?, now, next)
                }
                ["wear"] => Request::Wear,
                _ => return Err(usage()),
            };
            let client = Client::new(Path::new(folder), user(server)?);
            match client.ask(request) {
                Ok(answer) => println!("{answer:?}"),
                Err(none) => println!("{none:?}"),
            }
            Ok(())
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
