#![forbid(unsafe_code)]
use std::process::ExitCode;
fn main() -> ExitCode {
    let mut args = std::env::args_os().skip(1);
    let arg = args.next();
    if args.next().is_some() {
        eprintln!("Unsupported command; no input accepted.");
        return ExitCode::from(2);
    }
    match arg.as_deref().and_then(std::ffi::OsStr::to_str) {
        Some("status") => println!("mode=synthetic-only; real_operations=disabled; providers=0; storage=none"),
        Some("demo") => println!("synthetic eligibility: {:?}", keyring_core::demo()),
        Some("--version") => println!("gc-keyring {} (synthetic preview)", env!("CARGO_PKG_VERSION")),
        Some("--help") => println!("gc-keyring status | demo | --version | --help\nNo secrets, files, hardware or network accepted."),
        _ => { eprintln!("Unsupported command; use --help."); return ExitCode::from(2); }
    }
    ExitCode::SUCCESS
}
