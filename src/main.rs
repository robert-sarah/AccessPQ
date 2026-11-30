//! The `accesspq` binary.
//!
//! The binary is a thin wrapper: it parses the command line, hands it to the
//! library and turns the result into an exit code. Every behaviour lives in
//! the `accesspq` library, so the same code can be reused by other tools.

use clap::Parser;

use accesspq::cli::{Cli, run};

fn main() {
    let cli = Cli::parse();
    match run(cli) {
        Ok(code) => std::process::exit(code),
        Err(error) => {
            eprintln!("accesspq: {error}");
            let mut source = std::error::Error::source(&error);
            while let Some(cause) = source {
                eprintln!("  caused by: {cause}");
                source = cause.source();
            }
            // The usage errors and the security events have their own exit
            // codes, so that a script can tell them apart.
            std::process::exit(match error {
                accesspq::error::Error::Usage(_) => 2,
                accesspq::error::Error::IdentityChanged(_) => 3,
                _ => 1,
            });
        }
    }
}
