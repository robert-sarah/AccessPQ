//! The first launch, and the profile of the user.
//!
//! AccessPQ never creates an identity without the consent of the user, and
//! it never blocks a script. The behaviour depends on the context:
//!
//! * in an **interactive terminal**, the first launch offers to create an
//!   identity;
//! * in a **pipe, a script or a continuous integration**, the first launch
//!   is silent, and the tool works in anonymous mode;
//! * the commands that need an identity fail with a clear message, never
//!   silently.
//!
//! The state directory is created with the owner-only permissions, in every
//! case, including the anonymous one.

use std::io::{IsTerminal, Write};

use crate::error::{Error, Result};
use crate::identity::store::IdentityStore;

/// The environment variable that forces the non-interactive mode.
pub const NON_INTERACTIVE_ENV: &str = "ACCESSPQ_NONINTERACTIVE";

/// The environment variable that holds the passphrase of the identity.
pub const PASSPHRASE_ENV: &str = "ACCESSPQ_IDENTITY_PASSPHRASE";

/// Whether this is the first run of AccessPQ.
///
/// It is the case when the state directory does not exist, or when it holds
/// no identity.
pub fn is_first_run() -> bool {
    let root = crate::util::config_root();
    if !root.exists() {
        return true;
    }
    let identities = root.join("identities");
    if !identities.exists() {
        return true;
    }
    match std::fs::read_dir(&identities) {
        Ok(entries) => {
            entries
                .filter_map(|entry| entry.ok())
                .filter(|entry| {
                    entry
                        .path()
                        .extension()
                        .and_then(|extension| extension.to_str())
                        == Some("identity")
                })
                .count()
                == 0
        }
        Err(_) => true,
    }
}

/// Whether the process may ask a question to the user.
///
/// The rules are absolute: a prompt is never written when the standard
/// input is not a terminal, when the output is machine readable, when the
/// quiet mode is on, or when the environment forces the non-interactive
/// mode.
pub fn is_interactive(json: bool, quiet: bool) -> bool {
    is_interactive_with(
        std::io::stdin().is_terminal(),
        std::io::stdout().is_terminal(),
        json,
        quiet,
        non_interactive_env(),
    )
}

/// Whether the environment forces the non-interactive mode.
///
/// `ACCESSPQ_NONINTERACTIVE` set to anything but `0` or `false` forces the
/// anonymous mode, whatever the terminal looks like.
pub fn non_interactive_env() -> bool {
    std::env::var_os(NON_INTERACTIVE_ENV).is_some_and(|value| {
        let value = value.to_string_lossy().to_lowercase();
        value != "0" && value != "false"
    })
}

/// The decision itself, with every input given explicitly.
///
/// The prompt used to be decided by reading the *real* terminal of the
/// process, and the unit test that checked the decision asserted that it was
/// never interactive — which is only true when the test runner itself is not
/// attached to a terminal. `cargo test` in a terminal, or `cargo test --
/// --nocapture`, made that assertion fail: the test measured how the suite
/// was launched, not how the program behaves.
///
/// Every input is now a parameter, so the decision can be checked for a
/// terminal, for a pipe, and for every combination of the flags, whatever
/// the terminal of the test runner is.
pub fn is_interactive_with(
    stdin_is_terminal: bool,
    stdout_is_terminal: bool,
    json: bool,
    quiet: bool,
    forced_non_interactive: bool,
) -> bool {
    if json || quiet || forced_non_interactive {
        return false;
    }
    stdin_is_terminal && stdout_is_terminal
}

/// The state of the first launch.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FirstRun {
    /// An identity was created.
    Created {
        /// The identifier of the identity.
        identifier: String,
    },
    /// The user declined: the tool works in anonymous mode.
    Anonymous,
    /// The user asked to quit.
    Cancelled,
}

/// Run the first launch.
///
/// In the anonymous mode, the state directory is created and nothing is
/// written on the output: a script must not be disturbed.
pub fn first_run(json: bool, quiet: bool) -> Result<FirstRun> {
    // The state directory is created in every case, with the owner-only
    // permissions.
    crate::util::ensure_private_dir(&crate::util::config_root())?;
    crate::util::ensure_private_dir(&crate::util::identity_root())?;

    if !is_interactive(json, quiet) {
        return Ok(FirstRun::Anonymous);
    }

    println!("[AccessPQ] First launch detected.");
    println!("[AccessPQ] Create an identity now? [Y/n] ");
    std::io::stdout().flush().ok();

    let mut answer = String::new();
    if std::io::stdin().read_line(&mut answer).is_err() {
        return Ok(FirstRun::Anonymous);
    }

    match answer.trim().to_lowercase().as_str() {
        "" | "y" | "yes" | "o" | "oui" => {}
        "n" | "no" | "non" => {
            println!("[AccessPQ] All right, anonymous mode.");
            println!("[INFO] You can create an identity later with `accesspq identity create`.");
            println!("[INFO] Some commands (chat, identity verify) need one.");
            return Ok(FirstRun::Anonymous);
        }
        "q" | "quit" => {
            println!("[AccessPQ] Cancelled.");
            return Ok(FirstRun::Cancelled);
        }
        _ => {
            println!("[AccessPQ] All right, anonymous mode.");
            return Ok(FirstRun::Anonymous);
        }
    }

    let name = ask_name()?;
    let store = IdentityStore::default_location()?;
    let identity = store.create(&name)?;
    let identifier = identity.public.identifier();

    println!("[OK] Identity created:");
    println!("     Name         : {}", identity.public.name);
    println!("     Identifier   : {identifier}");
    println!(
        "     Private key  : {} (mode 0600)",
        store.identity_path(&identity.public.name).display()
    );
    println!(
        "     Public key   : {} (mode 0644)",
        store.public_path(&identity.public.name).display()
    );
    println!("[INFO] Share your full identifier, with the fingerprint, so that");
    println!("       the other peers can reach you.");
    println!("[INFO] Always verify the fingerprint out of band (SAS or QR) when");
    println!("       you meet a peer for the first time.");
    println!("[OK] Ready.");

    Ok(FirstRun::Created { identifier })
}

/// Ask the display name of the identity, and validate it.
fn ask_name() -> Result<String> {
    loop {
        print!("Name: ");
        std::io::stdout().flush().ok();

        let mut answer = String::new();
        if std::io::stdin().read_line(&mut answer).is_err() {
            return Err(Error::usage("no display name was given"));
        }
        let name = answer.trim();

        match crate::identity::store::validate_name(name) {
            Ok(name) => return Ok(name),
            Err(error) => println!("[ERR] {error}"),
        }
    }
}

/// Whether the command needs an identity of the local user.
pub fn requires_identity(command: &crate::cli::Command) -> bool {
    use crate::cli::Command;
    match command {
        // The conversation is signed, and the peer must be resolved.
        Command::Chat(_) => true,
        // The verification of a contact is computed with the local identity.
        Command::Identity(args) => {
            matches!(args.action, crate::cli::keys::IdentityAction::Verify { .. })
        }
        // The binding of a name to an identity signs with the local key.
        //
        // The issuance of a certificate does **not** need an identity: a
        // server certificate is not bound to a user.
        Command::Pki(args) => matches!(args.action, crate::cli::keys::PkiAction::Bind { .. }),
        _ => false,
    }
}

/// The message of a command that needs an identity and has none.
pub fn missing_identity_message() -> String {
    "No identity is configured.\n\
     Create one with: accesspq identity create --name <you>\n\
     Or use --anonymous if the command allows it."
        .to_string()
}

/// Check that the command can run, and report the missing identity.
pub fn ensure_identity(command: &crate::cli::Command) -> Result<()> {
    if !requires_identity(command) {
        return Ok(());
    }
    let store = IdentityStore::default_location()?;
    if store.list()?.is_empty() {
        return Err(Error::usage(missing_identity_message()));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_non_interactive_mode_is_detected() {
        // The decision is checked against every combination of its inputs,
        // and never against the terminal of the test runner: the result is
        // the same whether `cargo test` runs in a terminal, in a pipe, or
        // with `--nocapture`.
        use super::is_interactive_with;

        // A real terminal on both sides, and nothing that forbids the prompt.
        assert!(is_interactive_with(true, true, false, false, false));

        // A pipe on either side is never interactive.
        assert!(!is_interactive_with(false, true, false, false, false));
        assert!(!is_interactive_with(true, false, false, false, false));
        assert!(!is_interactive_with(false, false, false, false, false));

        // The machine readable output and the quiet mode never prompt, even
        // on a terminal.
        assert!(!is_interactive_with(true, true, true, false, false));
        assert!(!is_interactive_with(true, true, false, true, false));

        // The environment variable wins over the terminal.
        assert!(!is_interactive_with(true, true, false, false, true));
    }

    #[test]
    fn the_non_interactive_variable_is_read_from_the_environment() {
        // The variable itself is read from the environment; the test sets
        // it, and puts the previous value back, so that the other tests —
        // which run in parallel — are not disturbed.
        let previous = std::env::var_os(NON_INTERACTIVE_ENV);

        // Safety: the mutation of the environment is confined to this test,
        // and the other tests never read this variable.
        unsafe { std::env::remove_var(NON_INTERACTIVE_ENV) };
        assert!(!non_interactive_env());

        unsafe { std::env::set_var(NON_INTERACTIVE_ENV, "1") };
        assert!(non_interactive_env());

        unsafe { std::env::set_var(NON_INTERACTIVE_ENV, "0") };
        assert!(!non_interactive_env());

        unsafe { std::env::set_var(NON_INTERACTIVE_ENV, "false") };
        assert!(!non_interactive_env());

        unsafe { std::env::set_var(NON_INTERACTIVE_ENV, "yes") };
        assert!(non_interactive_env());

        match previous {
            Some(value) => unsafe { std::env::set_var(NON_INTERACTIVE_ENV, value) },
            None => unsafe { std::env::remove_var(NON_INTERACTIVE_ENV) },
        }
    }

    #[test]
    fn the_names_are_validated() {
        assert!(crate::identity::store::validate_name("alice").is_ok());
        assert!(crate::identity::store::validate_name("a").is_ok());
        assert!(crate::identity::store::validate_name("a_b-c9").is_ok());
        assert!(crate::identity::store::validate_name("Alice").is_err());
        assert!(crate::identity::store::validate_name("alice bob").is_err());
        assert!(crate::identity::store::validate_name("alice@host").is_err());
        assert!(crate::identity::store::validate_name("").is_err());
        assert!(crate::identity::store::validate_name(&"a".repeat(33)).is_err());
        assert!(crate::identity::store::validate_name(&"a".repeat(32)).is_ok());
    }
}
