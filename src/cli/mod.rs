//! The AccessPQ command line interface.
//!
//! Every command is a thin, predictable layer over the library: the CLI
//! parses the arguments, loads the configuration, calls into the library and
//! formats the result. No business logic lives here.

pub mod admin;
pub mod client;
pub mod firstrun;
pub mod keys;
pub mod server;
pub mod transfer;

use std::path::PathBuf;

use clap::{Parser, Subcommand};

use crate::config::model::Config;
use crate::error::Result;

/// AccessPQ — post-quantum secure messaging and file transfer.
#[derive(Debug, Parser)]
#[command(
    name = "accesspq",
    version,
    about = "Post-quantum secure messaging and file transfer over QUIC",
    long_about = "AccessPQ is a post-quantum secure communication suite.\n\
                  It runs a QUIC server secured by TLS 1.3 with the X25519MLKEM768 \
                  hybrid key exchange, and implements two protocols on top of it:\n\
                  APQ-MP for reliable application messaging and APQ-FT for \
                  resumable file transfer.",
    propagate_version = true,
    disable_help_subcommand = true
)]
pub struct Cli {
    /// Path of the configuration file.
    #[arg(short, long, global = true, value_name = "FILE")]
    pub config: Option<PathBuf>,

    /// Print the result as JSON.
    #[arg(long, global = true)]
    pub json: bool,

    /// Print nothing but the errors.
    ///
    /// The quiet mode never asks a question to the user.
    #[arg(short, long, global = true, conflicts_with = "json")]
    pub quiet: bool,

    /// Increase the verbosity of the logs.
    #[arg(short, long, global = true, action = clap::ArgAction::Count)]
    pub verbose: u8,

    /// The command to run.
    ///
    /// Without a command, the binary runs the first launch: it offers to
    /// create an identity, when the terminal is interactive.
    #[command(subcommand)]
    pub command: Option<Command>,
}

/// The available commands.
#[derive(Debug, Subcommand)]
pub enum Command {
    /// Run the QUIC server.
    Serve(server::ServeArgs),
    /// Connect to a server and report the connection details.
    Connect(client::ConnectArgs),
    /// Send or receive a file.
    #[command(visible_alias = "ft")]
    Transfer(transfer::TransferArgs),
    /// Measure the throughput against a server.
    Bench(server::BenchArgs),
    /// Inspect a certificate, a frame or a configuration.
    Inspect(admin::InspectArgs),
    /// Generate a key.
    Keygen(keys::KeygenArgs),
    /// Talk to the control plane.
    Control(admin::ControlArgs),
    /// Run the built-in diagnostics.
    Test(server::TestArgs),
    /// Publish or subscribe to a topic.
    Msg(client::MsgArgs),
    /// Start an end-to-end encrypted conversation.
    Chat(client::ChatArgs),
    /// Manage the local certificate authority.
    Pki(keys::PkiArgs),
    /// Manage the long term identities.
    Identity(keys::IdentityArgs),
    /// Show or validate the configuration.
    Config(admin::ConfigArgs),
    /// Inspect the audit trail.
    Audit(admin::AuditArgs),
    /// Generate the software bill of materials.
    Sbom(admin::SbomArgs),
    /// Generate a compliance report.
    Compliance(admin::ComplianceArgs),
    /// Show the version and the build information.
    Version(admin::VersionArgs),
}

impl Cli {
    /// Load the configuration selected by the command line.
    ///
    /// The configuration is looked up in this order: the `--config` option,
    /// the `ACCESSPQ_CONFIG` environment variable, the `accesspq.toml` file of
    /// the current directory, then the default configuration.
    pub fn load_config(&self) -> Result<Config> {
        if let Some(path) = &self.config {
            return Config::load(path);
        }
        if let Ok(path) = std::env::var("ACCESSPQ_CONFIG") {
            let path = PathBuf::from(path);
            if path.exists() {
                return Config::load(&path);
            }
        }
        let local = PathBuf::from("accesspq.toml");
        if local.exists() {
            return Config::load(&local);
        }
        let global = crate::util::config_root().join("accesspq.toml");
        if global.exists() {
            return Config::load(&global);
        }
        let mut config = Config::default();
        config.resolve_paths();
        Ok(config)
    }
}

/// Initialise the logging according to the configuration and the verbosity.
pub fn init_tracing(config: &Config, verbose: u8) {
    let level = match verbose {
        0 => config.logging.level.clone(),
        1 => "debug".to_string(),
        _ => "trace".to_string(),
    };
    let filter = format!("accesspq={level},warn");

    // `RUST_LOG` overrides the level when it is set.
    let env_filter = tracing_subscriber::EnvFilter::try_from_default_env()
        .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new(filter));

    let builder = tracing_subscriber::fmt()
        .with_env_filter(env_filter)
        .with_writer(std::io::stderr);

    if config.logging.json {
        let _ = builder.json().try_init();
    } else {
        let _ = builder.try_init();
    }
}

/// Run the command line interface.
pub fn run(cli: Cli) -> Result<i32> {
    let config = cli.load_config()?;
    init_tracing(&config, cli.verbose);

    let json = cli.json;
    let verbose = cli.verbose;
    let quiet = cli.quiet;

    // Without a command, the binary runs the first launch.
    let Some(command) = cli.command else {
        return run_first_launch(json, quiet);
    };

    // The state directory always exists, with the owner-only permissions.
    crate::util::ensure_private_dir(&crate::util::config_root())?;

    // The commands that need an identity fail with a clear message when
    // there is none.
    firstrun::ensure_identity(&command)?;

    match command {
        Command::Serve(args) => server::serve(args, &config, json),
        Command::Connect(args) => client::connect(args, &config, json),
        Command::Transfer(args) => transfer::transfer(args, &config, json),
        Command::Bench(args) => server::bench(args, &config, json),
        Command::Inspect(args) => admin::inspect(args, &config, json),
        Command::Keygen(args) => keys::keygen(args, &config, json),
        Command::Control(args) => admin::control(args, &config, json),
        Command::Test(args) => server::test(args, &config, json),
        Command::Msg(args) => client::msg(args, &config, json),
        Command::Chat(args) => client::chat(args, &config, json),
        Command::Pki(args) => keys::pki(args, &config, json),
        Command::Identity(args) => keys::identity(args, &config, json),
        Command::Config(args) => admin::config(args, &config, json),
        Command::Audit(args) => admin::audit(args, &config, json),
        Command::Sbom(args) => admin::sbom(args, &config, json),
        Command::Compliance(args) => admin::compliance(args, &config, json),
        Command::Version(args) => admin::version(args, &config, json, verbose),
    }
}

/// Run the first launch.
///
/// The user is offered to create an identity, when the terminal is
/// interactive. In the anonymous mode, nothing is written on the output.
fn run_first_launch(json: bool, quiet: bool) -> Result<i32> {
    use firstrun::FirstRun;

    match firstrun::first_run(json, quiet)? {
        FirstRun::Created { identifier } => {
            if !json && !quiet {
                println!("[OK] {identifier}");
            }
            Ok(0)
        }
        FirstRun::Anonymous => Ok(0),
        FirstRun::Cancelled => Ok(130),
    }
}

/// Print a value as JSON or as text.
///
/// The `text` closure is used when the output is not JSON.
pub fn output<T: serde::Serialize, F: FnOnce(&T)>(json: bool, value: &T, text: F) {
    if json {
        match serde_json::to_string_pretty(value) {
            Ok(text) => println!("{text}"),
            Err(e) => eprintln!("cannot serialise the result: {e}"),
        }
    } else {
        text(value);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::CommandFactory;

    /// Every command and every subcommand must build its help without
    /// panicking: a duplicated short option or an invalid default is
    /// caught here, and not by the user.
    #[test]
    fn the_help_of_every_command_builds() {
        let command = Cli::command();
        let names = command
            .get_subcommands()
            .map(|sub| sub.get_name().to_string())
            .collect::<Vec<_>>();

        for name in &names {
            let mut sub = command
                .find_subcommand(name)
                .expect("the subcommand exists")
                .clone();
            let _ = sub.render_help();

            for child in sub
                .get_subcommands()
                .map(|s| s.get_name().to_string())
                .collect::<Vec<_>>()
            {
                let mut leaf = sub
                    .find_subcommand(&child)
                    .expect("the subcommand exists")
                    .clone();
                let _ = leaf.render_help();
            }
        }

        // The seventeen commands are expected.
        assert_eq!(names.len(), 17, "the command list changed: {names:?}");
    }
}
