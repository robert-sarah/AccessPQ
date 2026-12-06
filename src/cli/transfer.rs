//! The file transfer command: `accesspq transfer`.

use std::path::PathBuf;

use clap::{Args, Subcommand};
use serde::Serialize;

use crate::config::model::Config;
use crate::error::{Error, Result};

/// Arguments of `accesspq transfer`.
#[derive(Debug, Args)]
pub struct TransferArgs {
    /// The operation to perform.
    #[command(subcommand)]
    pub action: TransferAction,
}

/// The operations of `accesspq transfer`.
#[derive(Debug, Subcommand)]
pub enum TransferAction {
    /// Send a file to the server.
    Upload {
        /// Address of the server.
        #[arg(short, long)]
        server: String,
        /// The file to send.
        #[arg(short, long)]
        file: PathBuf,
        /// Number of parallel chunk streams.
        #[arg(long, default_value_t = 8)]
        parallel: usize,
        /// Size of a chunk, in kibibytes.
        #[arg(long, default_value_t = 64)]
        chunk_kib: usize,
        /// Do not compress the chunks.
        #[arg(long)]
        no_compress: bool,
    },
    /// Download a file from the server.
    Download {
        /// Address of the server.
        #[arg(short, long)]
        server: String,
        /// Name of the file on the server.
        #[arg(short, long)]
        file: String,
        /// Path of the written file, or directory that receives it.
        ///
        /// An existing directory (or a path that ends with a separator)
        /// receives the file under its sanitised name; any other path is
        /// the file itself.
        #[arg(long, default_value = ".")]
        output: PathBuf,
        /// Size of a chunk, in kibibytes.
        #[arg(long, default_value_t = 64)]
        chunk_kib: usize,
    },
    /// List the files held by the server.
    List {
        /// Address of the server.
        #[arg(short, long)]
        server: String,
    },
}

/// The result of a transfer.
#[derive(Debug, Serialize)]
pub struct TransferResult {
    /// The identifier of the transfer.
    pub id: String,
    /// The name of the file.
    pub name: String,
    /// The number of bytes transferred.
    pub bytes: u64,
    /// The duration of the transfer.
    pub elapsed_ms: f64,
    /// The throughput, in bytes per second.
    pub throughput: f64,
    /// Whether the global hash was verified.
    pub hash_verified: bool,
    /// The path of the file on the local side.
    pub path: String,
}

/// Run a transfer operation.
pub fn transfer(args: TransferArgs, config: &Config, json: bool) -> Result<i32> {
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .map_err(|e| Error::other(format!("cannot start the runtime: {e}")))?;

    runtime.block_on(async {
        match args.action {
            TransferAction::Upload {
                server,
                file,
                parallel,
                chunk_kib,
                no_compress,
            } => {
                let mut client = connect(&server, config).await?;
                let result = client
                    .upload(
                        &file,
                        chunk_kib * 1024,
                        !no_compress && config.transfer.compress,
                        parallel,
                        false,
                    )
                    .await?;
                client.close();

                let outcome = TransferResult {
                    id: result.id.to_string(),
                    name: file
                        .file_name()
                        .map(|n| n.to_string_lossy().to_string())
                        .unwrap_or_default(),
                    bytes: result.bytes,
                    elapsed_ms: result.elapsed.as_secs_f64() * 1000.0,
                    throughput: result.throughput(),
                    hash_verified: result.hash_verified,
                    path: result.path.display().to_string(),
                };
                report(json, &outcome);
                Ok(0)
            }
            TransferAction::Download {
                server,
                file,
                output,
                chunk_kib,
            } => {
                // A destination that ends with a separator names a
                // directory, even when it does not exist yet.
                let output = if output.to_string_lossy().ends_with(['/', '\\']) {
                    crate::util::ensure_private_dir(&output)?;
                    output
                } else {
                    output
                };
                let mut client = connect(&server, config).await?;
                let entries = list_files(&mut client, &server).await?;
                let entry = entries
                    .iter()
                    .find(|entry| entry.name == file)
                    .ok_or_else(|| {
                        Error::not_found(format!(
                            "the server does not hold {file}: available files are {}",
                            entries
                                .iter()
                                .map(|e| e.name.as_str())
                                .collect::<Vec<_>>()
                                .join(", ")
                        ))
                    })?
                    .clone();

                let id = uuid::Uuid::now_v7();
                let result = client
                    .download(crate::transport::client::DownloadRequest {
                        id,
                        name: entry.name.clone(),
                        expected_size: entry.size,
                        expected_hash: entry.hash.clone(),
                        chunk_size: (chunk_kib * 1024) as u64,
                        destination: output.clone(),
                        progress: false,
                    })
                    .await?;
                client.close();

                let outcome = TransferResult {
                    id: id.to_string(),
                    name: entry.name.clone(),
                    bytes: result.bytes,
                    elapsed_ms: result.elapsed.as_secs_f64() * 1000.0,
                    throughput: result.throughput(),
                    hash_verified: result.hash_verified,
                    path: result.path.display().to_string(),
                };
                report(json, &outcome);
                Ok(0)
            }
            TransferAction::List { server } => {
                let mut client = connect(&server, config).await?;
                let entries = list_files(&mut client, &server).await?;
                client.close();
                crate::cli::output(json, &entries, |values| {
                    for entry in values {
                        println!(
                            "{:<40} {:>12}  {}",
                            entry.name,
                            crate::util::human_bytes(entry.size),
                            entry.hash
                        );
                    }
                });
                Ok(0)
            }
        }
    })
}

/// Print the result of a transfer.
fn report(json: bool, result: &TransferResult) {
    crate::cli::output(json, result, |value| {
        println!("transfer        : {}", value.id);
        println!("file            : {}", value.name);
        println!("bytes           : {}", value.bytes);
        println!("duration        : {:.3} s", value.elapsed_ms / 1000.0);
        println!(
            "throughput      : {}",
            crate::util::human_bytes(value.throughput as u64)
        );
        println!(
            "integrity       : {}",
            if value.hash_verified {
                "verified"
            } else {
                "NOT VERIFIED"
            }
        );
        println!("path            : {}", value.path);
    });
}

/// List the files held by the server.
async fn list_files(
    client: &mut crate::transport::client::Client,
    server: &str,
) -> Result<Vec<crate::apq_mp::control::FileEntry>> {
    client
        .send_control(&crate::apq_mp::control::ControlMessage::FileList)
        .await?;

    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
    while std::time::Instant::now() < deadline {
        match client.recv(std::time::Duration::from_secs(1)).await {
            Ok(Some(crate::apq_mp::control::ServerMessage::Files(entries))) => {
                return Ok(entries);
            }
            Ok(Some(_)) => continue,
            Ok(None) => break,
            Err(_) => continue,
        }
    }
    Err(Error::transport(format!(
        "the server {server} did not answer the file list"
    )))
}

/// Open a client connection.
async fn connect(server: &str, config: &Config) -> Result<crate::transport::client::Client> {
    let (host, port) = crate::util::split_addr(server)?;
    let address: std::net::SocketAddr = format!("{host}:{port}")
        .parse()
        .map_err(|_| Error::config(format!("invalid server address: {server}")))?;
    let settings = crate::cli::client::client_settings(config, server, None)?;
    crate::transport::client::Client::connect(address, &settings).await
}
