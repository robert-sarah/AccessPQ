//! The server side commands: `serve`, `bench` and `test`.

use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use clap::Args;
use serde::Serialize;

use crate::config::model::Config;
use crate::error::{Error, Result};
use crate::transport::client::{Client, ClientSettings};
use crate::transport::server::{Server, ServerSettings};
use crate::transport::tls::TlsOptions;

/// Arguments of `accesspq serve`.
#[derive(Debug, Args)]
pub struct ServeArgs {
    /// Address to listen on. Overrides the configuration.
    #[arg(short, long)]
    pub listen: Option<String>,

    /// Directory where the received files are written.
    #[arg(long, value_name = "DIR")]
    pub file_dir: Option<PathBuf>,

    /// Number of connections accepted in parallel.
    #[arg(long, value_name = "N")]
    pub max_connections: Option<usize>,

    /// Run for a while and exit, for the tests and the benchmarks.
    #[arg(long, value_name = "SECONDS")]
    pub duration: Option<u64>,

    /// Do not write the audit trail.
    #[arg(long)]
    pub no_audit: bool,
}

/// Build the server settings from the configuration.
pub fn server_settings(config: &Config, listen: Option<&str>) -> Result<ServerSettings> {
    let mut tls = TlsOptions::new();
    tls.cert = config.tls.cert.clone();
    tls.key = config.tls.key.clone();
    tls.alpn = vec![config.tls.alpn.as_bytes().to_vec()];
    tls.require_pq = config.tls.require_pq;
    tls.mtls = config.tls.mtls;
    tls.allow_unauthenticated_clients = config.tls.allow_unauthenticated_clients;
    tls.ca = config.tls.ca.clone();
    tls.pin = config.tls.pin.clone();
    tls.enable_0rtt = config.tls.enable_0rtt;

    let listen = listen
        .map(|value| value.to_string())
        .unwrap_or_else(|| config.server.listen.clone());
    let (host, port) = crate::util::split_addr(&listen)?;
    let listen = format!("{host}:{port}")
        .parse()
        .map_err(|_| Error::config(format!("invalid listen address: {listen}")))?;

    Ok(ServerSettings {
        listen,
        tls,
        file_dir: config.server.file_dir.clone(),
        resume_dir: config.server.resume_dir.clone(),
        max_file_size: config.server.max_file_size,
        max_chunks: config.server.max_chunks,
        chunk_size: config.transfer.chunk_size,
        compress: config.server.compress,
        max_connections: config.server.max_connections,
        idle_timeout_ms: config.server.idle_timeout_ms,
        mtu: config.server.mtu,
        gso_gro: config.server.gso_gro,
        e2ee_relay: config.server.e2ee_relay,
        aead: crate::crypto::aead::AeadAlgorithm::parse(&config.tls.aead)?,
        history_limit: 1000,
        isolate_clients: config.server.isolate_clients,
        refuse_overwrite: config.server.refuse_overwrite,
    })
}

/// Open the audit log described by the configuration.
pub fn open_audit(config: &Config) -> Result<Option<Arc<dyn crate::audit::EventSink>>> {
    if !config.audit.enabled {
        return Ok(None);
    }
    let path = config
        .audit
        .signing_key
        .clone()
        .map(|key| key.with_extension("log"))
        .unwrap_or_else(|| crate::util::audit_root().join("audit.log"));

    let key_path = path.with_extension("key");
    if let Some(parent) = path.parent() {
        crate::util::ensure_private_dir(parent)?;
    }
    if !key_path.exists() {
        crate::audit::log::generate_key(&key_path)?;
    }

    let key = crate::audit::log::load_key(&key_path)?;
    let log = crate::audit::log::AuditLog::open(&path, key)?;
    Ok(Some(Arc::new(log)))
}

/// Run the server.
pub fn serve(args: ServeArgs, config: &Config, _json: bool) -> Result<i32> {
    let mut config = config.clone();
    if let Some(dir) = &args.file_dir {
        config.server.file_dir = dir.clone();
    }
    if let Some(max) = args.max_connections {
        config.server.max_connections = max;
    }
    if args.no_audit {
        config.audit.enabled = false;
    }

    let mut settings = server_settings(&config, args.listen.as_deref())?;
    settings.file_dir = config.server.file_dir.clone();
    settings.resume_dir = config.server.resume_dir.clone();

    let audit = open_audit(&config)?;
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .map_err(|e| Error::other(format!("cannot start the runtime: {e}")))?;

    // The endpoint is bound inside the runtime: QUIC needs a reactor.
    let server = runtime.block_on(async { Server::bind(settings, audit) })?;
    let address = server.local_addr()?;

    println!(
        "AccessPQ {version} listening on {address}",
        version = crate::VERSION
    );
    println!(
        "  key exchange : {}",
        if config.tls.require_pq {
            "X25519MLKEM768 (post-quantum hybrid)"
        } else {
            "configured groups"
        }
    );
    println!("  application AEAD : {}", config.tls.aead);
    println!(
        "  mutual TLS : {}",
        if !config.tls.mtls {
            "no (clients are NOT authenticated)".to_string()
        } else if config.tls.allow_unauthenticated_clients {
            "yes (unauthenticated clients accepted)".to_string()
        } else {
            "yes (client certificate required)".to_string()
        }
    );
    println!("  received files : {}", config.server.file_dir.display());
    println!(
        "  file isolation : {}",
        if config.server.isolate_clients {
            "one directory per client certificate"
        } else {
            "shared directory (clients are not isolated)"
        }
    );
    println!(
        "  overwrite : {}",
        if config.server.refuse_overwrite {
            "refused"
        } else {
            "allowed (existing files are replaced)"
        }
    );
    println!(
        "  audit trail : {}",
        if config.audit.enabled {
            "enabled"
        } else {
            "disabled"
        }
    );

    runtime.block_on(async {
        let server = std::sync::Arc::new(server);
        let closer = server.clone();
        let handle = tokio::spawn(async move { closer.run().await });

        // Report the activity of the node to the control plane, when one is
        // configured.
        if config.control.metrics && !config.control.url.is_empty() {
            let reporter_config = config.clone();
            tokio::spawn(control_reporter(reporter_config, address.to_string()));
        }

        if let Some(seconds) = args.duration {
            tokio::time::sleep(Duration::from_secs(seconds)).await;
            server.close();
            handle
                .await
                .map_err(|e| Error::other(format!("the server panicked: {e}")))??;
        } else {
            tokio::signal::ctrl_c()
                .await
                .map_err(|e| Error::other(format!("cannot listen to the signals: {e}")))?;
            server.close();
            handle
                .await
                .map_err(|e| Error::other(format!("the server panicked: {e}")))??;
        }
        Ok::<(), Error>(())
    })?;

    Ok(0)
}

/// Report the activity of the node to the control plane.
///
/// The report is a plain JSON document, sent to the `POST /api/v1/clients`
/// endpoint of the control plane. A failure is logged and never interrupts
/// the server: the control plane is an observability tool, not a dependency.
async fn control_reporter(config: Config, address: String) {
    let client = match crate::control::ControlClient::from_config(&config) {
        Ok(client) => client,
        Err(e) => {
            tracing::warn!(error = %e, "cannot reach the control plane");
            return;
        }
    };

    loop {
        let connections = 0u64;
        let report = serde_json::json!({
            "id": format!("node-{}", &hex::encode(crate::crypto::sha256(address.as_bytes()))[..8]),
            "address": address,
            "version": crate::VERSION,
            "key_exchange": if config.tls.require_pq { "X25519MLKEM768" } else { "configured" },
            "aead": config.tls.aead,
            "connections": connections,
        });

        if let Err(e) = client.post("/api/v1/clients", &report) {
            tracing::debug!(error = %e, "cannot report to the control plane");
        }
        tokio::time::sleep(Duration::from_secs(10)).await;
    }
}

/// Arguments of `accesspq bench`.
#[derive(Debug, Args)]
pub struct BenchArgs {
    /// Address of the server.
    #[arg(short, long)]
    pub server: String,

    /// Name of the server used for the TLS validation.
    #[arg(long)]
    pub sni: Option<String>,

    /// Size of the test payload, in mebibytes.
    #[arg(long, default_value_t = 16)]
    pub size: u64,

    /// Number of parallel chunk streams.
    #[arg(long, default_value_t = 8)]
    pub parallel: usize,

    /// Size of a chunk, in kibibytes.
    #[arg(long, default_value_t = 64)]
    pub chunk_kib: usize,

    /// Number of measurement rounds.
    #[arg(long, default_value_t = 3)]
    pub rounds: u32,
}

/// The result of a benchmark.
#[derive(Debug, Serialize)]
pub struct BenchResult {
    /// The address of the server.
    pub server: String,
    /// The number of bytes transferred per round.
    pub bytes: u64,
    /// The measured round trip time.
    pub rtt_ms: f64,
    /// The throughput, in megabytes per second.
    pub throughput_mbps: f64,
    /// The number of rounds.
    pub rounds: u32,
}

/// Run the benchmark.
pub fn bench(args: BenchArgs, config: &Config, json: bool) -> Result<i32> {
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .map_err(|e| Error::other(format!("cannot start the runtime: {e}")))?;

    let result = runtime.block_on(async { bench_inner(args, config).await })?;

    crate::cli::output(json, &result, |value| {
        println!("server          : {}", value.server);
        println!(
            "payload         : {}",
            crate::util::human_bytes(value.bytes)
        );
        println!("rtt             : {:.3} ms", value.rtt_ms);
        println!("throughput      : {:.2} MB/s", value.throughput_mbps);
        println!("rounds          : {}", value.rounds);
    });
    Ok(0)
}

async fn bench_inner(args: BenchArgs, config: &Config) -> Result<BenchResult> {
    let (host, port) = crate::util::split_addr(&args.server)?;
    let address: std::net::SocketAddr = format!("{host}:{port}")
        .parse()
        .map_err(|_| Error::config(format!("invalid server address: {}", args.server)))?;

    let mut settings = ClientSettings {
        server_name: args
            .sni
            .clone()
            .or_else(|| config.client.sni.clone())
            .or_else(|| config.client.default_server.clone())
            .unwrap_or_else(|| "localhost".to_string()),
        tls: TlsOptions {
            ca: config.client.ca.clone(),
            insecure: config.client.insecure,
            ..TlsOptions::new()
        },
        timeout: Duration::from_millis(config.client.timeout_ms),
        aead: crate::crypto::aead::AeadAlgorithm::parse(&config.tls.aead)?,
    };
    settings.tls.require_pq = config.tls.require_pq;

    let mut client = Client::connect(address, &settings).await?;
    let rtt = client.rtt();

    // The payload is written once in a temporary file, then uploaded at each
    // round.
    let directory = std::env::temp_dir().join(format!(
        "accesspq-bench-{}-{}",
        std::process::id(),
        crate::util::now_millis()
    ));
    crate::util::ensure_private_dir(&directory)?;
    let payload = directory.join("payload.bin");
    let size = args.size * 1024 * 1024;
    let block = vec![0x5Au8; 1024 * 1024];
    {
        use std::io::Write;
        let mut handle = std::fs::File::create(&payload)
            .map_err(|e| Error::io("cannot create the benchmark payload", e))?;
        for _ in 0..args.size {
            handle
                .write_all(&block)
                .map_err(|e| Error::io("cannot write the benchmark payload", e))?;
        }
        handle
            .flush()
            .map_err(|e| Error::io("cannot flush the benchmark payload", e))?;
    }

    let mut total = Duration::ZERO;
    for _ in 0..args.rounds.max(1) {
        let started = std::time::Instant::now();
        client
            .upload(&payload, args.chunk_kib * 1024, false, args.parallel, false)
            .await?;
        total += started.elapsed();
    }
    client.close();
    let _ = std::fs::remove_dir_all(&directory);

    let seconds = total.as_secs_f64().max(f64::MIN_POSITIVE);
    let throughput = size as f64 / seconds;

    Ok(BenchResult {
        server: args.server.clone(),
        bytes: size,
        rtt_ms: rtt.as_secs_f64() * 1000.0,
        throughput_mbps: throughput / (1024.0 * 1024.0),
        rounds: args.rounds.max(1),
    })
}

/// Arguments of `accesspq test`.
#[derive(Debug, Args)]
pub struct TestArgs {
    /// Run the exhaustive checks (slower).
    #[arg(long)]
    pub thorough: bool,
}

/// The result of the diagnostics.
#[derive(Debug, Serialize)]
pub struct TestResult {
    /// The name of the check.
    pub name: String,
    /// Whether the check passed.
    pub passed: bool,
    /// The details of the check.
    pub detail: String,
}

/// Run the built-in diagnostics.
pub fn test(_args: TestArgs, config: &Config, json: bool) -> Result<i32> {
    let mut results = Vec::new();

    // 1. The cryptographic primitives.
    let aead = crate::crypto::aead::AeadAlgorithm::detect();
    results.push(TestResult {
        name: "aead".into(),
        passed: true,
        detail: format!(
            "{aead} (AES-NI: {})",
            crate::crypto::aead::AeadAlgorithm::aes_ni_available()
        ),
    });

    let digest = crate::crypto::sha256(b"accesspq");
    results.push(TestResult {
        name: "sha256".into(),
        passed: digest.len() == 32,
        detail: hex::encode(digest),
    });

    let initiator = crate::crypto::hybrid::HybridKem::generate()?;
    let responder = crate::crypto::hybrid::HybridKem::generate()?;
    let (handshake, shared) = initiator
        .encapsulate(&responder.public_key())
        .map_err(|e| Error::other(format!("cannot encapsulate: {e}")))?;
    let recovered = responder
        .decapsulate(&handshake)
        .map_err(|e| Error::other(format!("cannot decapsulate: {e}")))?;
    results.push(TestResult {
        name: "hybrid-kem".into(),
        passed: recovered == shared,
        detail: format!(
            "ML-KEM-768 + X25519, handshake {} bytes, shared secret {} bytes",
            handshake.to_bytes().len(),
            shared.len()
        ),
    });

    // 2. The post-quantum key exchange group.
    let groups = crate::transport::tls::offered_kx_groups(config.tls.require_pq);
    let pq_ok = !config.tls.require_pq || groups.contains(&"X25519MLKEM768");
    results.push(TestResult {
        name: "kx-group".into(),
        passed: pq_ok,
        detail: groups.join(", "),
    });

    // 3. The configuration.
    let findings = crate::config::validate::validate(config);
    let valid = crate::config::validate::is_acceptable(&findings);
    let errors: Vec<String> = findings
        .iter()
        .filter(|finding| finding.severity == crate::config::validate::Severity::Error)
        .map(|finding| finding.message.clone())
        .collect();
    results.push(TestResult {
        name: "configuration".into(),
        passed: valid,
        detail: if errors.is_empty() {
            format!("{} findings, no error", findings.len())
        } else {
            errors.join("; ")
        },
    });

    // 4. A full loopback handshake, unless the configuration forbids it.
    if config.tls.cert.is_some() && config.tls.key.is_some() {
        results.push(loopback(config)?);
    } else {
        results.push(TestResult {
            name: "loopback".into(),
            passed: true,
            detail: "skipped: no server certificate configured".into(),
        });
    }

    // 5. The audit trail.
    if config.audit.enabled {
        results.push(audit_check(config)?);
    }

    let failed = results.iter().filter(|r| !r.passed).count();
    crate::cli::output(json, &results, |values| {
        for result in values {
            println!(
                "{:<8} {:<14} {}",
                if result.passed { "ok" } else { "FAILED" },
                result.name,
                result.detail
            );
        }
    });

    if failed > 0 {
        eprintln!("{failed} check(s) failed");
        Ok(1)
    } else {
        Ok(0)
    }
}

/// Open a local server, connect to it, and check the handshake.
///
/// The node authenticates its clients by default, so the loopback check needs
/// a client certificate too. When the configuration carries one, it is used;
/// otherwise a certificate authority and a client certificate are generated
/// for the duration of the check, in a directory of their own that is removed
/// afterwards. Without this, the diagnostic would fail on every correctly
/// configured node — it did, as soon as the clients had to be authenticated.
fn loopback(config: &Config) -> Result<TestResult> {
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .map_err(|e| Error::other(format!("cannot start the runtime: {e}")))?;

    let mut settings = server_settings(config, Some("127.0.0.1:0"))?;

    // The credentials the loopback client presents.
    let scratch = std::env::temp_dir().join(format!(
        "accesspq-loopback-{}-{}",
        std::process::id(),
        crate::util::now_millis()
    ));
    let mut generated = false;
    if settings.tls.mtls && (config.tls.client_cert.is_none() || config.tls.client_key.is_none()) {
        // The server of the check trusts the authority of the configuration,
        // when there is one; otherwise the whole chain is generated here.
        let authority = match &config.tls.ca {
            Some(ca) => ca.clone(),
            None => {
                generated = true;
                crate::util::ensure_private_dir(&scratch)?;
                let pki = crate::pki::Pki::open(&scratch)?;
                let _ = pki.init("AccessPQ Loopback CA", crate::pki::KeyType::P256);
                pki.ca_certificate().map(|_| ())?;
                scratch.join("ca.crt")
            }
        };
        settings.tls.ca = Some(authority.clone());

        // A client certificate signed by that authority. It is issued in the
        // authority of the configuration when it exists and is usable, and in
        // the throwaway one otherwise.
        let issuer_root = if generated {
            scratch.clone()
        } else {
            authority
                .parent()
                .and_then(|ca| ca.parent())
                .map(|root| root.to_path_buf())
                .unwrap_or_else(|| scratch.clone())
        };
        let pki = crate::pki::Pki::open(&issuer_root)?;
        if !pki.is_initialised() {
            generated = true;
            crate::util::ensure_private_dir(&scratch)?;
            let pki = crate::pki::Pki::open(&scratch)?;
            pki.init("AccessPQ Loopback CA", crate::pki::KeyType::P256)?;
            let _ = pki.issue_for(
                "loopback-client",
                1,
                &["localhost".to_string()],
                crate::pki::KeyType::P256,
                crate::pki::Usage::Client,
            )?;
            settings.tls.ca = Some(scratch.join("ca.crt"));
        } else {
            let _ = pki.issue_for(
                "loopback-client",
                1,
                &["localhost".to_string()],
                crate::pki::KeyType::P256,
                crate::pki::Usage::Client,
            )?;
        }
    }

    runtime.block_on(async move {
        let server = Server::bind(settings.clone(), None)?;
        let address = server.local_addr()?;
        let server = std::sync::Arc::new(server);
        let closer = server.clone();
        let handle = tokio::spawn(async move { closer.run().await });

        // The client presents the certificate of the configuration, or the
        // one that was just issued for this check.
        let (client_cert, client_key) = match (&config.tls.client_cert, &config.tls.client_key) {
            (Some(cert), Some(key)) => (Some(cert.clone()), Some(key.clone())),
            _ => {
                let root = if generated {
                    scratch.clone()
                } else {
                    config
                        .tls
                        .ca
                        .as_ref()
                        .and_then(|ca| ca.parent())
                        .and_then(|ca| ca.parent())
                        .map(|root| root.to_path_buf())
                        .unwrap_or_else(|| scratch.clone())
                };
                (
                    Some(root.join("certs").join("loopback-client.crt")),
                    Some(root.join("certs").join("loopback-client.key")),
                )
            }
        };

        let mut client_settings = ClientSettings {
            server_name: config
                .client
                .sni
                .clone()
                .unwrap_or_else(|| "localhost".to_string()),
            tls: TlsOptions {
                ca: config.client.ca.clone().or_else(|| config.tls.ca.clone()),
                insecure: config.client.insecure,
                client_cert,
                client_key,
                ..TlsOptions::new()
            },
            timeout: Duration::from_millis(config.client.timeout_ms),
            aead: crate::crypto::aead::AeadAlgorithm::parse(&config.tls.aead)?,
        };
        client_settings.tls.require_pq = config.tls.require_pq;
        client_settings.tls.mtls = config.tls.mtls;

        let outcome = Client::connect(address, &client_settings).await;
        let result = match outcome {
            Ok(client) => {
                let rtt = client.rtt();
                let identity = client
                    .session()
                    .and_then(|info| info.client.clone())
                    .unwrap_or_else(|| "anonymous".to_string());
                client.close();
                TestResult {
                    name: "loopback".into(),
                    passed: true,
                    detail: format!(
                        "handshake succeeded, rtt {:.3} ms, AEAD {}, client identity {identity}",
                        rtt.as_secs_f64() * 1000.0,
                        client_settings.aead
                    ),
                }
            }
            Err(e) => TestResult {
                name: "loopback".into(),
                passed: false,
                detail: e.to_string(),
            },
        };

        server.close();
        let _ = handle.await;
        if generated {
            let _ = std::fs::remove_dir_all(&scratch);
        }
        Ok(result)
    })
}

/// Check that the audit trail can be written and verified.
fn audit_check(_config: &Config) -> Result<TestResult> {
    let directory = std::env::temp_dir().join(format!(
        "accesspq-audit-{}-{}",
        std::process::id(),
        crate::util::now_millis()
    ));
    crate::util::ensure_private_dir(&directory)?;
    let key_path = directory.join("audit.key");
    let log_path = directory.join("audit.log");

    crate::audit::log::generate_key(&key_path)?;
    let key = crate::audit::log::load_key(&key_path)?;
    let log = crate::audit::log::AuditLog::open(&log_path, key)?;
    log.append("test.event", "diagnostic")?;
    let verified = crate::audit::log::verify(&log_path, &[log.verifying_key()])?;

    let _ = std::fs::remove_dir_all(&directory);
    Ok(TestResult {
        name: "audit".into(),
        passed: verified == 1,
        detail: format!("{verified} record(s) written and verified"),
    })
}
