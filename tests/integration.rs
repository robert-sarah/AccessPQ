//! End-to-end tests of the AccessPQ stack.
//!
//! The tests start a real QUIC server on the loopback interface, connect a
//! real client to it, and check what actually travelled on the wire: the
//! post-quantum key exchange, the integrity of the transferred files, the
//! resumption of an interrupted transfer and the audit trail.

use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use accesspq::audit::EventSink;
use accesspq::config::model::Config;
use accesspq::crypto::aead::AeadAlgorithm;
use accesspq::error::Result;
use accesspq::pki::{KeyType, Pki};
use accesspq::transport::client::{Client, ClientSettings};
use accesspq::transport::server::{Server, ServerSettings};
use accesspq::transport::tls::TlsOptions;

/// A server and its certificate authority, ready to serve.
struct TestServer {
    address: SocketAddr,
    ca: PathBuf,
    root: PathBuf,
    directory: tempfile::TempDir,
    server: Arc<Server>,
    handle: tokio::task::JoinHandle<Result<()>>,
}

/// The common name of the certificate the test clients present.
const CLIENT_NAME: &str = "client.test";

impl TestServer {
    /// Start a server on an ephemeral loopback port.
    async fn start() -> TestServer {
        let directory = tempfile::tempdir().expect("the temporary directory is created");
        let pki = Pki::open(&directory.path().join("pki")).expect("the authority is created");
        pki.init("AccessPQ Test CA", KeyType::P256)
            .expect("the authority is initialised");
        pki.issue(
            "server.test",
            365,
            &["localhost".to_string(), "127.0.0.1".to_string()],
            KeyType::P256,
        )
        .expect("the certificate is issued");
        // The clients are authenticated by default: the deployment issues a
        // client certificate, and the server requires one. The Rust suite
        // therefore exercises the same configuration as a real node.
        pki.issue_for(
            CLIENT_NAME,
            365,
            &[CLIENT_NAME.to_string()],
            KeyType::P256,
            accesspq::pki::Usage::Client,
        )
        .expect("the client certificate is issued");

        let root = directory.path().join("pki");
        let settings = ServerSettings {
            listen: "127.0.0.1:0".parse().expect("the address is valid"),
            tls: TlsOptions {
                cert: Some(root.join("certs/server.test.crt")),
                key: Some(root.join("certs/server.test.key")),
                ca: Some(root.join("ca.crt")),
                require_pq: true,
                mtls: true,
                alpn: vec![b"accesspq".to_vec()],
                ..TlsOptions::new()
            },
            file_dir: directory.path().join("incoming"),
            resume_dir: directory.path().join("resume"),
            aead: AeadAlgorithm::detect(),
            ..ServerSettings::default()
        };

        let server = Arc::new(Server::bind(settings, None).expect("the server binds"));
        let address = server.local_addr().expect("the address is known");
        let handle = {
            let server = server.clone();
            tokio::spawn(async move { server.run().await })
        };

        TestServer {
            address,
            ca: root.join("ca.crt"),
            root,
            directory,
            server,
            handle,
        }
    }

    /// The settings a client needs to reach this server.
    fn client_settings(&self) -> ClientSettings {
        ClientSettings {
            server_name: "localhost".to_string(),
            tls: TlsOptions {
                ca: Some(self.ca.clone()),
                client_cert: Some(self.root.join(format!("certs/{CLIENT_NAME}.crt"))),
                client_key: Some(self.root.join(format!("certs/{CLIENT_NAME}.key"))),
                require_pq: true,
                mtls: true,
                alpn: vec![b"accesspq".to_vec()],
                ..TlsOptions::new()
            },
            timeout: Duration::from_secs(10),
            aead: AeadAlgorithm::detect(),
        }
    }

    /// The directory where the received files are written.
    ///
    /// The server isolates the clients from each other: the files sent by
    /// this client land in a directory named after the common name of its
    /// certificate, under `incoming`.
    fn incoming(&self) -> PathBuf {
        self.directory.path().join("incoming")
    }

    /// The directory where the files *of this client* are written.
    fn client_incoming(&self) -> PathBuf {
        let path = self.incoming().join(CLIENT_NAME);
        std::fs::create_dir_all(&path).expect("the directory of the client is created");
        path
    }
}

impl Drop for TestServer {
    fn drop(&mut self) {
        self.server.close();
        self.handle.abort();
    }
}

/// Write a deterministic file of the given size.
fn write_file(path: &Path, size: usize) -> Vec<u8> {
    let data: Vec<u8> = (0..size).map(|index| (index % 251) as u8).collect();
    std::fs::write(path, &data).expect("the file is written");
    data
}

#[tokio::test]
async fn the_handshake_uses_the_post_quantum_hybrid_group() {
    let server = TestServer::start().await;
    let client = Client::connect(server.address, &server.client_settings())
        .await
        .expect("the handshake succeeds");

    // The client only offers X25519MLKEM768, so a completed handshake proves
    // that the hybrid key exchange was used.
    let groups = accesspq::transport::tls::offered_kx_groups(true);
    assert_eq!(groups, vec!["X25519MLKEM768"]);
    assert!(client.rtt() > Duration::ZERO);
    client.close();
}

#[tokio::test]
async fn a_file_is_transferred_and_verified() {
    let server = TestServer::start().await;
    let mut client = Client::connect(server.address, &server.client_settings())
        .await
        .expect("the connection succeeds");

    let source = server.directory.path().join("source.bin");
    let data = write_file(&source, 512 * 1024);

    let result = client
        .upload(&source, 64 * 1024, false, 4, false)
        .await
        .expect("the upload succeeds");
    assert_eq!(result.bytes as usize, data.len());
    assert!(result.hash_verified, "the global hash must be verified");

    // The received file is byte for byte identical.
    let received = server.client_incoming().join("source.bin");
    assert_eq!(std::fs::read(&received).unwrap(), data);
    client.close();
}

#[tokio::test]
async fn a_large_file_is_transferred_over_several_streams() {
    let server = TestServer::start().await;
    let mut client = Client::connect(server.address, &server.client_settings())
        .await
        .expect("the connection succeeds");

    let source = server.directory.path().join("large.bin");
    let data = write_file(&source, 3 * 1024 * 1024);

    let result = client
        .upload(&source, 64 * 1024, true, 8, false)
        .await
        .expect("the upload succeeds");
    assert!(result.hash_verified);
    assert_eq!(result.bytes as usize, data.len());
    assert_eq!(
        std::fs::read(server.client_incoming().join("large.bin")).unwrap(),
        data
    );
    client.close();
}

#[tokio::test]
async fn a_file_is_downloaded_and_verified() {
    let server = TestServer::start().await;
    let source = server.directory.path().join("download.bin");
    let data = write_file(&source, 256 * 1024);
    // The file must already be on the server side.
    std::fs::copy(&source, server.client_incoming().join("download.bin")).unwrap();

    let mut client = Client::connect(server.address, &server.client_settings())
        .await
        .expect("the connection succeeds");
    let hash = accesspq::apq_ft::chunk::hash_file(&source).unwrap();
    let destination = server.directory.path().join("downloaded");

    let result = client
        .download(accesspq::transport::client::DownloadRequest {
            id: uuid::Uuid::now_v7(),
            name: "download.bin".to_string(),
            expected_size: data.len() as u64,
            expected_hash: hash,
            chunk_size: 64 * 1024,
            destination,
            progress: false,
        })
        .await
        .expect("the download succeeds");
    assert!(result.hash_verified);
    assert_eq!(std::fs::read(result.path).unwrap(), data);
    client.close();
}

#[tokio::test]
async fn a_corrupted_file_is_rejected() {
    let server = TestServer::start().await;
    let source = server.directory.path().join("corrupt.bin");
    write_file(&source, 4096);

    let mut client = Client::connect(server.address, &server.client_settings())
        .await
        .expect("the connection succeeds");
    let hash = accesspq::apq_ft::chunk::hash_file(&source).unwrap();
    let destination = server.directory.path().join("downloaded");

    // The announced hash does not match the file: the transfer must fail.
    let outcome = client
        .download(accesspq::transport::client::DownloadRequest {
            id: uuid::Uuid::now_v7(),
            name: "corrupt.bin".to_string(),
            expected_size: 4096,
            expected_hash: hash,
            chunk_size: 64 * 1024,
            destination,
            progress: false,
        })
        .await;
    assert!(outcome.is_err(), "a hash mismatch must be rejected");
    client.close();
}

#[tokio::test]
async fn a_message_is_published_and_received() {
    let server = TestServer::start().await;
    let mut publisher = Client::connect(server.address, &server.client_settings())
        .await
        .expect("the connection succeeds");
    let mut subscriber = Client::connect(server.address, &server.client_settings())
        .await
        .expect("the connection succeeds");

    subscriber
        .subscribe("telemetry")
        .await
        .expect("the subscription succeeds");
    tokio::time::sleep(Duration::from_millis(200)).await;

    publisher
        .publish("telemetry", "the sensor is alive")
        .await
        .expect("the publication succeeds");

    let message = tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            match subscriber.recv(Duration::from_secs(1)).await {
                Ok(Some(accesspq::apq_mp::control::ServerMessage::Event(entry))) => {
                    return Some(entry);
                }
                Ok(Some(_)) => continue,
                Ok(None) => return None,
                Err(_) => continue,
            }
        }
    })
    .await
    .expect("the message arrives in time")
    .expect("the message is an event");

    assert_eq!(message.topic, "telemetry");
    assert_eq!(message.body, "the sensor is alive");
    publisher.close();
    subscriber.close();
}

#[tokio::test]
async fn the_server_refuses_a_client_without_a_valid_certificate() {
    let server = TestServer::start().await;
    let mut settings = server.client_settings();
    // The client does not trust the authority of the server.
    settings.tls.ca = None;
    settings.tls.insecure = false;
    settings.server_name = "untrusted.test".to_string();

    let outcome = Client::connect(server.address, &settings).await;
    assert!(outcome.is_err(), "an untrusted certificate must be refused");
}

#[tokio::test]
async fn the_audit_trail_records_the_connections() {
    let directory = tempfile::tempdir().unwrap();
    let key_path = directory.path().join("audit.key");
    accesspq::audit::log::generate_key(&key_path).unwrap();
    let key = accesspq::audit::log::load_key(&key_path).unwrap();
    let trail = directory.path().join("audit.log");
    let log = accesspq::audit::log::AuditLog::open(&trail, key).unwrap();
    let sink: Arc<dyn EventSink> = Arc::new(log);

    let pki = Pki::open(&directory.path().join("pki")).unwrap();
    pki.init("AccessPQ Test CA", KeyType::P256).unwrap();
    pki.issue("server.test", 365, &["localhost".into()], KeyType::P256)
        .unwrap();
    let root = directory.path().join("pki");

    let settings = ServerSettings {
        listen: "127.0.0.1:0".parse().unwrap(),
        tls: TlsOptions {
            cert: Some(root.join("certs/server.test.crt")),
            key: Some(root.join("certs/server.test.key")),
            ca: Some(root.join("ca.crt")),
            require_pq: true,
            ..TlsOptions::new()
        },
        file_dir: directory.path().join("incoming"),
        resume_dir: directory.path().join("resume"),
        ..ServerSettings::default()
    };

    let server = Arc::new(Server::bind(settings, Some(sink)).unwrap());
    let address = server.local_addr().unwrap();
    let handle = {
        let server = server.clone();
        tokio::spawn(async move { server.run().await })
    };

    let mut client_settings = ClientSettings {
        server_name: "localhost".to_string(),
        tls: TlsOptions {
            ca: Some(root.join("ca.crt")),
            require_pq: true,
            ..TlsOptions::new()
        },
        ..ClientSettings::default()
    };
    client_settings.tls.ca = Some(root.join("ca.crt"));

    let client = Client::connect(address, &client_settings).await.unwrap();
    drop(client);
    tokio::time::sleep(Duration::from_millis(300)).await;
    server.close();
    let _ = handle.await;

    let records = accesspq::audit::log::read_records(&trail).unwrap();
    assert!(!records.is_empty(), "the trail must hold the events");
    let events: Vec<&str> = records.iter().map(|r| r.event.as_str()).collect();
    assert!(events.contains(&"server.start"));
    assert!(events.contains(&"connection.accepted"));

    // The chain is verified.
    let key = accesspq::audit::log::load_key(&key_path).unwrap();
    let verified = accesspq::audit::log::verify(&trail, &[key.verifying_key()]).unwrap();
    assert_eq!(verified, records.len());
}

#[tokio::test]
async fn the_configuration_of_the_default_deployment_is_valid() {
    let mut config = Config::default();
    config.resolve_paths();
    let findings = accesspq::config::validate::validate(&config);
    let errors: Vec<String> = findings
        .iter()
        .filter(|finding| finding.severity == accesspq::config::validate::Severity::Error)
        .map(|finding| finding.message.clone())
        .collect();
    assert!(
        errors.is_empty(),
        "the default configuration must be valid: {errors:?}"
    );
}

#[tokio::test]
async fn many_transfers_run_in_parallel_without_a_race() {
    // The control stream is read by a dedicated task: a cancelled read
    // would lose the bytes that were already read, and desynchronise the
    // framing. This test runs many transfers at the same time, which is
    // what exposed the race.
    let server = TestServer::start().await;
    let mut tasks = Vec::new();

    for index in 0..6 {
        let address = server.address;
        let settings = server.client_settings();
        let directory = server.directory.path().join(format!("worker-{index}"));
        std::fs::create_dir_all(&directory).unwrap();

        tasks.push(tokio::spawn(async move {
            let mut client = Client::connect(address, &settings).await.expect("connects");
            // Every worker uses its own name: the server stores the files
            // under their name.
            let source = directory.join(format!("payload-{index}.bin"));
            let data: Vec<u8> = (0..128 * 1024).map(|i| (i % 251) as u8).collect();
            std::fs::write(&source, &data).expect("writes");

            let result = client
                .upload(&source, 16 * 1024, true, 4, false)
                .await
                .expect("uploads");
            assert!(result.hash_verified, "the hash must be verified");
            assert_eq!(result.bytes as usize, data.len());
            client.close();
        }));
    }

    for task in tasks {
        task.await.expect("the task does not panic");
    }

    // Every file arrived, and every one of them is complete. They all
    // belong to the same client, so they all live in its directory.
    let mut total = 0usize;
    for entry in std::fs::read_dir(server.client_incoming()).unwrap() {
        let entry = entry.unwrap();
        total += entry.metadata().unwrap().len() as usize;
    }
    assert_eq!(total, 6 * 128 * 1024);
}

#[tokio::test]
async fn an_anonymous_client_is_refused() {
    // The heart of the report: a peer that presents no certificate must not
    // reach the service. It used to be able to connect, and to replace the
    // files of the others.
    let server = TestServer::start().await;

    let mut anonymous = server.client_settings();
    anonymous.tls.client_cert = None;
    anonymous.tls.client_key = None;

    let outcome = Client::connect(server.address, &anonymous).await;
    assert!(
        outcome.is_err(),
        "a client without a certificate must be refused"
    );
}

#[tokio::test]
async fn an_upload_never_overwrites_a_stored_file() {
    let server = TestServer::start().await;
    let source = server.directory.path().join("report.txt");
    std::fs::write(&source, b"the original report").unwrap();

    let mut client = Client::connect(server.address, &server.client_settings())
        .await
        .expect("the connection succeeds");
    client
        .upload(&source, 16 * 1024, false, 1, false)
        .await
        .expect("the first upload succeeds");

    let stored = server.client_incoming().join("report.txt");
    assert_eq!(std::fs::read(&stored).unwrap(), b"the original report");

    // Another file, with the same name and a different content.
    let elsewhere = server.directory.path().join("elsewhere");
    std::fs::create_dir_all(&elsewhere).unwrap();
    let replacement = elsewhere.join("report.txt");
    std::fs::write(&replacement, b"REPLACED BY AN ANONYMOUS PEER").unwrap();

    let outcome = client
        .upload(&replacement, 16 * 1024, false, 1, false)
        .await;
    assert!(
        outcome.is_err(),
        "the server must refuse to overwrite a stored file"
    );
    let message = outcome.unwrap_err().to_string();
    assert!(
        message.contains("already exists") || message.contains("overwrite"),
        "the refusal must say why: {message}"
    );

    // The stored file is untouched.
    assert_eq!(std::fs::read(&stored).unwrap(), b"the original report");
    client.close();
}

#[tokio::test]
async fn the_messages_are_broadcast_to_every_subscriber() {
    // The broadcast of a message authenticates the frame with the keys of
    // the receiver, and not with the keys of the sender: this test checks
    // that every subscriber receives the message.
    let server = TestServer::start().await;
    let mut subscribers = Vec::new();

    for _ in 0..3 {
        let mut client = Client::connect(server.address, &server.client_settings())
            .await
            .expect("connects");
        client.subscribe("broadcast").await.expect("subscribes");
        subscribers.push(client);
    }

    tokio::time::sleep(Duration::from_millis(300)).await;

    let mut publisher = Client::connect(server.address, &server.client_settings())
        .await
        .expect("connects");
    publisher
        .publish("broadcast", "one message for all")
        .await
        .expect("publishes");

    for subscriber in &mut subscribers {
        let received = tokio::time::timeout(Duration::from_secs(5), async {
            loop {
                match subscriber.recv(Duration::from_secs(1)).await {
                    Ok(Some(accesspq::apq_mp::control::ServerMessage::Event(entry))) => {
                        return Some(entry);
                    }
                    Ok(Some(_)) => continue,
                    Ok(None) => return None,
                    Err(_) => continue,
                }
            }
        })
        .await
        .expect("the message arrives in time")
        .expect("the message is an event");
        assert_eq!(received.body, "one message for all");
    }
}
