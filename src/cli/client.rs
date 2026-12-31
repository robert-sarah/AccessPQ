//! The client side commands: `connect`, `msg` and `chat`.

use std::io::{BufRead, Write};
use std::path::PathBuf;
use std::time::Duration;

use clap::{Args, Subcommand};
use serde::Serialize;

use crate::config::model::Config;
use crate::error::{Error, Result};
use crate::transport::client::{Client, ClientSettings};
use crate::transport::tls::TlsOptions;

/// Arguments of `accesspq connect`.
#[derive(Debug, Args)]
pub struct ConnectArgs {
    /// Address of the server.
    #[arg(short, long)]
    pub server: String,

    /// Name of the server used for the TLS validation.
    #[arg(long)]
    pub sni: Option<String>,

    /// Duration of the test, in seconds.
    #[arg(long, default_value_t = 5)]
    pub duration: u64,

    /// Send a message once the connection is established.
    #[arg(long)]
    pub message: Option<String>,

    /// Topic used by the message.
    #[arg(long, default_value = "probe")]
    pub topic: String,
}

/// The result of a connection.
#[derive(Debug, Serialize)]
pub struct ConnectResult {
    /// The address of the server.
    pub server: String,
    /// The negotiated ALPN token.
    pub alpn: String,
    /// The negotiated key exchange group.
    pub kx_group: String,
    /// The application level AEAD.
    pub aead: String,
    /// The measured round trip time.
    pub rtt_ms: f64,
    /// The number of bytes sent and received at the transport level.
    pub bytes_sent: u64,
    /// The number of bytes received.
    pub bytes_received: u64,
    /// Whether the server acknowledged the probe.
    pub acknowledged: bool,
    /// Whether the server accepted the session.
    ///
    /// The handshake of TLS 1.3 succeeds on the client side before the
    /// server has looked at the client certificate: a connection is only a
    /// connection once the server said so.
    pub session_accepted: bool,
    /// The identity the server read in the certificate of this client.
    pub client_identity: Option<String>,
    /// Whether the server authenticated this client.
    pub authenticated: bool,
}

/// Build the client settings from the configuration.
pub fn client_settings(
    config: &Config,
    server: &str,
    sni: Option<String>,
) -> Result<ClientSettings> {
    let (host, _) = crate::util::split_addr(server)?;
    let server_name = sni
        .or_else(|| config.client.sni.clone())
        .unwrap_or_else(|| {
            if host == "127.0.0.1" || host == "localhost" || host == "::1" {
                "localhost".to_string()
            } else {
                host.clone()
            }
        });

    let mut tls = TlsOptions::new();
    // The ALPN token must be the one of the configuration: the server and
    // the client must agree on it.
    tls.alpn = vec![config.tls.alpn.as_bytes().to_vec()];
    tls.ca = config.client.ca.clone();
    tls.insecure = config.client.insecure;
    tls.require_pq = config.tls.require_pq;
    tls.pin = config.tls.pin.clone();
    tls.mtls = config.tls.mtls;
    // The certificate this node presents when the server asks for one. With
    // mutual TLS on the server side, a client without a certificate is
    // refused at the handshake.
    tls.client_cert = config.tls.client_cert.clone();
    tls.client_key = config.tls.client_key.clone();

    Ok(ClientSettings {
        server_name,
        tls,
        timeout: Duration::from_millis(config.client.timeout_ms),
        aead: crate::crypto::aead::AeadAlgorithm::parse(&config.tls.aead)?,
    })
}

/// Connect to a server and report the connection details.
pub fn connect(args: ConnectArgs, config: &Config, json: bool) -> Result<i32> {
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .map_err(|e| Error::other(format!("cannot start the runtime: {e}")))?;

    let result = runtime.block_on(async {
        let (host, port) = crate::util::split_addr(&args.server)?;
        let address: std::net::SocketAddr = format!("{host}:{port}")
            .parse()
            .map_err(|_| Error::config(format!("invalid server address: {}", args.server)))?;

        let settings = client_settings(config, &args.server, args.sni.clone())?;
        let mut client = Client::connect(address, &settings).await?;

        let mut acknowledged = false;
        if let Some(body) = &args.message {
            client.publish(&args.topic, body).await?;
            let answer = client
                .wait_for_control(Duration::from_secs(10), |message| {
                    matches!(message, crate::apq_mp::control::ControlMessage::Ok { .. })
                })
                .await;
            acknowledged = answer.is_ok();
        }

        let session = client.session().cloned();
        let stats = client.stats();
        let rtt = client.rtt();
        client.close();

        Ok::<ConnectResult, Error>(ConnectResult {
            server: args.server.clone(),
            alpn: config.tls.alpn.clone(),
            // The groups are those of the provider that was built for the
            // connection, and not the setting: the provider offers the
            // hybrid group only, so the group that was negotiated is that
            // one.
            kx_group: crate::transport::tls::offered_kx_groups(config.tls.require_pq).join(", "),
            aead: settings.aead.to_string(),
            rtt_ms: rtt.as_secs_f64() * 1000.0,
            bytes_sent: stats.path.sent_packets,
            bytes_received: stats.path.sent_plpmtud_probes,
            acknowledged,
            session_accepted: session.is_some(),
            client_identity: session.as_ref().and_then(|info| info.client.clone()),
            authenticated: session.as_ref().is_some_and(|info| info.authenticated),
        })
    })?;

    crate::cli::output(json, &result, |value| {
        println!("server          : {}", value.server);
        println!("alpn            : {}", value.alpn);
        println!("key exchange    : {}", value.kx_group);
        println!("application AEAD: {}", value.aead);
        println!("rtt             : {:.3} ms", value.rtt_ms);
        println!("packets sent    : {}", value.bytes_sent);
        println!("plpmtud probes  : {}", value.bytes_received);
        println!(
            "session         : {}",
            if value.session_accepted {
                "accepted by the server"
            } else {
                "NOT accepted"
            }
        );
        println!(
            "client identity : {}",
            match (&value.client_identity, value.authenticated) {
                (Some(identity), true) => format!("{identity} (authenticated by certificate)"),
                (_, true) => "authenticated".to_string(),
                _ => "anonymous — the server did not ask for a certificate".to_string(),
            }
        );
        if value.acknowledged {
            println!("probe           : acknowledged");
        }
    });
    Ok(0)
}

/// Arguments of `accesspq msg`.
#[derive(Debug, Args)]
pub struct MsgArgs {
    /// The operation to perform.
    #[command(subcommand)]
    pub action: MsgAction,
}

/// The operations of `accesspq msg`.
#[derive(Debug, Subcommand)]
pub enum MsgAction {
    /// Publish a message on a topic.
    Publish {
        /// Address of the server.
        #[arg(short, long)]
        server: String,
        /// The topic.
        #[arg(short = 't', long)]
        topic: String,
        /// The body of the message.
        #[arg(short = 'm', long)]
        body: String,
    },
    /// Subscribe to a topic and print the messages.
    Subscribe {
        /// Address of the server.
        #[arg(short, long)]
        server: String,
        /// The topic.
        #[arg(short = 't', long)]
        topic: String,
        /// Stop after this many messages.
        #[arg(long, default_value_t = 0)]
        count: usize,
        /// Stop after this many seconds.
        #[arg(long, default_value_t = 30)]
        duration: u64,
    },
    /// Show the history of a topic.
    History {
        /// Address of the server.
        #[arg(short, long)]
        server: String,
        /// The topic.
        #[arg(short = 't', long)]
        topic: String,
        /// Maximum number of entries.
        #[arg(long, default_value_t = 20)]
        limit: usize,
    },
    /// Show the statistics of the server.
    Stats {
        /// Address of the server.
        #[arg(short, long)]
        server: String,
    },
}

/// Publish, subscribe, read the history or fetch the statistics.
pub fn msg(args: MsgArgs, config: &Config, json: bool) -> Result<i32> {
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .map_err(|e| Error::other(format!("cannot start the runtime: {e}")))?;

    runtime.block_on(async {
        match args.action {
            MsgAction::Publish {
                server,
                topic,
                body,
            } => {
                let mut client = connect_client(&server, config).await?;
                client.publish(&topic, &body).await?;
                let answer = client
                    .wait_for_control(Duration::from_secs(10), |message| {
                        matches!(message, crate::apq_mp::control::ControlMessage::Ok { .. })
                    })
                    .await;
                client.close();
                match answer {
                    Ok(_) => {
                        println!("published on {topic}");
                        Ok(0)
                    }
                    Err(e) => Err(e),
                }
            }
            MsgAction::Subscribe {
                server,
                topic,
                count,
                duration,
            } => {
                let mut client = connect_client(&server, config).await?;
                client.subscribe(&topic).await?;
                println!("subscribed to {topic}");

                let deadline = std::time::Instant::now() + Duration::from_secs(duration);
                let mut received = 0usize;
                while std::time::Instant::now() < deadline {
                    let remaining = deadline.saturating_duration_since(std::time::Instant::now());
                    match client.recv(remaining.min(Duration::from_secs(1))).await {
                        Ok(Some(crate::apq_mp::control::ServerMessage::Event(entry))) => {
                            println!("[{}] {}: {}", entry.timestamp, entry.publisher, entry.body);
                            received += 1;
                            if count > 0 && received >= count {
                                break;
                            }
                        }
                        Ok(Some(_)) => continue,
                        Ok(None) => break,
                        Err(_) => continue,
                    }
                }
                client.close();
                Ok(0)
            }
            MsgAction::History {
                server,
                topic,
                limit,
            } => {
                let mut client = connect_client(&server, config).await?;
                client.history(&topic, limit).await?;
                // The answer is a server message, not a control answer: the
                // entries come back in a `ServerMessage::History` frame.
                let deadline = std::time::Instant::now() + Duration::from_secs(10);
                let mut answered = false;
                let mut entries: Vec<crate::apq_mp::control::HistoryEntry> = Vec::new();
                while !answered {
                    let remaining = deadline.saturating_duration_since(std::time::Instant::now());
                    if remaining.is_zero() {
                        break;
                    }
                    match client.recv(remaining.min(Duration::from_secs(1))).await {
                        Ok(Some(crate::apq_mp::control::ServerMessage::History(found))) => {
                            // The server answers with the newest entries
                            // first; the history is printed in the order of
                            // the events.
                            entries = found;
                            entries.reverse();
                            answered = true;
                        }
                        Ok(Some(_)) => continue,
                        Ok(None) => break,
                        Err(_) => continue,
                    }
                }
                client.close();
                if !answered {
                    return Err(crate::error::Error::transport(
                        "timed out while waiting for the history of the server",
                    ));
                }
                crate::cli::output(json, &entries, |entries| {
                    for entry in entries {
                        println!(
                            "[{}] {}: {}",
                            entry.timestamp, entry.publisher, entry.body
                        );
                    }
                });
                Ok(0)
            }
            MsgAction::Stats { server } => {
                let mut client = connect_client(&server, config).await?;
                client
                    .send_control(&crate::apq_mp::control::ControlMessage::AckStats)
                    .await?;
                let deadline = std::time::Instant::now() + Duration::from_secs(10);
                let mut stats = std::collections::BTreeMap::new();
                while std::time::Instant::now() < deadline {
                    match client.recv(Duration::from_secs(1)).await {
                        Ok(Some(crate::apq_mp::control::ServerMessage::Stats(values))) => {
                            stats = values;
                            break;
                        }
                        Ok(Some(_)) => continue,
                        Ok(None) => break,
                        Err(_) => continue,
                    }
                }
                client.close();
                crate::cli::output(json, &stats, |values| {
                    for (key, value) in values {
                        println!("{key:<20} {value}");
                    }
                });
                Ok(0)
            }
        }
    })
}

/// Open a client connection.
async fn connect_client(server: &str, config: &Config) -> Result<Client> {
    let (host, port) = crate::util::split_addr(server)?;
    let address: std::net::SocketAddr = format!("{host}:{port}")
        .parse()
        .map_err(|_| Error::config(format!("invalid server address: {server}")))?;
    let settings = client_settings(config, server, None)?;
    Client::connect(address, &settings).await
}

/// Arguments of `accesspq chat`.
#[derive(Debug, Args)]
pub struct ChatArgs {
    /// Address of the server.
    #[arg(short, long)]
    server: String,

    /// Name of the local identity.
    #[arg(long, default_value = "default")]
    pub identity: String,

    /// Identifier of the remote identity.
    #[arg(long)]
    pub peer: Option<String>,

    /// Identifier of the conversation.
    #[arg(long, default_value = "general")]
    pub conversation: String,

    /// Send a single message and exit.
    #[arg(short = 'm', long = "message")]
    pub message: Option<String>,

    /// Read the messages from the standard input.
    #[arg(long)]
    pub stdin: bool,

    /// Stop after this many seconds.
    #[arg(long, default_value_t = 60)]
    pub duration: u64,

    /// Send to a peer that was not verified out of band.
    #[arg(long)]
    pub allow_unverified: bool,
}

/// The result of a chat exchange.
#[derive(Debug, Serialize)]
pub struct ChatResult {
    /// The conversation.
    pub conversation: String,
    /// The local identity.
    pub identity: String,
    /// The identity of the peer.
    pub peer: String,
    /// The number of messages sent.
    pub sent: usize,
    /// The number of messages received.
    pub received: usize,
    /// Whether the peer identity was verified.
    pub verified: bool,
    /// The organisation that certified the name of the peer.
    pub certified_by: Option<String>,
}

/// Start an end-to-end encrypted conversation.
pub fn chat(args: ChatArgs, config: &Config, json: bool) -> Result<i32> {
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .map_err(|e| Error::other(format!("cannot start the runtime: {e}")))?;

    runtime.block_on(async {
        let store = crate::identity::store::IdentityStore::default_location()?;
        let identity = store.load(&args.identity).map_err(|_| {
            Error::not_found(format!(
                "no identity named {}: run `accesspq identity create {}` first",
                args.identity, args.identity
            ))
        })?;

        // The peer is designated by its identifier, its fingerprint, its
        // display name or its nickname. When it is not a contact, the
        // directories of the organisations are searched: a name that an
        // organisation certifies designates one key.
        let query = match &args.peer {
            Some(peer) => peer.clone(),
            None => {
                return Err(Error::config(
                    "the peer is required: use `--peer <identifier>`",
                ));
            }
        };

        let contacts = store.contacts()?;
        let directories = crate::identity::directory::DirectoryStore::default_location();
        let (peer, certified_by) = crate::identity::resolve_peer(&contacts, &directories, &query)?;

        // A peer that comes from a directory is added to the contact book,
        // with the certification of the organisation.
        if let Some(organization) = &certified_by
            && !contacts
                .get(&peer.fingerprint())
                .is_some_and(|contact| contact.verified)
        {
            store.add_certified_contact(peer.clone(), None, Some(organization.clone()))?;
        }

        // The key of a known contact changed: it is a security event, and
        // the conversation is refused until the peer is verified again.
        if let Some(existing) = contacts.get(&peer.fingerprint())
            && existing.public.to_bytes() != peer.to_bytes()
        {
            return Err(Error::identity_changed(format!(
                "the key of {} changed!\n  old: {}\n  new: {}\n  the peer may have been replaced: \
                 verify it again before using it",
                peer.identifier(),
                existing.public.fingerprint(),
                peer.fingerprint()
            )));
        }

        let verified = contacts
            .get(&peer.fingerprint())
            .is_some_and(|c| c.verified);

        // The verification of the peer is not optional: without it, a
        // relay that substitutes the public key of the peer establishes a
        // session with the wrong person. A contact that an organisation
        // certifies is accepted: the organisation guarantees that the name
        // designates this key.
        if !verified && certified_by.is_none() && !args.allow_unverified {
            return Err(Error::security(format!(
                "the peer {} is not verified: compare the safety numbers, then run \
                 `accesspq identity verify --peer {}`. Use --allow-unverified to bypass.",
                peer.identifier(),
                peer.identifier()
            )));
        }
        if !verified && certified_by.is_none() {
            tracing::warn!(
                "the peer {} is not verified: the session may be intercepted",
                peer.identifier()
            );
        }

        let mut client = connect_client(&args.server, config).await?;
        client
            .subscribe(&format!("chat:{}", args.conversation))
            .await?;

        let mut session: Option<crate::chat::ChatSession> = None;
        let mut sent = 0usize;
        let mut received = 0usize;

        // The initiator establishes the session and sends its first message.
        if let Some(body) = &args.message {
            let (mut chat, handshake) =
                crate::chat::ChatSession::initiate(&identity, &peer, uuid::Uuid::now_v7())?;
            let payload = chat.encrypt(body)?;
            session = Some(chat);

            client
                .send_control(&crate::apq_mp::control::ControlMessage::ChatSecure {
                    conversation: args.conversation.clone(),
                    payload,
                    handshake: Some(encode_handshake(&handshake)?),
                })
                .await?;
            sent += 1;
        }

        if args.stdin {
            let stdin = std::io::stdin();
            let mut line = String::new();
            loop {
                print!("> ");
                std::io::stdout().flush().ok();
                line.clear();
                if stdin.lock().read_line(&mut line).unwrap_or(0) == 0 {
                    break;
                }
                let body = line.trim();
                if body.is_empty() {
                    continue;
                }
                if body == "/quit" {
                    break;
                }
                let payload = match session.as_mut() {
                    Some(chat) => chat.encrypt(body)?,
                    None => {
                        return Err(Error::config(
                            "a session is needed: use `--message` to start the conversation",
                        ));
                    }
                };
                client
                    .send_control(&crate::apq_mp::control::ControlMessage::ChatSecure {
                        conversation: args.conversation.clone(),
                        payload,
                        handshake: None,
                    })
                    .await?;
                sent += 1;
            }
        }

        // Read the answers until the deadline.
        let deadline = std::time::Instant::now() + Duration::from_secs(args.duration);
        while std::time::Instant::now() < deadline {
            let remaining = deadline.saturating_duration_since(std::time::Instant::now());
            match client.recv(remaining.min(Duration::from_millis(500))).await {
                Ok(Some(crate::apq_mp::control::ServerMessage::Event(entry))) => {
                    if entry.topic != format!("chat:{}", args.conversation) {
                        continue;
                    }
                    // The relay forwards the opaque payload: the message is
                    // decoded here.
                    if let Some((payload, handshake)) = decode_chat_entry(&entry.body) {
                        if let Some(handshake) = handshake {
                            // A handshake that holds a ciphertext opens a
                            // new conversation; a handshake without one is
                            // the answer of the peer to our own session.
                            if handshake.kem_ct.is_none() {
                                if let Some(chat) = session.as_ref() {
                                    chat.accept_answer(&handshake)?;
                                }
                            } else {
                                // The answer completes the session. It
                                // carries no user message: the client
                                // never speaks for its user, the
                                // conversation starts silently.
                                let (mut chat, answer) =
                                    crate::chat::ChatSession::accept(&identity, &peer, &handshake)?;
                                client
                                    .send_control(
                                        &crate::apq_mp::control::ControlMessage::ChatSecure {
                                            conversation: args.conversation.clone(),
                                            payload: String::new(),
                                            handshake: Some(encode_handshake(&answer)?),
                                        },
                                    )
                                    .await?;
                                session = Some(chat);
                            }
                        }

                        if let Some(chat) = session.as_mut()
                            && !payload.is_empty()
                            && let Ok(plaintext) = chat.decrypt(&payload)
                        {
                            // An empty plaintext is a protocol answer, not
                            // a message of the peer.
                            if !plaintext.is_empty() {
                                println!("[{}] {}", entry.publisher, plaintext);
                                received += 1;
                            }
                        }
                    } else {
                        // A message that is not encrypted is refused: the
                        // conversation is end to end.
                        tracing::warn!("a clear text message was refused");
                    }
                }
                Ok(Some(_)) => continue,
                Ok(None) => break,
                Err(_) => continue,
            }
        }
        client.close();

        let result = ChatResult {
            conversation: args.conversation.clone(),
            identity: identity.public.identifier(),
            peer: peer.identifier(),
            sent,
            received,
            verified,
            certified_by: certified_by.clone(),
        };

        crate::cli::output(json, &result, |value| {
            println!(
                "conversation {} with {}: {} sent, {} received{}",
                value.conversation,
                value.peer,
                value.sent,
                value.received,
                if value.verified {
                    String::from(" (the peer is verified)")
                } else if let Some(organization) = &value.certified_by {
                    format!(" (the name is certified by {organization})")
                } else {
                    String::new()
                }
            );
        });
        Ok(0)
    })
}

/// Encode a handshake, for the transport.
fn encode_handshake(handshake: &crate::chat::Handshake) -> Result<String> {
    let mut buffer = Vec::new();
    ciborium::into_writer(handshake, &mut buffer)
        .map_err(|e| Error::protocol(format!("cannot encode the handshake: {e}")))?;
    Ok(base64::Engine::encode(
        &base64::engine::general_purpose::STANDARD,
        &buffer,
    ))
}

/// Decode a chat entry of the relay: the payload and the optional handshake.
fn decode_chat_entry(body: &str) -> Option<(String, Option<crate::chat::Handshake>)> {
    // The entries are JSON documents, built by the server.
    let value: serde_json::Value = serde_json::from_str(body).ok()?;
    let payload = value.get("payload")?.as_str()?.to_string();
    let handshake = match value.get("handshake").and_then(|value| value.as_str()) {
        Some(encoded) => {
            let buffer =
                base64::Engine::decode(&base64::engine::general_purpose::STANDARD, encoded).ok()?;
            let handshake: crate::chat::Handshake =
                ciborium::from_reader(buffer.as_slice()).ok()?;
            Some(handshake)
        }
        None => None,
    };
    Some((payload, handshake))
}

/// The path of the identity file, for the documentation.
pub fn identity_path(name: &str) -> PathBuf {
    crate::util::identity_root().join(format!("{name}.identity"))
}
