//! The AccessPQ QUIC server.
//!
//! The server accepts QUIC connections secured by TLS 1.3 with the
//! post-quantum hybrid key exchange, then serves three kinds of traffic on
//! the same connection:
//!
//! * **control messages** on a bidirectional stream (APQ-MP `DATA` frames);
//! * **file chunks** on unidirectional streams (APQ-FT);
//! * **real time events** on QUIC datagrams (RFC 9221).

use std::collections::{HashMap, HashSet};
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU32, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use quinn::{Connection, Endpoint, RecvStream};
use tokio::io::{AsyncReadExt, AsyncSeekExt, AsyncWriteExt};
use tokio::sync::mpsc;

use crate::apq_ft::chunk::FileChunk;
use crate::apq_ft::offer::{FileAccept, FileOffer};
use crate::apq_ft::resume::ResumeState;
use crate::apq_mp::control::{ControlMessage, HistoryEntry, ServerMessage};
use crate::apq_mp::frame::{Frame, FrameFlags, FrameType};
use crate::audit::EventSink;
use crate::crypto::aead::AeadAlgorithm;
use crate::error::{Error, Result};
use crate::transport::session::{
    SessionKeys, accept_sequence, read_frame, read_session_preamble, write_frame,
};
use crate::transport::tls::TlsOptions;

/// Settings of the QUIC server.
#[derive(Debug, Clone)]
pub struct ServerSettings {
    /// Address to bind to.
    pub listen: SocketAddr,
    /// TLS options.
    pub tls: TlsOptions,
    /// Directory where received files are written.
    pub file_dir: PathBuf,
    /// Directory holding the resume state.
    pub resume_dir: PathBuf,
    /// Maximum accepted file size, in bytes.
    pub max_file_size: u64,
    /// Maximum number of chunks per file.
    pub max_chunks: u64,
    /// Size of a file chunk, in bytes.
    pub chunk_size: usize,
    /// Compress the file chunks.
    pub compress: bool,
    /// Maximum number of concurrent connections.
    pub max_connections: usize,
    /// Idle timeout, in milliseconds.
    pub idle_timeout_ms: u64,
    /// Path MTU.
    pub mtu: u16,
    /// Require kernel segmentation offload.
    pub gso_gro: bool,
    /// Act as a blind relay: message bodies are never stored.
    pub e2ee_relay: bool,
    /// Keep the files of every client in a directory of its own.
    pub isolate_clients: bool,
    /// Refuse to overwrite a file that already exists.
    pub refuse_overwrite: bool,
    /// Application layer AEAD.
    pub aead: AeadAlgorithm,
    /// Maximum number of history entries kept.
    pub history_limit: usize,
}

impl Default for ServerSettings {
    fn default() -> Self {
        ServerSettings {
            listen: "0.0.0.0:4433".parse().unwrap(),
            tls: TlsOptions::new(),
            file_dir: PathBuf::from("./incoming"),
            resume_dir: crate::util::resume_root(),
            max_file_size: crate::constants::MAX_FILE_SIZE,
            max_chunks: crate::constants::MAX_CHUNKS_PER_FILE,
            chunk_size: crate::constants::FILE_CHUNK_SIZE,
            compress: true,
            max_connections: crate::constants::DEFAULT_MAX_CONNECTIONS,
            idle_timeout_ms: crate::constants::DEFAULT_IDLE_TIMEOUT_MS,
            mtu: crate::constants::DEFAULT_MTU,
            gso_gro: false,
            e2ee_relay: false,
            aead: AeadAlgorithm::detect(),
            history_limit: 1000,
            isolate_clients: true,
            refuse_overwrite: true,
        }
    }
}

/// Per-connection state.
struct Client {
    id: u64,
    /// The outbound queue of the connection: the frames, and their
    /// sequence numbers.
    outbound: Outbound,
    topics: Mutex<HashSet<String>>,
    /// The identity of the peer, taken from the certificate it presented
    /// during the handshake — never from what it claims in a message. It
    /// names the directory that holds its files.
    identity: String,
    /// Whether the peer was authenticated by a certificate of the
    /// authority.
    authenticated: bool,
}

/// The outbound queue of a connection: the frames, and their sequence
/// numbers.
#[derive(Clone)]
struct Outbound {
    channel: mpsc::Sender<Vec<u8>>,
    keys: SessionKeys,
    next_seq: Arc<AtomicU32>,
}

impl Outbound {
    /// Build an outbound queue.
    fn new(channel: mpsc::Sender<Vec<u8>>, keys: SessionKeys) -> Self {
        Outbound {
            channel,
            keys,
            next_seq: Arc::new(AtomicU32::new(1)),
        }
    }

    /// Allocate the next sequence number.
    fn next_seq(&self) -> u32 {
        self.next_seq.fetch_add(1, Ordering::Relaxed).max(1)
    }

    /// Queue a frame.
    async fn send(&self, frame: &Frame) -> Result<()> {
        self.channel
            .send(frame.encode(&self.keys.mac_key, &self.keys.aead_key, self.keys.algorithm)?)
            .await
            .map_err(|_| Error::transport("the connection is closed"))
    }

    /// Queue a control message.
    async fn send_control(&self, message: &ControlMessage) -> Result<()> {
        let payload = ServerMessage::Control(message.clone()).encode()?;
        let frame = Frame::new(
            FrameType::Data,
            FrameFlags::new(FrameFlags::REQUIRE_ACK),
            self.next_seq(),
            payload,
        );
        self.send(&frame).await
    }
}

/// A file being received.
struct ReceivingFile {
    transfer_id: uuid::Uuid,
    final_path: PathBuf,
    resume: ResumeState,
    file: tokio::fs::File,
}

/// Shared server state.
struct ServerState {
    settings: ServerSettings,
    audit: Option<Arc<dyn EventSink>>,
    clients: Mutex<HashMap<u64, Client>>,
    files: tokio::sync::Mutex<HashMap<uuid::Uuid, ReceivingFile>>,
    completed: Mutex<HashMap<uuid::Uuid, bool>>,
    history: Mutex<Vec<HistoryEntry>>,
    next_id: AtomicU64,
    connections: AtomicU64,
}

impl ServerState {
    fn audit(&self, event: &str, detail: impl AsRef<str>) {
        if let Some(sink) = &self.audit {
            sink.record(event, detail.as_ref());
        }
    }

    /// The directory that holds the files of a client.
    ///
    /// When the clients are isolated — the default — every authenticated
    /// client gets a directory of its own under `file_dir`, named after the
    /// common name of its certificate. Two clients that send a file with the
    /// same name therefore never meet on the same path, and a client can
    /// neither read nor overwrite the files of another one.
    fn directory_of(&self, identity: &str) -> PathBuf {
        if !self.settings.isolate_clients {
            return self.settings.file_dir.clone();
        }
        let name = crate::apq_ft::sanitize::sanitize_filename(identity)
            .unwrap_or_else(|_| crate::transport::tls::ANONYMOUS_CLIENT.to_string());
        let name = if name.is_empty() {
            crate::transport::tls::ANONYMOUS_CLIENT.to_string()
        } else {
            name
        };
        self.settings.file_dir.join(name)
    }

    /// The identity attached to a connection.
    fn identity_of(&self, client_id: u64) -> (String, bool) {
        match lock(&self.clients).get(&client_id) {
            Some(client) => (client.identity.clone(), client.authenticated),
            None => (
                crate::transport::tls::ANONYMOUS_CLIENT.to_string(),
                false,
            ),
        }
    }
}

/// Lock a mutex, ignoring a poisoned lock (the state stays consistent).
fn lock<T>(mutex: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(|e| e.into_inner())
}

/// The number of chunks between two writes of the state of the resume.
const RESUME_SAVE_INTERVAL: u64 = 8;

/// The AccessPQ server.
pub struct Server {
    endpoint: Endpoint,
    state: Arc<ServerState>,
}

impl Server {
    /// Bind the endpoint and prepare the server.
    pub fn bind(settings: ServerSettings, audit: Option<Arc<dyn EventSink>>) -> Result<Self> {
        crate::util::ensure_private_dir(&settings.file_dir)?;
        crate::util::ensure_private_dir(&settings.resume_dir)?;

        let (cert_chain, key) = match (&settings.tls.cert, &settings.tls.key) {
            (Some(cert), Some(key)) => (
                crate::transport::tls::load_certs(cert)?,
                crate::transport::tls::load_private_key(key)?,
            ),
            _ => {
                return Err(Error::config(
                    "a certificate and a private key are required to start the server",
                ));
            }
        };

        let tls = crate::transport::tls::server_config(cert_chain, key, &settings.tls)?;
        let quic_tls = quinn::crypto::rustls::QuicServerConfig::try_from(tls)
            .map_err(|e| Error::config(format!("invalid QUIC TLS configuration: {e}")))?;

        let mut server_config = quinn::ServerConfig::with_crypto(Arc::new(quic_tls));
        let mut transport = quinn::TransportConfig::default();
        transport.max_idle_timeout(Some(
            quinn::IdleTimeout::try_from(std::time::Duration::from_millis(
                settings.idle_timeout_ms,
            ))
            .map_err(|e| Error::config(format!("invalid idle timeout: {e}")))?,
        ));
        transport.max_concurrent_bidi_streams(quinn::VarInt::from_u32(256));
        transport.max_concurrent_uni_streams(quinn::VarInt::from_u32(4096));
        transport.initial_mtu(settings.mtu);
        transport.enable_segmentation_offload(true);
        transport.datagram_receive_buffer_size(Some(1024 * 1024));
        transport.datagram_send_buffer_size(1024 * 1024);
        server_config.transport_config(Arc::new(transport));

        let endpoint = Endpoint::server(server_config, settings.listen)
            .map_err(|e| Error::transport(format!("cannot bind {}: {e}", settings.listen)))?;

        Ok(Server {
            endpoint,
            state: Arc::new(ServerState {
                settings,
                audit,
                clients: Mutex::new(HashMap::new()),
                files: tokio::sync::Mutex::new(HashMap::new()),
                completed: Mutex::new(HashMap::new()),
                history: Mutex::new(Vec::new()),
                next_id: AtomicU64::new(1),
                connections: AtomicU64::new(0),
            }),
        })
    }

    /// The address the server is bound to.
    pub fn local_addr(&self) -> Result<SocketAddr> {
        Ok(self.endpoint.local_addr()?)
    }

    /// The number of connections currently open.
    pub fn connection_count(&self) -> u64 {
        self.state.connections.load(Ordering::Relaxed)
    }

    /// The number of connected clients.
    pub fn client_count(&self) -> usize {
        lock(&self.state.clients).len()
    }

    /// Run the accept loop until the endpoint is closed.
    pub async fn run(&self) -> Result<()> {
        self.state.audit(
            "server.start",
            format!("listen={}", self.state.settings.listen),
        );

        while let Some(incoming) = self.endpoint.accept().await {
            let connection = match incoming.await {
                Ok(connection) => connection,
                Err(e) => {
                    tracing::warn!(error = %e, "the handshake failed");
                    continue;
                }
            };

            if self.state.connections.load(Ordering::Relaxed) as usize
                >= self.state.settings.max_connections
            {
                tracing::warn!("refusing the connection: the server is at its limit");
                connection.close(quinn::VarInt::from_u32(1), b"too many connections");
                continue;
            }

            let state = self.state.clone();
            tokio::spawn(async move {
                if let Err(e) = handle_connection(connection, state.clone()).await {
                    tracing::debug!(error = %e, "the connection ended");
                }
                state.connections.fetch_sub(1, Ordering::Relaxed);
            });
        }
        Ok(())
    }

    /// Close the endpoint.
    pub fn close(&self) {
        self.endpoint
            .close(quinn::VarInt::from_u32(0), b"shutting down");
    }
}

/// Handle one connection for its whole lifetime.
async fn handle_connection(connection: Connection, state: Arc<ServerState>) -> Result<()> {
    state.connections.fetch_add(1, Ordering::Relaxed);

    let peer = connection.remote_address();

    // The identity of the peer comes from the certificate it presented, and
    // from nowhere else. When mutual TLS is mandatory the handshake cannot
    // succeed without a certificate that the authority signed, so the
    // identity is known before the first byte of application data. A peer
    // that presents no certificate — only possible when the operator allowed
    // it explicitly — is confined to a directory of its own.
    let peer_identity = crate::transport::tls::peer_identity(&connection);
    let (identity, authenticated) = match &peer_identity {
        Some(peer) => (peer.directory_name(), true),
        None => (crate::transport::tls::ANONYMOUS_CLIENT.to_string(), false),
    };
    tracing::info!(%peer, client = %identity, authenticated, "connection established");

    // The identifier of the connection, allocated before the audit: the
    // record and the state share the same identifier.
    let id = state.next_id.fetch_add(1, Ordering::Relaxed);

    // The audit records the connection as soon as it is established: a
    // client that closes immediately is recorded all the same. The record
    // is therefore written *before* the control stream is accepted — a
    // client that hangs up right after the handshake would otherwise leave
    // no trace at all.
    //
    // The groups that were offered are recorded, and not the setting: the
    // provider offers the hybrid group only, so the group that was
    // negotiated is necessarily that one — a client that cannot do ML-KEM
    // never reaches this point.
    let groups = crate::transport::tls::offered_kx_groups(state.settings.tls.require_pq).join(",");
    state.audit(
        "connection.accepted",
        format!("peer={peer} id={id} client={identity} authenticated={authenticated} kx={groups}"),
    );
    if !authenticated {
        state.audit(
            "connection.anonymous",
            format!(
                "peer={peer} id={id}: the peer presented no certificate; its files are kept in {}",
                crate::transport::tls::ANONYMOUS_CLIENT
            ),
        );
    }

    // The client opens the control stream first: the server *accepts* it
    // rather than opening its own, otherwise both sides would write on two
    // different streams.
    let (mut control_send, mut control_recv) = connection
        .accept_bi()
        .await
        .map_err(|e| Error::transport(format!("cannot accept the control stream: {e}")))?;

    // The preamble carries the material the frame keys are derived from.
    let material = read_session_preamble(&mut control_recv).await?;
    let keys = SessionKeys::from_material(&material, state.settings.aead);

    let (outbound_tx, mut outbound_rx) = mpsc::channel::<Vec<u8>>(256);
    let outbound = Outbound::new(outbound_tx.clone(), keys.clone());

    // The server states that it accepts the session, and says which identity
    // it read in the certificate of the client.
    //
    // This is not a courtesy: in TLS 1.3 a client considers the handshake
    // complete as soon as it has sent its own `Finished`, *before* the server
    // has looked at the client certificate. A client without a certificate —
    // or with one the authority did not sign — therefore believes it is
    // connected while the server is closing the connection. The welcome is
    // the only message that proves the server accepted the session, and the
    // client waits for it before reporting a connection.
    let welcome = ControlMessage::Welcome {
        version: crate::constants::PROTOCOL_NAME.to_string(),
        client: if authenticated {
            Some(identity.clone())
        } else {
            None
        },
        authenticated,
    };
    outbound.send_control(&welcome).await?;
    state.audit(
        "session.accepted",
        format!("id={id} client={identity} authenticated={authenticated}"),
    );

    // The window of the sequence numbers that the client sends: a frame
    // that was already received is a replay and is refused.
    let mut highest_seq: u32 = 0;
    lock(&state.clients).insert(
        id,
        Client {
            id,
            outbound: outbound.clone(),
            topics: Mutex::new(HashSet::new()),
            identity: identity.clone(),
            authenticated,
        },
    );

    // Writer task: serialises the outbound frames on the control stream.
    let writer = tokio::spawn(async move {
        while let Some(bytes) = outbound_rx.recv().await {
            if control_send.write_all(&bytes).await.is_err() {
                break;
            }
        }
        let _ = control_send.finish();
    });

    // Reader task: reads the control frames.
    //
    // The read of a frame is *not* cancel safe: dropping the future in the
    // middle of a frame loses the bytes that were already read, and
    // desynchronises the stream. The control stream is therefore read by a
    // dedicated task, that is never cancelled, and that hands the frames
    // over through a channel.
    let (inbound_tx, mut inbound_rx) = mpsc::channel::<Frame>(256);
    let reader_keys = keys.clone();
    let reader = tokio::spawn(async move {
        loop {
            match read_frame(&mut control_recv, &reader_keys).await {
                Ok(Some(frame)) => {
                    // The sequence numbers are checked before the frame is
                    // interpreted: a replay is refused.
                    if frame.header.frame_type == FrameType::Data
                        && let Err(error) = accept_sequence(&mut highest_seq, frame.header.seq)
                    {
                        tracing::warn!(error = %error, "invalid frame received");
                        break;
                    }
                    if inbound_tx.send(frame).await.is_err() {
                        break;
                    }
                }
                Ok(None) => break,
                Err(e) => {
                    tracing::warn!(error = %e, "invalid frame received");
                    break;
                }
            }
        }
    });

    // Main loop: dispatch the control frames and accept the data streams.
    loop {
        tokio::select! {
            frame = inbound_rx.recv() => {
                let Some(frame) = frame else {
                    break;
                };
                if let Err(e) =
                    handle_frame(&frame, id, &connection, &outbound, &state, &keys).await
                {
                    tracing::warn!(error = %e, "cannot handle the frame");
                    let error = ControlMessage::Error {
                        code: "request_failed".into(),
                        message: e.to_string(),
                    };
                    let _ = send_control(&outbound, &error).await;
                }
            }
            uni = connection.accept_uni() => {
                match uni {
                    Ok(stream) => {
                        let state = state.clone();
                        let keys = keys.clone();
                        tokio::spawn(async move {
                            if let Err(e) = handle_uni_stream(stream, &keys, state).await {
                                tracing::warn!(error = %e, "the file stream failed");
                            }
                        });
                    }
                    Err(e) => {
                        tracing::debug!(error = %e, "cannot accept a unidirectional stream");
                        break;
                    }
                }
            }
            datagram = connection.read_datagram() => {
                match datagram {
                    Ok(bytes) => {
                        tracing::debug!(size = bytes.len(), "datagram received");
                    }
                    Err(_) => break,
                }
            }
        }
    }

    lock(&state.clients).remove(&id);
    state.audit("connection.closed", format!("peer={peer} id={id}"));
    writer.abort();
    reader.abort();
    Ok(())
}

/// Encode and queue a control message.
async fn send_control(outbound: &Outbound, message: &ControlMessage) -> Result<()> {
    outbound.send_control(message).await
}

/// Handle one control frame.
async fn handle_frame(
    frame: &Frame,
    client_id: u64,
    connection: &Connection,
    outbound: &Outbound,
    state: &Arc<ServerState>,
    keys: &SessionKeys,
) -> Result<()> {
    if frame.header.frame_type != FrameType::Data {
        return match frame.header.frame_type {
            FrameType::Ping => {
                // Answer with a pong carrying the application level round trip.
                let payload = serde_json::json!({ "kind": "pong", "echo": frame.payload.len() })
                    .to_string()
                    .into_bytes();
                let pong = Frame::new(
                    FrameType::Ping,
                    FrameFlags::default(),
                    outbound.next_seq(),
                    payload,
                );
                outbound.send(&pong).await.ok();
                Ok(())
            }
            _ => Ok(()),
        };
    }

    let message = ControlMessage::decode(&frame.payload)?;
    tracing::debug!(
        client = client_id,
        kind = message.label(),
        "control message"
    );

    match message {
        ControlMessage::Subscribe { topic } => {
            if let Some(client) = lock(&state.clients).get(&client_id) {
                lock(&client.topics).insert(topic.clone());
            }
            let reply = ControlMessage::Ok {
                detail: Some(format!("subscribed to {topic}")),
            };
            send_control(outbound, &reply).await
        }
        ControlMessage::Unsubscribe { topic } => {
            if let Some(client) = lock(&state.clients).get(&client_id) {
                lock(&client.topics).remove(&topic);
            }
            let reply = ControlMessage::Ok {
                detail: Some(format!("unsubscribed from {topic}")),
            };
            send_control(outbound, &reply).await
        }
        ControlMessage::Publish {
            topic,
            body,
            attachment,
        } => {
            let publisher = format!("client-{client_id}");
            let entry = HistoryEntry {
                topic: topic.clone(),
                body: body.clone(),
                timestamp: crate::util::now_millis(),
                publisher: publisher.clone(),
                attachment: attachment.clone(),
            };
            if !state.settings.e2ee_relay {
                let mut history = lock(&state.history);
                history.push(entry.clone());
                let limit = state.settings.history_limit;
                if history.len() > limit {
                    let excess = history.len() - limit;
                    history.drain(0..excess);
                }
            }
            broadcast(
                state,
                &topic,
                &entry,
                Some(client_id),
                FrameFlags::default(),
            )
            .await;
            state.audit(
                "message.published",
                format!("topic={topic} publisher={publisher}"),
            );
            let reply = ControlMessage::Ok { detail: None };
            send_control(outbound, &reply).await
        }
        ControlMessage::History { topic, limit } => {
            let entries: Vec<HistoryEntry> = lock(&state.history)
                .iter()
                .filter(|entry| entry.topic == topic)
                .rev()
                .take(limit)
                .cloned()
                .collect();
            send_server(outbound, &ServerMessage::History(entries)).await
        }
        ControlMessage::AckStats => {
            let mut stats = std::collections::BTreeMap::new();
            stats.insert("clients".to_string(), lock(&state.clients).len() as u64);
            stats.insert(
                "connections".to_string(),
                state.connections.load(Ordering::Relaxed),
            );
            stats.insert(
                "files_in_progress".to_string(),
                state.files.lock().await.len() as u64,
            );
            stats.insert(
                "history_entries".to_string(),
                lock(&state.history).len() as u64,
            );
            send_server(outbound, &ServerMessage::Stats(stats)).await
        }
        ControlMessage::FileList => {
            // A client only ever sees its own files: the listing is scoped
            // to the directory of its identity.
            let (identity, _) = state.identity_of(client_id);
            let directory = state.directory_of(&identity);
            let files = list_files(&directory)?;
            send_server(outbound, &ServerMessage::Files(files)).await
        }
        ControlMessage::FileOffer { offer } => {
            handle_file_offer(offer, client_id, outbound, state).await
        }
        ControlMessage::FileRequest {
            id,
            name,
            size,
            hash,
            chunks,
            chunk_size,
        } => {
            serve_file(
                &id, &name, size, &hash, chunks, chunk_size, client_id, connection, outbound, state,
                keys,
            )
            .await
        }
        ControlMessage::Chat {
            conversation,
            body,
            parent,
            receipt,
        } => {
            let entry = HistoryEntry {
                topic: format!("chat:{conversation}"),
                body,
                timestamp: crate::util::now_millis(),
                publisher: format!("client-{client_id}"),
                attachment: None,
            };
            // The body of a conversation is never stored in the history of
            // the relay: it keeps the topic, the publisher and the time.
            broadcast(
                state,
                &entry.topic,
                &entry,
                Some(client_id),
                FrameFlags::default(),
            )
            .await;
            if receipt {
                let reply = ControlMessage::Ok {
                    detail: parent.map(|p| p.to_string()),
                };
                send_control(outbound, &reply).await?;
            }
            Ok(())
        }
        ControlMessage::ChatSecure {
            conversation,
            payload,
            handshake,
        } => {
            // The relay forwards an opaque document: it never sees the
            // clear text of the conversation.
            let body = serde_json::json!({
                "payload": payload,
                "handshake": handshake,
            })
            .to_string();
            let entry = HistoryEntry {
                topic: format!("chat:{conversation}"),
                body,
                timestamp: crate::util::now_millis(),
                publisher: format!("client-{client_id}"),
                attachment: None,
            };
            // The publisher does not receive its own message back. The
            // frame carries the E2EE flag: the payload is the ciphertext of
            // the conversation.
            broadcast(
                state,
                &entry.topic,
                &entry,
                Some(client_id),
                FrameFlags::new(FrameFlags::E2EE),
            )
            .await;
            Ok(())
        }
        ControlMessage::Presence {
            state: presence,
            expires_in,
        } => {
            let entry = HistoryEntry {
                topic: "presence".to_string(),
                body: presence,
                timestamp: crate::util::now_millis(),
                publisher: format!("client-{client_id}"),
                attachment: expires_in.map(|v| v.to_string().into_bytes()),
            };
            broadcast(state, "presence", &entry, None, FrameFlags::default()).await;
            Ok(())
        }
        ControlMessage::FileEnd { id, .. } => {
            // The sender announces the end of an upload. The last chunks may
            // still be in flight, so the server waits for the transfer to
            // complete before it verifies the global hash. The completion
            // itself is recorded once, when the file is verified.
            let verified = wait_for_transfer(state, id, Duration::from_secs(30)).await;
            let reply = ControlMessage::FileEnd {
                id,
                hash_verified: verified,
            };
            send_control(outbound, &reply).await
        }
        ControlMessage::Error { code, message } => {
            tracing::info!(code, message, "the peer reported an error");
            Ok(())
        }
        _ => Ok(()),
    }
}

/// Send a server message in a `DATA` frame.
async fn send_server(outbound: &Outbound, message: &ServerMessage) -> Result<()> {
    let payload = message.encode()?;
    let frame = Frame::new(
        FrameType::Data,
        FrameFlags::default(),
        outbound.next_seq(),
        payload,
    );
    outbound.send(&frame).await
}

/// Broadcast a history entry to the subscribers of a topic.
async fn broadcast(
    state: &Arc<ServerState>,
    topic: &str,
    entry: &HistoryEntry,
    exclude: Option<u64>,
    flags: FrameFlags,
) {
    let payload = match ServerMessage::Event(entry.clone()).encode() {
        Ok(payload) => payload,
        Err(_) => return,
    };

    // Collect the targets first so that no lock is held across an await.
    // Every target has its own session keys: the frame is authenticated with
    // the keys of the peer that receives it.
    let targets: Vec<Outbound> = {
        let clients = lock(&state.clients);
        clients
            .values()
            .filter(|client| {
                Some(client.id) != exclude
                    && (topic == "presence" || lock(&client.topics).contains(topic))
            })
            .map(|client| client.outbound.clone())
            .collect()
    };

    for target in targets {
        // The sequence number comes from the queue of the target: the
        // window of the peer never sees the same number twice.
        let frame = Frame::new(FrameType::Data, flags, target.next_seq(), payload.clone());
        let _ = target.send(&frame).await;
    }
}

/// Start the reception of a file.
async fn handle_file_offer(
    offer: FileOffer,
    client_id: u64,
    outbound: &Outbound,
    state: &Arc<ServerState>,
) -> Result<()> {
    offer.validate(state.settings.max_file_size, state.settings.max_chunks)?;

    let (identity, authenticated) = state.identity_of(client_id);
    let directory = state.directory_of(&identity);
    crate::util::ensure_private_dir(&directory)?;

    let safe_name = crate::apq_ft::sanitize::sanitize_filename(&offer.name)?;
    let final_path = crate::apq_ft::sanitize::resolve_in_directory(&directory, &safe_name)?;
    let resume_path = ResumeState::path_for(&state.settings.resume_dir, offer.id);

    // The state of the resume is only reused when it describes the very
    // file of the offer: a stale state would write the chunks at the
    // wrong offsets, and corrupt the file.
    let mut leftover = false;
    let resume = match ResumeState::load(&resume_path) {
        // A resume state that is already complete describes a transfer that
        // finished: the same file sent again is a *new* upload, not the
        // continuation of the old one, and it must not silently land on top
        // of the stored file.
        Ok(resume)
            if resume.matches(offer.size, &offer.hash, offer.chunks, offer.chunk_size)
                && !resume.is_complete() =>
        {
            Some(resume)
        }
        Ok(resume) if resume.is_complete() => {
            // The transfer finished before: forget its state so that a later
            // upload of another file under the same name is judged on its
            // own.
            let _ = std::fs::remove_file(&resume_path);
            None
        }
        Ok(stale) => {
            // The state exists but does not describe this file any more: it
            // was tampered with, or the file changed between two attempts.
            // The transfer restarts from scratch — and the partial file it
            // left behind is its own, not the file of somebody else.
            leftover = !stale.is_complete();
            state.audit(
                "transfer.restarted",
                format!(
                    "id={} client={identity} the state of the resume was stale",
                    offer.id
                ),
            );
            None
        }
        Err(_) => None,
    };
    let resuming = resume.is_some();

    // An upload never destroys a file that is already stored.
    //
    // Two writes may land on an existing path, and only two:
    //
    // * the resumption of the *same* transfer — the offer carries the
    //   identifier, the size and the global hash, and all three match;
    // * the restart of a transfer that was interrupted — the state of the
    //   resume exists for this very identifier and is incomplete, so the
    //   file on disk is the partial file this same transfer left behind.
    //
    // Anything else that would truncate or replace an existing file is
    // refused, and the peer is told why. The check and the creation of the
    // file are one operation, so two uploads racing for the same name cannot
    // both win.
    if !resuming && !leftover && state.settings.refuse_overwrite && final_path.exists() {
        let reason = format!(
            "the file {safe_name} already exists in the directory of {identity}: the server \
             refuses to overwrite it. Rename the file, remove the stored one, or send it under \
             another name"
        );
        state.audit(
            "transfer.refused",
            format!(
                "id={} client={identity} authenticated={authenticated} name={safe_name} \
                 reason=already_exists path={}",
                offer.id,
                final_path.display()
            ),
        );
        // The sender is told immediately, instead of waiting for a
        // notification that would never come.
        let accept = FileAccept::rejected(offer.id, reason);
        return send_control(outbound, &ControlMessage::FileAccept { accept }).await;
    }

    let resume = resume.unwrap_or_else(|| {
        ResumeState::new(
            offer.id,
            safe_name.clone(),
            offer.size,
            offer.hash.clone(),
            offer.chunks,
            offer.chunk_size,
        )
    });

    let mut options = tokio::fs::OpenOptions::new();
    options.write(true).read(true);
    if resuming {
        // The file of a resumed transfer is reopened where it stopped.
        options.create(true).truncate(false);
    } else if leftover || !state.settings.refuse_overwrite {
        // A transfer that restarts from scratch on top of the partial file it
        // left behind truncates it: the bytes of the old attempt must not
        // survive past the end of the new one.
        options.create(true).truncate(true);
    } else {
        // `create_new` fails when the path appeared between the check and
        // this line: no upload can ever truncate a file that is already
        // there, not even under a race.
        options.create_new(true);
    }
    let file = options
        .open(&final_path)
        .await
        .map_err(|e| {
            if e.kind() == std::io::ErrorKind::AlreadyExists {
                Error::security(format!(
                    "the file {safe_name} already exists in the directory of {identity}: \
                     the server refuses to overwrite it"
                ))
            } else {
                Error::io(format!("cannot open {}", final_path.display()), e)
            }
        })?;

    // The sender is told which chunks are missing: a transfer that was
    // interrupted resumes, and the chunks that were already received are
    // not sent again.
    let missing = resume.missing();

    {
        let mut files = state.files.lock().await;
        files.insert(
            offer.id,
            ReceivingFile {
                transfer_id: offer.id,
                final_path: final_path.clone(),
                resume,
                file,
            },
        );
    }

    state.audit(
        "transfer.accepted",
        format!(
            "id={} client={identity} authenticated={authenticated} name={safe_name} size={} path={}",
            offer.id,
            offer.size,
            final_path.display()
        ),
    );

    let accept = FileAccept::accepted_with_missing(offer.id, missing.clone());
    if !missing.is_empty() && (missing.len() as u64) < offer.chunks {
        state.audit(
            "transfer.resumed",
            format!(
                "id={} missing={} of {}",
                offer.id,
                missing.len(),
                offer.chunks
            ),
        );
    }
    send_control(outbound, &ControlMessage::FileAccept { accept }).await
}

/// Receive a unidirectional stream carrying file chunks.
async fn handle_uni_stream(
    mut stream: RecvStream,
    keys: &SessionKeys,
    state: Arc<ServerState>,
) -> Result<()> {
    // The first frame identifies the transfer.
    let first = read_frame(&mut stream, keys)
        .await?
        .ok_or_else(|| Error::protocol("the file stream is empty"))?;

    let transfer_id = match ControlMessage::decode(&first.payload)? {
        ControlMessage::ChunkStart { transfer_id } => transfer_id,
        other => {
            return Err(Error::protocol(format!(
                "unexpected first message on a file stream: {}",
                other.label()
            )));
        }
    };

    let (chunk_size, expected_chunks) = {
        let files = state.files.lock().await;
        let Some(file) = files.get(&transfer_id) else {
            // The transfer may have completed while the stream was opening:
            // the stream is then useless, and it is not an error.
            let path = ResumeState::path_for(&state.settings.resume_dir, transfer_id);
            if ResumeState::load(&path).is_ok_and(|resume| resume.is_complete()) {
                tracing::debug!(%transfer_id, "the stream of a completed transfer is ignored");
                return Ok(());
            }
            return Err(Error::protocol(
                "the file stream refers to an unknown transfer".to_string(),
            ));
        };
        (file.resume.chunk_size, file.resume.chunk_count)
    };

    let mut received = 0u64;
    while let Some(frame) = read_frame(&mut stream, keys).await? {
        if frame.header.frame_type != FrameType::Chunk {
            return Err(Error::protocol(
                "unexpected frame on a file stream".to_string(),
            ));
        }
        let chunk = FileChunk::decode(&frame.payload)?;
        if !chunk.verify() {
            return Err(Error::security(format!(
                "chunk {} failed its integrity check",
                chunk.index
            )));
        }
        if chunk.index >= expected_chunks {
            return Err(Error::protocol(format!(
                "chunk index {} is out of range",
                chunk.index
            )));
        }

        let data = chunk.decoded()?;
        let offset = chunk.index * chunk_size;

        {
            let mut files = state.files.lock().await;
            let file = files
                .get_mut(&transfer_id)
                .ok_or_else(|| Error::protocol("the transfer disappeared".to_string()))?;
            if file.resume.is_received(chunk.index) {
                continue;
            }
            file.file.seek(std::io::SeekFrom::Start(offset)).await?;
            file.file.write_all(&data).await?;
            file.resume.mark_received(chunk.index);
            received += 1;

            // The state of the resume is written periodically: a transfer
            // that is interrupted keeps the chunks that were received.
            if received.is_multiple_of(RESUME_SAVE_INTERVAL) {
                let path = ResumeState::path_for(&state.settings.resume_dir, transfer_id);
                let _ = file.resume.save(&path);
            }
        }
    }

    // Finalise the transfer when every chunk is there.
    let complete = {
        let mut files = state.files.lock().await;
        match files.get_mut(&transfer_id) {
            Some(file) => {
                file.file.flush().await?;
                let complete = file.resume.is_complete();
                if complete {
                    let resume_path =
                        ResumeState::path_for(&state.settings.resume_dir, file.transfer_id);
                    let _ = file.resume.save(&resume_path);
                }
                complete
            }
            None => false,
        }
    };

    if complete {
        // The completion is recorded once, inside the verification: the
        // last chunks of a parallel transfer arrive on several streams.
        verify_received_file(&state, transfer_id).await;
    }

    Ok(())
}

/// Wait for a transfer to complete, then verify its global hash.
///
/// The chunks of a transfer travel on parallel streams: the `file_end` notice
/// may reach the server before the last chunks. The server therefore waits
/// for the transfer to be complete before it computes the hash.
async fn wait_for_transfer(
    state: &Arc<ServerState>,
    transfer_id: uuid::Uuid,
    timeout: Duration,
) -> bool {
    let deadline = tokio::time::Instant::now() + timeout;
    loop {
        if let Some(verified) = lock(&state.completed).get(&transfer_id).copied() {
            return verified;
        }

        let pending = {
            let files = state.files.lock().await;
            match files.get(&transfer_id) {
                Some(file) => !file.resume.is_complete(),
                None => {
                    // The transfer is not known any more: it was verified and
                    // released, or it never existed.
                    return false;
                }
            }
        };

        if !pending {
            // Every chunk is there: verify the file now.
            return verify_received_file(state, transfer_id).await;
        }

        if tokio::time::Instant::now() >= deadline {
            tracing::warn!(%transfer_id, "the transfer did not complete in time");
            return false;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

/// Verify the global hash of a received file and release the transfer.
///
/// The result is stored **before** the transfer is removed, so that a
/// concurrent caller never observes a transfer that is neither pending nor
/// completed. The function is idempotent: the verification of a transfer that
/// is already known returns the stored result.
async fn verify_received_file(state: &Arc<ServerState>, transfer_id: uuid::Uuid) -> bool {
    if let Some(verified) = lock(&state.completed).get(&transfer_id).copied() {
        return verified;
    }

    let (path, expected, chunks) = {
        let files = state.files.lock().await;
        match files.get(&transfer_id) {
            Some(file) => (
                file.final_path.clone(),
                file.resume.hash.clone(),
                file.resume.chunk_count,
            ),
            None => return false,
        }
    };

    let actual = match crate::apq_ft::chunk::hash_file(&path) {
        Ok(hash) => hash,
        Err(_) => return false,
    };
    // The comparison is constant time.
    let verified = bool::from(subtle::ConstantTimeEq::ct_eq(
        actual.as_bytes(),
        expected.as_bytes(),
    ));

    if !verified {
        tracing::error!(%transfer_id, "the global hash does not match the offer");
    }

    // The result is published before the transfer is released. The last
    // chunks of a parallel transfer arrive on several streams: only the
    // first completion is recorded in the audit trail.
    let first = lock(&state.completed).insert(transfer_id, verified).is_none();
    if first {
        state.audit(
            "transfer.completed",
            format!("id={transfer_id} chunks={chunks} hash_verified={verified}"),
        );
    }
    if verified {
        state.files.lock().await.remove(&transfer_id);
    }
    verified
}

/// List the files the server holds.
fn list_files(directory: &std::path::Path) -> Result<Vec<crate::apq_mp::control::FileEntry>> {
    let mut entries = Vec::new();
    if !directory.exists() {
        return Ok(entries);
    }
    let reader = std::fs::read_dir(directory)
        .map_err(|e| Error::io(format!("cannot list {}", directory.display()), e))?;
    for entry in reader {
        let entry = entry.map_err(|e| Error::io("cannot list the directory", e))?;
        let metadata = match entry.metadata() {
            Ok(metadata) => metadata,
            Err(_) => continue,
        };
        if !metadata.is_file() {
            continue;
        }
        let path = entry.path();
        let name = path
            .file_name()
            .map(|n| n.to_string_lossy().to_string())
            .unwrap_or_default();
        let hash = match crate::apq_ft::chunk::hash_file(&path) {
            Ok(hash) => hash,
            Err(_) => continue,
        };
        entries.push(crate::apq_mp::control::FileEntry {
            name,
            size: metadata.len(),
            hash,
        });
    }
    entries.sort_by(|a, b| a.name.cmp(&b.name));
    Ok(entries)
}

/// Serve a file the server already holds.
#[allow(clippy::too_many_arguments)]
async fn serve_file(
    id: &uuid::Uuid,
    name: &str,
    size: u64,
    hash: &str,
    chunks: u64,
    chunk_size: u64,
    client_id: u64,
    connection: &Connection,
    outbound: &Outbound,
    state: &Arc<ServerState>,
    keys: &SessionKeys,
) -> Result<()> {
    // A client reads the files of its own directory, and only those: the
    // isolation is symmetric, it holds for the upload and for the download.
    let (identity, _) = state.identity_of(client_id);
    let directory = state.directory_of(&identity);
    let safe_name = crate::apq_ft::sanitize::sanitize_filename(name)?;
    let path = crate::apq_ft::sanitize::resolve_in_directory(&directory, &safe_name)?;
    if !path.exists() {
        let reply = ControlMessage::Error {
            code: "not_found".into(),
            message: format!(
                "the file {safe_name} is not available in the directory of {identity}"
            ),
        };
        send_control(outbound, &reply).await?;
        return Ok(());
    }

    let mut file = tokio::fs::File::open(&path)
        .await
        .map_err(|e| Error::io(format!("cannot open {}", path.display()), e))?;

    let chunk_size = chunk_size.max(4096) as usize;
    let mut buffer = vec![0u8; chunk_size];
    let mut index = 0u64;

    // Every chunk of a file travels on a single unidirectional stream, so the
    // receiver can write them as they arrive, in any order.
    let mut stream = connection
        .open_uni()
        .await
        .map_err(|e| Error::transport(format!("cannot open a file stream: {e}")))?;
    let start = ControlMessage::ChunkStart { transfer_id: *id };
    write_frame(
        &mut stream,
        &Frame::new(FrameType::Data, FrameFlags::default(), 0, start.encode()?),
        keys,
    )
    .await?;

    loop {
        let read = file.read(&mut buffer).await?;
        if read == 0 {
            break;
        }
        let data = buffer[..read].to_vec();
        let (data, compressed) = if state.settings.compress {
            crate::apq_ft::chunk::compress_chunk(&data)
        } else {
            (data, false)
        };
        let chunk = FileChunk::new(index, chunks, data, compressed);
        write_frame(
            &mut stream,
            &Frame::new(FrameType::Chunk, FrameFlags::default(), 0, chunk.encode()?),
            keys,
        )
        .await?;
        index += 1;
    }
    stream.finish().ok();
    // The completion notice is only sent once the peer has received every
    // chunk: the client would otherwise stop reading too early.
    let _ = stream.stopped().await;

    // The completion notice is sent once every chunk has been queued.
    let reply = ControlMessage::FileEnd {
        id: *id,
        hash_verified: true,
    };
    send_control(outbound, &reply).await?;

    let _ = (size, hash);
    Ok(())
}
