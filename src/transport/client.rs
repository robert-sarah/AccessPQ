//! The AccessPQ QUIC client.
//!
//! The client opens a control stream, sends and receives APQ-MP frames, and
//! transfers files over parallel unidirectional streams.

use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

use quinn::{Connection, Endpoint, RecvStream, SendStream};
use tokio::io::{AsyncReadExt, AsyncSeekExt, AsyncWriteExt};
use tokio::sync::mpsc;

use crate::apq_ft::chunk::{FileChunk, hash_file};
use crate::apq_ft::offer::FileOffer;
use crate::apq_mp::control::{ControlMessage, ServerMessage};
use crate::apq_mp::frame::{Frame, FrameFlags, FrameType};
use crate::crypto::aead::AeadAlgorithm;
use crate::error::{Error, Result};
use crate::transport::session::{
    SessionKeys, accept_sequence, read_frame, write_frame, write_session_preamble,
};
use crate::transport::tls::TlsOptions;

/// Settings of the client.
#[derive(Debug, Clone)]
pub struct ClientSettings {
    /// Name used for SNI and certificate validation.
    pub server_name: String,
    /// TLS options.
    pub tls: TlsOptions,
    /// Connection timeout.
    pub timeout: Duration,
    /// Application layer AEAD.
    pub aead: AeadAlgorithm,
}

impl Default for ClientSettings {
    fn default() -> Self {
        ClientSettings {
            server_name: "localhost".to_string(),
            tls: TlsOptions::new(),
            timeout: Duration::from_secs(10),
            aead: AeadAlgorithm::detect(),
        }
    }
}

/// The description of a file to download.
#[derive(Debug, Clone)]
pub struct DownloadRequest {
    /// The identifier of the transfer.
    pub id: uuid::Uuid,
    /// The name of the file on the server.
    pub name: String,
    /// The announced size of the file.
    pub expected_size: u64,
    /// The announced hash of the file.
    pub expected_hash: String,
    /// The size of a chunk, in bytes.
    pub chunk_size: u64,
    /// The file to write.
    ///
    /// When it is an existing directory, the file is written inside it,
    /// under its sanitised name.
    pub destination: PathBuf,
    /// Print the progress on the standard error.
    pub progress: bool,
}

/// Outcome of a file transfer.
#[derive(Debug, Clone)]
pub struct TransferResult {
    /// Identifier of the transfer.
    pub id: uuid::Uuid,
    /// Number of bytes transferred.
    pub bytes: u64,
    /// Duration of the transfer.
    pub elapsed: Duration,
    /// Whether the global hash was verified.
    pub hash_verified: bool,
    /// Path of the file on the local side.
    pub path: PathBuf,
}

impl TransferResult {
    /// Average throughput, in bytes per second.
    pub fn throughput(&self) -> f64 {
        if self.elapsed.as_secs_f64() <= 0.0 {
            return 0.0;
        }
        self.bytes as f64 / self.elapsed.as_secs_f64()
    }
}

/// The namespace of the identifiers of the transfers.
const TRANSFER_NAMESPACE: uuid::Uuid =
    uuid::Uuid::from_u128(0x9d1c_5f2b_8a47_4e3d_9b6a_1c2f_7d84_5e10);

/// Derive the identifier of a transfer from the file it carries.
///
/// The identifier is a function of the name, the size and the digest of
/// the file: an upload that is interrupted, and that is attempted again,
/// resumes the previous transfer instead of starting a new one.
pub fn transfer_id(name: &str, size: u64, hash: &str) -> uuid::Uuid {
    let mut material = Vec::with_capacity(name.len() + 32 + hash.len());
    material.extend_from_slice(name.as_bytes());
    material.extend_from_slice(&size.to_be_bytes());
    material.extend_from_slice(hash.as_bytes());
    uuid::Uuid::new_v5(&TRANSFER_NAMESPACE, &material)
}

/// What the server said when it accepted the session.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SessionInfo {
    /// Version of the protocol the server speaks.
    pub version: String,
    /// The identity the server read in the certificate of this client.
    pub client: Option<String>,
    /// Whether the server authenticated this client with a certificate.
    pub authenticated: bool,
}

/// A connected AccessPQ client.
pub struct Client {
    connection: Connection,
    endpoint: Endpoint,
    keys: SessionKeys,
    control_send: SendStream,
    inbound: mpsc::Receiver<ServerMessage>,
    next_seq: u32,
    /// The welcome the server sent when it accepted the session.
    session: Option<SessionInfo>,
}

impl Client {
    /// Connect to a server.
    pub async fn connect(addr: SocketAddr, settings: &ClientSettings) -> Result<Self> {
        let tls = crate::transport::tls::client_config(&settings.tls)?;
        let quic_tls = quinn::crypto::rustls::QuicClientConfig::try_from(tls)
            .map_err(|e| Error::config(format!("invalid QUIC TLS configuration: {e}")))?;

        let mut client_config = quinn::ClientConfig::new(Arc::new(quic_tls));
        let mut transport = quinn::TransportConfig::default();
        transport.max_concurrent_uni_streams(quinn::VarInt::from_u32(4096));
        transport.max_concurrent_bidi_streams(quinn::VarInt::from_u32(256));
        transport.enable_segmentation_offload(true);
        client_config.transport_config(Arc::new(transport));

        let mut endpoint = Endpoint::client("0.0.0.0:0".parse().unwrap())
            .map_err(|e| Error::transport(format!("cannot create the local endpoint: {e}")))?;
        endpoint.set_default_client_config(client_config);

        // The name is checked here, so that the error is explicit instead of
        // surfacing during the handshake.
        rustls::pki_types::ServerName::try_from(settings.server_name.as_str())
            .map_err(|_| Error::config(format!("invalid server name: {}", settings.server_name)))?;
        let server_name = settings.server_name.as_str();

        let connecting = endpoint
            .connect(addr, server_name)
            .map_err(|e| Error::transport(format!("cannot start the connection: {e}")))?;

        let connection = tokio::time::timeout(settings.timeout, connecting)
            .await
            .map_err(|_| Error::transport("the handshake timed out".to_string()))?
            .map_err(|e| Error::transport(format!("the handshake failed: {e}")))?;

        let (mut control_send, mut control_recv) = connection
            .open_bi()
            .await
            .map_err(|e| Error::transport(format!("cannot open the control stream: {e}")))?;

        // The session preamble comes first on the control stream: it carries
        // the material both peers derive the frame keys from.
        let keys = SessionKeys::derive_client(&connection, settings.aead)?;
        write_session_preamble(&mut control_send, &keys.material).await?;

        let (tx, inbound) = mpsc::channel::<ServerMessage>(256);
        let reader_keys = keys.clone();
        tokio::spawn(async move {
            // The window of the sequence numbers that the server sends: a
            // frame that was already received is a replay and is refused.
            let mut highest_seq: u32 = 0;
            loop {
                match read_frame(&mut control_recv, &reader_keys).await {
                    Ok(Some(frame)) => {
                        if let Err(error) = accept_sequence(&mut highest_seq, frame.header.seq) {
                            tracing::warn!(error = %error, "invalid frame received");
                            break;
                        }
                        match ServerMessage::decode(&frame.payload) {
                            Ok(message) => {
                                if tx.send(message).await.is_err() {
                                    break;
                                }
                            }
                            Err(e) => {
                                tracing::warn!(error = %e, "cannot decode the server message");
                            }
                        }
                    }
                    Ok(None) => break,
                    Err(e) => {
                        tracing::debug!(error = %e, "the control stream failed");
                        break;
                    }
                }
            }
        });

        let mut client = Client {
            connection,
            endpoint,
            keys,
            control_send,
            inbound,
            next_seq: 1,
            session: None,
        };

        // The connection is only established once the server said so.
        //
        // In TLS 1.3 the *client* considers the handshake complete as soon as
        // it has sent its own `Finished`. When the server then refuses the
        // certificate of the client — which is exactly what mutual TLS does
        // to a peer that presents none — the client already believes it is
        // connected, and reports a success that never happened. The server
        // therefore opens the session with a `welcome` message, and the
        // client waits for it: no welcome, no connection.
        let welcome = tokio::time::timeout(settings.timeout, client.inbound.recv()).await;
        match welcome {
            Ok(Some(ServerMessage::Control(ControlMessage::Welcome {
                version,
                client: identity,
                authenticated,
            }))) => {
                client.session = Some(SessionInfo {
                    version,
                    client: identity,
                    authenticated,
                });
            }
            Ok(Some(ServerMessage::Control(ControlMessage::Error { code, message }))) => {
                return Err(Error::security(format!(
                    "the server refused the session ({code}): {message}"
                )));
            }
            Ok(Some(_)) | Ok(None) => {
                return Err(Error::security(
                    "the server closed the connection before accepting the session: check that \
                     it accepts your certificate (mutual TLS is on by default)"
                        .to_string(),
                ));
            }
            Err(_) => {
                return Err(Error::transport(
                    "the server completed the handshake but never accepted the session: the \
                     connection was refused, most likely because the client presented no valid \
                     certificate"
                        .to_string(),
                ));
            }
        }

        Ok(client)
    }

    /// What the server said when it accepted the session.
    pub fn session(&self) -> Option<&SessionInfo> {
        self.session.as_ref()
    }

    /// The address of the peer.
    pub fn peer_address(&self) -> SocketAddr {
        self.connection.remote_address()
    }

    /// The round trip time measured by QUIC.
    pub fn rtt(&self) -> Duration {
        self.connection.rtt()
    }

    /// Statistics reported by QUIC.
    pub fn stats(&self) -> quinn::ConnectionStats {
        self.connection.stats()
    }

    /// Send a control message.
    pub async fn send_control(&mut self, message: &ControlMessage) -> Result<()> {
        let payload = message.encode()?;
        let seq = self.next_seq;
        self.next_seq += 1;
        // The frame of an encrypted conversation carries the E2EE flag.
        let mut flags = FrameFlags::REQUIRE_ACK;
        if matches!(message, ControlMessage::ChatSecure { .. }) {
            flags |= FrameFlags::E2EE;
        }
        let frame = Frame::new(FrameType::Data, FrameFlags::new(flags), seq, payload);
        write_frame(&mut self.control_send, &frame, &self.keys).await
    }

    /// Wait for the next message from the server.
    pub async fn recv(&mut self, timeout: Duration) -> Result<Option<ServerMessage>> {
        match tokio::time::timeout(timeout, self.inbound.recv()).await {
            Ok(Some(message)) => Ok(Some(message)),
            Ok(None) => Ok(None),
            Err(_) => Err(Error::transport("timed out while waiting for the server")),
        }
    }

    /// Wait for a specific control answer.
    pub async fn wait_for_control<F>(
        &mut self,
        timeout: Duration,
        predicate: F,
    ) -> Result<ControlMessage>
    where
        F: Fn(&ControlMessage) -> bool,
    {
        let deadline = Instant::now() + timeout;
        loop {
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                return Err(Error::transport("timed out while waiting for the server"));
            }
            match self.recv(remaining).await? {
                Some(ServerMessage::Control(message)) => {
                    if predicate(&message) {
                        return Ok(message);
                    }
                }
                Some(_) => continue,
                None => {
                    return Err(Error::transport("the server closed the connection"));
                }
            }
        }
    }

    /// Send an application message on a topic.
    pub async fn publish(&mut self, topic: &str, body: &str) -> Result<()> {
        self.send_control(&ControlMessage::Publish {
            topic: topic.to_string(),
            body: body.to_string(),
            attachment: None,
        })
        .await
    }

    /// Subscribe to a topic.
    pub async fn subscribe(&mut self, topic: &str) -> Result<()> {
        self.send_control(&ControlMessage::Subscribe {
            topic: topic.to_string(),
        })
        .await
    }

    /// Ask for the history of a topic.
    pub async fn history(&mut self, topic: &str, limit: usize) -> Result<()> {
        self.send_control(&ControlMessage::History {
            topic: topic.to_string(),
            limit,
        })
        .await
    }

    /// Upload a file.
    ///
    /// The chunks are spread over `parallel` unidirectional streams. The
    /// transfer is verified against the global hash announced in the offer.
    pub async fn upload(
        &mut self,
        path: &Path,
        chunk_size: usize,
        compress: bool,
        parallel: usize,
        progress: bool,
    ) -> Result<TransferResult> {
        let started = Instant::now();
        let metadata = std::fs::metadata(path)
            .map_err(|e| Error::io(format!("cannot stat {}", path.display()), e))?;
        let size = metadata.len();
        let hash = hash_file(path)?;
        let chunk_count = crate::apq_ft::chunk::chunk_count(size, chunk_size as u64);
        let name = path
            .file_name()
            .map(|n| n.to_string_lossy().to_string())
            .unwrap_or_else(|| "file".to_string());

        // The identifier of the transfer is derived from the file: an
        // upload that is interrupted resumes with the same identifier, and
        // the server asks only for the chunks that are missing.
        let transfer_id = transfer_id(&name, size, &hash);
        let offer = FileOffer::new(
            transfer_id,
            name.clone(),
            size,
            hash.clone(),
            chunk_count,
            chunk_size as u64,
            compress,
        );

        self.send_control(&ControlMessage::FileOffer { offer })
            .await?;

        let accept = self
            .wait_for_control(Duration::from_secs(30), |message| {
                matches!(message, ControlMessage::FileAccept { .. })
            })
            .await?;

        // The chunks that the server still needs. An empty list means that
        // the server has everything: the transfer is already complete.
        let missing: Vec<u64> = match accept {
            ControlMessage::FileAccept { accept } => {
                if !accept.accepted {
                    return Err(Error::security(format!(
                        "the server rejected the transfer: {}",
                        accept.reason.unwrap_or_else(|| "unknown reason".into())
                    )));
                }
                if accept.missing.is_empty() {
                    (0..chunk_count).collect()
                } else {
                    accept.missing
                }
            }
            _ => unreachable!("the predicate only accepts FileAccept messages"),
        };

        // Each worker opens its own handle: a duplicated descriptor would
        // share the file offset, and the workers would read each other's
        // data.
        let parallel = parallel.max(1);
        let mut tasks = Vec::new();
        let mut bytes_sent = 0u64;

        // The transfer may already be complete at the receiver: there is
        // then nothing to send, and no stream to open. The streams of a
        // completed transfer would arrive after the server has closed it.
        let complete = missing.is_empty();

        let missing = Arc::new(missing);
        for worker in 0..parallel {
            if complete {
                break;
            }
            // The workers share the list of the missing chunks.
            let missing = missing.clone();
            let keys = self.keys.clone();
            let connection = self.connection.clone();
            let mut file = tokio::fs::File::open(path)
                .await
                .map_err(|e| Error::io(format!("cannot open {}", path.display()), e))?;
            let task = tokio::spawn(async move {
                let mut stream = connection.open_uni().await?;
                let start = ControlMessage::ChunkStart { transfer_id };
                write_frame(
                    &mut stream,
                    &Frame::new(FrameType::Data, FrameFlags::default(), 0, start.encode()?),
                    &keys,
                )
                .await?;

                let mut buffer = vec![0u8; chunk_size];
                let mut sent = 0u64;
                let mut position = worker;
                while position < missing.len() {
                    let index = missing[position];
                    position += parallel;
                    file.seek(std::io::SeekFrom::Start(index * chunk_size as u64))
                        .await?;
                    let read = read_full(&mut file, &mut buffer).await?;
                    if read == 0 {
                        break;
                    }
                    let data = buffer[..read].to_vec();
                    let (data, compressed) = if compress {
                        crate::apq_ft::chunk::compress_chunk(&data)
                    } else {
                        (data, false)
                    };
                    let chunk = FileChunk::new(index, chunk_count, data, compressed);
                    write_frame(
                        &mut stream,
                        &Frame::new(FrameType::Chunk, FrameFlags::default(), 0, chunk.encode()?),
                        &keys,
                    )
                    .await?;
                    sent += read as u64;
                }
                stream.finish().ok();
                Ok::<u64, Error>(sent)
            });
            tasks.push(task);
        }

        for task in tasks {
            bytes_sent += task
                .await
                .map_err(|e| Error::transport(format!("a chunk worker failed: {e}")))??;
        }

        if progress {
            eprintln!("uploaded {} bytes", bytes_sent);
        }

        // Announce the end of the transfer; the server verifies the hash and
        // answers with the result.
        self.send_control(&ControlMessage::FileEnd {
            id: transfer_id,
            hash_verified: false,
        })
        .await?;

        let end = self
            .wait_for_control(Duration::from_secs(60), |message| {
                matches!(message, ControlMessage::FileEnd { .. })
            })
            .await?;

        let hash_verified = match end {
            ControlMessage::FileEnd { hash_verified, .. } => hash_verified,
            _ => false,
        };

        Ok(TransferResult {
            id: transfer_id,
            bytes: bytes_sent,
            elapsed: started.elapsed(),
            hash_verified,
            path: path.to_path_buf(),
        })
    }

    /// Download a file.
    pub async fn download(&mut self, request: DownloadRequest) -> Result<TransferResult> {
        let DownloadRequest {
            id,
            name,
            expected_size,
            expected_hash,
            chunk_size,
            destination,
            progress,
        } = request;
        let name = name.as_str();
        let expected_hash = expected_hash.as_str();
        let destination = destination.as_path();
        let started = Instant::now();
        let safe_name = crate::apq_ft::sanitize::sanitize_filename(name)?;
        // The destination is the file to write, or the directory that
        // receives it: an existing directory keeps its historical meaning,
        // anything else names the file itself.
        let target = if destination.is_dir() {
            crate::util::ensure_private_dir(destination)?;
            crate::apq_ft::sanitize::resolve_in_directory(destination, &safe_name)?
        } else {
            if let Some(parent) = destination.parent()
                && !parent.as_os_str().is_empty()
            {
                crate::util::ensure_private_dir(parent)?;
            }
            destination.to_path_buf()
        };

        self.send_control(&ControlMessage::FileRequest {
            id,
            name: safe_name.clone(),
            size: expected_size,
            hash: expected_hash.to_string(),
            chunks: crate::apq_ft::chunk::chunk_count(expected_size, chunk_size),
            chunk_size,
        })
        .await?;

        let mut file = tokio::fs::File::create(&target)
            .await
            .map_err(|e| Error::io(format!("cannot create {}", target.display()), e))?;

        let mut bytes = 0u64;
        let mut server_verified = false;
        let mut completed = false;
        let mut announced = false;

        loop {
            tokio::select! {
                stream = self.connection.accept_uni() => {
                    let stream = match stream {
                        Ok(stream) => stream,
                        Err(e) => {
                            tracing::debug!(error = %e, "cannot accept a file stream");
                            break;
                        }
                    };
                    // Every chunk of the file travels on the same stream: read
                    // them all before accepting the next one.
                    let received = read_chunk_stream(stream, &self.keys, &mut file, chunk_size).await?;
                    bytes += received;
                    if expected_size > 0 && bytes >= expected_size {
                        completed = true;
                        break;
                    }
                }
                message = self.inbound.recv() => {
                    match message {
                        Some(ServerMessage::Control(ControlMessage::FileEnd { hash_verified: verified, .. })) => {
                            server_verified = verified;
                            announced = true;
                            // The notice can reach the client before the last
                            // chunks: the download only ends when every byte
                            // has been received.
                            if expected_size == 0 || bytes >= expected_size {
                                completed = true;
                                break;
                            }
                        }
                        Some(_) => continue,
                        None => break,
                    }
                }
            }
        }

        if !completed && announced {
            tracing::warn!(
                received = bytes,
                expected = expected_size,
                "the transfer ended before the last chunk"
            );
        }

        file.flush().await?;
        if !completed {
            tracing::debug!("the transfer ended before the last chunk");
        }

        let actual = hash_file(&target)?;
        // The comparison is constant time, like the other comparisons of
        // the project: the habit is worth keeping, even when the digest is
        // public.
        let hash_verified = bool::from(subtle::ConstantTimeEq::ct_eq(
            actual.as_bytes(),
            expected_hash.as_bytes(),
        ));
        if !server_verified {
            tracing::debug!("the server did not confirm the transfer");
        }
        if !hash_verified {
            return Err(Error::security(format!(
                "the downloaded file does not match the announced hash ({actual} != {expected_hash})"
            )));
        }

        if progress {
            eprintln!("downloaded {} bytes", bytes);
        }

        Ok(TransferResult {
            id,
            bytes,
            elapsed: started.elapsed(),
            hash_verified,
            path: target,
        })
    }

    /// Close the connection.
    pub fn close(&self) {
        self.connection.close(quinn::VarInt::from_u32(0), b"done");
        self.endpoint.close(quinn::VarInt::from_u32(0), b"done");
    }
}

/// Read every chunk of a file stream and write them to the destination.
///
/// The chunks are written at the offset carried by the chunk, so they may
/// arrive in any order. The number of bytes written is returned.
async fn read_chunk_stream(
    mut stream: RecvStream,
    keys: &SessionKeys,
    file: &mut tokio::fs::File,
    chunk_size: u64,
) -> Result<u64> {
    let first = match read_frame(&mut stream, keys).await? {
        Some(frame) => frame,
        None => return Ok(0),
    };
    match ControlMessage::decode(&first.payload)? {
        ControlMessage::ChunkStart { .. } => {}
        other => {
            return Err(Error::protocol(format!(
                "unexpected first message on a file stream: {}",
                other.label()
            )));
        }
    }

    let mut written = 0u64;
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
        let data = chunk.decoded()?;
        file.seek(std::io::SeekFrom::Start(chunk.index * chunk_size))
            .await?;
        file.write_all(&data).await?;
        written += data.len() as u64;
    }
    Ok(written)
}

/// Read until the buffer is full or the file ends.
async fn read_full(file: &mut tokio::fs::File, buffer: &mut [u8]) -> Result<usize> {
    let mut filled = 0usize;
    while filled < buffer.len() {
        let read = file.read(&mut buffer[filled..]).await?;
        if read == 0 {
            break;
        }
        filled += read;
    }
    Ok(filled)
}
