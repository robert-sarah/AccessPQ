//! TCP + TLS 1.3 fallback.
//!
//! Some networks block UDP. The fallback keeps the same guarantees: TLS 1.3
//! with the post-quantum hybrid key exchange, and the very same APQ-MP frames
//! (the frame format is self delimiting, so it travels unchanged over TCP).
//! The session keys are derived from the TLS exporter, exactly as on QUIC.

use std::io::{Read, Write};
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::{TcpListener, TcpStream};

use crate::apq_mp::frame::Frame;
use crate::constants::{FRAME_HEADER_LEN, FRAME_MAC_LEN, KDF_CONTEXT_SESSION};
use crate::crypto::aead::{AEAD_NONCE_LEN, AEAD_TAG_LEN, AeadAlgorithm};
use crate::error::{Error, Result};
use crate::transport::session::{SESSION_MATERIAL_LEN, SessionKeys};
use crate::transport::session::{read_session_preamble, write_session_preamble};

/// An asynchronous TLS stream over TCP.
///
/// The TLS state machine is driven by hand so that the connection never
/// blocks the runtime: the socket is polled for readability, and the
/// decrypted bytes are extracted from the TLS session.
pub struct AsyncTlsStream {
    connection: rustls::Connection,
    socket: TcpStream,
    plaintext: Vec<u8>,
    plaintext_pos: usize,
    encrypted_out: Vec<u8>,
    eof: bool,
}

impl AsyncTlsStream {
    /// Wrap a socket and a TLS connection.
    pub fn new(connection: rustls::Connection, socket: TcpStream) -> Self {
        AsyncTlsStream {
            connection,
            socket,
            plaintext: Vec::new(),
            plaintext_pos: 0,
            encrypted_out: Vec::new(),
            eof: false,
        }
    }

    /// Export the session material from the TLS session.
    ///
    /// The TLS exporter of rustls is not symmetric between the client and the
    /// server (see [`crate::transport::session::SessionKeys`]), so the client
    /// sends this material in the preamble of the control stream.
    pub fn export_material(&self) -> Result<[u8; SESSION_MATERIAL_LEN]> {
        let mut material = [0u8; SESSION_MATERIAL_LEN];
        self.connection
            .export_keying_material(&mut material, KDF_CONTEXT_SESSION, Some(b"accesspq"))
            .map_err(|e| Error::crypto(format!("cannot export the session keys: {e}")))?;
        Ok(material)
    }

    /// Complete the TLS handshake.
    pub async fn handshake(&mut self) -> Result<()> {
        while self.connection.is_handshaking() {
            let mut buffer = Vec::new();
            self.connection
                .write_tls(&mut buffer)
                .map_err(|e| Error::transport(format!("cannot write the handshake: {e}")))?;
            if !buffer.is_empty() {
                self.socket
                    .write_all(&buffer)
                    .await
                    .map_err(|e| Error::transport(format!("cannot send the handshake: {e}")))?;
            }

            let mut chunk = [0u8; 8192];
            let read = self
                .socket
                .read(&mut chunk)
                .await
                .map_err(|e| Error::transport(format!("cannot read the handshake: {e}")))?;
            if read == 0 {
                return Err(Error::transport(
                    "the peer closed the connection during the handshake",
                ));
            }
            self.connection
                .read_tls(&mut &chunk[..read])
                .map_err(|e| Error::transport(format!("invalid TLS data: {e}")))?;
            self.connection
                .process_new_packets()
                .map_err(|e| Error::transport(format!("the TLS handshake failed: {e}")))?;
        }
        Ok(())
    }
}

impl AsyncRead for AsyncTlsStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        let this = self.get_mut();
        loop {
            if this.plaintext_pos < this.plaintext.len() {
                let remaining = &this.plaintext[this.plaintext_pos..];
                let count = remaining.len().min(buf.remaining());
                buf.put_slice(&remaining[..count]);
                this.plaintext_pos += count;
                if this.plaintext_pos == this.plaintext.len() {
                    this.plaintext.clear();
                    this.plaintext_pos = 0;
                }
                return Poll::Ready(Ok(()));
            }

            // Extract whatever plaintext the TLS session already holds.
            let mut chunk = [0u8; 16 * 1024];
            match this.connection.reader().read(&mut chunk) {
                Ok(count) if count > 0 => {
                    this.plaintext.extend_from_slice(&chunk[..count]);
                    continue;
                }
                Ok(_) => {
                    this.eof = true;
                    return Poll::Ready(Ok(()));
                }
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {}
                Err(e) => return Poll::Ready(Err(e)),
            }

            if this.eof {
                return Poll::Ready(Ok(()));
            }

            // Ask the socket for more TLS records.
            let mut buffer = [0u8; 16 * 1024];
            let mut read_buf = ReadBuf::new(&mut buffer);
            match Pin::new(&mut this.socket).poll_read(cx, &mut read_buf) {
                Poll::Ready(Ok(())) => {
                    let count = read_buf.filled().len();
                    if count == 0 {
                        this.eof = true;
                        return Poll::Ready(Ok(()));
                    }
                    if let Err(e) = this.connection.read_tls(&mut &read_buf.filled()[..count]) {
                        return Poll::Ready(Err(e));
                    }
                    if let Err(e) = this.connection.process_new_packets() {
                        return Poll::Ready(Err(std::io::Error::other(e)));
                    }
                }
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Pending => return Poll::Pending,
            }
        }
    }
}

impl AsyncWrite for AsyncTlsStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        let this = self.get_mut();
        let written = this
            .connection
            .writer()
            .write(buf)
            .map_err(|e| std::io::Error::other(e.to_string()))?;
        if written == 0 {
            return Poll::Ready(Ok(0));
        }

        let mut encrypted = Vec::new();
        this.connection
            .write_tls(&mut encrypted)
            .map_err(|e| std::io::Error::other(e.to_string()))?;
        this.encrypted_out.extend_from_slice(&encrypted);

        // Push as much as the socket accepts.
        while !this.encrypted_out.is_empty() {
            match Pin::new(&mut this.socket).poll_write(cx, &this.encrypted_out) {
                Poll::Ready(Ok(0)) => break,
                Poll::Ready(Ok(count)) => {
                    this.encrypted_out.drain(..count);
                }
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Pending => return Poll::Pending,
            }
        }
        Poll::Ready(Ok(written))
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        let this = self.get_mut();
        while !this.encrypted_out.is_empty() {
            match Pin::new(&mut this.socket).poll_write(cx, &this.encrypted_out) {
                Poll::Ready(Ok(0)) => break,
                Poll::Ready(Ok(count)) => {
                    this.encrypted_out.drain(..count);
                }
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Pending => return Poll::Pending,
            }
        }
        Pin::new(&mut this.socket).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        let this = self.get_mut();
        this.connection.send_close_notify();
        let mut encrypted = Vec::new();
        let _ = this.connection.write_tls(&mut encrypted);
        this.encrypted_out.extend_from_slice(&encrypted);
        Pin::new(&mut this.socket).poll_shutdown(cx)
    }
}

/// A TCP session secured by TLS 1.3.
pub struct TcpSession {
    stream: AsyncTlsStream,
    keys: SessionKeys,
}

impl TcpSession {
    /// The session keys.
    pub fn keys(&self) -> &SessionKeys {
        &self.keys
    }

    /// Read the next frame, or `None` when the peer closed the connection.
    pub async fn read_frame(&mut self) -> Result<Option<Frame>> {
        read_frame(&mut self.stream, &self.keys).await
    }

    /// Write a frame.
    pub async fn write_frame(&mut self, frame: &Frame) -> Result<()> {
        write_frame(&mut self.stream, frame, &self.keys).await
    }
}

/// Read a frame from a byte stream.
pub async fn read_frame<R: AsyncRead + Unpin + ?Sized>(
    reader: &mut R,
    keys: &SessionKeys,
) -> Result<Option<Frame>> {
    let mut header = [0u8; FRAME_HEADER_LEN];
    match reader.read_exact(&mut header).await {
        Ok(_) => {}
        Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => return Ok(None),
        Err(e) => {
            return Err(Error::transport(format!(
                "cannot read the frame header: {e}"
            )));
        }
    }

    let payload_len = u32::from_be_bytes(header[33..37].try_into().unwrap()) as usize;
    if payload_len > crate::apq_mp::frame::MAX_PAYLOAD_LEN {
        return Err(Error::protocol("the peer announced an oversized payload"));
    }
    // The body is the nonce, the ciphertext (the payload and the tag of
    // the AEAD) and the authentication tag of the frame.
    let mut body = vec![0u8; AEAD_NONCE_LEN + payload_len + AEAD_TAG_LEN + FRAME_MAC_LEN];
    reader
        .read_exact(&mut body)
        .await
        .map_err(|e| Error::transport(format!("cannot read the frame body: {e}")))?;

    let mut raw = Vec::with_capacity(FRAME_HEADER_LEN + body.len());
    raw.extend_from_slice(&header);
    raw.extend_from_slice(&body);
    Frame::decode(&raw, &keys.mac_key, &keys.aead_key, keys.algorithm).map(Some)
}

/// Write a frame to a byte stream.
pub async fn write_frame<W: AsyncWrite + Unpin + ?Sized>(
    writer: &mut W,
    frame: &Frame,
    keys: &SessionKeys,
) -> Result<()> {
    let encoded = frame.encode(&keys.mac_key, &keys.aead_key, keys.algorithm)?;
    writer
        .write_all(&encoded)
        .await
        .map_err(|e| Error::transport(format!("cannot write the frame: {e}")))?;
    writer
        .flush()
        .await
        .map_err(|e| Error::transport(format!("cannot flush the frame: {e}")))?;
    Ok(())
}

/// A TCP listener secured by TLS 1.3.
pub struct TcpServer {
    listener: TcpListener,
    tls: Arc<rustls::ServerConfig>,
    algorithm: AeadAlgorithm,
}

impl TcpServer {
    /// Bind the listener.
    pub async fn bind(
        addr: SocketAddr,
        tls: rustls::ServerConfig,
        algorithm: AeadAlgorithm,
    ) -> Result<Self> {
        let listener = TcpListener::bind(addr)
            .await
            .map_err(|e| Error::transport(format!("cannot bind {addr}: {e}")))?;
        Ok(TcpServer {
            listener,
            tls: Arc::new(tls),
            algorithm,
        })
    }

    /// The address the listener is bound to.
    pub fn local_addr(&self) -> Result<SocketAddr> {
        Ok(self.listener.local_addr()?)
    }

    /// Accept one connection and complete the TLS handshake.
    pub async fn accept(&self) -> Result<TcpSession> {
        let (socket, _peer) = self
            .listener
            .accept()
            .await
            .map_err(|e| Error::transport(format!("cannot accept a connection: {e}")))?;
        socket
            .set_nodelay(true)
            .map_err(|e| Error::transport(format!("cannot tune the socket: {e}")))?;

        let connection = rustls::ServerConnection::new(self.tls.clone())
            .map_err(|e| Error::transport(format!("cannot create the TLS connection: {e}")))?;
        let mut stream = AsyncTlsStream::new(rustls::Connection::Server(connection), socket);
        stream.handshake().await?;

        // The client sends its material in the preamble of the stream.
        let material = read_session_preamble(&mut stream).await?;
        let keys = SessionKeys::from_material(&material, self.algorithm);
        Ok(TcpSession { stream, keys })
    }
}

/// Connect to a TCP + TLS server.
pub async fn connect(
    addr: SocketAddr,
    tls: rustls::ClientConfig,
    server_name: &str,
    algorithm: AeadAlgorithm,
) -> Result<TcpSession> {
    let socket = TcpStream::connect(addr)
        .await
        .map_err(|e| Error::transport(format!("cannot connect to {addr}: {e}")))?;
    socket
        .set_nodelay(true)
        .map_err(|e| Error::transport(format!("cannot tune the socket: {e}")))?;

    let name = server_name
        .to_owned()
        .try_into()
        .map_err(|_| Error::config(format!("invalid server name: {server_name}")))?;
    let connection = rustls::ClientConnection::new(Arc::new(tls), name)
        .map_err(|e| Error::transport(format!("cannot create the TLS connection: {e}")))?;

    let mut stream = AsyncTlsStream::new(rustls::Connection::Client(connection), socket);
    stream.handshake().await?;

    let material = stream.export_material()?;
    let keys = SessionKeys::from_material(&material, algorithm);
    write_session_preamble(&mut stream, &material).await?;
    Ok(TcpSession { stream, keys })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::apq_mp::frame::{FrameFlags, FrameType};

    #[tokio::test]
    async fn frames_roundtrip_over_a_byte_stream() {
        let keys =
            SessionKeys::from_material(&[3u8; SESSION_MATERIAL_LEN], AeadAlgorithm::Aes256Gcm);
        let frame = Frame::new(
            FrameType::Data,
            FrameFlags::default(),
            1,
            b"over tcp".to_vec(),
        );

        let mut writer = Vec::new();
        write_frame(&mut writer, &frame, &keys).await.unwrap();

        let mut cursor = std::io::Cursor::new(writer);
        let decoded = read_frame(&mut cursor, &keys).await.unwrap().unwrap();
        assert_eq!(decoded, frame);
    }
}
