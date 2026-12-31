//! Control messages exchanged on the APQ-MP control channel.
//!
//! Every control message travels inside the payload of a `DATA` frame and is
//! encoded with CBOR, so the same framing, authentication and flow control
//! apply to control traffic and to application data.

use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::apq_ft::offer::{FileAccept, FileOffer};
use crate::error::{Error, Result};

/// A control message.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum ControlMessage {
    /// The sender offers a file for transfer.
    FileOffer {
        /// The offer.
        offer: FileOffer,
    },
    /// The receiver accepts or rejects an offer.
    FileAccept {
        /// The answer.
        accept: FileAccept,
    },
    /// The sender asks for a file the server already holds.
    FileRequest {
        /// Identifier of the transfer.
        id: Uuid,
        /// Name of the file.
        name: String,
        /// Size of the file, in bytes.
        size: u64,
        /// Global hash of the file.
        hash: String,
        /// Number of chunks.
        chunks: u64,
        /// Size of each chunk.
        chunk_size: u64,
    },
    /// The transfer is complete.
    FileEnd {
        /// Identifier of the transfer.
        id: Uuid,
        /// Whether the global hash was verified.
        hash_verified: bool,
    },
    /// Subscribe to a topic.
    Subscribe {
        /// Topic name.
        topic: String,
    },
    /// Unsubscribe from a topic.
    Unsubscribe {
        /// Topic name.
        topic: String,
    },
    /// Publish a message on a topic.
    Publish {
        /// Topic name.
        topic: String,
        /// Message body.
        body: String,
        /// Optional binary attachment.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        attachment: Option<Vec<u8>>,
    },
    /// Ask for the history of a topic.
    History {
        /// Topic name.
        topic: String,
        /// Maximum number of messages to return.
        limit: usize,
    },
    /// Ask for the acknowledgement statistics of the session.
    AckStats,
    /// Ask for the list of the files the server holds.
    FileList,
    /// Send a chat message.
    Chat {
        /// Conversation identifier.
        conversation: String,
        /// Message body.
        body: String,
        /// Identifier of the parent message, for threaded replies.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        parent: Option<Uuid>,
        /// Whether the sender expects a delivery receipt.
        #[serde(default, skip_serializing_if = "is_false")]
        receipt: bool,
    },
    /// An end-to-end encrypted chat message.
    ChatSecure {
        /// Conversation identifier.
        conversation: String,
        /// The encrypted payload, in base64.
        payload: String,
        /// The handshake of the session, for its first message.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        handshake: Option<String>,
    },
    /// Presence update.
    Presence {
        /// Presence state: `online`, `offline` or `typing`.
        state: String,
        /// Optional expiry, in seconds.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        expires_in: Option<u64>,
    },
    /// An application error.
    Error {
        /// Machine readable code.
        code: String,
        /// Human readable description.
        message: String,
    },
    /// First frame of a unidirectional file stream: it identifies the
    /// transfer the following chunks belong to.
    ChunkStart {
        /// Identifier of the transfer.
        transfer_id: Uuid,
    },
    /// A generic acknowledgement of a request.
    Ok {
        /// Optional detail.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        detail: Option<String>,
    },
    /// The server accepts the session.
    ///
    /// It is the first message the server sends, right after it read the
    /// preamble of the session. It exists because TLS 1.3 lets a *client*
    /// consider the handshake complete as soon as it has sent its own
    /// `Finished`: when the server then refuses the client certificate —
    /// which is exactly what mutual TLS does to an anonymous peer — the
    /// client has already been told that the connection succeeded. The
    /// welcome is the proof that the server accepted the session, and the
    /// client waits for it before reporting a connection.
    Welcome {
        /// Version of the protocol spoken by the server.
        version: String,
        /// The identity the server read in the certificate of the client,
        /// when the client was authenticated.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        client: Option<String>,
        /// Whether the server authenticated the client with a certificate.
        #[serde(default)]
        authenticated: bool,
    },
}

fn is_false(value: &bool) -> bool {
    !*value
}

impl ControlMessage {
    /// Encode the message as CBOR.
    pub fn encode(&self) -> Result<Vec<u8>> {
        let mut buffer = Vec::new();
        ciborium::into_writer(self, &mut buffer)
            .map_err(|e| Error::protocol(format!("cannot encode the control message: {e}")))?;
        Ok(buffer)
    }

    /// Decode a CBOR control message.
    pub fn decode(bytes: &[u8]) -> Result<Self> {
        ciborium::from_reader(bytes)
            .map_err(|e| Error::protocol(format!("cannot decode the control message: {e}")))
    }

    /// A short label, used in the logs.
    pub fn label(&self) -> &'static str {
        match self {
            ControlMessage::FileOffer { .. } => "file_offer",
            ControlMessage::FileAccept { .. } => "file_accept",
            ControlMessage::FileRequest { .. } => "file_request",
            ControlMessage::FileEnd { .. } => "file_end",
            ControlMessage::Subscribe { .. } => "subscribe",
            ControlMessage::Unsubscribe { .. } => "unsubscribe",
            ControlMessage::Publish { .. } => "publish",
            ControlMessage::History { .. } => "history",
            ControlMessage::AckStats => "ack_stats",
            ControlMessage::FileList => "file_list",
            ControlMessage::Chat { .. } => "chat",
            ControlMessage::ChatSecure { .. } => "chat_secure",
            ControlMessage::Presence { .. } => "presence",
            ControlMessage::Error { .. } => "error",
            ControlMessage::ChunkStart { .. } => "chunk_start",
            ControlMessage::Ok { .. } => "ok",
            ControlMessage::Welcome { .. } => "welcome",
        }
    }
}

/// A message sent by the server to the client.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum ServerMessage {
    /// The answer to a control request.
    Control(ControlMessage),
    /// An event published on a topic.
    Event(HistoryEntry),
    /// The history of a topic.
    History(Vec<HistoryEntry>),
    /// Statistics about the server.
    Stats(std::collections::BTreeMap<String, u64>),
    /// The list of the files the server holds.
    Files(Vec<FileEntry>),
}

/// A file the server holds.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileEntry {
    /// Name of the file.
    pub name: String,
    /// Size of the file, in bytes.
    pub size: u64,
    /// Global hash of the file.
    pub hash: String,
}

impl ServerMessage {
    /// Encode the message as CBOR.
    pub fn encode(&self) -> Result<Vec<u8>> {
        let mut buffer = Vec::new();
        ciborium::into_writer(self, &mut buffer)
            .map_err(|e| Error::protocol(format!("cannot encode the server message: {e}")))?;
        Ok(buffer)
    }

    /// Decode a CBOR server message.
    pub fn decode(bytes: &[u8]) -> Result<Self> {
        ciborium::from_reader(bytes)
            .map_err(|e| Error::protocol(format!("cannot decode the server message: {e}")))
    }
}

/// A message published on a topic and kept in the relay history.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HistoryEntry {
    /// Topic the message was published on.
    pub topic: String,
    /// Message body.
    pub body: String,
    /// Timestamp, in milliseconds since the Unix epoch.
    pub timestamp: u64,
    /// Identifier of the publisher.
    pub publisher: String,
    /// Optional binary attachment.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub attachment: Option<Vec<u8>>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn control_messages_roundtrip() {
        let messages = vec![
            ControlMessage::Subscribe {
                topic: "telemetry".into(),
            },
            ControlMessage::Publish {
                topic: "telemetry".into(),
                body: "{\"event\":\"login\"}".into(),
                attachment: None,
            },
            ControlMessage::AckStats,
            ControlMessage::Presence {
                state: "online".into(),
                expires_in: Some(30),
            },
            ControlMessage::ChatSecure {
                conversation: "general".into(),
                payload: "ZW5jcnlwdGVk".into(),
                handshake: Some("aGFuZHNoa2U".into()),
            },
            ControlMessage::Error {
                code: "not_found".into(),
                message: "no such topic".into(),
            },
        ];
        for message in messages {
            let encoded = message.encode().unwrap();
            let decoded = ControlMessage::decode(&encoded).unwrap();
            assert_eq!(decoded, message);
        }
    }

    #[test]
    fn server_messages_roundtrip() {
        let messages = vec![
            ServerMessage::Control(ControlMessage::AckStats),
            ServerMessage::Event(HistoryEntry {
                topic: "telemetry".into(),
                body: "hello".into(),
                timestamp: 42,
                publisher: "client-1".into(),
                attachment: None,
            }),
            ServerMessage::History(Vec::new()),
            ServerMessage::Stats(std::collections::BTreeMap::from([(
                "clients".to_string(),
                2,
            )])),
            ServerMessage::Files(vec![FileEntry {
                name: "report.pdf".into(),
                size: 1024,
                hash: "blake3:00".into(),
            }]),
        ];
        for message in messages {
            let encoded = message.encode().unwrap();
            assert_eq!(ServerMessage::decode(&encoded).unwrap(), message);
        }
    }

    #[test]
    fn the_type_tag_is_present() {
        let encoded = ControlMessage::AckStats.encode().unwrap();
        let value: serde_json::Value = ciborium::from_reader(encoded.as_slice()).unwrap();
        assert_eq!(value["type"], "ack_stats");
    }
}
