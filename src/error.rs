//! Error types shared by the whole crate.

use std::path::PathBuf;

/// Result alias used across the crate.
pub type Result<T> = std::result::Result<T, Error>;

/// Top level error type.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// Wrapped I/O failure, with the path when known.
    #[error("{context}: {source}")]
    Io {
        context: String,
        #[source]
        source: std::io::Error,
    },

    /// A configuration file could not be parsed or is semantically invalid.
    #[error("configuration error: {0}")]
    Config(String),

    /// Cryptographic operation failed.
    #[error("cryptographic failure: {0}")]
    Crypto(String),

    /// A protocol frame was malformed or violated the specification.
    #[error("protocol error: {0}")]
    Protocol(String),

    /// The peer violated the security policy (authentication, replay, pinning…).
    #[error("security violation: {0}")]
    Security(String),

    /// Transport level failure (QUIC/TLS/TCP).
    #[error("transport error: {0}")]
    Transport(String),

    /// Filesystem path was rejected by the sanitiser.
    #[error("unsafe path rejected: {0}")]
    UnsafePath(String),

    /// A user supplied identifier does not exist.
    #[error("not found: {0}")]
    NotFound(String),

    /// The requested capability is not available on this platform.
    #[error("unsupported: {0}")]
    Unsupported(String),

    /// Certificate / PKI failure.
    #[error("pki error: {0}")]
    Pki(String),

    /// The command was used incorrectly, or a prerequisite is missing.
    ///
    /// The process exits with the code 2, like the usual conventions of the
    /// command line.
    #[error("{0}")]
    Usage(String),

    /// The key of a known contact changed.
    ///
    /// The process exits with the code 3: the change is not a usage error,
    /// it is a security event that needs the attention of the user.
    #[error("{0}")]
    IdentityChanged(String),

    /// Any other failure with a human readable description.
    #[error("{0}")]
    Other(String),
}

impl Error {
    /// Build an [`Error::Io`] with a contextual message.
    pub fn io(context: impl Into<String>, source: std::io::Error) -> Self {
        Error::Io {
            context: context.into(),
            source,
        }
    }

    /// Build an [`Error::Usage`].
    pub fn usage(msg: impl Into<String>) -> Self {
        Error::Usage(msg.into())
    }

    /// Build an [`Error::IdentityChanged`].
    pub fn identity_changed(msg: impl Into<String>) -> Self {
        Error::IdentityChanged(msg.into())
    }

    /// Build an [`Error::Other`] from any displayable value.
    pub fn other(msg: impl Into<String>) -> Self {
        Error::Other(msg.into())
    }

    /// Build an [`Error::Crypto`].
    pub fn crypto(msg: impl Into<String>) -> Self {
        Error::Crypto(msg.into())
    }

    /// Build an [`Error::Protocol`].
    pub fn protocol(msg: impl Into<String>) -> Self {
        Error::Protocol(msg.into())
    }

    /// Build an [`Error::Security`].
    pub fn security(msg: impl Into<String>) -> Self {
        Error::Security(msg.into())
    }

    /// Build an [`Error::Transport`].
    pub fn transport(msg: impl Into<String>) -> Self {
        Error::Transport(msg.into())
    }

    /// Build an [`Error::Config`].
    pub fn config(msg: impl Into<String>) -> Self {
        Error::Config(msg.into())
    }

    /// Build an [`Error::NotFound`].
    pub fn not_found(msg: impl Into<String>) -> Self {
        Error::NotFound(msg.into())
    }

    /// Build an [`Error::Pki`].
    pub fn pki(msg: impl Into<String>) -> Self {
        Error::Pki(msg.into())
    }

    /// Attach a path to an I/O error.
    pub fn with_path(self, path: impl Into<PathBuf>) -> Self {
        match self {
            Error::Io { context, source } => Error::Io {
                context: format!("{context} ({})", path.into().display()),
                source,
            },
            other => other,
        }
    }
}

impl From<std::io::Error> for Error {
    fn from(source: std::io::Error) -> Self {
        Error::Io {
            context: "i/o failure".to_string(),
            source,
        }
    }
}

impl From<quinn::ConnectionError> for Error {
    fn from(source: quinn::ConnectionError) -> Self {
        Error::Transport(source.to_string())
    }
}

impl From<quinn::WriteError> for Error {
    fn from(source: quinn::WriteError) -> Self {
        Error::Transport(source.to_string())
    }
}

impl From<quinn::ReadExactError> for Error {
    fn from(source: quinn::ReadExactError) -> Self {
        Error::Transport(source.to_string())
    }
}

impl From<quinn::ReadToEndError> for Error {
    fn from(source: quinn::ReadToEndError) -> Self {
        Error::Transport(source.to_string())
    }
}

impl From<serde_json::Error> for Error {
    fn from(source: serde_json::Error) -> Self {
        Error::Other(format!("json: {source}"))
    }
}

impl From<ciborium::de::Error<std::io::Error>> for Error {
    fn from(source: ciborium::de::Error<std::io::Error>) -> Self {
        Error::Protocol(format!("cbor decode: {source}"))
    }
}

impl From<ciborium::ser::Error<std::io::Error>> for Error {
    fn from(source: ciborium::ser::Error<std::io::Error>) -> Self {
        Error::Protocol(format!("cbor encode: {source}"))
    }
}
