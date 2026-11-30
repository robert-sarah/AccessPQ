//! The client of the AccessPQ control plane.
//!
//! The control plane exposes a small JSON API over HTTP/1.1 and a Prometheus
//! endpoint. The client below speaks HTTP/1.1 directly, so that AccessPQ does
//! not depend on a general purpose HTTP stack: the surface is tiny, the
//! requests are made to a local service, and the code stays auditable.

use std::io::{Read, Write};
use std::time::Duration;

use serde::Serialize;

use crate::error::{Error, Result};

/// The client of the control plane.
#[derive(Debug, Clone)]
pub struct ControlClient {
    host: String,
    port: u16,
    timeout: Duration,
    token: Option<String>,
}

impl ControlClient {
    /// Build a client from a base URL such as `http://127.0.0.1:9100`.
    pub fn new(base_url: &str) -> Result<Self> {
        let (host, port) = parse_base_url(base_url)?;
        Ok(ControlClient {
            host,
            port,
            timeout: Duration::from_secs(10),
            token: None,
        })
    }

    /// Build a client from the configuration.
    ///
    /// The token of the write endpoints comes from the environment, in
    /// `ACCESSPQ_CONTROL_TOKEN`, or from the configuration. The
    /// environment takes precedence: a secret has no place in a file that
    /// is often shared.
    pub fn from_config(config: &crate::config::model::Config) -> Result<Self> {
        Ok(Self::new(&config.control.url)?.with_config_token(config))
    }

    /// Use the token of the configuration.
    ///
    /// The token is looked up in this order:
    ///
    /// 1. the `control.token_file` file, with the mode `0600`: it is the
    ///    recommended way, because the content of the file is not visible
    ///    in `/proc/<pid>/environ`;
    /// 2. the `ACCESSPQ_CONTROL_TOKEN` environment variable, that is
    ///    convenient in a container, and readable by the owner of the
    ///    process and by root;
    /// 3. the `control.token` field of the configuration, that is often
    ///    shared.
    pub fn with_config_token(self, config: &crate::config::model::Config) -> Self {
        if let Some(path) = &config.control.token_file {
            match std::fs::read_to_string(path) {
                Ok(text) => {
                    let token = text.trim().to_string();
                    if !token.is_empty() {
                        return self.with_token(token);
                    }
                    tracing::warn!(
                        path = %path.display(),
                        "the file of the token is empty: the control plane refuses the writes"
                    );
                }
                Err(error) => {
                    tracing::warn!(
                        path = %path.display(),
                        error = %error,
                        "cannot read the file of the token"
                    );
                }
            }
        }
        if let Ok(token) = std::env::var("ACCESSPQ_CONTROL_TOKEN")
            && !token.is_empty()
        {
            return self.with_token(token);
        }
        if let Some(token) = &config.control.token
            && !token.is_empty()
        {
            return self.with_token(token.clone());
        }
        self
    }

    /// Use an authentication token.
    pub fn with_token(mut self, token: impl Into<String>) -> Self {
        self.token = Some(token.into());
        self
    }

    /// The base URL of the control plane.
    pub fn base_url(&self) -> String {
        format!("http://{}:{}", self.host, self.port)
    }

    /// Perform a GET request and return the body.
    pub fn get(&self, path: &str) -> Result<String> {
        self.request("GET", path, None)
    }

    /// Perform a POST request and return the body.
    pub fn post<T: Serialize>(&self, path: &str, body: &T) -> Result<String> {
        let payload = serde_json::to_vec(body)
            .map_err(|e| Error::other(format!("cannot serialise the request: {e}")))?;
        self.request("POST", path, Some(payload))
    }

    /// Fetch the Prometheus metrics.
    pub fn metrics(&self) -> Result<String> {
        self.get("/metrics")
    }

    /// Fetch the health of the control plane.
    pub fn health(&self) -> Result<serde_json::Value> {
        let body = self.get("/healthz")?;
        serde_json::from_str(&body).map_err(|e| Error::other(format!("invalid health answer: {e}")))
    }

    /// Fetch the status of the control plane.
    pub fn status(&self) -> Result<serde_json::Value> {
        let body = self.get("/api/v1/status")?;
        serde_json::from_str(&body).map_err(|e| Error::other(format!("invalid status answer: {e}")))
    }

    /// Fetch the list of the connected clients.
    pub fn clients(&self) -> Result<serde_json::Value> {
        let body = self.get("/api/v1/clients")?;
        serde_json::from_str(&body).map_err(|e| Error::other(format!("invalid client list: {e}")))
    }

    /// Fetch the list of the sessions.
    pub fn sessions(&self) -> Result<serde_json::Value> {
        let body = self.get("/api/v1/sessions")?;
        serde_json::from_str(&body).map_err(|e| Error::other(format!("invalid session list: {e}")))
    }

    /// Perform an HTTP request.
    fn request(&self, method: &str, path: &str, body: Option<Vec<u8>>) -> Result<String> {
        let (status, body) = self.request_raw(method, path, body)?;
        if !(200..300).contains(&status) {
            return Err(Error::protocol(format!(
                "the control plane answered {status}: {}",
                body.trim()
            )));
        }
        Ok(body)
    }

    /// Perform an HTTP request, and return the status with the body.
    fn request_raw(
        &self,
        method: &str,
        path: &str,
        body: Option<Vec<u8>>,
    ) -> Result<(u16, String)> {
        let address = format!("{}:{}", self.host, self.port);
        let mut stream = std::net::TcpStream::connect(&address).map_err(|e| {
            Error::transport(format!("cannot reach the control plane at {address}: {e}"))
        })?;
        stream.set_read_timeout(Some(self.timeout)).ok();
        stream.set_write_timeout(Some(self.timeout)).ok();

        let mut request = format!(
            "{method} {path} HTTP/1.1\r\nHost: {}:{}\r\nUser-Agent: accesspq/{}\r\nConnection: close\r\n",
            self.host,
            self.port,
            crate::VERSION
        );
        if let Some(token) = &self.token {
            request.push_str(&format!("Authorization: Bearer {token}\r\n"));
        }
        match &body {
            Some(payload) => {
                request.push_str("Content-Type: application/json\r\n");
                request.push_str(&format!("Content-Length: {}\r\n\r\n", payload.len()));
                request.push_str(&String::from_utf8_lossy(payload));
            }
            None => request.push_str("\r\n"),
        }

        // The body is already part of the request: it must not be written
        // twice, or the server reads a truncated document.
        stream
            .write_all(request.as_bytes())
            .map_err(|e| Error::io("cannot send the request", e))?;
        stream.flush().ok();

        let mut response = Vec::new();
        // A server that closes the connection abruptly, after having sent
        // the answer, must not lose it: the bytes that were received are
        // enough.
        if let Err(error) = stream.read_to_end(&mut response)
            && response.is_empty()
        {
            return Err(Error::io("cannot read the answer", error));
        }

        let text = String::from_utf8_lossy(&response).to_string();
        let (head, body) = text
            .split_once("\r\n\r\n")
            .ok_or_else(|| Error::protocol("malformed HTTP answer".to_string()))?;

        let status_line = head.lines().next().unwrap_or_default();
        let status: u16 = status_line
            .split_whitespace()
            .nth(1)
            .and_then(|code| code.parse().ok())
            .unwrap_or(0);

        // The body may be chunked.
        let body = if head
            .to_ascii_lowercase()
            .contains("transfer-encoding: chunked")
        {
            decode_chunked(body)
        } else {
            body.to_string()
        };

        Ok((status, body))
    }

    /// Publish an identity in the optional directory of the control plane.
    ///
    /// The directory is a point of trust: it is opt-in on the server side,
    /// and the publication is explicit on the client side.
    pub fn directory_publish(
        &self,
        entry: &crate::identity::directory::FederatedEntry,
    ) -> Result<serde_json::Value> {
        let body = serde_json::to_vec(entry)
            .map_err(|e| Error::other(format!("cannot serialise the entry: {e}")))?;
        let (status, body) =
            self.request_raw("POST", "/api/v1/directory/identities", Some(body))?;
        if status == 409 {
            return Err(Error::security(format!(
                "the name {} is already taken in the directory",
                entry.name
            )));
        }
        if !(200..300).contains(&status) {
            return Err(Error::protocol(format!(
                "the control plane answered {status}: {}",
                body.trim()
            )));
        }
        serde_json::from_str(&body)
            .map_err(|e| Error::other(format!("invalid answer of the directory: {e}")))
    }

    /// Resolve a name in the optional directory of the control plane.
    pub fn directory_lookup(&self, name: &str) -> Result<serde_json::Value> {
        let path = format!("/api/v1/directory/identities?name={}", encode(name));
        let body = self.get(&path)?;
        serde_json::from_str(&body)
            .map_err(|e| Error::other(format!("invalid answer of the directory: {e}")))
    }

    /// List the entries of the optional directory of the control plane.
    pub fn directory_list(&self) -> Result<serde_json::Value> {
        let body = self.get("/api/v1/directory/identities")?;
        serde_json::from_str(&body)
            .map_err(|e| Error::other(format!("invalid answer of the directory: {e}")))
    }
}

/// Percent-encode a query parameter.
fn encode(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for byte in value.as_bytes() {
        match byte {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(*byte as char)
            }
            _ => out.push_str(&format!("%{byte:02X}")),
        }
    }
    out
}

/// Parse a base URL into a host and a port.
fn parse_base_url(url: &str) -> Result<(String, u16)> {
    let trimmed = url
        .trim()
        .trim_start_matches("http://")
        .trim_start_matches("https://")
        .trim_end_matches('/');
    let (host, port) = match trimmed.rsplit_once(':') {
        Some((host, port)) => (
            host.to_string(),
            port.parse::<u16>()
                .map_err(|_| Error::config(format!("invalid control plane URL: {url}")))?,
        ),
        None => (trimmed.to_string(), 80),
    };
    if host.is_empty() {
        return Err(Error::config(format!("invalid control plane URL: {url}")));
    }
    Ok((host, port))
}

/// Decode a chunked body.
fn decode_chunked(body: &str) -> String {
    let mut out = String::new();
    let mut rest = body;
    while let Some((size_line, remainder)) = rest.split_once("\r\n") {
        let size = usize::from_str_radix(size_line.trim().split(';').next().unwrap_or("0"), 16)
            .unwrap_or(0);
        if size == 0 {
            break;
        }
        if remainder.len() < size {
            out.push_str(remainder);
            break;
        }
        out.push_str(&remainder[..size]);
        rest = remainder[size..].trim_start_matches("\r\n");
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn base_urls_are_parsed() {
        let (host, port) = parse_base_url("http://127.0.0.1:9100").unwrap();
        assert_eq!(host, "127.0.0.1");
        assert_eq!(port, 9100);

        let (host, port) = parse_base_url("http://control.local/").unwrap();
        assert_eq!(host, "control.local");
        assert_eq!(port, 80);

        assert!(parse_base_url("http://").is_err());
    }

    #[test]
    fn chunked_bodies_are_decoded() {
        assert_eq!(decode_chunked("4\r\nabcd\r\n0\r\n\r\n"), "abcd");
        assert_eq!(decode_chunked("0\r\n\r\n"), "");
    }
}
