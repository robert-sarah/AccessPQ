//! An independent probe of the post-quantum key exchange.
//!
//! The program starts a TLS 1.3 listener with the configuration of the
//! project, and prints the address it listens on. An external tool —
//! `openssl s_client` — then completes the handshake, and reports the group
//! that was negotiated. The proof does not come from AccessPQ: it comes
//! from OpenSSL.
//!
//! ```console
//! $ cargo run --example pq_probe
//! 127.0.0.1:34567
//! $ openssl s_client -connect 127.0.0.1:34567 -groups X25519MLKEM768
//! ...
//! Server Temp Key: X25519MLKEM768
//! ```

use std::sync::Arc;

use accesspq::transport::tcp::AsyncTlsStream;
use accesspq::transport::tls::{TlsOptions, server_config};

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    // A certificate for the probe: it is generated for the test, and it is
    // never written to the disk.
    let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256)?;
    let mut params = rcgen::CertificateParams::new(vec!["localhost".to_string()])?;
    params
        .distinguished_name
        .push(rcgen::DnType::CommonName, "localhost");
    let certificate = params.self_signed(&key)?;
    let chain = vec![certificate.der().clone()];
    let private = key.serialize_der();

    let mut options = TlsOptions::new();
    options.require_pq = true;
    options.alpn = vec![b"accesspq".to_vec()];

    let config = server_config(
        chain,
        rustls::pki_types::PrivateKeyDer::try_from(private).map_err(|e| e.to_string())?,
        &options,
    )?;

    // The listener speaks TLS 1.3 over TCP, and only offers the hybrid
    // group: this is the configuration of the real server.
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let address = listener.local_addr()?;
    println!("{address}");

    let config = Arc::new(config);
    loop {
        let (socket, _) = listener.accept().await?;
        let config = config.clone();
        tokio::spawn(async move {
            let Ok(connection) = rustls::ServerConnection::new(config) else {
                return;
            };
            let mut stream = AsyncTlsStream::new(rustls::Connection::Server(connection), socket);
            // The handshake is enough: the probe never speaks the protocol.
            if let Err(error) = stream.handshake().await {
                eprintln!("the handshake failed: {error}");
            }
        });
    }
}
