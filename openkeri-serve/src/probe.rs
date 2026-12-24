//! Asking a running service for its health from its own host, as a container's health check
//! does in an image that holds no other program.

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream, ToSocketAddrs};
use std::sync::Arc;
use std::time::Duration;

use openkeri::{Error, Result};
use openkeri_net::rustls::client::danger::{
    HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier,
};
use openkeri_net::rustls::crypto::{
    aws_lc_rs, verify_tls12_signature, verify_tls13_signature, CryptoProvider,
};
use openkeri_net::rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use openkeri_net::rustls::{
    self, ClientConfig, ClientConnection, DigitallySignedStruct, SignatureScheme, StreamOwned,
};

use crate::{failed, Config};

/// How long each step may take: to connect, to write, and each read.
const PATIENCE: Duration = Duration::from_secs(5);

/// The most of an answer that is read. A reason is a line.
const ANSWER: u64 = 64 * 1024;

/// Takes the one certificate the configuration names, whatever names it holds: the service is
/// asked at its own address on this host, which its certificate need not name.
#[derive(Debug)]
struct Own {
    certificate: CertificateDer<'static>,
    provider: Arc<CryptoProvider>,
}

impl ServerCertVerifier for Own {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _: &[CertificateDer<'_>],
        _: &ServerName<'_>,
        _: &[u8],
        _: UnixTime,
    ) -> std::result::Result<ServerCertVerified, rustls::Error> {
        match *end_entity == self.certificate {
            true => Ok(ServerCertVerified::assertion()),
            false => Err(rustls::Error::General(
                "the certificate is not the one the configuration names".into(),
            )),
        }
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, rustls::Error> {
        let algorithms = &self.provider.signature_verification_algorithms;
        verify_tls12_signature(message, cert, dss, algorithms)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, rustls::Error> {
        let algorithms = &self.provider.signature_verification_algorithms;
        verify_tls13_signature(message, cert, dss, algorithms)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.provider
            .signature_verification_algorithms
            .supported_schemes()
    }
}

/// The address to ask at: the one the service listens on, or this host's own where it listens
/// on every one.
fn place(http: &str) -> Result<SocketAddr> {
    let mut address = http
        .to_socket_addrs()
        .map_err(|e| failed(&format!("{http} is not an address"), e))?
        .next()
        .ok_or_else(|| Error(format!("{http} is not an address")))?;
    if address.port() == 0 {
        return Err(Error(
            "'http' has the port 0, which is another one each time the service starts".into(),
        ));
    }
    if address.ip().is_unspecified() {
        address.set_ip(match address {
            SocketAddr::V4(_) => std::net::Ipv4Addr::LOCALHOST.into(),
            SocketAddr::V6(_) => std::net::Ipv6Addr::LOCALHOST.into(),
        });
    }
    Ok(address)
}

fn ask(mut connection: impl Read + Write) -> Result<Vec<u8>> {
    let lost = |e| failed("the service did not answer", e);
    connection
        .write_all(b"GET /health HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
        .map_err(lost)?;
    let mut answer = Vec::new();
    match connection.take(ANSWER).read_to_end(&mut answer) {
        // Over TLS a connection may end without a goodbye, after the whole answer.
        Err(e) if answer.is_empty() => Err(lost(e)),
        _ => Ok(answer),
    }
}

/// Asks the service that runs from `config` on this host for its health, over HTTPS where it
/// serves that. An error where it does not answer, or answers that it is not healthy.
pub fn probe(config: &Config) -> Result<()> {
    let address = place(&config.http)?;
    let connection = TcpStream::connect_timeout(&address, PATIENCE)
        .and_then(|c| c.set_read_timeout(Some(PATIENCE)).map(|()| c))
        .and_then(|c| c.set_write_timeout(Some(PATIENCE)).map(|()| c))
        .map_err(|e| failed(&format!("no connection to {address}"), e))?;
    let answer = match &config.tls {
        None => ask(connection)?,
        Some((chain, _)) => {
            let path = chain
                .first()
                .ok_or_else(|| Error("no certificate".into()))?;
            let certificate = std::fs::read(path)
                .map_err(|e| failed(&format!("{} could not be read", path.display()), e))?;
            let provider = Arc::new(aws_lc_rs::default_provider());
            let tls = ClientConfig::builder_with_provider(provider.clone())
                .with_safe_default_protocol_versions()
                .map_err(|e| failed("TLS could not be set up", e))?
                .dangerous()
                .with_custom_certificate_verifier(Arc::new(Own {
                    certificate: CertificateDer::from(certificate),
                    provider,
                }))
                .with_no_client_auth();
            let name = ServerName::IpAddress(address.ip().into());
            let session = ClientConnection::new(Arc::new(tls), name)
                .map_err(|e| failed("TLS could not be set up", e))?;
            ask(StreamOwned::new(session, connection))?
        }
    };
    let answer = String::from_utf8_lossy(&answer);
    let (head, body) = answer.split_once("\r\n\r\n").unwrap_or((&answer, ""));
    let status = head.split(' ').nth(1).unwrap_or_default();
    match status {
        "204" => Ok(()),
        _ => Err(Error(format!(
            "the service is not healthy: {status} {}",
            body.trim()
        ))),
    }
}
