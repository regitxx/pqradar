use std::io::Write;
use std::net::{TcpStream, ToSocketAddrs};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{ClientConfig, ClientConnection, DigitallySignedStruct, Error, SignatureScheme, Stream};

use crate::model::CertMetadata;
use crate::parsers::x509::parse_x509_der;

/// Custom rustls verifier whose sole purpose is inspecting/capturing the peer's raw DER certificate chain
/// for cryptographic inventory (even if self-signed or expired, so internal/staging servers can be audited!).
#[derive(Debug)]
struct CertCaptureVerifier {
    captured_leaf: Arc<Mutex<Option<Vec<u8>>>>,
    captured_chain_len: Arc<Mutex<usize>>,
}

impl ServerCertVerifier for CertCaptureVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, Error> {
        *self.captured_leaf.lock().unwrap() = Some(end_entity.as_ref().to_vec());
        *self.captured_chain_len.lock().unwrap() = 1 + intermediates.len();
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn verify_tls13_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        vec![
            SignatureScheme::ECDSA_NISTP256_SHA256,
            SignatureScheme::ECDSA_NISTP384_SHA384,
            SignatureScheme::ECDSA_NISTP521_SHA512,
            SignatureScheme::ED25519,
            SignatureScheme::RSA_PSS_SHA256,
            SignatureScheme::RSA_PSS_SHA384,
            SignatureScheme::RSA_PSS_SHA512,
            SignatureScheme::RSA_PKCS1_SHA256,
            SignatureScheme::RSA_PKCS1_SHA384,
            SignatureScheme::RSA_PKCS1_SHA512,
        ]
    }
}

/// Complete a TLS 1.3/1.2 handshake with `host:port` to capture and decode the live server's X.509 certificate.
/// Returns `(CertMetadata, chain_length)` using our pure-Rust ASN.1 X.509 parser.
pub fn fetch_live_tls_certificate(
    host: &str,
    port: u16,
    timeout: Duration,
) -> Option<(CertMetadata, usize)> {
    let addr = (host, port).to_socket_addrs().ok()?.next()?;
    let mut tcp = TcpStream::connect_timeout(&addr, timeout).ok()?;
    let _ = tcp.set_read_timeout(Some(timeout));
    let _ = tcp.set_write_timeout(Some(timeout));

    let captured_leaf = Arc::new(Mutex::new(None));
    let captured_chain_len = Arc::new(Mutex::new(0usize));

    let verifier = Arc::new(CertCaptureVerifier {
        captured_leaf: Arc::clone(&captured_leaf),
        captured_chain_len: Arc::clone(&captured_chain_len),
    });

    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let config = ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .ok()?
        .dangerous()
        .with_custom_certificate_verifier(verifier)
        .with_no_client_auth();

    let server_name = ServerName::try_from(host.to_string()).ok()?;
    let mut conn = ClientConnection::new(Arc::new(config), server_name).ok()?;

    // Drive handshake to completion so the encrypted TLS 1.3 Certificate message is decrypted & verified
    let mut tls = Stream::new(&mut conn, &mut tcp);
    let _ = tls.flush();
    while tls.conn.is_handshaking() {
        if tls.conn.complete_io(&mut tls.sock).is_err() {
            break;
        }
    }

    let leaf_der = captured_leaf.lock().unwrap().clone()?;
    let chain_len = *captured_chain_len.lock().unwrap();
    let parsed = parse_x509_der(&leaf_der, None)?;
    Some((parsed.cert_metadata?, chain_len))
}
