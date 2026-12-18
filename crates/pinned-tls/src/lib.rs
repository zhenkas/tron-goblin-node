//! TLS between two programs of one owner.
//!
//! Each side has a certificate with its key and a copy of the other side's
//! certificate, and talks to nobody else: the handshake fails for a peer that
//! does not own exactly that certificate. Nothing else is trusted, no
//! authority, no name, no date. A certificate is public; what lets a peer in
//! is the key behind it, which the handshake signature proves.

use std::fmt;
use std::io;
use std::path::Path;
use std::sync::Arc;

use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::{ring, verify_tls12_signature, verify_tls13_signature, CryptoProvider};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName, UnixTime};
use rustls::server::danger::{ClientCertVerified, ClientCertVerifier};
use rustls::{ClientConfig, DigitallySignedStruct, DistinguishedName, ServerConfig, SignatureScheme};

pub use rustls;

/// The name a client passes for the server. It is not what is checked: the
/// certificate itself is.
pub const SERVER_NAME: &str = "pinned";

#[derive(Debug)]
pub enum Error {
    File { path: String, source: io::Error },
    Content(String),
    Tls(rustls::Error),
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::File { path, source } => write!(f, "{path}: {source}"),
            Self::Content(why) => f.write_str(why),
            Self::Tls(error) => write!(f, "tls: {error}"),
        }
    }
}

impl std::error::Error for Error {}

impl From<rustls::Error> for Error {
    fn from(error: rustls::Error) -> Self {
        Self::Tls(error)
    }
}

fn read(path: &Path) -> Result<Vec<u8>, Error> {
    std::fs::read(path).map_err(|source| Error::File { path: path.display().to_string(), source })
}

/// The one certificate of a PEM file.
pub fn read_certificate(path: &Path) -> Result<CertificateDer<'static>, Error> {
    let bytes = read(path)?;
    let mut certs = rustls_pemfile::certs(&mut bytes.as_slice())
        .collect::<Result<Vec<_>, _>>()
        .map_err(|source| Error::File { path: path.display().to_string(), source })?;
    if certs.len() != 1 {
        return Err(Error::Content(format!("{}: exactly one certificate expected", path.display())));
    }
    Ok(certs.remove(0))
}

/// The private key of a PEM file.
pub fn read_key(path: &Path) -> Result<PrivateKeyDer<'static>, Error> {
    let bytes = read(path)?;
    rustls_pemfile::private_key(&mut bytes.as_slice())
        .map_err(|source| Error::File { path: path.display().to_string(), source })?
        .ok_or_else(|| Error::Content(format!("{}: no private key", path.display())))
}

/// Accepts exactly one certificate, the configured one, from either kind of
/// peer. The handshake signature is still verified, so the peer must own the
/// certificate's key and not merely show the certificate.
#[derive(Debug)]
struct OnlyThis {
    certificate: CertificateDer<'static>,
    provider: Arc<CryptoProvider>,
}

impl OnlyThis {
    fn check(&self, presented: &CertificateDer<'_>) -> Result<(), rustls::Error> {
        if presented.as_ref() == self.certificate.as_ref() {
            Ok(())
        } else {
            Err(rustls::Error::General("the peer's certificate is not the configured one".into()))
        }
    }
    fn tls12(&self, message: &[u8], cert: &CertificateDer<'_>, dss: &DigitallySignedStruct) -> Result<HandshakeSignatureValid, rustls::Error> {
        verify_tls12_signature(message, cert, dss, &self.provider.signature_verification_algorithms)
    }
    fn tls13(&self, message: &[u8], cert: &CertificateDer<'_>, dss: &DigitallySignedStruct) -> Result<HandshakeSignatureValid, rustls::Error> {
        verify_tls13_signature(message, cert, dss, &self.provider.signature_verification_algorithms)
    }
    fn schemes(&self) -> Vec<SignatureScheme> {
        self.provider.signature_verification_algorithms.supported_schemes()
    }
}

impl ServerCertVerifier for OnlyThis {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        self.check(end_entity).map(|()| ServerCertVerified::assertion())
    }
    fn verify_tls12_signature(&self, message: &[u8], cert: &CertificateDer<'_>, dss: &DigitallySignedStruct) -> Result<HandshakeSignatureValid, rustls::Error> {
        self.tls12(message, cert, dss)
    }
    fn verify_tls13_signature(&self, message: &[u8], cert: &CertificateDer<'_>, dss: &DigitallySignedStruct) -> Result<HandshakeSignatureValid, rustls::Error> {
        self.tls13(message, cert, dss)
    }
    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.schemes()
    }
}

impl ClientCertVerifier for OnlyThis {
    fn root_hint_subjects(&self) -> &[DistinguishedName] {
        &[]
    }
    fn verify_client_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _now: UnixTime,
    ) -> Result<ClientCertVerified, rustls::Error> {
        self.check(end_entity).map(|()| ClientCertVerified::assertion())
    }
    fn verify_tls12_signature(&self, message: &[u8], cert: &CertificateDer<'_>, dss: &DigitallySignedStruct) -> Result<HandshakeSignatureValid, rustls::Error> {
        self.tls12(message, cert, dss)
    }
    fn verify_tls13_signature(&self, message: &[u8], cert: &CertificateDer<'_>, dss: &DigitallySignedStruct) -> Result<HandshakeSignatureValid, rustls::Error> {
        self.tls13(message, cert, dss)
    }
    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.schemes()
    }
}

fn only(peer_cert_file: &Path) -> Result<(Arc<OnlyThis>, Arc<CryptoProvider>), Error> {
    let provider = Arc::new(ring::default_provider());
    let only = OnlyThis { certificate: read_certificate(peer_cert_file)?, provider: provider.clone() };
    Ok((Arc::new(only), provider))
}

/// The side that connects: talks only to the server owning `server_cert_file`
/// and shows its own certificate.
pub fn client_config(server_cert_file: &Path, cert_file: &Path, key_file: &Path) -> Result<Arc<ClientConfig>, Error> {
    let (only, provider) = only(server_cert_file)?;
    let config = ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()?
        .dangerous()
        .with_custom_certificate_verifier(only)
        .with_client_auth_cert(vec![read_certificate(cert_file)?], read_key(key_file)?)?;
    Ok(Arc::new(config))
}

/// The side that listens: lets in only the client owning `client_cert_file`.
pub fn server_config(client_cert_file: &Path, cert_file: &Path, key_file: &Path) -> Result<Arc<ServerConfig>, Error> {
    let (only, provider) = only(client_cert_file)?;
    let config = ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()?
        .with_client_cert_verifier(only)
        .with_single_cert(vec![read_certificate(cert_file)?], read_key(key_file)?)?;
    Ok(Arc::new(config))
}
