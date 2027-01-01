//! Sovereign CNSA 2.0 and Commercial PQC TLS 1.3 transport policy (`P0-01`).
//!
//! Enforces:
//! - TLS 1.3 ONLY (zero TLS 1.2 / 1.1 / 1.0 downgrade)
//! - Zero active 256-bit ECC (`X25519`, `X25519MLKEM768`, `P-256`, `Ed25519` rejected)
//! - Strict Sovereign (CNSA 2.0): `TLS13_AES_256_GCM_SHA384`, `MLKEM1024` / `SECP384R1MLKEM1024`,
//!   `ML_DSA_87` (plus P-384+ / RSA >= 3072 transitional X.509)
//! - Commercial PQC: also allows `TLS13_CHACHA20_POLY1305_SHA256`, `MLKEM768`, `ML_DSA_65`

use crate::server::{MtlsConfig, ServeError};
use hyper_util::rt::TokioIo;
use rustls::crypto::WebPkiSupportedAlgorithms;
use rustls::crypto::aws_lc_rs::cipher_suite::{
    TLS13_AES_256_GCM_SHA384, TLS13_CHACHA20_POLY1305_SHA256,
};
use rustls::crypto::aws_lc_rs::{default_provider, kx_group};
use rustls::server::WebPkiClientVerifier;
use rustls::{RootCertStore, ServerConfig, SignatureScheme};
use rustls_pki_types::pem::PemObject as _;
use rustls_pki_types::{CertificateDer, PrivateKeyDer, ServerName};
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;
use tokio_rustls::server::TlsStream;
use tonic::transport::server::Connected;
use tonic::transport::{Channel, Endpoint, Uri};
use tower::service_fn;
use webpki::aws_lc_rs as webpki_algs;

pub use rustls::crypto::CryptoProvider;
pub use rustls::{
    ClientConfig, ProtocolVersion, ServerConfig as TlsServerConfig, SupportedCipherSuite,
};

/// Connection metadata attached to sovereign TLS requests.
#[derive(Clone, Debug)]
pub struct SovereignTlsInfo {
    pub certs: Option<Arc<Vec<CertificateDer<'static>>>>,
}

/// Safe [`Connected`] wrapper around [`TlsStream<TcpStream>`] exposing
/// verified peer certificates without enabling `tonic`'s TLS 1.2 feature path.
pub struct SovereignTlsStream(pub TlsStream<TcpStream>);

impl Connected for SovereignTlsStream {
    type ConnectInfo = SovereignTlsInfo;

    fn connect_info(&self) -> Self::ConnectInfo {
        let (_io, session) = self.0.get_ref();
        let certs = session
            .peer_certificates()
            .map(|list| Arc::new(list.to_vec()));
        SovereignTlsInfo { certs }
    }
}

impl AsyncRead for SovereignTlsStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.0).poll_read(cx, buf)
    }
}

impl AsyncWrite for SovereignTlsStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        Pin::new(&mut self.0).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.0).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.0).poll_shutdown(cx)
    }
}

/// Sovereign (CNSA 2.0) certificate & handshake signature verification allowlist:
/// zero P-256, zero Ed25519, zero ML-DSA-65, zero SHA-256, zero RSA-2048 PKCS#1.
static SOVEREIGN_SIG_ALGS: WebPkiSupportedAlgorithms = WebPkiSupportedAlgorithms {
    all: &[
        webpki_algs::ECDSA_P384_SHA384,
        webpki_algs::ECDSA_P384_SHA512,
        webpki_algs::ECDSA_P521_SHA512,
        webpki_algs::RSA_PSS_2048_8192_SHA384_LEGACY_KEY,
        webpki_algs::RSA_PSS_2048_8192_SHA512_LEGACY_KEY,
        webpki_algs::RSA_PKCS1_3072_8192_SHA384,
        webpki_algs::ML_DSA_87,
    ],
    mapping: &[
        (
            SignatureScheme::ECDSA_NISTP384_SHA384,
            &[
                webpki_algs::ECDSA_P384_SHA384,
                webpki_algs::ECDSA_P521_SHA384,
            ],
        ),
        (
            SignatureScheme::ECDSA_NISTP521_SHA512,
            &[
                webpki_algs::ECDSA_P521_SHA512,
                webpki_algs::ECDSA_P384_SHA512,
            ],
        ),
        (
            SignatureScheme::RSA_PSS_SHA512,
            &[webpki_algs::RSA_PSS_2048_8192_SHA512_LEGACY_KEY],
        ),
        (
            SignatureScheme::RSA_PSS_SHA384,
            &[webpki_algs::RSA_PSS_2048_8192_SHA384_LEGACY_KEY],
        ),
        (
            SignatureScheme::RSA_PKCS1_SHA384,
            &[webpki_algs::RSA_PKCS1_3072_8192_SHA384],
        ),
        (SignatureScheme::ML_DSA_87, &[webpki_algs::ML_DSA_87]),
    ],
};

/// Commercial PQC signature verification allowlist (sovereign set plus `ML_DSA_65`).
static COMMERCIAL_PQC_SIG_ALGS: WebPkiSupportedAlgorithms = WebPkiSupportedAlgorithms {
    all: &[
        webpki_algs::ECDSA_P384_SHA384,
        webpki_algs::ECDSA_P384_SHA512,
        webpki_algs::ECDSA_P521_SHA512,
        webpki_algs::RSA_PSS_2048_8192_SHA384_LEGACY_KEY,
        webpki_algs::RSA_PSS_2048_8192_SHA512_LEGACY_KEY,
        webpki_algs::RSA_PKCS1_3072_8192_SHA384,
        webpki_algs::ML_DSA_65,
        webpki_algs::ML_DSA_87,
    ],
    mapping: &[
        (
            SignatureScheme::ECDSA_NISTP384_SHA384,
            &[
                webpki_algs::ECDSA_P384_SHA384,
                webpki_algs::ECDSA_P521_SHA384,
            ],
        ),
        (
            SignatureScheme::ECDSA_NISTP521_SHA512,
            &[
                webpki_algs::ECDSA_P521_SHA512,
                webpki_algs::ECDSA_P384_SHA512,
            ],
        ),
        (
            SignatureScheme::RSA_PSS_SHA512,
            &[webpki_algs::RSA_PSS_2048_8192_SHA512_LEGACY_KEY],
        ),
        (
            SignatureScheme::RSA_PSS_SHA384,
            &[webpki_algs::RSA_PSS_2048_8192_SHA384_LEGACY_KEY],
        ),
        (
            SignatureScheme::RSA_PKCS1_SHA384,
            &[webpki_algs::RSA_PKCS1_3072_8192_SHA384],
        ),
        (SignatureScheme::ML_DSA_65, &[webpki_algs::ML_DSA_65]),
        (SignatureScheme::ML_DSA_87, &[webpki_algs::ML_DSA_87]),
    ],
};

/// Build the strict sovereign (CNSA 2.0) [`CryptoProvider`] pinned to
/// `TLS13_AES_256_GCM_SHA384`, `MLKEM1024` / `SECP384R1MLKEM1024`, and zero 256-bit ECC.
#[must_use]
pub fn sovereign_crypto_provider() -> Arc<CryptoProvider> {
    let mut provider = default_provider();
    provider.cipher_suites = vec![TLS13_AES_256_GCM_SHA384];
    provider.kx_groups = vec![kx_group::MLKEM1024, kx_group::SECP384R1MLKEM1024];
    provider.signature_verification_algorithms = SOVEREIGN_SIG_ALGS;
    Arc::new(provider)
}

/// Build the commercial PQC [`CryptoProvider`] (TLS 1.3 only, 256-bit AEADs,
/// `MLKEM1024` / `SECP384R1MLKEM1024` / `MLKEM768`, `ML_DSA_65` / `ML_DSA_87`, zero 256-bit ECC).
#[must_use]
pub fn commercial_pqc_crypto_provider() -> Arc<CryptoProvider> {
    let mut provider = default_provider();
    provider.cipher_suites = vec![TLS13_AES_256_GCM_SHA384, TLS13_CHACHA20_POLY1305_SHA256];
    provider.kx_groups = vec![
        kx_group::SECP384R1MLKEM1024,
        kx_group::MLKEM1024,
        kx_group::MLKEM768,
    ];
    provider.signature_verification_algorithms = COMMERCIAL_PQC_SIG_ALGS;
    Arc::new(provider)
}

fn parse_certs(pem: &[u8]) -> Result<Vec<CertificateDer<'static>>, ServeError> {
    let certs: Vec<CertificateDer<'static>> = CertificateDer::pem_slice_iter(pem)
        .collect::<Result<Vec<_>, _>>()
        .map_err(|_| ServeError::InvalidTlsConfig("invalid PEM certificate"))?;
    if certs.is_empty() {
        return Err(ServeError::InvalidTlsConfig("empty PEM certificate chain"));
    }
    Ok(certs)
}

fn parse_private_key(pem: &[u8]) -> Result<PrivateKeyDer<'static>, ServeError> {
    PrivateKeyDer::from_pem_slice(pem)
        .map_err(|_| ServeError::InvalidTlsConfig("invalid PEM private key"))
}

fn build_root_store(ca_pem: &[u8]) -> Result<Arc<RootCertStore>, ServeError> {
    let mut roots = RootCertStore::empty();
    for cert in parse_certs(ca_pem)? {
        roots
            .add(cert)
            .map_err(|_| ServeError::InvalidTlsConfig("invalid CA root certificate"))?;
    }
    Ok(Arc::new(roots))
}

fn build_server_config_with_provider(
    mtls: &MtlsConfig,
    provider: Arc<CryptoProvider>,
) -> Result<Arc<ServerConfig>, ServeError> {
    let roots = build_root_store(&mtls.client_ca_pem)?;
    let verifier = WebPkiClientVerifier::builder_with_provider(roots, Arc::clone(&provider))
        .build()
        .map_err(|_| ServeError::InvalidTlsConfig("failed to build client cert verifier"))?;
    let certs = parse_certs(&mtls.server_cert_pem)?;
    crate::authz::validate_leaf_spki_der(certs[0].as_ref())
        .map_err(|_| ServeError::InvalidTlsConfig("server certificate violates leaf key policy"))?;
    let key = parse_private_key(&mtls.server_key_pem)?;
    let mut cfg = ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|_| ServeError::InvalidTlsConfig("failed to pin TLS 1.3"))?
        .with_client_cert_verifier(verifier)
        .with_single_cert(certs, key)
        .map_err(|_| ServeError::InvalidTlsConfig("invalid server cert or private key"))?;
    cfg.alpn_protocols = vec![b"h2".to_vec()];
    cfg.ignore_client_order = true;
    Ok(Arc::new(cfg))
}

/// Build a strict sovereign (CNSA 2.0) TLS 1.3 mTLS [`ServerConfig`].
///
/// # Errors
/// Returns [`ServeError::InvalidTlsConfig`] if certificates, keys, or provider
/// parameters are invalid.
pub fn build_sovereign_server_config(mtls: &MtlsConfig) -> Result<Arc<ServerConfig>, ServeError> {
    build_server_config_with_provider(mtls, sovereign_crypto_provider())
}

/// Build a commercial PQC TLS 1.3 mTLS [`ServerConfig`].
///
/// # Errors
/// Returns [`ServeError::InvalidTlsConfig`] if certificates, keys, or provider
/// parameters are invalid.
pub fn build_commercial_pqc_server_config(
    mtls: &MtlsConfig,
) -> Result<Arc<ServerConfig>, ServeError> {
    build_server_config_with_provider(mtls, commercial_pqc_crypto_provider())
}

fn build_client_config_with_provider(
    ca_pem: &[u8],
    client_cert_pem: Option<&[u8]>,
    client_key_pem: Option<&[u8]>,
    provider: Arc<CryptoProvider>,
) -> Result<Arc<ClientConfig>, ServeError> {
    let roots = build_root_store(ca_pem)?;
    let builder = ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|_| ServeError::InvalidTlsConfig("failed to pin client TLS 1.3"))?
        .with_root_certificates(roots);
    let mut cfg = match (client_cert_pem, client_key_pem) {
        (Some(cert_pem), Some(key_pem)) => builder
            .with_client_auth_cert(parse_certs(cert_pem)?, parse_private_key(key_pem)?)
            .map_err(|_| ServeError::InvalidTlsConfig("invalid client cert or key"))?,
        (None, None) => builder.with_no_client_auth(),
        _ => {
            return Err(ServeError::InvalidTlsConfig(
                "client cert and key must both be provided",
            ));
        }
    };
    cfg.alpn_protocols = vec![b"h2".to_vec()];
    Ok(Arc::new(cfg))
}

/// Build a strict sovereign (CNSA 2.0) TLS 1.3 [`ClientConfig`].
///
/// # Errors
/// Returns [`ServeError::InvalidTlsConfig`] if CA roots or optional client
/// credentials fail validation.
pub fn build_sovereign_client_config(
    ca_pem: &[u8],
    client_cert_pem: Option<&[u8]>,
    client_key_pem: Option<&[u8]>,
) -> Result<Arc<ClientConfig>, ServeError> {
    build_client_config_with_provider(
        ca_pem,
        client_cert_pem,
        client_key_pem,
        sovereign_crypto_provider(),
    )
}

/// Build a commercial PQC TLS 1.3 [`ClientConfig`].
///
/// # Errors
/// Returns [`ServeError::InvalidTlsConfig`] if CA roots or optional client
/// credentials fail validation.
pub fn build_commercial_pqc_client_config(
    ca_pem: &[u8],
    client_cert_pem: Option<&[u8]>,
    client_key_pem: Option<&[u8]>,
) -> Result<Arc<ClientConfig>, ServeError> {
    build_client_config_with_provider(
        ca_pem,
        client_cert_pem,
        client_key_pem,
        commercial_pqc_crypto_provider(),
    )
}

/// Connect a tonic gRPC [`Channel`] using an explicit [`rustls::ClientConfig`].
///
/// # Errors
/// Returns [`ServeError::InvalidTlsConfig`], [`ServeError::Io`], or
/// [`ServeError::Transport`] on URI, handshake, or transport failure.
pub async fn connect_sovereign_channel(
    addr: SocketAddr,
    server_name: &str,
    client_cfg: Arc<ClientConfig>,
) -> Result<Channel, ServeError> {
    let name: ServerName<'static> = ServerName::try_from(server_name.to_string())
        .map_err(|_| ServeError::InvalidTlsConfig("invalid TLS server name"))?;
    let connector = TlsConnector::from(client_cfg);
    let endpoint = Endpoint::from_shared(format!("https://{addr}"))?;
    let channel = endpoint
        .connect_with_connector(service_fn(move |_uri: Uri| {
            let connector = connector.clone();
            let name = name.clone();
            async move {
                let tcp = TcpStream::connect(addr).await?;
                tcp.set_nodelay(true)?;
                let tls = connector.connect(name, tcp).await?;
                Ok::<_, std::io::Error>(TokioIo::new(tls))
            }
        }))
        .await?;
    Ok(channel)
}
