//! TLS bootstrap: master certificate issuance and the mTLS server config.

use std::net::IpAddr;
use std::sync::Arc;

use dnscraft_common::clock::Clock;
use rcgen::{
    CertificateParams, DnType, ExtendedKeyUsagePurpose, IsCa, KeyPair, KeyUsagePurpose,
    PKCS_ECDSA_P256_SHA256, SanType,
};
use rustls::RootCertStore;
use rustls::server::WebPkiClientVerifier;
use rustls_pki_types::pem::PemObject;
use rustls_pki_types::{CertificateDer, PrivateKeyDer};
use time::OffsetDateTime;

use crate::ca::ClusterCa;
use crate::error::ClusterError;

/// Lifetime of the master's own server certificate (10 years). It is issued only
/// at startup, so it must outlive any uptime; its key exists only in memory and
/// is replaced on every start.
const SERVER_CERT_TTL: time::Duration = time::Duration::days(3650);

/// Issues the master's own server certificate from the cluster CA.
pub(super) fn issue_server_certificate(
    ca: &ClusterCa,
    server_name: &str,
    clock: &dyn Clock,
) -> Result<(String, String), ClusterError> {
    let key =
        KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).map_err(|error| ClusterError::Internal {
            message: format!("master key generation: {error}"),
        })?;
    let mut params =
        CertificateParams::new(Vec::new()).map_err(|error| ClusterError::Internal {
            message: format!("master certificate params: {error}"),
        })?;
    params
        .distinguished_name
        .push(DnType::CommonName, server_name);
    params.subject_alt_names = vec![server_name_san(server_name)?];
    params.is_ca = IsCa::NoCa;
    params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
    params.extended_key_usages = vec![
        ExtendedKeyUsagePurpose::ServerAuth,
        ExtendedKeyUsagePurpose::ClientAuth,
    ];
    params.not_before = OffsetDateTime::from(clock.now());
    params.not_after = params
        .not_before
        .checked_add(SERVER_CERT_TTL)
        .ok_or_else(|| ClusterError::Internal {
            message: "master certificate lifetime overflows".to_owned(),
        })?;
    params.use_authority_key_identifier_extension = true;

    let cert = ca.sign(&params, &key)?;
    Ok((cert.pem(), key.serialize_pem()))
}

fn server_name_san(server_name: &str) -> Result<SanType, ClusterError> {
    if let Ok(ip) = server_name.parse::<IpAddr>() {
        return Ok(SanType::IpAddress(ip));
    }
    // `CertificateParams::new` parses DNS names into the correct SAN type.
    CertificateParams::new(vec![server_name.to_owned()])
        .ok()
        .and_then(|params| params.subject_alt_names.into_iter().next())
        .ok_or_else(|| ClusterError::Internal {
            message: format!("invalid cluster server_name {server_name:?}"),
        })
}

/// TLS 1.3 + HTTP/2 server, client certificates chained to the cluster CA.
pub(super) fn server_tls_config(
    ca_cert_pem: &str,
    server_cert_pem: &str,
    server_key_pem: &str,
) -> Result<rustls::ServerConfig, ClusterError> {
    let mut roots = RootCertStore::empty();
    let ca = CertificateDer::from_pem_slice(ca_cert_pem.as_bytes())
        .map_err(|error| tls_config_error(format!("cluster CA PEM: {error}")))?;
    roots
        .add(ca)
        .map_err(|error| tls_config_error(format!("cluster CA root: {error}")))?;

    let provider = Arc::new(rustls::crypto::ring::default_provider());
    // `allow_unauthenticated` is required by the bootstrap enroll route: a
    // node has no certificate before it enrolls. Protected routes require the
    // peer certificate at the HTTP layer. Any certificate that *is* presented
    // must chain to the cluster CA here, during the handshake.
    let verifier = WebPkiClientVerifier::builder_with_provider(Arc::new(roots), provider.clone())
        .allow_unauthenticated()
        .build()
        .map_err(|error| tls_config_error(format!("client certificate verifier: {error}")))?;

    let certs = CertificateDer::pem_slice_iter(server_cert_pem.as_bytes())
        .collect::<Result<Vec<_>, _>>()
        .map_err(|error| tls_config_error(format!("master certificate PEM: {error}")))?;
    let key = PrivateKeyDer::from_pem_slice(server_key_pem.as_bytes())
        .map_err(|error| tls_config_error(format!("master key PEM: {error}")))?;

    let mut config = rustls::ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|error| tls_config_error(format!("TLS 1.3: {error}")))?
        .with_client_cert_verifier(verifier)
        .with_single_cert(certs, key)
        .map_err(|error| tls_config_error(format!("master certificate/key: {error}")))?;
    config.alpn_protocols = vec![b"h2".to_vec()];
    Ok(config)
}

fn tls_config_error(message: String) -> ClusterError {
    ClusterError::TransportTls { message }
}
