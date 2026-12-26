// Copyright (c) 2026 The dcrtime-rs developers
// Use of this source code is governed by an ISC license that can be found in
// the LICENSE file.

//! Pure-Rust TLS client and server configuration built on `rustls`,
//! `dcroxide-tlscrypto`, and `dcroxide-gotls`.
//!
//! Includes `CertgenServerCertVerifier` so self-signed P-521/P-256/Ed25519
//! certificates produced by `dcrd/certgen` (which set `BasicConstraints.isCA =
//! true`) verify cleanly when pinned explicitly via `--walletcert`,
//! `--storecert`, or `-cert`.

use std::net::IpAddr;
use std::sync::Arc;

use dcroxide_gotls::{go_certificate_blocks, go_key_block};
use dcroxide_tlscrypto::{ALL_CIPHER_SUITES, ALL_KX_GROUPS, RPC_SIG_ALGS, default_provider};
use rustls::client::WebPkiServerVerifier;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::CryptoProvider;
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::sign::{CertifiedKey, SingleCertAndKey};
use rustls::{
    CertificateError, ClientConfig, DigitallySignedStruct, RootCertStore, ServerConfig,
    SignatureScheme,
};

/// Returns a pure-Rust `CryptoProvider` supporting TLS 1.3, TLS 1.2 ECDHE AEAD
/// suites, all curves including P-521, and `RPC_SIG_ALGS`.
#[must_use]
pub fn dcr_crypto_provider() -> Arc<CryptoProvider> {
    let mut provider = default_provider();
    provider.cipher_suites = ALL_CIPHER_SUITES.to_vec();
    provider.kx_groups = ALL_KX_GROUPS.to_vec();
    provider.signature_verification_algorithms = RPC_SIG_ALGS;
    Arc::new(CryptoProvider { ..provider })
}

/// Converts a hostname or IP literal (without brackets) into a rustls
/// [`ServerName`].
///
/// # Errors
///
/// Returns an error if `host` is neither a valid IP address nor a valid DNS
/// name.
pub fn server_name_for_host(host: &str) -> Result<ServerName<'static>, String> {
    if let Ok(ip) = host.parse::<IpAddr>() {
        return Ok(ServerName::IpAddress(ip.into()));
    }
    ServerName::try_from(host.to_owned())
        .map_err(|err| format!("invalid TLS server name {host:?}: {err}"))
}

/// Server certificate verifier matching Go `crypto/x509` for `certgen`
/// self-signed certificates (`BasicConstraints.isCA = true`).
#[derive(Debug)]
struct CertgenServerCertVerifier {
    inner: Arc<WebPkiServerVerifier>,
    trusted_raw: Vec<Vec<u8>>,
}

impl ServerCertVerifier for CertgenServerCertVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        server_name: &ServerName<'_>,
        ocsp_response: &[u8],
        now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        match self.inner.verify_server_cert(
            end_entity,
            intermediates,
            server_name,
            ocsp_response,
            now,
        ) {
            Ok(verified) => Ok(verified),
            Err(err) => {
                let is_ca_end_entity = matches!(
                    &err,
                    rustls::Error::InvalidCertificate(CertificateError::Other(other))
                        if other.0.downcast_ref::<webpki::Error>()
                            == Some(&webpki::Error::CaUsedAsEndEntity)
                );
                let is_pinned = self
                    .trusted_raw
                    .iter()
                    .any(|raw| raw.as_slice() == end_entity.as_ref());
                if is_ca_end_entity && is_pinned {
                    let ee = webpki::EndEntityCert::try_from(end_entity).map_err(|_| {
                        rustls::Error::InvalidCertificate(CertificateError::BadEncoding)
                    })?;
                    ee.verify_is_valid_for_subject_name(server_name)
                        .map_err(|_| {
                            rustls::Error::InvalidCertificate(CertificateError::NotValidForName)
                        })?;
                    return Ok(ServerCertVerified::assertion());
                }
                Err(err)
            }
        }
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        self.inner.verify_tls12_signature(message, cert, dss)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        self.inner.verify_tls13_signature(message, cert, dss)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.inner.supported_verify_schemes()
    }
}

/// Server certificate verifier for `-skipverify` (equivalent to Go's
/// `tls.Config{InsecureSkipVerify: true}`).
#[derive(Debug)]
struct InsecureSkipVerifier {
    provider: Arc<CryptoProvider>,
}

impl ServerCertVerifier for InsecureSkipVerifier {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.provider
            .signature_verification_algorithms
            .supported_schemes()
    }
}

/// Builds a pinned-CA `rustls::ClientConfig` with optional mTLS client
/// certificate authentication and ALPN protocols.
///
/// Used by `dcrtimed` for wallet gRPC mTLS (`--walletcert`, `--cert`, `--key`,
/// ALPN `["h2"]`) and for proxy-to-store HTTPS (`--storecert`).
///
/// # Errors
///
/// Returns an error if `ca_pem` contains no valid certificates or if the client
/// keypair is malformed or mismatched.
pub fn build_pinned_client_tls_config(
    ca_pem: &[u8],
    client_cert_key: Option<(&[u8], &[u8])>,
    alpn: Vec<Vec<u8>>,
) -> Result<Arc<ClientConfig>, String> {
    if ca_pem.is_empty() {
        return Err("CA certificate PEM is empty".to_string());
    }

    let ca_certs =
        go_certificate_blocks(ca_pem).map_err(|err| format!("parse CA certificate PEM: {err}"))?;
    let mut roots = RootCertStore::empty();
    let mut trusted_raw = Vec::with_capacity(ca_certs.len());
    for cert in ca_certs {
        let raw = cert.as_ref().to_vec();
        if roots.add(cert).is_ok() {
            trusted_raw.push(raw);
        }
    }
    if trusted_raw.is_empty() {
        return Err("no valid certificates found in CA PEM".to_string());
    }

    let provider = dcr_crypto_provider();
    let webpki_verifier =
        WebPkiServerVerifier::builder_with_provider(Arc::new(roots), Arc::clone(&provider))
            .build()
            .map_err(|err| format!("build TLS verifier: {err}"))?;
    let verifier = Arc::new(CertgenServerCertVerifier {
        inner: webpki_verifier,
        trusted_raw,
    });

    let builder = ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13, &rustls::version::TLS12])
        .map_err(|err| format!("configure TLS protocol versions: {err}"))?
        .dangerous()
        .with_custom_certificate_verifier(verifier);

    let mut cfg = if let Some((client_cert_pem, client_key_pem)) = client_cert_key {
        let cert_chain = go_certificate_blocks(client_cert_pem)
            .map_err(|err| format!("parse client certificate PEM: {err}"))?;
        let key_der = go_key_block(client_key_pem)
            .map_err(|err| format!("parse client private key PEM: {err}"))?;
        let signing = dcroxide_tlscrypto::sign::load_der(&key_der)
            .map_err(|err| format!("load client private key: {err}"))?;
        drop(key_der);
        let certified = CertifiedKey::new(cert_chain, signing);
        certified
            .keys_match()
            .map_err(|err| format!("client certificate and key mismatch: {err}"))?;
        builder.with_client_cert_resolver(Arc::new(SingleCertAndKey::from(certified)))
    } else {
        builder.with_no_client_auth()
    };

    cfg.alpn_protocols = alpn;
    Ok(Arc::new(cfg))
}

/// Builds a `rustls::ClientConfig` for public HTTPS endpoints (using Mozilla
/// `webpki-roots`), an explicit pinned CA PEM, or `-skipverify`.
///
/// # Errors
///
/// Returns an error if `custom_ca_pem` is invalid or TLS initialization fails.
pub fn build_public_or_skip_client_tls_config(
    custom_ca_pem: Option<&[u8]>,
    skip_verify: bool,
    tls12_only: bool,
) -> Result<Arc<ClientConfig>, String> {
    let versions: &[&rustls::SupportedProtocolVersion] = if tls12_only {
        &[&rustls::version::TLS12]
    } else {
        &[&rustls::version::TLS13, &rustls::version::TLS12]
    };

    let provider = dcr_crypto_provider();
    let mut cfg = if skip_verify {
        let verifier = Arc::new(InsecureSkipVerifier {
            provider: Arc::clone(&provider),
        });
        ClientConfig::builder_with_provider(provider)
            .with_protocol_versions(versions)
            .map_err(|err| format!("configure TLS versions: {err}"))?
            .dangerous()
            .with_custom_certificate_verifier(verifier)
            .with_no_client_auth()
    } else if let Some(ca_pem) = custom_ca_pem {
        let ca_certs =
            go_certificate_blocks(ca_pem).map_err(|err| format!("parse CA cert PEM: {err}"))?;
        let mut roots = RootCertStore::empty();
        let mut trusted_raw = Vec::with_capacity(ca_certs.len());
        for cert in ca_certs {
            let raw = cert.as_ref().to_vec();
            if roots.add(cert).is_ok() {
                trusted_raw.push(raw);
            }
        }
        if trusted_raw.is_empty() {
            return Err("no valid certificates found in CA PEM".to_string());
        }
        let webpki_verifier =
            WebPkiServerVerifier::builder_with_provider(Arc::new(roots), Arc::clone(&provider))
                .build()
                .map_err(|err| format!("build TLS verifier: {err}"))?;
        let verifier = Arc::new(CertgenServerCertVerifier {
            inner: webpki_verifier,
            trusted_raw,
        });
        ClientConfig::builder_with_provider(provider)
            .with_protocol_versions(versions)
            .map_err(|err| format!("configure TLS versions: {err}"))?
            .dangerous()
            .with_custom_certificate_verifier(verifier)
            .with_no_client_auth()
    } else {
        let mut roots = RootCertStore::empty();
        roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        ClientConfig::builder_with_provider(provider)
            .with_protocol_versions(versions)
            .map_err(|err| format!("configure TLS versions: {err}"))?
            .with_root_certificates(roots)
            .with_no_client_auth()
    };

    cfg.resumption = rustls::client::Resumption::disabled();
    Ok(Arc::new(cfg))
}

/// Builds a `rustls::ServerConfig` for `dcrtimed`'s HTTPS listener from PEM
/// certificate chain and private key (supporting P-521, P-384, P-256, and
/// Ed25519 keys via `dcroxide-tlscrypto` and `dcroxide-gotls`).
///
/// # Errors
///
/// Returns an error if the certificate chain or private key is invalid or
/// mismatched.
pub fn build_https_server_tls_config(
    cert_pem: &[u8],
    key_pem: &[u8],
) -> Result<Arc<ServerConfig>, String> {
    let cert_chain =
        go_certificate_blocks(cert_pem).map_err(|err| format!("parse server cert PEM: {err}"))?;
    if cert_chain.is_empty() {
        return Err("no certificates found in server cert PEM".to_string());
    }
    let key_der =
        go_key_block(key_pem).map_err(|err| format!("parse server private key PEM: {err}"))?;
    let signing = dcroxide_tlscrypto::sign::load_der(&key_der)
        .map_err(|err| format!("load server private key: {err}"))?;
    drop(key_der);

    let certified = CertifiedKey::new(cert_chain, signing);
    certified
        .keys_match()
        .map_err(|err| format!("server certificate and key mismatch: {err}"))?;

    let provider = dcr_crypto_provider();
    let mut cfg = ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13, &rustls::version::TLS12])
        .map_err(|err| format!("configure server TLS versions: {err}"))?
        .with_no_client_auth()
        .with_cert_resolver(Arc::new(SingleCertAndKey::from(certified)));
    cfg.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    Ok(Arc::new(cfg))
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::*;
    use crate::cert::gen_cert_pair_pem;

    #[test]
    fn certgen_verifier_accepts_pinned_cert_and_rejects_expired_wrong_name_and_unpinned() {
        let (cert_pem, _key_pem) =
            gen_cert_pair_pem("certgen-test", &["127.0.0.1".to_string()]).expect("cert");
        let (other_cert_pem, _) =
            gen_cert_pair_pem("certgen-other", &["127.0.0.1".to_string()]).expect("other cert");

        let ca_certs = go_certificate_blocks(&cert_pem).expect("parse cert");
        let ee_cert = ca_certs[0].clone();
        let other_cert = go_certificate_blocks(&other_cert_pem).expect("parse other")[0].clone();

        let mut roots = RootCertStore::empty();
        roots.add(ee_cert.clone()).expect("add root");
        let provider = dcr_crypto_provider();
        let inner = WebPkiServerVerifier::builder_with_provider(Arc::new(roots), provider)
            .build()
            .expect("build webpki verifier");
        let verifier = CertgenServerCertVerifier {
            inner,
            trusted_raw: vec![ee_cert.as_ref().to_vec()],
        };

        let good_name = server_name_for_host("127.0.0.1").expect("server name");
        let bad_name = server_name_for_host("example.invalid").expect("bad server name");
        let now = UnixTime::now();

        // Pinned certgen CA-flagged leaf verifies cleanly at current time for matching SAN.
        verifier
            .verify_server_cert(&ee_cert, &[], &good_name, &[], now)
            .expect("pinned certgen cert must verify");

        // Wrong SAN is rejected.
        assert!(
            verifier
                .verify_server_cert(&ee_cert, &[], &bad_name, &[], now)
                .is_err(),
            "mismatched SAN must be rejected"
        );

        // Expired certificate (year ~2200) is rejected before CaUsedAsEndEntity fallback.
        let far_future = UnixTime::since_unix_epoch(Duration::from_secs(7_258_118_400));
        assert!(
            verifier
                .verify_server_cert(&ee_cert, &[], &good_name, &[], far_future)
                .is_err(),
            "expired pinned cert must be rejected"
        );

        // Unpinned self-signed cert is rejected.
        assert!(
            verifier
                .verify_server_cert(&other_cert, &[], &good_name, &[], now)
                .is_err(),
            "unpinned cert must be rejected"
        );
    }
}
