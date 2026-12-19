//! Building the rustls server configuration.

use std::sync::Arc;

use rustls::sign::CertifiedKey;

use crate::cert::Certificate;
use crate::error::{Error, Result};
use crate::store::{CertSource, CertStore};

/// ALPN protocols advertised by the gateway.
///
/// `h2` first so a client that supports HTTP/2 gets it; `http/1.1` stays as the
/// fallback for clients that do not negotiate.
pub const ALPN: &[&[u8]] = &[b"h2", b"http/1.1"];

/// Build a rustls server configuration backed by `source`.
///
/// The resolver consults the store on every handshake, so reloading certificates
/// takes effect without rebuilding the configuration.
pub fn build_server_config(source: CertSource) -> Result<rustls::server::ServerConfig> {
    let mut cfg = rustls::server::ServerConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .map_err(|e| Error::Parse {
        path: "<tls config>".to_string(),
        reason: e.to_string(),
    })?
    .with_no_client_auth()
    .with_cert_resolver(Arc::new(SniResolver { source }));

    cfg.alpn_protocols = ALPN.iter().map(|p| p.to_vec()).collect();
    Ok(cfg)
}

/// Resolves a certificate per ClientHello from the shared store.
#[derive(Debug)]
struct SniResolver {
    source: CertSource,
}

impl rustls::server::ResolvesServerCert for SniResolver {
    fn resolve(&self, client_hello: rustls::server::ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        let store: Arc<CertStore> = self.source.snapshot();
        let cert = store.resolve(client_hello.server_name())?;
        build_certified_key(&cert)
    }
}

/// Convert a [`Certificate`] into something rustls can serve.
fn build_certified_key(cert: &Certificate) -> Option<Arc<CertifiedKey>> {
    let key = rustls::crypto::aws_lc_rs::sign::any_supported_type(cert.key.as_rustls()).ok()?;
    Some(Arc::new(CertifiedKey::new(cert.chain.clone(), key)))
}
