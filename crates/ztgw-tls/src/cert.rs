//! Loading and inspecting certificate chains.

use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use rustls_pki_types::pem::PemObject;

use crate::error::{Error, Result};

/// A parsed certificate chain with its private key, ready to serve.
#[derive(Debug)]
pub struct Certificate {
    /// The leaf certificate and any intermediates, in chain order.
    pub chain: Vec<CertificateDer<'static>>,
    /// The private key matching the leaf.
    pub key: PrivateKey,
    /// DNS names the certificate is valid for, lower-cased and sorted.
    pub dns_names: Vec<String>,
    /// When the leaf expires, as Unix seconds.
    ///
    /// Stored as a number rather than a formatted string so callers can
    /// compare it against "now" to decide whether renewal is due.
    pub not_after: i64,
}

/// A private key in a form rustls can sign with.
///
/// Not `Clone`: `PrivateKeyDer` is not, and a certificate that can be cloned
/// would imply its secret can be duplicated freely.
#[derive(Debug)]
pub struct PrivateKey {
    inner: PrivateKeyDer<'static>,
}

impl PrivateKey {
    /// Wrap a PKCS#8 key.
    pub fn from_pkcs8(key: PrivatePkcs8KeyDer<'static>) -> Self {
        Self {
            inner: PrivateKeyDer::Pkcs8(key),
        }
    }

    /// The underlying rustls key material.
    pub fn as_rustls(&self) -> &PrivateKeyDer<'static> {
        &self.inner
    }
}

/// Load a certificate chain and private key from PEM bytes.
///
/// The DNS names are read from the certificate's own subject alternative names
/// rather than inferred from a filename, so the mapping SNI uses is the one the
/// CA actually issued rather than one the operator happened to type.
pub fn parse_pem(cert_pem: &[u8], key_pem: &[u8]) -> Result<Certificate> {
    // A name is only known once the bytes are parsed, so failures before that
    // point are reported against a placeholder rather than a misleading path.
    parse_pem_named("<certificate>", "<private key>", cert_pem, key_pem)
}

/// [`parse_pem`] with explicit paths for error messages.
pub fn parse_pem_named(
    cert_label: &str,
    key_label: &str,
    cert_pem: &[u8],
    key_pem: &[u8],
) -> Result<Certificate> {
    // `pem_slice_iter` rather than the archived `rustls-pemfile`: the same
    // parsing code, but maintained as part of rustls-pki-types.
    let chain: Vec<CertificateDer<'static>> = match CertificateDer::pem_slice_iter(cert_pem)
        .collect::<std::result::Result<Vec<_>, _>>()
    {
        Ok(chain) => chain,
        Err(e) => {
            return Err(Error::Parse {
                path: cert_label.to_string(),
                reason: e.to_string(),
            });
        }
    };

    // `first` rather than an index: an empty chain must produce a typed error,
    // not a panic on attacker-supplied material.
    let Some(leaf) = chain.first() else {
        return Err(Error::EmptyChain {
            path: cert_label.to_string(),
        });
    };

    // `from_pem_slice` yields the key directly and returns an error when the
    // PEM holds no key, so there is no `Option` to unwrap.
    let key = rustls_pki_types::PrivateKeyDer::from_pem_slice(key_pem).map_err(|e| {
        // A missing key is the common mistake, so it gets its own error
        // rather than being folded into a generic parse failure.
        if e.to_string().contains("NoItemsFound") {
            Error::MissingKey {
                path: key_label.to_string(),
            }
        } else {
            Error::Parse {
                path: key_label.to_string(),
                reason: e.to_string(),
            }
        }
    })?;

    let (dns_names, not_after) = read_names_and_expiry(leaf.as_ref()).map_err(|e| match e {
        Error::Parse { .. } => Error::Parse {
            path: cert_label.to_string(),
            reason: e.to_string(),
        },
        other => other,
    })?;

    if dns_names.is_empty() {
        return Err(Error::NoNames {
            path: cert_label.to_string(),
        });
    }

    Ok(Certificate {
        chain,
        key: PrivateKey { inner: key },
        dns_names,
        not_after,
    })
}

/// Extract DNS names and expiry from a DER certificate.
fn read_names_and_expiry(der: &[u8]) -> Result<(Vec<String>, i64)> {
    use x509_parser::prelude::*;

    let (_, cert) = X509Certificate::from_der(der).map_err(|e| Error::Parse {
        path: "<certificate>".to_string(),
        reason: e.to_string(),
    })?;

    let mut dns_names = Vec::new();
    for ext in cert.extensions() {
        if let ParsedExtension::SubjectAlternativeName(san) = ext.parsed_extension() {
            for name in &san.general_names {
                if let GeneralName::DNSName(dns) = name {
                    dns_names.push(dns.to_ascii_lowercase());
                }
            }
        }
    }
    dns_names.sort();
    dns_names.dedup();

    let not_after = cert.validity().not_after.to_datetime().unix_timestamp();

    Ok((dns_names, not_after))
}

/// Read the expiry of a PEM certificate as Unix seconds.
///
/// Only the certificate is needed, not its key: a process deciding whether to
/// renew should not have to hold the private key to find out.
pub fn read_expiry(cert_pem: &[u8]) -> Result<i64> {
    let certs: Vec<CertificateDer<'static>> = match CertificateDer::pem_slice_iter(cert_pem)
        .collect::<std::result::Result<Vec<_>, _>>()
    {
        Ok(certs) => certs,
        Err(e) => {
            return Err(Error::Parse {
                path: "<certificate>".to_string(),
                reason: e.to_string(),
            });
        }
    };

    let Some(leaf) = certs.first() else {
        return Err(Error::EmptyChain {
            path: "<certificate>".to_string(),
        });
    };

    read_names_and_expiry(leaf.as_ref()).map(|(_, not_after)| not_after)
}
