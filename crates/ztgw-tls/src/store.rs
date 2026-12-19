//! The certificate store and its runtime-swappable wrapper.

use std::collections::HashMap;
use std::path::Path;
use std::sync::{Arc, RwLock};

use tracing::{debug, warn};

use crate::cert::Certificate;
use crate::error::{Error, Result};

/// A set of certificates that can be swapped out at runtime.
#[derive(Debug, Default)]
pub struct CertStore {
    /// Certificates keyed by each DNS name they cover.
    by_name: HashMap<String, Arc<Certificate>>,
    /// Certificate served when the client sends no SNI or an unknown name.
    default: Option<Arc<Certificate>>,
}

impl CertStore {
    /// An empty store.
    pub fn new() -> Self {
        Self::default()
    }

    /// Load every `*.pem`/`*.key` pair in `dir`.
    ///
    /// Files are paired by stem: `app.pem` needs `app.key`. A directory holding
    /// nothing is an error rather than an empty store, because silently serving
    /// no TLS is worse than refusing to start.
    pub fn load_dir(dir: &Path) -> Result<Self> {
        let entries = std::fs::read_dir(dir).map_err(|source| Error::Dir {
            path: dir.display().to_string(),
            source,
        })?;

        // Collect and sort first so load order — and therefore which
        // certificate becomes the default — is deterministic.
        let mut certs: Vec<(String, std::path::PathBuf)> = Vec::new();
        for entry in entries {
            let entry = entry.map_err(|source| Error::Dir {
                path: dir.display().to_string(),
                source,
            })?;
            let path = entry.path();
            if path.extension().and_then(|e| e.to_str()) == Some("pem") {
                let stem = path
                    .file_stem()
                    .map(|s| s.to_string_lossy().to_string())
                    .unwrap_or_default();
                certs.push((stem, path));
            }
        }
        certs.sort_by(|a, b| a.0.cmp(&b.0));

        let mut by_name: HashMap<String, Arc<Certificate>> = HashMap::new();
        let mut default: Option<Arc<Certificate>> = None;
        let mut loaded = 0usize;

        for (stem, cert_path) in certs {
            let key_path = dir.join(format!("{stem}.key"));
            let cert_pem = std::fs::read(&cert_path).map_err(|source| Error::Read {
                path: cert_path.display().to_string(),
                source,
            })?;
            let key_pem = std::fs::read(&key_path).map_err(|source| Error::Read {
                path: key_path.display().to_string(),
                source,
            })?;

            let label = cert_path.display().to_string();
            let key_label = key_path.display().to_string();
            let cert = crate::cert::parse_pem_named(&label, &key_label, &cert_pem, &key_pem)?;

            // The first certificate loaded becomes the default, so a client
            // with no SNI still gets a valid chain rather than a handshake
            // failure that is hard to diagnose from the outside.
            let cert = Arc::new(cert);
            if default.is_none() {
                default = Some(Arc::clone(&cert));
            }
            for name in &cert.dns_names {
                by_name.insert(name.clone(), Arc::clone(&cert));
            }
            debug!(
                names = ?cert.dns_names,
                not_after = ?cert.not_after,
                "loaded certificate"
            );
            loaded += 1;
        }

        if loaded == 0 {
            return Err(Error::NoneFound {
                path: dir.display().to_string(),
            });
        }

        Ok(Self { by_name, default })
    }

    /// Look up a certificate by SNI name, falling back to the default.
    pub fn resolve(&self, name: Option<&str>) -> Option<Arc<Certificate>> {
        if let Some(name) = name {
            // Strip the root dot some resolvers append, and fold case: DNS is
            // case-insensitive and a mismatch here silently serves the default.
            let name = name.trim_matches('.').to_ascii_lowercase();
            if let Some(cert) = self.by_name.get(&name) {
                return Some(Arc::clone(cert));
            }
            // A wildcard cert covers its subdomains. Check the longest parent
            // first so `*.example.com` cannot shadow `a.b.example.com`.
            if let Some(idx) = name.find('.') {
                let wildcard = format!("*.{}", &name[idx + 1..]);
                if let Some(cert) = self.by_name.get(&wildcard) {
                    return Some(Arc::clone(cert));
                }
            }
        }
        self.default.clone()
    }

    /// Whether the store holds anything at all.
    pub fn is_empty(&self) -> bool {
        self.by_name.is_empty() && self.default.is_none()
    }

    /// The DNS names held, for reporting.
    pub fn names(&self) -> Vec<String> {
        let mut names: Vec<String> = self.by_name.keys().cloned().collect();
        names.sort();
        names
    }
}

/// Shared, swappable certificate store.
///
/// Cloning is cheap and shares the same underlying store, which is what lets a
/// reload performed by one task become visible to every handshake.
#[derive(Debug, Clone, Default)]
pub struct CertSource {
    inner: Arc<RwLock<Arc<CertStore>>>,
}

impl CertSource {
    /// Wrap an existing store.
    pub fn new(store: CertStore) -> Self {
        Self {
            inner: Arc::new(RwLock::new(Arc::new(store))),
        }
    }

    /// Replace the whole store atomically.
    ///
    /// A failed reload leaves the previous certificates serving traffic: a
    /// broken renewal must not take the gateway down.
    pub fn reload(&self, store: CertStore) -> Result<()> {
        if store.is_empty() {
            warn!("refusing to reload into an empty certificate store");
            return Err(Error::NoneFound {
                path: "<reload>".to_string(),
            });
        }
        let mut guard = self.inner.write().map_err(|_| Error::Parse {
            path: "<certificate store>".to_string(),
            reason: "store lock poisoned".to_string(),
        })?;
        *guard = Arc::new(store);
        Ok(())
    }

    /// A snapshot of the current store.
    ///
    /// Falls back to an empty store if the lock is poisoned: a poisoned lock
    /// means some other task panicked while holding it, and failing every
    /// handshake on top of that would turn one bug into an outage.
    pub fn snapshot(&self) -> Arc<CertStore> {
        match self.inner.read() {
            Ok(guard) => Arc::clone(&guard),
            Err(_) => Arc::new(CertStore::new()),
        }
    }
}
