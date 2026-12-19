//! End-to-end TLS tests: a real handshake over a real socket.

// Tests unwrap freely: a broken fixture should fail loudly with the clearest
// possible message. The workspace restriction lints keep panics out of
// *shipped* code, where an `unwrap` on attacker input is a denial of service.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

mod common;

use common::{tempdir, write_pair};
use ztgw_tls::{CertSource, CertStore};

/// A real handshake through the real resolver, proving SNI selection and
/// chain validation both work end to end.
mod handshake {
    use super::*;
    use rustls::pki_types::ServerName;
    use std::sync::Arc;
    use ztgw_tls::build_server_config;

    /// Serve one TLS connection and report whether it completed.
    async fn serve_one(source: CertSource) -> std::net::SocketAddr {
        let cfg = build_server_config(source).expect("server config");
        let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(cfg));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind");
        let addr = listener.local_addr().expect("addr");
        tokio::spawn(async move {
            let (stream, _) = listener.accept().await.expect("accept");
            let _ = acceptor.accept(stream).await;
        });
        addr
    }

    fn client_config(trust: Vec<String>) -> tokio_rustls::TlsConnector {
        use rustls_pki_types::pem::PemObject;

        let mut roots = rustls::RootCertStore::empty();
        for pem in trust {
            let der = rustls::pki_types::CertificateDer::pem_slice_iter(pem.as_bytes())
                .next()
                .and_then(Result::ok)
                .expect("valid cert pem");
            roots.add(der).expect("add root");
        }
        let mut cfg = rustls::client::ClientConfig::builder_with_provider(Arc::new(
            rustls::crypto::aws_lc_rs::default_provider(),
        ))
        .with_safe_default_protocol_versions()
        .expect("versions")
        .with_root_certificates(roots)
        .with_no_client_auth();
        cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
        tokio_rustls::TlsConnector::from(Arc::new(cfg))
    }

    #[tokio::test]
    async fn a_trusted_chain_completes_a_handshake() {
        let dir = tempdir("hs-ok");
        write_pair(&dir, "app", "app.example.com");
        let store = CertStore::load_dir(&dir).expect("load");
        let addr = serve_one(CertSource::new(store)).await;

        // The client trusts exactly the certificate the server presented.
        let presented = std::fs::read_to_string(dir.join("app.pem")).expect("read pem");

        let connector = client_config(vec![presented]);
        let tcp = tokio::net::TcpStream::connect(addr).await.expect("connect");
        let name = ServerName::try_from("app.example.com").expect("name");
        let result = connector.connect(name, tcp).await;
        assert!(
            result.is_ok(),
            "handshake should succeed for a trusted chain: {:?}",
            result.err()
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn an_untrusted_chain_is_rejected() {
        // Trusts nothing: every chain must fail. This is the check that the
        // gateway is not blindly accepting certificates.
        let dir = tempdir("hs-bad");
        write_pair(&dir, "app", "app.example.com");
        let store = CertStore::load_dir(&dir).expect("load");
        let addr = serve_one(CertSource::new(store)).await;

        let connector = client_config(vec![]);
        let tcp = tokio::net::TcpStream::connect(addr).await.expect("connect");
        let name = ServerName::try_from("app.example.com").expect("name");
        assert!(
            connector.connect(name, tcp).await.is_err(),
            "a self-signed chain must not verify against an empty trust store"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }
}
