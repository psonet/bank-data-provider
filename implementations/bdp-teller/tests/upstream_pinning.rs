//! RFC-0016 Stage 1 milestone: a Teller client built with an upstream CA
//! bundle accepts a server whose chain reaches that CA and refuses one
//! whose chain does not; the manifest pins are the digests of that bundle.

use std::sync::Arc;

use bdp_sync_prover::manifest::upstream_pins_from_pem;
use bdp_teller::client::{TellerClient, TellerError};
use rcgen::{BasicConstraints, CertificateParams, IsCa, Issuer, KeyPair};
use rustls::ServerConfig;
use rustls_pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use sha2::{Digest, Sha256};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio_rustls::TlsAcceptor;

struct TestCa {
    pem: String,
    der: Vec<u8>,
    params: CertificateParams,
    key: KeyPair,
}

/// PEM-armour a DER certificate (rcgen is built without its `pem` feature).
fn pem_of(der: &[u8]) -> String {
    use base64::Engine as _;
    format!(
        "-----BEGIN CERTIFICATE-----\n{}\n-----END CERTIFICATE-----\n",
        base64::engine::general_purpose::STANDARD.encode(der)
    )
}

fn make_ca(name: &str) -> TestCa {
    let key = KeyPair::generate().expect("ca key");
    let mut params = CertificateParams::new(Vec::<String>::new()).expect("params");
    params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    params
        .distinguished_name
        .push(rcgen::DnType::CommonName, name);
    let cert = params.self_signed(&key).expect("self-signed ca");
    TestCa {
        pem: pem_of(cert.der()),
        der: cert.der().to_vec(),
        params,
        key,
    }
}

/// A TLS server on a loopback port, certified for `127.0.0.1` by `ca`,
/// that answers every request with an empty Teller account list.
async fn serve_under(ca: &TestCa) -> String {
    let leaf_key = KeyPair::generate().expect("leaf key");
    let params = CertificateParams::new(vec!["127.0.0.1".to_string()]).expect("params");
    let issuer = Issuer::from_params(&ca.params, &ca.key);
    let leaf = params.signed_by(&leaf_key, &issuer).expect("leaf");

    let config =
        ServerConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
            .with_safe_default_protocol_versions()
            .expect("versions")
            .with_no_client_auth()
            .with_single_cert(
                vec![CertificateDer::from(leaf.der().to_vec())],
                PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(leaf_key.serialize_der())),
            )
            .expect("server config");
    let acceptor = TlsAcceptor::from(Arc::new(config));
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    tokio::spawn(async move {
        loop {
            let Ok((tcp, _)) = listener.accept().await else {
                break;
            };
            let acceptor = acceptor.clone();
            tokio::spawn(async move {
                let Ok(mut tls) = acceptor.accept(tcp).await else {
                    return;
                };
                let mut buf = [0u8; 4096];
                let _ = tls.read(&mut buf).await;
                let body = b"[]";
                let head = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    body.len()
                );
                let _ = tls.write_all(head.as_bytes()).await;
                let _ = tls.write_all(body).await;
                let _ = tls.shutdown().await;
            });
        }
    });
    format!("https://{addr}")
}

#[tokio::test]
async fn pinned_client_accepts_only_the_pinned_ca() {
    let ca = make_ca("BDP test upstream CA");
    let other = make_ca("some other CA");
    let url = serve_under(&ca).await;

    // Chain reaches the pinned CA: accepted.
    let pinned = TellerClient::new_pinned(&url, None, Some(ca.pem.as_bytes())).expect("client");
    let accounts = pinned
        .list_accounts("token")
        .await
        .expect("pinned CA accepted");
    assert!(accounts.is_empty());

    // Pinned to a different CA: refused, even though the server's CA would
    // be a fine CA elsewhere.
    let wrong = TellerClient::new_pinned(&url, None, Some(other.pem.as_bytes())).expect("client");
    let err = wrong
        .list_accounts("token")
        .await
        .expect_err("wrong CA refused");
    assert!(matches!(err, TellerError::Transport(_)), "{err}");

    // Platform root store only: the test CA is unknown to it, so refused.
    let unpinned = TellerClient::new(&url, None).expect("client");
    assert!(unpinned.list_accounts("token").await.is_err());
}

#[test]
fn manifest_pins_are_the_digests_of_the_bundle() {
    let a = make_ca("A");
    let b = make_ca("B");
    let bundle = format!("{}{}", a.pem, b.pem);
    let pins = upstream_pins_from_pem(bundle.as_bytes()).expect("pins");
    let mut expected: Vec<[u8; 32]> = vec![
        Sha256::digest(&a.der).into(),
        Sha256::digest(&b.der).into(),
    ];
    expected.sort_unstable();
    assert_eq!(pins, expected);
}
