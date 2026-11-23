//! Loopback RA-TLS handshakes between real enclave profiles.

use std::sync::Arc;
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio_rustls::{TlsAcceptor, TlsConnector};

use bdp_ra_tls::{
    client_config, fetch_seed, issue_identity, peer_identity, server_config,
    verify_peer_certificate, Attester, KeyDistributionServer, PeerIdentity, PeerPolicy, RaTlsError,
    TlsIdentity,
};
use bdp_sync_prover::manifest::{BuildProfile, ReferenceMode, RuntimeManifest};
use bdp_sync_prover::{EnclaveOperations, TeePlatform};
use bdp_sync_validator::test_pki::{unsigned_report, TestPki};
use bdp_sync_validator::{AttestationPolicy, PolicyViolation};
use bdp_tee_local::LocalEnclave;
use bdp_tee_snp::{RawSnpReport, ReportSource, SnpAttester, SnpError};
use rustls_pki_types::ServerName;

fn manifest(env: &str) -> RuntimeManifest {
    RuntimeManifest {
        provider: "teller".into(),
        build_profile: BuildProfile::Release,
        effective_base_url: "https://api.teller.io".into(),
        provider_environment: env.into(),
        bank_identifier_scheme: "aba".into(),
        credential_id: "app".into(),
        sealing_key_is_zero: false,
        peer_measurements: Vec::new(),
        srs_digest: [0u8; 32],
        jurisdiction: String::new(),
        upstream_pins: Vec::new(),
        exchange_rate_endpoint: String::new(),
        exchange_rate_pins: Vec::new(),
        reference_sources: Vec::new(),
        max_deviation_bps: 500,
        reference_mode: ReferenceMode::Warn,
        lookback_days: 10,
        fingerprint_genesis_secs: 1_767_225_600,
        fingerprint_day_secs: 86_400,
    }
}

fn local(byte: u8, env: &str) -> LocalEnclave {
    LocalEnclave::new([byte; 32].into(), manifest(env)).expect("enclave")
}

fn permissive() -> PeerPolicy {
    PeerPolicy::permissive().expect("policy")
}

/// Handshake `client` → `server` over loopback; returns what each side
/// learned about the other, or the client-side error.
async fn handshake(
    server: &TlsIdentity,
    server_policy: PeerPolicy,
    client: &TlsIdentity,
    client_policy: PeerPolicy,
) -> Result<(PeerIdentity, PeerIdentity), RaTlsError> {
    let acceptor = TlsAcceptor::from(Arc::new(server_config(server, server_policy.clone())?));
    let connector = TlsConnector::from(Arc::new(client_config(client, client_policy.clone())?));
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");

    let server_task = tokio::spawn(async move {
        let (tcp, _) = listener.accept().await.expect("accept");
        let mut tls = acceptor.accept(tcp).await.map_err(|e| e.to_string())?;
        let learned = peer_identity(tls.get_ref().1, &server_policy).map_err(|e| e.to_string())?;
        let mut buf = [0u8; 4];
        tls.read_exact(&mut buf).await.map_err(|e| e.to_string())?;
        tls.write_all(b"pong").await.map_err(|e| e.to_string())?;
        Ok::<_, String>(learned)
    });

    let tcp = TcpStream::connect(addr).await.expect("connect");
    let name = ServerName::try_from("bdp-enclave").expect("name");
    let mut tls = connector
        .connect(name, tcp)
        .await
        .map_err(|e| RaTlsError::Certificate(e.to_string()))?;
    let server_seen = peer_identity(tls.get_ref().1, &client_policy)?;
    // With TLS 1.3 a server that rejects the client certificate does so
    // after the client's handshake completes; the client learns of it on
    // the first read. Surface that as a failed handshake.
    tls.write_all(b"ping")
        .await
        .map_err(|e| RaTlsError::Certificate(format!("write: {e}")))?;
    let mut buf = [0u8; 4];
    tls.read_exact(&mut buf)
        .await
        .map_err(|e| RaTlsError::Certificate(format!("read: {e}")))?;
    assert_eq!(&buf, b"pong");
    let client_seen = server_task
        .await
        .expect("join")
        .map_err(|e| RaTlsError::Certificate(format!("server side: {e}")))?;
    Ok((server_seen, client_seen))
}

#[test]
fn test_local_identity_verifies_and_carries_manifest() {
    let enclave = local(1, "production");
    let identity = issue_identity(&enclave).expect("issue");
    let peer = verify_peer_certificate(&identity.certificate, &permissive()).expect("verify");
    assert_eq!(peer.platform, TeePlatform::Local);
    assert_eq!(peer.measurement, enclave.identity_report().measurement);
    assert_eq!(peer.rm_digest, *enclave.rm_digest());
    assert_eq!(peer.manifest, manifest("production"));
    // Every issuance is a fresh TLS key with a fresh binding.
    let again = issue_identity(&enclave).expect("issue");
    assert_ne!(again.certificate, identity.certificate);
}

#[test]
fn test_policy_rejections_on_local_evidence() {
    let enclave = local(1, "production");
    let identity = issue_identity(&enclave).expect("issue");

    let mut no_local = permissive();
    no_local.accept_local = false;
    assert!(matches!(
        verify_peer_certificate(&identity.certificate, &no_local),
        Err(RaTlsError::PlatformRejected(TeePlatform::Local))
    ));

    let mut other_manifest = permissive();
    other_manifest.required_rm_digest = Some(manifest("sandbox").digest());
    assert!(matches!(
        verify_peer_certificate(&identity.certificate, &other_manifest),
        Err(RaTlsError::ManifestMismatch { .. })
    ));

    let mut production = permissive();
    production.attestation = AttestationPolicy::production(vec![], Default::default());
    // Peers hold no CRL (RFC-0016); this test is about the policy bits, not
    // the lists a production verifier must carry.
    production.attestation.require_revocation_check = false;
    production.attestation.require_accepted_measurements = false;
    production.attestation.require_tcb_floors = false;
    match verify_peer_certificate(&identity.certificate, &production) {
        Err(RaTlsError::Policy(v)) => assert!(v.contains(&PolicyViolation::DebugEnabled)),
        other => panic!("a software enclave must fail a production policy: {other:?}"),
    }

    let mut wrong_measurement = permissive();
    wrong_measurement.attestation.accepted_measurements = vec![vec![0; 32]];
    assert!(matches!(
        verify_peer_certificate(&identity.certificate, &wrong_measurement),
        Err(RaTlsError::Policy(_))
    ));

    // A certificate without evidence is not a peer.
    let plain = rcgen_plain_cert();
    assert!(matches!(
        verify_peer_certificate(&plain, &permissive()),
        Err(RaTlsError::NoEvidence)
    ));
}

fn rcgen_plain_cert() -> Vec<u8> {
    let key = rcgen::KeyPair::generate().expect("key");
    let params = rcgen::CertificateParams::new(vec!["plain".to_string()]).expect("params");
    params.self_signed(&key).expect("cert").der().to_vec()
}

/// RFC-0016: a Local peer's signing key must be in `local_attestation_keys`
/// when the policy lists any — `verify_peer_certificate` wires
/// `local_signing_key` through to the policy engine, not just the engine's
/// own unit tests.
#[test]
fn test_local_signing_key_is_honoured_by_verify_peer_certificate() {
    let enclave = local(1, "production");
    let identity = issue_identity(&enclave).expect("issue");

    let local_key = bdp_sync_validator::verify_local_document(
        &identity.evidence.report,
        &identity.evidence.enclave_type.version,
    )
    .expect("the enclave's own report verifies")
    .signing_key;

    // A policy that trusts some other key, not this enclave's: refused.
    let mut untrusted = permissive();
    untrusted.attestation.local_attestation_keys = vec![vec![0xAA; local_key.len()]];
    match verify_peer_certificate(&identity.certificate, &untrusted) {
        Err(RaTlsError::Policy(v)) => assert!(
            v.iter()
                .any(|v| matches!(v, PolicyViolation::LocalKeyNotTrusted { .. })),
            "{v:?}"
        ),
        other => panic!("an untrusted local signing key must be rejected: {other:?}"),
    }

    // The peer's own key is listed: accepted.
    let mut trusted = permissive();
    trusted.attestation.local_attestation_keys = vec![local_key];
    let peer =
        verify_peer_certificate(&identity.certificate, &trusted).expect("trusted key verifies");
    assert_eq!(peer.platform, TeePlatform::Local);
}

/// RFC-0016: an SNP peer's chain named on a CRL the policy carries is
/// rejected; a CRL that does not name the chain leaves it accepted. Exercises
/// `PeerPolicy::crls` through `verify_peer_certificate`, not just
/// `bdp_sync_validator::check_revocation` in isolation.
#[test]
fn test_snp_peer_with_a_revoked_chain_is_rejected_by_crls() {
    let attester = SnpAttester::new(
        PkiSource {
            measurement: [0x4D; 48],
            debug: false,
            vmpl: 0,
        },
        manifest("production"),
    );
    let identity = issue_identity(&attester).expect("issue");
    let pki = TestPki::get();

    // The CRL names the chain's ASK (serial 2, see `crl.rs`'s tests):
    // rejected, with the specific violation.
    let mut revoked = snp_policy(Some(&manifest("production")));
    revoked.crls = vec![pki.crl(&[2])];
    match verify_peer_certificate(&identity.certificate, &revoked) {
        Err(RaTlsError::Policy(v)) => assert!(
            v.iter()
                .any(|v| matches!(v, PolicyViolation::CertificateRevoked { .. })),
            "{v:?}"
        ),
        other => panic!("a chain named on the CRL must be rejected: {other:?}"),
    }

    // A CRL naming unrelated serials leaves the peer accepted.
    let mut clean = snp_policy(Some(&manifest("production")));
    clean.crls = vec![pki.crl(&[77, 78])];
    assert!(verify_peer_certificate(&identity.certificate, &clean).is_ok());
}

#[tokio::test]
async fn test_mutual_handshake_between_two_local_enclaves() {
    let a = local(1, "production");
    let b = local(2, "production");
    let id_a = issue_identity(&a).expect("issue a");
    let id_b = issue_identity(&b).expect("issue b");

    let mut same_deployment = permissive();
    same_deployment.required_rm_digest = Some(manifest("production").digest());

    let (server_seen_by_client, client_seen_by_server) =
        handshake(&id_a, same_deployment.clone(), &id_b, same_deployment)
            .await
            .expect("handshake");
    assert_eq!(server_seen_by_client.rm_digest, *a.rm_digest());
    assert_eq!(client_seen_by_server.rm_digest, *b.rm_digest());
    assert_eq!(
        server_seen_by_client.measurement,
        a.identity_report().measurement
    );
}

#[tokio::test]
async fn test_handshake_fails_when_client_runs_another_manifest() {
    let a = local(1, "production");
    let b = local(2, "sandbox");
    let id_a = issue_identity(&a).expect("issue a");
    let id_b = issue_identity(&b).expect("issue b");

    let mut server_policy = permissive();
    server_policy.required_rm_digest = Some(manifest("production").digest());

    // The server refuses the client's certificate; the client sees the
    // handshake fail.
    assert!(handshake(&id_a, server_policy, &id_b, permissive())
        .await
        .is_err());
}

#[tokio::test]
async fn test_handshake_fails_when_server_is_not_local_accepted() {
    let a = local(1, "production");
    let b = local(2, "production");
    let id_a = issue_identity(&a).expect("issue a");
    let id_b = issue_identity(&b).expect("issue b");
    let mut client_policy = permissive();
    client_policy.accept_local = false;
    assert!(handshake(&id_a, permissive(), &id_b, client_policy)
        .await
        .is_err());
}

// ── SEV-SNP path over the generated PKI ──────────────────────────────────

/// A report source signing synthetic reports with the test PKI's VCEK.
struct PkiSource {
    measurement: [u8; 48],
    debug: bool,
    vmpl: u32,
}

impl ReportSource for PkiSource {
    fn identity_report(&self, report_data: [u8; 64]) -> Result<RawSnpReport, SnpError> {
        let pki = TestPki::get();
        let mut report = unsigned_report(report_data, self.measurement, self.debug, 21);
        report.vmpl = self.vmpl;
        Ok(RawSnpReport {
            report: pki.sign_report(report),
            cert_chain: pki.chain.clone(),
        })
    }
}

fn snp_policy(required_manifest: Option<&RuntimeManifest>) -> PeerPolicy {
    PeerPolicy {
        snp_roots: TestPki::get().roots(),
        attestation: {
            let mut p = AttestationPolicy::production(vec![vec![0x4D; 48]], Default::default());
            p.require_revocation_check = false;
            p.require_tcb_floors = false;
            p
        },
        required_rm_digest: required_manifest.map(RuntimeManifest::digest),
        accept_local: false,
        crls: Vec::new(),
    }
}

#[test]
fn test_snp_identity_verifies_against_injected_root_and_production_policy() {
    let attester = SnpAttester::new(
        PkiSource {
            measurement: [0x4D; 48],
            debug: false,
            vmpl: 0,
        },
        manifest("production"),
    );
    let identity = issue_identity(&attester).expect("issue");
    let peer = verify_peer_certificate(
        &identity.certificate,
        &snp_policy(Some(&manifest("production"))),
    )
    .expect("verify");
    assert_eq!(peer.platform, TeePlatform::AmdSevSnp);
    assert_eq!(peer.measurement, vec![0x4D; 48]);
    assert_eq!(peer.rm_digest, attester.manifest().digest());

    // AMD's real roots do not know the test PKI.
    let mut amd = snp_policy(None);
    amd.snp_roots = bdp_sync_validator::SnpRoots::amd().expect("amd");
    assert!(matches!(
        verify_peer_certificate(&identity.certificate, &amd),
        Err(RaTlsError::Snp(_))
    ));

    // Debug-enabled guest fails the production policy.
    let debug = SnpAttester::new(
        PkiSource {
            measurement: [0x4D; 48],
            debug: true,
            vmpl: 0,
        },
        manifest("production"),
    );
    let debug_id = issue_identity(&debug).expect("issue");
    assert!(matches!(
        verify_peer_certificate(&debug_id.certificate, &snp_policy(None)),
        Err(RaTlsError::Policy(_))
    ));

    // Unknown measurement fails.
    let unknown = SnpAttester::new(
        PkiSource {
            measurement: [0x00; 48],
            debug: false,
            vmpl: 0,
        },
        manifest("production"),
    );
    let unknown_id = issue_identity(&unknown).expect("issue");
    assert!(matches!(
        verify_peer_certificate(&unknown_id.certificate, &snp_policy(None)),
        Err(RaTlsError::Policy(_))
    ));
}

/// A report that is genuine but binds a different TLS key must not be
/// accepted for this certificate.
#[test]
fn test_snp_evidence_transplanted_to_another_certificate_fails_binding() {
    let attester = SnpAttester::new(
        PkiSource {
            measurement: [0x4D; 48],
            debug: false,
            vmpl: 0,
        },
        manifest("production"),
    );
    let honest = issue_identity(&attester).expect("issue");

    // Re-issue a certificate for a NEW key carrying the OLD evidence.
    let key = rcgen::KeyPair::generate().expect("key");
    let mut params =
        rcgen::CertificateParams::new(vec!["bdp-enclave".to_string()]).expect("params");
    params
        .custom_extensions
        .push(rcgen::CustomExtension::from_oid_content(
            bdp_ra_tls::EVIDENCE_EXTENSION_OID,
            honest.evidence.to_bytes(),
        ));
    let transplanted = params.self_signed(&key).expect("cert").der().to_vec();
    assert!(matches!(
        verify_peer_certificate(&transplanted, &snp_policy(None)),
        Err(RaTlsError::BindingMismatch)
    ));
}

#[tokio::test]
async fn test_mutual_handshake_between_two_snp_enclaves() {
    let source = || PkiSource {
        measurement: [0x4D; 48],
        debug: false,
        vmpl: 0,
    };
    let a = SnpAttester::new(source(), manifest("production"));
    let b = SnpAttester::new(source(), manifest("production"));
    let id_a = issue_identity(&a).expect("issue a");
    let id_b = issue_identity(&b).expect("issue b");
    let policy = snp_policy(Some(&manifest("production")));
    let (server_seen, client_seen) = handshake(&id_a, policy.clone(), &id_b, policy)
        .await
        .expect("handshake");
    assert_eq!(server_seen.platform, TeePlatform::AmdSevSnp);
    assert_eq!(client_seen.measurement, vec![0x4D; 48]);
}

/// A member serving the seed `[7; 32]` on `addr`, allowing two connections
/// per source and 2 s per handshake, and a joiner's identity both sides
/// accept. `None` when `addr` cannot be bound here.
async fn key_distribution(addr: &str) -> Option<(u16, TlsIdentity, PeerPolicy)> {
    let mut policy = permissive();
    policy.required_rm_digest = Some(manifest("production").digest());
    let member = issue_identity(&local(1, "production")).expect("issue member");
    let server = KeyDistributionServer::bind(addr, &member, policy.clone(), [7; 32])
        .await
        .ok()?
        .with_join_limits(2, Duration::from_secs(2));
    let port = server.local_addr().expect("addr").port();
    tokio::spawn(server.run());
    let joiner = issue_identity(&local(2, "production")).expect("issue joiner");
    Some((port, joiner, policy))
}

/// The listener's 16 slots are not one source's to take: of 16 idle
/// connections from 127.0.0.1 it keeps two, and a joiner from ::1 is served.
#[tokio::test]
#[allow(clippy::print_stderr)]
async fn test_idle_connections_from_one_source_do_not_block_a_joiner() {
    let Some((port, joiner, policy)) = key_distribution("[::]:0").await else {
        eprintln!("skipped: no dual-stack listener on this host");
        return;
    };
    if TcpStream::connect(("::1", port)).await.is_err() {
        eprintln!("skipped: ::1 is not reachable on this host");
        return;
    }
    let mut idle = Vec::new();
    for _ in 0..16 {
        idle.push(
            TcpStream::connect(("127.0.0.1", port))
                .await
                .expect("connect"),
        );
    }

    // Started at once, well inside the 2 s the idle connections may hold.
    let seed = fetch_seed(
        &format!("[::1]:{port}"),
        &joiner,
        &policy,
        Duration::from_secs(1),
    )
    .await
    .expect("served despite the idle connections");
    assert_eq!(seed, [7; 32]);

    let mut dropped = 0;
    for tcp in &mut idle {
        let mut buf = [0u8; 1];
        if matches!(
            tokio::time::timeout(Duration::from_millis(200), tcp.read(&mut buf)).await,
            Ok(Ok(0) | Err(_))
        ) {
            dropped += 1;
        }
    }
    assert!(
        dropped >= 14,
        "{dropped} of 16 dropped; the source may hold two"
    );
}

/// A client that never starts the handshake loses its slot after the 2 s
/// handshake timeout, not after the 15 s exchange deadline.
#[tokio::test]
async fn test_an_idle_connection_is_dropped_after_the_handshake_timeout() {
    let (port, _, _) = key_distribution("127.0.0.1:0").await.expect("bind");
    let mut tcp = TcpStream::connect(("127.0.0.1", port))
        .await
        .expect("connect");
    let started = std::time::Instant::now();

    let mut buf = [0u8; 1];
    let read = tokio::time::timeout(Duration::from_secs(5), tcp.read(&mut buf))
        .await
        .expect("closed within 5 s");

    assert!(matches!(read, Ok(0) | Err(_)), "{read:?}");
    let elapsed = started.elapsed();
    assert!(
        (Duration::from_millis(1900)..Duration::from_secs(5)).contains(&elapsed),
        "{elapsed:?}"
    );
}

/// A peer whose report was requested below VMPL 0 is refused.
#[test]
fn test_snp_peer_below_vmpl0_is_rejected() {
    let source = PkiSource {
        measurement: [0x4D; 48],
        debug: false,
        vmpl: 1,
    };
    let identity =
        issue_identity(&SnpAttester::new(source, manifest("production"))).expect("issue");
    match verify_peer_certificate(&identity.certificate, &snp_policy(None)) {
        Err(RaTlsError::Policy(v)) => {
            assert_eq!(v, vec![PolicyViolation::VmplNotZero { vmpl: 1 }]);
        }
        other => panic!("a report below VMPL 0 must be rejected: {other:?}"),
    }
}
