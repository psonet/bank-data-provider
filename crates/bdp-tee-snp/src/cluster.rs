//! Boot order with identity continuity (RFC-0009 Stage 3).
//!
//! ```text
//! 1. cache   : unseal the identity cache                    → seed
//! 2. peers   : RA-TLS handshake with each configured member → seed
//! 3. genesis : generate a new seed (a new identity to register)
//! then       : take the IDENTITY report, seal the seed to the cache,
//!              start the key-distribution listener if configured
//! ```
//!
//! A member releases the seed only to a joiner whose certificate proves a
//! measurement in the **peer allow-list** (plus the member's own) and the
//! **same runtime manifest**; the joiner requires the same of the member.
//! The allow-list is part of the manifest, so every verifier downstream
//! sees the admission policy this instance runs with.

use std::sync::Arc;
use std::time::Duration;

use ed25519_dalek::SigningKey;
use rand_core::OsRng;
use sev::firmware::guest::AttestationReport as SnpReport;
use sev::parser::ByteParser;
use tracing::{info, warn};

use bdp_ra_tls::{
    fetch_seed, issue_identity, AttestationPolicy, KeyDistributionServer, PeerPolicy, SnpRoots,
    TlsIdentity,
};
use bdp_sync_prover::manifest::RuntimeManifest;

use crate::seal::{IdentityCache, Sealer};
use crate::{IdentityOrigin, ReportSource, SnpAttester, SnpEnclave, SnpError, ENCLAVE_TYPE_ID};

/// Peer settings of a deployment member.
#[derive(Debug, Clone, Default)]
pub struct ClusterConfig {
    /// Members to ask for the seed, `host:port`, in order.
    pub peers: Vec<String>,
    /// Measurements allowed as peers (own measurement is added).
    pub peer_measurements: Vec<Vec<u8>>,
    /// Where to serve the seed to joiners; `None` distributes nothing.
    pub listen_address: Option<String>,
    /// Per-peer timeout for the join exchange.
    pub join_timeout: Duration,
    /// How long a joiner has to finish the TLS handshake with the listener.
    pub join_handshake_timeout: Duration,
    /// Concurrent connections the listener accepts from one source address.
    pub max_joins_per_source: usize,
    /// Rounds over the peer list before giving up.
    pub join_rounds: u32,
    /// Start a new identity when peers are configured but none answered.
    pub allow_genesis: bool,
    /// TCB floors applied to peers; a policy with none admits no peer.
    pub peer_tcb_floors: std::collections::BTreeMap<String, u32>,
    /// Chip ids no peer may run on.
    pub peer_revoked_chip_ids: Vec<Vec<u8>>,
    /// AMD CRLs (DER) consulted for peers' chains (empty: not checked).
    pub crls: Vec<Vec<u8>>,
}

impl ClusterConfig {
    /// Whether any peer path or listener is configured.
    pub fn is_clustered(&self) -> bool {
        !self.peers.is_empty() || self.listen_address.is_some()
    }
}

/// The result of booting with continuity.
pub struct SnpCluster {
    /// The enclave, with its IDENTITY report taken.
    pub enclave: SnpEnclave,
    /// Where the identity came from.
    pub origin: IdentityOrigin,
    /// The listener to run, when `listen_address` was set.
    pub key_distribution: Option<KeyDistributionServer>,
}

impl std::fmt::Debug for SnpCluster {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SnpCluster")
            .field("enclave", &self.enclave)
            .field("origin", &self.origin)
            .field("key_distribution", &self.key_distribution.is_some())
            .finish()
    }
}

/// Boot: cache → peers → genesis, then report, seal, and listen.
///
/// `roots` are the SNP roots peers must chain to (AMD's in production,
/// injected in tests). The seed a joiner receives is the same secret the
/// member protects in its cache; it exists only in guest memory and inside
/// the RA-TLS session.
/// Run a synchronous boot step — taking a report, which may fetch the
/// VCEK chain from the KDS — without holding a runtime worker.
///
/// On a multi-thread runtime `block_in_place` hands the worker's queue to
/// another thread for the duration; on a current-thread runtime there is
/// no other worker to free, so the step simply runs (boot is sequential
/// and nothing else is scheduled behind it).
fn blocking_boot_step<T>(step: impl FnOnce() -> T) -> T {
    use tokio::runtime::{Handle, RuntimeFlavor};

    match Handle::try_current() {
        Ok(handle) if handle.runtime_flavor() == RuntimeFlavor::MultiThread => {
            tokio::task::block_in_place(step)
        }
        _ => step(),
    }
}

pub async fn boot_cluster<S>(
    source: S,
    sealer: &dyn Sealer,
    cache: Option<&IdentityCache>,
    manifest: RuntimeManifest,
    cluster: &ClusterConfig,
    roots: SnpRoots,
) -> Result<SnpCluster, SnpError>
where
    S: ReportSource + Clone + 'static,
{
    // 1. Cache.
    let mut seed: Option<([u8; 32], IdentityOrigin)> = None;
    if let Some(cache) = cache {
        match cache.load(sealer, ENCLAVE_TYPE_ID) {
            Ok(Some(s)) => {
                info!(path = %cache.path().display(), "enclave identity restored from the sealed cache");
                seed = Some((s, IdentityOrigin::RestoredFromCache));
            }
            Ok(None) => info!(path = %cache.path().display(), "no sealed identity cache"),
            Err(e) => {
                warn!(path = %cache.path().display(), error = %e, "sealed identity cache unusable")
            }
        }
    }

    // The RA-TLS identity is needed both to join and to serve; issue it once.
    let tls_identity = if cluster.is_clustered() {
        let attester = SnpAttester::new(source.clone(), manifest.clone());
        Some(
            blocking_boot_step(|| issue_identity(&attester))
                .map_err(|e| SnpError::Peer(e.to_string()))?,
        )
    } else {
        None
    };
    let policy = match &tls_identity {
        Some(id) => Some(peer_policy(id, &manifest, cluster, roots)?),
        None => None,
    };

    // 2. Peers: several rounds with backoff, since during a rolling restart
    //    the peers are often still booting themselves.
    if seed.is_none() && !cluster.peers.is_empty() {
        let (identity, policy) = (
            tls_identity.as_ref().expect("issued when clustered"),
            policy.as_ref().expect("built when clustered"),
        );
        'rounds: for round in 0..cluster.join_rounds.max(1) {
            for peer in &cluster.peers {
                match fetch_seed(peer, identity, policy, cluster.join_timeout).await {
                    Ok(s) => {
                        seed = Some((s, IdentityOrigin::ReceivedFromPeer));
                        break 'rounds;
                    }
                    Err(e) => {
                        warn!(peer, round = round + 1, error = %e, "could not obtain the enclave key from peer")
                    }
                }
            }
            if round + 1 < cluster.join_rounds {
                let wait = Duration::from_millis(500u64 << round.min(5));
                tokio::time::sleep(wait).await;
            }
        }
        // 3a. Peers configured, none answered: a new identity here would fork
        //     the deployment (and, with the store key derived from the seed,
        //     leave this node unable to read any existing consent). Refuse
        //     unless the operator said otherwise.
        if seed.is_none() && !cluster.allow_genesis {
            return Err(SnpError::Peer(format!(
                "none of the {} configured peers provided the enclave key after {} rounds; \
                 refusing to start a new deployment identity (set tee.snp.allow_genesis = true \
                 to create one deliberately)",
                cluster.peers.len(),
                cluster.join_rounds.max(1)
            )));
        }
    }

    // 3. Genesis.
    let (seed, origin) = seed.unwrap_or_else(|| {
        warn!("no cached or peer-provided enclave key: generating a NEW deployment identity");
        (
            SigningKey::generate(&mut OsRng).to_bytes(),
            IdentityOrigin::Generated,
        )
    });

    let enclave = blocking_boot_step(|| {
        SnpEnclave::with_signing_key(&source, manifest, SigningKey::from_bytes(&seed))
    })?;
    if let Some(cache) = cache {
        if origin != IdentityOrigin::RestoredFromCache {
            cache.store(sealer, ENCLAVE_TYPE_ID, &seed)?;
            info!(path = %cache.path().display(), "enclave identity sealed to cache");
        }
    }

    let key_distribution = match (&cluster.listen_address, &tls_identity, &policy) {
        (Some(addr), Some(identity), Some(policy)) => {
            let server = KeyDistributionServer::bind(addr, identity, policy.clone(), seed)
                .await
                .map_err(|e| SnpError::Peer(e.to_string()))?
                .with_join_limits(cluster.max_joins_per_source, cluster.join_handshake_timeout);
            info!(addr = ?server.local_addr(), "key distribution listener ready");
            Some(server)
        }
        _ => None,
    };

    Ok(SnpCluster {
        enclave,
        origin,
        key_distribution,
    })
}

/// The policy both roles apply to each other: measurement in the allow-list
/// (or our own), production guest policy, identical manifest.
fn peer_policy(
    identity: &TlsIdentity,
    manifest: &RuntimeManifest,
    cluster: &ClusterConfig,
    roots: SnpRoots,
) -> Result<PeerPolicy, SnpError> {
    let own = SnpReport::from_bytes(&identity.evidence.report)
        .map_err(|e| SnpError::MalformedReport(e.to_string()))?;
    let mut allowed = cluster.peer_measurements.clone();
    let own_measurement = own.measurement.to_vec();
    if !allowed.contains(&own_measurement) {
        allowed.push(own_measurement);
    }
    Ok(PeerPolicy {
        snp_roots: roots,
        attestation: {
            let mut policy =
                AttestationPolicy::production(allowed, cluster.peer_tcb_floors.clone());
            policy.revoked_chip_ids = cluster.peer_revoked_chip_ids.clone();
            policy
        },
        required_rm_digest: Some(manifest.digest()),
        accept_local: false,
        crls: cluster.crls.clone(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::seal::test_support::FakeSealer;
    use crate::seal::SealFlags;
    use crate::RawSnpReport;
    use bdp_sync_prover::manifest::BuildProfile;
    use bdp_sync_prover::EnclaveOperations;
    use bdp_sync_validator::test_pki::{unsigned_report, TestPki, TEST_HW_ID};

    /// Reports signed by the generated PKI, for a guest with `measurement`.
    #[derive(Clone)]
    struct PkiSource {
        measurement: [u8; 48],
    }

    impl ReportSource for PkiSource {
        fn identity_report(&self, report_data: [u8; 64]) -> Result<RawSnpReport, SnpError> {
            let pki = TestPki::get();
            Ok(RawSnpReport {
                report: pki.sign_report(unsigned_report(report_data, self.measurement, false, 21)),
                cert_chain: pki.chain.clone(),
            })
        }
    }

    fn manifest(peer_measurements: Vec<Vec<u8>>) -> RuntimeManifest {
        RuntimeManifest {
            provider: "teller".into(),
            build_profile: BuildProfile::Release,
            effective_base_url: "https://api.teller.io".into(),
            provider_environment: "production".into(),
            bank_identifier_scheme: "aba".into(),
            credential_id: "app".into(),
            sealing_key_is_zero: false,
            peer_measurements,
            srs_digest: [0u8; 32],
            jurisdiction: String::new(),
            upstream_pins: Vec::new(),
            exchange_rate_endpoint: String::new(),
            exchange_rate_pins: Vec::new(),
            reference_sources: Vec::new(),
            max_deviation_bps: 500,
            reference_mode: bdp_sync_prover::manifest::ReferenceMode::Warn,
            lookback_days: 10,
            fingerprint_genesis_secs: 1_767_225_600,
            fingerprint_day_secs: 86_400,
        }
    }

    const M_A: [u8; 48] = [0xA1; 48];
    const M_B: [u8; 48] = [0xB2; 48];
    const M_C: [u8; 48] = [0xC3; 48];

    fn member_config(listen: bool, allowed: &[[u8; 48]], peers: Vec<String>) -> ClusterConfig {
        ClusterConfig {
            peers,
            peer_measurements: allowed.iter().map(|m| m.to_vec()).collect(),
            listen_address: listen.then(|| "127.0.0.1:0".to_string()),
            join_timeout: Duration::from_secs(5),
            join_handshake_timeout: bdp_ra_tls::DEFAULT_HANDSHAKE_TIMEOUT,
            max_joins_per_source: bdp_ra_tls::DEFAULT_MAX_JOINS_PER_SOURCE,
            join_rounds: 1,
            allow_genesis: true,
            peer_tcb_floors: [("snp".to_string(), 21)].into(),
            peer_revoked_chip_ids: Vec::new(),
            crls: vec![TestPki::get().crl(&[])],
        }
    }

    #[tokio::test]
    async fn test_joiner_receives_the_members_identity_and_unlisted_joiner_is_refused() {
        let roots = TestPki::get().roots();
        // Every member of the deployment runs the same manifest, whose
        // peer allow-list names A and B (not C).
        let allowed = [M_A, M_B];
        let m = manifest(allowed.iter().map(|x| x.to_vec()).collect());

        // A: genesis, serves the key.
        let a = boot_cluster(
            PkiSource { measurement: M_A },
            &FakeSealer::new(1, 1),
            None,
            m.clone(),
            &member_config(true, &allowed, vec![]),
            roots.clone(),
        )
        .await
        .expect("boot A");
        assert_eq!(a.origin, IdentityOrigin::Generated);
        let server = a.key_distribution.expect("listener");
        let addr = server.local_addr().expect("addr").to_string();
        tokio::spawn(server.run());

        // B: joins A and ends up with the same identity.
        let b = boot_cluster(
            PkiSource { measurement: M_B },
            &FakeSealer::new(2, 2),
            None,
            m.clone(),
            &member_config(false, &allowed, vec![addr.clone()]),
            roots.clone(),
        )
        .await
        .expect("boot B");
        assert_eq!(b.origin, IdentityOrigin::ReceivedFromPeer);
        assert_eq!(b.enclave.public_key(), a.enclave.public_key());
        // Distinct hardware reports, one enclave key: each binds the shared
        // key with its own measurement.
        assert_ne!(
            b.enclave.identity_report().report,
            a.enclave.identity_report().report
        );

        // C: not in the allow-list → refused → its own genesis.
        let c = boot_cluster(
            PkiSource { measurement: M_C },
            &FakeSealer::new(3, 3),
            None,
            m.clone(),
            &member_config(false, &allowed, vec![addr.clone()]),
            roots.clone(),
        )
        .await
        .expect("boot C");
        assert_eq!(c.origin, IdentityOrigin::Generated);
        assert_ne!(c.enclave.public_key(), a.enclave.public_key());

        // D: listed measurement but a different manifest → refused.
        let other = manifest(vec![M_A.to_vec(), M_B.to_vec()]);
        let other = RuntimeManifest {
            provider_environment: "sandbox".into(),
            ..other
        };
        let d = boot_cluster(
            PkiSource { measurement: M_B },
            &FakeSealer::new(4, 4),
            None,
            other,
            &member_config(false, &allowed, vec![addr]),
            roots,
        )
        .await
        .expect("boot D");
        assert_eq!(d.origin, IdentityOrigin::Generated);
        assert_ne!(d.enclave.public_key(), a.enclave.public_key());
    }

    /// The member holds every joiner to its floors and revoked chip ids: the
    /// member's own policy names the violation, and the join fails over it.
    #[tokio::test]
    async fn test_a_joiner_below_the_floor_or_on_a_revoked_chip_is_refused() {
        use bdp_sync_validator::PolicyViolation;

        let roots = TestPki::get().roots();
        let allowed = [M_A, M_B];
        let m = manifest(allowed.iter().map(|x| x.to_vec()).collect());
        let joiner = issue_identity(&SnpAttester::new(PkiSource { measurement: M_B }, m.clone()))
            .expect("joiner identity");
        let member = issue_identity(&SnpAttester::new(PkiSource { measurement: M_A }, m.clone()))
            .expect("member identity");

        // The test PKI's reports carry SNP security version 21.
        let mut at_floor = member_config(true, &allowed, vec![]);
        at_floor.peer_tcb_floors = [("snp".to_string(), 21)].into();
        let mut above_joiner = member_config(true, &allowed, vec![]);
        above_joiner.peer_tcb_floors = [("snp".to_string(), 22)].into();
        let mut revoking = member_config(true, &allowed, vec![]);
        revoking.peer_revoked_chip_ids = vec![TEST_HW_ID.to_vec()];

        let cases = [
            (at_floor, None),
            (
                above_joiner,
                Some(PolicyViolation::TcbBelowFloor {
                    component: "snp".into(),
                    floor: 22,
                    actual: 21,
                }),
            ),
            (
                revoking,
                Some(PolicyViolation::ChipRevoked {
                    chip_id: TEST_HW_ID.to_vec(),
                }),
            ),
        ];
        for (member_cfg, refusal) in cases {
            let policy = peer_policy(&member, &m, &member_cfg, roots.clone()).expect("policy");
            match (
                bdp_ra_tls::verify_peer_certificate(&joiner.certificate, &policy),
                &refusal,
            ) {
                (Ok(_), None) => {}
                (Err(bdp_ra_tls::RaTlsError::Policy(v)), Some(expected)) => {
                    assert_eq!(&v, &vec![expected.clone()]);
                }
                (other, _) => panic!("{refusal:?}: {other:?}"),
            }

            let a = boot_cluster(
                PkiSource { measurement: M_A },
                &FakeSealer::new(1, 1),
                None,
                m.clone(),
                &member_cfg,
                roots.clone(),
            )
            .await
            .expect("boot A");
            let server = a.key_distribution.expect("listener");
            let addr = server.local_addr().expect("addr").to_string();
            tokio::spawn(server.run());
            let b = boot_cluster(
                PkiSource { measurement: M_B },
                &FakeSealer::new(2, 2),
                None,
                m.clone(),
                &member_config(false, &allowed, vec![addr]),
                roots.clone(),
            )
            .await
            .expect("boot B");
            if refusal.is_none() {
                assert_eq!(b.origin, IdentityOrigin::ReceivedFromPeer);
                assert_eq!(b.enclave.public_key(), a.enclave.public_key());
            } else {
                assert_eq!(b.origin, IdentityOrigin::Generated);
                assert_ne!(b.enclave.public_key(), a.enclave.public_key());
            }
        }
    }

    /// Peers configured, none reachable: the boot refuses to mint a new
    /// identity unless told to (stack review, RFC-0009).
    #[tokio::test]
    async fn test_unreachable_peers_do_not_fall_through_to_genesis() {
        let roots = TestPki::get().roots();
        let allowed = [M_A];
        let m = manifest(allowed.iter().map(|x| x.to_vec()).collect());
        let mut cfg = member_config(false, &allowed, vec!["127.0.0.1:1".to_string()]);
        cfg.join_timeout = Duration::from_millis(500);
        cfg.allow_genesis = false;
        let err = boot_cluster(
            PkiSource { measurement: M_A },
            &FakeSealer::new(1, 1),
            None,
            m.clone(),
            &cfg,
            roots.clone(),
        )
        .await
        .err()
        .expect("no peer answered: refuse");
        assert!(
            matches!(err, SnpError::Peer(ref msg) if msg.contains("refusing to start a new deployment identity")),
            "{err}"
        );
        // The operator's explicit choice.
        cfg.allow_genesis = true;
        let booted = boot_cluster(
            PkiSource { measurement: M_A },
            &FakeSealer::new(1, 1),
            None,
            m,
            &cfg,
            roots,
        )
        .await
        .expect("genesis allowed");
        assert_eq!(booted.origin, IdentityOrigin::Generated);
    }

    #[tokio::test]
    async fn test_cache_wins_over_peers_and_a_joiner_seals_what_it_received() {
        let roots = TestPki::get().roots();
        let allowed = [M_A, M_B];
        let m = manifest(allowed.iter().map(|x| x.to_vec()).collect());
        let dir = std::env::temp_dir().join(format!("bdp-cluster-{}", std::process::id()));
        std::fs::create_dir_all(&dir).expect("tmp");

        let a = boot_cluster(
            PkiSource { measurement: M_A },
            &FakeSealer::new(1, 1),
            None,
            m.clone(),
            &member_config(true, &allowed, vec![]),
            roots.clone(),
        )
        .await
        .expect("boot A");
        let server = a.key_distribution.expect("listener");
        let addr = server.local_addr().expect("addr").to_string();
        tokio::spawn(server.run());

        // B joins and seals the received seed to its cache.
        let cache_b = IdentityCache::new(dir.join("b.seal"), SealFlags::default());
        let _ = std::fs::remove_file(cache_b.path());
        let sealer_b = FakeSealer::new(2, 2);
        let b = boot_cluster(
            PkiSource { measurement: M_B },
            &sealer_b,
            Some(&cache_b),
            m.clone(),
            &member_config(false, &allowed, vec![addr]),
            roots.clone(),
        )
        .await
        .expect("boot B");
        assert_eq!(b.origin, IdentityOrigin::ReceivedFromPeer);
        assert!(cache_b.path().exists());

        // B restarts with its peer list pointing nowhere: the cache wins and
        // no peer is contacted.
        let b2 = boot_cluster(
            PkiSource { measurement: M_B },
            &sealer_b,
            Some(&cache_b),
            m,
            &member_config(false, &allowed, vec!["127.0.0.1:1".to_string()]),
            roots,
        )
        .await
        .expect("boot B2");
        assert_eq!(b2.origin, IdentityOrigin::RestoredFromCache);
        assert_eq!(b2.enclave.public_key(), a.enclave.public_key());
        let _ = std::fs::remove_dir_all(&dir);
    }
}
