//! Verifying a peer's attested certificate.

use x509_cert::der::Decode;
use x509_cert::spki::ObjectIdentifier;

use bdp_sync_prover::attestation::EnclaveType;
use bdp_sync_prover::manifest::RuntimeManifest;
use bdp_sync_prover::TeePlatform;
use bdp_sync_validator::{
    manifest_digest, verify_local_document, verify_snp_report, AttestationPolicy, ManifestFields,
    PolicyBits, ReportFacts, ReportSigningKey, RevocationFacts, SnpRoots, MANIFEST_SCHEMA_VERSION,
};

use crate::{ra_tls_report_data, Evidence, RaTlsError, EVIDENCE_EXTENSION_OID_STR};

/// What a verifier requires of a peer.
#[derive(Debug, Clone)]
pub struct PeerPolicy {
    /// Trusted SEV-SNP roots.
    pub snp_roots: SnpRoots,
    /// Measurement, policy-bit and TCB rules.
    pub attestation: AttestationPolicy,
    /// Require the peer to run exactly this runtime manifest (its digest).
    /// Instances of one deployment share a manifest, so this is how a
    /// member recognises its own deployment.
    pub required_rm_digest: Option<[u8; 32]>,
    /// Accept the software-only Local profile. Development only; a
    /// production policy rejects it through the attestation rules anyway.
    pub accept_local: bool,
    /// AMD CRLs (DER) to consult for a SEV-SNP peer's chain (RFC-0016).
    /// Empty: revocation is not checked for peers, and the attestation
    /// policy must not require it.
    pub crls: Vec<Vec<u8>>,
}

impl PeerPolicy {
    /// Development policy: any measurement, Local accepted, any manifest.
    pub fn permissive() -> Result<Self, RaTlsError> {
        Ok(Self {
            snp_roots: SnpRoots::amd()?,
            attestation: AttestationPolicy::permissive(),
            required_rm_digest: None,
            accept_local: true,
            crls: Vec::new(),
        })
    }
}

/// What was learned about a verified peer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PeerIdentity {
    /// Platform of the peer's report.
    pub platform: TeePlatform,
    /// Peer's software identity.
    pub enclave_type: EnclaveType,
    /// Measurement read out of the verified report.
    pub measurement: Vec<u8>,
    /// Digest of the peer's disclosed manifest.
    pub rm_digest: [u8; 32],
    /// The peer's disclosed manifest.
    pub manifest: RuntimeManifest,
}

/// Verify a peer certificate: parse it, verify the evidence's report
/// against the policy, and check that the report binds this certificate's
/// key and the disclosed manifest.
pub fn verify_peer_certificate(
    cert_der: &[u8],
    policy: &PeerPolicy,
) -> Result<PeerIdentity, RaTlsError> {
    let cert = x509_cert::Certificate::from_der(cert_der)
        .map_err(|e| RaTlsError::Certificate(e.to_string()))?;
    let public_key = cert
        .tbs_certificate
        .subject_public_key_info
        .subject_public_key
        .raw_bytes()
        .to_vec();
    let oid = ObjectIdentifier::new(EVIDENCE_EXTENSION_OID_STR)
        .map_err(|e| RaTlsError::Certificate(e.to_string()))?;
    let evidence_bytes = cert
        .tbs_certificate
        .extensions
        .as_ref()
        .and_then(|exts| exts.iter().find(|e| e.extn_id == oid))
        .map(|e| e.extn_value.as_bytes().to_vec())
        .ok_or(RaTlsError::NoEvidence)?;
    let evidence = Evidence::from_bytes(&evidence_bytes)?;

    // Manifest → digest → the binding this certificate must carry.
    let m = &evidence.manifest;
    let fields = ManifestFields {
        schema_version: MANIFEST_SCHEMA_VERSION,
        provider: &m.provider,
        build_profile: m.build_profile.as_str(),
        effective_base_url: &m.effective_base_url,
        provider_environment: &m.provider_environment,
        bank_identifier_scheme: &m.bank_identifier_scheme,
        credential_id: &m.credential_id,
        sealing_key_is_zero: m.sealing_key_is_zero,
        peer_measurements: &m.peer_measurements,
        srs_digest: &m.srs_digest,
        jurisdiction: &m.jurisdiction,
        upstream_pins: &m.upstream_pins,
        exchange_rate_endpoint: &m.exchange_rate_endpoint,
        exchange_rate_pins: &m.exchange_rate_pins,
        reference_sources: &m.reference_sources,
        max_deviation_bps: m.max_deviation_bps,
        reference_mode: m.reference_mode.as_byte(),
        lookback_days: m.lookback_days,
        fingerprint_genesis_secs: m.fingerprint_genesis_secs,
        fingerprint_day_secs: m.fingerprint_day_secs,
    };
    let rm_digest = manifest_digest(&fields)?;
    let expected_report_data = ra_tls_report_data(&public_key, &rm_digest);

    let mut revocation = RevocationFacts::NotChecked;
    let (report_data, measurement, facts_tcb, facts_bits, chip, local_key) = match evidence.platform
    {
        TeePlatform::AmdSevSnp => {
            let summary =
                verify_snp_report(&evidence.report, &evidence.cert_chain, &policy.snp_roots)?;
            if !policy.crls.is_empty() {
                let check = bdp_sync_validator::check_revocation(
                    &evidence.cert_chain,
                    &policy.crls,
                    std::time::SystemTime::now(),
                )
                .map_err(|e| RaTlsError::Evidence(format!("revocation check: {e}")))?;
                revocation = check.facts;
            }
            (
                summary.report_data,
                summary.measurement,
                summary.platform_tcb,
                summary.policy_bits,
                ChipEvidence {
                    vmpl: Some(summary.vmpl),
                    chip_id: Some(summary.chip_id),
                    cert_chip_id: summary.cert_chip_id,
                    signing_key: Some(summary.signing_key),
                },
                None,
            )
        }
        TeePlatform::Local => {
            if !policy.accept_local {
                return Err(RaTlsError::PlatformRejected(TeePlatform::Local));
            }
            let summary = verify_local_document(&evidence.report, &evidence.enclave_type.version)?;
            (
                summary.report_data,
                summary.measurement,
                Vec::new(),
                // Honest flags of a software enclave: nothing is enforced.
                PolicyBits {
                    debug_enabled: true,
                    migration_enabled: true,
                    smt_enabled: true,
                },
                // A software enclave has no chip and no platform key.
                ChipEvidence::default(),
                Some(summary.signing_key),
            )
        }
        other => return Err(RaTlsError::PlatformRejected(other)),
    };

    if report_data != expected_report_data {
        return Err(RaTlsError::BindingMismatch);
    }
    policy
        .attestation
        .evaluate(&ReportFacts {
            measurement: &measurement,
            platform_tcb: &facts_tcb,
            policy_bits: facts_bits,
            vmpl: chip.vmpl,
            chip_id: chip.chip_id.as_ref().map(|c| &c[..]),
            cert_chip_id: chip.cert_chip_id.as_ref().map(|c| &c[..]),
            signing_key: chip.signing_key,
            revocation,
            local_signing_key: local_key.as_deref(),
        })
        .map_err(RaTlsError::Policy)?;
    if let Some(required) = policy.required_rm_digest {
        if required != rm_digest {
            return Err(RaTlsError::ManifestMismatch {
                required: hex::encode(required),
                actual: hex::encode(rm_digest),
            });
        }
    }

    Ok(PeerIdentity {
        platform: evidence.platform,
        enclave_type: evidence.enclave_type,
        measurement,
        rm_digest,
        manifest: evidence.manifest,
    })
}

/// The chip facts of an SEV-SNP report; all `None` for the Local profile.
#[derive(Default)]
struct ChipEvidence {
    vmpl: Option<u32>,
    chip_id: Option<[u8; 64]>,
    cert_chip_id: Option<[u8; 64]>,
    signing_key: Option<ReportSigningKey>,
}
