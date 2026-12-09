//! TEE attestation types (RFC-0004, RFC-0008).
//!
//! Domain-level attestation types used throughout the prover pipeline.
//! [`AttestationReport`] is the **abstract attestation contract** of the
//! design (§4.0): a platform-neutral view that every hardware profile maps
//! its native report onto, so verifiers check one shape. The raw
//! platform-specific document travels in `report`.

use std::fmt::Debug;

use bdp_seal_codec::claim::REFERRER_LEN;
use bdp_seal_codec::epoch_entry::SignedEpochEntry;
use bdp_seal_codec::reference::ReferenceEvidence;
use bdp_sync_commitment::BatchCommitment;
use chrono::{DateTime, Utc};
use sha2::{Digest, Sha256};

use crate::manifest::RuntimeManifest;
use crate::registration::DeploymentRegistration;

// ── TeePlatform ──────────────────────────────────────────────────────────

/// TEE platform that produced an attestation report.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum TeePlatform {
    AwsNitro = 1,
    IntelTdx = 2,
    IntelSgx = 3,
    AmdSevSnp = 4,
    /// Local/development mode — self-signed, no hardware root of trust.
    Local = 255,
}

// ── EnclaveType ──────────────────────────────────────────────────────────

/// Identifies the software implementation running inside a TEE.
///
/// While [`TeePlatform`] identifies the *hardware* (AWS Nitro, Intel TDX,
/// etc.), `EnclaveType` identifies the *software* — which binary, at
/// which version, produced this attestation.  A verifier uses the
/// `(platform, enclave_type)` pair to dispatch verification logic and
/// look up expected measurements.
///
/// # Convention
///
/// - `id` — the crate name, e.g. `"bdp-tee-local"`.
///   Must be stable across releases (rename = new type).
/// - `version` — semantic version of the enclave crate, e.g. `"0.1.0"`.
///   The verifier can use this to select the expected measurement,
///   since the measurement changes with each release.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct EnclaveType {
    /// Unique identifier for this enclave implementation.
    pub id: String,
    /// Semantic version of the enclave implementation.
    pub version: String,
}

impl std::fmt::Display for EnclaveType {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}@{}", self.id, self.version)
    }
}

// ── TcbComponent ─────────────────────────────────────────────────────────

/// One versioned component of the platform's trusted computing base.
///
/// Profile-neutral: SEV-SNP reports `bootloader`, `tee`, `snp`, `microcode`;
/// TDX would report its module and SEAM SVNs. Verifier policies set a
/// floor per named component (design §4.3).
#[derive(Debug, Clone, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
pub struct TcbComponent {
    /// Component name, e.g. `"microcode"`.
    pub name: String,
    /// Security version number of the component.
    pub version: u32,
}

// ── PolicyFlags ──────────────────────────────────────────────────────────

/// Guest policy bits a verifier must check (design §4.3).
///
/// Each flag states what the launch policy **permits**; a production
/// verifier requires `debug_enabled == false` and
/// `migration_enabled == false`, and decides `smt_enabled` per policy.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct PolicyFlags {
    /// Debugging of the guest is permitted (`DEBUG` on SNP).
    pub debug_enabled: bool,
    /// Migration by a migration agent is permitted (`MIGRATE_MA` on SNP).
    pub migration_enabled: bool,
    /// Simultaneous multithreading is permitted (`SMT` on SNP).
    pub smt_enabled: bool,
}

impl PolicyFlags {
    /// The honest flags of a software-only enclave: everything permitted,
    /// because nothing is enforced.
    pub const LOCAL_DEVELOPMENT: Self = Self {
        debug_enabled: true,
        migration_enabled: true,
        smt_enabled: true,
    };
}

// ── AttestationReport ────────────────────────────────────────────────────

/// The abstract attestation contract (design §4.0), one report per boot.
///
/// The `report` field contains the raw platform-specific attestation
/// document (for the Local profile a CBOR COSE_Sign1; for SEV-SNP the
/// 1184-byte `ATTESTATION_REPORT`). The remaining fields are the
/// platform-neutral extractions every verifier checks.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AttestationReport {
    /// Platform that produced this report.
    pub platform: TeePlatform,
    /// Software implementation that produced this report.
    pub enclave_type: EnclaveType,
    /// Raw platform-specific attestation document.
    pub report: Vec<u8>,
    /// Hash of the launched code: the 48-byte SNP launch measurement, or
    /// for the Local profile the 32-byte `SHA-256("{id}-v{version}")`.
    pub measurement: Vec<u8>,
    /// Firmware / microcode security versions the report was taken under.
    pub platform_tcb: Vec<TcbComponent>,
    /// Guest launch policy flags.
    pub policy_bits: PolicyFlags,
    /// The IDENTITY binding of [`crate::identity::identity_report_data`]:
    /// `SHA-512(DST ‖ 0x01 ‖ enclave_pk ‖ rm_digest)`.
    pub report_data: [u8; 64],
    /// Certificates rooting the report to the platform vendor, DER
    /// encoded, leaf first (SNP: VCEK → ASK → ARK). Empty for the Local
    /// profile.
    pub cert_chain: Vec<Vec<u8>>,
}

// ── AttestedBatchCommitment ──────────────────────────────────────────────

/// One claim pool's seal (RFC-0015): the facts the committee certified for
/// the pool, as the enclave verified them. Not signed by the enclave on its
/// own: the sync's [`BatchSettlement`] signs the totals of all its seals,
/// and a verifier recomputes `seal_id` from the fields here.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BatchSeal {
    /// This pool's seal id,
    /// [`bdp_seal_codec::settlement::seal_id`] over the settlement's
    /// context and sequence and this seal's pool, count and fold.
    pub seal_id: Vec<u8>,
    /// How many **distinct fingerprints** the pool claimed under the
    /// context: what the enclave tallied, what the fingerprint service
    /// checked against its finalized claims, and what the committee's
    /// handle certified.
    pub count: u64,
    /// The fold of those fingerprints under the context (RFC-0015): the
    /// one aggregate a reader can recompute from the claimed records and
    /// compare with what the committee certified.
    pub f_fold: [u8; 32],
    /// The claim pool the batch was accumulated in: the key epoch every
    /// record it certifies was claimed under, the epoch whose calendar
    /// week the records settled in, and the epoch whose committee key
    /// certified the batch (RFC-0019: each pool is certified under its own
    /// epoch's attestation key).
    pub pool_epoch: u32,
    /// The committee key the enclave verified the handle under, as the
    /// fingerprint service delivered it with the seal (BLS12-381 G2,
    /// compressed): `PK_att(pool_epoch)`. Whether it is the committee's
    /// real key is L2's check against the committee's epoch directory.
    pub fs_group_key: Vec<u8>,
    /// The RFC 9380 hash-to-curve tag that key was used with, likewise as
    /// delivered. It says how the handle signature was checked, which the
    /// enclave states and a reader takes as such.
    pub handle_dst: String,
    /// The pool epoch's directory entry — the canonical statement that
    /// `fs_group_key` is the committee's key for `pool_epoch`, and the
    /// previous committee's signature over it — checked in the enclave to
    /// name exactly `fs_group_key` and the handle's tag for `pool_epoch`,
    /// and carried for L2 to verify against its epoch chain. `None` when
    /// the committee delivered none.
    pub epoch_entry: Option<SignedEpochEntry>,
}

/// A sync's settlement (RFC-0015): the enclave's one signature over the
/// totals of every pool it sealed. L2 checks the seals add up to these
/// totals and settles the context once, under `settlement_id`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BatchSettlement {
    /// The deduplication context every seal of the sync was made under.
    pub context: [u8; 32],
    /// [`bdp_seal_codec::settlement::settlement_id`] over `context` and the
    /// commitment's sequence: what L2 records against `context`.
    pub settlement_id: [u8; 32],
    /// ISO 4217 numeric currency code of the batch total: the request's
    /// settlement currency.
    pub currency: u16,
    /// Whole units of the batch total over every sealed pool.
    pub units: u64,
    /// Atto units of the batch total.
    pub atto: u64,
    /// The worldwide day (`YYYYMMDD`) the request named (RFC-0019): the
    /// day the enclave checked the sync's window and cursor against.
    pub worldwide_day: u64,
    /// The sum of the seals' counts.
    pub count: u64,
    /// The sum of the seals' folds in the BN254 scalar field.
    pub f_fold: [u8; 32],
    /// Ed25519 under the enclave key, tag 0x12, over
    /// [`crate::identity::SettlementPayload`].
    pub settle_sig: Vec<u8>,
    /// The referrer the request named (RFC-0023), `None` when it named none.
    pub referrer: Option<[u8; REFERRER_LEN]>,
    /// Ed25519 under the enclave key, tag 0x1A, over
    /// [`crate::identity::SettlementClaimPayload`] (RFC-0023).
    pub claim_sig: Vec<u8>,
}

/// Batch commitment enriched with the enclave's identity and signature.
///
/// Wraps the commitment summary from the tree layer and adds the boot
/// IDENTITY report, the enclave's Ed25519 public key, the manifest digest
/// that report binds, the sync timestamp, and the SYNC_COMMITMENT
/// signature over all session-level facts (RFC-0008). This is the
/// `Summary` type produced by the prover pipeline stage.
#[derive(Debug, Clone)]
pub struct AttestedBatchCommitment<R: AsRef<[u8]> + Clone + Debug + Send + Sync> {
    /// Inner batch commitment (cursor, roots, transaction count).
    pub batch: BatchCommitment<R>,
    /// The seal of every claim pool this sync settles (RFC-0015), in
    /// ascending `pool_epoch`; empty when the deployment proposes no seals
    /// or the committee certified none of them.
    pub seals: Vec<BatchSeal>,
    /// The enclave's settlement over `seals`; `Some` exactly when `seals`
    /// is not empty.
    pub settlement: Option<BatchSettlement>,
    /// The boot IDENTITY report binding `enclave_public_key` and
    /// `rm_digest` to the measured binary. Identical for every sync of a
    /// boot.
    pub attestation: AttestationReport,
    /// Ed25519 public key of the enclave signing key.
    pub enclave_public_key: [u8; 32],
    /// The runtime manifest the enclave booted with, disclosed in cleartext
    /// so a verifier can recompute `rm_digest` and apply a source policy.
    pub runtime_manifest: RuntimeManifest,
    /// Digest of the runtime manifest bound in `attestation.report_data`.
    pub rm_digest: [u8; 32],
    /// Timestamp when the sync session completed.
    pub sync_timestamp: DateTime<Utc>,
    /// Ed25519 signature under [`crate::identity::SigningTag::SyncCommitment`]
    /// over the session context and [`crate::identity::CommitmentPayload`].
    pub commitment_signature: Vec<u8>,
    /// The attester root's certification of `enclave_public_key`, if this
    /// deployment is registered (design §2.2). `None` for an unregistered
    /// deployment; verifiers decide whether that is acceptable.
    pub deployment_registration: Option<DeploymentRegistration>,
    /// The central-bank rows and certificates this sync's reference checks
    /// used (RFC-0018), handed up by the exchange-rate stage with its final
    /// page. `None` when the session checked nothing or the check is
    /// disabled. Its canonical digest is the trailing field of the signed
    /// `SYNC_COMMITMENT` payload (`NO_REFERENCE_EVIDENCE` when `None`), so
    /// a verifier recomputes it from what the wire discloses.
    pub reference_evidence: Option<ReferenceEvidence>,
}

// ── CommitmentSummary ────────────────────────────────────────────────────

/// What the prover needs from the summary of the stage below it: the batch
/// commitment, and whatever sync facts a stage in between added.
///
/// The commitment stage's summary is a bare [`BatchCommitment`]; a stage
/// above it that has facts of its own for the prover to attest (the
/// exchange-rate stage's reference evidence, RFC-0018) wraps the summary
/// it receives and implements this for the wrapper, so the prover reads
/// both without knowing which stages sit between.
pub trait CommitmentSummary: Send {
    /// The commitment root type.
    type Root: AsRef<[u8]> + Clone + Debug + Send + Sync + 'static;

    /// The batch commitment and the reference evidence, if a stage
    /// supplied one.
    fn into_parts(self) -> (BatchCommitment<Self::Root>, Option<ReferenceEvidence>);
}

impl<R: AsRef<[u8]> + Clone + Debug + Send + Sync + 'static> CommitmentSummary
    for BatchCommitment<R>
{
    type Root = R;

    fn into_parts(self) -> (BatchCommitment<R>, Option<ReferenceEvidence>) {
        (self, None)
    }
}

// ── IdentityRequest ──────────────────────────────────────────────────────

/// What an enclave writes at boot for the operator to sign a registration
/// from (`tee.identity_request_file`; `cli attester sign --identity-request`).
///
/// It carries the whole attestation document, not just the values the
/// registration covers: the signer verifies the report binds this
/// `enclave_public_key` and `rm_digest` and reads the measurement out of
/// the verified document before it signs anything (stack review, decision
/// 3: a registration is backed by a verified attestation, not by the
/// attester's word alone).
///
/// `runtime_manifest` is the canonical [`RuntimeManifest`] encoding the
/// enclave booted with: the bytes `rm_digest` is the SHA-256 of, and what
/// the on-chain `EnclaveRegistry.register` transaction submits so the
/// contract can recompute the digest itself. [`Self::from_json`] refuses a
/// document whose manifest does not hash to its `rm_digest`; a document
/// without the field comes from an enclave that predates it and still
/// serves `cli attester sign`.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct IdentityRequest {
    /// `local` or `snp`.
    pub platform: String,
    pub enclave_type_id: String,
    pub enclave_type_version: String,
    /// Hex.
    pub enclave_public_key: String,
    /// Hex.
    pub rm_digest: String,
    /// Hex, as the enclave read it; the signer re-derives it.
    pub measurement: String,
    /// The attestation document, hex.
    pub report: String,
    /// DER certificates, hex, leaf first (SNP only).
    pub cert_chain: Vec<String>,
    /// TCB components as the report states them (SNP only).
    pub platform_tcb: Vec<TcbComponent>,
    /// The canonical runtime manifest bytes, hex (`SHA-256` of them is
    /// `rm_digest`). Absent in documents written before the field existed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub runtime_manifest: Option<String>,
    /// `Ed25519(DST ‖ 0x15 ‖ attester_address)` under the enclave key, hex —
    /// the enclave's consent to the attester it is configured under
    /// (`fingerprint.attester`). It is what makes the signed registration a
    /// version-2 payload, which L2 requires once the registry's floor is
    /// raised. Absent when the deployment is not configured for an attester,
    /// and in documents written before the field existed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub attester_binding: Option<String>,
}

/// Why an identity request document was refused.
#[derive(Debug, thiserror::Error)]
pub enum IdentityRequestError {
    /// Not the JSON shape of [`IdentityRequest`].
    #[error("not an identity request: {0}")]
    Json(#[from] serde_json::Error),
    /// `runtime_manifest` is present but not hex.
    #[error("identity request runtime_manifest is not hex: {0}")]
    ManifestHex(hex::FromHexError),
    /// `attester_binding` is present but not hex.
    #[error("identity request attester_binding is not hex: {0}")]
    AttesterBindingHex(hex::FromHexError),
    /// `attester_binding` is present but not a 64-byte Ed25519 signature.
    #[error("identity request attester_binding is {0} bytes, expected 64")]
    AttesterBindingLength(usize),
    /// `rm_digest` is not hex, so the manifest cannot be checked against it.
    #[error("identity request rm_digest is not hex: {0}")]
    DigestHex(hex::FromHexError),
    /// `runtime_manifest` does not hash to `rm_digest`: the two fields
    /// describe different manifests, so neither can be trusted.
    #[error("identity request runtime_manifest hashes to {actual}, but rm_digest is {claimed}")]
    ManifestDigestMismatch { claimed: String, actual: String },
}

impl IdentityRequest {
    /// Build the document for `enclave`, signing the attester binding when the
    /// deployment is configured for one.
    ///
    /// The signature is taken here rather than by the operator's signer
    /// because only the enclave holds the key: an address the enclave never
    /// saw cannot acquire one later.
    pub fn from_enclave(
        enclave: &dyn crate::enclave::EnclaveOperations,
        attester: Option<&bdp_seal_codec::address::AttesterAddress>,
    ) -> Self {
        let report = enclave.identity_report();
        let attester_binding = attester.and_then(|a: &bdp_seal_codec::address::AttesterAddress| {
            enclave
                .sign_tagged(crate::identity::SigningTag::AttesterBinding, a.as_bytes())
                .ok()
                .map(hex::encode)
        });
        Self {
            platform: match report.platform {
                TeePlatform::Local => "local".to_string(),
                TeePlatform::AmdSevSnp => "snp".to_string(),
                other => format!("{other:?}").to_lowercase(),
            },
            enclave_type_id: report.enclave_type.id.clone(),
            enclave_type_version: report.enclave_type.version.clone(),
            enclave_public_key: hex::encode(enclave.public_key()),
            rm_digest: hex::encode(enclave.rm_digest()),
            measurement: hex::encode(&report.measurement),
            report: hex::encode(&report.report),
            cert_chain: report.cert_chain.iter().map(hex::encode).collect(),
            platform_tcb: report.platform_tcb.clone(),
            runtime_manifest: Some(hex::encode(enclave.runtime_manifest().canonical_bytes())),
            attester_binding,
        }
    }

    /// The 64-byte enclave binding, decoded; `None` when the document carries
    /// none. A present-but-malformed field is an error, never a silent `None`:
    /// it would otherwise downgrade the registration to version 1.
    pub fn attester_binding_bytes(&self) -> Result<Option<[u8; 64]>, IdentityRequestError> {
        let Some(hexstr) = &self.attester_binding else {
            return Ok(None);
        };
        let bytes = hex::decode(hexstr.trim_start_matches("0x"))
            .map_err(IdentityRequestError::AttesterBindingHex)?;
        <[u8; 64]>::try_from(bytes.as_slice())
            .map(Some)
            .map_err(|_| IdentityRequestError::AttesterBindingLength(bytes.len()))
    }

    pub fn to_json(&self) -> String {
        serde_json::to_string_pretty(self).expect("identity request serializes")
    }

    /// Parse a document and cross-check its `runtime_manifest` against
    /// `rm_digest` when it carries one.
    ///
    /// The check catches a document assembled from two boots; it does not
    /// make either value trustworthy. A verifier still re-derives the
    /// digest from the manifest fields on the wire, and the signer still
    /// verifies the attestation document binds `rm_digest`.
    pub fn from_json(text: &str) -> Result<Self, IdentityRequestError> {
        let request: Self = serde_json::from_str(text)?;
        request.runtime_manifest_bytes()?;
        Ok(request)
    }

    /// The canonical manifest bytes, decoded and checked against
    /// `rm_digest`; `None` when the document carries no manifest. Both
    /// fields are decoded as the CLI decodes them (`0x` prefix and
    /// surrounding whitespace tolerated) and compared as bytes.
    pub fn runtime_manifest_bytes(&self) -> Result<Option<Vec<u8>>, IdentityRequestError> {
        let Some(text) = &self.runtime_manifest else {
            return Ok(None);
        };
        let bytes = bdp_misc::decode_hex0x(text).map_err(IdentityRequestError::ManifestHex)?;
        let claimed =
            bdp_misc::decode_hex0x(&self.rm_digest).map_err(IdentityRequestError::DigestHex)?;
        let actual = Sha256::digest(&bytes);
        if actual[..] != claimed[..] {
            return Err(IdentityRequestError::ManifestDigestMismatch {
                claimed: hex::encode(&claimed),
                actual: hex::encode(actual),
            });
        }
        Ok(Some(bytes))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn manifest_bytes() -> Vec<u8> {
        b"canonical manifest bytes".to_vec()
    }

    fn sample() -> IdentityRequest {
        IdentityRequest {
            platform: "snp".to_string(),
            enclave_type_id: "bdp-tee-snp".to_string(),
            enclave_type_version: "0.1.0".to_string(),
            enclave_public_key: hex::encode([1u8; 32]),
            rm_digest: hex::encode(Sha256::digest(manifest_bytes())),
            measurement: hex::encode([3u8; 48]),
            report: hex::encode([4u8; 16]),
            cert_chain: vec![hex::encode([5u8; 8]), hex::encode([6u8; 8])],
            platform_tcb: vec![
                TcbComponent {
                    name: "microcode".to_string(),
                    version: 213,
                },
                TcbComponent {
                    name: "snp".to_string(),
                    version: 8,
                },
            ],
            runtime_manifest: Some(hex::encode(manifest_bytes())),
            attester_binding: None,
        }
    }

    /// `to_json`/`from_json` round trip every field, including the
    /// repeated `cert_chain` and `platform_tcb` lists.
    /// The binding field decodes to exactly 64 bytes or errors: a
    /// present-but-malformed value must never read as "no binding", which
    /// would silently downgrade the registration to version 1. (That the
    /// enclave signs it is covered where a real enclave exists, in
    /// `bdp-tee-boot`.)
    #[test]
    fn test_attester_binding_field_decodes_or_errors() {
        let mut request = sample();
        assert!(request.attester_binding_bytes().expect("absent").is_none());

        request.attester_binding = Some(hex::encode([0xB1; 64]));
        assert_eq!(
            request.attester_binding_bytes().expect("hex"),
            Some([0xB1; 64])
        );

        request.attester_binding = Some(format!("0x{}", hex::encode([0xB2; 64])));
        assert_eq!(
            request.attester_binding_bytes().expect("0x-prefixed hex"),
            Some([0xB2; 64])
        );

        request.attester_binding = Some(hex::encode([1u8; 32]));
        assert!(matches!(
            request.attester_binding_bytes(),
            Err(IdentityRequestError::AttesterBindingLength(32))
        ));

        request.attester_binding = Some("nothex".to_string());
        assert!(matches!(
            request.attester_binding_bytes(),
            Err(IdentityRequestError::AttesterBindingHex(_))
        ));
    }

    #[test]
    fn test_identity_request_json_round_trip() {
        let original = sample();
        let json = original.to_json();
        let parsed = IdentityRequest::from_json(&json).expect("round trip parses");
        assert_eq!(parsed, original);
    }

    /// A Local enclave's request has an empty `cert_chain`/`platform_tcb`
    /// and a `"local"` platform tag, and still round-trips.
    #[test]
    fn test_identity_request_local_platform_round_trips_with_empty_lists() {
        let mut local = sample();
        local.platform = "local".to_string();
        local.cert_chain = Vec::new();
        local.platform_tcb = Vec::new();
        let json = local.to_json();
        let parsed = IdentityRequest::from_json(&json).expect("round trip parses");
        assert_eq!(parsed, local);
        assert!(parsed.cert_chain.is_empty());
        assert!(parsed.platform_tcb.is_empty());
    }

    /// A malformed document (missing a required field) is a parse error,
    /// not a panic or a silently defaulted request.
    #[test]
    fn test_identity_request_from_json_rejects_malformed_input() {
        let err = IdentityRequest::from_json("{\"platform\": \"snp\"}")
            .expect_err("missing fields must fail to parse");
        assert!(matches!(err, IdentityRequestError::Json(e) if e.is_data()));
    }

    /// The manifest bytes round-trip and decode to what was encoded; a
    /// `0x`-prefixed, upper-case `rm_digest` names the same digest.
    #[test]
    fn test_identity_request_round_trips_runtime_manifest() {
        let parsed = IdentityRequest::from_json(&sample().to_json()).expect("parses");
        assert_eq!(
            parsed.runtime_manifest_bytes().expect("checked"),
            Some(manifest_bytes())
        );
        let mut prefixed = sample();
        prefixed.rm_digest = format!("0x{}", prefixed.rm_digest.to_uppercase());
        let parsed = IdentityRequest::from_json(&prefixed.to_json()).expect("parses");
        assert_eq!(
            parsed.runtime_manifest_bytes().expect("checked"),
            Some(manifest_bytes())
        );
        let mut bad_digest = sample();
        bad_digest.rm_digest = "0xzz".to_string();
        assert!(matches!(
            IdentityRequest::from_json(&bad_digest.to_json()),
            Err(IdentityRequestError::DigestHex(_))
        ));
    }

    /// A document written by an enclave without the field parses, is
    /// serialized without the key, and reports no manifest bytes.
    #[test]
    fn test_identity_request_without_runtime_manifest_parses() {
        let mut older = sample();
        older.runtime_manifest = None;
        let json = older.to_json();
        assert!(!json.contains("runtime_manifest"));
        let parsed = IdentityRequest::from_json(&json).expect("parses");
        assert_eq!(parsed, older);
        assert_eq!(parsed.runtime_manifest_bytes().expect("checked"), None);
    }

    /// A manifest that does not hash to `rm_digest` is refused by name.
    #[test]
    fn test_identity_request_rejects_manifest_that_does_not_hash_to_rm_digest() {
        let mut tampered = sample();
        tampered.runtime_manifest = Some(hex::encode(b"another manifest"));
        let err = IdentityRequest::from_json(&tampered.to_json()).expect_err("refused");
        assert!(matches!(
            err,
            IdentityRequestError::ManifestDigestMismatch { .. }
        ));
        let mut not_hex = sample();
        not_hex.runtime_manifest = Some("zz".to_string());
        assert!(matches!(
            IdentityRequest::from_json(&not_hex.to_json()),
            Err(IdentityRequestError::ManifestHex(_))
        ));
    }
}
