//! AMD SEV-SNP enclave profile (design §4.0–4.3, RFC-0008 Stage 4).
//!
//! The first hardware profile of the abstract attestation contract. At
//! boot the enclave:
//!
//! 1. generates a fresh Ed25519 signing key **inside the guest** (the
//!    `enclave_sk` of design §2.2 — never derived from operator-visible
//!    config);
//! 2. computes the IDENTITY binding `SHA-512(DST ‖ 0x01 ‖ enclave_pk ‖
//!    rm_digest)`;
//! 3. asks the AMD Secure Processor for **one** extended attestation report
//!    with that binding as `REPORT_DATA`, together with the VCEK → ASK →
//!    ARK certificate table;
//! 4. maps the native report onto [`AttestationReport`]: launch measurement
//!    (48 bytes), reported TCB components, guest policy flags, and the
//!    DER certificate chain, leaf first.
//!
//! Everything the enclave produces afterwards is a signature under the
//! boot-attested key; nothing on the hot path touches `/dev/sev-guest`.
//!
//! # Identity continuity (RFC-0009)
//!
//! A key that only ever lives in guest memory is lost on restart. Boot
//! therefore follows [`SnpEnclave::boot`]: restore the seed from the
//! [`seal::IdentityCache`] (sealed under `SNP_GET_DERIVED_KEY`, so only
//! this guest on this chip can open it), else generate a fresh one and
//! seal it. Stage 3 of the RFC adds the peer path between those two.
//!
//! The device access is behind the [`ReportSource`] and [`seal::Sealer`]
//! traits so the mapping and the enclave lifecycle are testable off
//! hardware; the real sources ([`DeviceReportSource`],
//! [`seal::DeviceSealer`]) exist on Linux only.

use ed25519_dalek::{Signer, SigningKey};
use rand_core::OsRng;
use serde::Deserialize;
use sev::firmware::guest::AttestationReport as SnpReport;
use sev::parser::ByteParser;
use tracing::{info, warn};

use bdp_sync_prover::attestation::{
    AttestationReport, EnclaveType, PolicyFlags, TcbComponent, TeePlatform,
};
use bdp_sync_prover::enclave::{EnclaveError, EnclaveOperations};
use bdp_sync_prover::identity::identity_report_data;
use bdp_sync_prover::manifest::RuntimeManifest;

pub mod cluster;
pub mod kds;
pub mod seal;

pub use cluster::{boot_cluster, ClusterConfig, SnpCluster};
pub use kds::{KdsClient, KdsConfig, KdsReportSource, KdsRequest};
pub use seal::{IdentityCache, SealFlags, Sealer};

// ── Constants ────────────────────────────────────────────────────────────

/// Stable enclave type identifier (the crate name; rename = new type).
pub const ENCLAVE_TYPE_ID: &str = "bdp-tee-snp";

/// Enclave version reported in [`EnclaveType`].
pub const ENCLAVE_VERSION: &str = env!("CARGO_PKG_VERSION");

/// Names of the TCB components as they appear in `platform_tcb`, in the
/// order the SNP report lists them. Verifier TCB floors key on these.
pub const TCB_FMC: &str = "fmc";
pub const TCB_BOOTLOADER: &str = "bootloader";
pub const TCB_TEE: &str = "tee";
pub const TCB_SNP: &str = "snp";
pub const TCB_MICROCODE: &str = "microcode";
/// All of them, in report order: the names a TCB floor may be keyed on.
pub const TCB_COMPONENTS: [&str; 5] = [TCB_FMC, TCB_BOOTLOADER, TCB_TEE, TCB_SNP, TCB_MICROCODE];

/// Number of certificates in a complete chain: VCEK/VLEK, ASK, ARK.
pub const CERT_CHAIN_LEN: usize = 3;

/// VMPL the identity report is requested at. The guest runs at VMPL 0
/// (no SVSM), and every verifier of the report — the L2 `EnclaveRegistry`
/// (`NotVmpl0()`), the production and peer policies — accepts VMPL 0 only.
/// The `sev` crate's `ReportReq::default()` asks for VMPL 1 when the
/// caller passes `None`, so the level is always given explicitly.
pub const IDENTITY_REPORT_VMPL: u32 = 0;

// ── SnpError ─────────────────────────────────────────────────────────────

/// Errors from obtaining or mapping an SEV-SNP report.
#[derive(Debug, thiserror::Error)]
pub enum SnpError {
    /// The guest device could not be opened or refused the request.
    #[error("SEV-SNP guest device: {0}")]
    Device(String),
    /// The firmware returned bytes that do not parse as an attestation
    /// report.
    #[error("malformed SEV-SNP attestation report: {0}")]
    MalformedReport(String),
    /// The report's `REPORT_DATA` is not the binding we asked for — the
    /// device answered a different request, or something sits between us
    /// and the firmware.
    #[error("attestation report does not carry the requested identity binding")]
    ReportDataMismatch,
    /// The certificate table lacks a complete VCEK/VLEK → ASK → ARK chain.
    #[error("incomplete certificate chain: {0}")]
    IncompleteChain(String),
    /// A certificate in the table could not be decoded.
    #[error("malformed certificate in chain: {0}")]
    MalformedCertificate(String),
    /// The sealed identity cache could not be read, written, or opened.
    #[error("identity cache: {0}")]
    Seal(String),
    /// The `tee.snp` section is invalid.
    #[error("tee.snp: {0}")]
    Config(String),
    /// The peer path failed (RA-TLS or the JOIN exchange).
    #[error("peer: {0}")]
    Peer(String),
    /// The KDS fallback (RFC-0013) could not obtain the chain.
    #[error("KDS: {0}")]
    Kds(String),
    /// The certificate chain this instance would present does not verify
    /// for its own report (RFC-0013): it reaches no trusted root, or it
    /// belongs to another chip or TCB. Host-provisioned and KDS-fetched
    /// chains are checked alike at boot.
    #[error("certificate chain does not verify: {0}")]
    UnverifiedChain(String),
}

// ── SnpConfig ────────────────────────────────────────────────────────────

/// The `tee.snp { ... }` section (RFC-0009).
///
/// ```hocon
/// snp {
///     identity_cache_path   = "/var/lib/bdp/identity.seal"  # optional
///     seal_with_measurement = true
/// }
/// ```
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SnpConfig {
    /// Where the sealed enclave seed is cached so a restart on the same
    /// host keeps its identity. Absent: no cache, a fresh key every boot.
    #[serde(default)]
    pub identity_cache_path: Option<String>,

    /// Mix the launch measurement into the seal. On (default): a different
    /// binary cannot open the cache and the cache does not survive an
    /// upgrade. Off: the guest policy alone protects it.
    #[serde(default = "default_seal_with_measurement")]
    pub seal_with_measurement: bool,

    /// Where this instance serves the deployment's enclave key to attested
    /// joiners over RA-TLS (RFC-0009 Stage 3). Absent: this instance
    /// distributes no key.
    #[serde(default)]
    pub peer_listen_address: Option<String>,

    /// Members to ask for the enclave key when the cache misses, as
    /// `host:port`. Tried in order; empty means no peer path.
    #[serde(default)]
    pub peers: Vec<String>,

    /// Launch measurements (hex) allowed to receive the key from this
    /// instance, and accepted as servers by this instance. The instance's
    /// own measurement is always allowed and is not listed here, so the
    /// enforced allow-list is this list plus the instance's own measurement.
    /// Disclosed in the runtime manifest as `peer_measurements`; whether a
    /// listener runs at all (`peer_listen_address`) is not disclosed.
    #[serde(default)]
    pub peer_measurements: Vec<String>,

    /// Seconds to wait for one peer before trying the next.
    #[serde(default = "default_join_timeout_secs")]
    pub join_timeout_secs: u64,

    /// Seconds a joiner has to finish the TLS handshake with this listener.
    #[serde(default = "default_join_handshake_timeout_secs")]
    pub join_handshake_timeout_secs: u64,

    /// Concurrent connections the listener accepts from one source address.
    /// Joiners behind a shared NAT or L4 proxy share this allowance.
    #[serde(default = "default_max_joins_per_source")]
    pub max_joins_per_source: usize,

    /// Rounds over the peer list before giving up (with backoff between
    /// rounds). Peers are often still booting during a rolling restart.
    #[serde(default = "default_join_rounds")]
    pub join_rounds: u32,

    /// When `peers` are configured and none answers, start a NEW deployment
    /// identity anyway. Off by default: a transient outage must not fork
    /// the deployment (and, with the store key derived from the seed, cut
    /// this node off from every existing consent). Genesis with no peers
    /// configured needs no flag.
    #[serde(default)]
    pub allow_genesis: bool,

    /// Minimum TCB security versions a peer must report (`fmc`,
    /// `bootloader`, `tee`, `snp`, `microcode`). Required when `peers` or
    /// `peer_listen_address` is set, with at least one floor above 0.
    #[serde(default)]
    pub peer_tcb_floors: std::collections::BTreeMap<String, u32>,

    /// Chip ids (hex, 64 bytes) a peer must not run on (RFC-0016), matched
    /// against the `hwID` of the peer's VCEK.
    #[serde(default)]
    pub peer_revoked_chip_ids: Vec<String>,

    /// AMD certificate revocation list(s), PEM or DER, consulted for a
    /// joiner's or member's chain (RFC-0016). Required when `peers` or
    /// `peer_listen_address` is set.
    ///
    /// The peer policy is the production one, so a list past its
    /// `nextUpdate` refuses **every** joiner (`RevocationListStale`):
    /// refresh it on AMD's cadence. The file is read once, at boot
    /// ([`SnpConfig::peer_crls`]), so a refreshed file takes effect at the
    /// next restart.
    #[serde(default)]
    pub amd_crl_file: Option<String>,

    /// Fetch the VCEK chain from AMD's KDS when the host provisions no
    /// certificate table (RFC-0013).
    #[serde(default)]
    pub kds: kds::KdsConfig,
}

impl Default for SnpConfig {
    fn default() -> Self {
        Self {
            identity_cache_path: None,
            seal_with_measurement: default_seal_with_measurement(),
            peer_listen_address: None,
            peers: Vec::new(),
            peer_measurements: Vec::new(),
            join_timeout_secs: default_join_timeout_secs(),
            join_handshake_timeout_secs: default_join_handshake_timeout_secs(),
            max_joins_per_source: default_max_joins_per_source(),
            join_rounds: default_join_rounds(),
            allow_genesis: false,
            peer_tcb_floors: std::collections::BTreeMap::new(),
            peer_revoked_chip_ids: Vec::new(),
            amd_crl_file: None,
            kds: kds::KdsConfig::default(),
        }
    }
}

fn default_join_timeout_secs() -> u64 {
    10
}
fn default_join_rounds() -> u32 {
    6
}
fn default_join_handshake_timeout_secs() -> u64 {
    bdp_ra_tls::DEFAULT_HANDSHAKE_TIMEOUT.as_secs()
}
fn default_max_joins_per_source() -> usize {
    bdp_ra_tls::DEFAULT_MAX_JOINS_PER_SOURCE
}

impl SnpConfig {
    /// Fail fast on a configuration that would only be found wanting later
    /// (AR-2): measurements of the wrong length, a zero timeout, a bad KDS
    /// section, a CRL file that is unreadable or is not a revocation list.
    ///
    /// This is [`Self::cluster`] with its result dropped; the boot path
    /// calls `cluster()` directly so the CRL file is read once.
    pub fn validate(&self) -> Result<(), SnpError> {
        self.cluster().map(|_| ())
    }

    /// The CRLs named by `amd_crl_file`, as DER. Every entry parses as a
    /// revocation list, so a file that is not one fails at startup rather
    /// than at the first join.
    ///
    /// Called once during the boot sequence; the lists then live for the
    /// life of the process. Refreshing the file needs a restart, and a
    /// list that goes past its `nextUpdate` while the process runs refuses
    /// every joiner until then.
    pub fn peer_crls(&self) -> Result<Vec<Vec<u8>>, SnpError> {
        let Some(path) = &self.amd_crl_file else {
            return Ok(Vec::new());
        };
        let bytes = std::fs::read(path)
            .map_err(|e| SnpError::Config(format!("amd_crl_file '{path}': {e}")))?;
        bdp_sync_validator::crl_ders(&bytes)
            .map_err(|e| SnpError::Config(format!("amd_crl_file '{path}': {e}")))
    }

    /// The peer settings as the boot sequence consumes them, validating
    /// the section on the way (AR-2).
    pub fn cluster(&self) -> Result<ClusterConfig, SnpError> {
        if self.join_timeout_secs == 0 {
            return Err(SnpError::Config(
                "join_timeout_secs must be at least 1".into(),
            ));
        }
        if self.join_rounds == 0 {
            return Err(SnpError::Config("join_rounds must be at least 1".into()));
        }
        if self.join_handshake_timeout_secs == 0 {
            return Err(SnpError::Config(
                "join_handshake_timeout_secs must be at least 1".into(),
            ));
        }
        if self.max_joins_per_source == 0 {
            return Err(SnpError::Config(
                "max_joins_per_source must be at least 1".into(),
            ));
        }
        for name in self.peer_tcb_floors.keys() {
            if !TCB_COMPONENTS.contains(&name.as_str()) {
                return Err(SnpError::Config(format!(
                    "peer_tcb_floors: unknown TCB component '{name}'"
                )));
            }
        }
        if !self.peer_tcb_floors.is_empty() && self.peer_tcb_floors.values().all(|v| *v == 0) {
            return Err(SnpError::Config(
                "peer_tcb_floors must set at least one floor above 0".into(),
            ));
        }
        if !self.peers.is_empty() || self.peer_listen_address.is_some() {
            if self.peer_tcb_floors.is_empty() {
                return Err(SnpError::Config(
                    "peer_tcb_floors is required when peers or peer_listen_address is set".into(),
                ));
            }
            if self.amd_crl_file.is_none() {
                return Err(SnpError::Config(
                    "amd_crl_file is required when peers or peer_listen_address is set".into(),
                ));
            }
        }
        self.kds.validate()?;
        Ok(ClusterConfig {
            peers: self.peers.clone(),
            peer_measurements: self.peer_measurement_bytes()?,
            listen_address: self.peer_listen_address.clone(),
            join_timeout: std::time::Duration::from_secs(self.join_timeout_secs),
            join_handshake_timeout: std::time::Duration::from_secs(
                self.join_handshake_timeout_secs,
            ),
            max_joins_per_source: self.max_joins_per_source,
            join_rounds: self.join_rounds,
            allow_genesis: self.allow_genesis,
            peer_tcb_floors: self.peer_tcb_floors.clone(),
            peer_revoked_chip_ids: self.peer_revoked_chip_id_bytes()?,
            crls: self.peer_crls()?,
        })
    }

    /// `peer_revoked_chip_ids` decoded from hex: 64-byte chip ids only, since
    /// a truncated value would never match.
    pub fn peer_revoked_chip_id_bytes(&self) -> Result<Vec<Vec<u8>>, SnpError> {
        decode_fixed_hex("peer revoked chip id", &self.peer_revoked_chip_ids, 64)
    }

    /// `peer_measurements` decoded from hex: 48-byte SEV-SNP launch
    /// measurements, nothing else (a truncated value would silently never
    /// match and be baked into the manifest).
    pub fn peer_measurement_bytes(&self) -> Result<Vec<Vec<u8>>, SnpError> {
        decode_fixed_hex("peer measurement", &self.peer_measurements, 48)
    }

    /// `tee.snp.kds`, with `cache_dir` defaulted to the directory that holds
    /// the identity cache. A restart inside a living pod then reads the chain
    /// from a file instead of asking the KDS, which is the case the KDS
    /// throttles.
    pub fn kds_with_cache_dir(&self) -> kds::KdsConfig {
        let mut kds = self.kds.clone();
        if kds.cache_dir.is_none() {
            kds.cache_dir = self
                .identity_cache_path
                .as_ref()
                .and_then(|p| std::path::Path::new(p).parent())
                // A bare file name has no directory to keep the chain in.
                .filter(|d| !d.as_os_str().is_empty())
                .map(|d| d.to_string_lossy().into_owned());
        }
        kds
    }

    /// The identity cache this configuration names, if any.
    pub fn identity_cache(&self) -> Option<IdentityCache> {
        self.identity_cache_path.as_ref().map(|p| {
            IdentityCache::new(
                p,
                SealFlags {
                    with_measurement: self.seal_with_measurement,
                },
            )
        })
    }
}

fn default_seal_with_measurement() -> bool {
    true
}

// ── IdentityOrigin ───────────────────────────────────────────────────────

/// Where the enclave key of this boot came from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IdentityOrigin {
    /// Restored from the sealed cache: same identity as before the restart.
    RestoredFromCache,
    /// Received from an attested member of the deployment over RA-TLS.
    ReceivedFromPeer,
    /// Freshly generated: a new identity that has to be registered.
    Generated,
}

// ── ReportSource ─────────────────────────────────────────────────────────

/// A native SNP report plus its certificate chain, as returned by the
/// firmware.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RawSnpReport {
    /// The 1184-byte `ATTESTATION_REPORT` structure.
    pub report: Vec<u8>,
    /// DER certificates, leaf first: VCEK (or VLEK), ASK, ARK.
    pub cert_chain: Vec<Vec<u8>>,
}

/// Where identity reports come from: the guest device in production, a
/// fixture in tests.
pub trait ReportSource: Send + Sync {
    /// Obtain one report whose `REPORT_DATA` is exactly `report_data`.
    fn identity_report(&self, report_data: [u8; 64]) -> Result<RawSnpReport, SnpError>;
}

/// `/dev/sev-guest` — the real thing. Linux only.
#[cfg(target_os = "linux")]
#[derive(Debug, Clone, Copy, Default)]
pub struct DeviceReportSource;

#[cfg(target_os = "linux")]
impl ReportSource for DeviceReportSource {
    fn identity_report(&self, report_data: [u8; 64]) -> Result<RawSnpReport, SnpError> {
        use sev::firmware::guest::Firmware;

        let mut firmware = Firmware::open().map_err(|e| SnpError::Device(e.to_string()))?;
        // `None` message version lets the crate pick the default (1). The
        // VMPL is given explicitly: `None` is not "the guest's own level"
        // but the crate's `ReportReq::default()`, which is VMPL 1, and a
        // VMPL 1 report is refused on-chain (`NotVmpl0()`). The extended
        // request also returns the certificate table the host provisioned
        // from the AMD KDS.
        let (report, certs) = firmware
            .get_ext_report(None, Some(report_data), Some(IDENTITY_REPORT_VMPL))
            .map_err(|e| SnpError::Device(e.to_string()))?;
        // An incomplete table is not fatal here: the KDS fallback
        // (RFC-0013) may complete it, and `abstract_report` refuses an
        // incomplete chain otherwise. Whether it is a problem is decided
        // there, so this is not a warning: a host that provisions nothing
        // (Kata, most clouds) is the normal case under the fallback.
        let cert_chain = match cert_chain_from_table(certs.unwrap_or_default()) {
            Ok(chain) => chain,
            Err(SnpError::IncompleteChain(what)) => {
                tracing::debug!(%what, "certificate table incomplete");
                Vec::new()
            }
            Err(e) => return Err(e),
        };
        Ok(RawSnpReport { report, cert_chain })
    }
}

/// Order a firmware certificate table into `[VEK, ASK, ARK]` DER.
///
/// The table may carry PEM or DER; both are normalised to DER. A VLEK in
/// place of a VCEK boots (its chain verifies under AMD's ARK like a
/// VCEK's), but production verifiers refuse VLEK-signed reports
/// (RFC-0016), so it only serves development.
pub fn cert_chain_from_table(
    table: Vec<sev::firmware::host::CertTableEntry>,
) -> Result<Vec<Vec<u8>>, SnpError> {
    use sev::certs::snp::Chain;
    use sev::firmware::host::CertType;

    // An incomplete table is a different outcome from a malformed one (the
    // KDS may complete the former), and `sev` reports both as one error
    // kind, so check presence first.
    let has = |wanted: fn(&CertType) -> bool| table.iter().any(|e| wanted(&e.cert_type));
    let vek = has(|t| matches!(t, CertType::VCEK | CertType::VLEK));
    let ask = has(|t| matches!(t, CertType::ASK));
    let ark = has(|t| matches!(t, CertType::ARK));
    if !(vek && ask && ark) {
        return Err(SnpError::IncompleteChain(format!(
            "vek={vek} ask={ask} ark={ark}"
        )));
    }
    // `sev` refuses a table that names a certificate twice and prefers the
    // VLEK when both endorsement keys are present.
    let pem = table.iter().any(|e| e.data.starts_with(b"-----BEGIN"));
    let chain = if pem {
        Chain::from_cert_table_pem(table)
    } else {
        Chain::from_cert_table_der(table)
    }
    .map_err(|e| SnpError::MalformedCertificate(e.to_string()))?;
    [&chain.vek, &chain.ca.ask, &chain.ca.ark]
        .into_iter()
        .map(|cert| {
            cert.to_der()
                .map_err(|e| SnpError::MalformedCertificate(e.to_string()))
        })
        .collect()
}

fn normalise_der(data: &[u8]) -> Result<Vec<u8>, SnpError> {
    use sev::certs::snp::Certificate;

    let cert = if data.starts_with(b"-----BEGIN") {
        Certificate::from_pem(data)
    } else {
        Certificate::from_der(data)
    }
    .map_err(|e| SnpError::MalformedCertificate(e.to_string()))?;
    cert.to_der()
        .map_err(|e| SnpError::MalformedCertificate(e.to_string()))
}

// ── Mapping onto the abstract contract ───────────────────────────────────

/// Map a native report onto the abstract [`AttestationReport`].
///
/// Checks that `REPORT_DATA` is the binding that was requested, so an
/// enclave can never start with a report for some other key.
pub fn abstract_report(
    raw: &RawSnpReport,
    expected_report_data: &[u8; 64],
) -> Result<AttestationReport, SnpError> {
    let report =
        SnpReport::from_bytes(&raw.report).map_err(|e| SnpError::MalformedReport(e.to_string()))?;
    if report.report_data != *expected_report_data {
        return Err(SnpError::ReportDataMismatch);
    }
    if raw.cert_chain.len() != CERT_CHAIN_LEN {
        return Err(SnpError::IncompleteChain(format!(
            "expected {CERT_CHAIN_LEN} certificates, got {}",
            raw.cert_chain.len()
        )));
    }

    Ok(AttestationReport {
        platform: TeePlatform::AmdSevSnp,
        enclave_type: enclave_type(),
        report: raw.report.clone(),
        measurement: report.measurement.to_vec(),
        platform_tcb: tcb_components(&report),
        policy_bits: PolicyFlags {
            debug_enabled: report.policy.debug_allowed(),
            migration_enabled: report.policy.migrate_ma_allowed(),
            smt_enabled: report.policy.smt_allowed(),
        },
        report_data: report.report_data,
        cert_chain: raw.cert_chain.clone(),
    })
}

/// The `reported_tcb` of the report — the TCB the VCEK that signed it was
/// derived for, which is what a floor must be compared against.
fn tcb_components(report: &SnpReport) -> Vec<TcbComponent> {
    let tcb = report.reported_tcb;
    let mut out = Vec::with_capacity(5);
    if let Some(fmc) = tcb.fmc {
        out.push(TcbComponent {
            name: TCB_FMC.into(),
            version: u32::from(fmc),
        });
    }
    for (name, version) in [
        (TCB_BOOTLOADER, tcb.bootloader),
        (TCB_TEE, tcb.tee),
        (TCB_SNP, tcb.snp),
        (TCB_MICROCODE, tcb.microcode),
    ] {
        out.push(TcbComponent {
            name: name.into(),
            version: u32::from(version),
        });
    }
    out
}

fn enclave_type() -> EnclaveType {
    EnclaveType {
        id: ENCLAVE_TYPE_ID.to_string(),
        version: ENCLAVE_VERSION.to_string(),
    }
}

// ── SnpAttester ──────────────────────────────────────────────────────────

/// RA-TLS attester for the SEV-SNP profile: a fresh hardware report per
/// binding (RFC-0009 Stage 2).
#[derive(Debug)]
pub struct SnpAttester<S: ReportSource> {
    source: S,
    manifest: RuntimeManifest,
}

impl<S: ReportSource> SnpAttester<S> {
    /// An attester over `source` for an enclave running `manifest`.
    pub fn new(source: S, manifest: RuntimeManifest) -> Self {
        Self { source, manifest }
    }
}

impl<S: ReportSource> bdp_ra_tls::Attester for SnpAttester<S> {
    fn manifest(&self) -> &RuntimeManifest {
        &self.manifest
    }

    fn evidence(
        &self,
        report_data: &[u8; 64],
    ) -> Result<bdp_ra_tls::Evidence, bdp_ra_tls::RaTlsError> {
        let raw = self
            .source
            .identity_report(*report_data)
            .map_err(|e| bdp_ra_tls::RaTlsError::Attester(e.to_string()))?;
        let report = SnpReport::from_bytes(&raw.report)
            .map_err(|e| bdp_ra_tls::RaTlsError::Attester(format!("malformed report: {e}")))?;
        if report.report_data != *report_data {
            return Err(bdp_ra_tls::RaTlsError::Attester(
                "report does not carry the requested binding".into(),
            ));
        }
        Ok(bdp_ra_tls::Evidence {
            platform: TeePlatform::AmdSevSnp,
            enclave_type: enclave_type(),
            report: raw.report,
            cert_chain: raw.cert_chain,
            manifest: self.manifest.clone(),
        })
    }
}

// ── SnpEnclave ───────────────────────────────────────────────────────────

/// The SEV-SNP enclave: an in-guest Ed25519 key bound by one boot report.
pub struct SnpEnclave {
    signing_key: SigningKey,
    manifest: RuntimeManifest,
    rm_digest: [u8; 32],
    identity: AttestationReport,
}

impl std::fmt::Debug for SnpEnclave {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // The signing key stays out of every log line.
        f.debug_struct("SnpEnclave")
            .field("rm_digest", &hex::encode(self.rm_digest))
            .field("manifest", &self.manifest)
            .finish_non_exhaustive()
    }
}

impl SnpEnclave {
    /// Boot: generate the enclave key in-guest and take the identity
    /// report from `source`.
    pub fn new(source: &dyn ReportSource, manifest: RuntimeManifest) -> Result<Self, SnpError> {
        Self::with_signing_key(source, manifest, SigningKey::generate(&mut OsRng))
    }

    /// Boot with a caller-supplied signing key.
    ///
    /// Production uses [`SnpEnclave::new`]; this exists so tests can pin the
    /// key. The key still has to be bound by the report `source` returns.
    pub fn with_signing_key(
        source: &dyn ReportSource,
        mut manifest: RuntimeManifest,
        signing_key: SigningKey,
    ) -> Result<Self, SnpError> {
        // The SNP profile has no sealing key: its identity is generated in
        // the guest and sealed under the platform's derived key. The
        // configuration's `sealing_key` (and the shipped all-zero default)
        // plays no part, so the manifest must not say the identity is the
        // world-known development one (stack review, RFC-0008).
        manifest.sealing_key_is_zero = false;
        let rm_digest = manifest.digest();
        let public_key = signing_key.verifying_key().to_bytes();
        let report_data = identity_report_data(&public_key, &rm_digest);
        let raw = source.identity_report(report_data)?;
        let identity = abstract_report(&raw, &report_data)?;
        info!(
            enclave_type = ENCLAVE_TYPE_ID,
            measurement = %hex::encode(&identity.measurement),
            debug_enabled = identity.policy_bits.debug_enabled,
            "SEV-SNP identity report taken",
        );
        Ok(Self {
            signing_key,
            manifest,
            rm_digest,
            identity,
        })
    }

    /// Boot with identity continuity (RFC-0009): restore the seed from the
    /// cache when possible, otherwise generate one and seal it.
    ///
    /// A cache that exists but cannot be opened (another chip, another
    /// binary, tampering) is logged and treated as a miss; the key it held
    /// is simply not this guest's to use.
    pub fn boot(
        source: &dyn ReportSource,
        sealer: &dyn Sealer,
        cache: Option<&IdentityCache>,
        manifest: RuntimeManifest,
    ) -> Result<(Self, IdentityOrigin), SnpError> {
        if let Some(cache) = cache {
            match cache.load(sealer, ENCLAVE_TYPE_ID) {
                Ok(Some(seed)) => {
                    let enclave =
                        Self::with_signing_key(source, manifest, SigningKey::from_bytes(&seed))?;
                    info!(
                        path = %cache.path().display(),
                        "enclave identity restored from the sealed cache"
                    );
                    return Ok((enclave, IdentityOrigin::RestoredFromCache));
                }
                Ok(None) => info!(
                    path = %cache.path().display(),
                    "no sealed identity cache; generating a new enclave key"
                ),
                Err(e) => warn!(
                    path = %cache.path().display(),
                    error = %e,
                    "sealed identity cache unusable; generating a new enclave key"
                ),
            }
        }

        let enclave = Self::new(source, manifest)?;
        if let Some(cache) = cache {
            cache.store(sealer, ENCLAVE_TYPE_ID, &enclave.seed())?;
            info!(path = %cache.path().display(), "new enclave identity sealed to cache");
        }
        Ok((enclave, IdentityOrigin::Generated))
    }

    /// The 32-byte Ed25519 seed — the secret the sealed cache protects and
    /// the peer path (RFC-0009 Stage 3) hands to attested joiners. Never
    /// log it.
    pub fn seed(&self) -> [u8; 32] {
        self.signing_key.to_bytes()
    }

    /// Boot against `/dev/sev-guest` with the cache and peers `config` names
    /// (RFC-0009: cache → peers → genesis), trusting AMD's roots for peers.
    #[cfg(target_os = "linux")]
    pub async fn from_device(
        manifest: RuntimeManifest,
        config: &SnpConfig,
    ) -> Result<SnpCluster, SnpError> {
        // Validates the section on the way (AR-2) and reads the CRL file
        // once.
        let cluster = config.cluster()?;
        let roots = bdp_ra_tls::SnpRoots::amd().map_err(|e| SnpError::Peer(e.to_string()))?;
        boot_cluster(
            kds::KdsReportSource::new(DeviceReportSource, config.kds_with_cache_dir()),
            &seal::DeviceSealer,
            config.identity_cache().as_ref(),
            manifest,
            &cluster,
            roots,
        )
        .await
    }
}

impl EnclaveOperations for SnpEnclave {
    fn enclave_type(&self) -> EnclaveType {
        enclave_type()
    }

    fn identity_report(&self) -> &AttestationReport {
        &self.identity
    }

    fn runtime_manifest(&self) -> &RuntimeManifest {
        &self.manifest
    }

    fn rm_digest(&self) -> &[u8; 32] {
        &self.rm_digest
    }

    fn sign(&self, message: &[u8]) -> Result<Vec<u8>, EnclaveError> {
        Ok(self.signing_key.sign(message).to_bytes().to_vec())
    }

    fn public_key(&self) -> [u8; 32] {
        self.signing_key.verifying_key().to_bytes()
    }

    fn derive_key(&self, label: &[u8]) -> Result<[u8; 32], EnclaveError> {
        bdp_sync_prover::enclave::derive_key_from_seed(&self.seed(), label)
    }
}

/// Operator-supplied hex `values` of exactly `len` bytes each; `what` names
/// the setting in the error.
fn decode_fixed_hex(what: &str, values: &[String], len: usize) -> Result<Vec<Vec<u8>>, SnpError> {
    values
        .iter()
        .map(|value| {
            hex_decode(value)
                .filter(|bytes| bytes.len() == len)
                .ok_or_else(|| {
                    SnpError::Config(format!("{what} '{value}' is not {len} bytes of hex"))
                })
        })
        .collect()
}

/// An operator-supplied hex string (`0x` prefix and surrounding whitespace
/// tolerated); `None` for odd length, non-hex or non-ASCII input.
fn hex_decode(text: &str) -> Option<Vec<u8>> {
    bdp_misc::decode_hex0x(text).ok()
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)] // test code: a panic is the report

    use super::*;
    use bdp_sync_prover::manifest::ReferenceMode;

    #[test]
    fn hex_decode_rejects_non_ascii_and_odd_input_without_panicking() {
        assert_eq!(hex_decode("0xAbCd"), Some(vec![0xAB, 0xCD]));
        assert_eq!(hex_decode(" abcd "), Some(vec![0xAB, 0xCD]));
        assert_eq!(hex_decode("abc"), None);
        assert_eq!(
            hex_decode("\u{20ac}a"),
            None,
            "multi-byte input must not panic"
        );
        assert_eq!(hex_decode("zz"), None);
    }
    use bdp_sync_prover::manifest::BuildProfile;
    use sev::firmware::guest::GuestPolicy;

    /// A source that returns an unsigned synthetic report carrying whatever
    /// `REPORT_DATA` it was asked for (or a fixed wrong one).
    struct FixtureSource {
        wrong_report_data: bool,
        chain_len: usize,
        debug: bool,
    }

    impl ReportSource for FixtureSource {
        fn identity_report(&self, report_data: [u8; 64]) -> Result<RawSnpReport, SnpError> {
            let mut report = SnpReport {
                version: 2,
                ..SnpReport::default()
            };
            report.report_data = if self.wrong_report_data {
                [0xEE; 64]
            } else {
                report_data
            };
            report.measurement = [0x4D; 48];
            report.chip_id = [0x11; 64];
            report.reported_tcb.bootloader = 3;
            report.reported_tcb.tee = 0;
            report.reported_tcb.snp = 21;
            report.reported_tcb.microcode = 209;
            let mut policy = GuestPolicy::default();
            policy.set_abi_major(0);
            policy.set_abi_minor(31);
            policy.set_debug_allowed(self.debug);
            policy.set_smt_allowed(true);
            report.policy = policy;
            Ok(RawSnpReport {
                report: report.to_bytes().expect("encode").to_vec(),
                cert_chain: vec![vec![0x30]; self.chain_len],
            })
        }
    }

    fn manifest() -> RuntimeManifest {
        RuntimeManifest {
            provider: "teller".into(),
            build_profile: BuildProfile::Release,
            effective_base_url: "https://api.teller.io".into(),
            provider_environment: "production".into(),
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

    fn good_source() -> FixtureSource {
        FixtureSource {
            wrong_report_data: false,
            chain_len: 3,
            debug: false,
        }
    }

    #[test]
    fn test_boot_binds_generated_key_and_maps_report() {
        let enclave = SnpEnclave::new(&good_source(), manifest()).expect("boot");
        let report = enclave.identity_report();
        assert_eq!(report.platform, TeePlatform::AmdSevSnp);
        assert_eq!(report.enclave_type.id, ENCLAVE_TYPE_ID);
        assert_eq!(report.measurement, vec![0x4D; 48]);
        assert_eq!(
            report.report_data,
            identity_report_data(&enclave.public_key(), &manifest().digest())
        );
        assert_eq!(*enclave.rm_digest(), manifest().digest());
        assert_eq!(report.cert_chain.len(), 3);
        assert_eq!(
            report.platform_tcb,
            vec![
                TcbComponent {
                    name: TCB_BOOTLOADER.into(),
                    version: 3
                },
                TcbComponent {
                    name: TCB_TEE.into(),
                    version: 0
                },
                TcbComponent {
                    name: TCB_SNP.into(),
                    version: 21
                },
                TcbComponent {
                    name: TCB_MICROCODE.into(),
                    version: 209
                },
            ]
        );
        assert_eq!(
            report.policy_bits,
            PolicyFlags {
                debug_enabled: false,
                migration_enabled: false,
                smt_enabled: true,
            }
        );
    }

    #[test]
    fn test_debug_policy_is_reported_honestly() {
        let enclave = SnpEnclave::new(
            &FixtureSource {
                debug: true,
                ..good_source()
            },
            manifest(),
        )
        .expect("boot");
        assert!(enclave.identity_report().policy_bits.debug_enabled);
    }

    #[test]
    fn test_two_boots_have_distinct_keys() {
        let a = SnpEnclave::new(&good_source(), manifest()).expect("boot");
        let b = SnpEnclave::new(&good_source(), manifest()).expect("boot");
        assert_ne!(a.public_key(), b.public_key());
        assert_ne!(
            a.identity_report().report_data,
            b.identity_report().report_data
        );
    }

    #[test]
    fn test_report_for_another_binding_is_refused() {
        let err = SnpEnclave::new(
            &FixtureSource {
                wrong_report_data: true,
                ..good_source()
            },
            manifest(),
        )
        .err()
        .expect("must refuse");
        assert!(matches!(err, SnpError::ReportDataMismatch));
    }

    #[test]
    fn test_incomplete_chain_is_refused() {
        let err = SnpEnclave::new(
            &FixtureSource {
                chain_len: 2,
                ..good_source()
            },
            manifest(),
        )
        .err()
        .expect("must refuse");
        assert!(matches!(err, SnpError::IncompleteChain(_)));
    }

    #[test]
    fn test_boot_restores_identity_from_cache_and_survives_restart() {
        use crate::seal::test_support::FakeSealer;

        let dir = std::env::temp_dir().join(format!("bdp-snp-boot-{}", std::process::id()));
        std::fs::create_dir_all(&dir).expect("tmp dir");
        let cache = IdentityCache::new(dir.join("identity.seal"), SealFlags::default());
        let _ = std::fs::remove_file(cache.path());
        let sealer = FakeSealer::new(1, 7);

        // First boot: nothing cached → generated and sealed.
        let (first, origin) =
            SnpEnclave::boot(&good_source(), &sealer, Some(&cache), manifest()).expect("boot 1");
        assert_eq!(origin, IdentityOrigin::Generated);
        assert!(cache.path().exists());

        // "Restart": same host, same binary → same identity, same binding.
        let (second, origin) =
            SnpEnclave::boot(&good_source(), &sealer, Some(&cache), manifest()).expect("boot 2");
        assert_eq!(origin, IdentityOrigin::RestoredFromCache);
        assert_eq!(second.public_key(), first.public_key());
        assert_eq!(
            second.identity_report().report_data,
            first.identity_report().report_data
        );

        // Upgraded binary on the same chip (measurement sealed in): the
        // cache does not open → a new identity, and the cache is re-sealed.
        let (third, origin) = SnpEnclave::boot(
            &good_source(),
            &FakeSealer::new(1, 8),
            Some(&cache),
            manifest(),
        )
        .expect("boot 3");
        assert_eq!(origin, IdentityOrigin::Generated);
        assert_ne!(third.public_key(), first.public_key());
        let (fourth, origin) = SnpEnclave::boot(
            &good_source(),
            &FakeSealer::new(1, 8),
            Some(&cache),
            manifest(),
        )
        .expect("boot 4");
        assert_eq!(origin, IdentityOrigin::RestoredFromCache);
        assert_eq!(fourth.public_key(), third.public_key());

        // Without a cache every boot is a genesis.
        let (a, _) = SnpEnclave::boot(&good_source(), &sealer, None, manifest()).expect("a");
        let (b, _) = SnpEnclave::boot(&good_source(), &sealer, None, manifest()).expect("b");
        assert_ne!(a.public_key(), b.public_key());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_snp_config_defaults_and_cache_mapping() {
        let cfg = SnpConfig::default();
        assert!(cfg.identity_cache().is_none());
        assert!(cfg.seal_with_measurement);
        let cfg = SnpConfig {
            identity_cache_path: Some("/tmp/x.seal".into()),
            seal_with_measurement: false,
            peer_measurements: vec!["8c".repeat(48), format!("0x{}", "A0".repeat(48))],
            ..SnpConfig::default()
        };
        let cache = cfg.identity_cache().expect("cache");
        assert_eq!(cache.path(), std::path::Path::new("/tmp/x.seal"));
        // The chain is kept beside the identity, so a restart inside a pod
        // does not ask the KDS again.
        assert_eq!(cfg.kds_with_cache_dir().cache_dir.as_deref(), Some("/tmp"));
        let explicit = SnpConfig {
            kds: kds::KdsConfig {
                cache_dir: Some("/var/cache/bdp".into()),
                ..kds::KdsConfig::default()
            },
            ..cfg.clone()
        };
        assert_eq!(
            explicit.kds_with_cache_dir().cache_dir.as_deref(),
            Some("/var/cache/bdp"),
            "an explicit setting wins over the identity cache's directory"
        );
        assert!(
            SnpConfig::default()
                .kds_with_cache_dir()
                .cache_dir
                .is_none(),
            "with neither set there is no cache"
        );
        assert_eq!(
            cfg.peer_measurement_bytes().expect("hex"),
            vec![vec![0x8c; 48], vec![0xa0; 48]]
        );
        // A measurement of the wrong length is refused at startup (AR-2):
        // it would silently never match and be baked into the manifest.
        let short = SnpConfig {
            peer_measurements: vec!["8c1e".into()],
            ..SnpConfig::default()
        };
        assert!(short.validate().unwrap_err().to_string().contains("48"));
        let zero_timeout = SnpConfig {
            join_timeout_secs: 0,
            ..SnpConfig::default()
        };
        assert!(zero_timeout.validate().is_err());
        let zero_handshake = SnpConfig {
            join_handshake_timeout_secs: 0,
            ..SnpConfig::default()
        };
        assert_eq!(
            zero_handshake.validate().unwrap_err().to_string(),
            SnpError::Config("join_handshake_timeout_secs must be at least 1".into()).to_string()
        );
        let zero_per_source = SnpConfig {
            max_joins_per_source: 0,
            ..SnpConfig::default()
        };
        assert_eq!(
            zero_per_source.validate().unwrap_err().to_string(),
            SnpError::Config("max_joins_per_source must be at least 1".into()).to_string()
        );
        assert!(SnpConfig::default().validate().is_ok());
        let bad = SnpConfig {
            peer_measurements: vec!["zz".into()],
            ..SnpConfig::default()
        };
        assert!(matches!(
            bad.peer_measurement_bytes(),
            Err(SnpError::Config(_))
        ));
    }

    #[test]
    fn test_a_clustered_config_requires_peer_floors_and_a_crl() {
        let dir = std::env::temp_dir().join(format!("bdp-snp-config-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let crl = dir.join("amd.crl");
        std::fs::write(&crl, bdp_sync_validator::test_pki::TestPki::get().crl(&[])).unwrap();

        let listener = SnpConfig {
            peer_listen_address: Some("[::]:8443".into()),
            ..SnpConfig::default()
        };
        let joiner = SnpConfig {
            peers: vec!["bdp-a:8443".into()],
            ..SnpConfig::default()
        };
        for clustered in [listener, joiner] {
            assert_eq!(
                clustered.validate().unwrap_err().to_string(),
                "tee.snp: peer_tcb_floors is required when peers or peer_listen_address is set"
            );
            let with_floors = SnpConfig {
                peer_tcb_floors: [(TCB_SNP.to_string(), 22)].into(),
                ..clustered
            };
            assert_eq!(
                with_floors.validate().unwrap_err().to_string(),
                "tee.snp: amd_crl_file is required when peers or peer_listen_address is set"
            );
            let complete = SnpConfig {
                amd_crl_file: Some(crl.to_string_lossy().into_owned()),
                peer_revoked_chip_ids: vec!["c1".repeat(64)],
                ..with_floors
            };
            let cluster = complete.cluster().unwrap();
            assert_eq!(cluster.peer_revoked_chip_ids, vec![vec![0xC1; 64]]);
            assert_eq!(cluster.crls.len(), 1);
        }

        let all_zero = SnpConfig {
            peer_tcb_floors: [(TCB_SNP.to_string(), 0), (TCB_MICROCODE.to_string(), 0)].into(),
            ..SnpConfig::default()
        };
        assert_eq!(
            all_zero.validate().unwrap_err().to_string(),
            "tee.snp: peer_tcb_floors must set at least one floor above 0"
        );

        let short_chip_id = SnpConfig {
            peer_revoked_chip_ids: vec!["c1c1".into()],
            ..SnpConfig::default()
        };
        assert_eq!(
            short_chip_id.validate().unwrap_err().to_string(),
            "tee.snp: peer revoked chip id 'c1c1' is not 64 bytes of hex"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_signatures_verify_under_the_bound_key() {
        use ed25519_dalek::{Signature, VerifyingKey};

        let enclave = SnpEnclave::new(&good_source(), manifest()).expect("boot");
        let sig = enclave.sign(b"hello").expect("sign");
        let vk = VerifyingKey::from_bytes(&enclave.public_key()).expect("vk");
        assert!(vk
            .verify_strict(b"hello", &Signature::from_slice(&sig).expect("sig"))
            .is_ok());
    }
}
