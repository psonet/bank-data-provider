//! Reference evidence verification (RFC-0018 "Verification", steps 2–4).
//!
//! A `SyncCommitment` discloses which central banks the session's rate
//! checks read rows from, under which certificate, and the rows every
//! route was computed from; each converted change names its route as
//! indices into those rows. A verifier:
//!
//! 1. recomputes the evidence digest and confirms it is the trailing field
//!    of the signed `SYNC_COMMITMENT` payload ([`verify_reference_evidence_digest`]);
//! 2. for every disclosed source, checks the key and host against the
//!    manifest, resolves the leaf hash to the chain the bank presented
//!    (the provider's `GET /tee/reference-certs/{hex}`, or a Certificate
//!    Transparency log), and validates that chain at the observation time
//!    against its own root set, requiring the leaf to name the host
//!    ([`verify_reference_sources`]);
//! 3. for every change with a route, rebuilds the route from the rows with
//!    the same arithmetic the enclave ran (`pso_cbr_core::route`), recomputes
//!    the deviation and compares it with the manifest's tolerance
//!    ([`verify_reference_route`]).
//!
//! Everything here is pure: chains and rows come in as bytes and values,
//! nothing is fetched. Chain verdicts are returned per source with the leaf
//! hash, so a caller may memoize them: a bank's leaf changes on rotation
//! only.
//!
//! The evidence types and the canonical form are `bdp-seal-codec`'s,
//! shared with the enclave; the route arithmetic is `pso-cbr-core`'s, the
//! crate the enclave routes with.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::time::Duration;

use base64::Engine as _;
use chrono::{Days, NaiveDate};
use rust_decimal::Decimal;
use rustls_pki_types::{CertificateDer, ServerName, TrustAnchor, UnixTime};
use sha2::{Digest, Sha256};

pub use bdp_seal_codec::reference::{
    deviation_bps, ReferenceEvidence, ReferenceRow, ReferenceSource, NO_REFERENCE_EVIDENCE,
};
use pso_cbr_core::route::{Hop, Route};
use pso_cbr_core::{Currency as CbrCurrency, Rate};

use crate::manifest::{ManifestFields, SourcePolicy, REFERENCE_MODE_REFUSE, REFERENCE_MODE_WARN};

// ── Evidence digest ──────────────────────────────────────────────────────

/// The evidence digest a commitment's payload must carry for what it
/// discloses: the canonical digest of the evidence, or
/// [`NO_REFERENCE_EVIDENCE`] when it discloses none.
pub fn evidence_digest(evidence: Option<&ReferenceEvidence>) -> [u8; 32] {
    evidence.map_or(NO_REFERENCE_EVIDENCE, ReferenceEvidence::digest)
}

/// Why the disclosed evidence and the signed digest do not agree.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum EvidenceDigestError {
    /// Changes carry reference routes but the commitment discloses no
    /// evidence to resolve them in.
    #[error("changes carry reference routes but the commitment discloses no reference evidence")]
    MissingReferenceEvidence,
    /// The commitment discloses evidence but signed the all-zero digest.
    #[error("reference evidence is disclosed but the signed evidence digest is all zero")]
    UnsignedEvidence,
    /// The signed digest is not all zero, yet nothing is disclosed.
    #[error(
        "the signed evidence digest is {} but no reference evidence is disclosed",
        hex::encode(.signed)
    )]
    UndisclosedEvidence { signed: [u8; 32] },
    /// The disclosed evidence hashes to something else.
    #[error(
        "reference evidence digest mismatch: disclosed evidence hashes to {}, signed digest is {}",
        hex::encode(.computed),
        hex::encode(.signed)
    )]
    DigestMismatch {
        computed: [u8; 32],
        signed: [u8; 32],
    },
}

/// Step 2 of RFC-0018 "Verification": the disclosed evidence is what the
/// enclave signed.
///
/// `signed_digest` is the trailing field of the `SYNC_COMMITMENT` payload
/// the commitment signature verified over (`CommitmentFields::evidence_digest`).
/// `changes_carry_routes` says whether any change on the stream names a
/// `reference_route`: such a stream must disclose evidence, all-zero digest
/// or not.
pub fn verify_reference_evidence_digest(
    evidence: Option<&ReferenceEvidence>,
    signed_digest: &[u8; 32],
    changes_carry_routes: bool,
) -> Result<(), EvidenceDigestError> {
    match evidence {
        None if changes_carry_routes => Err(EvidenceDigestError::MissingReferenceEvidence),
        None if *signed_digest != NO_REFERENCE_EVIDENCE => {
            Err(EvidenceDigestError::UndisclosedEvidence {
                signed: *signed_digest,
            })
        }
        None => Ok(()),
        Some(_) if *signed_digest == NO_REFERENCE_EVIDENCE => {
            Err(EvidenceDigestError::UnsignedEvidence)
        }
        Some(evidence) => {
            let computed = evidence.digest();
            if computed == *signed_digest {
                Ok(())
            } else {
                Err(EvidenceDigestError::DigestMismatch {
                    computed,
                    signed: *signed_digest,
                })
            }
        }
    }
}

// ── Root set ─────────────────────────────────────────────────────────────

/// The roots a verifier validates bank chains against.
///
/// [`RootSet::bundled`] is the Mozilla root program as `webpki-roots` ships
/// it — the same set the enclave's TLS stack is compiled with. A registry's
/// `reference_roots` add to it, or replace it for a verifier that wants
/// only its own anchors ([`RootSet::empty`] then [`RootSet::add_pem`]).
#[derive(Clone)]
pub struct RootSet {
    anchors: Vec<TrustAnchor<'static>>,
}

impl fmt::Debug for RootSet {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RootSet")
            .field("anchors", &self.anchors.len())
            .finish()
    }
}

impl RootSet {
    /// No anchors: every chain fails until some are added.
    pub fn empty() -> Self {
        Self {
            anchors: Vec::new(),
        }
    }

    /// The bundled Mozilla roots.
    pub fn bundled() -> Self {
        Self {
            anchors: webpki_roots::TLS_SERVER_ROOTS.to_vec(),
        }
    }

    /// How many anchors are held.
    pub fn len(&self) -> usize {
        self.anchors.len()
    }

    /// Whether no anchor is held.
    pub fn is_empty(&self) -> bool {
        self.anchors.is_empty()
    }

    /// Add one DER certificate as a trust anchor.
    pub fn add_der(&mut self, der: &[u8]) -> Result<(), ChainError> {
        let cert = CertificateDer::from(der.to_vec());
        let anchor = webpki::anchor_from_trusted_cert(&cert)
            .map_err(|e| ChainError::InvalidRoot(e.to_string()))?
            .to_owned();
        self.anchors.push(anchor);
        Ok(())
    }

    /// Add every `CERTIFICATE` block of a PEM text as a trust anchor;
    /// returns how many were added.
    pub fn add_pem(&mut self, pem: &str) -> Result<usize, ChainError> {
        let ders = pem_certificates(pem)?;
        let n = ders.len();
        for der in &ders {
            self.add_der(der)?;
        }
        Ok(n)
    }
}

/// Every `-----BEGIN CERTIFICATE-----` block of a PEM text, as DER, in
/// order. The form the provider's retrieval endpoint answers with (leaf
/// first) and a registry's `reference_roots` are written in.
pub fn pem_certificates(pem: &str) -> Result<Vec<Vec<u8>>, ChainError> {
    let mut out = Vec::new();
    let mut body: Option<String> = None;
    for line in pem.lines() {
        let line = line.trim();
        if line == "-----BEGIN CERTIFICATE-----" {
            body = Some(String::new());
        } else if line == "-----END CERTIFICATE-----" {
            if let Some(b) = body.take() {
                let der = base64::engine::general_purpose::STANDARD
                    .decode(b.as_bytes())
                    .map_err(|e| ChainError::Pem(e.to_string()))?;
                out.push(der);
            }
        } else if let Some(b) = body.as_mut() {
            b.push_str(line);
        }
    }
    if body.is_some() {
        return Err(ChainError::Pem("unterminated CERTIFICATE block".into()));
    }
    if out.is_empty() {
        return Err(ChainError::Pem("no CERTIFICATE block".into()));
    }
    Ok(out)
}

// ── Sources and chains ───────────────────────────────────────────────────

/// Why one disclosed source did not verify.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ChainError {
    /// The source key is not in the manifest's enabled list.
    #[error("source '{key}' is not enabled in the runtime manifest")]
    SourceNotInManifest { key: String },
    /// The manifest enables the source, but from another host.
    #[error("source '{key}' was fetched from {actual}; the manifest names {}", .expected.join(", "))]
    HostNotInManifest {
        key: String,
        expected: Vec<String>,
        actual: String,
    },
    /// The policy accepts the source from another host.
    #[error("source '{key}' was fetched from {actual}; the policy accepts {expected}")]
    HostNotAccepted {
        key: String,
        expected: String,
        actual: String,
    },
    /// No chain is known for the leaf hash: nothing to validate.
    #[error("no certificate chain resolved for leaf {}", hex::encode(.leaf))]
    ChainUnavailable { leaf: [u8; 32] },
    /// The resolved chain is empty.
    #[error("the resolved chain for leaf {} holds no certificate", hex::encode(.leaf))]
    EmptyChain { leaf: [u8; 32] },
    /// The resolved chain's first certificate does not hash to the leaf.
    #[error(
        "the resolved leaf hashes to {}, the evidence says {}",
        hex::encode(.actual),
        hex::encode(.expected)
    )]
    LeafHashMismatch {
        expected: [u8; 32],
        actual: [u8; 32],
    },
    /// The observation time is before the Unix epoch.
    #[error("observation time {0} is before the Unix epoch")]
    InvalidObservationTime(i64),
    /// The leaf is not a certificate webpki can read.
    #[error("leaf certificate: {0}")]
    InvalidLeaf(String),
    /// The chain does not validate against the root set at the observation
    /// time (expired, not yet valid, untrusted issuer, bad signature, wrong
    /// key usage, …).
    #[error("chain does not validate at the observation time: {0}")]
    ChainInvalid(String),
    /// The host is not a name a certificate can be checked for.
    #[error("host {host}: {reason}")]
    InvalidHost { host: String, reason: String },
    /// The leaf does not name the host.
    #[error("leaf certificate does not name {host}: {reason}")]
    HostNotNamed { host: String, reason: String },
    /// A root certificate could not be made a trust anchor.
    #[error("root certificate: {0}")]
    InvalidRoot(String),
    /// A PEM text could not be read.
    #[error("PEM: {0}")]
    Pem(String),
}

/// The verdict on one disclosed source.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SourceVerdict {
    /// The source as disclosed.
    pub source: ReferenceSource,
    /// `Ok` when the manifest, the chain and the host all agree.
    pub result: Result<(), ChainError>,
}

/// The verdicts of one commitment's sources.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct SourceReport {
    /// One verdict per disclosed source, in evidence order.
    pub verdicts: Vec<SourceVerdict>,
}

impl SourceReport {
    /// Whether every source verified.
    pub fn all_verified(&self) -> bool {
        self.verdicts.iter().all(|v| v.result.is_ok())
    }

    /// The source keys every disclosed entry of which verified — the
    /// sources a route may lean on (step 4).
    pub fn verified_keys(&self) -> BTreeSet<String> {
        let mut failed: BTreeSet<&str> = BTreeSet::new();
        let mut seen: BTreeSet<&str> = BTreeSet::new();
        for v in &self.verdicts {
            seen.insert(&v.source.source_key);
            if v.result.is_err() {
                failed.insert(&v.source.source_key);
            }
        }
        seen.difference(&failed).map(|k| (*k).to_string()).collect()
    }

    /// The verdicts that failed.
    pub fn failures(&self) -> impl Iterator<Item = &SourceVerdict> {
        self.verdicts.iter().filter(|v| v.result.is_err())
    }
}

/// Validate one resolved chain for one disclosed source: the leaf hashes
/// to `leaf_sha256`, the chain validates for server authentication at
/// `observed_at_secs` against `roots`, and the leaf names `host`.
///
/// The unit a caller memoizes: for one `(leaf, host)` the answer changes
/// only with the observation time, and a bank's leaf changes only on
/// rotation.
pub fn verify_chain(
    leaf_sha256: &[u8; 32],
    host: &str,
    observed_at_secs: i64,
    chain: &[Vec<u8>],
    roots: &RootSet,
) -> Result<(), ChainError> {
    let Some((leaf, intermediates)) = chain.split_first() else {
        return Err(ChainError::EmptyChain { leaf: *leaf_sha256 });
    };
    let actual: [u8; 32] = Sha256::digest(leaf).into();
    if actual != *leaf_sha256 {
        return Err(ChainError::LeafHashMismatch {
            expected: *leaf_sha256,
            actual,
        });
    }
    let at = u64::try_from(observed_at_secs)
        .map_err(|_| ChainError::InvalidObservationTime(observed_at_secs))?;
    let leaf_der = CertificateDer::from(leaf.as_slice());
    let end_entity = webpki::EndEntityCert::try_from(&leaf_der)
        .map_err(|e| ChainError::InvalidLeaf(e.to_string()))?;
    let intermediates: Vec<CertificateDer<'_>> = intermediates
        .iter()
        .map(|c| CertificateDer::from(c.as_slice()))
        .collect();
    end_entity
        .verify_for_usage(
            webpki::ALL_VERIFICATION_ALGS,
            &roots.anchors,
            &intermediates,
            UnixTime::since_unix_epoch(Duration::from_secs(at)),
            webpki::KeyUsage::server_auth(),
            None,
            None,
        )
        .map_err(|e| ChainError::ChainInvalid(e.to_string()))?;
    let name = ServerName::try_from(host).map_err(|e| ChainError::InvalidHost {
        host: host.to_string(),
        reason: e.to_string(),
    })?;
    end_entity
        .verify_is_valid_for_subject_name(&name)
        .map_err(|e| ChainError::HostNotNamed {
            host: host.to_string(),
            reason: e.to_string(),
        })?;
    Ok(())
}

/// Step 3 of RFC-0018 "Verification": every disclosed source is one the
/// manifest enables, from the host the manifest (and the policy, when it
/// names one) states, under a certificate chain that validates at the
/// observation time against `roots` and names that host.
///
/// `chains` maps leaf hashes to the chains resolved for them (DER, leaf
/// first); a source whose leaf is absent is `ChainUnavailable`. Nothing is
/// fetched here.
pub fn verify_reference_sources(
    evidence: &ReferenceEvidence,
    manifest: &ManifestFields<'_>,
    chains: &BTreeMap<[u8; 32], Vec<Vec<u8>>>,
    roots: &RootSet,
    policy: &SourcePolicy,
) -> SourceReport {
    let verdicts = evidence
        .sources()
        .iter()
        .map(|source| SourceVerdict {
            source: source.clone(),
            result: verify_source(source, manifest, chains, roots, policy),
        })
        .collect();
    SourceReport { verdicts }
}

fn verify_source(
    source: &ReferenceSource,
    manifest: &ManifestFields<'_>,
    chains: &BTreeMap<[u8; 32], Vec<Vec<u8>>>,
    roots: &RootSet,
    policy: &SourcePolicy,
) -> Result<(), ChainError> {
    let hosts: Vec<&str> = manifest.reference_hosts(&source.source_key).collect();
    if hosts.is_empty() {
        return Err(ChainError::SourceNotInManifest {
            key: source.source_key.clone(),
        });
    }
    if !hosts.contains(&source.host.as_str()) {
        return Err(ChainError::HostNotInManifest {
            key: source.source_key.clone(),
            expected: hosts.iter().map(|h| (*h).to_string()).collect(),
            actual: source.host.clone(),
        });
    }
    if let Some(expected) = policy.reference_sources.get(&source.source_key) {
        if *expected != source.host {
            return Err(ChainError::HostNotAccepted {
                key: source.source_key.clone(),
                expected: expected.clone(),
                actual: source.host.clone(),
            });
        }
    }
    let chain = chains
        .get(&source.leaf_sha256)
        .ok_or(ChainError::ChainUnavailable {
            leaf: source.leaf_sha256,
        })?;
    verify_chain(
        &source.leaf_sha256,
        &source.host,
        source.observed_at_secs,
        chain,
        roots,
    )
}

// ── Routes ───────────────────────────────────────────────────────────────

/// The wire fields of one change's reference (RFC-0018): the route it
/// discloses and the rate it was judged by.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RouteFields<'a> {
    /// `ExchangeRate.reference_route`: indices into the evidence rows, in
    /// route order.
    pub route: &'a [u32],
    /// ISO 4217 numeric code of the record's currency
    /// (`ExchangeRate.source`).
    pub from: u16,
    /// ISO 4217 numeric code of the settlement currency
    /// (`ExchangeRate.rate.currency`).
    pub to: u16,
    /// The rate the service quoted, `1 from = service_rate to`
    /// ([`money_to_decimal`] of `ExchangeRate.rate`).
    pub service_rate: Decimal,
    /// Whether the change carries a `settlement_amount`: under `refuse` a
    /// breaching rate must not have been applied.
    pub has_settlement_amount: bool,
    /// Whether the record is settled (`TRANSACTION_STATUS_POSTED`): only a
    /// settled record is rated (RFC-0017), so a route on any other fails.
    pub posted: bool,
    /// The UTC day of the record's settlement instant, the day its rate
    /// was quoted for; `None` when the record carries none.
    pub settlement_day: Option<NaiveDate>,
}

/// `(units, atto)` of a wire `Money` as a decimal, the way the enclave
/// reads a quoted rate.
pub fn money_to_decimal(units: u64, atto: u64) -> Decimal {
    Decimal::from(units) + Decimal::from(atto) / Decimal::from(1_000_000_000_000_000_000u64)
}

/// The recomputed reference of one change.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Deviation {
    /// `1 from = reference to`, the cross rate along the disclosed route.
    pub reference: Decimal,
    /// `|service ÷ reference − 1|` in basis points, as the enclave rounds
    /// it.
    pub deviation_bps: u32,
    /// Whether the deviation exceeds the manifest's tolerance.
    pub breach: bool,
    /// How many published rows the route chains.
    pub route_len: usize,
}

/// Why a disclosed route does not stand.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum RouteError {
    /// An index does not name a row of the evidence.
    #[error("route index {index} is out of range ({rows} rows disclosed)")]
    IndexOutOfRange { index: u32, rows: usize },
    /// The record is not settled, yet carries a rate: the enclave rates
    /// settled records only.
    #[error("the record is not settled, yet carries an exchange rate")]
    NotSettled,
    /// The record is settled but carries no settlement instant to have
    /// been quoted at.
    #[error("the record carries an exchange rate but no settlement instant")]
    NoSettlementDay,
    /// A hop's row is dated after the day the record settled.
    #[error("hop {index} uses a row of {value_date}, after the settlement day {settlement_day}")]
    RowAfterSettlement {
        index: usize,
        value_date: NaiveDate,
        settlement_day: NaiveDate,
    },
    /// A hop's row is older than the manifest's carry-forward bound allows.
    #[error(
        "hop {index} uses a row of {value_date}, more than {lookback_days} days before the \
         settlement day {settlement_day}"
    )]
    RowTooOld {
        index: usize,
        value_date: NaiveDate,
        settlement_day: NaiveDate,
        lookback_days: u32,
    },
    /// A hop's source did not verify in step 3.
    #[error("hop {index} leans on source '{key}', which did not verify")]
    UnverifiedSource { index: usize, key: String },
    /// A currency code is not one in force.
    #[error("currency code {0} is not a current ISO 4217 code")]
    UnknownCurrency(u16),
    /// The hops do not chain from the record's currency.
    #[error("route does not chain: {0}")]
    Disconnected(String),
    /// The route ends somewhere other than the settlement currency.
    #[error("route ends at {actual}, the settlement currency is {expected}")]
    WrongEnd { expected: String, actual: String },
    /// An empty route for a conversion between two currencies.
    #[error("empty route between different currencies")]
    EmptyRoute,
    /// The cross rate or the deviation cannot be computed (a zero rate, an
    /// overflow).
    #[error("no cross rate along the route (a zero or overflowing rate)")]
    NoCrossRate,
    /// Under `refuse` the enclave delivered a settlement amount at a rate
    /// that breaches the tolerance it disclosed.
    #[error(
        "rate deviates {deviation_bps} bps from the reference, over the {max_bps} bps tolerance, \
         yet a settlement amount was delivered under refuse mode"
    )]
    BreachUnderRefuse { deviation_bps: u32, max_bps: u32 },
    /// The manifest's `reference_mode` byte is not one this verifier knows.
    #[error("unknown reference mode byte {0}")]
    UnknownMode(u8),
}

fn currency(code: u16) -> Result<CbrCurrency, RouteError> {
    pso_cbr_core::iso4217::Currency::try_from(code)
        .map(CbrCurrency::Iso)
        .map_err(|_| RouteError::UnknownCurrency(code))
}

/// The ISO 4217 numeric code of a currency named by its alpha-3 code
/// (`EUR`) or its numeric code (`978`), for a verifier reading operator
/// input. `None` for a code not in force.
pub fn currency_code(text: &str) -> Option<u16> {
    let text = text.trim();
    if let Ok(n) = text.parse::<u16>() {
        return currency(n).ok().map(|_| n);
    }
    CbrCurrency::new(text)
        .ok()
        .and_then(|c| c.iso())
        .map(|c| c as u16)
}

/// The alpha-3 code of an ISO 4217 numeric code (`978` → `EUR`), or the
/// number itself for one not in force, for printing.
pub fn currency_name(code: u16) -> String {
    currency(code).map_or_else(|_| code.to_string(), |c| c.as_str().to_string())
}

/// Step 4 of RFC-0018 "Verification" for one change: confirm the record is
/// settled, resolve the route's indices to rows every source of which
/// verified and each dated within `[settlement day − lookback_days,
/// settlement day]`, rebuild the route with the enclave's arithmetic,
/// confirm it runs from the record's currency to the settlement currency,
/// recompute the cross rate and the deviation, and compare with the
/// manifest's tolerance.
///
/// Under `reference_mode = refuse` a change that carries both a settlement
/// amount and a breaching route fails ([`RouteError::BreachUnderRefuse`]);
/// under `warn` the breach is reported in the returned [`Deviation`].
pub fn verify_reference_route(
    fields: &RouteFields<'_>,
    evidence: &ReferenceEvidence,
    verified_sources: &BTreeSet<String>,
    manifest: &ManifestFields<'_>,
) -> Result<Deviation, RouteError> {
    if !fields.posted {
        return Err(RouteError::NotSettled);
    }
    let settlement_day = fields.settlement_day.ok_or(RouteError::NoSettlementDay)?;
    let oldest = settlement_day
        .checked_sub_days(Days::new(u64::from(manifest.lookback_days)))
        .unwrap_or(NaiveDate::MIN);
    let from = currency(fields.from)?;
    let to = currency(fields.to)?;
    if fields.route.is_empty() && from != to {
        return Err(RouteError::EmptyRoute);
    }
    let mut hops = Vec::with_capacity(fields.route.len());
    for (position, &index) in fields.route.iter().enumerate() {
        let row = usize::try_from(index)
            .ok()
            .and_then(|i| evidence.row(i))
            .ok_or(RouteError::IndexOutOfRange {
                index,
                rows: evidence.rows().len(),
            })?;
        if !verified_sources.contains(&row.source_key) {
            return Err(RouteError::UnverifiedSource {
                index: position,
                key: row.source_key.clone(),
            });
        }
        if row.value_date > settlement_day {
            return Err(RouteError::RowAfterSettlement {
                index: position,
                value_date: row.value_date,
                settlement_day,
            });
        }
        if row.value_date < oldest {
            return Err(RouteError::RowTooOld {
                index: position,
                value_date: row.value_date,
                settlement_day,
                lookback_days: manifest.lookback_days,
            });
        }
        hops.push(Hop {
            source: row.source_key.clone(),
            rate: Rate::new(
                row.value_date,
                currency(row.base)?,
                currency(row.quote)?,
                row.rate,
            ),
        });
    }
    let route = Route::new(from, hops).map_err(|e| RouteError::Disconnected(e.to_string()))?;
    if route.end() != to {
        return Err(RouteError::WrongEnd {
            expected: to.as_str().to_string(),
            actual: route.end().as_str().to_string(),
        });
    }
    let reference = route
        .cross_rate()
        .filter(|r| !r.is_zero())
        .ok_or(RouteError::NoCrossRate)?;
    let bps = deviation_bps(fields.service_rate, reference).ok_or(RouteError::NoCrossRate)?;
    let breach = bps > manifest.max_deviation_bps;
    match manifest.reference_mode {
        REFERENCE_MODE_WARN => {}
        REFERENCE_MODE_REFUSE => {
            if breach && fields.has_settlement_amount {
                return Err(RouteError::BreachUnderRefuse {
                    deviation_bps: bps,
                    max_bps: manifest.max_deviation_bps,
                });
            }
        }
        other => return Err(RouteError::UnknownMode(other)),
    }
    Ok(Deviation {
        reference,
        deviation_bps: bps,
        breach,
        route_len: route.len(),
    })
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)] // test code: a panic is the report

    use super::*;
    use chrono::NaiveDate;
    use rcgen::{BasicConstraints, CertificateParams, DnType, IsCa, Issuer, KeyPair};

    const PEERS: &[Vec<u8>] = &[];
    const SRS: &[u8; 32] = &[0xD1; 32];
    const PINS: &[[u8; 32]] = &[[0xCA; 32]];

    fn sources() -> Vec<(String, String)> {
        vec![
            ("ECB".into(), "bank.example".into()),
            ("FED".into(), "fed.example".into()),
        ]
    }

    fn manifest<'a>(sources: &'a [(String, String)], mode: u8) -> ManifestFields<'a> {
        ManifestFields {
            schema_version: 7,
            provider: "teller",
            build_profile: "release",
            effective_base_url: "https://api.teller.io",
            provider_environment: "production",
            bank_identifier_scheme: "aba",
            credential_id: "app_123",
            sealing_key_is_zero: false,
            peer_measurements: PEERS,
            srs_digest: SRS,
            jurisdiction: "US",
            upstream_pins: PINS,
            exchange_rate_endpoint: "rates.example:8443",
            exchange_rate_pins: &[],
            reference_sources: sources,
            max_deviation_bps: 500,
            reference_mode: mode,
            lookback_days: 10,
            fingerprint_genesis_secs: 1_767_225_600,
            fingerprint_day_secs: 86_400,
        }
    }

    fn d(s: &str) -> NaiveDate {
        NaiveDate::parse_from_str(s, "%Y-%m-%d").unwrap()
    }

    fn dec(s: &str) -> Decimal {
        s.parse().unwrap()
    }

    fn row(key: &str, base: u16, quote: u16, date: &str, rate: &str) -> ReferenceRow {
        ReferenceRow {
            source_key: key.into(),
            base,
            quote,
            value_date: d(date),
            rate: dec(rate),
        }
    }

    /// A throwaway CA and a bank leaf for `bank.example`, valid over 2026.
    struct Pki {
        ca: Vec<u8>,
        other_ca: Vec<u8>,
        leaf: Vec<u8>,
        leaf_sha256: [u8; 32],
    }

    fn ymd(y: i32, m: u8, day: u8) -> time::OffsetDateTime {
        time::Date::from_calendar_date(y, time::Month::try_from(m).unwrap(), day)
            .unwrap()
            .midnight()
            .assume_utc()
    }

    fn pki() -> Pki {
        let ca_key = KeyPair::generate().unwrap();
        let mut ca_params = CertificateParams::new(Vec::<String>::new()).unwrap();
        ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        ca_params
            .distinguished_name
            .push(DnType::CommonName, "bdp-sync-validator test root");
        let ca = ca_params.self_signed(&ca_key).unwrap();
        let issuer = Issuer::new(ca_params, ca_key);

        let other_key = KeyPair::generate().unwrap();
        let mut other_params = CertificateParams::new(Vec::<String>::new()).unwrap();
        other_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        let other_ca = other_params.self_signed(&other_key).unwrap();

        let leaf_key = KeyPair::generate().unwrap();
        let mut leaf_params = CertificateParams::new(vec!["bank.example".to_owned()]).unwrap();
        leaf_params.not_before = ymd(2026, 1, 1);
        leaf_params.not_after = ymd(2027, 1, 1);
        let leaf = leaf_params.signed_by(&leaf_key, &issuer).unwrap();
        let leaf_der = leaf.der().to_vec();
        Pki {
            ca: ca.der().to_vec(),
            other_ca: other_ca.der().to_vec(),
            leaf_sha256: Sha256::digest(&leaf_der).into(),
            leaf: leaf_der,
        }
    }

    /// 2026-06-01T00:00:00Z.
    const OBSERVED: i64 = 1_780_272_000;

    fn roots(pki: &Pki) -> RootSet {
        let mut roots = RootSet::empty();
        roots.add_der(&pki.ca).unwrap();
        roots
    }

    #[test]
    fn evidence_digest_agrees_with_what_is_disclosed() {
        let evidence = ReferenceEvidence::from_parts(
            Vec::new(),
            vec![row("ECB", 978, 840, "2026-06-01", "1.0956")],
        );
        let digest = evidence.digest();
        assert_eq!(evidence_digest(Some(&evidence)), digest);
        assert_eq!(evidence_digest(None), NO_REFERENCE_EVIDENCE);

        assert_eq!(
            verify_reference_evidence_digest(Some(&evidence), &digest, true),
            Ok(())
        );
        assert_eq!(
            verify_reference_evidence_digest(None, &NO_REFERENCE_EVIDENCE, false),
            Ok(())
        );
        // A stream with routes and the all-zero digest fails.
        assert_eq!(
            verify_reference_evidence_digest(None, &NO_REFERENCE_EVIDENCE, true),
            Err(EvidenceDigestError::MissingReferenceEvidence)
        );
        assert_eq!(
            verify_reference_evidence_digest(Some(&evidence), &NO_REFERENCE_EVIDENCE, false),
            Err(EvidenceDigestError::UnsignedEvidence)
        );
        assert!(matches!(
            verify_reference_evidence_digest(None, &digest, false),
            Err(EvidenceDigestError::UndisclosedEvidence { .. })
        ));
        let other = ReferenceEvidence::from_parts(
            Vec::new(),
            vec![row("ECB", 978, 840, "2026-06-01", "1.0957")],
        );
        assert!(matches!(
            verify_reference_evidence_digest(Some(&other), &digest, true),
            Err(EvidenceDigestError::DigestMismatch { .. })
        ));
    }

    #[test]
    fn a_synthetic_chain_validates_at_the_observation_time() {
        let pki = pki();
        let chain = vec![pki.leaf.clone(), pki.ca.clone()];
        let roots = roots(&pki);
        assert_eq!(
            verify_chain(&pki.leaf_sha256, "bank.example", OBSERVED, &chain, &roots),
            Ok(())
        );
        // The chain without the root works too: the root is an anchor.
        assert_eq!(
            verify_chain(
                &pki.leaf_sha256,
                "bank.example",
                OBSERVED,
                std::slice::from_ref(&pki.leaf),
                &roots
            ),
            Ok(())
        );
        // Expired: a year after not_after.
        assert!(matches!(
            verify_chain(
                &pki.leaf_sha256,
                "bank.example",
                OBSERVED + 2 * 365 * 86_400,
                &chain,
                &roots
            ),
            Err(ChainError::ChainInvalid(_))
        ));
        // Not yet valid.
        assert!(matches!(
            verify_chain(
                &pki.leaf_sha256,
                "bank.example",
                1_600_000_000,
                &chain,
                &roots
            ),
            Err(ChainError::ChainInvalid(_))
        ));
        // Wrong host.
        assert!(matches!(
            verify_chain(&pki.leaf_sha256, "other.example", OBSERVED, &chain, &roots),
            Err(ChainError::HostNotNamed { .. })
        ));
        // Wrong leaf hash.
        assert!(matches!(
            verify_chain(&[0x11; 32], "bank.example", OBSERVED, &chain, &roots),
            Err(ChainError::LeafHashMismatch { .. })
        ));
        // Untrusted root.
        let mut other = RootSet::empty();
        other.add_der(&pki.other_ca).unwrap();
        assert!(matches!(
            verify_chain(&pki.leaf_sha256, "bank.example", OBSERVED, &chain, &other),
            Err(ChainError::ChainInvalid(_))
        ));
        assert!(matches!(
            verify_chain(
                &pki.leaf_sha256,
                "bank.example",
                OBSERVED,
                &chain,
                &RootSet::empty()
            ),
            Err(ChainError::ChainInvalid(_))
        ));
        // The bundled roots do not know a throwaway CA, and are many.
        assert!(RootSet::bundled().len() > 100);
        assert!(matches!(
            verify_chain(
                &pki.leaf_sha256,
                "bank.example",
                OBSERVED,
                &chain,
                &RootSet::bundled()
            ),
            Err(ChainError::ChainInvalid(_))
        ));
        assert_eq!(
            verify_chain(&pki.leaf_sha256, "bank.example", OBSERVED, &[], &roots),
            Err(ChainError::EmptyChain {
                leaf: pki.leaf_sha256
            })
        );
        assert_eq!(
            verify_chain(&pki.leaf_sha256, "bank.example", -1, &chain, &roots),
            Err(ChainError::InvalidObservationTime(-1))
        );
    }

    #[test]
    fn pem_round_trips_the_retrieval_endpoint_form() {
        let pki = pki();
        let pem = [&pki.leaf, &pki.ca]
            .iter()
            .map(|der| {
                format!(
                    "-----BEGIN CERTIFICATE-----\n{}\n-----END CERTIFICATE-----\n",
                    base64::engine::general_purpose::STANDARD.encode(der)
                )
            })
            .collect::<String>();
        assert_eq!(
            pem_certificates(&pem).unwrap(),
            vec![pki.leaf.clone(), pki.ca.clone()]
        );
        let mut roots = RootSet::empty();
        assert_eq!(roots.add_pem(&pem).unwrap(), 2);
        assert!(matches!(
            pem_certificates("nothing"),
            Err(ChainError::Pem(_))
        ));
        assert!(matches!(
            pem_certificates("-----BEGIN CERTIFICATE-----\nabc"),
            Err(ChainError::Pem(_))
        ));
    }

    #[test]
    fn sources_are_judged_against_manifest_policy_and_chain() {
        let pki = pki();
        let sources = sources();
        let m = manifest(&sources, REFERENCE_MODE_WARN);
        let roots = roots(&pki);
        let mut chains = BTreeMap::new();
        chains.insert(pki.leaf_sha256, vec![pki.leaf.clone(), pki.ca.clone()]);
        let source = |key: &str, host: &str, leaf: [u8; 32]| ReferenceSource {
            source_key: key.into(),
            host: host.into(),
            observed_at_secs: OBSERVED,
            leaf_sha256: leaf,
        };
        let evidence = ReferenceEvidence::from_parts(
            vec![
                source("ECB", "bank.example", pki.leaf_sha256),
                source("FED", "fed.example", [0x22; 32]),
                source("BOE", "bank.example", pki.leaf_sha256),
                source("ECB", "mirror.example", pki.leaf_sha256),
            ],
            Vec::new(),
        );
        let report =
            verify_reference_sources(&evidence, &m, &chains, &roots, &SourcePolicy::permissive());
        assert_eq!(report.verdicts.len(), 4);
        let by_key_host = |k: &str, h: &str| {
            report
                .verdicts
                .iter()
                .find(|v| v.source.source_key == k && v.source.host == h)
                .unwrap()
                .result
                .clone()
        };
        assert_eq!(by_key_host("ECB", "bank.example"), Ok(()));
        assert_eq!(
            by_key_host("FED", "fed.example"),
            Err(ChainError::ChainUnavailable { leaf: [0x22; 32] })
        );
        assert!(matches!(
            by_key_host("BOE", "bank.example"),
            Err(ChainError::SourceNotInManifest { .. })
        ));
        assert!(matches!(
            by_key_host("ECB", "mirror.example"),
            Err(ChainError::HostNotInManifest { .. })
        ));
        assert!(!report.all_verified());
        // ECB has one failing entry (the mirror), so it is not a verified
        // key; nothing else verified either.
        assert!(report.verified_keys().is_empty());
        assert_eq!(report.failures().count(), 3);

        // Only the good entry: verified, and the key counts.
        let good = ReferenceEvidence::from_parts(
            vec![source("ECB", "bank.example", pki.leaf_sha256)],
            Vec::new(),
        );
        let report =
            verify_reference_sources(&good, &m, &chains, &roots, &SourcePolicy::permissive());
        assert!(report.all_verified());
        assert_eq!(report.verified_keys(), BTreeSet::from(["ECB".to_string()]));

        // A policy accepting ECB from another host refuses this one.
        let mut policy = SourcePolicy::permissive();
        policy
            .reference_sources
            .insert("ECB".into(), "data-api.ecb.europa.eu".into());
        let report = verify_reference_sources(&good, &m, &chains, &roots, &policy);
        assert!(matches!(
            report.verdicts[0].result,
            Err(ChainError::HostNotAccepted { .. })
        ));
    }

    /// The cbr crate's documented two-hop fixture: NOK → JPY through EUR,
    /// both rows the ECB's. What the enclave's `Graph::shortest_route`
    /// finds, the verifier rebuilds from the disclosed indices to the same
    /// cross rate.
    fn two_hop_evidence() -> (ReferenceEvidence, Vec<u32>) {
        let evidence = ReferenceEvidence::from_parts(
            Vec::new(),
            vec![
                row("ECB", 978, 392, "2024-01-05", "161.2"),
                row("ECB", 978, 578, "2024-01-05", "11.3"),
                row("FED", 840, 392, "2024-01-05", "147.1"),
            ],
        );
        let eur_nok = evidence
            .index_of(&row("ECB", 978, 578, "2024-01-05", "11.3"))
            .unwrap();
        let eur_jpy = evidence
            .index_of(&row("ECB", 978, 392, "2024-01-05", "161.2"))
            .unwrap();
        let index = |i: usize| u32::try_from(i).expect("a route index fits u32");
        (evidence, vec![index(eur_nok), index(eur_jpy)])
    }

    #[test]
    fn a_two_hop_route_recomputes_to_the_enclaves_cross_rate() {
        use pso_cbr_core::route::Graph;

        let (evidence, route) = two_hop_evidence();
        let sources = sources();
        let m = manifest(&sources, REFERENCE_MODE_WARN);
        let verified = BTreeSet::from(["ECB".to_string(), "FED".to_string()]);

        // What the enclave computes over the same rows.
        let rows: Vec<(&str, Rate)> = evidence
            .rows()
            .iter()
            .map(|r| {
                (
                    r.source_key.as_str(),
                    Rate::new(
                        r.value_date,
                        currency(r.base).unwrap(),
                        currency(r.quote).unwrap(),
                        r.rate,
                    ),
                )
            })
            .collect();
        let graph = Graph::new(rows.iter().map(|(s, r)| (*s, r)));
        let found = graph
            .shortest_route(currency(578).unwrap(), currency(392).unwrap(), 3)
            .unwrap();
        let expected = found.cross_rate().unwrap();
        assert_eq!(expected, dec("1") / dec("11.3") * dec("161.2"));

        // The service quoted the reference exactly: zero deviation.
        let fields = RouteFields {
            route: &route,
            from: 578,
            to: 392,
            service_rate: expected,
            has_settlement_amount: true,
            posted: true,
            // Monday: Friday's rows carried over the weekend.
            settlement_day: Some(d("2024-01-08")),
        };
        let deviation = verify_reference_route(&fields, &evidence, &verified, &m).unwrap();
        assert_eq!(deviation.reference, expected);
        assert_eq!(deviation.deviation_bps, 0);
        assert!(!deviation.breach);
        assert_eq!(deviation.route_len, 2);

        // Two percent off: 200 bps, under the 500 bps tolerance.
        let off = RouteFields {
            service_rate: expected * dec("1.02"),
            ..fields.clone()
        };
        let deviation = verify_reference_route(&off, &evidence, &verified, &m).unwrap();
        assert_eq!(deviation.deviation_bps, 200);
        assert!(!deviation.breach);
    }

    #[test]
    fn a_breach_is_reported_under_warn_and_fails_under_refuse() {
        let (evidence, route) = two_hop_evidence();
        let sources = sources();
        let verified = BTreeSet::from(["ECB".to_string()]);
        let reference = dec("1") / dec("11.3") * dec("161.2");
        let breaching = RouteFields {
            route: &route,
            from: 578,
            to: 392,
            service_rate: reference * dec("1.10"),
            has_settlement_amount: true,
            posted: true,
            // Monday: Friday's rows carried over the weekend.
            settlement_day: Some(d("2024-01-08")),
        };
        let warn = manifest(&sources, REFERENCE_MODE_WARN);
        let deviation = verify_reference_route(&breaching, &evidence, &verified, &warn).unwrap();
        assert_eq!(deviation.deviation_bps, 1000);
        assert!(deviation.breach);

        let refuse = manifest(&sources, REFERENCE_MODE_REFUSE);
        assert_eq!(
            verify_reference_route(&breaching, &evidence, &verified, &refuse),
            Err(RouteError::BreachUnderRefuse {
                deviation_bps: 1000,
                max_bps: 500,
            })
        );
        // Under refuse a breaching route without a settlement amount is
        // what the enclave delivers (RATE_OUT_OF_TOLERANCE): reported, not
        // failed.
        let withheld = RouteFields {
            has_settlement_amount: false,
            ..breaching.clone()
        };
        let deviation = verify_reference_route(&withheld, &evidence, &verified, &refuse).unwrap();
        assert!(deviation.breach);

        let odd = manifest(&sources, 9);
        assert_eq!(
            verify_reference_route(&withheld, &evidence, &verified, &odd),
            Err(RouteError::UnknownMode(9))
        );
    }

    #[test]
    fn every_row_lies_within_the_lookback_before_a_settled_records_day() {
        let (evidence, route) = two_hop_evidence();
        let sources = sources();
        let m = manifest(&sources, REFERENCE_MODE_WARN);
        assert_eq!(m.lookback_days, 10);
        let verified = BTreeSet::from(["ECB".to_string()]);
        let settled_on = |day: &str| RouteFields {
            route: &route,
            from: 578,
            to: 392,
            service_rate: dec("14"),
            has_settlement_amount: true,
            posted: true,
            settlement_day: Some(d(day)),
        };
        let verify =
            |fields: &RouteFields<'_>| verify_reference_route(fields, &evidence, &verified, &m);

        assert!(
            verify(&settled_on("2024-01-05")).is_ok(),
            "the day's own rows"
        );
        assert!(
            verify(&settled_on("2024-01-15")).is_ok(),
            "rows exactly lookback_days old"
        );
        assert_eq!(
            verify(&settled_on("2024-01-04")),
            Err(RouteError::RowAfterSettlement {
                index: 0,
                value_date: d("2024-01-05"),
                settlement_day: d("2024-01-04"),
            }),
            "a rate published after the record settled"
        );
        assert_eq!(
            verify(&settled_on("2024-01-16")),
            Err(RouteError::RowTooOld {
                index: 0,
                value_date: d("2024-01-05"),
                settlement_day: d("2024-01-16"),
                lookback_days: 10,
            }),
            "older than the enclave may carry a row"
        );
        assert_eq!(
            verify(&RouteFields {
                posted: false,
                ..settled_on("2024-01-08")
            }),
            Err(RouteError::NotSettled),
            "a pending record is never rated"
        );
        assert_eq!(
            verify(&RouteFields {
                settlement_day: None,
                ..settled_on("2024-01-08")
            }),
            Err(RouteError::NoSettlementDay)
        );
    }

    #[test]
    fn a_route_must_resolve_chain_and_end_where_it_says() {
        let (evidence, route) = two_hop_evidence();
        let sources = sources();
        let m = manifest(&sources, REFERENCE_MODE_WARN);
        let verified = BTreeSet::from(["ECB".to_string(), "FED".to_string()]);
        let fields = RouteFields {
            route: &route,
            from: 578,
            to: 392,
            service_rate: dec("14"),
            has_settlement_amount: true,
            posted: true,
            // Monday: Friday's rows carried over the weekend.
            settlement_day: Some(d("2024-01-08")),
        };

        // An index past the rows.
        let bad = [route[0], 9];
        assert_eq!(
            verify_reference_route(
                &RouteFields {
                    route: &bad,
                    ..fields.clone()
                },
                &evidence,
                &verified,
                &m
            ),
            Err(RouteError::IndexOutOfRange { index: 9, rows: 3 })
        );
        // A hop whose source did not verify.
        let only_fed = BTreeSet::from(["FED".to_string()]);
        assert_eq!(
            verify_reference_route(&fields, &evidence, &only_fed, &m),
            Err(RouteError::UnverifiedSource {
                index: 0,
                key: "ECB".into()
            })
        );
        // Hops out of order do not chain from NOK.
        let swapped = [route[1], route[0]];
        assert!(matches!(
            verify_reference_route(
                &RouteFields {
                    route: &swapped,
                    ..fields.clone()
                },
                &evidence,
                &verified,
                &m
            ),
            Err(RouteError::Disconnected(_))
        ));
        // The route ends at JPY, not USD.
        assert_eq!(
            verify_reference_route(
                &RouteFields {
                    to: 840,
                    ..fields.clone()
                },
                &evidence,
                &verified,
                &m
            ),
            Err(RouteError::WrongEnd {
                expected: "USD".into(),
                actual: "JPY".into(),
            })
        );
        // No route between different currencies.
        assert_eq!(
            verify_reference_route(
                &RouteFields {
                    route: &[],
                    ..fields.clone()
                },
                &evidence,
                &verified,
                &m
            ),
            Err(RouteError::EmptyRoute)
        );
        assert_eq!(
            verify_reference_route(
                &RouteFields {
                    from: 1,
                    ..fields.clone()
                },
                &evidence,
                &verified,
                &m
            ),
            Err(RouteError::UnknownCurrency(1))
        );
    }

    #[test]
    fn currency_codes_read_both_spellings() {
        assert_eq!(currency_code("EUR"), Some(978));
        assert_eq!(currency_code(" usd "), Some(840));
        assert_eq!(currency_code("978"), Some(978));
        assert_eq!(currency_code("1"), None);
        assert_eq!(currency_code("XXX?"), None);
        assert_eq!(currency_name(978), "EUR");
        assert_eq!(currency_name(1), "1");
    }

    #[test]
    fn money_to_decimal_reads_the_fixed_point() {
        assert_eq!(money_to_decimal(1, 95_600_000_000_000_000), dec("1.0956"));
        assert_eq!(money_to_decimal(147, 0), dec("147"));
        assert_eq!(money_to_decimal(0, 1), dec("0.000000000000000001"));
    }
}
