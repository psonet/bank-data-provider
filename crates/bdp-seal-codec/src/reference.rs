//! The reference evidence of one sync (RFC-0018): which central banks the
//! session's reference rates came from, and the published rows they were
//! computed from.
//!
//! The exchange-rate stage checks every rate the service quotes against a
//! reference routed through central-bank rows. What it used is a **sync
//! fact**, so it travels beside the `SyncCommitment` rather than in the
//! boot-time manifest: one [`ReferenceSource`] per bank the session read
//! rows from (the SHA-256 of the end-entity certificate it presented, the
//! host, when the handshake was validated) and one [`ReferenceRow`] per
//! published row a route used, once each, with the bank's own value date.
//! A change on the stream references its route as indices into
//! [`ReferenceEvidence::rows`], so a verifier holding the rows recomputes
//! the cross rate and the deviation the enclave saw.
//!
//! Both lists are kept in the **canonical order** RFC-0018 fixes for the
//! evidence digest — sources by `(source_key, observed_at, leaf_sha256,
//! host)`, rows by `(source_key, base, quote, value_date, rate)` — so that
//! equal sets give equal sequences, and the indices on the wire mean the
//! same thing to the enclave and to every reader.
//!
//! # Canonical encoding
//!
//! ```text
//! u16le(schema_version = 1)
//! ‖ u32le(n) ‖ [ lp(source_key) ‖ lp(host) ‖ i64le(observed_at_secs) ‖ leaf_sha256 (32 bytes) ]*
//! ‖ u32le(m) ‖ [ lp(source_key) ‖ u16le(base) ‖ u16le(quote) ‖ i32le(value_date) ‖ lp(rate) ]*
//!
//! lp(x)           = u32le(len x) ‖ x
//! value_date      = days since 1970-01-01
//! rate            = the normalized decimal string ([`ReferenceRow::rate_string`])
//! evidence_digest = SHA-256(canonical bytes)
//! ```
//!
//! The digest is the trailing field of the `SYNC_COMMITMENT` payload; a
//! session that converted nothing, or a deployment with the check
//! disabled, signs [`NO_REFERENCE_EVIDENCE`] (all zero) there. Verifiers
//! rebuild the bytes from the wire (`bdp-sync-validator`) and compare.
//!
//! # Deviation
//!
//! [`deviation_bps`] is the one arithmetic both sides run over a quoted rate
//! and its reference, so the enclave's verdict and a verifier's recomputation
//! cannot differ by a rounding rule.
//!
//! This module is in the codec crate for the reason the settlement
//! statement is: the enclave assembles the evidence and verifiers read it,
//! and neither should depend on the other's crate to agree on its shape.

use std::cmp::Ordering;

use chrono::NaiveDate;
use rust_decimal::prelude::ToPrimitive;
use rust_decimal::Decimal;
use sha2::{Digest, Sha256};

use crate::wire::{push_len_prefixed, push_u32};

/// The evidence digest of a sync that used no reference: what the
/// `SYNC_COMMITMENT` payload carries when the session converted nothing or
/// the check is disabled.
pub const NO_REFERENCE_EVIDENCE: [u8; 32] = [0u8; 32];

/// One basis point is a ten-thousandth.
const BPS: Decimal = Decimal::from_parts(10_000, 0, 0, false, 0);

/// `|service ÷ reference − 1|` in basis points, rounded to the nearest
/// integer with ties to even (`rust_decimal::Decimal::round`), as the
/// enclave computes it before comparing with its tolerance.
///
/// `None` when the reference is zero or the arithmetic overflows: no
/// deviation can be stated, and the enclave reports no reference for such
/// a rate rather than a verdict.
pub fn deviation_bps(service: Decimal, reference: Decimal) -> Option<u32> {
    if reference.is_zero() {
        return None;
    }
    let deviation = service
        .checked_div(reference)?
        .checked_sub(Decimal::ONE)?
        .abs()
        .checked_mul(BPS)?;
    Some(deviation.round().to_u32().unwrap_or(u32::MAX))
}

/// One bank the session read rows from, under one certificate.
///
/// A bank fetched twice during a session under different leaves (a
/// rotation mid-session) appears twice, once per leaf.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct ReferenceSource {
    /// The `pso-cbr-providers` key (`ECB`, `FED`, `ECB:CHF`).
    pub source_key: String,
    /// The host the rows were fetched from, as sent in SNI; the name the
    /// leaf certificate must carry.
    pub host: String,
    /// When the handshake that presented the leaf was validated, seconds
    /// since the Unix epoch.
    pub observed_at_secs: i64,
    /// SHA-256 of the DER end-entity certificate the bank presented.
    pub leaf_sha256: [u8; 32],
}

impl ReferenceSource {
    /// The canonical order: by key, then observation time, then leaf, then
    /// host.
    fn canonical_key(&self) -> (&str, i64, &[u8; 32], &str) {
        (
            &self.source_key,
            self.observed_at_secs,
            &self.leaf_sha256,
            &self.host,
        )
    }
}

impl PartialOrd for ReferenceSource {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for ReferenceSource {
    fn cmp(&self, other: &Self) -> Ordering {
        self.canonical_key().cmp(&other.canonical_key())
    }
}

/// One published row a route used: `1 base = rate quote` on `value_date`,
/// as the bank stated it, nominal one.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct ReferenceRow {
    /// The key of the source that published the row.
    pub source_key: String,
    /// ISO 4217 numeric code of the currency one unit of which is priced.
    pub base: u16,
    /// ISO 4217 numeric code of the currency the price is expressed in.
    pub quote: u16,
    /// The value date the bank attached — the publication date, not the
    /// day the row may have been carried forward to.
    pub value_date: NaiveDate,
    /// Units of `quote` per one unit of `base`, as published.
    pub rate: Decimal,
}

impl ReferenceRow {
    /// The rate as the canonical form writes it: the normalized decimal
    /// string, with no trailing zeros.
    pub fn rate_string(&self) -> String {
        self.rate.normalize().to_string()
    }

    /// The value date as the canonical form writes it: days since
    /// 1970-01-01, negative before it.
    pub fn value_date_days(&self) -> i32 {
        let days =
            (self.value_date - NaiveDate::from_ymd_opt(1970, 1, 1).expect("epoch")).num_days();
        i32::try_from(days).expect("a value date fits i32 days")
    }

    fn canonical_key(&self) -> (&str, u16, u16, NaiveDate, Decimal) {
        (
            &self.source_key,
            self.base,
            self.quote,
            self.value_date,
            self.rate.normalize(),
        )
    }
}

impl PartialOrd for ReferenceRow {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for ReferenceRow {
    fn cmp(&self, other: &Self) -> Ordering {
        self.canonical_key().cmp(&other.canonical_key())
    }
}

/// The evidence of one sync session, in canonical order.
///
/// Built through [`ReferenceEvidence::from_parts`], which sorts and
/// deduplicates, so a value of this type is always in the order the digest
/// and the wire use. Empty when the session checked nothing.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ReferenceEvidence {
    sources: Vec<ReferenceSource>,
    rows: Vec<ReferenceRow>,
}

impl ReferenceEvidence {
    /// The schema version of the canonical form these types encode to.
    pub const SCHEMA_VERSION: u16 = 1;

    /// Sorts and deduplicates both lists into canonical order.
    pub fn from_parts(mut sources: Vec<ReferenceSource>, mut rows: Vec<ReferenceRow>) -> Self {
        sources.sort();
        sources.dedup();
        rows.sort();
        rows.dedup();
        Self { sources, rows }
    }

    /// The canonical form, versioned and length-prefixed (see the module
    /// docs).
    pub fn canonical_bytes(&self) -> Vec<u8> {
        let mut out =
            Vec::with_capacity(2 + 4 + self.sources.len() * 64 + 4 + self.rows.len() * 48);
        out.extend_from_slice(&Self::SCHEMA_VERSION.to_le_bytes());
        push_u32(&mut out, self.sources.len());
        for s in &self.sources {
            push_len_prefixed(&mut out, s.source_key.as_bytes());
            push_len_prefixed(&mut out, s.host.as_bytes());
            out.extend_from_slice(&s.observed_at_secs.to_le_bytes());
            out.extend_from_slice(&s.leaf_sha256);
        }
        push_u32(&mut out, self.rows.len());
        for r in &self.rows {
            push_len_prefixed(&mut out, r.source_key.as_bytes());
            out.extend_from_slice(&r.base.to_le_bytes());
            out.extend_from_slice(&r.quote.to_le_bytes());
            out.extend_from_slice(&r.value_date_days().to_le_bytes());
            push_len_prefixed(&mut out, r.rate_string().as_bytes());
        }
        out
    }

    /// `evidence_digest = SHA-256(canonical_bytes)`.
    pub fn digest(&self) -> [u8; 32] {
        Sha256::digest(self.canonical_bytes()).into()
    }

    /// The banks, by `(source_key, observed_at, leaf, host)`.
    pub fn sources(&self) -> &[ReferenceSource] {
        &self.sources
    }

    /// The rows, by `(source_key, base, quote, value_date, rate)`; a
    /// change's `reference_route` indexes into this.
    pub fn rows(&self) -> &[ReferenceRow] {
        &self.rows
    }

    /// Whether the session used no reference at all.
    pub fn is_empty(&self) -> bool {
        self.sources.is_empty() && self.rows.is_empty()
    }

    /// The position of `row` in [`rows`](Self::rows): the index a change
    /// discloses for that hop. `None` when the row is not part of this
    /// evidence.
    pub fn index_of(&self, row: &ReferenceRow) -> Option<usize> {
        self.rows.binary_search(row).ok()
    }

    /// The row at `index`, for a reader resolving a change's route.
    pub fn row(&self, index: usize) -> Option<&ReferenceRow> {
        self.rows.get(index)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn d(s: &str) -> NaiveDate {
        NaiveDate::parse_from_str(s, "%Y-%m-%d").expect("date")
    }

    fn row(key: &str, base: u16, quote: u16, date: &str, rate: &str) -> ReferenceRow {
        ReferenceRow {
            source_key: key.into(),
            base,
            quote,
            value_date: d(date),
            rate: rate.parse().expect("decimal"),
        }
    }

    fn source(key: &str, at: i64, leaf: u8) -> ReferenceSource {
        ReferenceSource {
            source_key: key.into(),
            host: format!("{}.example", key.to_lowercase()),
            observed_at_secs: at,
            leaf_sha256: [leaf; 32],
        }
    }

    #[test]
    fn from_parts_sorts_canonically_and_drops_duplicates() {
        let evidence = ReferenceEvidence::from_parts(
            vec![
                source("FED", 10, 2),
                source("ECB", 20, 1),
                source("ECB", 10, 1),
            ],
            vec![
                row("FED", 840, 392, "2026-09-18", "147.1"),
                row("ECB", 978, 840, "2026-09-18", "1.0956"),
                row("ECB", 978, 840, "2026-09-18", "1.09560"),
                row("ECB", 978, 392, "2026-09-17", "161.2"),
                row("ECB", 978, 840, "2026-09-17", "1.0950"),
            ],
        );
        let keys: Vec<(&str, i64)> = evidence
            .sources()
            .iter()
            .map(|s| (s.source_key.as_str(), s.observed_at_secs))
            .collect();
        assert_eq!(keys, [("ECB", 10), ("ECB", 20), ("FED", 10)]);
        let rows: Vec<(&str, u16, u16, NaiveDate)> = evidence
            .rows()
            .iter()
            .map(|r| (r.source_key.as_str(), r.base, r.quote, r.value_date))
            .collect();
        assert_eq!(
            rows,
            [
                ("ECB", 978, 392, d("2026-09-17")),
                ("ECB", 978, 840, d("2026-09-17")),
                ("ECB", 978, 840, d("2026-09-18")),
                ("FED", 840, 392, d("2026-09-18")),
            ],
            "a row equal up to trailing zeros is one row"
        );
        assert_eq!(evidence.rows()[2].rate_string(), "1.0956");
    }

    /// The layout of the module docs, byte for byte.
    #[test]
    fn canonical_layout_is_pinned() {
        let evidence = ReferenceEvidence::from_parts(
            vec![ReferenceSource {
                source_key: "ECB".into(),
                host: "data-api.ecb.europa.eu".into(),
                observed_at_secs: -7,
                leaf_sha256: [0xAB; 32],
            }],
            vec![row("ECB", 978, 840, "2026-09-18", "1.09560")],
        );
        let mut expected = Vec::new();
        expected.extend_from_slice(&1u16.to_le_bytes());
        expected.extend_from_slice(&1u32.to_le_bytes());
        expected.extend_from_slice(&3u32.to_le_bytes());
        expected.extend_from_slice(b"ECB");
        expected.extend_from_slice(&22u32.to_le_bytes());
        expected.extend_from_slice(b"data-api.ecb.europa.eu");
        expected.extend_from_slice(&(-7i64).to_le_bytes());
        expected.extend_from_slice(&[0xAB; 32]);
        expected.extend_from_slice(&1u32.to_le_bytes());
        expected.extend_from_slice(&3u32.to_le_bytes());
        expected.extend_from_slice(b"ECB");
        expected.extend_from_slice(&978u16.to_le_bytes());
        expected.extend_from_slice(&840u16.to_le_bytes());
        expected.extend_from_slice(&20_714i32.to_le_bytes());
        expected.extend_from_slice(&6u32.to_le_bytes());
        expected.extend_from_slice(b"1.0956");
        assert_eq!(evidence.canonical_bytes(), expected);
        let digest: [u8; 32] = Sha256::digest(&expected).into();
        assert_eq!(evidence.digest(), digest);
        assert_ne!(evidence.digest(), NO_REFERENCE_EVIDENCE);

        // The empty evidence is not the absent one: it has bytes of its
        // own, and its digest is not the all-zero placeholder.
        let empty = ReferenceEvidence::default();
        let mut expected = Vec::new();
        expected.extend_from_slice(&1u16.to_le_bytes());
        expected.extend_from_slice(&0u32.to_le_bytes());
        expected.extend_from_slice(&0u32.to_le_bytes());
        assert_eq!(empty.canonical_bytes(), expected);
        assert_ne!(empty.digest(), NO_REFERENCE_EVIDENCE);
    }

    #[test]
    fn every_field_changes_the_digest() {
        let base = ReferenceEvidence::from_parts(
            vec![source("ECB", 10, 1)],
            vec![row("ECB", 978, 840, "2026-09-18", "1.0956")],
        );
        let variants = [
            ReferenceEvidence::from_parts(vec![source("FED", 10, 1)], base.rows().to_vec()),
            ReferenceEvidence::from_parts(
                vec![ReferenceSource {
                    host: "other.example".into(),
                    ..source("ECB", 10, 1)
                }],
                base.rows().to_vec(),
            ),
            ReferenceEvidence::from_parts(vec![source("ECB", 11, 1)], base.rows().to_vec()),
            ReferenceEvidence::from_parts(vec![source("ECB", 10, 2)], base.rows().to_vec()),
            ReferenceEvidence::from_parts(
                base.sources().to_vec(),
                vec![row("FED", 978, 840, "2026-09-18", "1.0956")],
            ),
            ReferenceEvidence::from_parts(
                base.sources().to_vec(),
                vec![row("ECB", 977, 840, "2026-09-18", "1.0956")],
            ),
            ReferenceEvidence::from_parts(
                base.sources().to_vec(),
                vec![row("ECB", 978, 841, "2026-09-18", "1.0956")],
            ),
            ReferenceEvidence::from_parts(
                base.sources().to_vec(),
                vec![row("ECB", 978, 840, "2026-09-17", "1.0956")],
            ),
            ReferenceEvidence::from_parts(
                base.sources().to_vec(),
                vec![row("ECB", 978, 840, "2026-09-18", "1.0957")],
            ),
            ReferenceEvidence::from_parts(base.sources().to_vec(), Vec::new()),
            ReferenceEvidence::from_parts(Vec::new(), base.rows().to_vec()),
        ];
        for (i, v) in variants.iter().enumerate() {
            assert_ne!(v.digest(), base.digest(), "variant {i}");
        }
        // Order of construction does not matter: the digest is of the set.
        let shuffled = ReferenceEvidence::from_parts(
            vec![source("FED", 10, 2), source("ECB", 10, 1)],
            vec![
                row("FED", 840, 392, "2026-09-18", "147.1"),
                row("ECB", 978, 840, "2026-09-18", "1.0956"),
            ],
        );
        let ordered = ReferenceEvidence::from_parts(
            vec![source("ECB", 10, 1), source("FED", 10, 2)],
            vec![
                row("ECB", 978, 840, "2026-09-18", "1.09560"),
                row("FED", 840, 392, "2026-09-18", "147.10"),
            ],
        );
        assert_eq!(shuffled.digest(), ordered.digest());
    }

    #[test]
    fn value_date_days_counts_from_the_epoch() {
        assert_eq!(row("ECB", 978, 840, "1970-01-01", "1").value_date_days(), 0);
        assert_eq!(
            row("ECB", 978, 840, "1969-12-31", "1").value_date_days(),
            -1
        );
        assert_eq!(
            row("ECB", 978, 840, "2024-01-05", "1").value_date_days(),
            19_727
        );
    }

    #[test]
    fn deviation_is_in_basis_points_ties_to_even() {
        let d = |s: &str| -> Decimal { s.parse().expect("decimal") };
        assert_eq!(deviation_bps(d("1.05"), d("1")), Some(500));
        assert_eq!(deviation_bps(d("0.95"), d("1")), Some(500));
        assert_eq!(deviation_bps(d("1"), d("1")), Some(0));
        // 1.00005 → 0.5 bps → rounds to even: 0; 1.00015 → 1.5 → 2.
        assert_eq!(deviation_bps(d("1.00005"), d("1")), Some(0));
        assert_eq!(deviation_bps(d("1.00015"), d("1")), Some(2));
        assert_eq!(deviation_bps(d("1"), Decimal::ZERO), None);
        assert_eq!(
            deviation_bps(Decimal::MAX, d("0.0000000000000000000000000001")),
            None
        );
    }

    #[test]
    fn index_of_finds_the_wire_position() {
        let evidence = ReferenceEvidence::from_parts(
            Vec::new(),
            vec![
                row("FED", 840, 392, "2026-09-18", "147.1"),
                row("ECB", 978, 840, "2026-09-18", "1.0956"),
            ],
        );
        assert_eq!(
            evidence.index_of(&row("FED", 840, 392, "2026-09-18", "147.1")),
            Some(1)
        );
        assert_eq!(
            evidence.index_of(&row("ECB", 978, 840, "2026-09-18", "1.0956000")),
            Some(0),
            "lookup is by normalized value"
        );
        assert_eq!(
            evidence.index_of(&row("ECB", 978, 840, "2026-09-19", "1.0956")),
            None
        );
        assert_eq!(evidence.row(1).map(|r| r.source_key.as_str()), Some("FED"));
        assert!(!evidence.is_empty());
        assert!(ReferenceEvidence::default().is_empty());
    }
}
