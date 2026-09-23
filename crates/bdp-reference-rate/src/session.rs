//! The reference state of one sync session, kept in the sync's
//! [`RateSession`] as an extension.
//!
//! The decorator records, per query the stage made, what the check said,
//! and accumulates the rows and sources every checked route used. The stage
//! reads the outcomes back when it applies the answers, resolves each
//! route's hops to indices into the session's [`ReferenceEvidence`], and
//! hands the evidence to the prover when the sync finishes.
//!
//! Indices are positions in the canonical order, so they are only fixed once
//! no further row can join the evidence. The pipeline guarantees that for
//! the page the stage resolves them on: the commitment stage below releases
//! every change of a sync with its final page (RFC-0010), so the evidence
//! is complete by the time any change gets a route.

use std::collections::{BTreeSet, HashMap};
use std::sync::Mutex;

use chrono::{DateTime, Utc};

use bdp_exchange_rate::{Rate, RateSession};
use bdp_integration::types::Currency;
use bdp_seal_codec::reference::{ReferenceEvidence, ReferenceRow, ReferenceSource};

use crate::reference::ReferenceOutcome;

/// A query's identity: the record's currency, the settlement currency and
/// the instant, exactly as the stage asked.
type QueryKey = (Currency, Currency, DateTime<Utc>);

/// A quoted rate and what the check said of it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Judged {
    /// The rate the service quoted, as the decorator saw it — kept so a
    /// refused rate can still be disclosed with the record.
    pub rate: Rate,
    /// The check's verdict.
    pub outcome: ReferenceOutcome,
}

#[derive(Debug, Default)]
struct Inner {
    judged: HashMap<QueryKey, Judged>,
    rows: BTreeSet<ReferenceRow>,
    sources: BTreeSet<ReferenceSource>,
}

/// Per-sync reference state. Obtained from a [`RateSession`] with
/// [`ReferenceSession::of`]; one per sync.
#[derive(Debug, Default)]
pub struct ReferenceSession {
    inner: Mutex<Inner>,
}

impl ReferenceSession {
    /// The session's reference state, created on first use.
    pub fn of(session: &RateSession) -> std::sync::Arc<Self> {
        session.extension::<Self>()
    }

    /// Records the rate quoted for the query `1 source = ? quote at at` and
    /// what the check said of it, and — for a computed reference — the rows
    /// and sources its route used, each once.
    pub fn record(
        &self,
        source: Currency,
        quote: Currency,
        at: DateTime<Utc>,
        rate: &Rate,
        outcome: &ReferenceOutcome,
    ) {
        let mut inner = self.inner.lock().expect("reference session lock poisoned");
        if let ReferenceOutcome::Checked(check) = outcome {
            inner.rows.extend(check.hops.iter().cloned());
            inner.sources.extend(check.sources.iter().cloned());
        }
        inner.judged.insert(
            (source, quote, at),
            Judged {
                rate: rate.clone(),
                outcome: outcome.clone(),
            },
        );
    }

    /// The rate and verdict recorded for a query, if the decorator checked
    /// it.
    pub fn judged(&self, source: Currency, quote: Currency, at: DateTime<Utc>) -> Option<Judged> {
        self.inner
            .lock()
            .expect("reference session lock poisoned")
            .judged
            .get(&(source, quote, at))
            .cloned()
    }

    /// The verdict recorded for a query, if the decorator checked it.
    pub fn outcome(
        &self,
        source: Currency,
        quote: Currency,
        at: DateTime<Utc>,
    ) -> Option<ReferenceOutcome> {
        self.judged(source, quote, at).map(|j| j.outcome)
    }

    /// Everything the session's routes used so far, in canonical order.
    pub fn evidence(&self) -> ReferenceEvidence {
        let inner = self.inner.lock().expect("reference session lock poisoned");
        ReferenceEvidence::from_parts(
            inner.sources.iter().cloned().collect(),
            inner.rows.iter().cloned().collect(),
        )
    }

    /// How many queries were checked.
    pub fn checked_queries(&self) -> usize {
        self.inner
            .lock()
            .expect("reference session lock poisoned")
            .judged
            .len()
    }
}
