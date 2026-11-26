//! The decorator: every rate the wrapped source returns is checked against
//! the reference before the stage sees it.

use std::sync::Arc;

use chrono::{DateTime, Utc};
use tracing::debug;

use bdp_exchange_rate::{
    per_query_answer, ExchangeRateError, ExchangeRateSource, Rate, RateQuery, RateSession,
    RatesResult, ReferenceMode,
};
use bdp_integration::types::Currency;

use crate::reference::{ReferenceOutcome, ReferenceRates, ReferenceSkip};
use crate::session::ReferenceSession;
use crate::source::{EvidencedSource, RecordedSource};

/// An [`ExchangeRateSource`] whose every answer has been held against the
/// central-bank reference (RFC-0018).
///
/// Both methods forward to the wrapped source and check what comes back,
/// per query, so the check runs whichever way a page was fetched — one
/// batch, several chunks, or single calls. Under `refuse`, a breaching rate
/// becomes that query's permanent
/// [`ExchangeRateError::RateOutOfTolerance`], a rate the check could not
/// judge — no route, a bank whose fetch failed, an instant outside the
/// window, the check disabled — its permanent
/// [`ExchangeRateError::RateUnchecked`], and a rate whose reference a bank
/// still due its first answer could supply fails the whole call with the
/// retryable [`ExchangeRateError::ReferenceUnavailable`]: `refuse` means
/// only a checked rate within tolerance settles a record.
/// Under `warn` both pass; the breach is counted and logged, the skip is
/// counted. What the check said is recorded in the sync's
/// [`ReferenceSession`] for the stage to put on the change and, at the end
/// of the sync, hand to the prover as evidence. The single-rate path has no
/// session and records nothing.
pub struct CheckedExchangeRateSource<Inner, S: EvidencedSource = RecordedSource> {
    inner: Inner,
    reference: Arc<ReferenceRates<S>>,
}

impl<Inner, S: EvidencedSource> std::fmt::Debug for CheckedExchangeRateSource<Inner, S> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CheckedExchangeRateSource")
            .field("reference", &self.reference)
            .finish_non_exhaustive()
    }
}

impl<Inner, S: EvidencedSource + 'static> CheckedExchangeRateSource<Inner, S> {
    /// `inner`'s answers, checked against `reference`.
    pub fn new(inner: Inner, reference: Arc<ReferenceRates<S>>) -> Self {
        Self { inner, reference }
    }

    /// The wrapped source.
    pub fn inner(&self) -> &Inner {
        &self.inner
    }

    /// The reference the answers are checked against.
    pub fn reference(&self) -> &Arc<ReferenceRates<S>> {
        &self.reference
    }

    /// One answer's verdict: the check, recorded in `session` when there is
    /// one, then the mode applied.
    fn judge(
        &self,
        source: Currency,
        quote: Currency,
        at: DateTime<Utc>,
        rate: Rate,
        session: Option<&ReferenceSession>,
    ) -> Result<Rate, ExchangeRateError> {
        let outcome = self.reference.check(source, quote, at, &rate);
        if let Some(session) = session {
            session.record(source, quote, at, &rate, &outcome);
        }
        match outcome {
            ReferenceOutcome::Checked(check) if check.breach => {
                let max_bps = self.reference.policy().max_deviation_bps;
                match self.reference.policy().mode {
                    ReferenceMode::Refuse => Err(ExchangeRateError::RateOutOfTolerance {
                        deviation_bps: check.deviation_bps,
                        max_bps,
                    }),
                    ReferenceMode::Warn => {
                        debug!(
                            deviation_bps = check.deviation_bps,
                            max_bps, "rate over the reference tolerance applied under warn mode"
                        );
                        Ok(rate)
                    }
                }
            }
            // A rate already in the settlement currency is exactly one and
            // needs no reference; every other skip is a check that did not
            // run, which `refuse` treats as not passed — for now, while the
            // bank that could judge it is still due its first answer.
            ReferenceOutcome::Skipped(reason) if reason != ReferenceSkip::SameCurrency => {
                match (self.reference.policy().mode, reason) {
                    (ReferenceMode::Refuse, ReferenceSkip::Pending) => {
                        Err(ExchangeRateError::ReferenceUnavailable)
                    }
                    (ReferenceMode::Refuse, _) => Err(ExchangeRateError::RateUnchecked {
                        reason: reason.label(),
                    }),
                    (ReferenceMode::Warn, _) => Ok(rate),
                }
            }
            _ => Ok(rate),
        }
    }
}

impl<Inner: ExchangeRateSource, S: EvidencedSource + 'static> ExchangeRateSource
    for CheckedExchangeRateSource<Inner, S>
{
    async fn rate(
        &self,
        source: Currency,
        quote: Currency,
        at: DateTime<Utc>,
    ) -> Result<Rate, ExchangeRateError> {
        let rate = self.inner.rate(source, quote, at).await?;
        self.judge(source, quote, at, rate, None)
    }

    async fn rates(
        &self,
        session: &RateSession,
        quote: Currency,
        queries: &[RateQuery],
    ) -> RatesResult {
        let results = self.inner.rates(session, quote, queries).await?;
        let reference_session = ReferenceSession::of(session);
        queries
            .iter()
            .zip(results)
            .map(|(query, result)| {
                per_query_answer(result.and_then(|rate| {
                    self.judge(
                        query.source,
                        quote,
                        query.at,
                        rate,
                        Some(&reference_session),
                    )
                }))
            })
            .collect()
    }
}
