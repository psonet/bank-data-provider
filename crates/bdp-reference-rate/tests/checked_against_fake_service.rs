//! The decorator over the real gRPC source against the exchange-rate crate's
//! fake service, with fake banks as the reference: under `warn` a breaching
//! quote passes and is counted; under `refuse` it becomes the query's
//! permanent `RateOutOfTolerance`, and the other queries are untouched.

#![allow(clippy::panic)] // test code: a failed expectation names what it got

use std::sync::Arc;

use chrono::{DateTime, NaiveDate, TimeZone, Utc};

use bdp_exchange_rate::fake::FakeRateService;
use bdp_exchange_rate::{
    ExchangeRateConfig, ExchangeRateError, ExchangeRateSource, GrpcExchangeRateSource, RateQuery,
    RateSession, ReferenceConfig, ReferenceMode,
};
use bdp_integration::types::Currency;
use bdp_metrics::{Metrics, PairModeLabel};
use bdp_reference_rate::fake::{FakeBank, SteppedClock};
use bdp_reference_rate::{
    CheckedExchangeRateSource, ReferenceOutcome, ReferenceRates, ReferenceSession,
};

const EUR: u16 = 978;
const GBP: u16 = 826;
const USD: u16 = 840;

fn today() -> NaiveDate {
    NaiveDate::parse_from_str("2026-09-22", "%Y-%m-%d").expect("date")
}

fn at() -> DateTime<Utc> {
    Utc.from_utc_datetime(&today().and_hms_opt(9, 0, 0).expect("time"))
}

async fn reference(mode: ReferenceMode, metrics: &Arc<Metrics>) -> Arc<ReferenceRates<FakeBank>> {
    let ecb = FakeBank::new(
        "ECB",
        pso_cbr_providers::Currency::EUR,
        &[("EUR", "USD", "1.10"), ("EUR", "GBP", "0.86")],
    )
    .with_certificate(&[0x30, 0x01, 0xec], 1_700_000_000);
    let clock = SteppedClock::starting(today());
    let config = ReferenceConfig {
        mode,
        ..ReferenceConfig::default()
    };
    let rates = ReferenceRates::builder(&config)
        .sources(vec![ecb])
        .metrics(Arc::clone(metrics))
        .clock(clock.reader())
        .build();
    rates.warm_start().await;
    rates
}

/// The fake quotes EUR at 1.16 USD (545 bps over the ECB's 1.10) and GBP at
/// 1.28 USD (7 bps off 1.10 / 0.86).
async fn checked_source(
    mode: ReferenceMode,
) -> (
    CheckedExchangeRateSource<GrpcExchangeRateSource, FakeBank>,
    Arc<Metrics>,
) {
    let fake = FakeRateService::new()
        .with_rate(EUR, USD, 1, 160_000_000_000_000_000)
        .with_rate(GBP, USD, 1, 280_000_000_000_000_000);
    let endpoint = fake.serve().await;
    let mut config = ExchangeRateConfig::new(endpoint).expect("valid endpoint");
    config.timeout_secs = std::num::NonZeroU64::new(10).expect("non-zero");
    let inner = GrpcExchangeRateSource::new(&config).expect("plaintext");
    let metrics = Arc::new(Metrics::new());
    let reference = reference(mode, &metrics).await;
    (CheckedExchangeRateSource::new(inner, reference), metrics)
}

fn queries() -> Vec<RateQuery> {
    vec![
        RateQuery {
            source: Currency::Euro,
            at: at(),
        },
        RateQuery {
            source: Currency::PoundSterling,
            at: at(),
        },
    ]
}

#[tokio::test]
async fn under_warn_a_breaching_quote_passes_and_is_counted() {
    let (source, metrics) = checked_source(ReferenceMode::Warn).await;
    let session = RateSession::new();
    let results = source
        .rates(&session, Currency::UsDollar, &queries())
        .await
        .expect("the call succeeds");
    assert_eq!(results.len(), 2);
    let eur = results[0].as_ref().expect("applied under warn");
    assert_eq!((eur.units, eur.atto), (1, 160_000_000_000_000_000));
    assert!(results[1].is_ok());

    let reference_session = ReferenceSession::of(&session);
    let eur_outcome = reference_session
        .outcome(Currency::Euro, Currency::UsDollar, at())
        .expect("recorded");
    assert!(eur_outcome.is_breach());
    let gbp_outcome = reference_session
        .outcome(Currency::PoundSterling, Currency::UsDollar, at())
        .expect("recorded");
    match gbp_outcome {
        ReferenceOutcome::Checked(check) => {
            assert!(!check.breach);
            assert_eq!(check.hops.len(), 2, "GBP -> EUR -> USD");
            assert_eq!(check.deviation_bps, 7);
        }
        other => panic!("expected a reference, got {other:?}"),
    }
    assert_eq!(reference_session.evidence().rows().len(), 2);
    assert_eq!(reference_session.evidence().sources().len(), 1);
    assert_eq!(
        metrics
            .exchange_rate_reference_breaches_total
            .get_or_create(&PairModeLabel {
                pair: "EUR/USD".into(),
                mode: "warn".into(),
            })
            .get(),
        1
    );
}

#[tokio::test]
async fn under_refuse_a_breaching_quote_permanently_fails_its_query() {
    let (source, metrics) = checked_source(ReferenceMode::Refuse).await;
    let session = RateSession::new();
    let results = source
        .rates(&session, Currency::UsDollar, &queries())
        .await
        .expect("the call itself succeeds");
    match &results[0] {
        Err(ExchangeRateError::RateOutOfTolerance {
            deviation_bps,
            max_bps,
        }) => {
            assert_eq!((*deviation_bps, *max_bps), (545, 500));
        }
        other => panic!("expected RateOutOfTolerance, got {other:?}"),
    }
    assert!(!results[0].as_ref().expect_err("refused").is_retryable());
    assert!(results[1].is_ok(), "the other query is untouched");
    let reference_session = ReferenceSession::of(&session);
    assert!(
        reference_session
            .outcome(Currency::Euro, Currency::UsDollar, at())
            .expect("recorded")
            .is_breach(),
        "a refused rate still records its route"
    );
    assert_eq!(
        metrics
            .exchange_rate_reference_breaches_total
            .get_or_create(&PairModeLabel {
                pair: "EUR/USD".into(),
                mode: "refuse".into(),
            })
            .get(),
        1
    );

    // The single-rate path applies the same verdict.
    let single = source.rate(Currency::Euro, Currency::UsDollar, at()).await;
    assert!(matches!(
        single,
        Err(ExchangeRateError::RateOutOfTolerance { .. })
    ));
    let single = source
        .rate(Currency::PoundSterling, Currency::UsDollar, at())
        .await
        .expect("within tolerance");
    assert_eq!(single.units, 1);
}

/// `refuse` means only a checked rate within tolerance settles a record.
/// A rate the check could not judge — quoted before the window, or for a
/// pair no configured bank routes — is that query's permanent
/// `RateUnchecked` under `refuse`, and passes under `warn` with its skip
/// recorded; a rate already in the settlement currency never reaches the
/// decorator and is not in question.
#[tokio::test]
async fn under_refuse_an_unchecked_quote_permanently_fails_its_query() {
    const ALL: u16 = 8;
    let fake = FakeRateService::new()
        .with_rate(GBP, USD, 1, 280_000_000_000_000_000)
        .with_rate(ALL, USD, 0, 11_000_000_000_000_000);
    let endpoint = fake.serve().await;
    let mut config = ExchangeRateConfig::new(endpoint).expect("valid endpoint");
    config.timeout_secs = std::num::NonZeroU64::new(10).expect("non-zero");
    let long_ago = at() - chrono::Duration::days(100);
    let queries = vec![
        RateQuery {
            source: Currency::PoundSterling,
            at: long_ago,
        },
        RateQuery {
            source: Currency::Lek,
            at: at(),
        },
        RateQuery {
            source: Currency::PoundSterling,
            at: at(),
        },
    ];

    for mode in [ReferenceMode::Refuse, ReferenceMode::Warn] {
        let metrics = Arc::new(Metrics::new());
        let source = CheckedExchangeRateSource::new(
            GrpcExchangeRateSource::new(&config).expect("plaintext"),
            reference(mode, &metrics).await,
        );
        let session = RateSession::new();
        let results = source
            .rates(&session, Currency::UsDollar, &queries)
            .await
            .expect("the call itself succeeds");
        assert_eq!(results.len(), 3);
        match mode {
            ReferenceMode::Refuse => {
                assert!(
                    matches!(
                        &results[0],
                        Err(ExchangeRateError::RateUnchecked {
                            reason: "outside_window"
                        })
                    ),
                    "quoted before the window: {:?}",
                    results[0]
                );
                assert!(
                    matches!(
                        &results[1],
                        Err(ExchangeRateError::RateUnchecked { reason: "no_route" })
                    ),
                    "no bank routes ALL: {:?}",
                    results[1]
                );
                assert!(
                    !results[0].as_ref().expect_err("refused").is_retryable(),
                    "the rows held for the day do not change on retry"
                );
            }
            ReferenceMode::Warn => {
                assert!(results[0].is_ok(), "applied under warn: {:?}", results[0]);
                assert!(results[1].is_ok(), "applied under warn: {:?}", results[1]);
            }
        }
        assert!(results[2].is_ok(), "the checked query is untouched");
        let reference_session = ReferenceSession::of(&session);
        assert_eq!(
            reference_session.outcome(Currency::PoundSterling, Currency::UsDollar, long_ago),
            Some(ReferenceOutcome::Skipped(
                bdp_reference_rate::ReferenceSkip::OutsideWindow
            )),
            "the skip is recorded either way, so the change can say why"
        );
        assert_eq!(
            reference_session.outcome(Currency::Lek, Currency::UsDollar, at()),
            Some(ReferenceOutcome::Skipped(
                bdp_reference_rate::ReferenceSkip::NoRoute
            )),
        );

        // The single-rate path applies the same verdict.
        let single = source
            .rate(Currency::PoundSterling, Currency::UsDollar, long_ago)
            .await;
        match mode {
            ReferenceMode::Refuse => assert!(matches!(
                single,
                Err(ExchangeRateError::RateUnchecked { .. })
            )),
            ReferenceMode::Warn => assert!(single.is_ok()),
        }
    }
}

/// Under `refuse`, a rate whose reference a bank still due its first answer
/// could supply fails the call retryably, while a bank whose fetch failed is
/// absent and leaves the rate permanently unchecked. Under `warn` both pass.
#[tokio::test]
async fn under_refuse_only_a_bank_still_due_its_answer_fails_the_call_retryably() {
    let fake = FakeRateService::new().with_rate(EUR, USD, 1, 100_000_000_000_000_000);
    let endpoint = fake.serve().await;
    let mut config = ExchangeRateConfig::new(endpoint).expect("valid endpoint");
    config.timeout_secs = std::num::NonZeroU64::new(10).expect("non-zero");

    for mode in [ReferenceMode::Refuse, ReferenceMode::Warn] {
        for failed in [false, true] {
            let ecb = FakeBank::new(
                "ECB",
                pso_cbr_providers::Currency::EUR,
                &[("EUR", "USD", "1.10")],
            );
            ecb.set_failing(failed);
            let reference = ReferenceRates::builder(&ReferenceConfig {
                mode,
                ..ReferenceConfig::default()
            })
            .sources(vec![ecb])
            .clock(SteppedClock::starting(today()).reader())
            .build();
            if failed {
                reference.warm_start().await;
            }
            let source = CheckedExchangeRateSource::new(
                GrpcExchangeRateSource::new(&config).expect("plaintext"),
                reference,
            );

            let result = source
                .rates(&RateSession::new(), Currency::UsDollar, &queries()[..1])
                .await;
            match (mode, failed) {
                (ReferenceMode::Refuse, false) => {
                    let err = result.expect_err("the call fails");
                    assert!(
                        matches!(err, ExchangeRateError::ReferenceUnavailable),
                        "{err:?}"
                    );
                    assert!(err.is_retryable());
                }
                (ReferenceMode::Refuse, true) => {
                    let results = result.expect("the call succeeds");
                    assert!(
                        matches!(
                            results[0],
                            Err(ExchangeRateError::RateUnchecked {
                                reason: "unavailable"
                            })
                        ),
                        "{:?}",
                        results[0]
                    );
                }
                (ReferenceMode::Warn, _) => {
                    let results = result.expect("the call succeeds");
                    assert!(results[0].is_ok(), "applied under warn: {:?}", results[0]);
                }
            }
        }
    }
}
