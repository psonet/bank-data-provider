//! The gRPC source against the crate's fake service: what only a responding
//! service can show. Deduplication, chunking and `ref` matching on the wire;
//! the session cache across calls; the malformed answers the client must
//! refuse; and the fallback to single calls when the batch method is missing
//! or turned off.

use chrono::{DateTime, Utc};
use volo_grpc::Code;

use bdp_exchange_rate::fake::{Call, Corruption, FakeRateService};
use bdp_exchange_rate::{
    ExchangeRateConfig, ExchangeRateError, ExchangeRateSource, GrpcExchangeRateSource, RateQuery,
    RateSession, MAX_BATCH,
};
use bdp_integration::types::Currency;

const EUR: u16 = 978;
const GBP: u16 = 826;
const USD: u16 = 840;
const ALL: u16 = 8;

/// A UTC instant on `day` (days since the epoch) at `hour`.
fn at(day: i64, hour: i64) -> DateTime<Utc> {
    DateTime::from_timestamp(day * 86_400 + hour * 3_600, 0).expect("valid")
}

fn eur(day: i64, hour: i64) -> RateQuery {
    RateQuery {
        source: Currency::Euro,
        at: at(day, hour),
    }
}

fn gbp(day: i64, hour: i64) -> RateQuery {
    RateQuery {
        source: Currency::PoundSterling,
        at: at(day, hour),
    }
}

/// A fake quoting EUR and GBP into USD, and knowing ALL without a rate.
fn quoting_fake() -> FakeRateService {
    FakeRateService::new()
        .with_rate(EUR, USD, 1, 100_000_000_000_000_000)
        .with_rate(GBP, USD, 1, 300_000_000_000_000_000)
        .with_missing(ALL, USD)
}

async fn client_for(fake: &FakeRateService) -> GrpcExchangeRateSource {
    client_with(fake, |_| {}).await
}

async fn client_with(
    fake: &FakeRateService,
    adjust: impl FnOnce(&mut ExchangeRateConfig),
) -> GrpcExchangeRateSource {
    let endpoint = fake.serve().await;
    let mut config = ExchangeRateConfig::new(endpoint).expect("valid endpoint");
    config.timeout_secs = std::num::NonZeroU64::new(10).expect("non-zero");
    adjust(&mut config);
    GrpcExchangeRateSource::new(&config).expect("plaintext needs no TLS setup")
}

fn units(rate: &Result<bdp_exchange_rate::Rate, ExchangeRateError>) -> (u64, u64) {
    let rate = rate.as_ref().expect("a rate");
    (rate.units, rate.atto)
}

#[tokio::test]
async fn a_page_is_one_batch_and_repeated_keys_are_asked_once() {
    let fake = quoting_fake();
    let client = client_for(&fake).await;
    let session = RateSession::new();

    // Five queries, two distinct keys, interleaved.
    let queries = [eur(1, 9), gbp(1, 9), eur(1, 9), gbp(1, 9), eur(1, 9)];
    let results = client
        .rates(&session, Currency::UsDollar, &queries)
        .await
        .expect("the call succeeds");

    assert_eq!(results.len(), 5, "one result per query");
    assert_eq!(units(&results[0]), (1, 100_000_000_000_000_000));
    assert_eq!(units(&results[1]), (1, 300_000_000_000_000_000));
    assert_eq!(units(&results[2]), (1, 100_000_000_000_000_000));
    assert_eq!(units(&results[3]), (1, 300_000_000_000_000_000));
    assert_eq!(units(&results[4]), (1, 100_000_000_000_000_000));
    assert_eq!(
        fake.calls(),
        vec![Call::Batch {
            quote: USD,
            queries: 2
        }]
    );

    let tally = session.take_tally();
    assert_eq!(tally.calls.len(), 1);
    assert_eq!(tally.calls[0].outcome, "ok");
    assert_eq!(tally.calls[0].batch_size, Some(2));
    assert_eq!(tally.cache_hits, 0);
}

#[tokio::test]
async fn results_are_matched_by_ref_not_position() {
    // The fake answers in reverse order; a client matching by position would
    // hand EUR's rate to GBP's record.
    let fake = quoting_fake();
    let client = client_for(&fake).await;
    let session = RateSession::new();
    let queries: Vec<RateQuery> = (0..20)
        .map(|i| if i % 2 == 0 { eur(i, 0) } else { gbp(i, 0) })
        .collect();
    let results = client
        .rates(&session, Currency::UsDollar, &queries)
        .await
        .expect("ok");
    for (i, result) in results.iter().enumerate() {
        let want = if i % 2 == 0 {
            100_000_000_000_000_000
        } else {
            300_000_000_000_000_000
        };
        assert_eq!(units(result), (1, want), "query {i}");
        assert_eq!(
            result.as_ref().expect("rate").quoted_at,
            at(i64::try_from(i).expect("small"), 0),
            "quoted at the window's start, query {i}"
        );
    }
}

#[tokio::test]
async fn more_than_max_batch_distinct_keys_are_chunked() {
    let fake = quoting_fake();
    let client = client_for(&fake).await;
    let session = RateSession::new();
    let queries: Vec<RateQuery> = (0..300).map(|d| eur(d, 0)).collect();
    let results = client
        .rates(&session, Currency::UsDollar, &queries)
        .await
        .expect("ok");
    assert_eq!(results.len(), 300);
    assert!(results.iter().all(Result::is_ok));
    assert_eq!(
        fake.calls(),
        vec![
            Call::Batch {
                quote: USD,
                queries: MAX_BATCH
            },
            Call::Batch {
                quote: USD,
                queries: 44
            },
        ]
    );
    let sizes: Vec<Option<usize>> = session
        .take_tally()
        .calls
        .iter()
        .map(|c| c.batch_size)
        .collect();
    assert_eq!(sizes, vec![Some(MAX_BATCH), Some(44)]);
}

#[tokio::test]
async fn per_item_statuses_map_to_the_single_calls_errors() {
    let fake = quoting_fake();
    let client = client_for(&fake).await;
    let session = RateSession::new();
    let queries = [
        eur(1, 0),
        RateQuery {
            source: Currency::Lek,
            at: at(1, 0),
        },
        RateQuery {
            source: Currency::Yen,
            at: at(1, 0),
        },
    ];
    let results = client
        .rates(&session, Currency::UsDollar, &queries)
        .await
        .expect("per-item failures keep the call OK");
    assert!(results[0].is_ok());
    assert!(
        matches!(
            results[1],
            Err(ExchangeRateError::RateNotFound { from: 8, to: 840 })
        ),
        "{:?}",
        results[1]
    );
    assert!(
        matches!(
            results[2],
            Err(ExchangeRateError::UnknownCurrency { code: 392 })
        ),
        "{:?}",
        results[2]
    );
    assert!(results.iter().flatten().count() == 1);
}

#[tokio::test]
async fn an_unknown_item_status_is_no_rate_for_that_query_and_is_counted() {
    let fake = quoting_fake().corrupting(Some(Corruption::UnknownStatus(9)));
    let client = client_for(&fake).await;
    let session = RateSession::new();
    let results = client
        .rates(&session, Currency::UsDollar, &[eur(1, 0), gbp(1, 0)])
        .await
        .expect("the batch stands");
    for result in &results {
        assert!(
            matches!(
                result,
                Err(ExchangeRateError::UnknownItemStatus { status: 9 })
            ),
            "{result:?}"
        );
        assert!(!result.as_ref().expect_err("err").is_retryable());
    }
    assert_eq!(session.take_tally().unknown_statuses, 2);
}

#[tokio::test]
async fn a_batch_with_mismatched_refs_fails_the_call_permanently() {
    for corruption in [
        Corruption::DuplicateRef,
        Corruption::UnaskedRef,
        Corruption::MissingRef,
    ] {
        let fake = quoting_fake().corrupting(Some(corruption));
        let client = client_for(&fake).await;
        let session = RateSession::new();
        let err = client
            .rates(
                &session,
                Currency::UsDollar,
                &[eur(1, 0), gbp(1, 0), eur(2, 0)],
            )
            .await
            .expect_err("malformed");
        assert!(
            matches!(err, ExchangeRateError::MalformedResponse { .. }),
            "{corruption:?}: {err:?}"
        );
        assert!(!err.is_retryable(), "{corruption:?}");
    }
}

#[tokio::test]
async fn a_batch_too_large_error_from_a_non_conforming_service_is_permanent() {
    // The bound is the contract's 256 and the client never sends more, so a
    // service that refuses fewer violates the contract. The call fails as
    // permanent, nothing is re-chunked, and later pages still chunk at 256.
    let fake = quoting_fake().refusing_batches_above(100);
    let client = client_for(&fake).await;
    let session = RateSession::new();
    let queries: Vec<RateQuery> = (0..250).map(|d| eur(d, 0)).collect();
    let err = client
        .rates(&session, Currency::UsDollar, &queries)
        .await
        .expect_err("refused");
    assert!(matches!(err, ExchangeRateError::BatchTooLarge), "{err:?}");
    assert!(!err.is_retryable());
    assert_eq!(
        fake.calls(),
        vec![Call::Batch {
            quote: USD,
            queries: 250
        }],
        "one refusal, no re-chunk"
    );
    assert_eq!(
        session
            .take_tally()
            .calls
            .iter()
            .filter(|c| c.outcome == "batch_too_large")
            .count(),
        1
    );

    // The next page chunks at the contract's bound, not at the one the
    // service enforced.
    fake.clear_calls();
    let more: Vec<RateQuery> = (300..600).map(|d| eur(d, 0)).collect();
    let err = client
        .rates(&session, Currency::UsDollar, &more)
        .await
        .expect_err("refused again");
    assert!(matches!(err, ExchangeRateError::BatchTooLarge), "{err:?}");
    let mut sizes: Vec<usize> = fake
        .calls()
        .iter()
        .map(|c| match c {
            Call::Batch { queries, .. } => *queries,
            Call::Single { .. } => 0,
        })
        .collect();
    sizes.sort_unstable_by(|a, b| b.cmp(a));
    assert_eq!(sizes, vec![MAX_BATCH, 44]);
}

#[tokio::test]
async fn the_session_cache_answers_instants_inside_a_window_already_seen() {
    let fake = quoting_fake();
    let client = client_for(&fake).await;
    let session = RateSession::new();

    // Page one: EUR on day 1 and GBP on day 1.
    client
        .rates(&session, Currency::UsDollar, &[eur(1, 9), gbp(1, 9)])
        .await
        .expect("ok");
    assert_eq!(fake.batch_calls(), 1);
    let tally = session.take_tally();
    assert_eq!(tally.cache_hits, 0);

    // Page two, same session: other instants of day 1 need no call; day 2
    // does.
    fake.clear_calls();
    let results = client
        .rates(
            &session,
            Currency::UsDollar,
            &[eur(1, 15), gbp(1, 23), eur(1, 0), eur(2, 3)],
        )
        .await
        .expect("ok");
    assert_eq!(
        fake.calls(),
        vec![Call::Batch {
            quote: USD,
            queries: 1
        }],
        "only day 2 is asked"
    );
    assert_eq!(results[0].as_ref().expect("rate").quoted_at, at(1, 0));
    assert_eq!(results[1].as_ref().expect("rate").quoted_at, at(1, 0));
    assert_eq!(results[3].as_ref().expect("rate").quoted_at, at(2, 0));
    let tally = session.take_tally();
    assert_eq!(tally.cache_hits, 3);
    assert_eq!(tally.calls.len(), 1);

    // A fresh session knows nothing.
    fake.clear_calls();
    client
        .rates(&RateSession::new(), Currency::UsDollar, &[eur(1, 15)])
        .await
        .expect("ok");
    assert_eq!(fake.batch_calls(), 1);
}

#[tokio::test]
async fn a_service_without_the_batch_method_is_asked_one_rate_at_a_time_from_then_on() {
    let fake = quoting_fake().with_batch(false);
    let client = client_for(&fake).await;
    assert!(client.batch_enabled(), "believed until proven otherwise");
    let session = RateSession::new();

    // A hundred instants over ten days: ten single calls, thanks to the
    // day-long windows and one currency being asked in instant order.
    let queries: Vec<RateQuery> = (0..100).map(|i| eur(i / 10, i % 10)).collect();
    let results = client
        .rates(&session, Currency::UsDollar, &queries)
        .await
        .expect("ok");
    assert_eq!(results.len(), 100);
    assert!(results.iter().all(Result::is_ok));
    assert_eq!(fake.batch_calls(), 0, "the fake refuses before it records");
    assert_eq!(fake.single_calls(), 10);
    assert!(!client.batch_enabled());
    let tally = session.take_tally();
    assert_eq!(tally.cache_hits, 90);
    assert_eq!(
        tally
            .calls
            .iter()
            .filter(|c| c.outcome == "unimplemented")
            .count(),
        1
    );
    assert_eq!(
        tally
            .calls
            .iter()
            .filter(|c| c.outcome == "ok" && c.batch_size.is_none())
            .count(),
        10
    );

    // The next page does not try the batch method again: had it, the fake
    // would have answered UNIMPLEMENTED and the tally would show it.
    fake.clear_calls();
    client
        .rates(&session, Currency::UsDollar, &[eur(50, 0)])
        .await
        .expect("ok");
    assert_eq!(fake.single_calls(), 1);
    assert!(session.take_tally().calls.iter().all(|c| c.outcome == "ok"));
}

#[tokio::test]
async fn single_calls_keep_the_two_levels_of_failure() {
    let fake = quoting_fake().with_batch(false);
    let client = client_for(&fake).await;
    let session = RateSession::new();
    let results = client
        .rates(
            &session,
            Currency::UsDollar,
            &[
                eur(1, 0),
                RateQuery {
                    source: Currency::Lek,
                    at: at(1, 0),
                },
                RateQuery {
                    source: Currency::Yen,
                    at: at(1, 0),
                },
            ],
        )
        .await
        .expect("per-item failures keep the set");
    assert!(results[0].is_ok());
    assert!(matches!(
        results[1],
        Err(ExchangeRateError::RateNotFound { from: 8, to: 840 })
    ));
    assert!(matches!(
        results[2],
        Err(ExchangeRateError::UnknownCurrency { code: 392 })
    ));

    let down = quoting_fake()
        .with_batch(false)
        .failing_with(Some(Code::Unavailable));
    let client = client_for(&down).await;
    let err = client
        .rates(&RateSession::new(), Currency::UsDollar, &[eur(1, 0)])
        .await
        .expect_err("retryable");
    assert!(err.is_retryable());
}

#[tokio::test]
async fn batch_false_in_the_config_never_tries_the_batch_method() {
    let fake = quoting_fake();
    let client = client_with(&fake, |c| c.batch = false).await;
    assert!(!client.batch_enabled());
    let session = RateSession::new();
    client
        .rates(
            &session,
            Currency::UsDollar,
            &[eur(1, 0), gbp(1, 0), eur(1, 5)],
        )
        .await
        .expect("ok");
    assert_eq!(fake.batch_calls(), 0);
    assert_eq!(fake.single_calls(), 2, "EUR once for the day, GBP once");
    assert_eq!(session.take_tally().cache_hits, 1);
}

#[tokio::test]
async fn a_call_level_failure_is_the_whole_sets_failure() {
    let down = quoting_fake().failing_with(Some(Code::Unavailable));
    let client = client_for(&down).await;
    let err = client
        .rates(
            &RateSession::new(),
            Currency::UsDollar,
            &[eur(1, 0), gbp(1, 0)],
        )
        .await
        .expect_err("retryable");
    assert!(
        matches!(
            err,
            ExchangeRateError::Status {
                code: Code::Unavailable,
                ..
            }
        ),
        "{err:?}"
    );
    assert!(err.is_retryable());

    let picky = quoting_fake().quoting_into(&[EUR]);
    let client = client_for(&picky).await;
    let err = client
        .rates(&RateSession::new(), Currency::UsDollar, &[eur(1, 0)])
        .await
        .expect_err("refused");
    assert!(
        matches!(
            err,
            ExchangeRateError::UnsupportedSettlementCurrency { code: 840 }
        ),
        "{err:?}"
    );
    assert!(!err.is_retryable());
}

#[tokio::test]
async fn an_empty_set_costs_no_call() {
    let fake = quoting_fake();
    let client = client_for(&fake).await;
    let results = client
        .rates(&RateSession::new(), Currency::UsDollar, &[])
        .await
        .expect("ok");
    assert!(results.is_empty());
    assert!(fake.calls().is_empty());
}

#[tokio::test]
async fn the_single_call_method_still_works_on_its_own() {
    let fake = quoting_fake();
    let client = client_for(&fake).await;
    let rate = client
        .rate(Currency::Euro, Currency::UsDollar, at(3, 7))
        .await
        .expect("ok");
    assert_eq!((rate.units, rate.atto), (1, 100_000_000_000_000_000));
    assert_eq!(rate.quoted_at, at(3, 0));
    assert_eq!(fake.single_calls(), 1);
}

/// Wiring: a host-name endpoint resolves through `bdp_misc::discover` and the
/// call reaches the fake. The fallback rules are unit-tested in that module.
#[tokio::test]
async fn a_host_name_endpoint_is_resolved_and_dialled_over_ipv4() {
    let fake = quoting_fake();
    let served = fake.serve().await;
    let port = served.rsplit_once(':').expect("host:port").1;
    let mut config = ExchangeRateConfig::new(format!("localhost:{port}")).expect("valid endpoint");
    config.timeout_secs = std::num::NonZeroU64::new(10).expect("non-zero");
    let client = GrpcExchangeRateSource::new(&config).expect("plaintext needs no TLS setup");

    let results = client
        .rates(&RateSession::new(), Currency::UsDollar, &[eur(1, 9)])
        .await
        .expect("the call succeeds");
    assert_eq!(units(&results[0]), (1, 100_000_000_000_000_000));
}
