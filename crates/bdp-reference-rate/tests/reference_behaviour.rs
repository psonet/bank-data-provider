//! The RFC-0018 stage 1 milestone, against fake banks: the warm-start
//! range, a holiday served by the last publication, the incremental
//! refresh, a flat row count over ninety days of ticks, records outside the
//! window, routes, deviations, the evidence a session collects and the
//! certificate each row is disclosed under.

#![allow(clippy::panic)] // test code: a failed expectation names what it got

use std::sync::Arc;
use std::time::Duration;

use chrono::{DateTime, Days, NaiveDate, TimeZone, Utc};

use bdp_exchange_rate::{Rate, RateSession, ReferenceConfig, ReferenceMode};
use bdp_integration::types::Currency;
use bdp_metrics::{Metrics, ReasonLabel, SourceLabel, SourceOutcomeLabel};
use bdp_reference_rate::fake::{FakeBank, SteppedClock};
use bdp_reference_rate::{
    InMemoryChainStore, ReferenceOutcome, ReferenceRates, ReferenceSession, ReferenceSkip,
};

const EUR: u16 = 978;
const USD: u16 = 840;
const JPY: u16 = 392;
const NOK: u16 = 578;

fn d(s: &str) -> NaiveDate {
    NaiveDate::parse_from_str(s, "%Y-%m-%d").expect("date")
}

/// Tuesday 22 September 2026.
fn today() -> NaiveDate {
    d("2026-09-22")
}

fn at(day: NaiveDate) -> DateTime<Utc> {
    Utc.from_utc_datetime(&day.and_hms_opt(10, 0, 0).expect("time"))
}

fn rate(quote: Currency, units: u64, atto: u64, quoted_at: DateTime<Utc>) -> Rate {
    Rate {
        quote,
        units,
        atto,
        quoted_at,
    }
}

fn ecb() -> FakeBank {
    FakeBank::new(
        "ECB",
        pso_cbr_providers::Currency::EUR,
        &[
            ("EUR", "USD", "1.10"),
            ("EUR", "JPY", "160"),
            ("EUR", "NOK", "11.5"),
            ("EUR", "GBP", "0.86"),
        ],
    )
}

fn fed() -> FakeBank {
    FakeBank::new(
        "FED",
        pso_cbr_providers::Currency::USD,
        &[("USD", "JPY", "145"), ("USD", "CAD", "1.35")],
    )
}

fn config(mode: ReferenceMode) -> ReferenceConfig {
    ReferenceConfig {
        mode,
        ..ReferenceConfig::default()
    }
}

struct World {
    rates: Arc<ReferenceRates<Arc<FakeBank>>>,
    ecb: Arc<FakeBank>,
    fed: Arc<FakeBank>,
    clock: SteppedClock,
    metrics: Arc<Metrics>,
    chains: Arc<InMemoryChainStore>,
}

fn world_with(config: &ReferenceConfig, ecb: FakeBank, fed: FakeBank) -> World {
    let ecb = Arc::new(ecb.with_certificate(&[0x30, 0x01, 0xec], 1_700_000_000));
    let fed = Arc::new(fed.with_certificate(&[0x30, 0x01, 0xfe], 1_700_000_100));
    let clock = SteppedClock::starting(today());
    let metrics = Arc::new(Metrics::new());
    let chains = Arc::new(InMemoryChainStore::new());
    let rates = ReferenceRates::builder(config)
        .sources(vec![Arc::clone(&ecb), Arc::clone(&fed)])
        .chain_store(Arc::clone(&chains) as Arc<dyn bdp_reference_rate::ChainStore>)
        .metrics(Arc::clone(&metrics))
        .clock(clock.reader())
        .build();
    World {
        rates,
        ecb,
        fed,
        clock,
        metrics,
        chains,
    }
}

async fn warm_world() -> World {
    let world = world_with(&config(ReferenceMode::Warn), ecb(), fed());
    world.rates.warm_start().await;
    world
}

fn checked(outcome: ReferenceOutcome) -> bdp_reference_rate::ReferenceCheck {
    match outcome {
        ReferenceOutcome::Checked(check) => check,
        ReferenceOutcome::Skipped(reason) => panic!("expected a reference, got {reason:?}"),
    }
}

#[tokio::test]
async fn the_warm_start_fetches_window_plus_lookback_from_every_source() {
    let world = warm_world().await;
    let expected = pso_cbr_providers::DateRange {
        after: d("2026-07-29"),
        upto: today(),
    };
    assert_eq!(
        world.ecb.calls(),
        [expected],
        "45 + 10 days back to today, one call"
    );
    assert_eq!(world.fed.calls(), [expected]);
    // 56 days back to today is eight weeks: forty business days.
    assert_eq!(world.rates.rows_held("ECB"), 40 * 4);
    assert_eq!(world.rates.rows_held("FED"), 40 * 2);
    assert_eq!(
        world
            .metrics
            .exchange_rate_reference_fetches_total
            .get_or_create(&SourceOutcomeLabel {
                source: "ECB".into(),
                outcome: "ok".into(),
            })
            .get(),
        1
    );
    assert_eq!(
        world
            .metrics
            .exchange_rate_reference_cache_rows
            .get_or_create(&SourceLabel {
                source: "ECB".into()
            })
            .get(),
        160
    );
    assert_eq!(
        world
            .metrics
            .exchange_rate_reference_cache_age_days
            .get_or_create(&SourceLabel {
                source: "ECB".into()
            })
            .get(),
        0,
        "today is a business day, so the newest row is today's"
    );
    assert_eq!(
        world.chains.len(),
        2,
        "each bank's chain is kept under its leaf"
    );
}

#[tokio::test]
async fn a_monday_holiday_is_served_by_fridays_row_with_its_age() {
    let monday = d("2026-09-21");
    let world = world_with(
        &config(ReferenceMode::Warn),
        ecb().with_holidays(&[monday]),
        fed(),
    );
    world.rates.warm_start().await;
    let check = checked(world.rates.check(
        Currency::Euro,
        Currency::UsDollar,
        at(monday),
        &rate(Currency::UsDollar, 1, 100_000_000_000_000_000, at(monday)),
    ));
    assert_eq!(check.hops.len(), 1);
    assert_eq!(
        check.hops[0].value_date,
        d("2026-09-18"),
        "Friday's publication"
    );
    assert_eq!(check.age_days, 3);
    assert_eq!(check.deviation_bps, 0);
    assert!(!check.breach);
    assert_eq!((check.hops[0].base, check.hops[0].quote), (EUR, USD));
    assert_eq!(check.sources.len(), 1);
    assert_eq!(check.sources[0].host, "ecb.example");
    assert_eq!(check.sources[0].observed_at_secs, 1_700_000_000);
}

#[tokio::test]
async fn a_refresh_fetches_only_from_the_last_held_day() {
    let world = warm_world().await;
    world.clock.advance(1);
    world.rates.tick().await;
    let calls = world.ecb.calls();
    assert_eq!(calls.len(), 2);
    assert_eq!(
        calls[1],
        pso_cbr_providers::DateRange {
            after: today(),
            upto: d("2026-09-23"),
        },
        "from the newest value date held, which is not refetched"
    );
    assert_eq!(
        world.rates.rows_held("ECB"),
        40 * 4,
        "one day in, one day out"
    );
}

#[tokio::test(start_paused = true)]
async fn a_panicking_tick_does_not_end_the_refresh_task() {
    let config = ReferenceConfig {
        refresh_interval_secs: 60,
        ..config(ReferenceMode::Warn)
    };
    let world = world_with(&config, ecb(), fed());
    world.rates.warm_start().await;
    world.ecb.set_panicking(true);
    world.rates.spawn_refresh();
    tokio::time::sleep(Duration::from_secs(61)).await;
    world.ecb.set_panicking(false);
    world.clock.advance(1);
    tokio::time::sleep(Duration::from_secs(60)).await;
    assert_eq!(
        world.ecb.calls().len(),
        3,
        "the warm start, the tick that panicked, and the tick after it"
    );
    assert_eq!(
        world.rates.rows_held("ECB"),
        40 * 4,
        "the next tick refreshed"
    );
}

#[tokio::test]
async fn ninety_days_of_ticks_keep_the_row_count_flat() {
    let world = warm_world().await;
    let baseline = world.rates.rows_held("ECB");
    for _ in 0..90 {
        world.clock.advance(1);
        world.rates.tick().await;
        assert_eq!(world.rates.rows_held("ECB"), baseline);
        assert_eq!(world.rates.rows_held("FED"), 40 * 2);
    }
    assert_eq!(world.ecb.calls().len(), 91);
    assert_eq!(
        world
            .metrics
            .exchange_rate_reference_cache_age_days
            .get_or_create(&SourceLabel {
                source: "ECB".into()
            })
            .get(),
        0
    );
}

#[tokio::test]
async fn a_record_quoted_before_the_window_is_not_checked_and_triggers_no_fetch() {
    let world = warm_world().await;
    let calls_before = world.ecb.calls().len();
    let too_old = at(today().checked_sub_days(Days::new(46)).expect("date"));
    let outcome = world.rates.check(
        Currency::Euro,
        Currency::UsDollar,
        too_old,
        &rate(Currency::UsDollar, 1, 100_000_000_000_000_000, too_old),
    );
    assert_eq!(
        outcome,
        ReferenceOutcome::Skipped(ReferenceSkip::OutsideWindow)
    );
    assert_eq!(
        world.ecb.calls().len(),
        calls_before,
        "the cache never fetches on demand"
    );
    assert_eq!(
        world
            .metrics
            .exchange_rate_reference_skipped_total
            .get_or_create(&ReasonLabel {
                reason: "outside_window".into()
            })
            .get(),
        1
    );

    // The first day of the window is checked: 8 August is a Saturday,
    // served by Friday's row.
    let edge = at(today().checked_sub_days(Days::new(45)).expect("date"));
    let check = checked(world.rates.check(
        Currency::Euro,
        Currency::UsDollar,
        edge,
        &rate(Currency::UsDollar, 1, 100_000_000_000_000_000, edge),
    ));
    assert_eq!(check.hops[0].value_date, d("2026-08-07"));
    assert_eq!(check.age_days, 1);
}

#[tokio::test]
async fn a_two_hop_route_gives_the_documented_cross_rate() {
    let world = warm_world().await;
    // 1 NOK = (1 / 11.5) EUR = (1 / 11.5) × 160 JPY = 13.913043478260869565...
    let check = checked(world.rates.check(
        Currency::NorwegianKrone,
        Currency::Yen,
        at(today()),
        &rate(Currency::Yen, 13, 913_043_478_260_869_565, at(today())),
    ));
    assert_eq!(check.hops.len(), 2);
    assert_eq!(
        (check.hops[0].base, check.hops[0].quote),
        (EUR, NOK),
        "the first hop divides by EUR/NOK"
    );
    assert_eq!((check.hops[1].base, check.hops[1].quote), (EUR, JPY));
    assert!(check.hops.iter().all(|h| h.source_key == "ECB"));
    assert_eq!(check.sources.len(), 1, "one bank, listed once");
    assert_eq!(check.deviation_bps, 0);
    assert_eq!(check.reference.round_dp(6).to_string(), "13.913043");

    // USD -> JPY: the FED's one row beats the ECB's two.
    let check = checked(world.rates.check(
        Currency::UsDollar,
        Currency::Yen,
        at(today()),
        &rate(Currency::Yen, 145, 0, at(today())),
    ));
    assert_eq!(check.hops.len(), 1);
    assert_eq!(check.hops[0].source_key, "FED");
}

#[tokio::test]
async fn deviation_within_and_over_the_tolerance() {
    let world = warm_world().await;
    let within = checked(world.rates.check(
        Currency::Euro,
        Currency::UsDollar,
        at(today()),
        &rate(Currency::UsDollar, 1, 155_000_000_000_000_000, at(today())),
    ));
    assert_eq!(
        within.deviation_bps, 500,
        "1.155 / 1.10 − 1 is exactly five percent"
    );
    assert!(!within.breach, "the tolerance is inclusive");

    let over = checked(world.rates.check(
        Currency::Euro,
        Currency::UsDollar,
        at(today()),
        &rate(Currency::UsDollar, 1, 160_000_000_000_000_000, at(today())),
    ));
    assert_eq!(over.deviation_bps, 545);
    assert!(over.breach);
    assert!(ReferenceOutcome::Checked(over).is_breach());

    let below = checked(world.rates.check(
        Currency::Euro,
        Currency::UsDollar,
        at(today()),
        &rate(Currency::UsDollar, 1, 0, at(today())),
    ));
    assert_eq!(
        below.deviation_bps, 909,
        "|1.00 / 1.10 − 1| either side counts"
    );
    assert!(below.breach);

    assert_eq!(
        world
            .metrics
            .exchange_rate_reference_breaches_total
            .get_or_create(&bdp_metrics::PairModeLabel {
                pair: "EUR/USD".into(),
                mode: "warn".into(),
            })
            .get(),
        2
    );
}

#[tokio::test]
async fn no_route_beyond_max_route_len_or_to_an_unknown_currency() {
    let short = ReferenceConfig {
        max_route_len: 1,
        ..config(ReferenceMode::Warn)
    };
    let world = world_with(&short, ecb(), fed());
    world.rates.warm_start().await;
    let outcome = world.rates.check(
        Currency::NorwegianKrone,
        Currency::Yen,
        at(today()),
        &rate(Currency::Yen, 14, 0, at(today())),
    );
    assert_eq!(outcome, ReferenceOutcome::Skipped(ReferenceSkip::NoRoute));

    let world = warm_world().await;
    let outcome = world.rates.check(
        Currency::Euro,
        Currency::SwissFranc,
        at(today()),
        &rate(Currency::SwissFranc, 1, 0, at(today())),
    );
    assert_eq!(
        outcome,
        ReferenceOutcome::Skipped(ReferenceSkip::NoRoute),
        "no bank publishes CHF and every bank answered"
    );
    let three_hops = checked(world.rates.check(
        Currency::PoundSterling,
        Currency::CanadianDollar,
        at(today()),
        &rate(
            Currency::CanadianDollar,
            1,
            726_744_186_046_511_628,
            at(today()),
        ),
    ));
    assert_eq!(three_hops.hops.len(), 3, "GBP -> EUR -> USD -> CAD");
    assert_eq!(three_hops.sources.len(), 2);
    assert_eq!(three_hops.deviation_bps, 0);
}

#[tokio::test]
async fn a_failed_source_is_unavailable_until_a_refresh_succeeds() {
    let world = world_with(&config(ReferenceMode::Warn), ecb(), fed());
    world.fed.set_failing(true);
    let outcomes = world.rates.warm_start().await;
    assert_eq!(outcomes[1], bdp_reference_rate::FetchOutcome::Error);
    assert_eq!(world.rates.rows_held("FED"), 0);

    let usd_cad = |world: &World| {
        world.rates.check(
            Currency::UsDollar,
            Currency::CanadianDollar,
            at(today()),
            &rate(
                Currency::CanadianDollar,
                1,
                350_000_000_000_000_000,
                at(today()),
            ),
        )
    };
    assert_eq!(
        usd_cad(&world),
        ReferenceOutcome::Skipped(ReferenceSkip::Unavailable),
        "the pair needs a source that was not fetched"
    );
    let via_ecb = checked(world.rates.check(
        Currency::Euro,
        Currency::UsDollar,
        at(today()),
        &rate(Currency::UsDollar, 1, 100_000_000_000_000_000, at(today())),
    ));
    assert_eq!(
        via_ecb.hops.len(),
        1,
        "pairs the fetched bank serves are checked"
    );

    // The refresh retries; once the bank answers, the reference is there.
    world.fed.set_failing(false);
    world.rates.tick().await;
    assert_eq!(world.rates.rows_held("FED"), 40 * 2);
    assert!(matches!(usd_cad(&world), ReferenceOutcome::Checked(_)));
}

#[tokio::test]
async fn a_bank_yet_to_answer_makes_unavailable_only_the_pairs_it_could_route() {
    let one_hop = ReferenceConfig {
        max_route_len: 1,
        ..config(ReferenceMode::Warn)
    };
    let world = world_with(&one_hop, ecb(), fed());
    world.fed.set_failing(true);
    world.rates.warm_start().await;
    let check = |source: Currency, quote: Currency| {
        world
            .rates
            .check(source, quote, at(today()), &rate(quote, 1, 0, at(today())))
    };
    assert_eq!(
        check(Currency::UsDollar, Currency::CanadianDollar),
        ReferenceOutcome::Skipped(ReferenceSkip::Unavailable),
        "FED publishes in USD, so one of its rows could be USD/CAD"
    );
    assert_eq!(
        check(Currency::Euro, Currency::CanadianDollar),
        ReferenceOutcome::Skipped(ReferenceSkip::NoRoute),
        "EUR/CAD in one hop needs a row touching EUR and CAD; FED's all touch USD"
    );
    assert_eq!(
        check(Currency::NorwegianKrone, Currency::Yen),
        ReferenceOutcome::Skipped(ReferenceSkip::NoRoute),
        "ECB answered without the pair, and FED could not make it one hop"
    );
}

#[tokio::test]
async fn rows_that_come_without_a_certificate_are_not_held() {
    let world = world_with(&config(ReferenceMode::Warn), ecb(), fed());
    world.ecb.present_no_certificate();
    let outcomes = world.rates.warm_start().await;
    assert_eq!(outcomes[0], bdp_reference_rate::FetchOutcome::Error);
    assert_eq!(world.rates.rows_held("ECB"), 0);
    assert_eq!(
        world.rates.check(
            Currency::Euro,
            Currency::UsDollar,
            at(today()),
            &rate(Currency::UsDollar, 1, 100_000_000_000_000_000, at(today())),
        ),
        ReferenceOutcome::Skipped(ReferenceSkip::Unavailable),
        "the bank has not answered with evidence yet"
    );
}

#[tokio::test]
async fn each_row_is_disclosed_under_the_certificate_it_was_fetched_with() {
    let world = warm_world().await;
    // The bank rotates its certificate; the next refresh fetches one new
    // day under the new leaf.
    world
        .ecb
        .present_certificate(&[0x30, 0x01, 0xed], 1_700_086_400);
    world.clock.advance(1);
    world.rates.tick().await;

    let eur_usd = |day: NaiveDate| {
        checked(world.rates.check(
            Currency::Euro,
            Currency::UsDollar,
            at(day),
            &rate(Currency::UsDollar, 1, 100_000_000_000_000_000, at(day)),
        ))
    };
    let held_before = eur_usd(today());
    let fetched_after = eur_usd(d("2026-09-23"));
    assert_eq!(held_before.hops[0].value_date, today());
    assert_eq!(
        held_before.sources[0].observed_at_secs, 1_700_000_000,
        "a day held before the rotation keeps the chain it came under"
    );
    assert_eq!(fetched_after.hops[0].value_date, d("2026-09-23"));
    assert_eq!(
        fetched_after.sources[0].observed_at_secs, 1_700_086_400,
        "the day the refresh added carries the new chain"
    );
    assert_ne!(
        held_before.sources[0].leaf_sha256,
        fetched_after.sources[0].leaf_sha256
    );
    assert_eq!(world.chains.len(), 3, "both ECB leaves and FED's are kept");
}

#[tokio::test]
async fn a_session_collects_each_row_and_source_once_in_canonical_order() {
    let world = warm_world().await;
    let rate_session = RateSession::new();
    let session = ReferenceSession::of(&rate_session);
    let nok_jpy = rate(Currency::Yen, 13, 913_043_478_260_869_565, at(today()));
    for _ in 0..2 {
        let outcome = world.rates.check(
            Currency::NorwegianKrone,
            Currency::Yen,
            at(today()),
            &nok_jpy,
        );
        session.record(
            Currency::NorwegianKrone,
            Currency::Yen,
            at(today()),
            &nok_jpy,
            &outcome,
        );
    }
    let eur_jpy = rate(Currency::Yen, 160, 0, at(today()));
    let outcome = world
        .rates
        .check(Currency::Euro, Currency::Yen, at(today()), &eur_jpy);
    session.record(
        Currency::Euro,
        Currency::Yen,
        at(today()),
        &eur_jpy,
        &outcome,
    );

    let evidence = session.evidence();
    assert_eq!(evidence.rows().len(), 2, "EUR/NOK and EUR/JPY, each once");
    assert_eq!(evidence.sources().len(), 1);
    assert_eq!(
        (evidence.rows()[0].quote, evidence.rows()[1].quote),
        (JPY, NOK),
        "sorted by (source_key, base, quote, value_date)"
    );
    let recorded = session
        .judged(Currency::NorwegianKrone, Currency::Yen, at(today()))
        .expect("recorded");
    assert_eq!(
        recorded.rate, nok_jpy,
        "the quoted rate travels with the verdict"
    );
    let check = checked(recorded.outcome);
    assert_eq!(evidence.index_of(&check.hops[0]), Some(1), "EUR/NOK");
    assert_eq!(evidence.index_of(&check.hops[1]), Some(0), "EUR/JPY");
    assert_eq!(session.checked_queries(), 2);
    assert!(Arc::ptr_eq(&session, &ReferenceSession::of(&rate_session)));
}

#[tokio::test]
async fn a_disabled_check_says_so_and_touches_no_bank() {
    let rates = ReferenceRates::disabled(Arc::new(Metrics::new()));
    assert!(!rates.policy().enabled);
    assert!(rates.source_keys().is_empty());
    assert_eq!(
        rates.warm_start().await,
        Vec::<bdp_reference_rate::FetchOutcome>::new()
    );
    let outcome = rates.check(
        Currency::Euro,
        Currency::UsDollar,
        at(today()),
        &rate(Currency::UsDollar, 1, 0, at(today())),
    );
    assert_eq!(outcome, ReferenceOutcome::Skipped(ReferenceSkip::Disabled));
    let same = rates.check(
        Currency::Euro,
        Currency::Euro,
        at(today()),
        &rate(Currency::Euro, 1, 0, at(today())),
    );
    assert_eq!(
        same,
        ReferenceOutcome::Skipped(ReferenceSkip::Disabled),
        "disabled comes first"
    );
}

#[tokio::test]
async fn the_same_currency_is_not_checked() {
    let world = warm_world().await;
    let outcome = world.rates.check(
        Currency::Euro,
        Currency::Euro,
        at(today()),
        &rate(Currency::Euro, 1, 0, at(today())),
    );
    assert_eq!(
        outcome,
        ReferenceOutcome::Skipped(ReferenceSkip::SameCurrency)
    );
}

/// `mode = "refuse"` with `enabled = false` is a contradiction — nothing
/// could ever be checked, so nothing in a foreign currency could ever be
/// settled or claimed — and the boot refuses it by name instead of serving
/// a deployment that claims nothing.
#[tokio::test]
async fn boot_refuses_refuse_mode_with_the_check_disabled() {
    let config = ReferenceConfig {
        enabled: false,
        mode: ReferenceMode::Refuse,
        ..ReferenceConfig::default()
    };
    let err = bdp_reference_rate::ReferenceRates::boot(
        &config,
        Arc::new(bdp_reference_rate::InMemoryChainStore::new()),
        Arc::new(Metrics::new()),
    )
    .await
    .expect_err("a startup error");
    assert!(
        matches!(err, bdp_reference_rate::ReferenceError::Config(_)),
        "{err}"
    );
    let message = err.to_string();
    assert!(
        message.contains("exchange_rate.reference.mode"),
        "{message}"
    );
    assert!(
        message.contains("exchange_rate.reference.enabled"),
        "{message}"
    );

    // The same section with the check on, or in `warn`, boots without
    // touching the network (disabled) or is at least not refused here.
    let disabled_warn = ReferenceConfig::disabled();
    assert!(bdp_reference_rate::ReferenceRates::boot(
        &disabled_warn,
        Arc::new(bdp_reference_rate::InMemoryChainStore::new()),
        Arc::new(Metrics::new()),
    )
    .await
    .is_ok());
}

#[tokio::test]
async fn a_bank_still_due_its_first_answer_is_pending_and_one_that_failed_is_unavailable() {
    let world = world_with(&config(ReferenceMode::Warn), ecb(), fed());
    let usd_cad = |world: &World| {
        world.rates.check(
            Currency::UsDollar,
            Currency::CanadianDollar,
            at(today()),
            &rate(
                Currency::CanadianDollar,
                1,
                350_000_000_000_000_000,
                at(today()),
            ),
        )
    };
    assert_eq!(
        usd_cad(&world),
        ReferenceOutcome::Skipped(ReferenceSkip::Pending),
        "nothing fetched yet"
    );
    world.fed.set_failing(true);
    world.rates.warm_start().await;
    assert_eq!(
        usd_cad(&world),
        ReferenceOutcome::Skipped(ReferenceSkip::Unavailable),
        "the bank that could route it failed"
    );
}

#[tokio::test]
async fn a_bank_that_panics_counts_as_failed_in_the_warm_start_and_a_tick() {
    let world = world_with(&config(ReferenceMode::Warn), ecb(), fed());
    world.fed.set_panicking(true);
    let outcomes = world.rates.warm_start().await;
    assert_eq!(outcomes[1], bdp_reference_rate::FetchOutcome::Error);
    assert_eq!(world.rates.rows_held("FED"), 0);
    assert_eq!(
        world.rates.rows_held("ECB"),
        40 * 4,
        "the other bank is unaffected"
    );

    world.clock.advance(1);
    let outcomes = world.rates.tick().await;
    assert_eq!(outcomes[1], bdp_reference_rate::FetchOutcome::Error);
    assert!(matches!(
        outcomes[0],
        bdp_reference_rate::FetchOutcome::Ok { .. }
    ));
    assert_eq!(
        world
            .metrics
            .exchange_rate_reference_fetches_total
            .get_or_create(&SourceOutcomeLabel {
                source: "FED".into(),
                outcome: "error".into(),
            })
            .get(),
        2
    );
}
