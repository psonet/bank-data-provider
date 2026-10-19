//! Stand-ins for tests of this crate and of its dependants (feature
//! `test-util`): a bank that publishes a fixed table on business days and
//! answers each fetch with the certificate it is set to present, and a
//! clock that can be stepped.

use std::collections::BTreeSet;
use std::sync::{Arc, Mutex};
use std::time::{Duration, UNIX_EPOCH};

use chrono::{Datelike, Days, NaiveDate, Weekday};
use pso_cbr_providers::backfill::{self, BackfillOptions};
use pso_cbr_providers::core::{
    Cadence, Currency, DateRange, ProviderError, ProviderInfo, Rate, RateProvider, RateType,
};
use rust_decimal::Decimal;

use crate::source::{EvidencedSource, FetchError, Fetched, SourceObservation};

/// A bank publishing the same rows every business day, minus its holidays,
/// remembering every range it was asked for, and presenting the certificate
/// it is set to — a made-up DER blob whose SHA-256 is the leaf hash, as the
/// real recorder would compute it.
#[derive(Debug)]
pub struct FakeBank {
    info: ProviderInfo,
    /// `(base, quote, rate)` published each business day.
    rows: Vec<(Currency, Currency, Decimal)>,
    holidays: BTreeSet<NaiveDate>,
    /// Whether the next fetches fail.
    failing: Mutex<bool>,
    /// Whether the next fetches panic.
    panicking: Mutex<bool>,
    /// What the next fetches present; `None` presents nothing, so they fail.
    certificate: Mutex<Option<SourceObservation>>,
    calls: Mutex<Vec<DateRange>>,
}

impl FakeBank {
    /// A bank with `key`, whose home currency is `home`, publishing `rows`.
    /// The declared host is `<key lowercased>.example`.
    pub fn new(key: &'static str, home: Currency, rows: &[(&str, &str, &str)]) -> Self {
        let hosts: &'static [&'static str] = Box::leak(
            vec![Box::leak(format!("{}.example", key.to_lowercase()).into_boxed_str()) as &str]
                .into_boxed_slice(),
        );
        Self {
            info: ProviderInfo {
                key: key.into(),
                name: key.into(),
                country_code: "XX".into(),
                home_currency: home,
                derived_from: None,
                rate_type: RateType::Reference,
                cadence: Cadence::Daily,
                publish_schedule: None,
                coverage_start: None,
                data_url: format!("https://{}/", hosts[0]).into(),
                terms_url: None,
                hosts,
                credentials: &[],
                backfill_window: None,
            },
            rows: rows
                .iter()
                .map(|(b, q, r)| {
                    (
                        Currency::new(b).expect("currency"),
                        Currency::new(q).expect("currency"),
                        r.parse().expect("decimal"),
                    )
                })
                .collect(),
            holidays: BTreeSet::new(),
            failing: Mutex::new(false),
            panicking: Mutex::new(false),
            certificate: Mutex::new(None),
            calls: Mutex::new(Vec::new()),
        }
    }

    /// Present a chain whose leaf is `leaf_der`, validated at
    /// `observed_at_secs`, on every fetch from now on.
    pub fn with_certificate(self, leaf_der: &[u8], observed_at_secs: u64) -> Self {
        self.present_certificate(leaf_der, observed_at_secs);
        self
    }

    /// From the next fetch on, present a chain whose leaf is `leaf_der`,
    /// validated at `observed_at_secs`: a rotation.
    pub fn present_certificate(&self, leaf_der: &[u8], observed_at_secs: u64) {
        use sha2::Digest;
        let leaf_sha256: [u8; 32] = sha2::Sha256::digest(leaf_der).into();
        *self.certificate.lock().expect("lock") = Some(SourceObservation {
            host: self.info.hosts[0].to_owned(),
            observed_at: UNIX_EPOCH + Duration::from_secs(observed_at_secs),
            chain: vec![leaf_der.to_vec(), vec![0x30, 0x03, 0x02, 0x01, 0xca]],
            leaf_sha256,
        });
    }

    /// From the next fetch on, present no chain: rows come back with no
    /// certificate, so the fetch fails.
    pub fn present_no_certificate(&self) {
        *self.certificate.lock().expect("lock") = None;
    }

    /// Days the bank publishes nothing on, besides weekends.
    pub fn with_holidays(mut self, days: &[NaiveDate]) -> Self {
        self.holidays.extend(days.iter().copied());
        self
    }

    /// Whether fetches fail from now on.
    pub fn set_failing(&self, failing: bool) {
        *self.failing.lock().expect("lock") = failing;
    }

    /// Whether fetches panic from now on: a bug in an adapter, for the
    /// refresh task to survive.
    pub fn set_panicking(&self, panicking: bool) {
        *self.panicking.lock().expect("lock") = panicking;
    }

    /// Every range asked for so far, in order.
    pub fn calls(&self) -> Vec<DateRange> {
        self.calls.lock().expect("lock").clone()
    }

    /// Whether `day` is one the bank publishes on.
    pub fn publishes_on(&self, day: NaiveDate) -> bool {
        !matches!(day.weekday(), Weekday::Sat | Weekday::Sun) && !self.holidays.contains(&day)
    }
}

impl RateProvider for FakeBank {
    fn info(&self) -> &ProviderInfo {
        &self.info
    }

    async fn fetch(&self, range: DateRange) -> Result<Vec<Rate>, ProviderError> {
        self.calls.lock().expect("lock").push(range);
        assert!(
            !*self.panicking.lock().expect("lock"),
            "fake bank {} told to panic",
            self.info.key
        );
        if *self.failing.lock().expect("lock") {
            return Err(ProviderError::Http {
                provider: self.info.key.to_string(),
                status: 503,
                url: self.info.data_url.to_string(),
                body: String::new(),
            });
        }
        let mut out = Vec::new();
        let mut day = range.after;
        while day <= range.upto {
            if self.publishes_on(day) {
                for (base, quote, rate) in &self.rows {
                    out.push(Rate::new(day, *base, *quote, *rate));
                }
            }
            match day.checked_add_days(Days::new(1)) {
                Some(next) => day = next,
                None => break,
            }
        }
        Ok(out)
    }
}

impl EvidencedSource for FakeBank {
    fn info(&self) -> &ProviderInfo {
        &self.info
    }

    async fn fetch(
        &self,
        range: DateRange,
        options: BackfillOptions,
    ) -> Result<Fetched, FetchError> {
        let rows = backfill::collect_all(self, range, options).await?;
        let evidence = self
            .certificate
            .lock()
            .expect("lock")
            .clone()
            .ok_or_else(|| FetchError::NoEvidence {
                hosts: self.info.hosts.iter().map(|h| (*h).to_owned()).collect(),
            })?;
        Ok(Fetched {
            rows,
            evidence: Arc::new(evidence),
        })
    }
}

/// A clock that reads a shared date, so a test steps "today" forward.
#[derive(Debug, Clone)]
pub struct SteppedClock {
    today: Arc<Mutex<NaiveDate>>,
}

impl SteppedClock {
    /// Starting at `today`.
    pub fn starting(today: NaiveDate) -> Self {
        Self {
            today: Arc::new(Mutex::new(today)),
        }
    }

    /// The current reading.
    pub fn today(&self) -> NaiveDate {
        *self.today.lock().expect("lock")
    }

    /// Move forward by `days`.
    pub fn advance(&self, days: u64) {
        let mut today = self.today.lock().expect("lock");
        *today = today.checked_add_days(Days::new(days)).expect("date");
    }

    /// The closure a [`crate::ReferenceRatesBuilder`] takes.
    pub fn reader(&self) -> impl Fn() -> NaiveDate + Send + Sync + 'static {
        let today = Arc::clone(&self.today);
        move || *today.lock().expect("lock")
    }
}
