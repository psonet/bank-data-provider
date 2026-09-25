//! Seeded data generation using the `fake` crate.
//!
//! All generated data is deterministic: the same `consent_id` always
//! produces the same accounts, and the same `(consent_id, account_id)`
//! pair always produces the same transactions.
//!
//! All identifiers are UUID v7 for natural time-ordering.
//! Seeds are derived via SHA-256 hashing of the input strings.

use crate::config::DataGenerationConfig;
use crate::data_store::{SerializableAccount, SerializableTransaction};
use chrono::{DateTime, Duration, Utc};
use fake::faker::company::en::CompanyName;
use fake::faker::name::en::Name;
use fake::Fake;
use rand::rngs::StdRng;
use rand::{Rng, SeedableRng};
use sha2::{Digest, Sha256};
use uuid::Uuid;

/// Create a deterministic RNG from a seed string via SHA-256.
pub fn seeded_rng(seed: &str) -> StdRng {
    let hash = Sha256::digest(seed.as_bytes());
    let mut seed_bytes = [0u8; 32];
    seed_bytes.copy_from_slice(&hash);
    StdRng::from_seed(seed_bytes)
}

/// Generate a valid random GB IBAN with correct check digits.
fn generate_iban(rng: &mut StdRng) -> String {
    iban::Iban::rand_0_9("GB", rng)
        .expect("GB is a valid IBAN country")
        .to_string()
}

/// Derive the consent-level 4-letter mock bank code from the consent id.
///
/// Seeded from the consent id alone so every account and transaction under
/// one consent resolves to the same code (one consent = one institution).
fn mock_bank_code(consent_id: Uuid) -> String {
    let mut rng = seeded_rng(&format!("{consent_id}:bank"));
    (0..4)
        .map(|_| char::from(b'A' + rng.random_range(0..26u8)))
        .collect()
}

/// Raw dbc value `"{country_code}:{bank_code}"` for a consent, without the
/// scheme prefix (the orchestrator combines it with the consent's scheme).
pub fn mock_dbc_value(consent_id: Uuid) -> String {
    format!("GB:{}", mock_bank_code(consent_id))
}

/// Consent-level mock bank identifier in `dbc:{country_code}:{bank_code}`
/// wire format, stamped on every generated transaction.
pub fn mock_bank_identifier(consent_id: Uuid) -> String {
    format!("dbc:{}", mock_dbc_value(consent_id))
}

/// Build a deterministic UUID v7 from a timestamp and seeded RNG.
///
/// Layout: 48-bit ms timestamp | 4-bit version(7) | 12-bit rand_a |
/// 2-bit variant(10) | 62-bit rand_b.
fn deterministic_uuid_v7(ts: DateTime<Utc>, rng: &mut StdRng) -> Uuid {
    let ms = ts.timestamp_millis() as u64;
    let rand_bytes: [u8; 10] = rng.random();
    let mut buf = [0u8; 16];
    buf[0] = (ms >> 40) as u8;
    buf[1] = (ms >> 32) as u8;
    buf[2] = (ms >> 24) as u8;
    buf[3] = (ms >> 16) as u8;
    buf[4] = (ms >> 8) as u8;
    buf[5] = ms as u8;
    buf[6..16].copy_from_slice(&rand_bytes);
    buf[6] = (buf[6] & 0x0F) | 0x70; // version 7
    buf[8] = (buf[8] & 0x3F) | 0x80; // variant 10
    Uuid::from_bytes(buf)
}

/// Generate accounts for a consent.
///
/// Account IDs are deterministic UUID v7 derived from the consent_id seed.
pub fn generate_accounts(
    consent_id: Uuid,
    config: &DataGenerationConfig,
) -> Vec<SerializableAccount> {
    let mut rng = seeded_rng(&consent_id.to_string());

    let num_accounts = rng.random_range(config.min_accounts..=config.max_accounts);
    let account_types = [
        "Current Account",
        "Savings Account",
        "Premium Account",
        "Business Account",
        "Joint Account",
    ];

    (0..num_accounts)
        .map(|i| {
            let iban = generate_iban(&mut rng);
            let mask = iban
                .chars()
                .rev()
                .take(4)
                .collect::<Vec<_>>()
                .into_iter()
                .rev()
                .collect::<String>();
            let account_type = account_types[i as usize % account_types.len()];
            let holder_name: String = Name().fake_with_rng(&mut rng);

            // Deterministic UUID v7 for account ID. Use UNIX_EPOCH so the ID
            // depends only on the seeded RNG state (not the wall clock):
            // `Utc::now()` made test_deterministic_accounts flaky when the
            // two calls landed in different milliseconds.
            let account_id = deterministic_uuid_v7(DateTime::<Utc>::UNIX_EPOCH, &mut rng);

            SerializableAccount {
                id: account_id,
                name: Some(format!("{}'s {}", holder_name, account_type)),
                official_name: Some(account_type.to_string()),
                mask: Some(mask),
                urn: Some(iban),
            }
        })
        .collect()
}

/// Spending merchant names used for debit transactions.
const SPENDING_MERCHANTS: &[&str] = &[
    "Tesco Express",
    "Costa Coffee",
    "Amazon UK",
    "TfL Contactless",
    "Uber Eats",
    "Netflix",
    "Spotify",
    "Shell Fuel",
    "Sainsbury's",
    "Marks & Spencer",
    "Deliveroo",
    "Apple Store",
    "Google Cloud",
    "Nando's",
    "Pret A Manger",
    "Greggs",
    "Starbucks",
    "IKEA",
    "Waterstones",
    "John Lewis",
];

/// Funding source names used for credit (income) transactions.
const FUNDING_SOURCES: &[&str] = &[
    "Employer Salary",
    "HMRC Tax Refund",
    "Bank Interest",
    "Freelance Payment",
    "Cashback Reward",
    "Refund - Return",
    "Dividend Payment",
    "Rental Income",
    "Insurance Payout",
    "Gift Transfer",
];

/// Generate a transaction name.
fn generate_tx_name(rng: &mut StdRng, is_funding: bool) -> String {
    if is_funding {
        let source = FUNDING_SOURCES[rng.random_range(0..FUNDING_SOURCES.len())];
        let company_suffix: String = CompanyName().fake_with_rng(rng);
        if rng.random::<bool>() {
            source.to_string()
        } else {
            format!("{} - {}", source, company_suffix)
        }
    } else {
        let merchant = SPENDING_MERCHANTS[rng.random_range(0..SPENDING_MERCHANTS.len())];
        let company_suffix: String = CompanyName().fake_with_rng(rng);
        if rng.random::<bool>() {
            merchant.to_string()
        } else {
            format!("{} - {}", merchant, company_suffix)
        }
    }
}

/// Generate an amount and return (base, atto) parts.
fn generate_amount(rng: &mut StdRng, min: f64, max: f64) -> (u64, u64) {
    let amount_f64 = rng.random_range(min..=max);
    let base = amount_f64.trunc() as u64;
    let frac = amount_f64 - amount_f64.trunc();
    let atto = (frac * 1_000_000_000_000_000_000.0).round() as u64;
    (base, atto)
}

/// Generate transactions for a consent+account over a date range.
///
/// Settlement logic:
/// - Past transactions beyond settlement window: posted
/// - Past transactions within settlement window: pending
/// - Future transactions: always pending
pub fn generate_transactions(
    consent_id: Uuid,
    account_id: Uuid,
    config: &DataGenerationConfig,
    start_date: DateTime<Utc>,
    end_date: DateTime<Utc>,
    now: DateTime<Utc>,
) -> Vec<SerializableTransaction> {
    let seed = format!("{}:{}", consent_id, account_id);
    let mut rng = seeded_rng(&seed);

    let num_transactions = rng.random_range(config.min_transactions..=config.max_transactions);
    let bank_identifier = mock_bank_identifier(consent_id);
    let total_seconds = (end_date - start_date).num_seconds().max(1);

    let raw_delays: Vec<f64> = (0..num_transactions)
        .map(|_| rng.random::<f64>() + 0.001)
        .collect();
    let delay_sum: f64 = raw_delays.iter().sum();

    let mut cumulative_secs: i64 = 0;

    (0..num_transactions as usize)
        .map(|i| {
            let is_funding = rng.random::<f64>() < config.funding_ratio;

            let delay = (raw_delays[i] / delay_sum * total_seconds as f64) as i64;
            cumulative_secs += delay;
            let tx_date = start_date + Duration::seconds(cumulative_secs.min(total_seconds));

            let (amount_base, amount_atto) =
                generate_amount(&mut rng, config.min_amount, config.max_amount);
            let name = generate_tx_name(&mut rng, is_funding);

            let settlement_days = i64::from(
                rng.random_range(config.min_settlement_days..=config.max_settlement_days),
            );
            let expected_settlement = tx_date + Duration::days(settlement_days);

            let (is_pending, settlement_date) = if tx_date > now {
                (true, None)
            } else if expected_settlement <= now {
                (false, Some(expected_settlement))
            } else {
                (true, None)
            };

            let tx_id = deterministic_uuid_v7(tx_date, &mut rng);

            SerializableTransaction {
                id: tx_id,
                bank_identifier: bank_identifier.clone(),
                currency: config.currency.clone(),
                amount_base,
                amount_atto,
                initiation_date: Some(tx_date),
                settlement_date,
                name,
                is_pending,
                is_cancelled: false,
                is_spending: !is_funding,
            }
        })
        .collect()
}

/// Generate transactions for one hour of ongoing activity.
///
/// `epoch_hour` is the hour number (Unix epoch seconds / 3600).
/// The seed incorporates the epoch_hour for determinism.
/// All generated transactions are pending.
pub fn generate_hourly_transactions(
    consent_id: Uuid,
    account_id: Uuid,
    config: &DataGenerationConfig,
    epoch_hour: i64,
) -> Vec<SerializableTransaction> {
    let seed = format!("{}:{}:hourly:{}", consent_id, account_id, epoch_hour);
    let mut rng = seeded_rng(&seed);

    let daily_count =
        rng.random_range(config.min_transactions_per_day..=config.max_transactions_per_day);
    let hourly_count = (f64::from(daily_count) / 24.0).ceil() as u32;
    if hourly_count == 0 {
        return vec![];
    }

    let bank_identifier = mock_bank_identifier(consent_id);
    let hour_start = DateTime::from_timestamp(epoch_hour * 3600, 0).unwrap_or_else(Utc::now);

    (0..hourly_count)
        .map(|_| {
            let is_funding = rng.random::<f64>() < config.funding_ratio;
            let offset_secs = rng.random_range(0..3600i64);
            let tx_date = hour_start + Duration::seconds(offset_secs);

            let (amount_base, amount_atto) =
                generate_amount(&mut rng, config.min_amount, config.max_amount);
            let name = generate_tx_name(&mut rng, is_funding);
            let tx_id = deterministic_uuid_v7(tx_date, &mut rng);

            SerializableTransaction {
                id: tx_id,
                bank_identifier: bank_identifier.clone(),
                currency: config.currency.clone(),
                amount_base,
                amount_atto,
                initiation_date: Some(tx_date),
                settlement_date: None,
                name,
                is_pending: true,
                is_cancelled: false,
                is_spending: !is_funding,
            }
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_reference_time() -> DateTime<Utc> {
        "2025-01-15T12:00:00Z".parse().unwrap()
    }

    fn test_consent_id() -> Uuid {
        Uuid::parse_str("01942f1e-bbb0-7000-8000-000000000001").unwrap()
    }

    fn test_account_id() -> Uuid {
        Uuid::parse_str("01942f1e-bbb0-7000-8000-000000000002").unwrap()
    }

    fn test_config() -> DataGenerationConfig {
        DataGenerationConfig {
            min_accounts: 2,
            max_accounts: 3,
            min_transactions: 10,
            max_transactions: 20,
            min_amount: 1.00,
            max_amount: 70.00,
            date_range_days: 30,
            pending_ratio: 0.1,
            funding_ratio: 0.15,
            currency: "GBP".to_string(),
            min_settlement_days: 1,
            max_settlement_days: 3,
            cancel_probability: 0.05,
            min_transactions_per_day: 3,
            max_transactions_per_day: 12,
            initial_history_days: 21,
            initial_future_days: 2,
        }
    }

    #[test]
    fn test_deterministic_accounts() {
        let config = test_config();
        let cid = test_consent_id();
        let a1 = generate_accounts(cid, &config);
        let a2 = generate_accounts(cid, &config);
        assert_eq!(a1.len(), a2.len());
        for (acc1, acc2) in a1.iter().zip(a2.iter()) {
            assert_eq!(acc1.id, acc2.id);
            assert_eq!(acc1.name, acc2.name);
        }
    }

    #[test]
    fn test_account_ids_are_uuids() {
        let config = test_config();
        let accounts = generate_accounts(test_consent_id(), &config);
        for acc in &accounts {
            assert_eq!(acc.id.get_version(), Some(uuid::Version::SortRand));
        }
    }

    #[test]
    fn test_deterministic_transactions() {
        let config = test_config();
        let ref_time = test_reference_time();
        let start = ref_time - Duration::days(30);
        let t1 = generate_transactions(
            test_consent_id(),
            test_account_id(),
            &config,
            start,
            ref_time,
            ref_time,
        );
        let t2 = generate_transactions(
            test_consent_id(),
            test_account_id(),
            &config,
            start,
            ref_time,
            ref_time,
        );
        assert_eq!(t1.len(), t2.len());
        for (tx1, tx2) in t1.iter().zip(t2.iter()) {
            assert_eq!(tx1.id, tx2.id);
            assert_eq!(tx1.name, tx2.name);
        }
    }

    #[test]
    fn test_transaction_ids_are_uuid_v7() {
        let config = test_config();
        let ref_time = test_reference_time();
        let start = ref_time - Duration::days(30);
        let txs = generate_transactions(
            test_consent_id(),
            test_account_id(),
            &config,
            start,
            ref_time,
            ref_time,
        );
        for tx in &txs {
            assert_eq!(tx.id.get_version(), Some(uuid::Version::SortRand));
        }
    }

    #[test]
    fn test_transactions_chronologically_ordered() {
        let config = test_config();
        let ref_time = test_reference_time();
        let start = ref_time - Duration::days(30);
        let txs = generate_transactions(
            test_consent_id(),
            test_account_id(),
            &config,
            start,
            ref_time,
            ref_time,
        );
        for window in txs.windows(2) {
            if let (Some(a), Some(b)) = (window[0].initiation_date, window[1].initiation_date) {
                assert!(a <= b, "Dates not in order: {} > {}", a, b);
            }
        }
    }

    #[test]
    fn test_settlement_logic() {
        let config = test_config();
        let now: DateTime<Utc> = "2025-01-15T12:00:00Z".parse().unwrap();
        let start = now - Duration::days(21);
        let end = now + Duration::days(2);
        let txs = generate_transactions(
            test_consent_id(),
            test_account_id(),
            &config,
            start,
            end,
            now,
        );

        let future_txs: Vec<_> = txs
            .iter()
            .filter(|tx| tx.initiation_date.map_or(false, |d| d > now))
            .collect();
        for tx in &future_txs {
            assert!(tx.is_pending, "Future tx should be pending");
        }

        let old_past: Vec<_> = txs
            .iter()
            .filter(|tx| {
                tx.initiation_date.map_or(false, |d| {
                    d < now - Duration::days(config.max_settlement_days as i64)
                })
            })
            .collect();
        for tx in &old_past {
            assert!(!tx.is_pending, "Old past tx should be posted");
        }
    }

    #[test]
    fn test_hourly_generation() {
        let config = test_config();
        let epoch_hour = 482000i64; // some hour
        let txs =
            generate_hourly_transactions(test_consent_id(), test_account_id(), &config, epoch_hour);
        assert!(!txs.is_empty());
        for tx in &txs {
            assert!(tx.is_pending);
            assert_eq!(tx.id.get_version(), Some(uuid::Version::SortRand));
        }
    }

    #[test]
    fn test_bank_identifier_is_valid_dbc() {
        use bdp_core::integration::bank_identifier::{BankIdentifier, BankIdentifierScheme};

        let cid = test_consent_id();
        let wire = mock_bank_identifier(cid);
        let parsed = BankIdentifier::parse(&wire).expect("wire format must parse");
        assert_eq!(parsed.scheme, BankIdentifierScheme::Dbc);
        assert_eq!(parsed.value, mock_dbc_value(cid));

        let (country, bank_code) = parsed.value.split_once(':').expect("dbc value format");
        assert_eq!(country, "GB");
        assert_eq!(bank_code.len(), 4);
        assert!(bank_code.chars().all(|c| c.is_ascii_uppercase()));
    }

    #[test]
    fn test_bank_identifier_consistent_across_accounts_and_hours() {
        let config = test_config();
        let cid = test_consent_id();
        let ref_time = test_reference_time();
        let start = ref_time - Duration::days(30);
        let expected = mock_bank_identifier(cid);

        let other_account = Uuid::parse_str("01942f1e-bbb0-7000-8000-000000000003").unwrap();
        for aid in [test_account_id(), other_account] {
            let txs = generate_transactions(cid, aid, &config, start, ref_time, ref_time);
            for tx in &txs {
                assert_eq!(tx.bank_identifier, expected);
            }
        }

        for epoch_hour in [482000i64, 482001] {
            let txs = generate_hourly_transactions(cid, test_account_id(), &config, epoch_hour);
            for tx in &txs {
                assert_eq!(tx.bank_identifier, expected);
            }
        }
    }

    #[test]
    fn test_bank_identifier_differs_between_consents() {
        let other_consent = Uuid::parse_str("01942f1e-bbb0-7000-8000-00000000000f").unwrap();
        assert_ne!(
            mock_bank_identifier(test_consent_id()),
            mock_bank_identifier(other_consent)
        );
    }

    #[test]
    fn test_hourly_generation_deterministic() {
        let config = test_config();
        let epoch_hour = 482000i64;
        let t1 =
            generate_hourly_transactions(test_consent_id(), test_account_id(), &config, epoch_hour);
        let t2 =
            generate_hourly_transactions(test_consent_id(), test_account_id(), &config, epoch_hour);
        assert_eq!(t1.len(), t2.len());
        for (tx1, tx2) in t1.iter().zip(t2.iter()) {
            assert_eq!(tx1.id, tx2.id);
        }
    }
}
