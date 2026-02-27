//! Seeded data generation using the `fake` crate.
//!
//! All generated data is deterministic: the same `consent_token` always
//! produces the same accounts, and the same `(consent_token, account_id)`
//! pair always produces the same transactions.
//!
//! Seeds are derived via SHA-256 hashing of the input token/ID strings.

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

/// Generate a fake IBAN.
///
/// Produces a plausible-looking GB IBAN (not checksummed).
fn generate_iban(rng: &mut StdRng) -> String {
    let bank_code: u32 = rng.random_range(1000..9999);
    let sort_code: u32 = rng.random_range(100000..999999);
    let account_num: u64 = rng.random_range(10000000..99999999);
    format!(
        "GB{:02}{}{}{:08}",
        rng.random_range(10..99u32),
        bank_code,
        sort_code,
        account_num
    )
}

/// Generate a fake BIC.
fn generate_bic(rng: &mut StdRng) -> String {
    let letters: Vec<char> = "ABCDEFGHIJKLMNOPQRSTUVWXYZ".chars().collect();
    let bank: String = (0..4)
        .map(|_| letters[rng.random_range(0..letters.len())])
        .collect();
    format!("{}GB2L", bank)
}

/// Generate accounts for a consent token.
///
/// The number of accounts is randomly chosen within the configured range.
/// Each account gets a deterministic ID, IBAN, and name.
pub fn generate_accounts(
    consent_token: &str,
    config: &DataGenerationConfig,
) -> Vec<SerializableAccount> {
    let mut rng = seeded_rng(consent_token);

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

            SerializableAccount {
                id: format!("fake-acc-{:04}", i + 1),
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

/// Generate transactions for a consent token and account.
///
/// Transactions are produced in chronological order by distributing
/// random inter-transaction delays across the configured `date_range_days`.
/// A fraction of transactions (controlled by `pending_ratio`) are pending,
/// and a fraction (controlled by `funding_ratio`) are income/funding rather
/// than spending.
///
/// The `reference_time` anchors the date range end. Pass `Utc::now()` in
/// production; use a fixed value in tests for full determinism.
pub fn generate_transactions(
    consent_token: &str,
    account_id: &str,
    config: &DataGenerationConfig,
    reference_time: DateTime<Utc>,
) -> Vec<SerializableTransaction> {
    let seed = format!("{}:{}", consent_token, account_id);
    let mut rng = seeded_rng(&seed);

    let num_transactions = rng.random_range(config.min_transactions..=config.max_transactions);
    let bic = generate_bic(&mut rng);
    let range_start = reference_time - Duration::days(config.date_range_days as i64);
    let total_seconds = (config.date_range_days as i64) * 86400;

    // Generate random delays between consecutive transactions.
    // We draw N random weights and normalize them so the cumulative
    // sum equals total_seconds. This distributes transactions across
    // the date range while keeping them in chronological order.
    let raw_delays: Vec<f64> = (0..num_transactions)
        .map(|_| rng.random::<f64>() + 0.001) // small floor to avoid zero gaps
        .collect();
    let delay_sum: f64 = raw_delays.iter().sum();

    let mut cumulative_secs: i64 = 0;

    (0..num_transactions as usize)
        .map(|i| {
            let is_pending = rng.random::<f64>() < config.pending_ratio;
            let is_funding = rng.random::<f64>() < config.funding_ratio;

            // Accumulate the normalized delay to get a chronological offset
            let delay = (raw_delays[i] / delay_sum * total_seconds as f64) as i64;
            cumulative_secs += delay;
            let tx_date = range_start + Duration::seconds(cumulative_secs.min(total_seconds));

            // Amount in the configured range
            let amount_f64 = rng.random_range(config.min_amount..=config.max_amount);
            let amount_base = amount_f64.trunc() as u64;
            let amount_frac = amount_f64 - amount_f64.trunc();
            let amount_atto = (amount_frac * 1_000_000_000_000_000_000.0).round() as u64;

            // Pick a transaction name based on spending vs funding
            let name = if is_funding {
                let source = FUNDING_SOURCES[rng.random_range(0..FUNDING_SOURCES.len())];
                let company_suffix: String = CompanyName().fake_with_rng(&mut rng);
                if rng.random::<bool>() {
                    source.to_string()
                } else {
                    format!("{} - {}", source, company_suffix)
                }
            } else {
                let merchant = SPENDING_MERCHANTS[rng.random_range(0..SPENDING_MERCHANTS.len())];
                let company_suffix: String = CompanyName().fake_with_rng(&mut rng);
                if rng.random::<bool>() {
                    merchant.to_string()
                } else {
                    format!("{} - {}", merchant, company_suffix)
                }
            };

            let (initiation_date, settlement_date) = if is_pending {
                (Some(tx_date), None)
            } else {
                // Booked: settlement 0-2 days after initiation
                let settle_offset = Duration::hours(rng.random_range(0..48));
                (Some(tx_date), Some(tx_date + settle_offset))
            };

            // Build a deterministic v7 UUID from the transaction date
            // and the seeded RNG. The standard new_v7() uses
            // system-time-based randomness via `NoContext`, making it
            // non-deterministic. Instead we construct the 16-byte layout
            // ourselves: 48-bit ms timestamp | 4-bit version | 12-bit
            // rand_a | 2-bit variant | 62-bit rand_b.
            let tx_id = {
                let ms = tx_date.timestamp_millis() as u64;
                let rand_bytes: [u8; 10] = rng.random();
                let mut buf = [0u8; 16];
                // bytes 0..6: 48-bit big-endian millisecond timestamp
                buf[0] = (ms >> 40) as u8;
                buf[1] = (ms >> 32) as u8;
                buf[2] = (ms >> 24) as u8;
                buf[3] = (ms >> 16) as u8;
                buf[4] = (ms >> 8) as u8;
                buf[5] = ms as u8;
                // bytes 6..16: random, then set version (0111) and
                // variant (10) bits per RFC 9562
                buf[6..16].copy_from_slice(&rand_bytes);
                buf[6] = (buf[6] & 0x0F) | 0x70; // version 7
                buf[8] = (buf[8] & 0x3F) | 0x80; // variant 10
                Uuid::from_bytes(buf)
            };

            SerializableTransaction {
                id: format!("fk-{}", tx_id),
                bic: bic.clone(),
                currency: config.currency.clone(),
                amount_base,
                amount_atto,
                initiation_date,
                settlement_date,
                name,
                is_pending,
                is_spending: !is_funding,
            }
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Fixed reference time for deterministic tests.
    fn test_reference_time() -> DateTime<Utc> {
        "2025-01-15T12:00:00Z".parse().unwrap()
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
        }
    }

    #[test]
    fn test_deterministic_accounts() {
        let config = test_config();
        let a1 = generate_accounts("test-token-1", &config);
        let a2 = generate_accounts("test-token-1", &config);
        assert_eq!(a1.len(), a2.len());
        for (acc1, acc2) in a1.iter().zip(a2.iter()) {
            assert_eq!(acc1.id, acc2.id);
            assert_eq!(acc1.name, acc2.name);
            assert_eq!(acc1.urn, acc2.urn);
        }
    }

    #[test]
    fn test_different_tokens_different_data() {
        let config = test_config();
        let a1 = generate_accounts("token-a", &config);
        let a2 = generate_accounts("token-b", &config);
        // With high probability, at least the URNs will differ
        let urns1: Vec<_> = a1.iter().map(|a| a.urn.clone()).collect();
        let urns2: Vec<_> = a2.iter().map(|a| a.urn.clone()).collect();
        assert_ne!(urns1, urns2);
    }

    #[test]
    fn test_deterministic_transactions() {
        let config = test_config();
        let ref_time = test_reference_time();
        let t1 = generate_transactions("token-1", "acc-1", &config, ref_time);
        let t2 = generate_transactions("token-1", "acc-1", &config, ref_time);
        assert_eq!(t1.len(), t2.len());
        for (tx1, tx2) in t1.iter().zip(t2.iter()) {
            assert_eq!(tx1.id, tx2.id);
            assert_eq!(tx1.name, tx2.name);
            assert_eq!(tx1.amount_base, tx2.amount_base);
        }
    }

    #[test]
    fn test_account_count_in_range() {
        let config = test_config();
        let accounts = generate_accounts("test-token", &config);
        assert!(accounts.len() >= config.min_accounts as usize);
        assert!(accounts.len() <= config.max_accounts as usize);
    }

    #[test]
    fn test_transaction_count_in_range() {
        let config = test_config();
        let txs = generate_transactions("token", "acc-1", &config, test_reference_time());
        assert!(txs.len() >= config.min_transactions as usize);
        assert!(txs.len() <= config.max_transactions as usize);
    }

    #[test]
    fn test_transaction_amounts_in_range() {
        let config = test_config();
        let txs = generate_transactions("token", "acc-1", &config, test_reference_time());
        for tx in &txs {
            let amount_f64 =
                tx.amount_base as f64 + tx.amount_atto as f64 / 1_000_000_000_000_000_000.0;
            assert!(
                amount_f64 >= config.min_amount && amount_f64 <= config.max_amount + 1.0,
                "Amount {} out of range [{}, {}]",
                amount_f64,
                config.min_amount,
                config.max_amount
            );
        }
    }

    #[test]
    fn test_transactions_chronologically_ordered() {
        let config = test_config();
        let txs = generate_transactions("token", "acc-1", &config, test_reference_time());
        for window in txs.windows(2) {
            let d0 = window[0].initiation_date.or(window[0].settlement_date);
            let d1 = window[1].initiation_date.or(window[1].settlement_date);
            match (d0, d1) {
                (Some(a), Some(b)) => assert!(
                    a <= b,
                    "Transaction dates not in order: {} > {}",
                    a, b
                ),
                _ => {} // skip transactions without dates
            }
        }
    }

    #[test]
    fn test_pending_transactions_exist() {
        let mut config = test_config();
        config.pending_ratio = 0.5; // High ratio to ensure some pending
        config.min_transactions = 100;
        config.max_transactions = 100;
        let txs = generate_transactions("token", "acc-1", &config, test_reference_time());
        let pending_count = txs.iter().filter(|t| t.is_pending).count();
        assert!(
            pending_count > 0,
            "Expected some pending transactions with 50% ratio"
        );
        assert!(
            pending_count < txs.len(),
            "Expected some booked transactions too"
        );
    }

    #[test]
    fn test_funding_transactions_exist() {
        let mut config = test_config();
        config.funding_ratio = 0.5; // High ratio to ensure some funding
        config.min_transactions = 100;
        config.max_transactions = 100;
        let txs = generate_transactions("token", "acc-1", &config, test_reference_time());
        let funding_count = txs.iter().filter(|t| !t.is_spending).count();
        assert!(
            funding_count > 0,
            "Expected some funding transactions with 50% ratio"
        );
        let spending_count = txs.iter().filter(|t| t.is_spending).count();
        assert!(
            spending_count > 0,
            "Expected some spending transactions too"
        );
    }

    #[test]
    fn test_accounts_have_ibans() {
        let config = test_config();
        let accounts = generate_accounts("token", &config);
        for acc in &accounts {
            assert!(acc.urn.is_some());
            assert!(acc.urn.as_ref().unwrap().starts_with("GB"));
        }
    }
}
