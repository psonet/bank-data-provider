//! Monetary amount representation with atto-scale precision.
//!
//! `Money` splits a non-negative amount into an integer `base` part and
//! an `atto` fractional part (10^-18 scale), avoiding floating-point
//! precision issues inherent to IEEE 754.

use anyhow::anyhow;
use std::ops::{Add, Div, Mul, Sub};

pub use iso4217_static::{Currency, Error as CurrencyError};

/// A monetary value with ISO 4217 currency and atto-scale precision.
///
/// - `base`: integer units (e.g. whole dollars, euros)
/// - `atto`: fractional part in 10^-18 units, must be `< ATTO_SCALE`
///
/// # Invariant
///
/// `atto` must always be in `[0, 10^18)`. All constructors and
/// arithmetic operations enforce this. Direct field construction
/// should maintain this invariant.
#[derive(Debug, Clone)]
pub struct Money {
    pub currency: Currency,
    pub base: u64,
    pub atto: u64,
}

const ATTO_SCALE: u64 = 1_000_000_000_000_000_000; // 10^18

impl Money {
    /// Create a new `Money` value, validating that `atto < 10^18`.
    pub fn new(currency: Currency, base: u64, atto: u64) -> Result<Self, anyhow::Error> {
        if atto >= ATTO_SCALE {
            anyhow::bail!(
                "atto must be less than {} (10^18), got {}",
                ATTO_SCALE,
                atto
            );
        }
        Ok(Self {
            currency,
            base,
            atto,
        })
    }

    /// Create `Money` from an `f64` amount via shortest-representation
    /// string formatting, avoiding IEEE 754 precision loss.
    ///
    /// Rust's `Display` for `f64` produces the shortest decimal that
    /// round-trips to the same `f64`, recovering the original JSON value
    /// (e.g. `100.23`, not `100.230000000000003979`).
    pub fn from_f64(amount: f64, currency_code: &str) -> Result<Self, anyhow::Error> {
        if amount < 0.0 || !amount.is_finite() {
            anyhow::bail!("amount must be a non-negative finite number, got {amount}");
        }
        let currency = Currency::from_str_slice(currency_code)
            .map_err(|_| anyhow!("invalid ISO 4217 currency code '{currency_code}'"))?;

        let formatted = format!("{amount}");
        let (int_part, frac_part) = formatted.split_once('.').unwrap_or((&formatted, "0"));

        let base: u64 = int_part.parse()?;
        let frac_padded = format!("{frac_part:0<18}");
        let atto: u64 = frac_padded[..18].parse()?;

        Self::new(currency, base, atto)
    }
}

// ── Conversions ─────────────────────────────────────────────────────────────

impl TryFrom<(f64, String)> for Money {
    type Error = anyhow::Error;

    fn try_from(value: (f64, String)) -> Result<Self, Self::Error> {
        let (amount, currency) = value;

        if amount < 0.0 || !amount.is_finite() {
            anyhow::bail!("amount must be a non-negative finite number, got {amount}");
        }
        let currency = Currency::from_str_slice(&currency)
            .map_err(|_| anyhow!("invalid ISO 4217 currency code '{}'", currency))?;

        let units = amount.trunc();
        let frac = amount - units;

        // Convert fractional part to atto (10^-18) units
        const ATTO_SCALE_F: f64 = 1_000_000_000_000_000_000.0; // 1e18

        let atto_raw = (frac * ATTO_SCALE_F).round() as u64;

        // Handle rounding overflow: e.g. frac ~ 0.9999999999999999
        // could round atto to exactly 1e18, which must carry into units
        let (units, atto) = if atto_raw >= ATTO_SCALE_F as u64 {
            (units as u64 + 1, 0u64)
        } else {
            (units as u64, atto_raw)
        };

        Ok(Self {
            currency,
            base: units,
            atto,
        })
    }
}

// ── Arithmetic operations ───────────────────────────────────────────────────

impl Add for Money {
    type Output = Result<Money, anyhow::Error>;

    fn add(self, rhs: Self) -> Self::Output {
        if self.currency != rhs.currency {
            anyhow::bail!(
                "currency mismatch: {} + {}",
                self.currency.name(),
                rhs.currency.name()
            );
        }

        let atto_sum = self.atto + rhs.atto;
        let carry = atto_sum / ATTO_SCALE;
        let atto = atto_sum % ATTO_SCALE;

        let units = self
            .base
            .checked_add(rhs.base)
            .and_then(|u| u.checked_add(carry))
            .ok_or_else(|| anyhow::anyhow!("overflow in addition"))?;

        Ok(Money {
            currency: self.currency,
            base: units,
            atto,
        })
    }
}

impl Sub for Money {
    type Output = Result<Money, anyhow::Error>;

    fn sub(self, rhs: Self) -> Self::Output {
        if self.currency != rhs.currency {
            anyhow::bail!(
                "currency mismatch: {} - {}",
                self.currency.name(),
                rhs.currency.name()
            );
        }

        let (units, atto) = if self.atto >= rhs.atto {
            let atto = self.atto - rhs.atto;
            let units = self
                .base
                .checked_sub(rhs.base)
                .ok_or_else(|| anyhow::anyhow!("underflow in subtraction"))?;
            (units, atto)
        } else {
            // borrow 1 unit
            let atto = ATTO_SCALE + self.atto - rhs.atto;
            let units = self
                .base
                .checked_sub(rhs.base)
                .and_then(|u| u.checked_sub(1))
                .ok_or_else(|| anyhow::anyhow!("underflow in subtraction"))?;
            (units, atto)
        };

        Ok(Money {
            currency: self.currency,
            base: units,
            atto,
        })
    }
}

impl Mul<u64> for Money {
    type Output = Result<Money, anyhow::Error>;

    fn mul(self, scalar: u64) -> Self::Output {
        let atto_full = self.atto as u128 * scalar as u128;
        let units_full = self.base as u128 * scalar as u128;

        let atto_carry = atto_full / ATTO_SCALE as u128;
        let atto = (atto_full % ATTO_SCALE as u128) as u64;

        let total_units = units_full
            .checked_add(atto_carry)
            .ok_or_else(|| anyhow::anyhow!("overflow in multiplication"))?;

        let units = u64::try_from(total_units)
            .map_err(|_| anyhow::anyhow!("overflow in multiplication"))?;

        Ok(Money {
            currency: self.currency,
            base: units,
            atto,
        })
    }
}

impl Div<u64> for Money {
    type Output = Result<Money, anyhow::Error>;

    fn div(self, divisor: u64) -> Self::Output {
        if divisor == 0 {
            anyhow::bail!("division by zero");
        }

        // Combine units and atto into a single u128 atto value for precision
        let total_atto = self.base as u128 * ATTO_SCALE as u128 + self.atto as u128;
        let result = total_atto / divisor as u128;

        let units = (result / ATTO_SCALE as u128) as u64;
        let atto = (result % ATTO_SCALE as u128) as u64;

        Ok(Money {
            currency: self.currency,
            base: units,
            atto,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn usd(base: u64, atto: u64) -> Money {
        assert!(atto < ATTO_SCALE, "test helper: atto must be < 10^18");
        Money {
            currency: Currency::UsDollar,
            base,
            atto,
        }
    }

    fn eur(base: u64, atto: u64) -> Money {
        assert!(atto < ATTO_SCALE, "test helper: atto must be < 10^18");
        Money {
            currency: Currency::Euro,
            base,
            atto,
        }
    }

    /// Assert the atto invariant: atto must always be < 10^18.
    fn assert_atto_invariant(m: &Money) {
        assert!(
            m.atto < ATTO_SCALE,
            "atto invariant violated: atto={} must be < {} (10^18)",
            m.atto,
            ATTO_SCALE
        );
    }

    // ── Money::new ──────────────────────────────────────────────────────

    #[test]
    fn new_valid() {
        let m = Money::new(Currency::UsDollar, 42, 500_000_000_000_000_000).unwrap();
        assert_eq!(m.base, 42);
        assert_eq!(m.atto, 500_000_000_000_000_000);
    }

    #[test]
    fn new_atto_at_scale_fails() {
        let result = Money::new(Currency::UsDollar, 0, ATTO_SCALE);
        assert!(result.is_err());
        assert!(result.unwrap_err().to_string().contains("less than"));
    }

    #[test]
    fn new_atto_above_scale_fails() {
        let result = Money::new(Currency::UsDollar, 0, ATTO_SCALE + 1);
        assert!(result.is_err());
    }

    #[test]
    fn new_atto_max_valid() {
        let m = Money::new(Currency::UsDollar, 0, ATTO_SCALE - 1).unwrap();
        assert_eq!(m.atto, ATTO_SCALE - 1);
    }

    // ── TryFrom<(f64, String)> ──────────────────────────────────────────

    #[test]
    fn try_from_integer_amount() {
        let m: Money = (42.0, "USD".to_string()).try_into().unwrap();
        assert_eq!(m.base, 42);
        assert_eq!(m.atto, 0);
        assert_eq!(m.currency, Currency::UsDollar);
        assert_atto_invariant(&m);
    }

    #[test]
    fn try_from_fractional_amount() {
        let m: Money = (10.50, "EUR".to_string()).try_into().unwrap();
        assert_eq!(m.base, 10);
        assert_eq!(m.atto, 500_000_000_000_000_000);
        assert_atto_invariant(&m);
    }

    #[test]
    fn try_from_zero() {
        let m: Money = (0.0, "GBP".to_string()).try_into().unwrap();
        assert_eq!(m.base, 0);
        assert_eq!(m.atto, 0);
        assert_atto_invariant(&m);
    }

    #[test]
    fn try_from_negative_fails() {
        let result = Money::try_from((-1.0, "USD".to_string()));
        assert!(result.is_err());
        assert!(result.unwrap_err().to_string().contains("non-negative"));
    }

    #[test]
    fn try_from_nan_fails() {
        let result = Money::try_from((f64::NAN, "USD".to_string()));
        assert!(result.is_err());
    }

    #[test]
    fn try_from_infinity_fails() {
        let result = Money::try_from((f64::INFINITY, "USD".to_string()));
        assert!(result.is_err());
    }

    #[test]
    fn try_from_invalid_currency_fails() {
        let result = Money::try_from((10.0, "XYZ".to_string()));
        assert!(result.is_err());
        assert!(result.unwrap_err().to_string().contains("invalid ISO 4217"));
    }

    #[test]
    fn try_from_atto_rounding_carry() {
        let m: Money = (0.9999999999999999, "USD".to_string()).try_into().unwrap();
        assert_atto_invariant(&m);
        assert!(
            (m.base == 1 && m.atto == 0) || (m.base == 0 && m.atto < ATTO_SCALE),
            "got base={}, atto={}",
            m.base,
            m.atto
        );
    }

    // ── Money::from_f64 ──────────────────────────────────────────────────

    #[test]
    fn from_f64_exact_decimal() {
        // 100.23 is the value that triggered the original bug
        let m = Money::from_f64(100.23, "EUR").unwrap();
        assert_eq!(m.base, 100);
        assert_eq!(m.atto, 230_000_000_000_000_000);
        assert_atto_invariant(&m);
    }

    #[test]
    fn from_f64_half() {
        let m = Money::from_f64(200.5, "USD").unwrap();
        assert_eq!(m.base, 200);
        assert_eq!(m.atto, 500_000_000_000_000_000);
    }

    #[test]
    fn from_f64_integer() {
        let m = Money::from_f64(42.0, "USD").unwrap();
        assert_eq!(m.base, 42);
        assert_eq!(m.atto, 0);
    }

    #[test]
    fn from_f64_one_cent() {
        let m = Money::from_f64(0.01, "EUR").unwrap();
        assert_eq!(m.base, 0);
        assert_eq!(m.atto, 10_000_000_000_000_000);
    }

    #[test]
    fn from_f64_three_decimals() {
        let m = Money::from_f64(9.995, "GBP").unwrap();
        assert_eq!(m.base, 9);
        assert_eq!(m.atto, 995_000_000_000_000_000);
    }

    #[test]
    fn from_f64_negative_fails() {
        assert!(Money::from_f64(-1.0, "USD").is_err());
    }

    #[test]
    fn from_f64_nan_fails() {
        assert!(Money::from_f64(f64::NAN, "USD").is_err());
    }

    #[test]
    fn from_f64_matches_try_from_for_exact_values() {
        // For values exactly representable in f64, both paths should agree
        for amount in [0.0, 0.5, 1.0, 10.25, 100.0, 999.75] {
            let from_f64 = Money::from_f64(amount, "USD").unwrap();
            let try_from: Money = (amount, "USD".to_string()).try_into().unwrap();
            assert_eq!(from_f64.base, try_from.base, "base mismatch for {amount}");
            assert_eq!(from_f64.atto, try_from.atto, "atto mismatch for {amount}");
        }
    }

    #[test]
    fn from_f64_fixes_precision_for_inexact_values() {
        // These values are NOT exactly representable in f64.
        // from_f64 should recover the intended decimal; try_from may not.
        for (amount, expected_base, expected_atto) in [
            (100.23, 100, 230_000_000_000_000_000_u64),
            (0.01, 0, 10_000_000_000_000_000),
            (9.995, 9, 995_000_000_000_000_000),
            (0.1, 0, 100_000_000_000_000_000),
        ] {
            let m = Money::from_f64(amount, "USD").unwrap();
            assert_eq!(m.base, expected_base, "base mismatch for {amount}");
            assert_eq!(m.atto, expected_atto, "atto mismatch for {amount}");
        }
    }

    #[test]
    fn from_f64_max_f64_precision() {
        // f64 has ~15.9 significant decimal digits. These tests verify
        // from_f64 recovers the exact decimal at the precision boundary.

        // 15 significant digits — should be exact
        let m = Money::from_f64(1.23456789012345, "USD").unwrap();
        assert_eq!(m.base, 1);
        assert_eq!(m.atto, 234_567_890_123_450_000);

        // 16 significant digits — at the f64 limit, may lose the last digit
        let m = Money::from_f64(1.234567890123456, "USD").unwrap();
        assert_eq!(m.base, 1);
        // f64 can represent this: verify we get a clean atto (no garbage tail)
        assert!(
            m.atto.to_string().ends_with("000"),
            "atto should not have garbage trailing digits, got {}",
            m.atto,
        );

        // 15 zeros then a 1 — tests precision near the f64 limit
        let m = Money::from_f64(1.000000000000001, "USD").unwrap();
        assert_eq!(m.base, 1);
        // "1.000000000000001" → frac "000000000000001" padded → 000000000000001000
        assert_eq!(m.atto, 1_000);
    }

    #[test]
    fn from_f64_common_bank_amounts_are_exact() {
        // Exhaustive check: all cent values 0.01..0.99 produce clean atto
        for cents in 1..100_u64 {
            let amount = cents as f64 / 100.0;
            let m = Money::from_f64(amount, "USD").unwrap();
            let expected_atto = cents * 10_000_000_000_000_000;
            assert_eq!(
                m.atto, expected_atto,
                "0.{cents:02} → expected atto {expected_atto}, got {}",
                m.atto,
            );
        }
    }

    // ── Add ─────────────────────────────────────────────────────────────

    #[test]
    fn add_same_currency() {
        let a = usd(10, 500_000_000_000_000_000);
        let b = usd(20, 300_000_000_000_000_000);
        let result = (a + b).unwrap();
        assert_eq!(result.base, 30);
        assert_eq!(result.atto, 800_000_000_000_000_000);
        assert_atto_invariant(&result);
    }

    #[test]
    fn add_atto_carry() {
        let a = usd(10, 700_000_000_000_000_000);
        let b = usd(20, 500_000_000_000_000_000);
        let result = (a + b).unwrap();
        assert_eq!(result.base, 31);
        assert_eq!(result.atto, 200_000_000_000_000_000);
        assert_atto_invariant(&result);
    }

    #[test]
    fn add_max_atto_both_sides() {
        let a = usd(0, ATTO_SCALE - 1);
        let b = usd(0, ATTO_SCALE - 1);
        let result = (a + b).unwrap();
        assert_atto_invariant(&result);
        assert_eq!(result.base, 1);
        assert_eq!(result.atto, ATTO_SCALE - 2);
    }

    #[test]
    fn add_different_currency_fails() {
        let a = usd(10, 0);
        let b = eur(20, 0);
        let result = a + b;
        assert!(result.is_err());
        assert!(result
            .unwrap_err()
            .to_string()
            .contains("currency mismatch"));
    }

    #[test]
    fn add_overflow_fails() {
        let a = usd(u64::MAX, 0);
        let b = usd(1, 0);
        let result = a + b;
        assert!(result.is_err());
        assert!(result.unwrap_err().to_string().contains("overflow"));
    }

    // ── Sub ─────────────────────────────────────────────────────────────

    #[test]
    fn sub_normal() {
        let a = usd(30, 800_000_000_000_000_000);
        let b = usd(10, 300_000_000_000_000_000);
        let result = (a - b).unwrap();
        assert_eq!(result.base, 20);
        assert_eq!(result.atto, 500_000_000_000_000_000);
        assert_atto_invariant(&result);
    }

    #[test]
    fn sub_borrow_from_base() {
        let a = usd(10, 200_000_000_000_000_000);
        let b = usd(5, 700_000_000_000_000_000);
        let result = (a - b).unwrap();
        assert_eq!(result.base, 4);
        assert_eq!(result.atto, 500_000_000_000_000_000);
        assert_atto_invariant(&result);
    }

    #[test]
    fn sub_underflow_fails() {
        let a = usd(5, 0);
        let b = usd(10, 0);
        let result = a - b;
        assert!(result.is_err());
        assert!(result.unwrap_err().to_string().contains("underflow"));
    }

    #[test]
    fn sub_different_currency_fails() {
        let a = usd(10, 0);
        let b = eur(5, 0);
        let result = a - b;
        assert!(result.is_err());
        assert!(result
            .unwrap_err()
            .to_string()
            .contains("currency mismatch"));
    }

    #[test]
    fn sub_equal_values() {
        let a = usd(42, 123_456_789_000_000_000);
        let b = usd(42, 123_456_789_000_000_000);
        let result = (a - b).unwrap();
        assert_eq!(result.base, 0);
        assert_eq!(result.atto, 0);
        assert_atto_invariant(&result);
    }

    // ── Mul ─────────────────────────────────────────────────────────────

    #[test]
    fn mul_normal() {
        let m = usd(10, 500_000_000_000_000_000); // 10.5
        let result = (m * 3).unwrap();
        assert_eq!(result.base, 31);
        assert_eq!(result.atto, 500_000_000_000_000_000);
        assert_atto_invariant(&result);
    }

    #[test]
    fn mul_by_zero() {
        let m = usd(42, 999_000_000_000_000_000);
        let result = (m * 0).unwrap();
        assert_eq!(result.base, 0);
        assert_eq!(result.atto, 0);
        assert_atto_invariant(&result);
    }

    #[test]
    fn mul_by_one() {
        let m = usd(42, 123_456_789_000_000_000);
        let result = (m * 1).unwrap();
        assert_eq!(result.base, 42);
        assert_eq!(result.atto, 123_456_789_000_000_000);
        assert_atto_invariant(&result);
    }

    #[test]
    fn mul_max_atto_large_scalar() {
        let m = usd(0, 999_999_999_999_999_999);
        let result = (m * 5).unwrap();
        assert_atto_invariant(&result);
        assert_eq!(result.base, 4);
        assert_eq!(result.atto, 999_999_999_999_999_995);
    }

    #[test]
    fn mul_overflow_fails() {
        let m = usd(u64::MAX, 0);
        let result = m * 2;
        assert!(result.is_err());
        assert!(result.unwrap_err().to_string().contains("overflow"));
    }

    // ── Div ─────────────────────────────────────────────────────────────

    #[test]
    fn div_normal() {
        let m = usd(10, 0);
        let result = (m / 4).unwrap();
        assert_eq!(result.base, 2);
        assert_eq!(result.atto, 500_000_000_000_000_000);
        assert_atto_invariant(&result);
    }

    #[test]
    fn div_by_zero_fails() {
        let m = usd(10, 0);
        let result = m / 0;
        assert!(result.is_err());
        assert!(result.unwrap_err().to_string().contains("division by zero"));
    }

    #[test]
    fn div_by_one() {
        let m = usd(42, 123_456_789_000_000_000);
        let result = (m / 1).unwrap();
        assert_eq!(result.base, 42);
        assert_eq!(result.atto, 123_456_789_000_000_000);
        assert_atto_invariant(&result);
    }

    #[test]
    fn div_precision_preservation() {
        let m = usd(1, 0);
        let result = (m / 3).unwrap();
        assert_eq!(result.base, 0);
        assert_eq!(result.atto, 333_333_333_333_333_333);
        assert_atto_invariant(&result);
    }

    #[test]
    fn div_non_trivial() {
        let m = usd(100, 0);
        let result = (m / 7).unwrap();
        assert_eq!(result.base, 14);
        assert_eq!(result.atto, 285_714_285_714_285_714);
        assert_atto_invariant(&result);
    }
}
