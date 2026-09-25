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
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Money {
    pub currency: Currency,
    pub base: u64,
    pub atto: u64,
}

const ATTO_SCALE: u64 = 1_000_000_000_000_000_000; // 10^18
/// `u64::MAX` as an f64 bound. An amount at or above this cannot be stored in
/// `base`, and `f64 as u64` would saturate to `u64::MAX` rather than say so.
const MAX_REPRESENTABLE_UNITS: f64 = 18_446_744_073_709_551_615.0;
/// `ATTO_SCALE` widened once, so the arithmetic below casts nothing.
const ATTO_SCALE_U128: u128 = ATTO_SCALE as u128;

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
}

// ── Conversions ─────────────────────────────────────────────────────────────

impl TryFrom<(f64, String)> for Money {
    type Error = anyhow::Error;

    fn try_from(value: (f64, String)) -> Result<Self, Self::Error> {
        let (amount, currency) = value;

        if amount < 0.0 || !amount.is_finite() {
            anyhow::bail!("amount must be a non-negative finite number, got {amount}");
        }
        // `f64 as u64` SATURATES rather than wrapping, so without this an
        // amount above u64::MAX would silently become u64::MAX instead of
        // failing. Rejecting it is the only honest answer: the value cannot
        // round-trip through `base`.
        if amount >= MAX_REPRESENTABLE_UNITS {
            anyhow::bail!("amount {amount} exceeds the representable range");
        }
        let currency = Currency::from_str_slice(&currency)
            .map_err(|_| anyhow!("invalid ISO 4217 currency code '{}'", currency))?;

        let units = amount.trunc();
        let frac = amount - units;

        // Convert fractional part to atto (10^-18) units in two steps to
        // stay within f64's exact-integer range (2^53 ≈ 9 × 10^15):
        //   1. Round to 10 decimal places via f64 multiply (max ~10^10, safe)
        //   2. Scale the remaining 10^8 in integer arithmetic (exact)
        const FRAC_SCALE: f64 = 10_000_000_000.0; // 1e10
        const FRAC_SCALE_U64: u64 = 10_000_000_000; // the same 1e10, uncast
        const ATTO_REMAINDER: u64 = 100_000_000; // 1e8  (1e18 / 1e10)

        // Both casts below are bounded by the guards above:
        //   * `frac` is in [0, 1), so `frac * 1e10` rounds into [0, 1e10] —
        //     non-negative, and well inside f64's exact-integer range (2^53).
        //   * `units` is `amount.trunc()` with `amount` non-negative and
        //     below MAX_REPRESENTABLE_UNITS, so it fits u64 exactly.
        #[expect(
            clippy::cast_possible_truncation,
            clippy::cast_sign_loss,
            reason = "range is established by the guards at the top of this \
                      function; see the comment above"
        )]
        let frac_10 = (frac * FRAC_SCALE).round() as u64;
        #[expect(
            clippy::cast_possible_truncation,
            clippy::cast_sign_loss,
            reason = "same guards; `units` is a non-negative integral f64 \
                      below MAX_REPRESENTABLE_UNITS"
        )]
        let units = units as u64;

        // Handle rounding overflow: frac ~ 0.9999999999999999 could
        // round frac_10 to exactly 1e10, which must carry into units
        let (units, atto) = if frac_10 >= FRAC_SCALE_U64 {
            (units + 1, 0u64)
        } else {
            (units, frac_10 * ATTO_REMAINDER)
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
        let atto_full = u128::from(self.atto) * u128::from(scalar);
        let units_full = u128::from(self.base) * u128::from(scalar);

        let atto_carry = atto_full / ATTO_SCALE_U128;
        // `% ATTO_SCALE_U128` is below 10^18, which fits u64 (max ~1.8 × 10^19).
        let atto = u64::try_from(atto_full % ATTO_SCALE_U128)
            .map_err(|_| anyhow::anyhow!("atto remainder exceeded u64"))?;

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
        let total_atto = u128::from(self.base) * ATTO_SCALE_U128 + u128::from(self.atto);
        let result = total_atto / u128::from(divisor);

        // Dividing can only shrink the value, so both halves fit u64 — but say
        // so with try_from rather than a cast that would truncate in silence.
        let units = u64::try_from(result / ATTO_SCALE_U128)
            .map_err(|_| anyhow::anyhow!("overflow in division"))?;
        let atto = u64::try_from(result % ATTO_SCALE_U128)
            .map_err(|_| anyhow::anyhow!("atto remainder exceeded u64"))?;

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

    #[test]
    fn try_from_inexact_f64_no_precision_loss() {
        // These values are NOT exactly representable in f64.
        // The two-step conversion should recover the intended decimal.
        for (amount, expected_base, expected_atto) in [
            (100.23, 100, 230_000_000_000_000_000_u64),
            (0.01, 0, 10_000_000_000_000_000),
            (9.995, 9, 995_000_000_000_000_000),
            (0.1, 0, 100_000_000_000_000_000),
        ] {
            let m: Money = (amount, "USD".to_string()).try_into().unwrap();
            assert_eq!(m.base, expected_base, "base mismatch for {amount}");
            assert_eq!(m.atto, expected_atto, "atto mismatch for {amount}");
        }
    }

    #[test]
    fn try_from_ten_decimal_precision() {
        // The two-step conversion preserves up to 10 fractional decimal
        // places (f64 multiply by 1e10 then integer multiply by 1e8).
        let m: Money = (1.2345678901, "USD".to_string()).try_into().unwrap();
        assert_eq!(m.base, 1);
        assert_eq!(m.atto, 234_567_890_100_000_000);
    }

    #[test]
    fn try_from_common_bank_amounts_are_exact() {
        // Exhaustive check: all cent values 0.01..0.99 produce clean atto
        for cents in 1..100_u64 {
            let amount = cents as f64 / 100.0;
            let m: Money = (amount, "USD".to_string()).try_into().unwrap();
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
