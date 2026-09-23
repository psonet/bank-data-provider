//! A rate, and what an amount is worth at it.
//!
//! Both operands are 18-decimal fixed point — `Money` is `(units, atto)` with
//! `atto` in units of 10^-18, and so is a rate — and the result is rounded
//! **half-up to 18 decimals**. That is the rule every consumer of this
//! provider applies today (`amount × rate`, then scale 18, `HALF_UP`), and it
//! must stay bit-identical to it: `vectors/conversion.json` pins the answer
//! for a set of cases, and a consumer converting on its own runs the same
//! file.
//!
//! # Why the arithmetic is written out
//!
//! `amount × rate` in atto units is a product of two numbers that can each
//! be near 2^64 × 10^18, which does not fit `u128`. Rather than pull in a
//! wide-integer crate for one multiplication, the product is formed from its
//! four partial products, three of which are already whole atto and one of
//! which — `atto × atto` — is the only place a fraction below 10^-18 arises.
//! Rounding therefore looks at exactly one remainder, which is what makes
//! half-up exact rather than approximate.

use chrono::{DateTime, Utc};

use bdp_integration::types::{Currency, Money};

/// 10^18: one whole unit in atto.
const ATTO_SCALE: u128 = 1_000_000_000_000_000_000;

/// The rate one unit of a source currency was converted at.
///
/// `1 source = units.atto quote`. Which source is not recorded here — a rate
/// is asked for a pair and applied to an amount in that pair's source, and
/// the pipeline stage keeps the two together.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Rate {
    /// The currency the rate is expressed in: the settlement currency.
    pub quote: Currency,
    /// Whole units of quote per unit of source.
    pub units: u64,
    /// The rate's fraction, in units of 10^-18.
    pub atto: u64,
    /// The instant the rate stands for.
    pub quoted_at: DateTime<Utc>,
}

impl Rate {
    /// A rate of exactly one: what a record already in the settlement
    /// currency was "converted" at.
    pub fn one(quote: Currency, quoted_at: DateTime<Utc>) -> Self {
        Self {
            quote,
            units: 1,
            atto: 0,
            quoted_at,
        }
    }

    /// Whether the rate is a usable multiplier: non-zero, with a fraction in
    /// range.
    pub fn is_valid(&self) -> bool {
        (self.units > 0 || self.atto > 0) && u128::from(self.atto) < ATTO_SCALE
    }
}

/// Why an amount could not be converted.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConversionError {
    /// `amount × rate` has more whole units than fit `u64`, which is what the
    /// wire carries.
    Overflow,
    /// The amount's fraction is not below 10^18, so it is not a `Money` this
    /// arithmetic can trust.
    MalformedAmount,
    /// The rate is zero or its fraction is out of range.
    MalformedRate,
}

impl std::fmt::Display for ConversionError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Overflow => f.write_str("amount × rate does not fit 64-bit units"),
            Self::MalformedAmount => f.write_str("amount's atto is not below 10^18"),
            Self::MalformedRate => f.write_str("rate is zero or its atto is not below 10^18"),
        }
    }
}

impl std::error::Error for ConversionError {}

/// `amount × rate`, rounded half-up to 18 decimals, in the rate's currency.
///
/// See the module docs for the rule and why it is spelled out.
pub fn convert(amount: &Money, rate: &Rate) -> Result<Money, ConversionError> {
    let a_units = u128::from(amount.base);
    let a_atto = u128::from(amount.atto);
    let r_units = u128::from(rate.units);
    let r_atto = u128::from(rate.atto);

    if a_atto >= ATTO_SCALE {
        return Err(ConversionError::MalformedAmount);
    }
    if !rate.is_valid() {
        return Err(ConversionError::MalformedRate);
    }

    // (Au + Aa/S) × (Ru + Ra/S), in atto:
    //   Au·Ru·S  +  Au·Ra  +  Aa·Ru  +  Aa·Ra/S
    // The first three terms are whole atto. The last is the only one with a
    // remainder, and the remainder is what half-up rounds on.
    let units_times_units = a_units
        .checked_mul(r_units)
        .and_then(|p| p.checked_mul(ATTO_SCALE))
        .ok_or(ConversionError::Overflow)?;
    // Each factor is below 2^64 so neither product can overflow u128.
    let cross_a = a_units * r_atto;
    let cross_b = a_atto * r_units;
    let atto_times_atto = a_atto * r_atto;
    let (fraction_whole, remainder) = (atto_times_atto / ATTO_SCALE, atto_times_atto % ATTO_SCALE);
    let round_up = u128::from(remainder >= ATTO_SCALE / 2);

    let total_atto = units_times_units
        .checked_add(cross_a)
        .and_then(|t| t.checked_add(cross_b))
        .and_then(|t| t.checked_add(fraction_whole))
        .and_then(|t| t.checked_add(round_up))
        .ok_or(ConversionError::Overflow)?;

    let base = u64::try_from(total_atto / ATTO_SCALE).map_err(|_| ConversionError::Overflow)?;
    let atto = (total_atto % ATTO_SCALE) as u64;

    Ok(Money {
        currency: rate.quote,
        base,
        atto,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn at() -> DateTime<Utc> {
        DateTime::from_timestamp(1_757_548_800, 0).expect("valid")
    }

    fn rate(units: u64, atto: u64) -> Rate {
        Rate {
            quote: Currency::UsDollar,
            units,
            atto,
            quoted_at: at(),
        }
    }

    fn eur(base: u64, atto: u64) -> Money {
        Money {
            currency: Currency::Euro,
            base,
            atto,
        }
    }

    #[test]
    fn the_result_is_in_the_rates_currency() {
        let out = convert(&eur(100, 0), &rate(1, 100_000_000_000_000_000)).expect("converts");
        assert_eq!(out.currency, Currency::UsDollar);
        assert_eq!((out.base, out.atto), (110, 0));
    }

    #[test]
    fn a_rate_of_one_is_the_identity() {
        let out = convert(&eur(123_456_789, 987_654_321_000_000_000), &rate(1, 0)).expect("ok");
        assert_eq!((out.base, out.atto), (123_456_789, 987_654_321_000_000_000));
    }

    #[test]
    fn half_up_rounds_the_last_place_upward_at_exactly_half() {
        // 3e-18 × 0.5 = 1.5e-18 → 2e-18
        let out = convert(&eur(0, 3), &rate(0, 500_000_000_000_000_000)).expect("ok");
        assert_eq!((out.base, out.atto), (0, 2));
        // 1e-18 × 0.4 = 4e-19 → 0
        let out = convert(&eur(0, 1), &rate(0, 400_000_000_000_000_000)).expect("ok");
        assert_eq!((out.base, out.atto), (0, 0));
    }

    #[test]
    fn a_zero_or_malformed_rate_is_refused() {
        assert_eq!(
            convert(&eur(1, 0), &rate(0, 0)),
            Err(ConversionError::MalformedRate)
        );
        assert_eq!(
            convert(&eur(1, 0), &rate(1, 1_000_000_000_000_000_000)),
            Err(ConversionError::MalformedRate)
        );
    }

    #[test]
    fn overflow_is_an_error_not_a_wrap() {
        assert_eq!(
            convert(&eur(u64::MAX, 0), &rate(1, 1)),
            Err(ConversionError::Overflow)
        );
        assert_eq!(
            convert(&eur(1_000_000_000_000, 0), &rate(100_000_000_000, 0)),
            Err(ConversionError::Overflow)
        );
    }

    /// The cross-implementation contract: every case in `vectors/conversion.json`
    /// must come out bit-identical, here and in any consumer that converts on
    /// its own.
    #[test]
    #[allow(clippy::panic)] // names the failing vector
    fn the_conformance_vectors_hold() {
        #[derive(serde::Deserialize)]
        struct Fixed {
            units: u64,
            atto: u64,
        }
        #[derive(serde::Deserialize)]
        #[serde(untagged)]
        enum Expected {
            Overflow(String),
            Value(Fixed),
        }
        #[derive(serde::Deserialize)]
        struct Case {
            name: String,
            amount: Fixed,
            rate: Fixed,
            expected: Expected,
        }
        #[derive(serde::Deserialize)]
        struct Vectors {
            rounding: String,
            scale: u32,
            cases: Vec<Case>,
        }

        let vectors: Vectors = serde_json::from_str(include_str!("../vectors/conversion.json"))
            .expect("vectors parse");
        assert_eq!(vectors.rounding, "HALF_UP");
        assert_eq!(vectors.scale, 18);
        assert!(
            vectors.cases.len() >= 10,
            "the vector set is not a token gesture"
        );

        for case in vectors.cases {
            let got = convert(
                &eur(case.amount.units, case.amount.atto),
                &rate(case.rate.units, case.rate.atto),
            );
            match case.expected {
                Expected::Overflow(tag) => {
                    assert_eq!(tag, "overflow", "{}: unknown expectation", case.name);
                    assert_eq!(got, Err(ConversionError::Overflow), "{}", case.name);
                }
                Expected::Value(want) => {
                    let got = got.unwrap_or_else(|e| panic!("{}: {e}", case.name));
                    assert_eq!(
                        (got.base, got.atto),
                        (want.units, want.atto),
                        "{}",
                        case.name
                    );
                }
            }
        }
    }
}
