//! A stand-in exchange-rate service, served by the mock provider itself.
//!
//! The sync pipeline converts every consumption record into the request's
//! settlement currency through the exchange-rate service (RFC-0017), and a
//! development or end-to-end deployment of the mock has no such service to
//! point at. So the mock hosts one: a fixed table of rates from its own
//! configuration, on its own gRPC listener, speaking the same contract the
//! pipeline's client speaks. `exchange_rate.endpoint` in the mock's default
//! configuration points here.
//!
//! The table is deliberately dumb. A rate is the same at every instant, which
//! makes the one property the pipeline relies on — a historical instant
//! answers identically on every call — hold trivially. Failures follow the
//! contract: an unknown currency or an unsupported settlement currency is
//! `INVALID_ARGUMENT`, a known pair with no rate is `NOT_FOUND`, each with
//! the contract's typed detail in the `grpc-status-details-bin` trailer, so
//! the client's decoding of those details is exercised too.

use std::collections::{BTreeMap, HashMap};

use pilota::pb::well_known_types::any::Any;
use pilota::pb::{Message, PbMessage};
use pilota::Bytes;
use serde::Deserialize;
use tracing::debug;
use volo_grpc::{Code, Request, Response, Status};

use bdp_core::integration::types::Currency as DomainCurrency;
use bdp_exchange_rate::google::protobuf::Timestamp;
use bdp_exchange_rate::google::r#type::Interval;
use bdp_exchange_rate::net::pso::common::v1::{Currency, Money};
use bdp_exchange_rate::net::pso::sra::exchange_rate::v1::{
    CurrencyExchangeRateService, ExchangeRateNotFoundError, GetExchangeRateRequest,
    GetExchangeRateResponse, UnknownCurrencyError, UnsupportedSettlementCurrencyError,
};

/// The `mock.exchange_rate_stub` section.
///
/// ```hocon
/// exchange_rate_stub {
///     rates {
///         "EUR/USD" = "1.10"
///         "GBP/USD" = "1.27"
///     }
/// }
/// ```
///
/// Keys are `SOURCE/QUOTE` in ISO 4217 alpha codes; values are decimal
/// strings with up to 18 fractional digits: how many units of `QUOTE` one
/// unit of `SOURCE` buys. The default table quotes a few European currencies
/// into USD and EUR.
#[derive(Debug, Clone, Deserialize)]
pub struct ExchangeRateStubConfig {
    #[serde(default = "default_rates")]
    pub rates: BTreeMap<String, String>,
}

impl Default for ExchangeRateStubConfig {
    fn default() -> Self {
        Self {
            rates: default_rates(),
        }
    }
}

fn default_rates() -> BTreeMap<String, String> {
    [
        ("EUR/USD", "1.10"),
        ("GBP/USD", "1.27"),
        ("CHF/USD", "1.12"),
        ("USD/EUR", "0.909090909090909091"),
        ("GBP/EUR", "1.154545454545454545"),
        ("CHF/EUR", "1.018181818181818182"),
    ]
    .into_iter()
    .map(|(k, v)| (k.to_string(), v.to_string()))
    .collect()
}

/// One quoted rate: how many units of the quote currency one unit of the
/// source buys, as an 18-decimal fixed point.
#[derive(Debug, Clone, Copy)]
struct Fixed {
    units: u64,
    atto: u64,
}

/// Parse a decimal string with at most 18 fractional digits.
fn parse_fixed(text: &str) -> Option<Fixed> {
    let (whole, frac) = text.trim().split_once('.').unwrap_or((text.trim(), ""));
    if whole.is_empty() && frac.is_empty() {
        return None;
    }
    if frac.len() > 18 || !frac.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let units = if whole.is_empty() {
        0
    } else {
        whole.parse::<u64>().ok()?
    };
    let atto = if frac.is_empty() {
        0
    } else {
        format!("{frac:0<18}").parse::<u64>().ok()?
    };
    Some(Fixed { units, atto })
}

/// The stub service.
#[derive(Debug)]
pub struct ExchangeRateStub {
    /// `(source, quote)` by ISO 4217 numeric code.
    rates: HashMap<(u16, u16), Fixed>,
}

impl ExchangeRateStub {
    /// Build the table from configuration.
    ///
    /// A key that is not `SRC/QUOTE` in known alpha codes, or a value that is
    /// not a decimal, is a configuration error and stops the process: a stub
    /// that silently dropped a rate would fail syncs with `NOT_FOUND` for a
    /// reason nobody can see.
    pub fn new(config: &ExchangeRateStubConfig) -> Result<Self, String> {
        let mut rates = HashMap::new();
        for (pair, value) in &config.rates {
            let (source, quote) = pair
                .split_once('/')
                .ok_or_else(|| format!("exchange_rate_stub.rates: {pair:?} is not SRC/QUOTE"))?;
            let source = DomainCurrency::from_str_slice(source)
                .map_err(|_| format!("exchange_rate_stub.rates: unknown currency {source:?}"))?;
            let quote = DomainCurrency::from_str_slice(quote)
                .map_err(|_| format!("exchange_rate_stub.rates: unknown currency {quote:?}"))?;
            let fixed = parse_fixed(value).ok_or_else(|| {
                format!("exchange_rate_stub.rates: {pair:?} = {value:?} is not a decimal")
            })?;
            rates.insert((source as u16, quote as u16), fixed);
        }
        Ok(Self { rates })
    }

    fn knows_currency(&self, code: u16) -> bool {
        self.rates.keys().any(|(s, q)| *s == code || *q == code)
    }

    fn quotes_into(&self, code: u16) -> bool {
        self.rates.keys().any(|(_, q)| *q == code)
    }
}

/// Pack a typed detail the way the contract says: a `google.protobuf.Any`
/// in the `grpc-status-details-bin` trailer.
fn refuse(code: Code, message: &str, name: &str, detail: &impl Message) -> Status {
    let any = Any {
        type_url: format!("type.googleapis.com/net.pso.sra.exchange_rate.v1.{name}"),
        value: detail.encode_to_vec(&mut Default::default()),
        ..Default::default()
    };
    match any.write_to_bytes() {
        Ok(bytes) => Status::with_details(code, message, Bytes::from(bytes)),
        Err(_) => Status::new(code, message),
    }
}

/// The five-minute window an instant falls in: what a real aggregating
/// service would report as the window its rate covers.
fn window_around(seconds: i64) -> Interval {
    const WINDOW_SECS: i64 = 300;
    let start = seconds - seconds.rem_euclid(WINDOW_SECS);
    let ts = |seconds: i64| {
        Some(Timestamp {
            seconds,
            nanos: 0,
            _unknown_fields: Default::default(),
        })
    };
    Interval {
        start_time: ts(start),
        end_time: ts(start + WINDOW_SECS),
        _unknown_fields: Default::default(),
    }
}

impl CurrencyExchangeRateService for ExchangeRateStub {
    async fn get_exchange_rate(
        &self,
        req: Request<GetExchangeRateRequest>,
    ) -> Result<Response<GetExchangeRateResponse>, Status> {
        let req = req.into_inner();
        let source = req.source_currency;
        let quote = req.settlement_currency;
        let source_code = u16::try_from(source.inner()).unwrap_or(0);
        let quote_code = u16::try_from(quote.inner()).unwrap_or(0);
        let at = req
            .timestamp
            .as_ref()
            .map(|t| t.seconds)
            .ok_or_else(|| Status::new(Code::InvalidArgument, "timestamp is required"))?;

        debug!(
            source = source_code,
            quote = quote_code,
            at,
            "stub rate requested"
        );

        let fixed = if source_code == quote_code && source_code != 0 {
            Fixed { units: 1, atto: 0 }
        } else if let Some(fixed) = self.rates.get(&(source_code, quote_code)) {
            *fixed
        } else if source_code == 0 || !self.knows_currency(source_code) {
            return Err(refuse(
                Code::InvalidArgument,
                "unknown currency",
                "UnknownCurrencyError",
                &UnknownCurrencyError {
                    currency_code: source,
                    _unknown_fields: Default::default(),
                },
            ));
        } else if !self.quotes_into(quote_code) {
            let supported: Vec<Currency> = {
                let mut codes: Vec<u16> = self.rates.keys().map(|(_, q)| *q).collect();
                codes.sort_unstable();
                codes.dedup();
                codes
                    .into_iter()
                    .map(|c| Currency::from(i32::from(c)))
                    .collect()
            };
            return Err(refuse(
                Code::InvalidArgument,
                "settlement currency not quoted",
                "UnsupportedSettlementCurrencyError",
                &UnsupportedSettlementCurrencyError {
                    provided_settlement_currency: quote,
                    supported_settlement_currencies: supported,
                    _unknown_fields: Default::default(),
                },
            ));
        } else {
            return Err(refuse(
                Code::NotFound,
                "no rate for this pair",
                "ExchangeRateNotFoundError",
                &ExchangeRateNotFoundError {
                    source_currency: source,
                    settlement_currency: quote,
                    _unknown_fields: Default::default(),
                },
            ));
        };

        Ok(Response::new(GetExchangeRateResponse {
            source_currency: source,
            rate: Some(Money {
                currency: quote,
                units: fixed.units,
                atto: fixed.atto,
                _unknown_fields: Default::default(),
            }),
            last_updated_at: Some(Timestamp {
                seconds: at,
                nanos: 0,
                _unknown_fields: Default::default(),
            }),
            time_window: Some(window_around(at)),
            data_sources: vec!["mock".into()],
            _unknown_fields: Default::default(),
        }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decimals_parse_to_eighteen_places() {
        let f = parse_fixed("1.10").expect("parses");
        assert_eq!((f.units, f.atto), (1, 100_000_000_000_000_000));
        let f = parse_fixed("0.909090909090909091").expect("parses");
        assert_eq!((f.units, f.atto), (0, 909_090_909_090_909_091));
        let f = parse_fixed("42").expect("parses");
        assert_eq!((f.units, f.atto), (42, 0));
        assert!(parse_fixed("1.0000000000000000001").is_none(), "19 places");
        assert!(parse_fixed("abc").is_none());
        assert!(parse_fixed("").is_none());
    }

    #[test]
    fn the_default_table_builds_and_a_bad_key_does_not() {
        ExchangeRateStub::new(&ExchangeRateStubConfig::default()).expect("defaults are valid");
        let bad = ExchangeRateStubConfig {
            rates: [("EURUSD".to_string(), "1.1".to_string())]
                .into_iter()
                .collect(),
        };
        assert!(ExchangeRateStub::new(&bad).is_err());
    }

    #[test]
    fn windows_are_five_minutes_aligned() {
        let w = window_around(1_757_548_930);
        assert_eq!(w.start_time.expect("start").seconds, 1_757_548_800);
        assert_eq!(w.end_time.expect("end").seconds, 1_757_549_100);
    }
}
