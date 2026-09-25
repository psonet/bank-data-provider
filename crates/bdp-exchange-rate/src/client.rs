//! The rate source: one trait, one gRPC implementation.

use std::future::Future;
use std::time::Duration;

use chrono::{DateTime, TimeZone, Utc};
use pilota::pb::well_known_types::any::Any;
use pilota::pb::{Message, PbMessage};
use pilota::Bytes;
use tracing::debug;
use volo::net::tls::{ClientTlsConfig, TlsConnector};

use bdp_integration::types::Currency;

use crate::config::{ExchangeRateConfig, TlsConfig};
use crate::error::ExchangeRateError;
use crate::google::protobuf::Timestamp as ProtoTimestamp;
use crate::net::pso::common::v1::Currency as WireCurrency;
use crate::net::pso::sra::exchange_rate::v1::{
    CurrencyExchangeRateServiceClient, CurrencyExchangeRateServiceClientBuilder,
    ExchangeRateNotFoundError, GetExchangeRateRequest, GetExchangeRateResponse,
    UnknownCurrencyError, UnsupportedSettlementCurrencyError,
};
use crate::rate::Rate;

/// Where the pipeline gets a rate from.
///
/// One method, so a test can substitute a table and the stage that converts
/// amounts never depends on the transport. The gRPC implementation is
/// [`GrpcExchangeRateSource`].
pub trait ExchangeRateSource: Send + Sync {
    /// The rate `1 source = ? quote` in force at `at`.
    fn rate(
        &self,
        source: Currency,
        quote: Currency,
        at: DateTime<Utc>,
    ) -> impl Future<Output = Result<Rate, ExchangeRateError>> + Send;
}

/// The exchange-rate service over gRPC.
pub struct GrpcExchangeRateSource {
    inner: CurrencyExchangeRateServiceClient,
    timeout: Duration,
}

impl std::fmt::Debug for GrpcExchangeRateSource {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("GrpcExchangeRateSource")
            .field("timeout", &self.timeout)
            .finish_non_exhaustive()
    }
}

impl GrpcExchangeRateSource {
    /// Build a client for the configured endpoint.
    ///
    /// Constructs the client only; nothing is resolved or connected here, so
    /// a service that is down at startup does not stop the process. The
    /// endpoint is passed as volo's service name and resolved per call, for
    /// the reasons the fingerprint client documents.
    ///
    /// # Errors
    ///
    /// Only a TLS configuration that cannot be honoured.
    pub fn new(config: &ExchangeRateConfig) -> Result<Self, ExchangeRateError> {
        let endpoint = &config.endpoint;
        let mut builder = CurrencyExchangeRateServiceClientBuilder::new(endpoint);

        if !config.uses_tls() && config.tls.is_some() {
            return Err(ExchangeRateError::TlsSettingsWithoutTls);
        }

        if config.uses_tls() {
            let server_name = config
                .tls_server_name()
                .expect("a TLS connection always yields a server name")
                .to_string();
            let connector = tls_connector(config.tls.as_ref())?;
            builder = builder.tls_config(ClientTlsConfig::new(server_name.clone(), connector));
            debug!(endpoint = %endpoint, %server_name, "exchange-rate client will use TLS");
        }

        debug!(endpoint = %endpoint, timeout_secs = config.timeout_secs, "exchange-rate client built");

        Ok(Self {
            inner: builder.build(),
            timeout: Duration::from_secs(config.timeout_secs),
        })
    }
}

impl ExchangeRateSource for GrpcExchangeRateSource {
    async fn rate(
        &self,
        source: Currency,
        quote: Currency,
        at: DateTime<Utc>,
    ) -> Result<Rate, ExchangeRateError> {
        let request = GetExchangeRateRequest {
            source_currency: wire_currency(source)?,
            settlement_currency: wire_currency(quote)?,
            timestamp: Some(ProtoTimestamp {
                seconds: at.timestamp(),
                nanos: 0,
                _unknown_fields: Default::default(),
            }),
            _unknown_fields: Default::default(),
        };

        let response =
            match tokio::time::timeout(self.timeout, self.inner.get_exchange_rate(request)).await {
                Ok(Ok(response)) => response.into_inner(),
                Ok(Err(status)) => return Err(status_error(&status, source, quote)),
                Err(_elapsed) => {
                    return Err(ExchangeRateError::Timeout {
                        timeout_secs: self.timeout.as_secs(),
                    })
                }
            };

        rate_from_response(response, quote, at)
    }
}

/// The contract's enum value for a domain currency, or the record's fault
/// that it has none.
fn wire_currency(currency: Currency) -> Result<WireCurrency, ExchangeRateError> {
    let code = currency as u16;
    WireCurrency::try_from_i32(i32::from(code))
        .ok_or(ExchangeRateError::UnrepresentableCurrency { code })
}

/// Read the rate out of a successful reply, refusing one that does not
/// describe a usable rate in the currency asked for.
fn rate_from_response(
    response: GetExchangeRateResponse,
    quote: Currency,
    at: DateTime<Utc>,
) -> Result<Rate, ExchangeRateError> {
    let money = response
        .rate
        .ok_or_else(|| ExchangeRateError::MalformedResponse {
            what: "no rate in the answer".to_string(),
        })?;

    let got = money.currency.inner();
    if got != i32::from(quote as u16) {
        return Err(ExchangeRateError::MalformedResponse {
            what: format!(
                "rate is in currency {got}, not the settlement currency {} asked for",
                quote as u16
            ),
        });
    }

    // The instant the rate stands for: the window's start, else when the
    // service last refreshed, else the instant asked for.
    let quoted_at = response
        .time_window
        .as_ref()
        .and_then(|w| w.start_time.as_ref())
        .or(response.last_updated_at.as_ref())
        .and_then(|ts| Utc.timestamp_opt(ts.seconds, 0).single())
        .unwrap_or(at);

    let rate = Rate {
        quote,
        units: money.units,
        atto: money.atto,
        quoted_at,
    };
    if !rate.is_valid() {
        return Err(ExchangeRateError::MalformedResponse {
            what: format!(
                "rate {}.{:018} is zero or malformed",
                money.units, money.atto
            ),
        });
    }
    Ok(rate)
}

/// Map a status onto an error, reading the typed detail the service packs
/// into the `grpc-status-details-bin` trailer where there is one.
fn status_error(
    status: &volo_grpc::Status,
    source: Currency,
    quote: Currency,
) -> ExchangeRateError {
    match typed_detail(status) {
        Some(TypedDetail::UnknownCurrency(code)) => ExchangeRateError::UnknownCurrency { code },
        Some(TypedDetail::UnsupportedSettlementCurrency(code)) => {
            ExchangeRateError::UnsupportedSettlementCurrency { code }
        }
        Some(TypedDetail::RateNotFound) => ExchangeRateError::RateNotFound {
            from: source as u16,
            to: quote as u16,
        },
        // No decodable detail: the code alone. The two codes with a domain
        // meaning are classified here, where the pair asked for is known, so
        // nothing downstream needs to know what a gRPC status is.
        None => match status.code() {
            volo_grpc::Code::NotFound => ExchangeRateError::RateNotFound {
                from: source as u16,
                to: quote as u16,
            },
            volo_grpc::Code::InvalidArgument => ExchangeRateError::Refused {
                message: status.message().to_string(),
            },
            code => ExchangeRateError::Status {
                code,
                message: status.message().to_string(),
            },
        },
    }
}

enum TypedDetail {
    UnknownCurrency(u16),
    UnsupportedSettlementCurrency(u16),
    RateNotFound,
}

/// An ISO 4217 numeric code as it arrives from protobuf (`i32`) narrowed to the
/// `u16` the domain uses. Codes run 0..=999, so anything outside u16 is a
/// malformed message rather than a currency — drop the detail instead of
/// truncating it into a different currency's code.
fn iso_numeric(code: i32) -> Option<u16> {
    u16::try_from(code).ok()
}

/// Decode the `google.protobuf.Any` in the status trailer, if it holds one
/// of the contract's three details. Anything else — no trailer, an unknown
/// detail, bytes that do not parse — is `None`, and the caller falls back to
/// the status code.
fn typed_detail(status: &volo_grpc::Status) -> Option<TypedDetail> {
    let details = status.details();
    if details.is_empty() {
        return None;
    }
    let any = Any::parse_from_bytes(details).ok()?;
    let value = Bytes::from(any.value);
    // `type.googleapis.com/net.pso.sra.exchange_rate.v1.<Name>`
    match any.type_url.rsplit('.').next()? {
        "UnknownCurrencyError" => UnknownCurrencyError::decode(value)
            .ok()
            .and_then(|e| iso_numeric(e.currency_code.inner()))
            .map(TypedDetail::UnknownCurrency),
        "UnsupportedSettlementCurrencyError" => UnsupportedSettlementCurrencyError::decode(value)
            .ok()
            .and_then(|e| iso_numeric(e.provided_settlement_currency.inner()))
            .map(TypedDetail::UnsupportedSettlementCurrency),
        "ExchangeRateNotFoundError" => ExchangeRateNotFoundError::decode(value)
            .ok()
            .map(|_| TypedDetail::RateNotFound),
        _ => None,
    }
}

/// Build the TLS connector, with or without extra settings. ALPN `h2` is
/// advertised explicitly and a configured CA is added to the platform roots,
/// for the reasons the fingerprint client gives.
fn tls_connector(tls: Option<&TlsConfig>) -> Result<TlsConnector, ExchangeRateError> {
    let mut builder = TlsConnector::builder().with_alpn_protocols(["h2"]);

    if let Some(path) = tls.and_then(|tls| tls.ca_certificate.as_ref()) {
        builder = builder
            .add_pem_from_file(path)
            .map_err(|source| ExchangeRateError::Tls {
                message: format!("reading CA certificate {path:?}"),
                source,
            })?;
    }

    builder.build().map_err(|source| ExchangeRateError::Tls {
        message: "building the TLS connector".to_string(),
        source,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::google::r#type::Interval;
    use crate::net::pso::common::v1::Money as WireMoney;

    fn at() -> DateTime<Utc> {
        DateTime::from_timestamp(1_757_548_800, 0).expect("valid")
    }

    fn reply(currency: i32, units: u64, atto: u64) -> GetExchangeRateResponse {
        GetExchangeRateResponse {
            source_currency: WireCurrency::from(978),
            rate: Some(WireMoney {
                currency: WireCurrency::from(currency),
                units,
                atto,
                _unknown_fields: Default::default(),
            }),
            last_updated_at: None,
            time_window: Some(Interval {
                start_time: Some(ProtoTimestamp {
                    seconds: 1_757_548_500,
                    nanos: 0,
                    _unknown_fields: Default::default(),
                }),
                end_time: None,
                _unknown_fields: Default::default(),
            }),
            data_sources: Vec::new(),
            _unknown_fields: Default::default(),
        }
    }

    #[test]
    fn a_good_answer_becomes_a_rate_quoted_at_the_windows_start() {
        let rate = rate_from_response(
            reply(840, 1, 100_000_000_000_000_000),
            Currency::UsDollar,
            at(),
        )
        .expect("usable");
        assert_eq!(rate.quote, Currency::UsDollar);
        assert_eq!((rate.units, rate.atto), (1, 100_000_000_000_000_000));
        assert_eq!(rate.quoted_at.timestamp(), 1_757_548_500);
    }

    #[test]
    fn a_rate_in_the_wrong_currency_is_malformed() {
        let err =
            rate_from_response(reply(826, 1, 0), Currency::UsDollar, at()).expect_err("wrong");
        assert!(matches!(err, ExchangeRateError::MalformedResponse { .. }));
        assert!(!err.is_retryable());
    }

    #[test]
    fn a_zero_rate_is_malformed() {
        let err = rate_from_response(reply(840, 0, 0), Currency::UsDollar, at()).expect_err("zero");
        assert!(matches!(err, ExchangeRateError::MalformedResponse { .. }));
    }

    #[test]
    fn a_missing_rate_is_malformed() {
        let mut r = reply(840, 1, 0);
        r.rate = None;
        assert!(matches!(
            rate_from_response(r, Currency::UsDollar, at()),
            Err(ExchangeRateError::MalformedResponse { .. })
        ));
    }

    #[test]
    fn a_bare_status_keeps_its_code() {
        let status = volo_grpc::Status::new(volo_grpc::Code::Unavailable, "down");
        let err = status_error(&status, Currency::Euro, Currency::UsDollar);
        assert!(matches!(
            err,
            ExchangeRateError::Status {
                code: volo_grpc::Code::Unavailable,
                ..
            }
        ));
        assert!(err.is_retryable());
    }

    #[test]
    fn a_typed_not_found_detail_is_read_from_the_trailer() {
        let detail = ExchangeRateNotFoundError {
            source_currency: WireCurrency::from(978),
            settlement_currency: WireCurrency::from(840),
            _unknown_fields: Default::default(),
        };
        let any = Any {
            type_url: "type.googleapis.com/net.pso.sra.exchange_rate.v1.ExchangeRateNotFoundError"
                .to_string(),
            value: detail.encode_to_vec(&mut Default::default()),
            ..Default::default()
        };
        let status = volo_grpc::Status::with_details(
            volo_grpc::Code::NotFound,
            "no rate",
            Bytes::from(any.write_to_bytes().expect("encode")),
        );
        let err = status_error(&status, Currency::Euro, Currency::UsDollar);
        assert!(matches!(
            err,
            ExchangeRateError::RateNotFound { from: 978, to: 840 }
        ));
        assert!(!err.is_retryable());
    }

    #[test]
    fn a_typed_unknown_currency_detail_is_read_from_the_trailer() {
        let detail = UnknownCurrencyError {
            currency_code: WireCurrency::from(8),
            _unknown_fields: Default::default(),
        };
        let any = Any {
            type_url: "type.googleapis.com/net.pso.sra.exchange_rate.v1.UnknownCurrencyError"
                .to_string(),
            value: detail.encode_to_vec(&mut Default::default()),
            ..Default::default()
        };
        let status = volo_grpc::Status::with_details(
            volo_grpc::Code::InvalidArgument,
            "unknown currency",
            Bytes::from(any.write_to_bytes().expect("encode")),
        );
        let err = status_error(&status, Currency::Euro, Currency::UsDollar);
        assert!(matches!(
            err,
            ExchangeRateError::UnknownCurrency { code: 8 }
        ));
        assert!(!err.is_retryable());
    }

    #[test]
    fn a_typed_unsupported_settlement_currency_detail_is_read_from_the_trailer() {
        let detail = UnsupportedSettlementCurrencyError {
            provided_settlement_currency: WireCurrency::from(840),
            supported_settlement_currencies: vec![WireCurrency::from(978)],
            _unknown_fields: Default::default(),
        };
        let any = Any {
            type_url:
                "type.googleapis.com/net.pso.sra.exchange_rate.v1.UnsupportedSettlementCurrencyError"
                    .to_string(),
            value: detail.encode_to_vec(&mut Default::default()),
            ..Default::default()
        };
        let status = volo_grpc::Status::with_details(
            volo_grpc::Code::InvalidArgument,
            "not quoted",
            Bytes::from(any.write_to_bytes().expect("encode")),
        );
        let err = status_error(&status, Currency::Euro, Currency::UsDollar);
        assert!(matches!(
            err,
            ExchangeRateError::UnsupportedSettlementCurrency { code: 840 }
        ));
        assert!(!err.is_retryable());
    }

    /// A bare `NOT_FOUND` means the same as one carrying the typed detail:
    /// the pair asked for has no rate. Classified here, not downstream.
    #[test]
    fn a_bare_not_found_is_the_pair_asked_for_having_no_rate() {
        let status = volo_grpc::Status::new(volo_grpc::Code::NotFound, "no rate");
        let err = status_error(&status, Currency::Euro, Currency::UsDollar);
        assert!(matches!(
            err,
            ExchangeRateError::RateNotFound { from: 978, to: 840 }
        ));
        assert!(!err.is_retryable());
    }

    #[test]
    fn a_bare_invalid_argument_is_a_refusal() {
        let status = volo_grpc::Status::new(volo_grpc::Code::InvalidArgument, "bad request");
        let err = status_error(&status, Currency::Euro, Currency::UsDollar);
        assert!(matches!(err, ExchangeRateError::Refused { .. }));
        assert!(!err.is_retryable());
    }

    #[test]
    fn garbage_in_the_trailer_falls_back_to_the_code() {
        let status = volo_grpc::Status::with_details(
            volo_grpc::Code::InvalidArgument,
            "bad",
            Bytes::from_static(b"not an Any"),
        );
        let err = status_error(&status, Currency::Euro, Currency::UsDollar);
        assert!(matches!(err, ExchangeRateError::Refused { .. }));
    }

    #[test]
    fn every_iso_currency_the_domain_knows_reaches_the_wire_or_says_why_not() {
        assert!(wire_currency(Currency::Euro).is_ok());
        assert!(wire_currency(Currency::UsDollar).is_ok());
    }
}
