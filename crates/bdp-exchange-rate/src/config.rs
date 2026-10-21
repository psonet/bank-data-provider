//! Exchange-rate service client configuration.
//!
//! Deserialized from the application config file under an `exchange_rate`
//! section, in the same shape as the `fingerprint` section: an endpoint that
//! is an address and not a URL, a flag that decides transport security, and
//! an optional `tls` block for what the flag alone cannot say.
//!
//! ```hocon
//! exchange_rate {
//!     endpoint = "rates.example:8443"   # required — host:port
//!     tls_enabled = true                # optional, defaults to false (plaintext)
//!
//!     # optional — these have sensible values and are rarely set
//!     timeout_secs = 5
//!     max_concurrent_calls = 8
//!     batch = true
//!
//!     # optional — only for a private CA (trusted exclusively, and disclosed
//!     # in the runtime manifest as `exchange_rate_pins`), or a certificate
//!     # that names something other than the endpoint's host
//!     tls {
//!         ca_certificate = "/etc/ssl/rates-ca.pem"
//!         server_name = "rates.internal"
//!     }
//!
//!     # optional — the central-bank reference check every quoted rate is
//!     # held against (RFC-0018); on by default, in `warn` mode. `refuse`
//!     # settles and claims only records whose rate was checked and passed,
//!     # and needs `enabled = true`.
//!     reference {
//!         enabled = true
//!         sources = ["ECB", "FED", "BOE", "BOJ", "NB", "NBP", "CBR", "CFETS"]
//!         max_deviation_bps = 500
//!         mode = "warn"
//!         window_days = 45
//!         lookback_days = 10
//!         max_route_len = 3
//!         refresh_interval_secs = 3600
//!     }
//! }
//! ```
//!
//! [`ReferenceConfig`] is deserialized here, beside the section it nests
//! in, and read by `bdp-reference-rate`, which owns everything the values
//! mean.

use bdp_misc::endpoint::endpoint_host;
use serde::Deserialize;
use std::num::{NonZeroU64, NonZeroUsize};

/// Per-call deadline in seconds when unset.
///
/// Shorter than the fingerprint service's: a rate lookup is a read of a value
/// the service already holds, not a committee round, and one sync makes many
/// of them.
const DEFAULT_TIMEOUT_SECS: NonZeroU64 = NonZeroU64::new(5).expect("non-zero");

/// How many rate calls one page runs at once when unset.
const DEFAULT_MAX_CONCURRENT_CALLS: NonZeroUsize = NonZeroUsize::new(8).expect("non-zero");

/// Whether to use `BatchGetExchangeRates` when unset.
const DEFAULT_BATCH: bool = true;

/// Connection settings for the exchange-rate service.
///
/// There is no on/off switch: conversion is part of the sync pipeline
/// whenever a request names a settlement currency. A service that cannot be
/// reached is handled by the pipeline — the request fails so that retrying
/// it recovers the amounts — not by configuration.
///
/// # No default endpoint, and no `Default` impl
///
/// [`endpoint`](Self::endpoint) is **required**: a deployment that omits it
/// fails to start, naming the missing key. The absence of a `Default` impl is
/// what enforces that — with one, a missing `exchange_rate` section would
/// resolve to a placeholder that dials nothing and converts nothing, and the
/// failure would be a quiet gap in every settlement rather than a startup
/// error.
///
/// Construct one in tests with [`ExchangeRateConfig::new`].
#[derive(Debug, Clone, Deserialize)]
pub struct ExchangeRateConfig {
    /// Service address, as `host:port`. **Required.**
    ///
    /// Handed to the client as the service name to resolve, and read, written
    /// and pasted whole by an operator. Transport security is not part of it
    /// — [`tls_enabled`](Self::tls_enabled) decides that — so a URL written
    /// here is refused at startup rather than trimmed to its authority: an
    /// `https://` in an endpoint that stays plaintext reads as a secured
    /// connection, which is the misreading this section exists to prevent.
    #[serde(deserialize_with = "bdp_misc::endpoint::deserialize")]
    pub endpoint: String,

    /// Whether to connect over TLS.
    ///
    /// Defaults to `false` — plaintext HTTP/2, for a service reachable only
    /// over a trusted network path. Set it for a service that terminates TLS;
    /// nothing further is needed when its certificate is one the platform's
    /// root store already trusts, as an ingress certificate normally is.
    #[serde(default)]
    pub tls_enabled: bool,

    /// Per-call deadline in seconds, for a single lookup. Strictly
    /// positive: a zero would time every call out at once, so it is refused
    /// when the file is read.
    ///
    /// A batch call's deadline is scaled from it by the number of queries it
    /// carries; see [`GrpcExchangeRateSource`](crate::GrpcExchangeRateSource).
    #[serde(default = "default_timeout_secs")]
    pub timeout_secs: NonZeroU64,

    /// How many calls to the service one page of records has in flight at
    /// once. Strictly positive: a zero would run no call at all.
    ///
    /// A page's distinct `(currency, instant)` pairs are asked for in batches
    /// of up to 256; a page needing more than one batch issues them under
    /// this bound. Against a service without the batch method, or with
    /// [`batch`](Self::batch) off, the bound applies to the single lookups
    /// instead — one currency at a time, so each answer's validity window can
    /// serve the instants after it. Order on the page is preserved regardless.
    #[serde(default = "default_max_concurrent_calls")]
    pub max_concurrent_calls: NonZeroUsize,

    /// Whether to ask for a page's rates in one `BatchGetExchangeRates` call.
    ///
    /// Defaults to `true`. A service that answers the batch method with
    /// `UNIMPLEMENTED` is remembered as lacking it for the rest of the
    /// process and asked one rate at a time; setting this to `false` forces
    /// that from the start, for a service known not to offer the method.
    #[serde(default = "default_batch")]
    pub batch: bool,

    /// Extra TLS settings, for the cases the flag alone cannot express.
    ///
    /// Not what turns TLS on — [`tls_enabled`](Self::tls_enabled) does that.
    /// Needed only by a service whose certificate the platform's root store
    /// does not chain to, or does not name the way it is dialled. Configuring
    /// it without `tls_enabled` is refused at startup rather than quietly
    /// ignored.
    #[serde(default)]
    pub tls: Option<TlsConfig>,

    /// The central-bank reference check every quoted rate is held against
    /// (RFC-0018). Present with its defaults when the section is omitted:
    /// enabled, `warn` mode, five percent.
    #[serde(default)]
    pub reference: ReferenceConfig,
}

/// What the stage does with a rate the reference check did not pass: one
/// that strays from its reference by more than `max_deviation_bps`, or one
/// the check could not compute a reference for.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ReferenceMode {
    /// The rate is applied. A breach is counted and logged; an unchecked
    /// rate is applied with its skip reason on the record.
    Warn,
    /// Only a checked rate within tolerance settles a record. A breach
    /// delivers the record without a settlement amount, with skip reason
    /// `RATE_OUT_OF_TOLERANCE`; a rate the check could not judge (no
    /// route, a bank not fetched, an instant outside the window) delivers
    /// it with `RATE_UNCHECKED` and the reference skip reason saying why;
    /// while a bank that could judge it is still due its first answer,
    /// the request fails retryably instead.
    /// Either way the record still carries the rate and the route it was
    /// judged by, and — a record belonging in a settlement batch only when
    /// it can be settled — is not claimed into the deduplication batch.
    /// A record already in the settlement currency needs no check and is
    /// settled as under `warn`.
    ///
    /// Requires [`enabled`](ReferenceConfig::enabled): with the check off
    /// nothing could ever be checked, so nothing in a foreign currency
    /// could ever be settled or claimed; the combination is refused at
    /// startup ([`ReferenceConfig::validate`]).
    Refuse,
}

impl ReferenceMode {
    /// The mode's name, as the config spells it and the metrics label it.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Warn => "warn",
            Self::Refuse => "refuse",
        }
    }
}

/// The `exchange_rate.reference` section (RFC-0018 "Configuration").
///
/// `max_deviation_bps` and `mode` decide what the enclave refuses and are
/// disclosed to verifiers; the window, lookback, route bound and refresh
/// interval shape which rows the enclave holds and are operator
/// configuration only — no value of them can make a wrong reference pass,
/// because a verifier judges the reference from the rows and the route the
/// evidence discloses.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct ReferenceConfig {
    /// Whether rates are checked at all. Off, every record carries
    /// `REFERENCE_SKIP_REASON_DISABLED` and no bank is contacted.
    #[serde(default = "default_reference_enabled")]
    pub enabled: bool,

    /// The `pso-cbr-providers` source keys to fetch (`ECB`, `FED`, `BOE`,
    /// `BOJ`, `NB`, `NBP`, `CBR`, `CFETS`; `FRED` needs an API key and is
    /// not in the default). Empty means every compiled-in source that
    /// needs no credentials.
    #[serde(default)]
    pub sources: Vec<String>,

    /// Tolerance in basis points: a rate whose deviation from the reference
    /// exceeds this is a breach. `500` is five percent.
    #[serde(default = "default_max_deviation_bps")]
    pub max_deviation_bps: u32,

    /// What a breach does: `warn` (default) or `refuse`.
    #[serde(default = "default_reference_mode")]
    pub mode: ReferenceMode,

    /// How many days back from today a record's quote day may lie and still
    /// be checked; older records are delivered with
    /// `REFERENCE_SKIP_REASON_OUTSIDE_WINDOW`. The default of 45 covers the
    /// network's 21-day look-back, the 23-day settlement period and a day
    /// of timezone slack.
    #[serde(default = "default_window_days")]
    pub window_days: u32,

    /// How many days a bank's latest publication is carried forward over
    /// days it published nothing (weekends, holidays).
    #[serde(default = "default_lookback_days")]
    pub lookback_days: u32,

    /// The most published rows a route from a record's currency to the
    /// settlement currency may chain; a pair needing more has no reference.
    #[serde(default = "default_max_route_len")]
    pub max_route_len: u32,

    /// How often the cache asks each bank for the days since the last one
    /// it holds.
    #[serde(default = "default_refresh_interval_secs")]
    pub refresh_interval_secs: u64,
}

impl Default for ReferenceConfig {
    fn default() -> Self {
        Self {
            enabled: default_reference_enabled(),
            sources: Vec::new(),
            max_deviation_bps: default_max_deviation_bps(),
            mode: default_reference_mode(),
            window_days: default_window_days(),
            lookback_days: default_lookback_days(),
            max_route_len: default_max_route_len(),
            refresh_interval_secs: default_refresh_interval_secs(),
        }
    }
}

impl ReferenceConfig {
    /// A disabled section: no bank is contacted and every record says
    /// `DISABLED`.
    pub fn disabled() -> Self {
        Self {
            enabled: false,
            ..Self::default()
        }
    }

    /// The one rule the keys impose on each other: `mode = "refuse"` needs
    /// `enabled = true`. Under `refuse` only a checked rate settles a
    /// record and only a settled record is claimed; with the check off no
    /// rate is ever checked, so no record in a foreign currency could ever
    /// be settled or claimed, which is never what an operator meant.
    /// Refused at startup, naming both keys.
    ///
    /// # Errors
    ///
    /// The operator-facing message, for the startup boundary to print.
    pub fn validate(&self) -> Result<(), String> {
        if self.mode == ReferenceMode::Refuse && !self.enabled {
            return Err(
                "exchange_rate.reference.mode = \"refuse\" needs exchange_rate.reference.enabled = true: \
                 under refuse only a checked rate settles a record and only a settled record is \
                 claimed, so a disabled check would leave nothing in a foreign currency claimable"
                    .to_string(),
            );
        }
        Ok(())
    }
}

fn default_reference_enabled() -> bool {
    true
}

fn default_max_deviation_bps() -> u32 {
    500
}

fn default_reference_mode() -> ReferenceMode {
    ReferenceMode::Warn
}

fn default_window_days() -> u32 {
    45
}

fn default_lookback_days() -> u32 {
    10
}

fn default_max_route_len() -> u32 {
    3
}

fn default_refresh_interval_secs() -> u64 {
    3600
}

/// Extra TLS settings for the connection to the exchange-rate service.
#[derive(Debug, Clone, Default, Deserialize)]
pub struct TlsConfig {
    /// PEM file holding the certificate authority that issued the service's
    /// certificate. Trusted **exclusively**: when set, the platform's root
    /// certificates are not consulted for this connection. The SHA-256 of
    /// every certificate in the file is disclosed in the runtime manifest
    /// (`exchange_rate_pins`, RFC-0018), so a verifier reads exactly which
    /// CAs the rate service is reached through; unset, the manifest
    /// discloses an empty list, meaning the platform root store.
    pub ca_certificate: Option<String>,

    /// The name to verify the service's certificate against, and to send as
    /// SNI. Defaults to the endpoint's host.
    pub server_name: Option<String>,
}

fn default_timeout_secs() -> NonZeroU64 {
    DEFAULT_TIMEOUT_SECS
}

fn default_max_concurrent_calls() -> NonZeroUsize {
    DEFAULT_MAX_CONCURRENT_CALLS
}

fn default_batch() -> bool {
    DEFAULT_BATCH
}

impl ExchangeRateConfig {
    /// A configuration for one `host:port` endpoint with every optional field
    /// at its default — plaintext. The endpoint is checked the way the
    /// config-file path checks it, so there is no way to hold a config this
    /// type would have refused to read.
    ///
    /// # Errors
    ///
    /// An endpoint that is not `host:port`, with the message the config-file
    /// path would give.
    pub fn new(endpoint: impl Into<String>) -> Result<Self, String> {
        let endpoint = endpoint.into();
        endpoint_host(&endpoint)?;
        Ok(Self {
            endpoint,
            tls_enabled: false,
            timeout_secs: DEFAULT_TIMEOUT_SECS,
            max_concurrent_calls: DEFAULT_MAX_CONCURRENT_CALLS,
            batch: DEFAULT_BATCH,
            tls: None,
            reference: ReferenceConfig::default(),
        })
    }

    /// The host the endpoint names, unbracketed.
    pub fn host(&self) -> &str {
        endpoint_host(&self.endpoint).unwrap_or(&self.endpoint)
    }

    /// Whether the connection is over TLS.
    pub fn uses_tls(&self) -> bool {
        self.tls_enabled
    }

    /// The name the service's certificate is verified against, when the
    /// connection is over TLS: the configured override, or the host dialled.
    pub fn tls_server_name(&self) -> Option<&str> {
        if !self.uses_tls() {
            return None;
        }
        Some(
            self.tls
                .as_ref()
                .and_then(|tls| tls.server_name.as_deref())
                .unwrap_or_else(|| self.host()),
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_endpoint_is_required_but_the_knobs_are_not() {
        let cfg: ExchangeRateConfig =
            serde_json::from_str(r#"{"endpoint":"rates.internal:9090"}"#).expect("minimal");
        assert_eq!(cfg.endpoint, "rates.internal:9090");
        assert_eq!(cfg.timeout_secs, DEFAULT_TIMEOUT_SECS);
        assert_eq!(cfg.max_concurrent_calls, DEFAULT_MAX_CONCURRENT_CALLS);
        assert!(cfg.batch, "batch lookups are on unless turned off");
        assert!(!cfg.uses_tls());
        assert_eq!(cfg.tls_server_name(), None);
    }

    #[test]
    fn a_zero_deadline_or_concurrency_is_refused() {
        for knob in ["timeout_secs", "max_concurrent_calls"] {
            let json = format!(r#"{{"endpoint":"rates.internal:9090","{knob}":0}}"#);
            let err =
                serde_json::from_str::<ExchangeRateConfig>(&json).expect_err("zero is refused");
            assert!(err.to_string().contains("nonzero"), "{knob}: {err}");
        }
    }

    #[test]
    fn the_reference_section_has_the_rfc_defaults_and_reads_every_key() {
        let cfg: ExchangeRateConfig =
            serde_json::from_str(r#"{"endpoint":"rates.internal:9090"}"#).expect("minimal");
        assert_eq!(cfg.reference, ReferenceConfig::default());
        assert!(cfg.reference.enabled);
        assert!(cfg.reference.sources.is_empty(), "empty = the default set");
        assert_eq!(cfg.reference.max_deviation_bps, 500);
        assert_eq!(cfg.reference.mode, ReferenceMode::Warn);
        assert_eq!(cfg.reference.window_days, 45);
        assert_eq!(cfg.reference.lookback_days, 10);
        assert_eq!(cfg.reference.max_route_len, 3);
        assert_eq!(cfg.reference.refresh_interval_secs, 3600);

        let cfg: ExchangeRateConfig = serde_json::from_str(
            r#"{"endpoint":"rates.internal:9090","reference":{"enabled":true,"sources":["ECB","FED"],
                "max_deviation_bps":200,"mode":"refuse","window_days":60,"lookback_days":14,
                "max_route_len":2,"refresh_interval_secs":600}}"#,
        )
        .expect("full section");
        assert_eq!(cfg.reference.sources, ["ECB", "FED"]);
        assert_eq!(cfg.reference.max_deviation_bps, 200);
        assert_eq!(cfg.reference.mode, ReferenceMode::Refuse);
        assert_eq!(cfg.reference.mode.as_str(), "refuse");
        assert_eq!(cfg.reference.window_days, 60);
        assert_eq!(cfg.reference.lookback_days, 14);
        assert_eq!(cfg.reference.max_route_len, 2);
        assert_eq!(cfg.reference.refresh_interval_secs, 600);
        assert!(!ReferenceConfig::disabled().enabled);

        let err = serde_json::from_str::<ExchangeRateConfig>(
            r#"{"endpoint":"rates.internal:9090","reference":{"mode":"loud"}}"#,
        )
        .expect_err("unknown mode");
        assert!(err.to_string().contains("loud"), "{err}");
    }

    /// Under `refuse` only a checked rate settles a record and only a
    /// settled record is claimed, so a disabled check would leave nothing
    /// in a foreign currency claimable: the combination is a startup
    /// error naming both keys, not a deployment that quietly claims
    /// nothing.
    #[test]
    fn refuse_mode_needs_the_check_enabled() {
        let refuse_disabled = ReferenceConfig {
            enabled: false,
            mode: ReferenceMode::Refuse,
            ..ReferenceConfig::default()
        };
        let err = refuse_disabled.validate().expect_err("refused at startup");
        assert!(err.contains("mode = \"refuse\""), "{err}");
        assert!(err.contains("enabled = true"), "{err}");

        for valid in [
            ReferenceConfig::default(),
            ReferenceConfig::disabled(),
            ReferenceConfig {
                mode: ReferenceMode::Refuse,
                ..ReferenceConfig::default()
            },
        ] {
            assert_eq!(valid.validate(), Ok(()), "{valid:?}");
        }
    }

    #[test]
    fn batch_can_be_turned_off() {
        let cfg: ExchangeRateConfig =
            serde_json::from_str(r#"{"endpoint":"rates.internal:9090","batch":false}"#)
                .expect("with the flag");
        assert!(!cfg.batch);
    }

    #[test]
    fn a_missing_endpoint_is_a_startup_error_naming_the_key() {
        let err = serde_json::from_str::<ExchangeRateConfig>(r#"{"tls_enabled":true}"#)
            .expect_err("endpoint is required");
        assert!(err.to_string().contains("endpoint"), "{err}");
    }

    #[test]
    fn an_endpoint_that_names_no_destination_is_a_startup_error() {
        for bad in [
            r#""rates.internal""#,
            r#""rates.internal:https""#,
            r#""rates.internal:0""#,
            r#"":9090""#,
            r#""https://rates.internal:8443""#,
        ] {
            let err =
                serde_json::from_str::<ExchangeRateConfig>(&format!(r#"{{"endpoint":{bad}}}"#))
                    .expect_err("malformed endpoint");
            assert!(err.to_string().contains("endpoint"), "{err}");
        }
    }

    /// The constructor applies the config-file rule: there is no back door
    /// to a config holding an endpoint the file would have been refused for.
    #[test]
    fn the_constructor_refuses_what_the_config_file_refuses() {
        let err = ExchangeRateConfig::new("https://rates.example:8443").expect_err("a URL");
        assert!(err.contains("not a URL"), "{err}");
        assert!(ExchangeRateConfig::new("rates.example").is_err());
        assert!(ExchangeRateConfig::new("rates.example:8443").is_ok());
    }

    #[test]
    fn tls_is_off_unless_the_flag_says_otherwise() {
        let secured: ExchangeRateConfig =
            serde_json::from_str(r#"{"endpoint":"rates.example:8443","tls_enabled":true}"#)
                .expect("with the flag");
        assert!(secured.uses_tls());
        assert_eq!(secured.tls_server_name(), Some("rates.example"));

        let renamed: ExchangeRateConfig = serde_json::from_str(
            r#"{"endpoint":"10.0.0.7:8443","tls_enabled":true,"tls":{"server_name":"rates.internal"}}"#,
        )
        .expect("with an override");
        assert_eq!(renamed.tls_server_name(), Some("rates.internal"));
    }

    #[test]
    fn an_ipv6_endpoint_is_dialled_bracketed_and_verified_unbracketed() {
        assert_eq!(
            ExchangeRateConfig::new("[::1]:1234")
                .expect("valid endpoint")
                .host(),
            "::1"
        );
    }
}
