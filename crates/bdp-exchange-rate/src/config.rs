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
//!     # optional — only for a private CA, or a certificate that names
//!     # something other than the endpoint's host
//!     tls {
//!         ca_certificate = "/etc/ssl/rates-ca.pem"
//!         server_name = "rates.internal"
//!     }
//! }
//! ```

use bdp_misc::endpoint::endpoint_host;
use serde::Deserialize;

/// Per-call deadline in seconds when unset.
///
/// Shorter than the fingerprint service's: a rate lookup is a read of a value
/// the service already holds, not a committee round, and one sync makes many
/// of them.
const DEFAULT_TIMEOUT_SECS: u64 = 5;

/// How many rate calls one page runs at once when unset.
const DEFAULT_MAX_CONCURRENT_CALLS: usize = 8;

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

    /// Per-call deadline in seconds, for a single lookup.
    ///
    /// A batch call's deadline is scaled from it by the number of queries it
    /// carries; see [`GrpcExchangeRateSource`](crate::GrpcExchangeRateSource).
    #[serde(default = "default_timeout_secs")]
    pub timeout_secs: u64,

    /// How many calls to the service one page of records has in flight at
    /// once.
    ///
    /// A page's distinct `(currency, instant)` pairs are asked for in batches
    /// of up to 256; a page needing more than one batch issues them under
    /// this bound. Against a service without the batch method, or with
    /// [`batch`](Self::batch) off, the bound applies to the single lookups
    /// instead — one currency at a time, so each answer's validity window can
    /// serve the instants after it. Order on the page is preserved regardless.
    #[serde(default = "default_max_concurrent_calls")]
    pub max_concurrent_calls: usize,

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
}

/// Extra TLS settings for the connection to the exchange-rate service.
#[derive(Debug, Clone, Default, Deserialize)]
pub struct TlsConfig {
    /// PEM file holding the certificate authority that issued the service's
    /// certificate. Added to the platform's root certificates, not replacing
    /// them.
    pub ca_certificate: Option<String>,

    /// The name to verify the service's certificate against, and to send as
    /// SNI. Defaults to the endpoint's host.
    pub server_name: Option<String>,
}

fn default_timeout_secs() -> u64 {
    DEFAULT_TIMEOUT_SECS
}

fn default_max_concurrent_calls() -> usize {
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
