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
//!
//!     # optional — only for a private CA, or a certificate that names
//!     # something other than the endpoint's host
//!     tls {
//!         ca_certificate = "/etc/ssl/rates-ca.pem"
//!         server_name = "rates.internal"
//!     }
//! }
//! ```

use serde::{Deserialize, Deserializer};

/// Per-call deadline in seconds when unset.
///
/// Shorter than the fingerprint service's: a rate lookup is a read of a value
/// the service already holds, not a committee round, and one sync makes many
/// of them.
const DEFAULT_TIMEOUT_SECS: u64 = 5;

/// How many rate calls one page runs at once when unset.
const DEFAULT_MAX_CONCURRENT_CALLS: usize = 8;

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
    #[serde(deserialize_with = "de_endpoint")]
    pub endpoint: String,

    /// Whether to connect over TLS.
    ///
    /// Defaults to `false` — plaintext HTTP/2, for a service reachable only
    /// over a trusted network path. Set it for a service that terminates TLS;
    /// nothing further is needed when its certificate is one the platform's
    /// root store already trusts, as an ingress certificate normally is.
    #[serde(default)]
    pub tls_enabled: bool,

    /// Per-call deadline in seconds.
    #[serde(default = "default_timeout_secs")]
    pub timeout_secs: u64,

    /// How many rate calls one page of records runs concurrently.
    ///
    /// Every record in a currency other than the settlement currency costs
    /// one call, quoted at that record's own instant, so a page of a hundred
    /// foreign-currency records is a hundred calls. This bounds how many are
    /// in flight at once; order on the page is preserved regardless.
    #[serde(default = "default_max_concurrent_calls")]
    pub max_concurrent_calls: usize,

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

/// The host of a `host:port` endpoint, or what is wrong with the endpoint.
///
/// The same rule the fingerprint section applies, restated here rather than
/// shared because the two sections should be free to diverge in what they
/// accept without one crate reaching into the other's validation.
fn endpoint_host(endpoint: &str) -> Result<&str, String> {
    if endpoint.contains("://") {
        return Err(format!(
            "endpoint is an address, not a URL: expected host:port, got {endpoint:?} \
             (transport security is decided by tls_enabled)"
        ));
    }

    let Some((host, port)) = endpoint.rsplit_once(':') else {
        return Err(format!(
            "endpoint must be host:port, got {endpoint:?} with no port"
        ));
    };

    let host = host
        .strip_prefix('[')
        .and_then(|host| host.strip_suffix(']'))
        .unwrap_or(host);
    if host.is_empty() {
        return Err(format!(
            "endpoint must be host:port, got {endpoint:?} with no host"
        ));
    }

    match port.parse::<u16>() {
        Ok(0) | Err(_) => Err(format!(
            "endpoint must be host:port, got {endpoint:?} whose port is not a port"
        )),
        Ok(_) => Ok(host),
    }
}

fn de_endpoint<'de, D: Deserializer<'de>>(deserializer: D) -> Result<String, D::Error> {
    use serde::de::Error as _;

    let endpoint = String::deserialize(deserializer)?;
    endpoint_host(&endpoint).map_err(D::Error::custom)?;
    Ok(endpoint)
}

fn default_timeout_secs() -> u64 {
    DEFAULT_TIMEOUT_SECS
}

fn default_max_concurrent_calls() -> usize {
    DEFAULT_MAX_CONCURRENT_CALLS
}

impl ExchangeRateConfig {
    /// A configuration for one `host:port` endpoint with every optional field
    /// at its default — plaintext. The test constructor; it does not validate
    /// the endpoint the way the config-file path does.
    pub fn new(endpoint: impl Into<String>) -> Self {
        Self {
            endpoint: endpoint.into(),
            tls_enabled: false,
            timeout_secs: DEFAULT_TIMEOUT_SECS,
            max_concurrent_calls: DEFAULT_MAX_CONCURRENT_CALLS,
            tls: None,
        }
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
        assert!(!cfg.uses_tls());
        assert_eq!(cfg.tls_server_name(), None);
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
        assert_eq!(ExchangeRateConfig::new("[::1]:1234").host(), "::1");
    }
}
