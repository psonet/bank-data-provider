//! The one rule for an upstream service endpoint: `host:port`, and nothing
//! else.
//!
//! Every gRPC service a provider dials — the fingerprint service, the
//! exchange-rate service — is named in its config section the same way: an
//! address, not a URL, with transport security decided by a separate flag. A
//! URL written where an address belongs would start cleanly and dial nothing
//! that answers, so the rule is enforced when the config is read, and the
//! sections share it here rather than each keeping a copy that has to be kept
//! identical by hand.

use serde::{Deserialize, Deserializer};

/// The host of a `host:port` endpoint, unbracketed, or what is wrong with the
/// endpoint.
///
/// The host comes back without IPv6 brackets, which is what a TLS server name
/// wants; the endpoint itself is dialled as written.
///
/// # Errors
///
/// A URL (anything containing `://`), no port, an empty host, or a port that
/// is not in `1..=65535`. The message names the offending value and is meant
/// to reach the operator as written.
pub fn endpoint_host(endpoint: &str) -> Result<&str, String> {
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

    let host = unbracket(host);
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

/// An IPv6 literal without the brackets that make it dialable.
fn unbracket(host: &str) -> &str {
    host.strip_prefix('[')
        .and_then(|host| host.strip_suffix(']'))
        .unwrap_or(host)
}

/// Deserialize an endpoint field, refusing anything [`endpoint_host`] refuses.
///
/// For `#[serde(deserialize_with = "bdp_misc::endpoint::deserialize")]` on
/// the `endpoint` field of a config section. Checked at read time rather than
/// at the first call because an endpoint that names no destination is a
/// deployment that never reaches the service at all: better to fail at
/// startup, naming the key, than to serve nothing until someone reads a log.
///
/// # Errors
///
/// As [`endpoint_host`], as a serde error on the field.
pub fn deserialize<'de, D: Deserializer<'de>>(deserializer: D) -> Result<String, D::Error> {
    use serde::de::Error as _;

    let endpoint = String::deserialize(deserializer)?;
    endpoint_host(&endpoint).map_err(D::Error::custom)?;
    Ok(endpoint)
}

#[cfg(test)]
mod tests {
    use super::endpoint_host;

    #[test]
    fn the_host_is_the_endpoint_without_its_port() {
        assert_eq!(endpoint_host("fs.internal:1234"), Ok("fs.internal"));
        assert_eq!(endpoint_host("127.0.0.1:9090"), Ok("127.0.0.1"));
    }

    #[test]
    fn an_ipv6_endpoint_is_verified_unbracketed() {
        assert_eq!(endpoint_host("[::1]:1234"), Ok("::1"));
    }

    #[test]
    fn an_endpoint_that_names_no_destination_is_refused() {
        for bad in [
            "https://rates.example:8443",
            "rates.example",
            ":8443",
            "rates.example:0",
            "rates.example:port",
            "rates.example:65536",
        ] {
            let err = endpoint_host(bad).expect_err(bad);
            assert!(err.contains(bad), "{err}");
        }
    }
}
