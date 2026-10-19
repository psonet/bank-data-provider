//! Where the remote signer is and how to authenticate to it.

use std::fmt;
use std::net::IpAddr;
use std::time::Duration;

use serde::Deserialize;
use url::{Host, Url};
use uuid::Uuid;

/// Per-request deadline in seconds when unset.
pub const DEFAULT_TIMEOUT_SECS: u64 = 10;

/// The remote signer that holds the attester key.
///
/// Every field is checked when the configuration is read, so a deployment
/// that names the signer wrongly fails to start rather than on its first
/// signature. Whether the key behind [`key_id`](Self::key_id) is the
/// configured attester's is checked at boot, against the signer itself.
#[derive(Clone, Deserialize)]
#[serde(try_from = "RawSignerConfig")]
pub struct SignerConfig {
    url: Url,
    key_id: Uuid,
    api_key: String,
    timeout: Duration,
}

/// The configuration as written, before it is checked.
#[derive(Deserialize)]
struct RawSignerConfig {
    url: String,
    key_id: String,
    /// Defaulted so an unset `${?POPSIGNER_API_KEY}` is reported by name
    /// rather than as a missing field.
    #[serde(default)]
    api_key: String,
    #[serde(default)]
    allow_private_ips: bool,
    #[serde(default = "default_timeout_secs")]
    timeout_secs: u64,
}

fn default_timeout_secs() -> u64 {
    DEFAULT_TIMEOUT_SECS
}

/// Why a signer configuration was refused.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum SignerConfigError {
    #[error("attester_signer.url is not a URL: {0}")]
    Url(String),
    #[error(
        "attester_signer.url must be https:// — plain http:// is accepted only to a \
         non-global IP literal (loopback, RFC 1918, CGNAT, link-local) with \
         allow_private_ips = true; got {0}"
    )]
    Insecure(String),
    #[error("attester_signer.key_id is not a UUID: {0}")]
    KeyId(String),
    #[error(
        "attester_signer.api_key is empty; set it from the environment, \
         e.g. api_key = ${{?POPSIGNER_API_KEY}}"
    )]
    NoApiKey,
    #[error("attester_signer.timeout_secs must be at least 1")]
    NoTimeout,
}

impl TryFrom<RawSignerConfig> for SignerConfig {
    type Error = SignerConfigError;

    fn try_from(raw: RawSignerConfig) -> Result<Self, Self::Error> {
        Self::new(
            &raw.url,
            &raw.key_id,
            &raw.api_key,
            raw.allow_private_ips,
            raw.timeout_secs,
        )
    }
}

impl SignerConfig {
    /// A configuration checked the way the config-file path checks it.
    ///
    /// # Errors
    ///
    /// A URL that does not parse, or is plain `http://` to anything but a
    /// non-global IP literal with `allow_private_ips`; a key id that is not
    /// a UUID; an empty API key; a zero timeout.
    pub fn new(
        url: &str,
        key_id: &str,
        api_key: &str,
        allow_private_ips: bool,
        timeout_secs: u64,
    ) -> Result<Self, SignerConfigError> {
        let url = Url::parse(url.trim()).map_err(|e| SignerConfigError::Url(e.to_string()))?;
        let plain_http_allowed =
            url.scheme() == "http" && allow_private_ips && host_is_private_ip(&url);
        if url.scheme() != "https" && !plain_http_allowed {
            return Err(SignerConfigError::Insecure(url.to_string()));
        }
        let key_id =
            Uuid::parse_str(key_id.trim()).map_err(|e| SignerConfigError::KeyId(e.to_string()))?;
        if api_key.trim().is_empty() {
            return Err(SignerConfigError::NoApiKey);
        }
        if timeout_secs == 0 {
            return Err(SignerConfigError::NoTimeout);
        }
        Ok(Self {
            url,
            key_id,
            api_key: api_key.trim().to_owned(),
            timeout: Duration::from_secs(timeout_secs),
        })
    }

    /// The signer's base URL.
    pub fn url(&self) -> &Url {
        &self.url
    }

    /// The attester key's id in the signer.
    pub fn key_id(&self) -> Uuid {
        self.key_id
    }

    /// The bearer credential. Secret; never logged.
    pub(crate) fn api_key(&self) -> &str {
        &self.api_key
    }

    /// The deadline of one request to the signer.
    pub fn timeout(&self) -> Duration {
        self.timeout
    }
}

// Manual: the derived form would print the API key.
impl fmt::Debug for SignerConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SignerConfig")
            .field("url", &self.url.as_str())
            .field("key_id", &self.key_id)
            .field("api_key", &"<redacted>")
            .field("timeout", &self.timeout)
            .finish()
    }
}

/// Whether `url`'s host is an IP literal no public network routes to.
/// A domain name never is, `localhost` included: what it resolves to is not
/// decided here.
fn host_is_private_ip(url: &Url) -> bool {
    match url.host() {
        Some(Host::Ipv4(ip)) => is_private(IpAddr::V4(ip)),
        Some(Host::Ipv6(ip)) => is_private(IpAddr::V6(ip)),
        Some(Host::Domain(_)) | None => false,
    }
}

/// Loopback, RFC 1918, CGNAT (100.64.0.0/10) and link-local for IPv4;
/// loopback, unique-local (fc00::/7), link-local (fe80::/10) and the
/// IPv4-mapped form of any of the former for IPv6.
fn is_private(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            let [a, b, ..] = v4.octets();
            v4.is_loopback()
                || v4.is_private()
                || v4.is_link_local()
                || (a == 100 && (b & 0xC0) == 64)
        }
        IpAddr::V6(v6) => {
            let first = v6.segments()[0];
            v6.is_loopback()
                || (first & 0xFE00) == 0xFC00
                || (first & 0xFFC0) == 0xFE80
                || v6
                    .to_ipv4_mapped()
                    .is_some_and(|v4| is_private(IpAddr::V4(v4)))
        }
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)] // test code: a panic is the report

    use super::*;

    const KEY_ID: &str = "6f1c2a51-3f0e-4d3c-9a0b-6a2f9e8d7c41";

    fn with(url: &str, allow_private_ips: bool) -> Result<SignerConfig, SignerConfigError> {
        SignerConfig::new(url, KEY_ID, "secret", allow_private_ips, 10)
    }

    #[test]
    fn test_https_is_accepted_anywhere() {
        let cfg = with("https://signer.example/", false).unwrap();
        assert_eq!(cfg.url().as_str(), "https://signer.example/");
        assert_eq!(cfg.key_id().to_string(), KEY_ID);
        assert_eq!(cfg.timeout(), Duration::from_secs(10));
    }

    #[test]
    fn test_plain_http_only_to_a_private_ip_literal_when_allowed() {
        for url in [
            "http://127.0.0.1:8080",
            "http://[::1]:8080",
            "http://10.1.2.3",
            "http://172.16.0.1",
            "http://192.168.1.10",
            "http://100.64.0.1",
            "http://169.254.169.254",
            "http://[fd00::1]",
            "http://[fe80::1]",
            "http://[::ffff:10.0.0.1]",
        ] {
            assert!(with(url, true).is_ok(), "{url} is private");
            assert!(
                matches!(with(url, false), Err(SignerConfigError::Insecure(_))),
                "{url} needs the flag",
            );
        }
        for url in [
            "http://172.32.0.1",
            "http://100.128.0.1",
            "http://8.8.8.8",
            "http://[2001:db8::1]",
            "http://localhost:8080",
            "http://127.0.0.1.example.com",
            "ftp://10.0.0.1",
        ] {
            assert!(
                matches!(with(url, true), Err(SignerConfigError::Insecure(_))),
                "{url} is not a private IP literal",
            );
        }
    }

    #[test]
    fn test_malformed_fields_are_refused_by_name() {
        assert!(matches!(
            with("not a url", false),
            Err(SignerConfigError::Url(_))
        ));
        assert!(matches!(
            SignerConfig::new("https://s.example", "key-1", "secret", false, 10),
            Err(SignerConfigError::KeyId(_))
        ));
        assert_eq!(
            SignerConfig::new("https://s.example", KEY_ID, "  ", false, 10).unwrap_err(),
            SignerConfigError::NoApiKey
        );
        assert_eq!(
            SignerConfig::new("https://s.example", KEY_ID, "secret", false, 0).unwrap_err(),
            SignerConfigError::NoTimeout
        );
    }

    #[test]
    fn test_the_api_key_is_never_printed() {
        let cfg =
            SignerConfig::new("https://s.example", KEY_ID, "sk-very-secret", false, 10).unwrap();
        let shown = format!("{cfg:?}");
        assert!(!shown.contains("sk-very-secret"), "{shown}");
        assert!(shown.contains(KEY_ID));
    }

    #[test]
    fn test_reads_from_hocon_with_the_api_key_from_the_environment() {
        #[derive(Deserialize)]
        struct Root {
            attester_signer: SignerConfig,
        }
        let read = |text: &str| -> Result<SignerConfig, String> {
            hocon::HoconLoader::new()
                .load_str(&format!("attester_signer {{ {text} }}"))
                .map_err(|e| e.to_string())?
                .resolve::<Root>()
                .map(|root| root.attester_signer)
                .map_err(|e| e.to_string())
        };
        let cfg = read(&format!(
            r#"url = "https://s.example", key_id = "{KEY_ID}", api_key = "k", timeout_secs = 3"#
        ))
        .unwrap();
        assert_eq!(cfg.api_key(), "k");
        assert_eq!(cfg.timeout(), Duration::from_secs(3));

        // An unset `${?VAR}` drops the field; the error names the key, not
        // serde's "missing field".
        let err = read(&format!(
            r#"url = "https://s.example", key_id = "{KEY_ID}", api_key = ${{?BDP_TEST_UNSET_SIGNER_KEY}}"#
        ))
        .unwrap_err();
        assert!(err.contains("POPSIGNER_API_KEY"), "{err}");
    }
}
