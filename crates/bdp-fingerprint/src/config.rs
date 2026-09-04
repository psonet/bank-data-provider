//! Fingerprint-service client configuration.
//!
//! Deserialized from the application config file (HOCON, YAML, JSON) via serde,
//! under a `fingerprint` section.
//!
//! ```hocon
//! fingerprint {
//!     endpoint = "fingerprint.example:8443"   # required — host:port
//!     tls_enabled = true                      # optional, defaults to false (plaintext)
//!     attester = "0x1234…"                    # required — this SRA's L2 address
//!
//!     # optional — these have canonical values and are rarely set
//!     timeout_secs = 10
//!     max_settlement_age_days = 21
//!     future_skew_secs = 300
//!
//!     # optional — only for a private CA, or a certificate that names
//!     # something other than the endpoint's host
//!     tls {
//!         ca_certificate = "/etc/ssl/fingerprint-ca.pem"
//!         server_name = "fingerprint.internal"
//!     }
//! }
//! ```

use serde::{Deserialize, Deserializer};

use crate::eligibility::{Window, DEFAULT_FUTURE_SKEW_SECS, MAX_SETTLEMENT_AGE_DAYS};

/// Per-call deadline in seconds when unset.
const DEFAULT_TIMEOUT_SECS: u64 = 10;

/// Connection and eligibility settings for the fingerprint service.
///
/// There is no on/off switch: fingerprinting is part of the sync pipeline, not an
/// opt-in feature. An unreachable service is handled by the pipeline, not by
/// configuration — the sync request fails so that retrying it recovers the
/// fingerprints, rather than delivering records the consumer cannot claim.
///
/// # No default endpoint, and no `Default` impl
///
/// [`endpoint`](Self::endpoint) and [`attester`](Self::attester) are
/// **required**: a deployment that omits them fails to start, naming the
/// missing key. That is deliberate, and the absence of a `Default` impl is what
/// enforces it — with one, this type could be `#[serde(default)]` at its use
/// site and a missing `fingerprint` section would silently resolve to some
/// placeholder address, fingerprinting nothing and reporting no error. The
/// failure this prevents is the expensive kind: not a crash but a quiet gap in
/// coverage.
///
/// The remaining fields do have defaults, because unlike an address they have
/// canonical values — see [`MAX_SETTLEMENT_AGE_DAYS`] in particular, where the
/// correct setting is a property of the protocol rather than of a deployment.
///
/// Construct one in tests with [`FingerprintConfig::new`].
#[derive(Debug, Clone, Deserialize)]
pub struct FingerprintConfig {
    /// Service address, as `host:port`. **Required.**
    ///
    /// One key rather than a host and a port, because downstream it is one
    /// value: it is handed to the client as the service name to resolve, and
    /// an operator reads it, writes it and pastes it whole.
    ///
    /// Transport security is not part of it — [`tls_enabled`](Self::tls_enabled)
    /// decides that. A URL written here is therefore rejected at startup
    /// rather than trimmed to its authority: `https://` in an endpoint that
    /// stays plaintext because the flag is unset reads as a secured
    /// connection, which is the one misreading this section is built to
    /// prevent.
    ///
    /// A missing or unparseable port is rejected for a plainer reason: the
    /// value is dialled as-is, and a bare host names nothing to connect to.
    #[serde(deserialize_with = "de_endpoint")]
    pub endpoint: String,

    /// Whether to connect over TLS.
    ///
    /// Defaults to `false` — plaintext HTTP/2, which is what a service reachable
    /// only over a trusted network path needs. Set it for a service that
    /// terminates TLS, and nothing further is required when its certificate is
    /// one the platform's root store already trusts, as an ingress certificate
    /// normally is. The [`tls`](Self::tls) section covers only what this flag
    /// cannot say.
    #[serde(default)]
    pub tls_enabled: bool,

    /// This SRA's attester address — its protocol identity, as admitted to the
    /// L2 attester registry. A 20-byte address, written as hex with or without
    /// a `0x` prefix. **Required.**
    ///
    /// The SRA is the organisation operating this provider, not this process:
    /// one attester covers every BDP instance the SRA runs. It is used here to
    /// derive the batch's deduplication context, which the settled protocol
    /// binds to the attester so two SRAs can never share a claim pool. It will
    /// broaden beyond this section when the wider attestation identity work
    /// lands.
    #[serde(deserialize_with = "de_attester")]
    pub attester: [u8; 20],

    /// Per-call deadline in seconds.
    ///
    /// The compute call records each fingerprint through consensus, so it is
    /// materially slower than a local computation and this bounds its effect on
    /// sync latency. On timeout the fingerprint is omitted, never retried inline.
    #[serde(default = "default_timeout_secs")]
    pub timeout_secs: u64,

    /// Maximum settlement age in days.
    ///
    /// Defaults to [`MAX_SETTLEMENT_AGE_DAYS`] (21), the largest value the service
    /// accepts for a record settled at any point in its epoch. Lowering it is safe;
    /// **raising it causes whole pages to be rejected** — see the constant's
    /// documentation. Exposed only so a deployment can tighten it.
    #[serde(default = "default_max_settlement_age_days")]
    pub max_settlement_age_days: i64,

    /// Tolerated clock skew, in seconds, for a settlement dated ahead of local time.
    #[serde(default = "default_future_skew_secs")]
    pub future_skew_secs: i64,

    /// Extra TLS settings, for the cases the flag alone cannot express.
    ///
    /// Not what turns TLS on — [`tls_enabled`](Self::tls_enabled) does that.
    /// This section is only needed by a service whose certificate the
    /// platform's root store does not chain to, or does not name the way it is
    /// dialled. Both of its fields are optional and most deployments set
    /// neither. Configuring it without `tls_enabled` is refused at startup
    /// rather than quietly ignored: it would otherwise read as a secured
    /// connection that is in fact plaintext.
    #[serde(default)]
    pub tls: Option<TlsConfig>,

    /// The deduplication committee this deployment seals batches against
    /// (RFC-0015): its identity and its threshold public key per signing
    /// epoch. Pinned into the runtime manifest, so changing it changes the
    /// manifest digest and the registration. Absent: no batch is sealed and
    /// the production source policy rejects the stream.
    #[serde(default)]
    pub committee: Option<CommitteeConfig>,

    /// Path to the organisation's attester key seed (32 bytes, hex; the
    /// file `cli attester keygen --out` writes). The BDP authenticates to
    /// the committee with it (RFC-0015); its address must be `attester`.
    /// Absent: seal proposals cannot be signed once the committee serves
    /// them.
    #[serde(default)]
    pub attester_key_file: Option<String>,
}

/// The `fingerprint.committee { … }` section (RFC-0015).
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CommitteeConfig {
    /// The committee's identity (its registry entry or a stable name).
    pub id: String,
    /// The committee's threshold public key (BLS12-381 G2, compressed, hex)
    /// per signing epoch. Keys are epoch numbers written as strings, as
    /// HOCON object keys are.
    pub group_keys: std::collections::BTreeMap<String, String>,
    /// Hash-to-curve domain separation tag for handle signatures; the
    /// crate's default when absent. It must be the committee's published
    /// tag **byte for byte**: a handle signed under another tag does not
    /// verify, and the tag is part of the manifest's committee pin.
    #[serde(default)]
    pub handle_dst: Option<String>,
}

impl CommitteeConfig {
    /// The group keys decoded from hex.
    pub fn group_key_bytes(&self) -> Result<std::collections::BTreeMap<u32, Vec<u8>>, String> {
        self.group_keys
            .iter()
            .map(|(epoch, hex)| {
                let e: u32 = epoch.trim().parse().map_err(|_| {
                    format!("fingerprint.committee.group_keys key '{epoch}' is not an epoch number")
                })?;
                decode_hex(hex)
                    .ok_or_else(|| format!("fingerprint.committee.group_keys[{epoch}] is not hex"))
                    .map(|k| (e, k))
            })
            .collect()
    }

    /// The hash-to-curve tag as bytes, `None` for the crate default.
    ///
    /// # Errors
    ///
    /// A message naming the field when the tag is empty (RFC 9380 forbids
    /// an empty domain separation tag) or is not ASCII (no published tag
    /// is). Checked at startup, because the tag is pinned into the runtime
    /// manifest and a mistyped one would only surface at the first seal.
    pub fn handle_dst_bytes(&self) -> Result<Option<Vec<u8>>, String> {
        let Some(dst) = self.handle_dst.as_deref() else {
            return Ok(None);
        };
        if dst.is_empty() {
            return Err(
                "fingerprint.committee.handle_dst is empty; RFC 9380 forbids an empty \
                        domain separation tag"
                    .to_string(),
            );
        }
        if !dst.is_ascii() {
            return Err(
                "fingerprint.committee.handle_dst is not ASCII; it cannot be the \
                        committee's published tag"
                    .to_string(),
            );
        }
        Ok(Some(dst.as_bytes().to_vec()))
    }
}

fn decode_hex(text: &str) -> Option<Vec<u8>> {
    let t = text.trim().trim_start_matches("0x");
    if t.len() % 2 != 0 {
        return None;
    }
    (0..t.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&t[i..i + 2], 16).ok())
        .collect()
}

/// Extra TLS settings for the connection to the fingerprint service.
///
/// Needed only by a service the platform's root certificates cannot verify, or
/// cannot verify under the name it is dialled by. `tls_enabled` on its own
/// already verifies the service the way a browser would.
#[derive(Debug, Clone, Default, Deserialize)]
pub struct TlsConfig {
    /// PEM file holding the certificate authority that issued the service's
    /// certificate.
    ///
    /// Needed when the service uses a private CA, which is the common case for
    /// an internal deployment. When set, the platform's root certificates are
    /// *also* trusted — this adds an anchor rather than replacing the set.
    pub ca_certificate: Option<String>,

    /// The name to verify the service's certificate against, and to send as
    /// SNI.
    ///
    /// Defaults to the [`endpoint`](FingerprintConfig::endpoint)'s host. Set
    /// it only when the certificate names something other than the address
    /// being dialled — a service reached through a load balancer or an IP,
    /// for instance.
    pub server_name: Option<String>,
}

/// The host of a `host:port` endpoint, or what is wrong with the endpoint.
///
/// The host comes back unbracketed, which is what a TLS server name wants; the
/// endpoint itself keeps its brackets, which is what dialling an IPv6 address
/// wants.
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

/// Accept `host:port`, and nothing else.
///
/// Checked here rather than at the first call because an endpoint that names
/// no port is a deployment that never reaches the service at all: better to
/// fail at startup, naming the key, than to fingerprint nothing until someone
/// reads a log.
fn de_endpoint<'de, D: Deserializer<'de>>(deserializer: D) -> Result<String, D::Error> {
    use serde::de::Error as _;

    let endpoint = String::deserialize(deserializer)?;
    endpoint_host(&endpoint).map_err(D::Error::custom)?;
    Ok(endpoint)
}

/// Accept a 20-byte address as hex, with or without the `0x` prefix.
///
/// Rejecting a malformed value here is the point: an attester that silently
/// resolved to something else would derive every batch context wrongly, and
/// nothing downstream could tell.
fn de_attester<'de, D: Deserializer<'de>>(deserializer: D) -> Result<[u8; 20], D::Error> {
    use serde::de::Error as _;

    let raw = String::deserialize(deserializer)?;
    let hex = raw.strip_prefix("0x").unwrap_or(&raw);
    if hex.len() != 40 {
        return Err(D::Error::custom(format!(
            "attester must be a 20-byte hex address, got {} hex digits",
            hex.len()
        )));
    }

    let mut out = [0u8; 20];
    for (i, byte) in out.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&hex[i * 2..i * 2 + 2], 16)
            .map_err(|e| D::Error::custom(format!("attester is not valid hex: {e}")))?;
    }
    Ok(out)
}

fn default_timeout_secs() -> u64 {
    DEFAULT_TIMEOUT_SECS
}

fn default_max_settlement_age_days() -> i64 {
    MAX_SETTLEMENT_AGE_DAYS
}

fn default_future_skew_secs() -> i64 {
    DEFAULT_FUTURE_SKEW_SECS
}

impl FingerprintConfig {
    /// A configuration for one `host:port` endpoint, with every optional field
    /// at its default — plaintext, and the zero attester.
    ///
    /// The endpoint is the one thing a caller must supply, mirroring what the
    /// config file requires. The attester defaults to the zero address, which
    /// is fine for tests and wrong for a deployment — hence no `Default` impl
    /// and no serde default for the real field.
    ///
    /// Unlike the config-file path this does not reject a malformed endpoint;
    /// it is a test constructor, and a caller that hard-codes an address is in
    /// a position to see it fail.
    pub fn new(endpoint: impl Into<String>) -> Self {
        Self {
            endpoint: endpoint.into(),
            tls_enabled: false,
            attester: [0u8; 20],
            timeout_secs: DEFAULT_TIMEOUT_SECS,
            max_settlement_age_days: MAX_SETTLEMENT_AGE_DAYS,
            future_skew_secs: DEFAULT_FUTURE_SKEW_SECS,
            tls: None,
            committee: None,
            attester_key_file: None,
        }
    }

    /// The host the endpoint names, unbracketed.
    ///
    /// Falls back to the whole endpoint when there is no port to split off,
    /// which a deserialized configuration cannot be — see
    /// [`endpoint`](Self::endpoint).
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

    /// The eligibility bounds these settings imply.
    pub fn window(&self) -> Window {
        Window {
            max_age_days: self.max_settlement_age_days,
            future_skew_secs: self.future_skew_secs,
        }
    }

    /// Whether the configured age window exceeds what the service accepts under
    /// every epoch phase.
    ///
    /// Callers should log a warning at startup when this is true: the setting will
    /// not fail on its own, it will intermittently cost whole pages their
    /// fingerprints once a record settled late in an epoch ages past 21 days.
    pub fn exceeds_safe_age_window(&self) -> bool {
        self.max_settlement_age_days > MAX_SETTLEMENT_AGE_DAYS
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_new_config_sits_inside_the_safe_window() {
        let cfg = FingerprintConfig::new("127.0.0.1:9090");
        assert!(!cfg.exceeds_safe_age_window());
        assert_eq!(cfg.window().max_age_days, MAX_SETTLEMENT_AGE_DAYS);
        assert_eq!(cfg.timeout_secs, DEFAULT_TIMEOUT_SECS);
    }

    #[test]
    fn the_host_is_the_endpoint_without_its_port() {
        // What the certificate is verified against, when nothing overrides it.
        assert_eq!(
            FingerprintConfig::new("fs.internal:1234").host(),
            "fs.internal"
        );
        assert_eq!(
            FingerprintConfig::new("[::1]:1234").host(),
            "::1",
            "an IPv6 endpoint is dialled bracketed and verified unbracketed",
        );
    }

    #[test]
    fn an_over_wide_age_window_is_detectable() {
        let cfg = FingerprintConfig {
            max_settlement_age_days: 27,
            ..FingerprintConfig::new("h:1")
        };
        assert!(cfg.exceeds_safe_age_window());
    }

    #[test]
    fn a_tightened_age_window_is_not_flagged() {
        let cfg = FingerprintConfig {
            max_settlement_age_days: 14,
            ..FingerprintConfig::new("h:1")
        };
        assert!(!cfg.exceeds_safe_age_window());
    }

    #[test]
    fn the_endpoint_is_required_but_the_knobs_are_not() {
        // Only the required keys: the optional fields fall back to canonical values.
        let cfg: FingerprintConfig = serde_json::from_str(
            r#"{"endpoint":"fs.internal:9090","attester":"0x00112233445566778899aabbccddeeff00112233"}"#,
        )
        .expect("minimal config");
        assert_eq!(cfg.endpoint, "fs.internal:9090");
        assert_eq!(cfg.attester[0], 0x00);
        assert_eq!(cfg.attester[19], 0x33);
        assert_eq!(cfg.timeout_secs, DEFAULT_TIMEOUT_SECS);
        assert_eq!(cfg.max_settlement_age_days, MAX_SETTLEMENT_AGE_DAYS);
        assert_eq!(cfg.future_skew_secs, DEFAULT_FUTURE_SKEW_SECS);
    }

    #[test]
    fn a_missing_endpoint_is_a_startup_error_naming_the_key() {
        // The whole point of having no `Default`: this must fail, not resolve to
        // some placeholder address that fingerprints nothing.
        let attester = r#""attester":"0x00112233445566778899aabbccddeeff00112233""#;

        let err = serde_json::from_str::<FingerprintConfig>(&format!(r#"{{{attester}}}"#))
            .expect_err("endpoint is required");
        assert!(
            err.to_string().contains("endpoint"),
            "error should name the key: {err}"
        );

        let err = serde_json::from_str::<FingerprintConfig>(r#"{"endpoint":"fs.internal:9090"}"#)
            .expect_err("attester is required");
        assert!(
            err.to_string().contains("attester"),
            "error should name the key: {err}"
        );
    }

    #[test]
    fn an_endpoint_that_names_no_destination_is_a_startup_error() {
        // Each of these would start the process and then reach nothing.
        let attester = r#""attester":"0x00112233445566778899aabbccddeeff00112233""#;

        for bad in [
            r#""fs.internal""#,              // no port: nothing to dial
            r#""fs.internal:https""#,        // a scheme name is not a port
            r#""fs.internal:70000""#,        // not a port number
            r#""fs.internal:0""#,            // never a destination
            r#"":9090""#,                    // no host
            r#""https://fs.internal:8443""#, // tls_enabled decides that, not this
        ] {
            let err = serde_json::from_str::<FingerprintConfig>(&format!(
                r#"{{"endpoint":{bad},{attester}}}"#
            ))
            .expect_err("a malformed endpoint");
            assert!(
                err.to_string().contains("endpoint"),
                "error should name the key: {err}"
            );
        }
    }

    #[test]
    fn tls_is_off_unless_the_flag_says_otherwise() {
        let attester = r#""attester":"0x00112233445566778899aabbccddeeff00112233""#;

        let plaintext: FingerprintConfig = serde_json::from_str(&format!(
            r#"{{"endpoint":"fingerprint.example:8443",{attester}}}"#
        ))
        .expect("an endpoint without the flag");
        assert!(!plaintext.uses_tls(), "plaintext unless asked for");
        assert_eq!(plaintext.tls_server_name(), None);

        // What a service behind an ingress needs, in full.
        let secured: FingerprintConfig = serde_json::from_str(&format!(
            r#"{{"endpoint":"fingerprint.example:8443","tls_enabled":true,{attester}}}"#
        ))
        .expect("an endpoint with the flag");
        assert!(secured.uses_tls());
        assert_eq!(secured.endpoint, "fingerprint.example:8443");
        assert_eq!(
            secured.tls_server_name(),
            Some("fingerprint.example"),
            "verified against the host being dialled",
        );
        assert!(secured.tls.is_none(), "no certificate settings required");
    }

    #[test]
    fn an_attester_is_accepted_with_or_without_the_prefix_and_never_malformed() {
        let bare: FingerprintConfig = serde_json::from_str(
            r#"{"endpoint":"h:1","attester":"00112233445566778899aabbccddeeff00112233"}"#,
        )
        .expect("a bare hex address");
        let prefixed: FingerprintConfig = serde_json::from_str(
            r#"{"endpoint":"h:1","attester":"0x00112233445566778899aabbccddeeff00112233"}"#,
        )
        .expect("a 0x-prefixed address");
        assert_eq!(bare.attester, prefixed.attester);

        // Wrong length and non-hex both fail loudly: a silently-wrong attester
        // would derive every batch context wrongly with nothing to notice it.
        for bad in [
            r#""0xdeadbeef""#,
            r#""0xzz112233445566778899aabbccddeeff00112233""#,
        ] {
            let err = serde_json::from_str::<FingerprintConfig>(&format!(
                r#"{{"endpoint":"h:1","attester":{bad}}}"#
            ))
            .expect_err("malformed attester");
            assert!(
                err.to_string().contains("attester"),
                "error should name the key: {err}"
            );
        }
    }

    #[test]
    fn test_a_handle_dst_must_be_a_non_empty_ascii_tag() {
        let with_dst = |dst: &str| CommitteeConfig {
            id: "psonet-fs-mainnet".to_string(),
            group_keys: std::collections::BTreeMap::new(),
            handle_dst: Some(dst.to_string()),
        };
        // RFC 9380 forbids an empty tag, and a committee publishes an ASCII
        // one; either mistake would otherwise be pinned into the manifest.
        for bad in ["", "BDP-FS-HANDLE-Vé"] {
            let err = with_dst(bad)
                .handle_dst_bytes()
                .expect_err("a malformed tag is refused");
            assert!(
                err.contains("handle_dst"),
                "error should name the key: {err}"
            );
        }
        assert_eq!(
            with_dst("BDP-FS-HANDLE-V1").handle_dst_bytes(),
            Ok(Some(b"BDP-FS-HANDLE-V1".to_vec()))
        );
        // Absent: the crate default applies.
        assert_eq!(
            CommitteeConfig {
                id: "c".to_string(),
                group_keys: std::collections::BTreeMap::new(),
                handle_dst: None,
            }
            .handle_dst_bytes(),
            Ok(None)
        );
    }
}
