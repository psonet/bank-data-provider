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
//!                                             #            (its wallet key's Ethereum address)
//!     attester_key_file = "/etc/bdp/attester.seed"  # the key `attester` names;
//!                                             #            unset ⇒ unsigned seal proposals
//!     # or, with the key held by a remote signer instead (not both):
//!     # attester_signer {
//!     #     url = "https://signer.example"
//!     #     key_id = "<the key's UUID in the signer>"
//!     #     api_key = ${?POPSIGNER_API_KEY}
//!     # }
//!
//!     # optional — these have canonical values and are rarely set
//!     timeout_secs = 10
//!     seal_attempts = 3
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

use bdp_misc::endpoint::endpoint_host;
use serde::{Deserialize, Deserializer};

use crate::eligibility::{Window, DEFAULT_FUTURE_SKEW_SECS, MAX_SETTLEMENT_AGE_DAYS};

/// Per-call deadline in seconds when unset.
const DEFAULT_TIMEOUT_SECS: u64 = 10;

/// Seal proposals per claim pool and sync when unset.
const DEFAULT_SEAL_ATTEMPTS: u32 = 3;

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
    #[serde(deserialize_with = "bdp_misc::endpoint::deserialize")]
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
    /// L2 attester registry. **Required.**
    ///
    /// It is an ordinary **Ethereum address**: the 20 bytes of
    /// `keccak256(uncompressed public key without its 0x04 prefix)[12..32]`
    /// for the SRA's secp256k1 **wallet key**, which is the attester key of
    /// RFC-0008. Written as hex with or without a `0x` prefix, in any case —
    /// an EIP-55 checksummed address is the same 20 bytes and is accepted
    /// verbatim.
    ///
    /// The SRA is the organisation operating this provider, not this process:
    /// one attester covers every BDP instance the SRA runs. It is used here to
    /// derive the batch's deduplication context, which the settled protocol
    /// binds to the attester so two SRAs can never share a claim pool.
    ///
    /// The address must be the address of the wallet key this deployment
    /// signs with — the key that signs its deployment registration
    /// (`cli attester keygen` prints both). A deployment that names one
    /// SRA's address while signing with another's key claims batches it
    /// cannot then stand behind.
    ///
    /// The Ed25519 *consensus* key L2 lists next to each attester is that
    /// attester node's own L2 identity. It is not this key, and nothing in
    /// this repository holds or uses it.
    #[serde(deserialize_with = "de_attester")]
    pub attester: [u8; 20],

    /// Per-call deadline in seconds.
    ///
    /// The compute call records each fingerprint through consensus, so it is
    /// materially slower than a local computation and this bounds its effect on
    /// sync latency. On timeout the fingerprint is omitted, never retried inline.
    #[serde(default = "default_timeout_secs")]
    pub timeout_secs: u64,

    /// How many times one sync proposes a claim pool's seal before it gives
    /// up on the pool. At least 1; defaults to 3.
    ///
    /// Spent only on failures a retry can fix: a call that timed out, a
    /// service that was unreachable or answered with a transient status,
    /// and an attempt the service recorded without certifying. Every
    /// proposal re-sends the identical request, which the service answers
    /// idempotently, with a growing pause between proposals. A pool still
    /// unsealed after the last one fails the sync with `UNAVAILABLE`, so
    /// the consumer retries it; a refusal ends the pool at once, without a
    /// seal.
    ///
    /// The cost lands on the sync request: a pool can take up to this many
    /// proposals, each bounded by [`timeout_secs`](Self::timeout_secs) and
    /// one recovery read, plus the pauses, and pools are sealed one after
    /// another. A consumer's deadline for a sync has to allow for it.
    #[serde(
        default = "default_seal_attempts",
        deserialize_with = "de_seal_attempts"
    )]
    pub seal_attempts: u32,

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

    /// Path to the organisation's attester key seed: the SRA's secp256k1
    /// wallet key as a 32-byte hex scalar (the file `cli attester keygen
    /// --out` writes). The BDP signs its seal requests to the committee with
    /// it (RFC-0015; recoverable ECDSA over keccak256, so the service
    /// recovers the address); its Ethereum address must be `attester`, and a
    /// file that holds another key is a startup failure.
    ///
    /// The service must list this address among its accepted attesters.
    /// Unset, and with no [`attester_signer`](Self::attester_signer) either,
    /// a provider proposes its seals **unsigned**: only a service that
    /// does not authenticate attesters (`attesters { authenticate = false }`)
    /// seals them, and any other refuses every proposal, so each claimed pool
    /// is delivered without a seal. The provider starts either way and its
    /// boot log says which is in force.
    #[serde(default)]
    pub attester_key_file: Option<String>,

    /// The remote signer that holds the attester key, for a deployment that
    /// does not hold it: a Pop Signer, its URL, the key's id there and an
    /// API key bound to that key (see [`bdp_attester_signer`]).
    ///
    /// The alternative to [`attester_key_file`](Self::attester_key_file) —
    /// setting both is a startup failure. The provider reads the key from
    /// the signer at startup and refuses to start when the signer cannot be
    /// reached or the key's address is not `attester`. A signer that fails
    /// later costs the seal attempt it was asked for, never the pool: the
    /// sync fails for a retry instead (see
    /// [`seal_attempts`](Self::seal_attempts)).
    ///
    /// The API key is a secret: set it from the environment,
    /// `api_key = ${?POPSIGNER_API_KEY}`, not in the file.
    #[serde(default)]
    pub attester_signer: Option<bdp_attester_signer::SignerConfig>,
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

/// Accept a 20-byte address as hex, with or without the `0x` prefix.
///
/// Rejecting a malformed value here is the point: an attester that silently
/// resolved to something else would derive every batch context wrongly, and
/// nothing downstream could tell.
fn de_attester<'de, D: Deserializer<'de>>(deserializer: D) -> Result<[u8; 20], D::Error> {
    use serde::de::Error as _;

    let raw = String::deserialize(deserializer)?;
    let bytes = bdp_misc::decode_hex0x(&raw)
        .map_err(|e| D::Error::custom(format!("attester is not valid hex: {e}")))?;
    <[u8; 20]>::try_from(bytes).map_err(|b| {
        D::Error::custom(format!(
            "attester must be a 20-byte hex address, got {} bytes",
            b.len()
        ))
    })
}

fn default_timeout_secs() -> u64 {
    DEFAULT_TIMEOUT_SECS
}

fn default_seal_attempts() -> u32 {
    DEFAULT_SEAL_ATTEMPTS
}

/// Refuse zero proposals: a provider that never proposed would fail every
/// sync that claims a record.
fn de_seal_attempts<'de, D: Deserializer<'de>>(deserializer: D) -> Result<u32, D::Error> {
    use serde::de::Error as _;

    match u32::deserialize(deserializer)? {
        0 => Err(D::Error::custom(
            "seal_attempts must be at least 1: a provider that proposes no seal fails every sync that claims a record",
        )),
        n => Ok(n),
    }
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
    /// The endpoint is checked the way the config-file path checks it, so
    /// there is no way to hold a config this type would have refused to read.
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
            attester: [0u8; 20],
            timeout_secs: DEFAULT_TIMEOUT_SECS,
            seal_attempts: DEFAULT_SEAL_ATTEMPTS,
            max_settlement_age_days: MAX_SETTLEMENT_AGE_DAYS,
            future_skew_secs: DEFAULT_FUTURE_SKEW_SECS,
            tls: None,
            attester_key_file: None,
            attester_signer: None,
        })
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
        let cfg = FingerprintConfig::new("127.0.0.1:9090").expect("valid endpoint");
        assert!(!cfg.exceeds_safe_age_window());
        assert_eq!(cfg.window().max_age_days, MAX_SETTLEMENT_AGE_DAYS);
        assert_eq!(cfg.timeout_secs, DEFAULT_TIMEOUT_SECS);
    }

    #[test]
    fn the_host_is_the_endpoint_without_its_port() {
        // What the certificate is verified against, when nothing overrides it.
        assert_eq!(
            FingerprintConfig::new("fs.internal:1234")
                .expect("valid endpoint")
                .host(),
            "fs.internal"
        );
        assert_eq!(
            FingerprintConfig::new("[::1]:1234")
                .expect("valid endpoint")
                .host(),
            "::1",
            "an IPv6 endpoint is dialled bracketed and verified unbracketed",
        );
    }

    #[test]
    fn an_over_wide_age_window_is_detectable() {
        let cfg = FingerprintConfig {
            max_settlement_age_days: 27,
            ..FingerprintConfig::new("h:1").expect("valid endpoint")
        };
        assert!(cfg.exceeds_safe_age_window());
    }

    #[test]
    fn a_tightened_age_window_is_not_flagged() {
        let cfg = FingerprintConfig {
            max_settlement_age_days: 14,
            ..FingerprintConfig::new("h:1").expect("valid endpoint")
        };
        assert!(!cfg.exceeds_safe_age_window());
    }

    /// The constructor applies the config-file rule: there is no back door
    /// to a config holding an endpoint the file would have been refused for.
    #[test]
    fn the_constructor_refuses_what_the_config_file_refuses() {
        let err = FingerprintConfig::new("https://fs.example:8443").expect_err("a URL");
        assert!(err.contains("not a URL"), "{err}");
        assert!(FingerprintConfig::new("fs.example").is_err());
        assert!(FingerprintConfig::new("fs.example:8443").is_ok());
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
        assert_eq!(cfg.seal_attempts, DEFAULT_SEAL_ATTEMPTS);
        assert_eq!(cfg.max_settlement_age_days, MAX_SETTLEMENT_AGE_DAYS);
        assert_eq!(cfg.future_skew_secs, DEFAULT_FUTURE_SKEW_SECS);
    }

    #[test]
    fn seal_attempts_are_at_least_one() {
        let attester = r#""attester":"0x00112233445566778899aabbccddeeff00112233""#;
        let five: FingerprintConfig = serde_json::from_str(&format!(
            r#"{{"endpoint":"h:1",{attester},"seal_attempts":5}}"#
        ))
        .expect("five attempts");
        assert_eq!(five.seal_attempts, 5);

        let err = serde_json::from_str::<FingerprintConfig>(&format!(
            r#"{{"endpoint":"h:1",{attester},"seal_attempts":0}}"#
        ))
        .expect_err("zero attempts");
        assert!(
            err.to_string().contains("seal_attempts"),
            "error should name the key: {err}"
        );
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
}
