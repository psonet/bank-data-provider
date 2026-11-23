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
//!     l2_chain_id = 54321                     # required — the chain id of the L2 the
//!                                             #            deployment is registered on
//!
//!     calendar {
//!         genesis_secs = 1767225600           # required — the network's epoch-0 instant
//!         day_secs = 86400                    # optional, defaults to 86400
//!     }
//!
//!     # optional — these have canonical values and are rarely set
//!     timeout_secs = 10
//!     seal_attempts = 3
//!
//!     # optional — only for a private CA, or a certificate that names
//!     # something other than the endpoint's host
//!     tls {
//!         ca_certificate = "/etc/ssl/fingerprint-ca.pem"
//!         server_name = "fingerprint.internal"
//!     }
//! }
//! ```

use std::num::{NonZeroU32, NonZeroU64};

use bdp_misc::endpoint::endpoint_host;
use serde::{Deserialize, Deserializer};

/// Per-call deadline in seconds when unset.
const DEFAULT_TIMEOUT_SECS: NonZeroU64 = NonZeroU64::new(10).expect("non-zero");

/// Seal proposals per claim pool and sync when unset.
const DEFAULT_SEAL_ATTEMPTS: u32 = 3;

/// Length of a calendar day in seconds when unset.
const DEFAULT_DAY_SECS: NonZeroU32 = NonZeroU32::new(86_400).expect("non-zero");

/// Connection settings for the fingerprint service.
///
/// There is no on/off switch: fingerprinting is part of the sync pipeline, not an
/// opt-in feature. An unreachable service is handled by the pipeline, not by
/// configuration — the sync request fails so that retrying it recovers the
/// fingerprints, rather than delivering records the consumer cannot claim.
///
/// # No default endpoint, and no `Default` impl
///
/// [`endpoint`](Self::endpoint), [`attester`](Self::attester),
/// [`l2_chain_id`](Self::l2_chain_id) and the
/// [`calendar`](Self::calendar)'s genesis are **required**: a deployment
/// that omits them fails to start, naming the missing key. That is
/// deliberate, and the absence of a `Default` impl is what
/// enforces it — with one, this type could be `#[serde(default)]` at its use
/// site and a missing `fingerprint` section would silently resolve to some
/// placeholder address, fingerprinting nothing and reporting no error. The
/// failure this prevents is the expensive kind: not a crash but a quiet gap in
/// coverage.
///
/// The remaining fields do have defaults, because unlike an address they have
/// canonical values.
///
/// There is no eligibility window here (RFC-0019): how old a record may be is
/// the service's per-record rule, and nothing settled after the request's end
/// is claimed.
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
    /// binds to the attester so two SRAs can never share a claim pool, and it
    /// is the attester every evaluate page, fingerprint claim and seal
    /// proposal names.
    ///
    /// The address must be the address of the wallet key that signs this
    /// deployment's registration (`cli attester keygen` prints both). The
    /// deduplication service accepts a request only from an enclave that L2's
    /// `EnclaveRegistry` records under this address, and the provider sends
    /// none until a registration under it is installed
    /// (`tee.deployment_registration_file`). The key itself is not held here:
    /// requests are signed by the enclave.
    ///
    /// The Ed25519 *consensus* key L2 lists next to each attester is that
    /// attester node's own L2 identity. It is not this key, and nothing in
    /// this repository holds or uses it.
    #[serde(deserialize_with = "de_attester")]
    pub attester: [u8; 20],

    /// The chain id of the L2 this deployment is registered on (RFC-0020).
    /// **Required.**
    ///
    /// It is the chain whose `EnclaveRegistry` records the enclave under
    /// [`attester`](Self::attester), the `--chain-id` its registration was
    /// sent with. Every evaluate page and fingerprint claim
    /// carries it inside the enclave's signature, so a request signed for
    /// one L2 cannot be presented as another's; a deduplication service
    /// that serves more than one L2 reads it to tell them apart.
    ///
    /// No default, for the reason the endpoint has none: any placeholder
    /// would start cleanly and name the wrong chain without an error to
    /// show for it.
    pub l2_chain_id: u64,

    /// The fingerprint service's epoch calendar (RFC-0020). **Required**,
    /// for its [`genesis_secs`](CalendarConfig::genesis_secs).
    ///
    /// The enclave derives each record's key epoch from it: the epoch whose
    /// key evaluates the record's blinded point, and the claim pool its
    /// fingerprint is recorded in. Disclosed in the runtime manifest as
    /// `fingerprint_genesis_secs` and `fingerprint_day_secs`, so a verifier
    /// can refuse a deployment that runs another calendar than its
    /// network's.
    pub calendar: CalendarConfig,

    /// Per-call deadline in seconds. Strictly positive: a zero would time
    /// every call out at once, so it is refused when the file is read.
    ///
    /// An evaluation is a committee round and a claim records each
    /// fingerprint through consensus, so both are materially slower than a
    /// local computation and this bounds their effect on sync latency. A
    /// call that times out fails the sync request for a retry.
    #[serde(default = "default_timeout_secs")]
    pub timeout_secs: NonZeroU64,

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

    /// The retired `attester_key_file` setting, read only so that a config
    /// still naming it is refused at startup instead of silently ignored.
    ///
    /// The provider used to sign its seal proposals with the organisation's
    /// attester key. Every request is signed by the enclave, so
    /// the key has no use here, and a config that still points at it
    /// usually means the key is still on this host — which is what the
    /// change exists to end.
    #[serde(default, rename = "attester_key_file")]
    pub retired_attester_key_file: Option<String>,
}

/// The fingerprint service's epoch calendar (RFC-0020): the instant its
/// epoch 0 begins and the length of one of its days.
///
/// The calendar decides which epoch a settlement instant falls in, and so
/// which key a record's fingerprint is evaluated under. Both values are the
/// network's, not the deployment's: a calendar that differs from the
/// service's yields fingerprints that deduplicate against nothing and
/// raises no error.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
pub struct CalendarConfig {
    /// Unix time, in seconds, at which epoch 0 begins: the service's
    /// `dedup.genesis_secs`. **Required.**
    ///
    /// No default, for the reason the endpoint has none: any placeholder
    /// would start cleanly and be wrong without an error to show for it.
    pub genesis_secs: u64,

    /// Length of one calendar day in seconds. Strictly positive: a calendar
    /// of zero-length days has no epochs, so zero is refused when the file
    /// is read.
    ///
    /// It is the service's `dedup.epoch_len_secs` divided by 7, since an
    /// epoch is seven calendar days; the epoch length itself is not this
    /// value. Defaults to 86 400, which every network runs. A shorter day
    /// exists for test clusters that compress the calendar.
    #[serde(default = "default_day_secs")]
    pub day_secs: NonZeroU32,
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
    /// an internal deployment. Trusted **exclusively**: when set, the
    /// platform's root certificates are not consulted.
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

fn default_timeout_secs() -> NonZeroU64 {
    DEFAULT_TIMEOUT_SECS
}

fn default_seal_attempts() -> u32 {
    DEFAULT_SEAL_ATTEMPTS
}

fn default_day_secs() -> NonZeroU32 {
    DEFAULT_DAY_SECS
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

impl FingerprintConfig {
    /// A configuration for one `host:port` endpoint, with every optional field
    /// at its default — plaintext, the zero attester, chain id zero, and a
    /// calendar whose genesis is the Unix epoch.
    ///
    /// The endpoint is the one thing a caller must supply, mirroring what the
    /// config file requires. The attester defaults to the zero address and
    /// the chain id and the calendar's genesis to zero, which is fine for
    /// tests and wrong for a deployment — hence no `Default` impl and no serde default for the
    /// real fields.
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
            l2_chain_id: 0,
            calendar: CalendarConfig {
                genesis_secs: 0,
                day_secs: DEFAULT_DAY_SECS,
            },
            timeout_secs: DEFAULT_TIMEOUT_SECS,
            seal_attempts: DEFAULT_SEAL_ATTEMPTS,
            tls: None,
            retired_attester_key_file: None,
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
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_new_config_takes_the_canonical_values() {
        let cfg = FingerprintConfig::new("127.0.0.1:9090").expect("valid endpoint");
        assert_eq!(cfg.timeout_secs, DEFAULT_TIMEOUT_SECS);
        assert_eq!(cfg.seal_attempts, DEFAULT_SEAL_ATTEMPTS);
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
    fn a_zero_deadline_is_refused() {
        let err = serde_json::from_str::<FingerprintConfig>(
            r#"{"endpoint":"fs.internal:9090","attester":"0x00112233445566778899aabbccddeeff00112233","l2_chain_id":54321,"calendar":{"genesis_secs":1767225600},"timeout_secs":0}"#,
        )
        .expect_err("zero is refused");
        assert!(err.to_string().contains("nonzero"), "{err}");
    }

    #[test]
    fn the_endpoint_is_required_but_the_knobs_are_not() {
        // Only the required keys: the optional fields fall back to canonical values.
        let cfg: FingerprintConfig = serde_json::from_str(
            r#"{"endpoint":"fs.internal:9090","attester":"0x00112233445566778899aabbccddeeff00112233","l2_chain_id":54321,"calendar":{"genesis_secs":1767225600}}"#,
        )
        .expect("minimal config");
        assert_eq!(cfg.endpoint, "fs.internal:9090");
        assert_eq!(cfg.attester[0], 0x00);
        assert_eq!(cfg.attester[19], 0x33);
        assert_eq!(cfg.l2_chain_id, 54_321);
        assert_eq!(cfg.calendar.genesis_secs, 1_767_225_600);
        assert_eq!(cfg.calendar.day_secs, DEFAULT_DAY_SECS);
        assert_eq!(cfg.timeout_secs, DEFAULT_TIMEOUT_SECS);
        assert_eq!(cfg.seal_attempts, DEFAULT_SEAL_ATTEMPTS);
    }

    #[test]
    fn seal_attempts_are_at_least_one() {
        let required = r#""attester":"0x00112233445566778899aabbccddeeff00112233","l2_chain_id":54321,"calendar":{"genesis_secs":1767225600}"#;
        let five: FingerprintConfig = serde_json::from_str(&format!(
            r#"{{"endpoint":"h:1",{required},"seal_attempts":5}}"#
        ))
        .expect("five attempts");
        assert_eq!(five.seal_attempts, 5);

        let err = serde_json::from_str::<FingerprintConfig>(&format!(
            r#"{{"endpoint":"h:1",{required},"seal_attempts":0}}"#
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
        let attester =
            r#""attester":"0x00112233445566778899aabbccddeeff00112233","l2_chain_id":54321"#;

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
    fn a_missing_chain_id_is_a_startup_error_naming_the_key() {
        // A chain id that resolved to some default would sign every request
        // for a chain the deployment is not registered on.
        let err = serde_json::from_str::<FingerprintConfig>(
            r#"{"endpoint":"fs.internal:9090","attester":"0x00112233445566778899aabbccddeeff00112233","calendar":{"genesis_secs":1767225600}}"#,
        )
        .expect_err("l2_chain_id is required");
        assert!(
            err.to_string().contains("l2_chain_id"),
            "error should name the key: {err}"
        );
    }

    #[test]
    fn a_calendar_without_its_genesis_is_a_startup_error_naming_the_key() {
        // A genesis that resolved to some default would evaluate every
        // record under the wrong epoch's key and report no error.
        let required = r#""endpoint":"fs.internal:9090","attester":"0x00112233445566778899aabbccddeeff00112233","l2_chain_id":54321"#;

        let err = serde_json::from_str::<FingerprintConfig>(&format!(r#"{{{required}}}"#))
            .expect_err("calendar is required");
        assert!(
            err.to_string().contains("calendar"),
            "error should name the key: {err}"
        );

        let err = serde_json::from_str::<FingerprintConfig>(&format!(
            r#"{{{required},"calendar":{{"day_secs":86400}}}}"#
        ))
        .expect_err("genesis_secs is required");
        assert!(
            err.to_string().contains("genesis_secs"),
            "error should name the key: {err}"
        );
    }

    #[test]
    fn a_zero_length_day_is_refused() {
        let required = r#""endpoint":"fs.internal:9090","attester":"0x00112233445566778899aabbccddeeff00112233","l2_chain_id":54321"#;

        let compressed: FingerprintConfig = serde_json::from_str(&format!(
            r#"{{{required},"calendar":{{"genesis_secs":1767225600,"day_secs":60}}}}"#
        ))
        .expect("a compressed day");
        assert_eq!(compressed.calendar.day_secs.get(), 60);

        let err = serde_json::from_str::<FingerprintConfig>(&format!(
            r#"{{{required},"calendar":{{"genesis_secs":1767225600,"day_secs":0}}}}"#
        ))
        .expect_err("zero is refused");
        assert!(err.to_string().contains("nonzero"), "{err}");
    }

    #[test]
    fn an_endpoint_that_names_no_destination_is_a_startup_error() {
        // Each of these would start the process and then reach nothing.
        let attester =
            r#""attester":"0x00112233445566778899aabbccddeeff00112233","l2_chain_id":54321"#;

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
        let required = r#""attester":"0x00112233445566778899aabbccddeeff00112233","l2_chain_id":54321,"calendar":{"genesis_secs":1767225600}"#;

        let plaintext: FingerprintConfig = serde_json::from_str(&format!(
            r#"{{"endpoint":"fingerprint.example:8443",{required}}}"#
        ))
        .expect("an endpoint without the flag");
        assert!(!plaintext.uses_tls(), "plaintext unless asked for");
        assert_eq!(plaintext.tls_server_name(), None);

        // What a service behind an ingress needs, in full.
        let secured: FingerprintConfig = serde_json::from_str(&format!(
            r#"{{"endpoint":"fingerprint.example:8443","tls_enabled":true,{required}}}"#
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
            r#"{"endpoint":"h:1","attester":"00112233445566778899aabbccddeeff00112233","l2_chain_id":54321,"calendar":{"genesis_secs":1767225600}}"#,
        )
        .expect("a bare hex address");
        let prefixed: FingerprintConfig = serde_json::from_str(
            r#"{"endpoint":"h:1","attester":"0x00112233445566778899aabbccddeeff00112233","l2_chain_id":54321,"calendar":{"genesis_secs":1767225600}}"#,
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
