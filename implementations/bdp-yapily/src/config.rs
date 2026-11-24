//! Application configuration for the Yapily data provider.
//!
//! Defines [`YapilyConfig`] — the top-level configuration loaded from
//! a HOCON config file. Covers Yapily API credentials, gRPC server
//! settings, consent store backend, callback server address, and
//! institution mappings.

use bdp_exchange_rate::ExchangeRateConfig;
use bdp_fingerprint::FingerprintConfig;

use bdp_core::integration::bank_identifier::BankIdentifierScheme;
use bdp_grpc::config::{AuthConfig, GrpcServerConfig};
use bdp_metrics::ManagementConfig;
use serde::Deserialize;

// The `consent.retention` section is shared by every provider (RFC-0014).
pub use bdp_core::consent::RetentionConfig;

// The `store { … }` and `commitment { … }` sections are the same for every
// provider, and are defined with the store wiring they configure. See
// `bdp_store::config`.
pub use bdp_store::{CommitmentConfig, CommonConsentConfig, SqlStoreConfig, StoreConfig};

fn default_jurisdiction() -> String {
    "GB".to_string()
}

/// Root configuration wrapper.
///
/// The HOCON file is expected to have a single top-level key `yapily`
/// containing the full [`YapilyConfig`].
///
/// ```hocon
/// yapily {
///     api_key = "..."
///     api_secret = "..."
///     ...
/// }
/// ```
#[derive(Clone, Deserialize)]
pub struct ConfigRoot {
    pub yapily: YapilyConfig,
}

impl std::fmt::Debug for ConfigRoot {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ConfigRoot")
            .field("yapily", &self.yapily)
            .finish()
    }
}

/// Full configuration for the Yapily data provider server.
#[derive(Clone, Deserialize)]
pub struct YapilyConfig {
    /// Yapily API base URL override (devmode only).
    ///
    /// When the `devmode` feature is enabled, this field allows
    /// overriding the production API URL (e.g. for mock servers).
    /// Defaults to `"https://api.yapily.com"`.
    #[cfg(feature = "devmode")]
    #[serde(default = "default_api_base_url")]
    pub api_base_url: String,

    /// Yapily API key (from the Yapily dashboard).
    pub api_key: String,

    /// Yapily API secret (from the Yapily dashboard).
    pub api_secret: String,

    /// gRPC server configuration (listen address, HTTP/2 tuning, etc.).
    #[serde(default)]
    pub grpc: GrpcServerConfig,

    /// Consent store backend configuration.
    ///
    /// Defaults to in-memory if not specified.
    #[serde(default)]
    pub store: StoreConfig,

    /// Commitment tree configuration (retention, eviction).
    ///
    /// # HOCON
    ///
    /// ```hocon
    /// commitment {
    ///     retention_days = 21
    /// }
    /// ```
    #[serde(default)]
    pub commitment: CommitmentConfig,

    /// TEE (Trusted Execution Environment) configuration.
    ///
    /// Controls the local enclave sealing key used for deterministic
    /// key derivation (Ed25519 signing key + P-384 attestation key).
    ///
    /// # HOCON
    ///
    /// ```hocon
    /// tee {
    ///     sealing_key = "0000...0000"   # 64 hex chars = 32 bytes
    /// }
    /// ```
    #[serde(default)]
    pub tee: TeeConfig,

    /// Fingerprint-service client configuration.
    ///
    /// Required — there is no default endpoint, and no on/off switch. See
    /// `bdp_fingerprint::FingerprintConfig`.
    pub fingerprint: FingerprintConfig,

    /// Exchange-rate service client configuration (RFC-0017).
    ///
    /// Required — there is no default endpoint, and no on/off switch: every
    /// request that names a settlement currency converts through it. See
    /// `bdp_exchange_rate::ExchangeRateConfig`.
    pub exchange_rate: ExchangeRateConfig,

    /// Address for the HTTP callback server (consent redirect handler).
    ///
    /// Defaults to `[::1]:8081`.
    #[serde(default = "default_callback_address")]
    pub callback_listen_address: String,

    /// Public URL of the callback endpoint that Yapily will redirect
    /// the user to after completing bank authorization.
    ///
    /// This must be reachable from the user's browser and should point
    /// to the `/callback` route served by `callback_listen_address`.
    ///
    /// Example: `"https://my-host.example.com/callback"`
    pub callback_url: String,

    /// Transaction mutability strategy configuration.
    ///
    /// Controls how `is_mutable` is resolved for booked transactions.
    /// Defaults to `yapily_field` strategy with a 30-day age cutoff.
    #[serde(default)]
    pub mutability: MutabilityConfig,

    /// Account handling configuration (unsupported account-type denylist).
    #[serde(default)]
    pub accounts: AccountsConfig,

    /// Consent extension configuration (PSD2 SCA recency validation).
    ///
    /// # HOCON
    ///
    /// ```hocon
    /// consent {
    ///     max_confirmation_age_secs = 300
    /// }
    /// ```
    #[serde(default)]
    pub consent: ConsentConfig,

    /// Bank identifier scheme for this deployment.
    ///
    /// Determines how bank identifiers are resolved for transactions.
    /// Set in `resources/default.conf` (Yapily defaults to `bic`).
    ///
    /// # HOCON
    ///
    /// ```hocon
    /// bank_identifier_scheme = "bic"
    /// ```
    pub bank_identifier_scheme: BankIdentifierScheme,

    /// Repair MOD-97 check digits of otherwise well-formed IBANs before
    /// bank-identifier derivation.
    ///
    /// Yapily's UK Modelo sandbox returns IBANs that fail checksum
    /// validation; this gate exists only for such sandbox institutions and
    /// must never be enabled in production (every application is logged as
    /// a warning).
    ///
    /// # HOCON
    ///
    /// ```hocon
    /// fix_sandbox_iban_checksums = true
    /// ```
    #[serde(default)]
    pub fix_sandbox_iban_checksums: bool,

    /// Deployment jurisdiction disclosed in the runtime manifest
    /// (RFC-0016): `GB`, `EU` or an ISO 3166-1 alpha-2 code. A verifier's
    /// production policy pairs it with `bank_identifier_scheme` (`GB` and
    /// the EU codes fit `dbc` and `bic`).
    ///
    /// # HOCON
    ///
    /// ```hocon
    /// jurisdiction = "GB"
    /// ```
    #[serde(default = "default_jurisdiction")]
    pub jurisdiction: String,

    /// PEM bundle of the CA certificate(s) the Yapily API is reached
    /// through (RFC-0016). When set, the HTTP client trusts **only** these
    /// certificates for the upstream and the manifest discloses their
    /// digests as `upstream_pins`; a verifier's production policy requires
    /// it. Unset means the platform root store.
    ///
    /// # HOCON
    ///
    /// ```hocon
    /// upstream_ca_file = "/etc/bdp/yapily-upstream-ca.pem"
    /// ```
    #[serde(default)]
    pub upstream_ca_file: Option<String>,

    /// Management HTTP interface configuration (metrics + health).
    ///
    /// # HOCON
    ///
    /// ```hocon
    /// management {
    ///     enabled = true
    ///     port = 9090
    /// }
    /// ```
    #[serde(default)]
    pub management: ManagementConfig,

    /// Inbound gRPC authentication (service token verification against the
    /// authorization server's JWKS).
    ///
    /// # HOCON
    ///
    /// ```hocon
    /// auth {
    ///     jwks_url = "https://auth.example.com/.well-known/jwks.json"
    ///     allowed_issuers = ["https://auth.example.com"]
    /// }
    /// ```
    #[serde(default)]
    pub auth: AuthConfig,
}

// ── Consent config ───────────────────────────────────────────────────

// Yapily reads no consent key of its own: the section is exactly the
// shared one — `max_confirmation_age_secs` (the recency PSD2 RTS Article 10
// requires of `user_confirmed_at`) and `retention` (RFC-0014).
pub use bdp_store::CommonConsentConfig as ConsentConfig;

// ── Mutability strategy ────────────────────────────────────────────────

/// Strategy for determining whether a booked transaction is mutable.
///
/// Local to the Yapily provider. Controls how `is_mutable` is resolved
/// on transactions returned from the API.
///
/// # HOCON
///
/// ```hocon
/// mutability {
///     strategy = "yapily_field"   # or "pending_only"
///     immutable_after_days = 30
/// }
/// ```
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MutabilityStrategy {
    /// Only PENDING transactions are mutable. All BOOKED transactions
    /// are treated as immutable regardless of the `transactionMutability`
    /// field from the API.
    ///
    /// Use this when the bank never populates the mutability field and
    /// you want a lean snapshot that tracks only pending transactions.
    PendingOnly,

    /// Use Yapily's `transactionMutability` field for BOOKED transactions.
    /// Additionally, BOOKED transactions older than `immutable_after_days`
    /// are forced immutable even if the field does not say `"Immutable"`.
    ///
    /// This is the conservative default — a transaction is only
    /// considered immutable when the bank explicitly says so **or**
    /// the age cutoff is reached.
    #[default]
    YapilyField,
}

/// Configuration for transaction mutability determination.
#[derive(Debug, Clone, Deserialize)]
pub struct MutabilityConfig {
    /// Which strategy to use for determining transaction mutability.
    #[serde(default)]
    pub strategy: MutabilityStrategy,

    /// For the `yapily_field` strategy: number of days after which
    /// a BOOKED transaction is forced immutable, regardless of the
    /// API's `transactionMutability` value.
    ///
    /// Ignored by the `pending_only` strategy.
    ///
    /// Default: 30
    #[serde(default = "default_immutable_after_days")]
    pub immutable_after_days: u32,
}

impl Default for MutabilityConfig {
    fn default() -> Self {
        Self {
            strategy: MutabilityStrategy::default(),
            immutable_after_days: default_immutable_after_days(),
        }
    }
}

// ── Accounts config ────────────────────────────────────────────────────

/// Configuration for account handling.
///
/// Holds the denylist of Yapily `accountType` values that carry no
/// transactions and should be filtered out of `list_accounts` (so they
/// never reach transaction loading). Values are the Yapily API codes in
/// SCREAMING_SNAKE form (see
/// <https://docs.yapily.com/api-reference/financial-data/get-account#response-data-account-type>).
///
/// The list is intentionally a free-form `Vec<String>`: new types can be
/// added from production alerts without a code change, and unknown/typo'd
/// values simply never match (the account stays visible and keeps alerting).
///
/// # HOCON
///
/// ```hocon
/// accounts {
///     unsupported_types = ["LOAN", "MORTGAGE", "MONEY_MARKET"]
/// }
/// ```
#[derive(Debug, Clone, Default, Deserialize)]
pub struct AccountsConfig {
    /// Yapily `accountType` codes to filter out of `list_accounts`.
    ///
    /// Empty here on purpose: the shipped denylist lives solely in the
    /// embedded `default.conf` (single source of truth), not in code.
    #[serde(default)]
    pub unsupported_types: Vec<String>,
}

// ── Commitment config ─────────────────────────────────────────────────

// ── TEE config ────────────────────────────────────────────────────────

// The `tee { ... }` section is shared by every provider, and the sealing-key
// policy (the all-zero key is refused unless explicitly allowed) lives with
// the boot. See `bdp_tee_boot::TeeConfig`.
pub use bdp_tee_boot::TeeConfig;

#[cfg(feature = "devmode")]
fn default_api_base_url() -> String {
    "https://api.yapily.com".to_string()
}

fn default_callback_address() -> String {
    "[::1]:8081".to_string()
}

fn default_immutable_after_days() -> u32 {
    30
}

// ── Validation ─────────────────────────────────────────────────────────

/// `GB`, `EU`, … : what the verifier's jurisdiction table is keyed by
/// (RFC-0016).
fn is_jurisdiction(j: &str) -> bool {
    j == "EU" || (j.len() == 2 && j.bytes().all(|b| b.is_ascii_uppercase()))
}

impl YapilyConfig {
    /// Validate configuration invariants at startup (AR-2).
    pub fn validate(&self) -> anyhow::Result<()> {
        // A jurisdiction the verifier's table cannot know is found now, not
        // when a verifier rejects the stream.
        if !is_jurisdiction(&self.jurisdiction) {
            anyhow::bail!(
                "yapily.jurisdiction '{}' must be an ISO 3166-1 alpha-2 code or \"EU\"",
                self.jurisdiction
            );
        }
        Ok(())
    }
}

// ── Debug impls with secret redaction (REQ-DP5) ──────────────────────

impl std::fmt::Debug for YapilyConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let mut s = f.debug_struct("YapilyConfig");
        #[cfg(feature = "devmode")]
        s.field("api_base_url", &self.api_base_url);
        s.field("api_key", &"[REDACTED]")
            .field("api_secret", &"[REDACTED]")
            .field("grpc", &self.grpc)
            .field("store", &self.store)
            .field("commitment", &self.commitment)
            .field("tee", &self.tee)
            .field("callback_listen_address", &self.callback_listen_address)
            .field("callback_url", &self.callback_url)
            .field("mutability", &self.mutability)
            .field("accounts", &self.accounts)
            .field("auth", &self.auth)
            .finish()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use hocon::HoconLoader;

    #[test]
    fn test_yapily_config_debug_redacts_secrets() {
        let config = YapilyConfig {
            #[cfg(feature = "devmode")]
            api_base_url: "https://api.yapily.com".to_string(),
            api_key: "super-secret-key".to_string(),
            api_secret: "super-secret-value".to_string(),
            grpc: GrpcServerConfig::default(),
            store: StoreConfig::default(),
            commitment: CommitmentConfig::default(),
            consent: ConsentConfig::default(),
            tee: TeeConfig::default(),
            fingerprint: FingerprintConfig::new("127.0.0.1:9090").expect("valid endpoint"),
            exchange_rate: ExchangeRateConfig::new("127.0.0.1:9091").expect("valid endpoint"),
            management: ManagementConfig::default(),
            callback_listen_address: default_callback_address(),
            callback_url: "https://example.com/callback".to_string(),
            mutability: MutabilityConfig::default(),
            accounts: AccountsConfig::default(),
            bank_identifier_scheme: BankIdentifierScheme::Dbc,
            fix_sandbox_iban_checksums: false,
            jurisdiction: "GB".to_string(),
            upstream_ca_file: None,
            auth: AuthConfig::default(),
        };

        let debug_output = format!("{config:?}");
        assert!(
            debug_output.contains("[REDACTED]"),
            "Debug output must contain [REDACTED]"
        );
        assert!(
            !debug_output.contains("super-secret-key"),
            "Debug output must NOT contain the actual api_key"
        );
        assert!(
            !debug_output.contains("super-secret-value"),
            "Debug output must NOT contain the actual api_secret"
        );
    }

    /// AR-2: a jurisdiction no verifier's table is keyed by is refused at
    /// startup, before the manifest that discloses it is built.
    #[test]
    fn test_validate_refuses_a_jurisdiction_no_verifier_can_key() {
        let hocon = |jurisdiction: &str| {
            let text = format!(
                r#"yapily {{
                    api_key = "k"
                    api_secret = "s"
                    callback_url = "https://example.com/callback"
                    jurisdiction = "{jurisdiction}"
                    bank_identifier_scheme = "bic"
                    fingerprint {{
                        endpoint = "127.0.0.1:9090"
                        attester = "0x0000000000000000000000000000000000000000"
                    }}
                    exchange_rate {{ endpoint = "127.0.0.1:9091" }}
                }}"#
            );
            HoconLoader::new()
                .load_str(&text)
                .unwrap()
                .resolve::<ConfigRoot>()
                .unwrap()
                .yapily
        };
        assert!(hocon("GB").validate().is_ok());
        assert!(hocon("EU").validate().is_ok());
        assert!(hocon("DE").validate().is_ok());
        for bad in ["gb", "GBR", "G1", "", "eu"] {
            let err = hocon(bad).validate().unwrap_err().to_string();
            assert!(err.contains("yapily.jurisdiction"), "{bad}: {err}");
        }
    }

    #[test]
    fn test_config_deserialization() {
        let hocon_str = r#"
            yapily {
                api_key = "test-key"
                api_secret = "test-secret"
                callback_url = "https://example.com/callback"

                grpc {
                    host = "0.0.0.0"
                    port = 9090
                }

                store {
                    type = "inmemory"
                }

                commitment {
                    retention_days = 14
                }

                tee {
                    sealing_key = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
                }

                fingerprint {
                    endpoint = "127.0.0.1:9090"
                    attester = "0x0000000000000000000000000000000000000000"
                }
                exchange_rate { endpoint = "127.0.0.1:9091" }

                callback_listen_address = "0.0.0.0:8082"

                mutability {
                    strategy = "pending_only"
                    immutable_after_days = 15
                }

                bank_identifier_scheme = "bic"
            }
        "#;

        let root: ConfigRoot = HoconLoader::new()
            .load_str(hocon_str)
            .expect("failed to parse HOCON")
            .resolve()
            .expect("failed to resolve config");

        let config = root.yapily;
        assert_eq!(config.api_key, "test-key");
        assert_eq!(config.api_secret, "test-secret");
        assert_eq!(config.callback_url, "https://example.com/callback");
        assert_eq!(config.grpc.host, "0.0.0.0");
        assert_eq!(config.grpc.port, 9090);
        assert!(matches!(config.store, StoreConfig::InMemory));
        assert_eq!(config.commitment.retention_days, 14);
        assert_eq!(
            config.tee.sealing_key,
            "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
        );
        assert_eq!(config.callback_listen_address, "0.0.0.0:8082");
        assert_eq!(config.mutability.strategy, MutabilityStrategy::PendingOnly);
        assert_eq!(config.mutability.immutable_after_days, 15);
        // No default.conf base is layered here, so the denylist is empty.
        assert!(config.accounts.unsupported_types.is_empty());
    }

    #[test]
    fn test_accounts_unsupported_types_override() {
        let hocon_str = r#"
            yapily {
                api_key = "k"
                api_secret = "s"
                callback_url = "https://example.com/callback"
                bank_identifier_scheme = "bic"

                fingerprint {
                    endpoint = "127.0.0.1:9090"
                    attester = "0x0000000000000000000000000000000000000000"
                }
                exchange_rate { endpoint = "127.0.0.1:9091" }

                accounts {
                    unsupported_types = ["LOAN", "SAVINGS"]
                }
            }
        "#;

        let root: ConfigRoot = HoconLoader::new()
            .load_str(hocon_str)
            .expect("failed to parse HOCON")
            .resolve()
            .expect("failed to resolve config");

        assert_eq!(
            root.yapily.accounts.unsupported_types,
            vec!["LOAN".to_string(), "SAVINGS".to_string()]
        );
    }

    /// The embedded `default.conf` deliberately supplies no fingerprint
    /// endpoint, so it does not deserialize on its own: a deployment must name
    /// the service it claims against, and the process refuses to start until it
    /// does. Everything else in the file is still valid, which the next test
    /// shows by supplying only the missing section.
    #[test]
    fn the_embedded_default_config_has_no_fingerprint_endpoint() {
        let err = HoconLoader::new()
            .load_str(include_str!("../resources/default.conf"))
            .expect("default.conf is valid HOCON")
            .resolve::<ConfigRoot>()
            .expect_err("no endpoint is supplied, and none is invented");
        assert!(
            err.to_string().contains("fingerprint"),
            "the error must name the missing section: {err}"
        );
    }

    #[test]
    fn the_embedded_default_config_deserializes_once_an_endpoint_is_supplied() {
        // What a deployment does: its own file layered over the embedded one.
        let root: ConfigRoot = HoconLoader::new()
            .load_str(include_str!("../resources/default.conf"))
            .expect("default.conf is valid HOCON")
            .load_str(
                r#"yapily {
                    fingerprint {
                        endpoint = "fingerprint.example:8443"
                        tls_enabled = true
                        attester = "0x00112233445566778899aabbccddeeff00112233"
                    }
                    exchange_rate { endpoint = "rates.example:8443" }
                }"#,
            )
            .expect("the overlay is valid HOCON")
            .resolve()
            .expect("default.conf matches this schema");
        assert_eq!(root.yapily.fingerprint.endpoint, "fingerprint.example:8443");
    }
}
