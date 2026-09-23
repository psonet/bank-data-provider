//! The banks the cache fetches from, each fetch answered together with the
//! certificate chain that served it.
//!
//! [`EvidencedSource`] is the one shape the cache holds a bank behind: a
//! fetch returns its rows *and* the chain the bank presented on the
//! connection those rows came over ([`Fetched`]), so the two can never be
//! read apart. In production that is [`RecordedSource`]: every fetch builds
//! its own `tls-evidence` recording client, so the recorder it reads
//! afterwards has seen this fetch's handshakes and nothing else — no pooled
//! connection from an earlier fetch, no concurrent fetch of another source,
//! and nothing left over to clear.

use std::collections::BTreeSet;
use std::future::Future;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use pso_cbr_providers::backfill::{self, BackfillOptions};
use pso_cbr_providers::core::{DateRange, ProviderError, ProviderInfo, Rate, RateProvider};
use pso_cbr_providers::tls_evidence::{
    bundled_roots, ChainRecorder, Observation, TlsEvidenceError,
};
use pso_cbr_providers::{native_infos, CredentialStore, Registry};
use thiserror::Error;

use bdp_exchange_rate::ReferenceConfig;

use crate::error::ReferenceError;

/// The currency type the banks' rows are expressed in, re-exported for
/// dependants building fake rows.
pub use pso_cbr_providers::core::Currency as CbrCurrency;

/// The certificate chain a bank presented on the connection its rows came
/// over: what the evidence discloses about the source.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SourceObservation {
    /// The host the chain was presented for, as sent in SNI.
    pub host: String,
    /// When the handshake was validated.
    pub observed_at: SystemTime,
    /// The presented chain, end-entity first, DER.
    pub chain: Vec<Vec<u8>>,
    /// SHA-256 of the end-entity certificate's DER.
    pub leaf_sha256: [u8; 32],
}

impl SourceObservation {
    /// `observed_at` as seconds since the Unix epoch.
    pub fn observed_at_secs(&self) -> i64 {
        self.observed_at
            .duration_since(UNIX_EPOCH)
            .map(|d| i64::try_from(d.as_secs()).unwrap_or(i64::MAX))
            .unwrap_or(0)
    }

    fn from_recorded(observation: Observation) -> Self {
        Self {
            host: observation.server_name.clone(),
            observed_at: observation.observed_at,
            leaf_sha256: observation.leaf_sha256(),
            chain: observation
                .chain
                .into_iter()
                .map(|cert| cert.as_ref().to_vec())
                .collect(),
        }
    }
}

/// One fetch's answer: the rows, and the chain of the connection that
/// served them.
#[derive(Debug, Clone)]
pub struct Fetched {
    /// The rows whose value date lies in the range asked for.
    pub rows: Vec<Rate>,
    /// The chain the bank presented for these rows.
    pub evidence: Arc<SourceObservation>,
}

/// Why a fetch returned nothing to hold.
#[derive(Debug, Error)]
pub enum FetchError {
    /// The bank, or the back-fill driver walking it, failed.
    #[error(transparent)]
    Provider(#[from] ProviderError),
    /// This fetch's recording client could not be built.
    #[error("cannot build the recording client: {0}")]
    Client(#[from] TlsEvidenceError),
    /// The key names no source compiled into this build.
    #[error("source {0} is not compiled into this build")]
    UnknownSource(String),
    /// Rows came back but no chain was recorded for any declared host:
    /// rows without the certificate that served them are not evidence.
    #[error("no certificate chain was recorded for any of {hosts:?}")]
    NoEvidence {
        /// The hosts the source declares.
        hosts: Vec<String>,
    },
}

/// A bank whose rows come with the certificate that served them.
pub trait EvidencedSource: Send + Sync {
    /// The source's static description: key, hosts, cadence.
    fn info(&self) -> &ProviderInfo;

    /// The rows whose value date lies in `range`, through the back-fill
    /// driver under `options`, with the chain they were fetched under.
    fn fetch(
        &self,
        range: DateRange,
        options: BackfillOptions,
    ) -> impl Future<Output = Result<Fetched, FetchError>> + Send;
}

impl<S: EvidencedSource> EvidencedSource for Arc<S> {
    fn info(&self) -> &ProviderInfo {
        (**self).info()
    }

    fn fetch(
        &self,
        range: DateRange,
        options: BackfillOptions,
    ) -> impl Future<Output = Result<Fetched, FetchError>> + Send {
        (**self).fetch(range, options)
    }
}

/// A compiled-in `pso-cbr-providers` source, fetched over a recording
/// client of its own per fetch, on the bundled roots.
///
/// A fresh client per fetch is what ties a chain to rows: connections are
/// pooled within one client, so a shared client would serve a later fetch
/// over an earlier handshake and its recorder would hold the chains of
/// every source at once. One client per fetch costs one handshake per
/// refresh per bank.
#[derive(Clone)]
pub struct RecordedSource {
    info: ProviderInfo,
    creds: CredentialStore,
}

impl std::fmt::Debug for RecordedSource {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Not the credential store: it holds the sources' secrets.
        f.debug_struct("RecordedSource")
            .field("key", &self.info.key)
            .field("hosts", &self.info.hosts)
            .finish_non_exhaustive()
    }
}

impl EvidencedSource for RecordedSource {
    fn info(&self) -> &ProviderInfo {
        &self.info
    }

    async fn fetch(
        &self,
        range: DateRange,
        options: BackfillOptions,
    ) -> Result<Fetched, FetchError> {
        let recorder = ChainRecorder::new();
        let client = recorder.client_builder(bundled_roots())?.build();
        let registry = Registry::new(client, self.creds.clone());
        let source = registry
            .source(&self.info.key)
            .ok_or_else(|| FetchError::UnknownSource(self.info.key.to_string()))?;
        let rows = backfill::collect_all(source, range, options).await?;
        let evidence =
            evidence_for(&self.info, &recorder.take()).ok_or_else(|| FetchError::NoEvidence {
                hosts: self.info.hosts.iter().map(|h| (*h).to_owned()).collect(),
            })?;
        Ok(Fetched {
            rows,
            evidence: Arc::new(evidence),
        })
    }
}

/// The chain recorded for the first of `info`'s declared hosts that has
/// one. `recorded` is what one fetch's own recorder saw.
fn evidence_for(info: &ProviderInfo, recorded: &[Observation]) -> Option<SourceObservation> {
    info.hosts.iter().find_map(|host| {
        recorded
            .iter()
            .find(|o| o.server_name == *host)
            .cloned()
            .map(SourceObservation::from_recorded)
    })
}

/// The keys `config.sources` stands for: itself, or — when empty — every
/// compiled-in native source that needs no credential, in key order.
pub fn configured_keys(config: &ReferenceConfig) -> Vec<String> {
    if config.sources.is_empty() {
        native_infos()
            .iter()
            .filter(|info| !info.needs_credentials())
            .map(|info| info.key.to_string())
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect()
    } else {
        let mut keys: Vec<String> = config.sources.iter().map(|k| k.trim().to_owned()).collect();
        keys.sort();
        keys.dedup();
        keys
    }
}

/// The configured sources, in key order: the registry of every compiled-in
/// source, restricted to [`configured_keys`], with credentials read from
/// the environment the way `pso-cbr-providers` reads them (`<KEY>_<NAME>`).
/// A recording client is built once here so a build that cannot make one
/// fails at boot rather than on every fetch.
pub fn resolve_sources(config: &ReferenceConfig) -> Result<Vec<RecordedSource>, ReferenceError> {
    let client = ChainRecorder::new()
        .client_builder(bundled_roots())?
        .build();
    let creds = CredentialStore::from_env(native_infos().iter().copied());
    let registry = Registry::new(client, creds.clone());
    let mut sources = Vec::new();
    for key in configured_keys(config) {
        let entry = registry
            .source(&key)
            .ok_or_else(|| ReferenceError::UnknownSource(key.clone()))?;
        let info = RateProvider::info(entry);
        if let Some(name) = info
            .credentials
            .iter()
            .find(|name| creds.get(&info.key, name).is_none())
        {
            return Err(ReferenceError::MissingCredentials {
                source_key: key,
                name: (*name).to_owned(),
            });
        }
        sources.push(RecordedSource {
            info: info.clone(),
            creds: creds.clone(),
        });
    }
    if sources.is_empty() {
        return Err(ReferenceError::NoSources);
    }
    Ok(sources)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_default_source_set_is_every_credential_free_native_source() {
        let keys = configured_keys(&ReferenceConfig::default());
        assert!(keys.contains(&"ECB".to_string()));
        assert!(
            !keys.contains(&"FRED".to_string()),
            "FRED needs an API key and is not fetched unless named"
        );
        assert!(
            keys.windows(2).all(|w| w[0] < w[1]),
            "sorted, no duplicates"
        );

        let named = ReferenceConfig {
            sources: vec!["FED".into(), " ECB".into(), "FED".into()],
            ..ReferenceConfig::default()
        };
        assert_eq!(configured_keys(&named), ["ECB", "FED"]);
    }

    #[test]
    fn resolving_builds_the_recording_client_and_refuses_unknown_keys() {
        // Exercised in this workspace on purpose: rustls links both the ring
        // and the aws-lc-rs providers here, and building the recording
        // client must not trip over the choice.
        let resolved = resolve_sources(&ReferenceConfig::default()).expect("default sources");
        assert!(!resolved.is_empty());
        assert!(resolved.iter().all(|s| !s.info().hosts.is_empty()));

        let err = resolve_sources(&ReferenceConfig {
            sources: vec!["BANK_OF_NOWHERE".into()],
            ..ReferenceConfig::default()
        })
        .expect_err("unknown key");
        assert!(matches!(err, ReferenceError::UnknownSource(k) if k == "BANK_OF_NOWHERE"));

        let err = resolve_sources(&ReferenceConfig {
            sources: vec!["FRED".into()],
            ..ReferenceConfig::default()
        })
        .expect_err("FRED without a key");
        assert!(
            matches!(err, ReferenceError::MissingCredentials { .. }),
            "{err}"
        );
    }
}
