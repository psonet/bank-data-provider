//! The store wiring every provider binary performs at boot, once, for
//! whichever backend `store` selects.
//!
//! A binary opens its backend (in-memory or SQL), then hands
//! [`wire_sealed_stores`] a way to open a namespace on it. What comes back
//! is the full set of domain stores the pipeline needs: the consent store
//! over the three envelope-sealed namespaces (RFC-0010), the re-wrap
//! runtime and epoch ledger over the same (RFC-0014), the snapshot,
//! commitment and sync-head stores, the consent-state eraser (RFC-0014)
//! and, when enabled, the instance heartbeat (RFC-0012). The namespace
//! names are fixed here, so the binaries and [`SealedStores`] cannot drift.

use std::sync::Arc;
use std::time::Duration;

use bdp_core::consent::ConsentStateEraser;
use bdp_core::integration::instance::Quarantine;
use bdp_kv_store::{KvError, KvStore, NamespaceConfig};
use bdp_kv_store_inmemory::InMemoryBackend;
use bdp_kv_store_sql::sqlx::postgres::PgPoolOptions;
use bdp_kv_store_sql::SqlKvStore;
use tracing::info;

use crate::config::StoreConfig;

use crate::envelope::{EnvelopeConfig, EnvelopeKeyring, EnvelopeKvStore, EnvelopeRuntime};
use crate::{
    CommitmentStoreKv, ConsentStoreKv, Heartbeat, KvConsentEraser, KvEpochLedger, SnapshotStoreKv,
    SyncHeadStoreKv,
};

/// Consent records: the provider tokens (sealed).
pub const NS_CONSENT_RECORDS: &str = "consent_records";
/// Consents awaiting authorization, by their pending id (sealed).
pub const NS_PENDING_INDEX: &str = "pending_index";
/// Consents by provider reference (sealed).
pub const NS_PROVIDER_REF_INDEX: &str = "provider_ref_index";
/// Per-account transaction snapshots.
pub const NS_SNAPSHOTS: &str = "snapshots";
/// Per-account commitment tree states.
pub const NS_SYNC_STATE: &str = "sync_state";
/// Per-account sync heads.
pub const NS_SYNC_HEADS: &str = "sync_heads";
/// Instance heartbeats (RFC-0012).
pub const NS_INSTANCES: &str = "instances";
/// Store-wide metadata: the envelope epoch ledger (RFC-0014).
pub const NS_STORE_META: &str = "store_meta";

/// The namespaces [`wire_sealed_stores`] opens, in the order it opens them.
pub const NAMESPACES: [&str; 8] = [
    NS_CONSENT_RECORDS,
    NS_PENDING_INDEX,
    NS_PROVIDER_REF_INDEX,
    NS_SNAPSHOTS,
    NS_SYNC_STATE,
    NS_SYNC_HEADS,
    NS_INSTANCES,
    NS_STORE_META,
];

/// What [`wire_sealed_stores`] produced.
///
/// `S` is the backend's namespace handle, `State` the commitment tree state
/// type the commitment store is generic over.
pub struct SealedStores<S, State> {
    /// The consent store over the three sealed namespaces.
    pub consent_store: Arc<ConsentStoreKv<EnvelopeKvStore<S>>>,
    /// Per-account transaction snapshots.
    pub snapshot_store: Arc<SnapshotStoreKv<S>>,
    /// Per-account commitment tree states.
    pub commitment_store: Arc<CommitmentStoreKv<S, State>>,
    /// Per-account sync heads.
    pub head_store: Arc<SyncHeadStoreKv<S>>,
    /// The envelope keyring plus the sealed namespaces to re-wrap on
    /// rotation and the epoch ledger (RFC-0014).
    pub envelope: EnvelopeRuntime,
    /// Erases everything a consent left in the sync stores (RFC-0014).
    pub eraser: Arc<dyn ConsentStateEraser>,
    /// The instance heartbeat and its interval, when `heartbeat_secs > 0`;
    /// run it with `tokio::spawn(heartbeat.run(interval))` (RFC-0012).
    pub heartbeat: Option<(Heartbeat<S>, Duration)>,
}

impl<S: std::fmt::Debug, State> std::fmt::Debug for SealedStores<S, State> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SealedStores")
            .field(
                "heartbeat",
                &self.heartbeat.as_ref().map(|(_, every)| every),
            )
            .finish_non_exhaustive()
    }
}

/// Wire the domain stores over a backend.
///
/// `open` opens one namespace by name on the backend (`|n|
/// Ok(backend.namespace(n))` for the in-memory backend, `|n|
/// backend.namespace(n)` for SQL). The consent namespaces are wrapped in
/// the envelope under `keyring`, which the binary fills once its enclave
/// has booted. A heartbeat is built only when `heartbeat_secs > 0`.
pub fn wire_sealed_stores<S, State>(
    open: impl Fn(&str) -> Result<S, KvError>,
    keyring: &EnvelopeKeyring,
    envelope_config: EnvelopeConfig,
    quarantine: &Quarantine,
    heartbeat_secs: u32,
) -> Result<SealedStores<S, State>, KvError>
where
    S: KvStore + Clone + 'static,
{
    let sealed = |name: &str| -> Result<EnvelopeKvStore<S>, KvError> {
        Ok(EnvelopeKvStore::new(
            open(name)?,
            name,
            keyring.clone(),
            envelope_config,
        ))
    };
    let records = sealed(NS_CONSENT_RECORDS)?;
    let pending = sealed(NS_PENDING_INDEX)?;
    let provider_ref = sealed(NS_PROVIDER_REF_INDEX)?;
    let consent_store = Arc::new(ConsentStoreKv::new(
        records.clone(),
        pending.clone(),
        provider_ref.clone(),
    ));
    let envelope = EnvelopeRuntime::new(keyring.clone())
        .with_target(Arc::new(records))
        .with_target(Arc::new(pending))
        .with_target(Arc::new(provider_ref))
        .with_ledger(Arc::new(KvEpochLedger::new(open(NS_STORE_META)?)));
    let snapshot_store = Arc::new(SnapshotStoreKv::new(open(NS_SNAPSHOTS)?));
    let commitment_store = Arc::new(CommitmentStoreKv::<_, State>::new(open(NS_SYNC_STATE)?));
    let head_store = Arc::new(SyncHeadStoreKv::new(open(NS_SYNC_HEADS)?));
    let eraser: Arc<dyn ConsentStateEraser> = Arc::new(KvConsentEraser::new(
        open(NS_SNAPSHOTS)?,
        open(NS_SYNC_STATE)?,
        open(NS_SYNC_HEADS)?,
    ));
    let heartbeat = if heartbeat_secs > 0 {
        Some((
            Heartbeat::new(open(NS_INSTANCES)?, quarantine.clone()),
            Duration::from_secs(u64::from(heartbeat_secs)),
        ))
    } else {
        None
    };
    Ok(SealedStores {
        consent_store,
        snapshot_store,
        commitment_store,
        head_store,
        envelope,
        eraser,
        heartbeat,
    })
}

/// What a provider binary does once its stores are open.
///
/// [`open_stores_and_run`] opens whichever backend `store` selects, and the
/// namespace handle type differs between the two — so the binary's "now run
/// the server" step has to be generic over it. This trait is that step:
/// implement it on a struct holding whatever else `run_server` needs, and
/// its `run` is called with the wired stores.
pub trait RunWithStores {
    /// The commitment tree state type the commitment store holds.
    type State;

    /// Run the server over `stores`. Returns when the server does.
    fn run<S: KvStore + Clone + 'static>(
        self,
        stores: SealedStores<S, Self::State>,
    ) -> impl std::future::Future<Output = ()>;
}

/// Open the store backend `store` selects, wire the domain stores over it
/// and hand them to `run` — the boot step every provider binary performs.
///
/// `namespaces` is the backend's namespace set (a provider that never
/// diffs snapshots leaves that one out); it must cover what
/// [`wire_sealed_stores`] opens. The envelope keyring is created here and
/// travels inside [`SealedStores::envelope`], for the enclave to fill once
/// it has booted (RFC-0010).
///
/// Startup boundary: a backend that will not open is a startup failure, so
/// this panics with the operator-facing message rather than returning.
pub async fn open_stores_and_run<R: RunWithStores>(
    store: StoreConfig,
    namespaces: &[NamespaceConfig],
    envelope_config: EnvelopeConfig,
    quarantine: &Quarantine,
    heartbeat_secs: u32,
    run: R,
) {
    // RFC-0010: the consent namespaces are sealed under a key the enclave
    // derives once it has booted; the keyring is filled then.
    let keyring = EnvelopeKeyring::new();
    match store {
        StoreConfig::InMemory => {
            info!("Using in-memory stores (data will not persist across restarts)");
            let backend = InMemoryBackend::open(namespaces);
            let stores = wire_sealed_stores(
                |name| Ok(backend.namespace(name)),
                &keyring,
                envelope_config,
                quarantine,
                heartbeat_secs,
            )
            .expect("failed to open the in-memory store namespaces");
            run.run(stores).await;
        }
        StoreConfig::Sql {
            connection_string,
            sql,
        } => {
            info!(
                connection_string = %redact_connection_string(&connection_string),
                pool_size = sql.pool_size,
                "Using PostgreSQL stores"
            );
            let pool = PgPoolOptions::new()
                .max_connections(sql.pool_size)
                .idle_timeout(Duration::from_secs(sql.pool_idle_timeout))
                .connect(&connection_string)
                .await
                .expect("failed to connect to PostgreSQL");
            let backend = SqlKvStore::open(Arc::new(pool), namespaces)
                .await
                .expect("failed to initialize SQL store");
            let stores = wire_sealed_stores(
                |name| backend.namespace(name),
                &keyring,
                envelope_config,
                quarantine,
                heartbeat_secs,
            )
            .expect("failed to open the SQL store namespaces");
            run.run(stores).await;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wires_every_namespace_and_the_heartbeat_only_when_asked() {
        let configs: Vec<NamespaceConfig> = NAMESPACES
            .iter()
            .map(|n| NamespaceConfig::new(*n))
            .collect();
        let backend = InMemoryBackend::open(&configs);
        let keyring = EnvelopeKeyring::new();
        let config = EnvelopeConfig {
            enabled: true,
            accept_plaintext: false,
        };
        let quarantine = Quarantine::new();
        let with: SealedStores<_, ()> = wire_sealed_stores(
            |n| Ok(backend.namespace(n)),
            &keyring,
            config,
            &quarantine,
            5,
        )
        .expect("wired");
        assert_eq!(
            with.heartbeat.as_ref().map(|(_, every)| *every),
            Some(Duration::from_secs(5))
        );
        let without: SealedStores<_, ()> = wire_sealed_stores(
            |n| Ok(backend.namespace(n)),
            &keyring,
            config,
            &quarantine,
            0,
        )
        .expect("wired");
        assert!(without.heartbeat.is_none());
    }
}

/// A database connection string with the credentials between `://` and `@`
/// replaced, for logging.
pub fn redact_connection_string(s: &str) -> String {
    match (s.find("://"), s.rfind('@')) {
        (Some(scheme), Some(at)) if scheme + 3 < at => {
            format!("{}[REDACTED]@{}", &s[..scheme + 3], &s[at + 1..])
        }
        _ => s.to_string(),
    }
}

#[cfg(test)]
mod redact_tests {
    use super::redact_connection_string;

    #[test]
    fn credentials_are_redacted_and_the_rest_kept() {
        assert_eq!(
            redact_connection_string("postgresql://bdp:s3cret@postgres:5432/bdp"),
            "postgresql://[REDACTED]@postgres:5432/bdp"
        );
        assert_eq!(
            redact_connection_string("postgresql://postgres:5432/bdp"),
            "postgresql://postgres:5432/bdp"
        );
    }
}
