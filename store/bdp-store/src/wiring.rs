//! The store wiring every provider binary performs at boot, once, for
//! whichever backend `store` selects.
//!
//! A binary opens its backend (in-memory or SQL), then hands
//! [`wire_sealed_stores`] a way to open a namespace on it. What comes back
//! is the full set of domain stores the pipeline needs, every one over an
//! envelope-sealed namespace (RFC-0010, RFC-0014; the strategy per
//! namespace comes from `tee.store_envelope`): the consent store, the
//! snapshot, commitment and sync-head stores, the consent-state eraser
//! (RFC-0014) and, when enabled, the instance heartbeat (RFC-0012). The
//! namespace names are fixed here, so the binaries and [`SealedStores`]
//! cannot drift.

use std::borrow::Cow;
use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Duration;

use bdp_core::consent::ConsentStateEraser;
use bdp_core::integration::instance::Quarantine;
use bdp_kv_store::{KvError, KvStore, NamespaceConfig};
use bdp_kv_store_inmemory::InMemoryBackend;
use bdp_kv_store_sql::sqlx::postgres::{PgConnectOptions, PgPoolOptions};
use bdp_kv_store_sql::SqlKvStore;
use tracing::info;

use crate::config::StoreConfig;

use crate::envelope::{
    EnvelopeConfig, EnvelopeKeyring, EnvelopeKvStore, EnvelopeRuntime, SealStrategy,
};
use crate::{
    CommitmentStoreKv, ConsentStoreKv, Heartbeat, KvConsentEraser, SnapshotStoreKv, SyncHeadStoreKv,
};

/// Consent records: the provider tokens (sealed, `seed`).
pub const NS_CONSENT_RECORDS: &str = "consent_records";
/// Consents awaiting authorization, by their pending id (sealed, `seed`).
pub const NS_PENDING_INDEX: &str = "pending_index";
/// Consents by provider reference (sealed, `seed`).
pub const NS_PROVIDER_REF_INDEX: &str = "provider_ref_index";
/// Per-account transaction snapshots (sealed, `epoch`).
pub const NS_SNAPSHOTS: &str = "snapshots";
/// Per-account commitment tree states (sealed, `epoch`).
pub const NS_SYNC_STATE: &str = "sync_state";
/// Per-account sync heads (sealed, `seed`: losing one breaks the chain).
pub const NS_SYNC_HEADS: &str = "sync_heads";
/// Instance heartbeats (RFC-0012; plaintext).
pub const NS_INSTANCES: &str = "instances";
/// Certificate chains the central-bank reference sources presented, by the
/// SHA-256 of their end-entity certificate (RFC-0018; plaintext:
/// certificates are public documents, and the retrieval endpoint serves
/// them as such).
pub const NS_REFERENCE_CERTS: &str = "reference_certs";
/// Store-wide metadata: the epoch rows (RFC-0014), sealed under the wrap
/// key.
pub const NS_STORE_META: &str = crate::envelope::META_NAMESPACE;

/// The namespaces [`wire_sealed_stores`] opens, in the order it opens them.
pub const NAMESPACES: [&str; 9] = [
    NS_CONSENT_RECORDS,
    NS_PENDING_INDEX,
    NS_PROVIDER_REF_INDEX,
    NS_SNAPSHOTS,
    NS_SYNC_STATE,
    NS_SYNC_HEADS,
    NS_INSTANCES,
    NS_REFERENCE_CERTS,
    NS_STORE_META,
];

/// What [`wire_sealed_stores`] produced.
///
/// `S` is the backend's namespace handle, `State` the commitment tree state
/// type the commitment store is generic over.
pub struct SealedStores<S, State> {
    /// The consent store over the three consent namespaces.
    pub consent_store: Arc<ConsentStoreKv<EnvelopeKvStore<S>>>,
    /// Per-account transaction snapshots.
    pub snapshot_store: Arc<SnapshotStoreKv<EnvelopeKvStore<S>>>,
    /// Per-account commitment tree states.
    pub commitment_store: Arc<CommitmentStoreKv<EnvelopeKvStore<S>, State>>,
    /// Per-account sync heads.
    pub head_store: Arc<SyncHeadStoreKv<EnvelopeKvStore<S>>>,
    /// The envelope keyring and configuration, for the boot to install the
    /// enclave-derived keys into (RFC-0010, RFC-0014).
    pub envelope: EnvelopeRuntime,
    /// Erases everything a consent left in the sync stores (RFC-0014).
    pub eraser: Arc<dyn ConsentStateEraser>,
    /// The instance heartbeat and its interval, when `heartbeat_secs > 0`;
    /// run it with `tokio::spawn(heartbeat.run(interval))` (RFC-0012).
    pub heartbeat: Option<(Heartbeat<EnvelopeKvStore<S>>, Duration)>,
    /// The `reference_certs` namespace (RFC-0018): the certificate chains
    /// the reference sources presented, for `bdp_reference_rate::KvChainStore`
    /// and the `/tee/reference-certs/{leaf}` endpoint.
    pub reference_certs: EnvelopeKvStore<S>,
    /// The provider's own namespaces, by name: the `extra` list
    /// [`wire_sealed_stores`] was given, each sealed under `epoch`.
    pub extra: BTreeMap<String, EnvelopeKvStore<S>>,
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
/// backend.namespace(n)` for SQL). Every namespace is wrapped in the
/// envelope under `keyring` with the strategy `envelope_config` gives it;
/// the binary fills the keyring once its enclave has booted. A heartbeat
/// is built only when `heartbeat_secs > 0`.
///
/// `extra` names the provider's own namespaces, keyed `{consent_id}:…`:
/// they are erased with the consent and always sealed under `epoch`.
pub fn wire_sealed_stores<S, State>(
    open: impl Fn(&str) -> Result<S, KvError>,
    keyring: &EnvelopeKeyring,
    envelope_config: &EnvelopeConfig,
    quarantine: &Quarantine,
    heartbeat_secs: u32,
    extra: &[&str],
) -> Result<SealedStores<S, State>, KvError>
where
    S: KvStore + Clone + 'static,
{
    let known: Vec<&str> = NAMESPACES.iter().chain(extra).copied().collect();
    envelope_config.validate(&known).map_err(KvError::Backend)?;
    let mut envelope_config = envelope_config.clone();
    for &name in extra {
        let configured = envelope_config
            .namespaces
            .insert(name.to_string(), SealStrategy::Epoch);
        if configured.is_some_and(|strategy| strategy != SealStrategy::Epoch) {
            return Err(KvError::Backend(format!(
                "tee.store_envelope.namespaces: {name} is a provider namespace and is always \
                 epoch-sealed; remove it"
            )));
        }
    }
    // The epoch rows live in `store_meta`, sealed by the keyring itself.
    keyring.attach_meta(Arc::new(open(NS_STORE_META)?));
    let sealed = |name: &str| -> Result<EnvelopeKvStore<S>, KvError> {
        Ok(EnvelopeKvStore::new(
            open(name)?,
            name,
            keyring.clone(),
            envelope_config.strategy(name),
        ))
    };
    let extra = extra
        .iter()
        .map(|&name| Ok((name.to_string(), sealed(name)?)))
        .collect::<Result<BTreeMap<_, _>, KvError>>()?;
    let consent_store = Arc::new(ConsentStoreKv::new(
        sealed(NS_CONSENT_RECORDS)?,
        sealed(NS_PENDING_INDEX)?,
        sealed(NS_PROVIDER_REF_INDEX)?,
    ));
    let envelope = EnvelopeRuntime::new(keyring.clone(), envelope_config.clone());
    let snapshot_store = Arc::new(SnapshotStoreKv::new(sealed(NS_SNAPSHOTS)?));
    let commitment_store = Arc::new(CommitmentStoreKv::<_, State>::new(sealed(NS_SYNC_STATE)?));
    let head_store = Arc::new(SyncHeadStoreKv::new(sealed(NS_SYNC_HEADS)?));
    let eraser: Arc<dyn ConsentStateEraser> = Arc::new(KvConsentEraser::new(
        sealed(NS_SNAPSHOTS)?,
        sealed(NS_SYNC_STATE)?,
        sealed(NS_SYNC_HEADS)?,
        extra.values().cloned().collect(),
    ));
    let heartbeat = if heartbeat_secs > 0 {
        Some((
            Heartbeat::new(sealed(NS_INSTANCES)?, quarantine.clone()),
            Duration::from_secs(u64::from(heartbeat_secs)),
        ))
    } else {
        None
    };
    let reference_certs = sealed(NS_REFERENCE_CERTS)?;
    Ok(SealedStores {
        consent_store,
        snapshot_store,
        commitment_store,
        head_store,
        envelope,
        eraser,
        heartbeat,
        reference_certs,
        extra,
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
/// `extra` declares the provider's own namespaces: they are opened on the
/// backend too and wired as [`wire_sealed_stores`] describes.
///
/// Startup boundary: a backend that will not open is a startup failure, so
/// this panics with the operator-facing message rather than returning.
pub async fn open_stores_and_run<R: RunWithStores>(
    store: StoreConfig,
    namespaces: &[NamespaceConfig],
    extra: &[NamespaceConfig],
    envelope_config: EnvelopeConfig,
    quarantine: &Quarantine,
    heartbeat_secs: u32,
    run: R,
) {
    let namespaces: Vec<NamespaceConfig> = namespaces.iter().chain(extra).cloned().collect();
    let extra: Vec<&str> = extra.iter().map(|ns| ns.name.as_str()).collect();
    // RFC-0010: the namespaces are sealed under keys the enclave derives
    // once it has booted; the keyring is filled then.
    let keyring = EnvelopeKeyring::new();
    match store {
        StoreConfig::InMemory => {
            info!("Using in-memory stores (data will not persist across restarts)");
            let backend = InMemoryBackend::open(&namespaces);
            let stores = wire_sealed_stores(
                |name| Ok(backend.namespace(name)),
                &keyring,
                &envelope_config,
                quarantine,
                heartbeat_secs,
                &extra,
            )
            .expect("failed to open the in-memory store namespaces");
            run.run(stores).await;
        }
        StoreConfig::Sql {
            connection_string,
            sql,
        } => {
            let options = connection_string
                .parse()
                .expect("store.connection_string is not a PostgreSQL connection string");
            info!(
                host = %pg_host(&options),
                port = options.get_port(),
                database = options.get_database().unwrap_or_default(),
                pool_size = sql.pool_size,
                "Using PostgreSQL stores"
            );
            let pool = PgPoolOptions::new()
                .max_connections(sql.pool_size)
                .idle_timeout(Duration::from_secs(sql.pool_idle_timeout))
                .connect_with(options)
                .await
                .expect("failed to connect to PostgreSQL");
            let backend = SqlKvStore::open(Arc::new(pool), &namespaces)
                .await
                .expect("failed to initialize SQL store");
            let stores = wire_sealed_stores(
                |name| backend.namespace(name),
                &keyring,
                &envelope_config,
                quarantine,
                heartbeat_secs,
                &extra,
            )
            .expect("failed to open the SQL store namespaces");
            run.run(stores).await;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const EXTRA: &str = "provider_state";

    fn shared() -> Vec<NamespaceConfig> {
        NAMESPACES
            .iter()
            .map(|n| NamespaceConfig::new(*n))
            .collect()
    }

    fn backend() -> InMemoryBackend {
        let mut configs = shared();
        configs.push(NamespaceConfig::new(EXTRA));
        InMemoryBackend::open(&configs)
    }

    #[test]
    fn wires_every_namespace_and_the_heartbeat_only_when_asked() {
        let backend = backend();
        let keyring = EnvelopeKeyring::new();
        let config = EnvelopeConfig::default();
        let quarantine = Quarantine::new();
        let with: SealedStores<_, ()> = wire_sealed_stores(
            |n| Ok(backend.namespace(n)),
            &keyring,
            &config,
            &quarantine,
            5,
            &[],
        )
        .expect("wired");
        assert_eq!(
            with.heartbeat.as_ref().map(|(_, every)| *every),
            Some(Duration::from_secs(5))
        );
        assert!(with.extra.is_empty());
        let without: SealedStores<_, ()> = wire_sealed_stores(
            |n| Ok(backend.namespace(n)),
            &keyring,
            &config,
            &quarantine,
            0,
            &[],
        )
        .expect("wired");
        assert!(without.heartbeat.is_none());
        assert_eq!(
            without.reference_certs.strategy(),
            SealStrategy::None,
            "certificate chains are public and stored as such"
        );

        let mut bad = EnvelopeConfig::default();
        bad.namespaces.insert("typo".into(), SealStrategy::None);
        let err = wire_sealed_stores::<_, ()>(
            |n| Ok(backend.namespace(n)),
            &keyring,
            &bad,
            &quarantine,
            0,
            &[],
        )
        .err()
        .expect("refused")
        .to_string();
        assert!(err.contains("typo"), "{err}");
    }

    #[test]
    fn seals_an_extra_namespace_under_epoch_and_refuses_any_other_strategy() {
        let backend = backend();
        let keyring = EnvelopeKeyring::new();
        let quarantine = Quarantine::new();
        let wire = |config: &EnvelopeConfig| {
            wire_sealed_stores::<_, ()>(
                |n| Ok(backend.namespace(n)),
                &keyring,
                config,
                &quarantine,
                0,
                &[EXTRA],
            )
        };

        let mut config = EnvelopeConfig::default();
        let stores = wire(&config).expect("wired");
        assert_eq!(
            stores.extra.keys().collect::<Vec<_>>(),
            vec![EXTRA],
            "only the namespaces asked for"
        );
        assert_eq!(stores.extra[EXTRA].strategy(), SealStrategy::Epoch);
        assert_eq!(
            stores.envelope.config().strategy(EXTRA),
            SealStrategy::Epoch
        );

        config.namespaces.insert(EXTRA.into(), SealStrategy::Epoch);
        assert!(wire(&config).is_ok());

        for strategy in [SealStrategy::None, SealStrategy::Seed] {
            config.namespaces.insert(EXTRA.into(), strategy);
            let err = wire(&config).err().expect("refused").to_string();
            assert!(
                err.contains("provider_state is a provider namespace"),
                "{err}"
            );
        }
    }

    struct ExpectExtra;

    impl RunWithStores for ExpectExtra {
        type State = ();

        async fn run<S: KvStore + Clone + 'static>(self, stores: SealedStores<S, ()>) {
            assert_eq!(stores.extra.keys().collect::<Vec<_>>(), vec![EXTRA]);
        }
    }

    #[tokio::test]
    async fn opens_the_extra_namespaces_on_the_backend() {
        open_stores_and_run(
            StoreConfig::InMemory,
            &shared(),
            &[NamespaceConfig::new(EXTRA)],
            EnvelopeConfig::default(),
            &Quarantine::new(),
            0,
            ExpectExtra,
        )
        .await;
    }
}

/// The `host:port/database` a connection string names, for logging.
///
/// Parsed the way the pool parses it, so credentials in the user info or the
/// query (`?password=`) never reach the log; a string it cannot parse is not
/// shown at all.
pub fn redact_connection_string(s: &str) -> String {
    match s.parse::<PgConnectOptions>() {
        Ok(options) => format!(
            "{}:{}/{}",
            pg_host(&options),
            options.get_port(),
            options.get_database().unwrap_or_default()
        ),
        Err(_) => "[unparseable]".to_string(),
    }
}

/// The host `options` connects to: its Unix socket directory when it names
/// one, which the pool then uses instead of the host.
pub fn pg_host(options: &PgConnectOptions) -> Cow<'_, str> {
    options
        .get_socket()
        .map_or(Cow::Borrowed(options.get_host()), |socket| {
            socket.to_string_lossy()
        })
}

#[cfg(test)]
mod redact_tests {
    use super::redact_connection_string;

    #[test]
    fn only_host_port_and_database_are_kept() {
        assert_eq!(
            redact_connection_string("postgresql://bdp:s3cret@postgres:5432/bdp"),
            "postgres:5432/bdp"
        );
        assert_eq!(
            redact_connection_string("postgresql://postgres:5432/bdp"),
            "postgres:5432/bdp"
        );
        assert_eq!(
            redact_connection_string(
                "postgres://bdp@db.internal:6432/consents?sslmode=require&password=s3cret"
            ),
            "db.internal:6432/consents"
        );
        assert_eq!(
            redact_connection_string(
                "postgresql:///bdp?host=/run/postgresql&port=5433&password=s3cret"
            ),
            "/run/postgresql:5433/bdp"
        );
        assert_eq!(
            redact_connection_string("host=postgres user=bdp password=s3cret"),
            "[unparseable]"
        );
    }
}
