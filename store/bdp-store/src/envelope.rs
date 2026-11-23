//! Envelope encryption of the KV namespaces under enclave-derived keys
//! (RFC-0010 Stage 2; RFC-0014).
//!
//! Every value the store holds is sealed on `put` and opened on `get` /
//! `list_all`, so the backend, its backups and anyone with SQL access see
//! ciphertext only. Which key seals a namespace is its [`SealStrategy`],
//! chosen per namespace by `tee.store_envelope.namespaces`:
//!
//! - **`seed`** — the deployment key, `HKDF(enclave_seed, "bdp-store-kek-v1")`.
//!   Every attested instance derives it for as long as the enclave identity
//!   exists, so a record is readable for the life of the deployment.
//!   Consent records, their indexes and the sync heads.
//! - **`epoch`** — a random secret per UTC day, kept as a row of
//!   `store_meta` sealed under `HKDF(enclave_seed, "bdp-store-epoch-wrap-v1")`.
//!   Deleting the day's row erases everything sealed under it; the janitor
//!   keeps the last `epoch_retention_days`. Snapshots and tree states.
//! - **`none`** — plaintext. Instance heartbeats.
//!
//! The keys never touch the store: the enclave derives the two root keys
//! (`EnclaveOperations::derive_key`) and hands them to the store through
//! an [`EnvelopeKeyring`] once it has booted.
//!
//! # Record format (every class)
//!
//! ```text
//! dek        = random 32 bytes
//! wrap       = XChaCha20-Poly1305(kek, wrap_nonce, dek,   aad(ns, key, "wrap"))
//! ciphertext = XChaCha20-Poly1305(dek, nonce,      value, aad(ns, key, "payload"))
//! record     = "BDPENV1" ‖ kek_id(8) ‖ wrap_nonce(24) ‖ wrap(48) ‖ nonce(24) ‖ ciphertext
//! aad(ns, key, purpose) = u32le(len ns) ‖ ns ‖ u32le(len key) ‖ key ‖ purpose ‖ 0x01
//! ```
//!
//! The AAD binds each record to its namespace and key, so a ciphertext
//! copied to another key or namespace fails to open (design A4). `kek_id`
//! (`SHA-256(kek)[..8]`) names the key that wraps the record: the seed
//! key, or one day's epoch key. A reader looks it up; an id it does not
//! know is "erased" in an `epoch` namespace and "another deployment's key"
//! elsewhere.
//!
//! # Epoch rows
//!
//! `store_meta/epoch:<day>` holds day `d`'s secret (32 random bytes), sealed
//! with the format above under the wrap key. The first instance to seal
//! on a new day creates the row with a compare-and-swap at version 0; a
//! loser reads the winner's row. There is no ledger and no "current epoch"
//! agreement: every instance computes the day from its own clock, and two
//! instances disagreeing near midnight just means two live epochs, both
//! readable. At boot every row (at most the retention window) is opened
//! into memory, so reads never touch the store for a key.

use std::collections::{BTreeMap, HashMap};
use std::fmt;
use std::future::Future;
use std::pin::Pin;
use std::sync::{Arc, OnceLock, RwLock};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use rand_core::{OsRng, RngCore};
use sha2::{Digest, Sha256};

use bdp_kv_store::{CasOutcome, KvError, KvStore, Versioned};

/// The `EnclaveOperations::derive_key` label of the deployment (seed) key.
pub const STORE_KEK_LABEL: &[u8] = b"bdp-store-kek-v1";
/// The `EnclaveOperations::derive_key` label of the key the epoch rows are
/// sealed under.
pub const STORE_EPOCH_WRAP_LABEL: &[u8] = b"bdp-store-epoch-wrap-v1";
/// The namespace the epoch rows live in; the AAD of every epoch row.
pub const META_NAMESPACE: &str = "store_meta";
const EPOCH_KEY_PREFIX: &[u8] = b"epoch:";
const SECS_PER_DAY: u64 = 86_400;
/// How often the janitor prunes epoch rows past the retention window and
/// pre-creates the new day's row.
const JANITOR_EVERY: Duration = Duration::from_secs(3600);

/// Today's UTC day number (days since the Unix epoch).
pub fn today() -> u32 {
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    u32::try_from(secs / SECS_PER_DAY).unwrap_or(u32::MAX)
}

const MAGIC: &[u8; 7] = b"BDPENV1";
const VERSION: u8 = 1;
const KEK_ID_LEN: usize = 8;
const NONCE_LEN: usize = 24;
const DEK_LEN: usize = 32;
const TAG_LEN: usize = 16;
const WRAP_LEN: usize = DEK_LEN + TAG_LEN;
const HEADER_LEN: usize = MAGIC.len() + KEK_ID_LEN + NONCE_LEN + WRAP_LEN + NONCE_LEN;

// ── StoreKek ─────────────────────────────────────────────────────────────

/// A key-encryption key: the deployment key, the wrap key, or one day's
/// epoch key.
#[derive(Clone)]
pub struct StoreKek {
    key: [u8; 32],
    id: [u8; KEK_ID_LEN],
}

impl StoreKek {
    /// Wrap a 32-byte key. `id()` is `SHA-256(key)[..8]`.
    pub fn new(key: [u8; 32]) -> Self {
        let digest = Sha256::digest(key);
        let mut id = [0u8; KEK_ID_LEN];
        id.copy_from_slice(&digest[..KEK_ID_LEN]);
        Self { key, id }
    }

    /// Public identifier of this key, stored in every record.
    pub fn id(&self) -> [u8; KEK_ID_LEN] {
        self.id
    }
}

impl fmt::Debug for StoreKek {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("StoreKek")
            .field("id", &hex::encode(self.id))
            .field("key", &"[REDACTED]")
            .finish()
    }
}

// ── EnvelopeError ────────────────────────────────────────────────────────

/// Why a record could not be sealed or opened.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EnvelopeError {
    /// The enclave has not installed the keys yet.
    KeyNotInstalled,
    /// Keys were already installed under different ids.
    KeyAlreadyInstalled,
    /// A sealed record was read from a namespace configured `none`.
    Plaintext,
    /// The record is not a sealed record of this layout.
    Malformed(&'static str),
    /// The record was sealed under a key this deployment does not hold.
    WrongKek {
        record: [u8; KEK_ID_LEN],
        ours: [u8; KEK_ID_LEN],
    },
    /// Authentication failed: the record, its key or its namespace changed.
    Tampered,
    /// The record is sealed under an epoch whose row is gone (RFC-0014):
    /// erased.
    Erased { kek_id: [u8; KEK_ID_LEN] },
    /// The epoch rows could not be read, created or opened.
    Epoch(String),
}

impl fmt::Display for EnvelopeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::KeyNotInstalled => write!(f, "store envelope keys are not installed yet"),
            Self::KeyAlreadyInstalled => {
                write!(
                    f,
                    "store envelope keys are already installed under other ids"
                )
            }
            Self::Plaintext => write!(
                f,
                "a sealed record was read from a namespace configured as plaintext"
            ),
            Self::Malformed(what) => write!(f, "malformed sealed record: {what}"),
            Self::WrongKek { record, ours } => write!(
                f,
                "record sealed under key {} but this deployment's key is {}",
                hex::encode(record),
                hex::encode(ours)
            ),
            Self::Tampered => write!(f, "sealed record failed authentication"),
            Self::Erased { kek_id } => write!(
                f,
                "record sealed under epoch key {}, whose epoch is gone: erased",
                hex::encode(kek_id)
            ),
            Self::Epoch(why) => write!(f, "store envelope epoch: {why}"),
        }
    }
}

impl std::error::Error for EnvelopeError {}

impl From<EnvelopeError> for KvError {
    fn from(e: EnvelopeError) -> Self {
        KvError::Backend(format!("store envelope: {e}"))
    }
}

// ── seal / open ──────────────────────────────────────────────────────────

fn aad(namespace: &[u8], key: &[u8], purpose: &[u8]) -> Vec<u8> {
    // The wire format carries each length as a u32. A namespace or key beyond
    // 4 GiB cannot be encoded, and silently truncating the prefix would change
    // what the AAD binds — so saturate to a length that can never match a real
    // input, which fails the AEAD check rather than authenticating the wrong
    // bytes.
    let len_prefix = |n: usize| u32::try_from(n).unwrap_or(u32::MAX).to_le_bytes();

    let mut out = Vec::with_capacity(4 + namespace.len() + 4 + key.len() + purpose.len() + 1);
    out.extend_from_slice(&len_prefix(namespace.len()));
    out.extend_from_slice(namespace);
    out.extend_from_slice(&len_prefix(key.len()));
    out.extend_from_slice(key);
    out.extend_from_slice(purpose);
    out.push(VERSION);
    out
}

/// Whether `bytes` carry the envelope magic.
pub fn is_sealed(bytes: &[u8]) -> bool {
    bytes.starts_with(MAGIC)
}

/// Seal `value` for `(namespace, key)` under `kek`.
pub fn seal(kek: &StoreKek, namespace: &[u8], key: &[u8], value: &[u8]) -> Vec<u8> {
    let mut dek = [0u8; DEK_LEN];
    OsRng.fill_bytes(&mut dek);
    let mut wrap_nonce = [0u8; NONCE_LEN];
    OsRng.fill_bytes(&mut wrap_nonce);
    let mut nonce = [0u8; NONCE_LEN];
    OsRng.fill_bytes(&mut nonce);

    let wrap = XChaCha20Poly1305::new((&kek.key).into())
        .encrypt(
            &XNonce::from(wrap_nonce),
            Payload {
                msg: &dek,
                aad: &aad(namespace, key, b"wrap"),
            },
        )
        .expect("XChaCha20-Poly1305 encryption of 32 bytes cannot fail");
    let ciphertext = XChaCha20Poly1305::new((&dek).into())
        .encrypt(
            &XNonce::from(nonce),
            Payload {
                msg: value,
                aad: &aad(namespace, key, b"payload"),
            },
        )
        .expect("XChaCha20-Poly1305 encryption cannot fail");

    let mut out = Vec::with_capacity(HEADER_LEN + ciphertext.len());
    out.extend_from_slice(MAGIC);
    out.extend_from_slice(&kek.id);
    out.extend_from_slice(&wrap_nonce);
    out.extend_from_slice(&wrap);
    out.extend_from_slice(&nonce);
    out.extend_from_slice(&ciphertext);
    out
}

/// Open a sealed `record` stored at `(namespace, key)` under `kek`.
pub fn open(
    kek: &StoreKek,
    namespace: &[u8],
    key: &[u8],
    record: &[u8],
) -> Result<Vec<u8>, EnvelopeError> {
    if !is_sealed(record) {
        return Err(EnvelopeError::Malformed("missing magic"));
    }
    if record.len() < HEADER_LEN + TAG_LEN {
        return Err(EnvelopeError::Malformed("truncated header"));
    }
    let mut at = MAGIC.len();
    let mut take = |n: usize| {
        let s = &record[at..at + n];
        at += n;
        s
    };
    let kek_id = take(KEK_ID_LEN);
    if kek_id != kek.id {
        let mut r = [0u8; KEK_ID_LEN];
        r.copy_from_slice(kek_id);
        return Err(EnvelopeError::WrongKek {
            record: r,
            ours: kek.id,
        });
    }
    let wrap_nonce: [u8; NONCE_LEN] = take(NONCE_LEN).try_into().expect("sliced to length");
    let wrap = take(WRAP_LEN);
    let nonce: [u8; NONCE_LEN] = take(NONCE_LEN).try_into().expect("sliced to length");
    let ciphertext = &record[at..];

    let dek = XChaCha20Poly1305::new((&kek.key).into())
        .decrypt(
            &XNonce::from(wrap_nonce),
            Payload {
                msg: wrap,
                aad: &aad(namespace, key, b"wrap"),
            },
        )
        .map_err(|_| EnvelopeError::Tampered)?;
    let dek: [u8; DEK_LEN] = dek
        .as_slice()
        .try_into()
        .map_err(|_| EnvelopeError::Malformed("wrapped key length"))?;
    XChaCha20Poly1305::new((&dek).into())
        .decrypt(
            &XNonce::from(nonce),
            Payload {
                msg: ciphertext,
                aad: &aad(namespace, key, b"payload"),
            },
        )
        .map_err(|_| EnvelopeError::Tampered)
}

/// The `kek_id` a sealed record names, if it is a sealed record.
pub fn record_kek_id(record: &[u8]) -> Option<[u8; KEK_ID_LEN]> {
    if !is_sealed(record) || record.len() < MAGIC.len() + KEK_ID_LEN {
        return None;
    }
    let mut id = [0u8; KEK_ID_LEN];
    id.copy_from_slice(&record[MAGIC.len()..MAGIC.len() + KEK_ID_LEN]);
    Some(id)
}

// ── Configuration ────────────────────────────────────────────────────────

/// Which key seals a namespace's values.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum SealStrategy {
    /// Plaintext.
    None,
    /// The deployment key: readable for the life of the enclave identity.
    Seed,
    /// The day's epoch key: erased when the epoch row is dropped.
    Epoch,
}

/// The `tee.store_envelope` section.
///
/// `Default` is the sealed posture: every namespace sealed under its
/// default strategy ([`EnvelopeConfig::default_strategy`]) and epochs kept
/// for 60 days. Whether the envelope is on is **not** disclosed in the
/// runtime manifest (RFC-0010); verifiers cannot tell a sealed store from
/// a plaintext one.
#[derive(Debug, Clone, PartialEq, Eq, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EnvelopeConfig {
    /// How many days of epoch rows to keep. A row older than this is
    /// deleted by the janitor, which erases every record sealed under it.
    #[serde(default = "default_epoch_retention_days")]
    pub epoch_retention_days: u32,
    /// Per-namespace overrides of the default strategy. A namespace not
    /// named here uses [`EnvelopeConfig::default_strategy`].
    #[serde(default)]
    pub namespaces: BTreeMap<String, SealStrategy>,
}

fn default_epoch_retention_days() -> u32 {
    60
}

impl Default for EnvelopeConfig {
    fn default() -> Self {
        Self {
            epoch_retention_days: default_epoch_retention_days(),
            namespaces: BTreeMap::new(),
        }
    }
}

impl EnvelopeConfig {
    /// The strategy a namespace gets when the configuration does not name
    /// it: heartbeats are plaintext, the TTL-bounded sync namespaces are
    /// epoch-sealed, everything else (consents, their indexes, the sync
    /// heads) is sealed under the deployment key for good.
    pub fn default_strategy(namespace: &str) -> SealStrategy {
        match namespace {
            // Heartbeats carry no secret; the reference sources' certificate
            // chains are public documents served back out as PEM (RFC-0018).
            "instances" | "reference_certs" => SealStrategy::None,
            "snapshots" | "sync_state" => SealStrategy::Epoch,
            _ => SealStrategy::Seed,
        }
    }

    /// The strategy configured for `namespace`.
    pub fn strategy(&self, namespace: &str) -> SealStrategy {
        self.namespaces
            .get(namespace)
            .copied()
            .unwrap_or_else(|| Self::default_strategy(namespace))
    }

    /// Refuse a configuration naming a namespace the store does not open,
    /// or the metadata namespace (always sealed under the wrap key), or a
    /// zero retention.
    pub fn validate(&self, known: &[&str]) -> Result<(), String> {
        if self.epoch_retention_days == 0 {
            return Err("tee.store_envelope.epoch_retention_days must be at least 1".into());
        }
        for name in self.namespaces.keys() {
            if name == META_NAMESPACE {
                return Err(format!(
                    "tee.store_envelope.namespaces: {META_NAMESPACE} holds the epoch rows and is \
                     always sealed; remove it"
                ));
            }
            if !known.contains(&name.as_str()) {
                return Err(format!(
                    "tee.store_envelope.namespaces names an unknown namespace {name}; known: {}",
                    known.join(", ")
                ));
            }
        }
        Ok(())
    }
}

// ── MetaStore ────────────────────────────────────────────────────────────

type BoxFut<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// The epoch rows' store (`store_meta`), object-safe so the keyring is not
/// generic over the backend. Implemented for every [`KvStore`].
pub trait MetaStore: Send + Sync {
    fn read_row(&self, key: &[u8]) -> BoxFut<'_, Result<Option<Vec<u8>>, KvError>>;
    /// Insert only when the key is absent (`put_if_version(key, None, ..)`).
    fn insert_row(&self, key: &[u8], value: &[u8]) -> BoxFut<'_, Result<CasOutcome, KvError>>;
    fn list_rows(&self, prefix: &[u8]) -> BoxFut<'_, Result<Vec<Vec<u8>>, KvError>>;
    fn delete_row(&self, key: &[u8]) -> BoxFut<'_, Result<(), KvError>>;
}

impl<S: KvStore> MetaStore for S {
    fn read_row(&self, key: &[u8]) -> BoxFut<'_, Result<Option<Vec<u8>>, KvError>> {
        let key = key.to_vec();
        Box::pin(async move { self.get(&key).await })
    }

    fn insert_row(&self, key: &[u8], value: &[u8]) -> BoxFut<'_, Result<CasOutcome, KvError>> {
        let key = key.to_vec();
        let value = value.to_vec();
        Box::pin(async move { self.put_if_version(&key, None, &value).await })
    }

    fn list_rows(&self, prefix: &[u8]) -> BoxFut<'_, Result<Vec<Vec<u8>>, KvError>> {
        let prefix = prefix.to_vec();
        Box::pin(async move { self.list_keys_with_prefix(&prefix).await })
    }

    fn delete_row(&self, key: &[u8]) -> BoxFut<'_, Result<(), KvError>> {
        let key = key.to_vec();
        Box::pin(async move { self.delete(&key).await })
    }
}

fn epoch_row_key(day: u32) -> Vec<u8> {
    let mut key = EPOCH_KEY_PREFIX.to_vec();
    key.extend_from_slice(day.to_string().as_bytes());
    key
}

fn epoch_row_day(key: &[u8]) -> Option<u32> {
    std::str::from_utf8(key.strip_prefix(EPOCH_KEY_PREFIX)?)
        .ok()?
        .parse()
        .ok()
}

// ── EnvelopeKeyring ──────────────────────────────────────────────────────

struct Keys {
    seed: StoreKek,
    wrap: StoreKek,
}

/// The epoch keys held in memory: at most the retention window's worth.
#[derive(Default)]
struct Epochs {
    by_day: HashMap<u32, StoreKek>,
    day_by_id: HashMap<[u8; KEK_ID_LEN], u32>,
}

struct Inner {
    keys: OnceLock<Keys>,
    meta: OnceLock<Arc<dyn MetaStore>>,
    epochs: RwLock<Epochs>,
    clock: Box<dyn Fn() -> u32 + Send + Sync>,
}

/// Holder of the store keys, filled in once the enclave has booted.
///
/// The stores are constructed before the enclave (they do not depend on
/// it); the binary creates a keyring, hands clones to every
/// [`EnvelopeKvStore`], attaches the `store_meta` namespace, and installs
/// the derived keys after `build_enclave`. Reads and writes before that
/// fail with [`EnvelopeError::KeyNotInstalled`].
#[derive(Clone)]
pub struct EnvelopeKeyring(Arc<Inner>);

impl Default for EnvelopeKeyring {
    fn default() -> Self {
        Self::new()
    }
}

impl fmt::Debug for EnvelopeKeyring {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // Ids and days, never keys.
        f.debug_struct("EnvelopeKeyring")
            .field("kek_id", &self.kek_id().map(hex::encode))
            .field("epochs", &self.loaded_epochs())
            .finish()
    }
}

impl EnvelopeKeyring {
    /// An empty keyring on the system clock.
    pub fn new() -> Self {
        Self::with_clock(today)
    }

    /// An empty keyring whose "today" is `clock()` (tests).
    pub fn with_clock(clock: impl Fn() -> u32 + Send + Sync + 'static) -> Self {
        Self(Arc::new(Inner {
            keys: OnceLock::new(),
            meta: OnceLock::new(),
            epochs: RwLock::new(Epochs::default()),
            clock: Box::new(clock),
        }))
    }

    /// A keyring with `seed` and `wrap` already installed.
    pub fn with_keys(seed: StoreKek, wrap: StoreKek) -> Self {
        let ring = Self::new();
        ring.install(seed, wrap).expect("fresh keyring");
        ring
    }

    /// The namespace the epoch rows live in. Attached once by the wiring;
    /// a second call is ignored.
    pub fn attach_meta(&self, meta: Arc<dyn MetaStore>) {
        let _ = self.0.meta.set(meta);
    }

    /// Install the deployment key and the wrap key. Installing the same
    /// keys twice is a no-op; different ones are refused.
    pub fn install(&self, seed: StoreKek, wrap: StoreKek) -> Result<(), EnvelopeError> {
        let (seed_id, wrap_id) = (seed.id, wrap.id);
        let installed = self.0.keys.get_or_init(|| Keys { seed, wrap });
        if installed.seed.id == seed_id && installed.wrap.id == wrap_id {
            Ok(())
        } else {
            Err(EnvelopeError::KeyAlreadyInstalled)
        }
    }

    /// The deployment key's id, if installed.
    pub fn kek_id(&self) -> Option<[u8; KEK_ID_LEN]> {
        self.0.keys.get().map(|k| k.seed.id)
    }

    /// Today's day number on this keyring's clock.
    pub fn today(&self) -> u32 {
        (self.0.clock)()
    }

    /// The days whose epoch keys are in memory, sorted.
    pub fn loaded_epochs(&self) -> Vec<u32> {
        let mut days: Vec<u32> = self.epochs().by_day.keys().copied().collect();
        days.sort_unstable();
        days
    }

    fn keys(&self) -> Result<&Keys, EnvelopeError> {
        self.0.keys.get().ok_or(EnvelopeError::KeyNotInstalled)
    }

    fn meta(&self) -> Result<&Arc<dyn MetaStore>, EnvelopeError> {
        self.0.meta.get().ok_or_else(|| {
            EnvelopeError::Epoch(format!(
                "no {META_NAMESPACE} namespace attached; epoch keys need one"
            ))
        })
    }

    fn epochs(&self) -> std::sync::RwLockReadGuard<'_, Epochs> {
        self.0
            .epochs
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    fn epochs_mut(&self) -> std::sync::RwLockWriteGuard<'_, Epochs> {
        self.0
            .epochs
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    fn epoch_for_day(&self, day: u32) -> Option<StoreKek> {
        self.epochs().by_day.get(&day).cloned()
    }

    fn remember(&self, day: u32, kek: StoreKek) {
        let mut epochs = self.epochs_mut();
        epochs.day_by_id.insert(kek.id, day);
        epochs.by_day.insert(day, kek);
    }

    fn forget(&self, day: u32) {
        let mut epochs = self.epochs_mut();
        if let Some(kek) = epochs.by_day.remove(&day) {
            epochs.day_by_id.remove(&kek.id);
        }
    }

    /// The key `kek_id` names, if this keyring holds it.
    fn lookup(&self, kek_id: &[u8; KEK_ID_LEN]) -> Option<StoreKek> {
        if let Ok(keys) = self.keys() {
            if keys.seed.id == *kek_id {
                return Some(keys.seed.clone());
            }
        }
        let epochs = self.epochs();
        let day = epochs.day_by_id.get(kek_id)?;
        epochs.by_day.get(day).cloned()
    }

    /// Open an epoch row under the wrap key; a row another deployment's
    /// key sealed is named as such rather than reported as tampered.
    fn open_epoch_row(&self, key: &[u8], row: &[u8]) -> Result<StoreKek, EnvelopeError> {
        let keys = self.keys()?;
        let secret =
            open(&keys.wrap, META_NAMESPACE.as_bytes(), key, row).map_err(|e| match e {
                EnvelopeError::WrongKek { record, ours } => EnvelopeError::Epoch(format!(
                "{} is sealed under wrap key {} but this deployment's is {}: the enclave identity \
                 changed, or this store belongs to another deployment",
                String::from_utf8_lossy(key),
                hex::encode(record),
                hex::encode(ours)
            )),
                other => EnvelopeError::Epoch(format!(
                    "{} does not open: {other}",
                    String::from_utf8_lossy(key)
                )),
            })?;
        let secret: [u8; 32] = secret
            .as_slice()
            .try_into()
            .map_err(|_| EnvelopeError::Epoch("epoch secret is not 32 bytes".into()))?;
        Ok(StoreKek::new(secret))
    }

    /// Load every epoch row into memory; returns the days now held.
    pub async fn load_epochs(&self) -> Result<Vec<u32>, EnvelopeError> {
        let meta = self.meta()?;
        let kv = |e: KvError| EnvelopeError::Epoch(e.to_string());
        for key in meta.list_rows(EPOCH_KEY_PREFIX).await.map_err(kv)? {
            let Some(day) = epoch_row_day(&key) else {
                tracing::warn!(key = %String::from_utf8_lossy(&key), "ignoring an epoch row with an unreadable key");
                continue;
            };
            if self.epoch_for_day(day).is_some() {
                continue;
            }
            // Deleted between the listing and the read: nothing to hold.
            let Some(row) = meta.read_row(&key).await.map_err(kv)? else {
                continue;
            };
            self.remember(day, self.open_epoch_row(&key, &row)?);
        }
        Ok(self.loaded_epochs())
    }

    /// The epoch key of `day`, creating the day's row if none exists yet.
    pub async fn epoch_kek(&self, day: u32) -> Result<StoreKek, EnvelopeError> {
        if let Some(kek) = self.epoch_for_day(day) {
            return Ok(kek);
        }
        let meta = self.meta()?;
        let keys = self.keys()?;
        let kv = |e: KvError| EnvelopeError::Epoch(e.to_string());
        let key = epoch_row_key(day);
        let mut secret = [0u8; 32];
        OsRng.fill_bytes(&mut secret);
        let sealed = seal(&keys.wrap, META_NAMESPACE.as_bytes(), &key, &secret);
        // First writer wins; a loser opens the winner's row.
        let row = match meta.insert_row(&key, &sealed).await.map_err(kv)? {
            CasOutcome::Stored { .. } => {
                tracing::info!(day, "store envelope: epoch created");
                sealed
            }
            CasOutcome::Conflict {
                current: Some(Versioned { value, .. }),
            } => value,
            CasOutcome::Conflict { current: None } => {
                meta.read_row(&key).await.map_err(kv)?.ok_or_else(|| {
                    EnvelopeError::Epoch(format!("epoch {day} vanished while being created"))
                })?
            }
        };
        let kek = self.open_epoch_row(&key, &row)?;
        self.remember(day, kek.clone());
        Ok(kek)
    }

    /// Delete the epoch rows older than `retention_days` before today and
    /// forget their keys; returns the days removed. Every record sealed
    /// under a removed day is erased from this moment (RFC-0014).
    pub async fn prune_epochs(&self, retention_days: u32) -> Result<Vec<u32>, EnvelopeError> {
        let meta = self.meta()?;
        let kv = |e: KvError| EnvelopeError::Epoch(e.to_string());
        let cutoff = self.today().saturating_sub(retention_days);
        let mut removed = Vec::new();
        for key in meta.list_rows(EPOCH_KEY_PREFIX).await.map_err(kv)? {
            let Some(day) = epoch_row_day(&key) else {
                continue;
            };
            if day < cutoff {
                meta.delete_row(&key).await.map_err(kv)?;
                self.forget(day);
                removed.push(day);
            }
        }
        removed.sort_unstable();
        Ok(removed)
    }

    /// Seal `value` for `(namespace, key)` the way `strategy` says.
    pub async fn seal(
        &self,
        namespace: &[u8],
        key: &[u8],
        value: &[u8],
        strategy: SealStrategy,
    ) -> Result<Vec<u8>, EnvelopeError> {
        match strategy {
            SealStrategy::None => Ok(value.to_vec()),
            SealStrategy::Seed => Ok(seal(&self.keys()?.seed, namespace, key, value)),
            SealStrategy::Epoch => {
                let kek = self.epoch_kek(self.today()).await?;
                Ok(seal(&kek, namespace, key, value))
            }
        }
    }

    /// Open `record` under whichever key sealed it. An unknown key id is
    /// [`EnvelopeError::Erased`] in an `epoch` namespace and
    /// [`EnvelopeError::WrongKek`] elsewhere.
    pub async fn open(
        &self,
        namespace: &[u8],
        key: &[u8],
        record: &[u8],
        strategy: SealStrategy,
    ) -> Result<Vec<u8>, EnvelopeError> {
        let id = record_kek_id(record).ok_or(EnvelopeError::Malformed("missing magic"))?;
        let ours = self.keys()?.seed.id;
        if let Some(kek) = self.lookup(&id) {
            return open(&kek, namespace, key, record);
        }
        // An epoch another instance created since this one loaded its
        // rows. ponytail: a read of a truly erased row lists the epoch
        // rows once more (at most the retention window's worth); such rows
        // expire on their namespace TTL, so this stays rare.
        if self.0.meta.get().is_some() {
            self.load_epochs().await?;
            if let Some(kek) = self.lookup(&id) {
                return open(&kek, namespace, key, record);
            }
        }
        match strategy {
            SealStrategy::Epoch => Err(EnvelopeError::Erased { kek_id: id }),
            _ => Err(EnvelopeError::WrongKek { record: id, ours }),
        }
    }
}

// ── EnvelopeKvStore ──────────────────────────────────────────────────────

/// A [`KvStore`] whose values are sealed at rest under one
/// [`SealStrategy`].
///
/// Only values are sealed: keys (the lookup identifiers) stay plaintext in
/// the backend, and `delete` is a pass-through to the inner store. The
/// AAD binds the namespace name given to [`EnvelopeKvStore::new`], so a
/// record moved to another namespace does not open.
#[derive(Clone)]
pub struct EnvelopeKvStore<S> {
    inner: S,
    namespace: Vec<u8>,
    keyring: EnvelopeKeyring,
    strategy: SealStrategy,
}

impl<S> fmt::Debug for EnvelopeKvStore<S> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("EnvelopeKvStore")
            .field("namespace", &String::from_utf8_lossy(&self.namespace))
            .field("strategy", &self.strategy)
            .finish_non_exhaustive()
    }
}

impl<S> EnvelopeKvStore<S> {
    /// Wrap `inner`, the backend's namespace called `namespace`.
    pub fn new(
        inner: S,
        namespace: impl AsRef<[u8]>,
        keyring: EnvelopeKeyring,
        strategy: SealStrategy,
    ) -> Self {
        Self {
            inner,
            namespace: namespace.as_ref().to_vec(),
            keyring,
            strategy,
        }
    }

    /// The namespace name this store seals for.
    pub fn namespace(&self) -> &[u8] {
        &self.namespace
    }

    /// How this namespace's values are sealed.
    pub fn strategy(&self) -> SealStrategy {
        self.strategy
    }

    /// The wrapped store (what the backend actually holds).
    pub fn inner(&self) -> &S {
        &self.inner
    }

    async fn encode(&self, key: &[u8], value: &[u8]) -> Result<Vec<u8>, EnvelopeError> {
        self.keyring
            .seal(&self.namespace, key, value, self.strategy)
            .await
    }

    async fn decode(&self, key: &[u8], stored: Vec<u8>) -> Result<Vec<u8>, EnvelopeError> {
        if self.strategy == SealStrategy::None {
            return if is_sealed(&stored) {
                Err(EnvelopeError::Plaintext)
            } else {
                Ok(stored)
            };
        }
        if !is_sealed(&stored) {
            return Err(EnvelopeError::Malformed("missing the BDPENV1 envelope"));
        }
        self.keyring
            .open(&self.namespace, key, &stored, self.strategy)
            .await
    }

    /// Like `decode`, with an erased record read as absent: its epoch is
    /// gone by policy, so the caller sees a missing row (a fresh load), not
    /// a broken store.
    async fn decode_or_absent(
        &self,
        key: &[u8],
        stored: Vec<u8>,
    ) -> Result<Option<Vec<u8>>, KvError> {
        match self.decode(key, stored).await {
            Ok(value) => Ok(Some(value)),
            Err(EnvelopeError::Erased { kek_id }) => {
                tracing::warn!(
                    namespace = %String::from_utf8_lossy(&self.namespace),
                    key = %String::from_utf8_lossy(key),
                    kek_id = %hex::encode(kek_id),
                    "record sealed under an erased epoch: reading it as absent"
                );
                Ok(None)
            }
            Err(e) => Err(e.into()),
        }
    }
}

impl<S: KvStore> KvStore for EnvelopeKvStore<S> {
    async fn get(&self, key: &[u8]) -> Result<Option<Vec<u8>>, KvError> {
        match self.inner.get(key).await? {
            Some(stored) => self.decode_or_absent(key, stored).await,
            None => Ok(None),
        }
    }

    async fn put(&self, key: &[u8], value: &[u8]) -> Result<(), KvError> {
        let stored = self.encode(key, value).await?;
        self.inner.put(key, &stored).await
    }

    async fn delete(&self, key: &[u8]) -> Result<(), KvError> {
        self.inner.delete(key).await
    }

    async fn list_all(&self) -> Result<Vec<(Vec<u8>, Vec<u8>)>, KvError> {
        let mut out = Vec::new();
        let mut erased = 0usize;
        for (key, stored) in self.inner.list_all().await? {
            match self.decode(&key, stored).await {
                Ok(value) => out.push((key, value)),
                // Erased by definition; it must not wedge every scan of
                // the namespace. The row goes with its TTL.
                Err(EnvelopeError::Erased { .. }) => erased += 1,
                Err(e) => return Err(e.into()),
            }
        }
        if erased > 0 {
            tracing::warn!(
                namespace = %String::from_utf8_lossy(&self.namespace),
                erased,
                "skipped records sealed under an erased epoch"
            );
        }
        Ok(out)
    }

    /// Keys are stored in the clear (they are the AAD); no decryption.
    async fn list_keys_with_prefix(&self, prefix: &[u8]) -> Result<Vec<Vec<u8>>, KvError> {
        self.inner.list_keys_with_prefix(prefix).await
    }

    async fn get_versioned(&self, key: &[u8]) -> Result<Option<Versioned>, KvError> {
        match self.inner.get_versioned(key).await? {
            Some(Versioned { value, version }) => Ok(self
                .decode_or_absent(key, value)
                .await?
                .map(|value| Versioned { value, version })),
            None => Ok(None),
        }
    }

    async fn put_if_version(
        &self,
        key: &[u8],
        expected: Option<u64>,
        value: &[u8],
    ) -> Result<CasOutcome, KvError> {
        let stored = self.encode(key, value).await?;
        match self.inner.put_if_version(key, expected, &stored).await? {
            CasOutcome::Conflict {
                current:
                    Some(Versioned {
                        value: held,
                        version,
                    }),
            } => match self.decode_or_absent(key, held).await? {
                Some(value) => Ok(CasOutcome::Conflict {
                    current: Some(Versioned { value, version }),
                }),
                // An erased record reads as absent, so a write that expected
                // absence replaces it.
                None if expected.is_none() => {
                    match self
                        .inner
                        .put_if_version(key, Some(version), &stored)
                        .await?
                    {
                        replaced @ CasOutcome::Stored { .. } => Ok(replaced),
                        CasOutcome::Conflict { .. } => Ok(CasOutcome::Conflict { current: None }),
                    }
                }
                None => Ok(CasOutcome::Conflict { current: None }),
            },
            other => Ok(other),
        }
    }
}

// ── EnvelopeRuntime ──────────────────────────────────────────────────────

/// What a binary hands `boot_tee`: the keyring the stores were built with
/// and the envelope configuration, so the boot can install the keys and
/// start the epoch janitor.
#[derive(Clone, Debug)]
pub struct EnvelopeRuntime {
    pub keyring: EnvelopeKeyring,
    config: EnvelopeConfig,
}

/// Outcome of [`EnvelopeRuntime::activate`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Activation {
    /// Today's day number: the epoch new `epoch` writes are sealed under.
    pub today: u32,
    /// The epoch days held in memory after loading and pruning.
    pub epochs: Vec<u32>,
    /// The epoch days this boot pruned (erased).
    pub pruned: Vec<u32>,
}

impl EnvelopeRuntime {
    pub fn new(keyring: EnvelopeKeyring, config: EnvelopeConfig) -> Self {
        Self { keyring, config }
    }

    /// The envelope configuration the stores were wired with.
    pub fn config(&self) -> &EnvelopeConfig {
        &self.config
    }

    /// Install the enclave-derived keys, load the epoch rows, make sure
    /// today's exists, prune the ones past retention, and start the hourly
    /// janitor that keeps doing the last two.
    pub async fn activate(
        &self,
        seed: StoreKek,
        wrap: StoreKek,
    ) -> Result<Activation, EnvelopeError> {
        self.keyring.install(seed, wrap)?;
        self.keyring.load_epochs().await?;
        let today = self.keyring.today();
        self.keyring.epoch_kek(today).await?;
        let retention = self.config.epoch_retention_days;
        let pruned = self.keyring.prune_epochs(retention).await?;
        let epochs = self.keyring.loaded_epochs();
        let keyring = self.keyring.clone();
        tokio::spawn(async move {
            let mut every = tokio::time::interval(JANITOR_EVERY);
            every.tick().await;
            loop {
                every.tick().await;
                match keyring.prune_epochs(retention).await {
                    Ok(days) if !days.is_empty() => {
                        tracing::info!(?days, "store envelope: epochs past retention erased")
                    }
                    Ok(_) => {}
                    Err(e) => tracing::warn!(error = %e, "store envelope: epoch prune failed"),
                }
                if let Err(e) = keyring.epoch_kek(keyring.today()).await {
                    tracing::warn!(error = %e, "store envelope: could not prepare today's epoch");
                }
            }
        });
        Ok(Activation {
            today,
            epochs,
            pruned,
        })
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicU32, Ordering};

    use super::*;
    use bdp_kv_store::test_utils;
    use bdp_kv_store::NamespaceConfig;
    use bdp_kv_store_inmemory::{InMemoryBackend, InMemoryNamespace};

    fn kek(byte: u8) -> StoreKek {
        StoreKek::new([byte; 32])
    }

    #[test]
    fn test_seal_open_roundtrip_and_layout() {
        let k = kek(1);
        let record = seal(&k, b"consent_records", b"c-1", b"token");
        assert!(is_sealed(&record));
        assert_eq!(record.len(), HEADER_LEN + 5 + TAG_LEN);
        assert_eq!(&record[7..15], &k.id());
        assert_eq!(
            open(&k, b"consent_records", b"c-1", &record).unwrap(),
            b"token"
        );
        // Fresh DEK and nonces every time.
        assert_ne!(seal(&k, b"ns", b"k", b"v"), seal(&k, b"ns", b"k", b"v"));
    }

    #[test]
    fn test_open_distinguishes_failures() {
        let k = kek(1);
        let record = seal(&k, b"ns", b"key", b"value");

        assert_eq!(
            open(&k, b"ns", b"other-key", &record),
            Err(EnvelopeError::Tampered)
        );
        assert_eq!(
            open(&k, b"other-ns", b"key", &record),
            Err(EnvelopeError::Tampered)
        );
        let mut flipped_ct = record.clone();
        *flipped_ct.last_mut().unwrap() ^= 1;
        assert_eq!(
            open(&k, b"ns", b"key", &flipped_ct),
            Err(EnvelopeError::Tampered)
        );
        let mut flipped_wrap = record.clone();
        flipped_wrap[7 + 8 + 24 + 3] ^= 1;
        assert_eq!(
            open(&k, b"ns", b"key", &flipped_wrap),
            Err(EnvelopeError::Tampered)
        );
        let other = kek(2);
        assert_eq!(
            open(&other, b"ns", b"key", &record),
            Err(EnvelopeError::WrongKek {
                record: k.id(),
                ours: other.id()
            })
        );
        assert_eq!(
            open(&k, b"ns", b"key", &record[..HEADER_LEN]),
            Err(EnvelopeError::Malformed("truncated header"))
        );
        assert_eq!(
            open(&k, b"ns", b"key", b"plaintext"),
            Err(EnvelopeError::Malformed("missing magic"))
        );
        assert!(!is_sealed(b"plaintext"));
    }

    #[test]
    fn test_keyring_install_semantics() {
        let ring = EnvelopeKeyring::new();
        assert_eq!(ring.kek_id(), None);
        assert!(ring.install(kek(1), kek(9)).is_ok());
        assert!(ring.install(kek(1), kek(9)).is_ok());
        assert_eq!(
            ring.install(kek(2), kek(9)),
            Err(EnvelopeError::KeyAlreadyInstalled)
        );
        assert_eq!(ring.kek_id(), Some(kek(1).id()));
        assert!(!format!("{:?}", kek(1)).contains("01010101"));
        assert!(!format!("{ring:?}").contains("01010101"));
    }

    #[test]
    fn test_config_strategies_and_validation() {
        let cfg = EnvelopeConfig::default();
        assert_eq!(cfg.epoch_retention_days, 60);
        assert_eq!(cfg.strategy("consent_records"), SealStrategy::Seed);
        assert_eq!(cfg.strategy("sync_heads"), SealStrategy::Seed);
        assert_eq!(cfg.strategy("snapshots"), SealStrategy::Epoch);
        assert_eq!(cfg.strategy("sync_state"), SealStrategy::Epoch);
        assert_eq!(cfg.strategy("instances"), SealStrategy::None);
        let known = ["consent_records", "snapshots", "instances"];
        assert_eq!(cfg.validate(&known), Ok(()));

        let mut cfg = EnvelopeConfig::default();
        cfg.namespaces
            .insert("snapshots".into(), SealStrategy::Seed);
        assert_eq!(cfg.strategy("snapshots"), SealStrategy::Seed);
        assert_eq!(cfg.strategy("sync_state"), SealStrategy::Epoch);
        assert_eq!(cfg.validate(&known), Ok(()));

        cfg.namespaces.insert("typo".into(), SealStrategy::None);
        assert!(cfg.validate(&known).unwrap_err().contains("typo"));
        cfg.namespaces.remove("typo");
        cfg.namespaces
            .insert(META_NAMESPACE.into(), SealStrategy::None);
        assert!(cfg.validate(&known).unwrap_err().contains("always sealed"));
        cfg.namespaces.remove(META_NAMESPACE);
        cfg.epoch_retention_days = 0;
        assert!(cfg
            .validate(&known)
            .unwrap_err()
            .contains("epoch_retention_days"));
    }

    #[test]
    fn test_config_deserializes_the_documented_shape() {
        let cfg: EnvelopeConfig = serde_json::from_str(
            r#"{"epoch_retention_days": 30, "namespaces": {"instances": "none", "sync_heads": "epoch"}}"#,
        )
        .unwrap();
        assert_eq!(cfg.epoch_retention_days, 30);
        assert_eq!(cfg.strategy("instances"), SealStrategy::None);
        assert_eq!(cfg.strategy("sync_heads"), SealStrategy::Epoch);
        assert_eq!(cfg.strategy("consent_records"), SealStrategy::Seed);
        let empty: EnvelopeConfig = serde_json::from_str("{}").unwrap();
        assert_eq!(empty, EnvelopeConfig::default());
        assert!(serde_json::from_str::<EnvelopeConfig>(r#"{"enabled": true}"#).is_err());
    }

    // ── Stores ─────────────────────────────────────────────────────────

    /// A backend with a records namespace and the epoch rows' namespace.
    fn backend() -> InMemoryBackend {
        InMemoryBackend::open(&[
            NamespaceConfig::new("records"),
            NamespaceConfig::new(META_NAMESPACE),
        ])
    }

    /// A keyring on a settable clock, keys installed, meta attached.
    fn ring_at(backend: &InMemoryBackend, day: &Arc<AtomicU32>) -> EnvelopeKeyring {
        let clock = Arc::clone(day);
        let ring = EnvelopeKeyring::with_clock(move || clock.load(Ordering::SeqCst));
        ring.install(kek(1), kek(9)).unwrap();
        ring.attach_meta(Arc::new(backend.namespace(META_NAMESPACE)));
        ring
    }

    fn day(n: u32) -> Arc<AtomicU32> {
        Arc::new(AtomicU32::new(n))
    }

    fn sealed(
        backend: &InMemoryBackend,
        ring: EnvelopeKeyring,
        strategy: SealStrategy,
    ) -> EnvelopeKvStore<InMemoryNamespace> {
        EnvelopeKvStore::new(backend.namespace("records"), "records", ring, strategy)
    }

    async fn contract(strategy: SealStrategy) {
        // A fresh backend per contract, like the backends' own suites.
        let s = || {
            let b = backend();
            sealed(&b, ring_at(&b, &day(100)), strategy)
        };
        test_utils::test_basic_roundtrip(&s()).await;
        test_utils::test_get_missing_returns_none(&s()).await;
        test_utils::test_put_overwrites(&s()).await;
        test_utils::test_delete(&s()).await;
        test_utils::test_delete_missing_is_noop(&s()).await;
        test_utils::test_list_all(&s()).await;
        test_utils::test_list_all_empty(&s()).await;
        test_utils::test_cas_insert_only_when_absent(&s()).await;
        test_utils::test_cas_update_requires_current_version(&s()).await;
        test_utils::test_plain_put_bumps_version(&s()).await;
    }

    #[tokio::test]
    async fn test_kv_contract_through_every_strategy() {
        contract(SealStrategy::Seed).await;
        contract(SealStrategy::Epoch).await;
        contract(SealStrategy::None).await;
    }

    #[tokio::test]
    async fn test_backend_holds_ciphertext_under_the_right_key() {
        let b = backend();
        let ring = ring_at(&b, &day(100));
        let seed_store = sealed(&b, ring.clone(), SealStrategy::Seed);
        seed_store.put(b"c-1", b"token").await.unwrap();
        let raw = b.namespace("records").get(b"c-1").await.unwrap().unwrap();
        assert!(is_sealed(&raw));
        assert_eq!(record_kek_id(&raw), Some(kek(1).id()));
        assert!(!raw.windows(5).any(|w| w == b"token"));

        let epoch_store = sealed(&b, ring.clone(), SealStrategy::Epoch);
        epoch_store.put(b"s-1", b"snapshot").await.unwrap();
        let raw = b.namespace("records").get(b"s-1").await.unwrap().unwrap();
        assert!(is_sealed(&raw));
        assert_ne!(record_kek_id(&raw), Some(kek(1).id()));
        assert_eq!(ring.loaded_epochs(), vec![100]);
        // The epoch row itself is sealed under the wrap key.
        let row = b
            .namespace(META_NAMESPACE)
            .get(b"epoch:100")
            .await
            .unwrap()
            .unwrap();
        assert_eq!(record_kek_id(&row), Some(kek(9).id()));

        let plain = sealed(&b, ring, SealStrategy::None);
        plain.put(b"i-1", b"beat").await.unwrap();
        assert_eq!(
            b.namespace("records").get(b"i-1").await.unwrap().unwrap(),
            b"beat"
        );
    }

    #[tokio::test]
    async fn test_key_not_installed_fails_reads_and_writes() {
        let b = backend();
        let ring = EnvelopeKeyring::new();
        let store = sealed(&b, ring, SealStrategy::Seed);
        assert!(store.put(b"k", b"v").await.is_err());
        b.namespace("records")
            .put(b"k", &seal(&kek(1), b"records", b"k", b"v"))
            .await
            .unwrap();
        assert!(store.get(b"k").await.is_err());
    }

    #[tokio::test]
    async fn test_plaintext_namespace_refuses_sealed_records() {
        let b = backend();
        let ring = ring_at(&b, &day(100));
        b.namespace("records")
            .put(b"k", &seal(&kek(1), b"records", b"k", b"v"))
            .await
            .unwrap();
        let plain = sealed(&b, ring.clone(), SealStrategy::None);
        let err = plain.get(b"k").await.unwrap_err().to_string();
        assert!(err.contains("plaintext"), "{err}");
        // And a sealed namespace refuses a plaintext record.
        b.namespace("records").put(b"p", b"raw").await.unwrap();
        let err = sealed(&b, ring, SealStrategy::Seed)
            .get(b"p")
            .await
            .unwrap_err()
            .to_string();
        assert!(err.contains("BDPENV1"), "{err}");
    }

    #[tokio::test]
    async fn test_seed_records_open_whatever_the_day_and_foreign_keys_are_named() {
        let b = backend();
        let today = day(1);
        let ring = ring_at(&b, &today);
        let store = sealed(&b, ring, SealStrategy::Seed);
        store.put(b"c-1", b"token").await.unwrap();
        today.store(1000, Ordering::SeqCst);
        assert_eq!(store.get(b"c-1").await.unwrap().unwrap(), b"token");

        b.namespace("records")
            .put(b"c-2", &seal(&kek(7), b"records", b"c-2", b"other"))
            .await
            .unwrap();
        let err = store.get(b"c-2").await.unwrap_err().to_string();
        assert!(
            err.contains(&hex::encode(kek(7).id())) && err.contains(&hex::encode(kek(1).id())),
            "{err}"
        );
    }

    #[tokio::test]
    async fn test_epoch_records_open_across_days_until_their_epoch_is_pruned() {
        let b = backend();
        let today = day(1);
        let ring = ring_at(&b, &today);
        let store = sealed(&b, ring.clone(), SealStrategy::Epoch);
        store.put(b"s-1", b"day one").await.unwrap();
        today.store(30, Ordering::SeqCst);
        store.put(b"s-30", b"day thirty").await.unwrap();
        assert_eq!(ring.loaded_epochs(), vec![1, 30]);
        assert_eq!(store.get(b"s-1").await.unwrap().unwrap(), b"day one");

        today.store(62, Ordering::SeqCst);
        assert_eq!(ring.prune_epochs(60).await.unwrap(), vec![1]);
        assert!(b
            .namespace(META_NAMESPACE)
            .get(b"epoch:1")
            .await
            .unwrap()
            .is_none());
        // Erased: absent to a reader, skipped by a scan, the later one intact.
        assert_eq!(store.get(b"s-1").await.unwrap(), None);
        assert_eq!(store.get_versioned(b"s-1").await.unwrap(), None);
        let listed = store.list_all().await.unwrap();
        assert_eq!(listed, vec![(b"s-30".to_vec(), b"day thirty".to_vec())]);
        // A fresh boot sees the same.
        let reboot = ring_at(&b, &today);
        assert_eq!(reboot.load_epochs().await.unwrap(), vec![30]);
        let store = sealed(&b, reboot, SealStrategy::Epoch);
        assert_eq!(store.get(b"s-1").await.unwrap(), None);
        assert_eq!(store.get(b"s-30").await.unwrap().unwrap(), b"day thirty");
        // Absent to a conditional write too: one expecting absence replaces it.
        let replaced = store.put_if_version(b"s-1", None, b"again").await.unwrap();
        assert!(
            matches!(replaced, CasOutcome::Stored { .. }),
            "{replaced:?}"
        );
        assert_eq!(store.get(b"s-1").await.unwrap().unwrap(), b"again");
    }

    #[tokio::test]
    async fn test_two_instances_racing_a_new_day_share_one_epoch() {
        let b = backend();
        let today = day(5);
        let a = ring_at(&b, &today);
        let z = ring_at(&b, &today);
        let (ka, kz) = tokio::join!(a.epoch_kek(5), z.epoch_kek(5));
        assert_eq!(ka.unwrap().id(), kz.unwrap().id());
        assert_eq!(
            b.namespace(META_NAMESPACE)
                .list_keys_with_prefix(b"epoch:")
                .await
                .unwrap()
                .len(),
            1
        );
        // What one seals the other opens, including an epoch created after
        // the other instance loaded its rows.
        let store_a = sealed(&b, a, SealStrategy::Epoch);
        let store_z = sealed(&b, z.clone(), SealStrategy::Epoch);
        store_a.put(b"k", b"from a").await.unwrap();
        assert_eq!(store_z.get(b"k").await.unwrap().unwrap(), b"from a");
        today.store(6, Ordering::SeqCst);
        store_a.put(b"k6", b"day six").await.unwrap();
        assert_eq!(z.loaded_epochs(), vec![5]);
        assert_eq!(store_z.get(b"k6").await.unwrap().unwrap(), b"day six");
        assert_eq!(z.loaded_epochs(), vec![5, 6]);
    }

    #[tokio::test]
    async fn test_another_deployments_epoch_rows_are_named_at_boot() {
        let b = backend();
        let today = day(5);
        let theirs = ring_at(&b, &today);
        theirs.epoch_kek(5).await.unwrap();
        let clock = Arc::clone(&today);
        let ours = EnvelopeKeyring::with_clock(move || clock.load(Ordering::SeqCst));
        ours.install(kek(1), kek(8)).unwrap();
        ours.attach_meta(Arc::new(b.namespace(META_NAMESPACE)));
        let err = ours.load_epochs().await.unwrap_err().to_string();
        assert!(err.contains("another deployment"), "{err}");
        assert!(err.contains(&hex::encode(kek(9).id())), "{err}");
    }

    #[tokio::test]
    async fn test_a_record_moved_between_namespaces_does_not_open() {
        let b = InMemoryBackend::open(&[
            NamespaceConfig::new("records"),
            NamespaceConfig::new("other"),
            NamespaceConfig::new(META_NAMESPACE),
        ]);
        let ring = ring_at(&b, &day(1));
        let store = sealed(&b, ring.clone(), SealStrategy::Epoch);
        store.put(b"k", b"v").await.unwrap();
        let raw = b.namespace("records").get(b"k").await.unwrap().unwrap();
        b.namespace("other").put(b"k", &raw).await.unwrap();
        let other = EnvelopeKvStore::new(b.namespace("other"), "other", ring, SealStrategy::Epoch);
        assert_eq!(
            other.get(b"k").await.unwrap_err().to_string(),
            KvError::from(EnvelopeError::Tampered).to_string()
        );
    }

    #[tokio::test]
    async fn test_runtime_activation_loads_creates_and_prunes() {
        let b = backend();
        let today = day(70);
        // Rows from earlier boots: one to keep, one past retention.
        let earlier = ring_at(&b, &today);
        earlier.epoch_kek(20).await.unwrap();
        earlier.epoch_kek(5).await.unwrap();

        let clock = Arc::clone(&today);
        let ring = EnvelopeKeyring::with_clock(move || clock.load(Ordering::SeqCst));
        ring.attach_meta(Arc::new(b.namespace(META_NAMESPACE)));
        let runtime = EnvelopeRuntime::new(ring.clone(), EnvelopeConfig::default());
        let activation = runtime.activate(kek(1), kek(9)).await.unwrap();
        assert_eq!(
            activation,
            Activation {
                today: 70,
                epochs: vec![20, 70],
                pruned: vec![5],
            }
        );
        assert_eq!(runtime.keyring.kek_id(), Some(kek(1).id()));
        // Booting again with the same keys is a no-op; other keys are refused.
        assert!(runtime.activate(kek(1), kek(9)).await.is_ok());
        assert_eq!(
            runtime.activate(kek(2), kek(9)).await,
            Err(EnvelopeError::KeyAlreadyInstalled)
        );
    }

    #[tokio::test]
    async fn test_epoch_keys_need_the_meta_namespace() {
        let ring = EnvelopeKeyring::with_keys(kek(1), kek(9));
        let err = ring.epoch_kek(1).await.unwrap_err().to_string();
        assert!(err.contains(META_NAMESPACE), "{err}");
        // Seed sealing works without it.
        assert!(ring
            .seal(b"ns", b"k", b"v", SealStrategy::Seed)
            .await
            .is_ok());
    }
}
