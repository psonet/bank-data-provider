//! Envelope encryption of a KV namespace under an enclave-derived key
//! (RFC-0010 Stage 2; design §6.3 with one key partition).
//!
//! The consent store holds live bank-access credentials. [`EnvelopeKvStore`]
//! wraps a namespace so that every value is sealed on `put` and opened on
//! `get` / `list_all`, and the backend, its backups and anyone with SQL
//! access see ciphertext only. The key never touches the store: it is
//! derived by the enclave from its own secret
//! (`EnclaveOperations::derive_key(STORE_KEK_LABEL)`) and handed to the
//! store through an [`EnvelopeKeyring`] once the enclave has booted.
//!
//! # Record format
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
//! (`SHA-256(kek)[..8]`) tells "another deployment's key" from "tampered"
//! and is the hook for a future rotation that re-wraps DEKs only.
//!
//! # Epochs (RFC-0014)
//!
//! The KEK is one of a series: epoch 1 is derived with `STORE_KEK_LABEL`,
//! epoch `e ≥ 2` with `STORE_KEK_LABEL ‖ "/" ‖ e` ([`store_kek_label`]).
//! The keyring seals under the **current** epoch and opens records under
//! any **open** epoch; a **retired** epoch's key is never derived, so its
//! records fail with [`EnvelopeError::KeyRetired`]. [`rewrap`] moves a
//! record's data key from one KEK to another without touching the payload;
//! [`EnvelopeKvStore::rewrap_all`] does it for a namespace, and
//! [`EnvelopeRuntime`] drives rotation against the `store_meta` ledger.
//!
//! Retirement is re-wrap-then-retire: the one boot that retires an epoch
//! derives its key a last time, keeps it open for its own process, sweeps
//! every namespace, and records the retirement only when that sweep left
//! nothing behind — so a straggler's records are moved, never erased where
//! they lie. Rows a straggler writes *after* that sweep are deleted by the
//! next boot's sweep, which the ledger's `erased_through` schedules.
//!
//! # Migration
//!
//! A value without the magic prefix is a record written before the
//! envelope existed. With `accept_plaintext` it is returned as is (logged
//! once) and re-sealed by the next write of that key; without it, it is a
//! read error.

use std::collections::HashMap;
use std::fmt;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, OnceLock};

use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use rand_core::{OsRng, RngCore};
use sha2::{Digest, Sha256};

use bdp_kv_store::{CasOutcome, KvError, KvStore, Versioned};

/// The `EnclaveOperations::derive_key` label of the epoch-1 store key.
pub const STORE_KEK_LABEL: &[u8] = b"bdp-store-kek-v1";

/// The derivation label of epoch `epoch`'s KEK (RFC-0014): epoch 1 is the
/// RFC-0010 label unchanged, later epochs append `/<epoch>`.
pub fn store_kek_label(epoch: u32) -> Vec<u8> {
    if epoch <= 1 {
        STORE_KEK_LABEL.to_vec()
    } else {
        let mut label = STORE_KEK_LABEL.to_vec();
        label.extend_from_slice(format!("/{epoch}").as_bytes());
        label
    }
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

/// The key-encryption key of one deployment's consent store.
#[derive(Clone)]
pub struct StoreKek {
    key: [u8; 32],
    id: [u8; KEK_ID_LEN],
}

impl StoreKek {
    /// Wrap a derived 32-byte key. `id()` is `SHA-256(key)[..8]`.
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
            .field("id", &hex(&self.id))
            .field("key", &"[REDACTED]")
            .finish()
    }
}

// ── EnvelopeError ────────────────────────────────────────────────────────

/// Why a record could not be sealed or opened.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EnvelopeError {
    /// The envelope is enabled but the enclave has not installed the key yet.
    KeyNotInstalled,
    /// A key was already installed under a different id.
    KeyAlreadyInstalled,
    /// A sealed record was read while the envelope is disabled.
    Disabled,
    /// An unsealed record was read and `accept_plaintext` is off.
    PlaintextRefused,
    /// The record has the magic prefix but not the layout.
    Malformed(&'static str),
    /// The record was sealed under another deployment's key.
    WrongKek {
        record: [u8; KEK_ID_LEN],
        ours: [u8; KEK_ID_LEN],
    },
    /// Authentication failed: the record, its key or its namespace changed.
    Tampered,
    /// The record is sealed under an epoch this deployment retired
    /// (RFC-0014): cryptographically erased.
    KeyRetired { epoch: u32 },
    /// A rotation was refused by the epoch ledger.
    Epoch(String),
}

impl fmt::Display for EnvelopeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::KeyNotInstalled => f.write_str("store envelope key not installed yet"),
            Self::KeyAlreadyInstalled => {
                f.write_str("a different store envelope key is already installed")
            }
            Self::Disabled => f.write_str("sealed record but the store envelope is disabled"),
            Self::PlaintextRefused => {
                f.write_str("unsealed record and tee.store_envelope.accept_plaintext is off")
            }
            Self::Malformed(what) => write!(f, "malformed sealed record: {what}"),
            Self::WrongKek { record, ours } => write!(
                f,
                "record sealed under key {} but this deployment's key is {}",
                hex(record),
                hex(ours)
            ),
            Self::Tampered => f.write_str("sealed record failed authentication"),
            Self::KeyRetired { epoch } => write!(
                f,
                "record sealed under retired epoch {epoch}: erased by key retirement"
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
    let mut out = Vec::with_capacity(4 + namespace.len() + 4 + key.len() + purpose.len() + 1);
    out.extend_from_slice(&(namespace.len() as u32).to_le_bytes());
    out.extend_from_slice(namespace);
    out.extend_from_slice(&(key.len() as u32).to_le_bytes());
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

/// Re-wrap a sealed record's data key from `old` to `new` (RFC-0014).
///
/// Only the header changes: new `kek_id`, a fresh wrap nonce and wrap. The
/// payload nonce and ciphertext are carried over byte for byte, so the
/// value is never decrypted.
pub fn rewrap(
    old: &StoreKek,
    new: &StoreKek,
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
    let id_start = MAGIC.len();
    let wrap_nonce_start = id_start + KEK_ID_LEN;
    let wrap_start = wrap_nonce_start + NONCE_LEN;
    let tail_start = wrap_start + WRAP_LEN; // payload nonce ‖ ciphertext
    if record[id_start..wrap_nonce_start] != old.id {
        let mut r = [0u8; KEK_ID_LEN];
        r.copy_from_slice(&record[id_start..wrap_nonce_start]);
        return Err(EnvelopeError::WrongKek {
            record: r,
            ours: old.id,
        });
    }
    let wrap_nonce: [u8; NONCE_LEN] = record[wrap_nonce_start..wrap_start]
        .try_into()
        .expect("sliced to length");
    let dek = XChaCha20Poly1305::new((&old.key).into())
        .decrypt(
            &XNonce::from(wrap_nonce),
            Payload {
                msg: &record[wrap_start..tail_start],
                aad: &aad(namespace, key, b"wrap"),
            },
        )
        .map_err(|_| EnvelopeError::Tampered)?;

    let mut new_wrap_nonce = [0u8; NONCE_LEN];
    OsRng.fill_bytes(&mut new_wrap_nonce);
    let new_wrap = XChaCha20Poly1305::new((&new.key).into())
        .encrypt(
            &XNonce::from(new_wrap_nonce),
            Payload {
                msg: &dek,
                aad: &aad(namespace, key, b"wrap"),
            },
        )
        .expect("XChaCha20-Poly1305 encryption of 32 bytes cannot fail");

    let mut out = Vec::with_capacity(record.len());
    out.extend_from_slice(MAGIC);
    out.extend_from_slice(&new.id);
    out.extend_from_slice(&new_wrap_nonce);
    out.extend_from_slice(&new_wrap);
    out.extend_from_slice(&record[tail_start..]);
    Ok(out)
}

// ── EnvelopeKeyring ──────────────────────────────────────────────────────

/// The keys of one deployment: the current epoch's KEK, the open epochs'
/// KEKs, and the ids of retired epochs (their keys are never derived).
#[derive(Clone)]
pub struct EpochKeys {
    pub current_epoch: u32,
    current: StoreKek,
    /// Every open epoch, current included, by `kek_id`.
    open: HashMap<[u8; KEK_ID_LEN], (u32, StoreKek)>,
    retired: HashMap<[u8; KEK_ID_LEN], u32>,
}

impl fmt::Debug for EpochKeys {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("EpochKeys")
            .field("current_epoch", &self.current_epoch)
            .field("open_epochs", &self.open_epochs())
            .field("retired_epochs", &self.retired_epochs())
            .finish()
    }
}

impl EpochKeys {
    /// `keks` holds every open epoch including `current_epoch`; `retired`
    /// holds the ids of the retired epochs' keys.
    pub fn new(
        current_epoch: u32,
        keks: Vec<(u32, StoreKek)>,
        retired: Vec<(u32, [u8; KEK_ID_LEN])>,
    ) -> Result<Self, EnvelopeError> {
        let current = keks
            .iter()
            .find(|(e, _)| *e == current_epoch)
            .map(|(_, k)| k.clone())
            .ok_or_else(|| {
                EnvelopeError::Epoch(format!("current epoch {current_epoch} has no key"))
            })?;
        if retired.iter().any(|(e, _)| *e >= current_epoch) {
            return Err(EnvelopeError::Epoch(format!(
                "a retired epoch is not below the current epoch {current_epoch}"
            )));
        }
        Ok(Self {
            current_epoch,
            current,
            open: keks.into_iter().map(|(e, k)| (k.id, (e, k))).collect(),
            retired: retired.into_iter().map(|(e, id)| (id, e)).collect(),
        })
    }

    /// A single key: the RFC-0010 layout (epoch 1, nothing retired).
    pub fn single(kek: StoreKek) -> Self {
        Self::new(1, vec![(1, kek)], Vec::new()).expect("one epoch")
    }

    pub fn open_epochs(&self) -> Vec<u32> {
        let mut v: Vec<u32> = self.open.values().map(|(e, _)| *e).collect();
        v.sort_unstable();
        v
    }

    pub fn retired_epochs(&self) -> Vec<u32> {
        let mut v: Vec<u32> = self.retired.values().copied().collect();
        v.sort_unstable();
        v
    }

    /// The epoch `kek_id` belongs to, open or retired; `None` when this
    /// deployment has never known that key.
    pub fn epoch_for_id(&self, kek_id: &[u8; KEK_ID_LEN]) -> Option<u32> {
        self.open
            .get(kek_id)
            .map(|(e, _)| *e)
            .or_else(|| self.retired.get(kek_id).copied())
    }

    /// The key a record with `kek_id` opens under.
    pub fn for_id(&self, kek_id: &[u8; KEK_ID_LEN]) -> Result<&StoreKek, EnvelopeError> {
        if let Some((_, kek)) = self.open.get(kek_id) {
            return Ok(kek);
        }
        if let Some(epoch) = self.retired.get(kek_id) {
            return Err(EnvelopeError::KeyRetired { epoch: *epoch });
        }
        Err(EnvelopeError::WrongKek {
            record: *kek_id,
            ours: self.current.id,
        })
    }
}

/// Holder of the store keys, filled in once the enclave has booted.
///
/// The stores are constructed before the enclave (they do not depend on
/// it); the binary creates a keyring, hands clones to every
/// [`EnvelopeKvStore`], and installs the derived keys after
/// `build_enclave`. Reads and writes before that fail with
/// [`EnvelopeError::KeyNotInstalled`].
#[derive(Clone, Default, Debug)]
pub struct EnvelopeKeyring(Arc<OnceLock<EpochKeys>>);

impl EnvelopeKeyring {
    /// An empty keyring.
    pub fn new() -> Self {
        Self::default()
    }

    /// A keyring with `kek` already installed as epoch 1.
    pub fn with_key(kek: StoreKek) -> Self {
        let ring = Self::new();
        ring.install(kek).expect("fresh keyring");
        ring
    }

    /// A keyring with `keys` already installed.
    pub fn with_keys(keys: EpochKeys) -> Self {
        let ring = Self::new();
        ring.install_epochs(keys).expect("fresh keyring");
        ring
    }

    /// Install one key as epoch 1 (the RFC-0010 layout). Installing the
    /// same key twice is a no-op; a different key is refused.
    pub fn install(&self, kek: StoreKek) -> Result<(), EnvelopeError> {
        self.install_epochs(EpochKeys::single(kek))
    }

    /// Install the deployment's epoch keys. Installing the same current key
    /// twice is a no-op; a different one is refused.
    pub fn install_epochs(&self, keys: EpochKeys) -> Result<(), EnvelopeError> {
        let id = keys.current.id;
        let installed = self.0.get_or_init(|| keys);
        if installed.current.id == id {
            Ok(())
        } else {
            Err(EnvelopeError::KeyAlreadyInstalled)
        }
    }

    /// The current key's id, if installed.
    pub fn kek_id(&self) -> Option<[u8; KEK_ID_LEN]> {
        self.0.get().map(|k| k.current.id)
    }

    /// The installed keys, if any.
    pub fn keys(&self) -> Option<&EpochKeys> {
        self.0.get()
    }

    fn get(&self) -> Result<&EpochKeys, EnvelopeError> {
        self.0.get().ok_or(EnvelopeError::KeyNotInstalled)
    }

    /// Open `record` under whichever open epoch sealed it.
    pub fn open(
        &self,
        namespace: &[u8],
        key: &[u8],
        record: &[u8],
    ) -> Result<Vec<u8>, EnvelopeError> {
        let keys = self.get()?;
        let id = record_kek_id(record).ok_or(EnvelopeError::Malformed("missing magic"))?;
        open(keys.for_id(&id)?, namespace, key, record)
    }
}

// ── EnvelopeKvStore ──────────────────────────────────────────────────────

/// The `tee.store_envelope` settings.
///
/// `Default` is the sealed posture (`enabled = true`, pre-envelope
/// plaintext still readable): a deployment that never configures the
/// section seals its consent records. Whether the envelope is on is
/// **not** disclosed in the runtime manifest (RFC-0010); verifiers cannot
/// tell a sealed store from a plaintext one.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EnvelopeConfig {
    /// Seal writes and open sealed reads. Off: plaintext writes, and a
    /// sealed record is a read error.
    pub enabled: bool,
    /// Return pre-envelope plaintext records on read.
    pub accept_plaintext: bool,
}

impl Default for EnvelopeConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            accept_plaintext: true,
        }
    }
}

/// A [`KvStore`] whose values are sealed at rest.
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
    config: EnvelopeConfig,
    legacy_logged: Arc<AtomicBool>,
}

impl<S> std::fmt::Debug for EnvelopeKvStore<S> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Keys never reach a log line: the namespace and the epoch layout do.
        f.debug_struct("EnvelopeKvStore")
            .field("namespace", &String::from_utf8_lossy(&self.namespace))
            .field("config", &self.config)
            .finish_non_exhaustive()
    }
}

impl<S> EnvelopeKvStore<S> {
    /// Wrap `inner`, the backend's namespace called `namespace`.
    pub fn new(
        inner: S,
        namespace: impl AsRef<[u8]>,
        keyring: EnvelopeKeyring,
        config: EnvelopeConfig,
    ) -> Self {
        Self {
            inner,
            namespace: namespace.as_ref().to_vec(),
            keyring,
            config,
            legacy_logged: Arc::new(AtomicBool::new(false)),
        }
    }

    /// The namespace name this store seals for.
    pub fn namespace(&self) -> &[u8] {
        &self.namespace
    }

    /// The wrapped store (what the backend actually holds).
    pub fn inner(&self) -> &S {
        &self.inner
    }

    fn encode(&self, key: &[u8], value: &[u8]) -> Result<Vec<u8>, EnvelopeError> {
        if !self.config.enabled {
            return Ok(value.to_vec());
        }
        Ok(seal(
            &self.keyring.get()?.current,
            &self.namespace,
            key,
            value,
        ))
    }

    fn decode(&self, key: &[u8], stored: Vec<u8>) -> Result<Vec<u8>, EnvelopeError> {
        if is_sealed(&stored) {
            if !self.config.enabled {
                return Err(EnvelopeError::Disabled);
            }
            return self.keyring.open(&self.namespace, key, &stored);
        }
        if self.config.enabled {
            if !self.config.accept_plaintext {
                return Err(EnvelopeError::PlaintextRefused);
            }
            if !self.legacy_logged.swap(true, Ordering::Relaxed) {
                tracing::warn!(
                    namespace = %String::from_utf8_lossy(&self.namespace),
                    "read a pre-envelope plaintext record; it is re-sealed on its next write \
                     (set tee.store_envelope.accept_plaintext = false once all are rewritten)"
                );
            }
        }
        Ok(stored)
    }
}

impl<S: KvStore> KvStore for EnvelopeKvStore<S> {
    async fn get(&self, key: &[u8]) -> Result<Option<Vec<u8>>, KvError> {
        match self.inner.get(key).await? {
            Some(stored) => match self.decode(key, stored) {
                Ok(value) => Ok(Some(value)),
                // Sealed under a retired epoch: the record is erased by
                // policy, so it reads as absent (a consent looks deleted,
                // not broken) rather than as a backend failure.
                Err(EnvelopeError::KeyRetired { epoch }) => {
                    tracing::warn!(
                        namespace = %String::from_utf8_lossy(&self.namespace),
                        key = %String::from_utf8_lossy(key),
                        epoch,
                        "record sealed under a retired epoch: reading it as absent"
                    );
                    Ok(None)
                }
                Err(e) => Err(e.into()),
            },
            None => Ok(None),
        }
    }

    async fn put(&self, key: &[u8], value: &[u8]) -> Result<(), KvError> {
        let stored = self.encode(key, value)?;
        self.inner.put(key, &stored).await
    }

    async fn delete(&self, key: &[u8]) -> Result<(), KvError> {
        self.inner.delete(key).await
    }

    async fn list_all(&self) -> Result<Vec<(Vec<u8>, Vec<u8>)>, KvError> {
        let mut out = Vec::new();
        let mut retired = 0usize;
        for (key, stored) in self.inner.list_all().await? {
            match self.decode(&key, stored) {
                Ok(value) => out.push((key, value)),
                // A record left under a retired epoch is erased by
                // definition; it must not wedge every scan of the namespace
                // (the retention janitor, `find_by`). The re-wrap sweep
                // deletes such records.
                Err(EnvelopeError::KeyRetired { .. }) => retired += 1,
                Err(e) => return Err(e.into()),
            }
        }
        if retired > 0 {
            tracing::warn!(
                namespace = %String::from_utf8_lossy(&self.namespace),
                retired,
                "skipped records sealed under a retired epoch (erased; the sweep deletes them)"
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
            Some(Versioned { value, version }) => Ok(Some(Versioned {
                value: self.decode(key, value)?,
                version,
            })),
            None => Ok(None),
        }
    }

    async fn put_if_version(
        &self,
        key: &[u8],
        expected: Option<u64>,
        value: &[u8],
    ) -> Result<CasOutcome, KvError> {
        let stored = self.encode(key, value)?;
        match self.inner.put_if_version(key, expected, &stored).await? {
            CasOutcome::Conflict {
                current: Some(Versioned { value, version }),
            } => Ok(CasOutcome::Conflict {
                current: Some(Versioned {
                    value: self.decode(key, value)?,
                    version,
                }),
            }),
            other => Ok(other),
        }
    }

    async fn rewrite_if_version(
        &self,
        key: &[u8],
        expected: u64,
        value: &[u8],
    ) -> Result<CasOutcome, KvError> {
        let stored = self.encode(key, value)?;
        match self
            .inner
            .rewrite_if_version(key, expected, &stored)
            .await?
        {
            CasOutcome::Conflict {
                current: Some(Versioned { value, version }),
            } => Ok(CasOutcome::Conflict {
                current: Some(Versioned {
                    value: self.decode(key, value)?,
                    version,
                }),
            }),
            other => Ok(other),
        }
    }
}

/// What a re-wrap sweep did to one namespace.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RewrapReport {
    pub namespace: String,
    /// Records looked at.
    pub scanned: usize,
    /// Records moved to the current epoch (sealed records under an open
    /// older epoch, and plaintext records sealed for the first time).
    pub rewrapped: usize,
    /// Records changed concurrently and left to their own write.
    pub conflicts: usize,
    /// Records under a retired epoch: erased by definition, and deleted by
    /// the sweep so they no longer occupy the namespace.
    pub retired: usize,
    /// Records under a key this deployment knows that could not be
    /// re-wrapped (tampered). They keep the sweep from completing.
    pub unreadable: usize,
    /// Records under a key id this deployment has never known: another
    /// deployment's row, or one from before the epoch ledger existed.
    /// They cannot be attributed to an epoch, so they are reported and
    /// left in place — they never defer a retirement (RFC-0014).
    pub foreign: usize,
    /// The epochs of the records counted in `unreadable` and `conflicts`,
    /// sorted: a retirement is deferred only when one of the retiring
    /// epochs is named here.
    pub blocked_epochs: Vec<u32>,
}

impl<S: KvStore> EnvelopeKvStore<S> {
    /// Move every record of the namespace to the current epoch (RFC-0014).
    ///
    /// Each write is conditioned on the record's version, so a record
    /// updated during the sweep is skipped: its own write sealed it under
    /// the current key already, or the next sweep gets it.
    ///
    /// The sweep lists keys only and reads each record once, and it
    /// rewrites a record in place ([`KvStore::rewrite_if_version`]): a row
    /// in a TTL namespace keeps the deadline it had, since re-sealing it
    /// says nothing about its age.
    pub async fn rewrap_all(&self) -> Result<RewrapReport, KvError> {
        let mut report = RewrapReport {
            namespace: String::from_utf8_lossy(&self.namespace).into_owned(),
            ..RewrapReport::default()
        };
        if !self.config.enabled {
            return Ok(report);
        }
        let keys = self.keyring.get()?;
        /// Note that `epoch` still has a record the sweep could not move.
        fn block(report: &mut RewrapReport, epoch: Option<u32>) {
            if let Some(epoch) = epoch {
                if !report.blocked_epochs.contains(&epoch) {
                    report.blocked_epochs.push(epoch);
                }
            }
        }
        for key in self.inner.list_keys_with_prefix(&[]).await? {
            report.scanned += 1;
            let Some(Versioned { value, version }) = self.inner.get_versioned(&key).await? else {
                continue;
            };
            let replacement = match record_kek_id(&value) {
                Some(id) if id == keys.current.id => continue,
                Some(id) => match keys.for_id(&id) {
                    Ok(old) => match rewrap(old, &keys.current, &self.namespace, &key, &value) {
                        Ok(r) => r,
                        Err(e) => {
                            tracing::warn!(
                                namespace = %report.namespace,
                                key = %String::from_utf8_lossy(&key),
                                epoch = keys.epoch_for_id(&id),
                                error = %e,
                                "record cannot be re-wrapped"
                            );
                            report.unreadable += 1;
                            block(&mut report, keys.epoch_for_id(&id));
                            continue;
                        }
                    },
                    Err(EnvelopeError::KeyRetired { .. }) => {
                        // Unreadable forever: remove the ciphertext so scans
                        // and the janitor never trip over it again. The trait
                        // has no versioned delete, so re-read first and leave
                        // a record that was rewritten since to its writer —
                        // deleting it would erase a live record.
                        match self.inner.get_versioned(&key).await? {
                            Some(v) if v.version == version => {
                                self.inner.delete(&key).await?;
                                report.retired += 1;
                            }
                            Some(v) if record_kek_id(&v.value) == Some(keys.current.id) => {
                                report.rewrapped += 1;
                            }
                            Some(_) => {
                                report.conflicts += 1;
                                block(&mut report, keys.epoch_for_id(&id));
                            }
                            // Deleted concurrently: nothing left to erase.
                            None => {}
                        }
                        continue;
                    }
                    // A key id this deployment has never known: it cannot
                    // be attributed to an epoch of ours, so it is counted
                    // apart and left alone rather than holding a retirement
                    // open for ever.
                    Err(EnvelopeError::WrongKek { record, .. }) => {
                        tracing::warn!(
                            namespace = %report.namespace,
                            key = %String::from_utf8_lossy(&key),
                            kek_id = %hex(&record),
                            "record sealed under a key id this deployment has never derived; \
                             leaving it in place"
                        );
                        report.foreign += 1;
                        continue;
                    }
                    Err(e) => {
                        tracing::warn!(
                            namespace = %report.namespace,
                            key = %String::from_utf8_lossy(&key),
                            error = %e,
                            "record cannot be re-wrapped"
                        );
                        report.unreadable += 1;
                        block(&mut report, keys.epoch_for_id(&id));
                        continue;
                    }
                },
                // A pre-envelope plaintext record: seal it.
                None => seal(&keys.current, &self.namespace, &key, &value),
            };
            match self
                .inner
                .rewrite_if_version(&key, version, &replacement)
                .await?
            {
                CasOutcome::Stored { .. } => report.rewrapped += 1,
                // Another writer (a concurrent sweep on another instance, or
                // the record's own update) already put it under the current
                // epoch: that is the outcome we wanted.
                CasOutcome::Conflict { current: Some(v) }
                    if record_kek_id(&v.value) == Some(keys.current.id) =>
                {
                    report.rewrapped += 1
                }
                // The record was deleted while the sweep held it: there is
                // nothing left to re-wrap, so the sweep is still clean.
                CasOutcome::Conflict { current: None } => {}
                CasOutcome::Conflict { .. } => {
                    report.conflicts += 1;
                    block(
                        &mut report,
                        record_kek_id(&value).and_then(|id| keys.epoch_for_id(&id)),
                    );
                }
            }
        }
        report.blocked_epochs.sort_unstable();
        Ok(report)
    }
}

// Object-safe view of `EnvelopeKvStore::rewrap_all`: `EnvelopeRuntime` is
// not generic over the backend (its consumers hold a plain
// `&EnvelopeRuntime`), so the sweep targets are erased here. Crate-private
// — callers hand over the concrete store.
trait Rewrapper: Send + Sync {
    fn rewrap_all_boxed(
        &self,
    ) -> std::pin::Pin<
        Box<dyn std::future::Future<Output = Result<RewrapReport, KvError>> + Send + '_>,
    >;
}

impl<S: KvStore + 'static> Rewrapper for EnvelopeKvStore<S> {
    fn rewrap_all_boxed(
        &self,
    ) -> std::pin::Pin<
        Box<dyn std::future::Future<Output = Result<RewrapReport, KvError>> + Send + '_>,
    > {
        Box::pin(self.rewrap_all())
    }
}

// ── Epoch ledger and runtime (RFC-0014) ──────────────────────────────────

/// What the deployment has recorded about its envelope epochs.
/// Format tag of the stored ledger (AR-5).
const LEDGER_MAGIC: &[u8; 4] = b"BDPL";
/// Version 2 adds `erased_through`; version 1 (and the untagged layout
/// before the tag existed) is still read, with `erased_through = 0`.
const LEDGER_VERSION: u8 = 2;
const LEDGER_VERSION_V1: u8 = 1;

#[derive(Debug, Clone, PartialEq, Eq, Default, serde::Serialize, serde::Deserialize)]
pub struct EpochLedgerState {
    /// The epoch new writes are sealed under.
    pub current_epoch: u32,
    /// Epochs whose keys are never derived.
    pub retired_epochs: Vec<u32>,
    /// The highest epoch whose re-wrap sweep completed on every target.
    pub rewrapped_through: u32,
    /// The `kek_id` of every epoch that was ever open here, so a retired
    /// epoch's records are recognised without deriving its key.
    pub kek_ids: Vec<(u32, [u8; KEK_ID_LEN])>,
    /// The highest retired epoch whose leftover rows a sweep has deleted.
    ///
    /// A retirement is recorded at the end of the sweep that emptied the
    /// epoch, so rows a straggler writes under it *after* that sweep are
    /// still there. While this lags the highest retired epoch, every boot
    /// sweeps once more; the sweep that comes back clean sets it and the
    /// scans stop (RFC-0014).
    pub erased_through: u32,
}

/// The pre-`erased_through` ledger layout, still on disk in deployments
/// that rotated before this release.
#[derive(Debug, Clone, serde::Deserialize)]
struct EpochLedgerStateV1 {
    current_epoch: u32,
    retired_epochs: Vec<u32>,
    rewrapped_through: u32,
    kek_ids: Vec<(u32, [u8; KEK_ID_LEN])>,
}

impl From<EpochLedgerStateV1> for EpochLedgerState {
    fn from(v1: EpochLedgerStateV1) -> Self {
        Self {
            current_epoch: v1.current_epoch,
            retired_epochs: v1.retired_epochs,
            rewrapped_through: v1.rewrapped_through,
            kek_ids: v1.kek_ids,
            erased_through: 0,
        }
    }
}

/// Decode a stored ledger: the current layout, or the one before
/// `erased_through` (tagged version 1, or untagged from before the tag).
fn decode_ledger(bytes: &[u8]) -> Result<EpochLedgerState, EnvelopeError> {
    let tagged = (bytes.len() >= 5 && &bytes[..4] == LEDGER_MAGIC).then(|| bytes[4]);
    match tagged {
        Some(LEDGER_VERSION) => crate::versioned::deserialize(LEDGER_MAGIC, LEDGER_VERSION, bytes)
            .map_err(|e| EnvelopeError::Epoch(e.to_string())),
        Some(LEDGER_VERSION_V1) | None => crate::versioned::deserialize::<EpochLedgerStateV1>(
            LEDGER_MAGIC,
            LEDGER_VERSION_V1,
            bytes,
        )
        .map(EpochLedgerState::from)
        .map_err(|e| EnvelopeError::Epoch(e.to_string())),
        Some(other) => Err(EnvelopeError::Epoch(format!(
            "the epoch ledger is format version {other}, this build reads version \
             {LEDGER_VERSION}: a newer instance wrote it, run the newer build"
        ))),
    }
}

/// Before and after a [`KvEpochLedger::reconcile`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Reconciled {
    pub before: EpochLedgerState,
    pub after: EpochLedgerState,
}

// Persistence of `EpochLedgerState` (the `store_meta` namespace). Erased
// for the same reason as `Rewrapper`, and crate-private for the same
// reason: `KvEpochLedger` is the only implementation.
trait EpochLedger: Send + Sync {
    /// Record `current`, `retired` and the ids of the `open` epochs' keys if
    /// they do not roll the ledger back; returns the state before and after.
    ///
    /// Recording a retirement is the last step of re-wrap-then-retire, not
    /// the first: the caller must have moved every record still sealed
    /// under `retired` to `current` before it calls this
    /// ([`EnvelopeRuntime::activate`] does), because from the next boot on
    /// nothing derives those keys.
    fn reconcile(
        &self,
        current: u32,
        retired: Vec<u32>,
        open: Vec<(u32, [u8; KEK_ID_LEN])>,
    ) -> std::pin::Pin<
        Box<dyn std::future::Future<Output = Result<Reconciled, EnvelopeError>> + Send + '_>,
    >;

    /// Record that every target is re-wrapped through `epoch`.
    fn mark_rewrapped(
        &self,
        epoch: u32,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<(), EnvelopeError>> + Send + '_>>;

    /// Record that a sweep deleted the rows left under every retired epoch
    /// up to and including `epoch` (RFC-0014). Until this catches up with
    /// the highest retired epoch, every boot sweeps once more.
    fn mark_erased(
        &self,
        epoch: u32,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<(), EnvelopeError>> + Send + '_>>;
}

const LEDGER_KEY: &[u8] = b"envelope";

/// The epoch ledger over a KV namespace, with compare-and-swap.
#[derive(Debug)]
pub struct KvEpochLedger<S> {
    store: S,
}

impl<S: KvStore> KvEpochLedger<S> {
    pub fn new(store: S) -> Self {
        Self { store }
    }

    async fn read(&self) -> Result<(EpochLedgerState, Option<u64>), EnvelopeError> {
        match self
            .store
            .get_versioned(LEDGER_KEY)
            .await
            .map_err(|e| EnvelopeError::Epoch(e.to_string()))?
        {
            Some(Versioned { value, version }) => Ok((decode_ledger(&value)?, Some(version))),
            None => Ok((EpochLedgerState::default(), None)),
        }
    }

    /// Write `state` if the record is still at `version`; `false` when it
    /// is not (another instance wrote in between).
    async fn try_write(
        &self,
        version: Option<u64>,
        state: &EpochLedgerState,
    ) -> Result<bool, EnvelopeError> {
        let bytes = crate::versioned::serialize(LEDGER_MAGIC, LEDGER_VERSION, state)
            .map_err(|e| EnvelopeError::Epoch(e.to_string()))?;
        match self
            .store
            .put_if_version(LEDGER_KEY, version, &bytes)
            .await
            .map_err(|e| EnvelopeError::Epoch(e.to_string()))?
        {
            CasOutcome::Stored { .. } => Ok(true),
            CasOutcome::Conflict { .. } => Ok(false),
        }
    }

    async fn write(
        &self,
        version: Option<u64>,
        state: &EpochLedgerState,
    ) -> Result<(), EnvelopeError> {
        if self.try_write(version, state).await? {
            Ok(())
        } else {
            Err(EnvelopeError::Epoch(CONCURRENT_LEDGER_WRITE.into()))
        }
    }
}

/// What a lost compare-and-swap on the ledger reads as.
const CONCURRENT_LEDGER_WRITE: &str =
    "the epoch ledger changed concurrently; another instance is rotating, retry";

/// How many times [`KvEpochLedger::reconcile`] re-reads and re-writes the
/// ledger after losing the compare-and-swap. Two instances booting against
/// an empty ledger both write with `version: None` and one loses; a boot
/// must not fail on that (the losing side simply re-reads the winner's
/// record and finds its own plan already there, or adds to it).
const RECONCILE_ATTEMPTS: usize = 3;

impl<S: KvStore + 'static> EpochLedger for KvEpochLedger<S> {
    fn reconcile(
        &self,
        current: u32,
        retired: Vec<u32>,
        open: Vec<(u32, [u8; KEK_ID_LEN])>,
    ) -> std::pin::Pin<
        Box<dyn std::future::Future<Output = Result<Reconciled, EnvelopeError>> + Send + '_>,
    > {
        Box::pin(async move {
            // Two instances booting together both read an empty ledger and
            // both write with `version: None`; the loser re-reads and tries
            // again instead of failing the boot.
            for attempt in 1..=RECONCILE_ATTEMPTS {
                let (before, version) = self.read().await?;
                if current < before.current_epoch {
                    return Err(EnvelopeError::Epoch(format!(
                        "configured epoch {current} is below the recorded epoch {}: a rollback; \
                         restore tee.store_envelope.epoch",
                        before.current_epoch
                    )));
                }
                // Retirement is one-way: an epoch the ledger records as
                // retired is never derived again, whatever the configuration
                // says now (otherwise "erased by retirement" would mean
                // "erased until someone edits a file").
                if let Some((e, _)) = open.iter().find(|(e, _)| before.retired_epochs.contains(e)) {
                    return Err(EnvelopeError::Epoch(format!(
                        "epoch {e} is recorded as retired and cannot be reopened; remove it from \
                         the open epochs (tee.store_envelope.retired_epochs must keep it)"
                    )));
                }
                if let Some(e) = retired.iter().find(|e| !before.retired_epochs.contains(e)) {
                    if *e >= current {
                        return Err(EnvelopeError::Epoch(format!(
                            "cannot retire epoch {e}: not below the current epoch {current}"
                        )));
                    }
                }
                let mut retired_all = before.retired_epochs.clone();
                for e in retired.iter().copied() {
                    if !retired_all.contains(&e) {
                        retired_all.push(e);
                    }
                }
                retired_all.sort_unstable();
                let mut kek_ids = before.kek_ids.clone();
                for (e, id) in open.iter().copied() {
                    match kek_ids.iter().find(|(k, _)| *k == e) {
                        Some((_, known)) if *known != id => {
                            return Err(EnvelopeError::Epoch(format!(
                                "epoch {e} derives a different key than recorded: the enclave \
                                 identity changed; this store belongs to another deployment"
                            )));
                        }
                        Some(_) => {}
                        None => kek_ids.push((e, id)),
                    }
                }
                kek_ids.sort_unstable_by_key(|(e, _)| *e);
                let after = EpochLedgerState {
                    current_epoch: current,
                    retired_epochs: retired_all,
                    rewrapped_through: before.rewrapped_through,
                    kek_ids,
                    erased_through: before.erased_through,
                };
                if after == before && version.is_some() {
                    return Ok(Reconciled { before, after });
                }
                if self.try_write(version, &after).await? {
                    return Ok(Reconciled { before, after });
                }
                tracing::info!(
                    attempt,
                    "the epoch ledger changed while this instance reconciled it; re-reading"
                );
            }
            Err(EnvelopeError::Epoch(format!(
                "{CONCURRENT_LEDGER_WRITE} (gave up after {RECONCILE_ATTEMPTS} attempts)"
            )))
        })
    }

    fn mark_rewrapped(
        &self,
        epoch: u32,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<(), EnvelopeError>> + Send + '_>>
    {
        Box::pin(async move {
            let (mut state, version) = self.read().await?;
            if state.rewrapped_through >= epoch {
                return Ok(());
            }
            state.rewrapped_through = epoch;
            self.write(version, &state).await
        })
    }

    fn mark_erased(
        &self,
        epoch: u32,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<(), EnvelopeError>> + Send + '_>>
    {
        Box::pin(async move {
            let (mut state, version) = self.read().await?;
            if state.erased_through >= epoch {
                return Ok(());
            }
            state.erased_through = epoch;
            self.write(version, &state).await
        })
    }
}

/// Derives the KEK of one epoch (the enclave's `derive_key`, RFC-0014).
///
/// Implemented for any `Fn(u32) -> Option<StoreKek>`; `None` means the key
/// cannot be derived here.
pub trait EpochKeyDeriver: Send + Sync {
    /// The KEK of `epoch`, if this deployment can derive it.
    fn derive(&self, epoch: u32) -> Option<StoreKek>;
}

impl<F: Fn(u32) -> Option<StoreKek> + Send + Sync> EpochKeyDeriver for F {
    fn derive(&self, epoch: u32) -> Option<StoreKek> {
        self(epoch)
    }
}

/// What the enclave can derive for this boot: the configured current
/// epoch, the keys of every open epoch, and the epochs to retire. The
/// runtime turns it into [`EpochKeys`] with the ledger's record of the
/// retired epochs' key ids.
#[derive(Clone)]
pub struct EpochPlan {
    /// The epoch new writes are sealed under.
    pub current: u32,
    /// The key of every open epoch, `current` included.
    pub keks: Vec<(u32, StoreKek)>,
    /// The epochs this configuration retires. Each is swept before its
    /// retirement is recorded; one that never held a record sweeps
    /// nothing and is recorded the same way.
    pub retired: Vec<u32>,
    /// How to derive the key of an epoch this boot retires (RFC-0014).
    /// A retired epoch's key is never derived again, but the boot that
    /// retires one needs it once: records still sealed under it are
    /// re-wrapped to the current epoch before the retirement is recorded,
    /// so a straggler's writes are not erased.
    ///
    /// Required to retire anything: without it
    /// [`EnvelopeRuntime::activate`] refuses the retirement rather than
    /// recording it blind, and if the deriver cannot produce the key the
    /// retirement is deferred to the next boot. Nothing is ever erased
    /// where it lies.
    pub deriver: Option<Arc<dyn EpochKeyDeriver>>,
}

impl std::fmt::Debug for EpochPlan {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // The epochs, never the keys.
        f.debug_struct("EpochPlan")
            .field("current", &self.current)
            .field(
                "open_epochs",
                &self.keks.iter().map(|(e, _)| *e).collect::<Vec<_>>(),
            )
            .field("retired", &self.retired)
            .field("deriver", &self.deriver.is_some())
            .finish()
    }
}

/// What a binary hands `run_server`: the keyring the stores were built
/// with, the sealed namespaces to sweep, and the ledger.
#[derive(Clone)]
pub struct EnvelopeRuntime {
    pub keyring: EnvelopeKeyring,
    targets: Vec<Arc<dyn Rewrapper>>,
    ledger: Option<Arc<dyn EpochLedger>>,
}

impl std::fmt::Debug for EnvelopeRuntime {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("EnvelopeRuntime")
            .field("targets", &self.targets.len())
            .field("ledger", &self.ledger.is_some())
            .finish_non_exhaustive()
    }
}

/// Outcome of [`EnvelopeRuntime::activate`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Activation {
    pub current_epoch: u32,
    pub open_epochs: Vec<u32>,
    pub retired_epochs: Vec<u32>,
    /// The epoch recorded before this boot (0: none).
    pub previous_epoch: u32,
    /// Epochs this boot retires once the sweep has moved the records still
    /// sealed under them to the current epoch (RFC-0014): open for this
    /// process, retired in the ledger from the next boot on.
    pub retiring_epochs: Vec<u32>,
    /// A re-wrap sweep was started.
    pub sweeping: bool,
}

impl EnvelopeRuntime {
    pub fn new(keyring: EnvelopeKeyring) -> Self {
        Self {
            keyring,
            targets: Vec::new(),
            ledger: None,
        }
    }

    /// A sealed namespace to include in re-wrap sweeps.
    pub fn with_target<S: KvStore + 'static>(mut self, target: Arc<EnvelopeKvStore<S>>) -> Self {
        self.targets.push(target);
        self
    }

    pub fn with_ledger<S: KvStore + 'static>(mut self, ledger: Arc<KvEpochLedger<S>>) -> Self {
        self.ledger = Some(ledger);
        self
    }

    /// Reconcile the ledger with `plan`, install the keys, and start a
    /// re-wrap sweep if the epoch advanced, an earlier sweep never
    /// finished, or a retirement is pending.
    ///
    /// Retirement is re-wrap-then-retire (RFC-0014), with no exception:
    /// the boot that retires an epoch derives its key, keeps it open for
    /// its own process, sweeps every target, and records the retirement
    /// only when the sweep left nothing under that epoch. An epoch that
    /// never held a record sweeps nothing and is recorded the same way.
    /// If the key cannot be derived the retirement is deferred to the next
    /// boot (nothing is erased where it lies), and a plan with no deriver
    /// at all is refused. Retirement stays one-way: a recorded epoch is
    /// never reopened.
    ///
    /// The sweep is spawned detached; `Activation::sweeping` says whether
    /// one started.
    pub async fn activate(&self, plan: EpochPlan) -> Result<Activation, EnvelopeError> {
        let open_ids: Vec<(u32, [u8; KEK_ID_LEN])> =
            plan.keks.iter().map(|(e, k)| (*e, k.id)).collect();
        let Some(ledger) = &self.ledger else {
            if !plan.retired.is_empty() {
                return Err(EnvelopeError::Epoch(
                    "retiring an epoch needs the epoch ledger (store_meta)".into(),
                ));
            }
            let keys = EpochKeys::new(plan.current, plan.keks, Vec::new())?;
            let activation = Activation {
                current_epoch: keys.current_epoch,
                open_epochs: keys.open_epochs(),
                retired_epochs: Vec::new(),
                previous_epoch: 0,
                retiring_epochs: Vec::new(),
                sweeping: false,
            };
            self.keyring.install_epochs(keys)?;
            return Ok(activation);
        };
        if plan.current == 0 {
            return Err(EnvelopeError::Epoch(
                "tee.store_envelope.epoch must be at least 1".into(),
            ));
        }
        // The epoch and this boot's key ids are recorded first and the
        // retirements below: an epoch whose records may still be live is
        // swept before it is retired, or "retiring" would mean "erasing
        // whatever the last sweep missed" (RFC-0014).
        let Reconciled { before, mut after } = ledger
            .reconcile(plan.current, Vec::new(), open_ids.clone())
            .await?;

        let mut keks = plan.keks;
        // Retirements this boot asks for that the ledger does not know yet.
        // Every one of them is derived and swept; only a target-less
        // runtime (nothing to sweep) records one straight away.
        let mut retire_now: Vec<u32> = Vec::new();
        let mut retire_after_sweep: Vec<u32> = Vec::new();
        // Key ids of retiring epochs the ledger does not know yet — a store
        // sealed before the ledger existed has none. Recorded with the
        // retirement, so later boots recognise those records as retired
        // (readable as absent, deleted by the sweep) instead of as another
        // deployment's.
        let mut learned_ids: Vec<(u32, [u8; KEK_ID_LEN])> = Vec::new();
        for epoch in plan.retired.iter().copied() {
            if after.retired_epochs.contains(&epoch) {
                continue;
            }
            if epoch >= plan.current {
                return Err(EnvelopeError::Epoch(format!(
                    "cannot retire epoch {epoch}: not below the current epoch {}",
                    plan.current
                )));
            }
            let recorded = after
                .kek_ids
                .iter()
                .find(|(e, _)| *e == epoch)
                .map(|(_, id)| *id);
            // Retiring without deriving would record an erasure this boot
            // cannot carry out: records under the epoch would stay in the
            // namespace, unreadable and unattributable. Refuse instead.
            let Some(deriver) = plan.deriver.as_ref() else {
                return Err(EnvelopeError::Epoch(format!(
                    "cannot retire epoch {epoch} without a key deriver: the boot that retires an \
                     epoch re-wraps the records still sealed under it first (RFC-0014). Retire \
                     from an instance whose enclave derives the store keys, or remove {epoch} \
                     from tee.store_envelope.retired_epochs"
                )));
            };
            let Some(kek) = deriver.derive(epoch) else {
                // Fail closed: the enclave could not give the key back (a
                // transient failure on this boot), so the sweep cannot move
                // what is still under the epoch. Keep it out of the
                // ledger's retired set and try again next boot.
                tracing::warn!(
                    epoch,
                    "cannot derive the key of the epoch this boot retires; the retirement is \
                     deferred to the next boot and nothing is erased"
                );
                continue;
            };
            if let Some(recorded) = recorded {
                if kek.id != recorded {
                    return Err(EnvelopeError::Epoch(format!(
                        "epoch {epoch} derives a different key than recorded: the enclave \
                         identity changed; this store belongs to another deployment"
                    )));
                }
            } else {
                learned_ids.push((epoch, kek.id));
            }
            if self.targets.is_empty() {
                // No namespace to sweep: nothing can be left behind, so the
                // retirement is recorded straight away.
                retire_now.push(epoch);
            } else {
                keks.push((epoch, kek));
                retire_after_sweep.push(epoch);
            }
        }
        let mut record_ids = open_ids.clone();
        record_ids.extend(learned_ids.iter().copied());
        if !retire_now.is_empty() || !learned_ids.is_empty() {
            after = ledger
                .reconcile(plan.current, retire_now, record_ids.clone())
                .await?
                .after;
        }
        // Every epoch the ledger records as retired stays retired, not only
        // the ones this boot's configuration names. One that was never open
        // here has no key id, and needs none: nothing was sealed under it.
        let mut retired_ids = Vec::with_capacity(after.retired_epochs.len());
        for e in &after.retired_epochs {
            if let Some((_, id)) = after.kek_ids.iter().find(|(k, _)| k == e) {
                retired_ids.push((*e, *id));
            }
        }
        let keys = EpochKeys::new(plan.current, keks, retired_ids)?;
        let current_epoch = keys.current_epoch;
        let open_epochs = keys.open_epochs();
        let retired_epochs = keys.retired_epochs();
        self.keyring.install_epochs(keys)?;
        // The rows a sweep deletes are the ones under an epoch the ledger
        // already records as retired; the epochs this boot is retiring are
        // still open, so their leftovers belong to the *next* boot's sweep
        // (RFC-0014 straggler residual).
        let erasable_through = after.retired_epochs.iter().copied().max().unwrap_or(0);
        // A retirement is pending, the epoch advanced, an earlier sweep
        // never finished, or a recorded retirement has not been swept yet:
        // in each case one scan moves everything to the current epoch and
        // deletes what is under a retired one.
        let sweeping = !self.targets.is_empty()
            && (before.rewrapped_through < current_epoch
                || !retire_after_sweep.is_empty()
                || after.retired_epochs != before.retired_epochs
                || after.erased_through < erasable_through);
        let retiring_epochs = retire_after_sweep.clone();
        if sweeping {
            let targets = self.targets.clone();
            let ledger = Arc::clone(ledger);
            tokio::spawn(async move {
                // `clean`: nothing this deployment can act on was left
                // behind. A row under a key id we have never derived is
                // counted apart (`foreign`) and warned about: it cannot be
                // attributed to any of our epochs, so it must not hold a
                // retirement — or one stray row from another deployment
                // would defer every retirement for ever.
                let mut clean = true;
                let mut blocked: Vec<u32> = Vec::new();
                for target in &targets {
                    match target.rewrap_all_boxed().await {
                        Ok(report) => {
                            tracing::info!(?report, "store envelope re-wrap sweep");
                            if report.foreign > 0 {
                                tracing::warn!(
                                    namespace = %report.namespace,
                                    foreign = report.foreign,
                                    "records sealed under a key id this deployment has never \
                                     derived; they are left in place and hold nothing up"
                                );
                            }
                            if report.conflicts > 0 || report.unreadable > 0 {
                                clean = false;
                            }
                            blocked.extend(report.blocked_epochs.iter().copied());
                        }
                        Err(e) => {
                            tracing::warn!(error = %e, "store envelope re-wrap sweep failed");
                            clean = false;
                            // Nothing is known about what is left: treat
                            // every retiring epoch as blocked.
                            blocked.extend(retire_after_sweep.iter().copied());
                        }
                    }
                }
                let deferred: Vec<u32> = retire_after_sweep
                    .iter()
                    .copied()
                    .filter(|e| blocked.contains(e))
                    .collect();
                if !retire_after_sweep.is_empty() {
                    if deferred.is_empty() {
                        // Only now: every record that was still under a
                        // retiring epoch is re-wrapped, so recording the
                        // retirement erases nothing that was live at this
                        // boot.
                        match ledger
                            .reconcile(current_epoch, retire_after_sweep.clone(), record_ids)
                            .await
                        {
                            Ok(_) => tracing::info!(
                                epochs = ?retire_after_sweep,
                                "epochs retired after re-wrapping the records still sealed \
                                 under them"
                            ),
                            Err(e) => tracing::warn!(
                                error = %e,
                                "could not record the retirement; it is retried at the next boot"
                            ),
                        }
                    } else {
                        tracing::warn!(
                            epochs = ?deferred,
                            "retirement deferred: the sweep left records sealed under these \
                             epochs, so they stay open and the next boot tries again"
                        );
                    }
                }
                if clean {
                    match ledger.mark_rewrapped(current_epoch).await {
                        Ok(()) => tracing::info!(
                            epoch = current_epoch,
                            "every consent record is sealed under the current epoch; earlier \
                             epochs may be retired"
                        ),
                        Err(e) => tracing::warn!(error = %e, "could not record the re-wrap"),
                    }
                    if erasable_through > 0 {
                        match ledger.mark_erased(erasable_through).await {
                            Ok(()) => tracing::info!(
                                epoch = erasable_through,
                                "the rows left under the retired epochs are deleted; boots stop \
                                 sweeping for them"
                            ),
                            Err(e) => {
                                tracing::warn!(error = %e, "could not record the erasure sweep")
                            }
                        }
                    }
                } else {
                    tracing::warn!(
                        epoch = current_epoch,
                        "re-wrap sweep left records behind; it runs again at the next boot"
                    );
                }
            });
        }
        Ok(Activation {
            current_epoch,
            open_epochs,
            retired_epochs,
            previous_epoch: before.current_epoch,
            retiring_epochs,
            sweeping,
        })
    }
}

fn hex(bytes: &[u8]) -> String {
    hex::encode(bytes)
}

#[cfg(test)]
mod tests {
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
        assert!(ring.install(kek(1)).is_ok());
        assert!(ring.install(kek(1)).is_ok());
        assert_eq!(
            ring.install(kek(2)),
            Err(EnvelopeError::KeyAlreadyInstalled)
        );
        assert_eq!(ring.kek_id(), Some(kek(1).id()));
        assert!(!format!("{:?}", kek(1)).contains("01010101"));
    }

    fn backend() -> InMemoryBackend {
        InMemoryBackend::open(&[NamespaceConfig::new("records")])
    }

    fn sealed(
        backend: &InMemoryBackend,
        config: EnvelopeConfig,
        ring: EnvelopeKeyring,
    ) -> EnvelopeKvStore<InMemoryNamespace> {
        EnvelopeKvStore::new(backend.namespace("records"), "records", ring, config)
    }

    #[tokio::test]
    async fn test_kv_contract_through_the_envelope() {
        let ring = EnvelopeKeyring::with_key(kek(1));
        let cfg = EnvelopeConfig::default();
        test_utils::test_basic_roundtrip(&sealed(&backend(), cfg, ring.clone())).await;
        test_utils::test_get_missing_returns_none(&sealed(&backend(), cfg, ring.clone())).await;
        test_utils::test_put_overwrites(&sealed(&backend(), cfg, ring.clone())).await;
        test_utils::test_delete(&sealed(&backend(), cfg, ring.clone())).await;
        test_utils::test_delete_missing_is_noop(&sealed(&backend(), cfg, ring.clone())).await;
        test_utils::test_list_all(&sealed(&backend(), cfg, ring.clone())).await;
        test_utils::test_list_all_empty(&sealed(&backend(), cfg, ring.clone())).await;
        test_utils::test_cas_insert_only_when_absent(&sealed(&backend(), cfg, ring.clone())).await;
        test_utils::test_cas_update_requires_current_version(&sealed(
            &backend(),
            cfg,
            ring.clone(),
        ))
        .await;
        test_utils::test_plain_put_bumps_version(&sealed(&backend(), cfg, ring)).await;
    }

    #[tokio::test]
    async fn test_backend_holds_ciphertext_only() {
        let b = backend();
        let store = sealed(
            &b,
            EnvelopeConfig::default(),
            EnvelopeKeyring::with_key(kek(1)),
        );
        store.put(b"c-1", b"access-token-SECRET").await.unwrap();

        let raw = b.namespace("records").get(b"c-1").await.unwrap().unwrap();
        assert!(is_sealed(&raw));
        assert!(!raw.windows(b"SECRET".len()).any(|w| w == b"SECRET"));
        assert_eq!(
            store.get(b"c-1").await.unwrap(),
            Some(b"access-token-SECRET".to_vec())
        );
    }

    #[tokio::test]
    async fn test_key_not_installed_fails_reads_and_writes() {
        let b = backend();
        let ring = EnvelopeKeyring::new();
        let store = sealed(&b, EnvelopeConfig::default(), ring.clone());
        let err = store.put(b"k", b"v").await.unwrap_err();
        assert!(err.to_string().contains("not installed"), "{err}");
        ring.install(kek(1)).unwrap();
        store.put(b"k", b"v").await.unwrap();
        assert_eq!(store.get(b"k").await.unwrap(), Some(b"v".to_vec()));
    }

    #[tokio::test]
    async fn test_legacy_plaintext_is_read_then_resealed_or_refused() {
        let b = backend();
        b.namespace("records").put(b"old", b"legacy").await.unwrap();
        let ring = EnvelopeKeyring::with_key(kek(1));

        let store = sealed(&b, EnvelopeConfig::default(), ring.clone());
        assert_eq!(store.get(b"old").await.unwrap(), Some(b"legacy".to_vec()));
        assert_eq!(store.list_all().await.unwrap().len(), 1);
        store.put(b"old", b"legacy").await.unwrap();
        assert!(is_sealed(
            &b.namespace("records").get(b"old").await.unwrap().unwrap()
        ));

        b.namespace("records")
            .put(b"old2", b"legacy")
            .await
            .unwrap();
        let strict = sealed(
            &b,
            EnvelopeConfig {
                enabled: true,
                accept_plaintext: false,
            },
            ring,
        );
        assert!(strict
            .get(b"old2")
            .await
            .unwrap_err()
            .to_string()
            .contains("accept_plaintext"));
        assert!(strict.list_all().await.is_err());
        assert_eq!(strict.get(b"old").await.unwrap(), Some(b"legacy".to_vec()));
    }

    #[tokio::test]
    async fn test_disabled_envelope_is_plaintext_and_refuses_sealed_records() {
        let b = backend();
        let ring = EnvelopeKeyring::with_key(kek(1));
        sealed(&b, EnvelopeConfig::default(), ring.clone())
            .put(b"sealed", b"v")
            .await
            .unwrap();
        let off = sealed(
            &b,
            EnvelopeConfig {
                enabled: false,
                accept_plaintext: true,
            },
            ring,
        );
        off.put(b"plain", b"v").await.unwrap();
        assert_eq!(
            b.namespace("records").get(b"plain").await.unwrap(),
            Some(b"v".to_vec())
        );
        assert!(off
            .get(b"sealed")
            .await
            .unwrap_err()
            .to_string()
            .contains("disabled"));
    }

    // ── Epochs (RFC-0014) ──────────────────────────────────────────────

    fn epochs(current: u32, open: &[u8], retired: &[u8]) -> EpochKeys {
        let keks: Vec<(u32, StoreKek)> = open.iter().map(|&e| (u32::from(e), kek(e))).collect();
        let retired: Vec<(u32, [u8; 8])> = retired
            .iter()
            .map(|&e| (u32::from(e), kek(e).id()))
            .collect();
        EpochKeys::new(current, keks, retired).unwrap()
    }

    /// The plan a binary hands `activate`: `open` epochs' keys, `retired`
    /// epochs, and the deriver that gives a retiring epoch's key back for
    /// the one boot that retires it.
    fn plan_with_keys(current: u32, open: &[u8], retired: &[u32]) -> EpochPlan {
        EpochPlan {
            current,
            keks: open.iter().map(|&e| (u32::from(e), kek(e))).collect(),
            retired: retired.to_vec(),
            deriver: Some(Arc::new(|epoch: u32| u8::try_from(epoch).ok().map(kek))),
        }
    }

    /// Like [`plan_with_keys`] but with the deriver the test wants: `None`
    /// for no deriver at all, or one that refuses some epochs.
    fn plan_with_deriver(
        current: u32,
        open: &[u8],
        retired: &[u32],
        deriver: Option<Arc<dyn EpochKeyDeriver>>,
    ) -> EpochPlan {
        EpochPlan {
            current,
            keks: open.iter().map(|&e| (u32::from(e), kek(e))).collect(),
            retired: retired.to_vec(),
            deriver,
        }
    }

    /// A backend with the two namespaces a runtime needs.
    fn store_and_meta() -> InMemoryBackend {
        InMemoryBackend::open(&[
            NamespaceConfig::new("records"),
            NamespaceConfig::new("store_meta"),
        ])
    }

    /// Wait until `check` holds, or give up (the sweep is detached).
    async fn eventually(
        mut check: impl FnMut() -> std::pin::Pin<Box<dyn std::future::Future<Output = bool> + Send>>,
    ) -> bool {
        for _ in 0..50 {
            if check().await {
                return true;
            }
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        }
        false
    }

    #[test]
    fn test_labels_and_epoch_keys() {
        assert_eq!(store_kek_label(1), STORE_KEK_LABEL);
        assert_eq!(store_kek_label(2), b"bdp-store-kek-v1/2");
        let keys = epochs(2, &[1, 2], &[]);
        assert_eq!(keys.open_epochs(), vec![1, 2]);
        assert!(
            EpochKeys::new(2, vec![(1, kek(1))], vec![]).is_err(),
            "current needs a key"
        );
        assert!(
            EpochKeys::new(2, vec![(2, kek(2))], vec![(2, kek(2).id())]).is_err(),
            "cannot retire the current epoch"
        );
    }

    #[test]
    fn test_rewrap_keeps_the_payload_and_moves_the_key() {
        let old = kek(1);
        let new = kek(2);
        let record = seal(&old, b"ns", b"k", b"token");
        let moved = rewrap(&old, &new, b"ns", b"k", &record).unwrap();
        assert_eq!(record_kek_id(&moved), Some(new.id()));
        assert_eq!(
            &moved[HEADER_LEN - 24..],
            &record[HEADER_LEN - 24..],
            "payload nonce and ciphertext unchanged"
        );
        assert_eq!(open(&new, b"ns", b"k", &moved).unwrap(), b"token");
        assert!(matches!(
            open(&old, b"ns", b"k", &moved),
            Err(EnvelopeError::WrongKek { .. })
        ));
        // Wrong old key, or another namespace: refused.
        assert!(matches!(
            rewrap(&kek(3), &new, b"ns", b"k", &record),
            Err(EnvelopeError::WrongKek { .. })
        ));
        assert!(matches!(
            rewrap(&old, &new, b"other", b"k", &record),
            Err(EnvelopeError::Tampered)
        ));
    }

    #[tokio::test]
    async fn test_rotation_opens_old_records_and_rewrap_all_moves_them() {
        let b = backend();
        // Epoch 1 writes two records; one legacy plaintext record too.
        sealed(
            &b,
            EnvelopeConfig::default(),
            EnvelopeKeyring::with_key(kek(1)),
        )
        .put(b"a", b"v-a")
        .await
        .unwrap();
        sealed(
            &b,
            EnvelopeConfig::default(),
            EnvelopeKeyring::with_key(kek(1)),
        )
        .put(b"b", b"v-b")
        .await
        .unwrap();
        b.namespace("records")
            .put(b"legacy", b"plain")
            .await
            .unwrap();

        // Rotated to epoch 2: everything still opens, new writes use epoch 2.
        let store = sealed(
            &b,
            EnvelopeConfig::default(),
            EnvelopeKeyring::with_keys(epochs(2, &[1, 2], &[])),
        );
        assert_eq!(store.get(b"a").await.unwrap(), Some(b"v-a".to_vec()));
        store.put(b"c", b"v-c").await.unwrap();
        assert_eq!(
            record_kek_id(&b.namespace("records").get(b"c").await.unwrap().unwrap()),
            Some(kek(2).id())
        );

        let report = store.rewrap_all().await.unwrap();
        assert_eq!(
            report,
            RewrapReport {
                namespace: "records".into(),
                scanned: 4,
                rewrapped: 3,
                conflicts: 0,
                retired: 0,
                unreadable: 0,
                foreign: 0,
                blocked_epochs: Vec::new(),
            }
        );
        for k in [b"a".as_slice(), b"b", b"legacy", b"c"] {
            let raw = b.namespace("records").get(k).await.unwrap().unwrap();
            assert_eq!(
                record_kek_id(&raw),
                Some(kek(2).id()),
                "{:?}",
                String::from_utf8_lossy(k)
            );
        }
        assert_eq!(store.get(b"legacy").await.unwrap(), Some(b"plain".to_vec()));
        assert_eq!(store.get(b"a").await.unwrap(), Some(b"v-a".to_vec()));
    }

    #[tokio::test]
    async fn test_retired_epoch_records_are_erased() {
        let b = backend();
        sealed(
            &b,
            EnvelopeConfig::default(),
            EnvelopeKeyring::with_key(kek(1)),
        )
        .put(b"old", b"secret")
        .await
        .unwrap();
        let store = sealed(
            &b,
            EnvelopeConfig::default(),
            EnvelopeKeyring::with_keys(epochs(2, &[2], &[1])),
        );
        store.put(b"new", b"fresh").await.unwrap();
        // Sealed under the retired epoch: reads as absent (erased by policy),
        // while the versioned read still names the reason.
        assert_eq!(store.get(b"old").await.unwrap(), None);
        let err = store.get_versioned(b"old").await.unwrap_err().to_string();
        assert!(err.contains("retired epoch 1"), "{err}");
        assert_eq!(store.get(b"new").await.unwrap(), Some(b"fresh".to_vec()));
        // A scan skips the retired record instead of failing on it, and
        // still returns the others.
        assert_eq!(
            store.list_all().await.unwrap(),
            vec![(b"new".to_vec(), b"fresh".to_vec())]
        );
        let report = store.rewrap_all().await.unwrap();
        assert_eq!(report.retired, 1);
        assert_eq!(report.rewrapped, 0);
        // The row is gone from the backend, not merely unreadable.
        assert_eq!(b.namespace("records").get(b"old").await.unwrap(), None);
        assert_eq!(
            b.namespace("records").list_all().await.unwrap().len(),
            1,
            "only the current record is left"
        );
        assert_eq!(
            store.list_all().await.unwrap(),
            vec![(b"new".to_vec(), b"fresh".to_vec())]
        );
    }

    /// A backend that changes a record between the sweep's read and its
    /// compare-and-swap, once.
    #[derive(Clone, Copy, PartialEq, Eq)]
    enum Meddle {
        /// Delete it: the CAS conflicts with `current: None`.
        Delete,
        /// Rewrite it under the current epoch: the CAS conflicts with a
        /// record the sweep wanted anyway.
        SealUnderCurrent,
        /// Rewrite it under the current epoch between the sweep's read of
        /// the record and its re-read before deleting a retired one.
        SealUnderCurrentOnReread,
    }

    #[derive(Clone)]
    struct Meddling {
        inner: InMemoryNamespace,
        meddle: Meddle,
        done: Arc<AtomicBool>,
        reads: Arc<std::sync::atomic::AtomicUsize>,
    }

    impl Meddling {
        fn new(inner: InMemoryNamespace, meddle: Meddle) -> Self {
            Self {
                inner,
                meddle,
                done: Arc::new(AtomicBool::new(false)),
                reads: Arc::new(std::sync::atomic::AtomicUsize::new(0)),
            }
        }
    }

    impl KvStore for Meddling {
        async fn get(&self, key: &[u8]) -> Result<Option<Vec<u8>>, KvError> {
            self.inner.get(key).await
        }
        async fn put(&self, key: &[u8], value: &[u8]) -> Result<(), KvError> {
            self.inner.put(key, value).await
        }
        async fn delete(&self, key: &[u8]) -> Result<(), KvError> {
            self.inner.delete(key).await
        }
        async fn list_all(&self) -> Result<Vec<(Vec<u8>, Vec<u8>)>, KvError> {
            self.inner.list_all().await
        }
        async fn get_versioned(&self, key: &[u8]) -> Result<Option<Versioned>, KvError> {
            if self.meddle == Meddle::SealUnderCurrentOnReread
                && self.reads.fetch_add(1, Ordering::SeqCst) == 1
            {
                let record = seal(&kek(2), b"records", key, b"rewritten");
                self.inner.put(key, &record).await?;
            }
            self.inner.get_versioned(key).await
        }
        async fn put_if_version(
            &self,
            key: &[u8],
            expected: Option<u64>,
            value: &[u8],
        ) -> Result<CasOutcome, KvError> {
            if !self.done.swap(true, Ordering::SeqCst) {
                match self.meddle {
                    Meddle::Delete => self.inner.delete(key).await?,
                    Meddle::SealUnderCurrent => {
                        let record = seal(&kek(2), b"records", key, b"rewritten");
                        self.inner.put(key, &record).await?;
                    }
                    // Meddles on the re-read instead.
                    Meddle::SealUnderCurrentOnReread => {}
                }
            }
            self.inner.put_if_version(key, expected, value).await
        }
    }

    /// Counts what the sweep asks of the backend.
    #[derive(Clone)]
    struct Counting {
        inner: InMemoryNamespace,
        lists: Arc<std::sync::atomic::AtomicUsize>,
        reads: Arc<std::sync::atomic::AtomicUsize>,
    }

    impl KvStore for Counting {
        async fn get(&self, key: &[u8]) -> Result<Option<Vec<u8>>, KvError> {
            self.inner.get(key).await
        }
        async fn put(&self, key: &[u8], value: &[u8]) -> Result<(), KvError> {
            self.inner.put(key, value).await
        }
        async fn delete(&self, key: &[u8]) -> Result<(), KvError> {
            self.inner.delete(key).await
        }
        async fn list_all(&self) -> Result<Vec<(Vec<u8>, Vec<u8>)>, KvError> {
            self.lists.fetch_add(1, Ordering::SeqCst);
            self.inner.list_all().await
        }
        async fn list_keys_with_prefix(&self, prefix: &[u8]) -> Result<Vec<Vec<u8>>, KvError> {
            self.inner.list_keys_with_prefix(prefix).await
        }
        async fn get_versioned(&self, key: &[u8]) -> Result<Option<Versioned>, KvError> {
            self.reads.fetch_add(1, Ordering::SeqCst);
            self.inner.get_versioned(key).await
        }
        async fn put_if_version(
            &self,
            key: &[u8],
            expected: Option<u64>,
            value: &[u8],
        ) -> Result<CasOutcome, KvError> {
            self.inner.put_if_version(key, expected, value).await
        }
        async fn rewrite_if_version(
            &self,
            key: &[u8],
            expected: u64,
            value: &[u8],
        ) -> Result<CasOutcome, KvError> {
            self.inner.rewrite_if_version(key, expected, value).await
        }
    }

    /// The sweep lists keys, never values, and reads each record once.
    #[tokio::test]
    async fn test_rewrap_all_lists_keys_only_and_reads_each_record_once() {
        let b = backend();
        let old = sealed(
            &b,
            EnvelopeConfig::default(),
            EnvelopeKeyring::with_key(kek(1)),
        );
        for k in [b"a", b"b", b"c"] {
            old.put(k, b"v").await.unwrap();
        }
        let counting = Counting {
            inner: b.namespace("records"),
            lists: Arc::new(std::sync::atomic::AtomicUsize::new(0)),
            reads: Arc::new(std::sync::atomic::AtomicUsize::new(0)),
        };
        let store = EnvelopeKvStore::new(
            counting.clone(),
            "records",
            EnvelopeKeyring::with_keys(epochs(2, &[1, 2], &[])),
            EnvelopeConfig::default(),
        );
        let report = store.rewrap_all().await.unwrap();
        assert_eq!((report.scanned, report.rewrapped), (3, 3));
        assert_eq!(
            counting.lists.load(Ordering::SeqCst),
            0,
            "values are not listed"
        );
        assert_eq!(
            counting.reads.load(Ordering::SeqCst),
            3,
            "one read per record"
        );
    }

    /// Re-sealing a record says nothing about its age: a TTL row keeps the
    /// deadline it had (a re-wrap must not extend `pending_index` rows by a
    /// retention period on every epoch activation).
    #[tokio::test]
    async fn test_rewrap_all_keeps_the_ttl_deadline() {
        let ttl = std::time::Duration::from_millis(80);
        let b = InMemoryBackend::open(&[NamespaceConfig::new("records").with_ttl(ttl)]);
        sealed(
            &b,
            EnvelopeConfig::default(),
            EnvelopeKeyring::with_key(kek(1)),
        )
        .put(b"a", b"v-a")
        .await
        .unwrap();
        tokio::time::sleep(ttl / 2).await;
        let store = sealed(
            &b,
            EnvelopeConfig::default(),
            EnvelopeKeyring::with_keys(epochs(2, &[1, 2], &[])),
        );
        let report = store.rewrap_all().await.unwrap();
        assert_eq!((report.scanned, report.rewrapped), (1, 1));
        assert_eq!(
            record_kek_id(&b.namespace("records").get(b"a").await.unwrap().unwrap()),
            Some(kek(2).id()),
            "moved to the current epoch"
        );
        tokio::time::sleep(ttl / 2 + ttl / 4).await;
        assert_eq!(
            store.get(b"a").await.unwrap(),
            None,
            "the re-wrap did not renew the deadline"
        );
    }

    /// A record that changed under the sweep is not a conflict when the
    /// change is what the sweep wanted: gone, or already under the current
    /// epoch (RFC-0014).
    #[tokio::test]
    async fn test_rewrap_all_counts_a_record_that_moved_under_it_as_done() {
        for (meddle, expected) in [
            (Meddle::Delete, (0usize, 0usize)),
            (Meddle::SealUnderCurrent, (1usize, 0usize)),
        ] {
            let b = backend();
            sealed(
                &b,
                EnvelopeConfig::default(),
                EnvelopeKeyring::with_key(kek(1)),
            )
            .put(b"a", b"v")
            .await
            .unwrap();
            let store = EnvelopeKvStore::new(
                Meddling::new(b.namespace("records"), meddle),
                "records",
                EnvelopeKeyring::with_keys(epochs(2, &[1, 2], &[])),
                EnvelopeConfig::default(),
            );
            let report = store.rewrap_all().await.unwrap();
            assert_eq!(
                (report.rewrapped, report.conflicts),
                expected,
                "{}",
                if meddle == Meddle::Delete {
                    "a record deleted under the sweep leaves nothing to re-wrap"
                } else {
                    "a record already under the current epoch is the outcome we wanted"
                }
            );
            assert_eq!(report.unreadable, 0);
        }
    }

    /// A record under a retired epoch that is rewritten between the read
    /// and the delete is left to its writer.
    #[tokio::test]
    async fn test_the_sweep_does_not_delete_a_retired_record_that_moved() {
        let b = backend();
        sealed(
            &b,
            EnvelopeConfig::default(),
            EnvelopeKeyring::with_key(kek(1)),
        )
        .put(b"old", b"secret")
        .await
        .unwrap();
        // The record is rewritten under the current epoch between the
        // sweep's read and its re-read: the sweep must not delete it.
        let store = EnvelopeKvStore::new(
            Meddling::new(b.namespace("records"), Meddle::SealUnderCurrentOnReread),
            "records",
            EnvelopeKeyring::with_keys(epochs(2, &[2], &[1])),
            EnvelopeConfig::default(),
        );
        let report = store.rewrap_all().await.unwrap();
        assert_eq!(report.retired, 0, "nothing was erased");
        assert_eq!(report.rewrapped, 1);
        assert_eq!(
            store.get(b"old").await.unwrap(),
            Some(b"rewritten".to_vec()),
            "the record survives, under the current epoch"
        );
    }

    #[tokio::test]
    async fn test_ledger_refuses_rollback_and_records_progress() {
        let b = InMemoryBackend::open(&[NamespaceConfig::new("store_meta")]);
        let ledger = KvEpochLedger::new(b.namespace("store_meta"));
        let ids1 = vec![(1, kek(1).id())];
        let r = ledger.reconcile(1, vec![], ids1.clone()).await.unwrap();
        assert_eq!(r.before, EpochLedgerState::default());
        assert_eq!(r.after.kek_ids, ids1);
        ledger.mark_rewrapped(1).await.unwrap();
        let ids12 = vec![(1, kek(1).id()), (2, kek(2).id())];
        let r = ledger.reconcile(2, vec![], ids12.clone()).await.unwrap();
        assert_eq!(r.before.current_epoch, 1);
        assert_eq!(r.before.rewrapped_through, 1);
        assert_eq!(r.after.kek_ids, ids12);
        let err = ledger
            .reconcile(1, vec![], ids1.clone())
            .await
            .unwrap_err()
            .to_string();
        assert!(err.contains("rollback"), "{err}");
        let err = ledger
            .reconcile(2, vec![2], ids12.clone())
            .await
            .unwrap_err()
            .to_string();
        assert!(err.contains("not below"), "{err}");
        // Another deployment's store: epoch 1 derives a different key.
        let err = ledger
            .reconcile(2, vec![], vec![(1, kek(9).id())])
            .await
            .unwrap_err()
            .to_string();
        assert!(err.contains("another deployment"), "{err}");
        ledger
            .reconcile(2, vec![1], vec![(2, kek(2).id())])
            .await
            .unwrap();
        let (state, _) = ledger.read().await.unwrap();
        assert_eq!(state.retired_epochs, vec![1]);
        assert_eq!(state.kek_ids, ids12, "the retired epoch's id stays known");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn test_runtime_activation_sweeps_after_rotation() {
        let b = InMemoryBackend::open(&[
            NamespaceConfig::new("records"),
            NamespaceConfig::new("store_meta"),
        ]);
        sealed(
            &b,
            EnvelopeConfig::default(),
            EnvelopeKeyring::with_key(kek(1)),
        )
        .put(b"a", b"v")
        .await
        .unwrap();
        let ring = EnvelopeKeyring::new();
        let target = Arc::new(sealed(&b, EnvelopeConfig::default(), ring.clone()));
        let ledger = Arc::new(KvEpochLedger::new(b.namespace("store_meta")));
        let runtime = EnvelopeRuntime::new(ring.clone())
            .with_target(target.clone())
            .with_ledger(ledger.clone());
        let plan = plan_with_keys;
        let act = runtime.activate(plan(2, &[1, 2], &[])).await.unwrap();
        assert!(act.sweeping);
        assert_eq!(act.previous_epoch, 0);
        // Wait for the sweep.
        for _ in 0..50 {
            if ledger.read().await.unwrap().0.rewrapped_through == 2 {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        }
        assert_eq!(ledger.read().await.unwrap().0.rewrapped_through, 2);
        assert_eq!(
            record_kek_id(&b.namespace("records").get(b"a").await.unwrap().unwrap()),
            Some(kek(2).id())
        );
        // A rollback refuses activation.
        let runtime2 = EnvelopeRuntime::new(EnvelopeKeyring::new()).with_ledger(ledger.clone());
        assert!(runtime2.activate(plan(1, &[1], &[])).await.is_err());
        // Retiring epoch 1 works from the ledger's memory of its key id,
        // without epoch 1's key in the plan; records under it are erased.
        let ring3 = EnvelopeKeyring::new();
        let store3 = sealed(&b, EnvelopeConfig::default(), ring3.clone());
        let runtime3 = EnvelopeRuntime::new(ring3.clone()).with_ledger(ledger.clone());
        let act3 = runtime3.activate(plan(2, &[2], &[1])).await.unwrap();
        assert_eq!(act3.retired_epochs, vec![1]);
        assert_eq!(
            store3.get(b"a").await.unwrap(),
            Some(b"v".to_vec()),
            "already re-wrapped to epoch 2"
        );
        // An epoch that never held a record here goes through the same
        // path: its key is derived, its id recorded, and (no namespace to
        // sweep) the retirement recorded straight away.
        let runtime4 = EnvelopeRuntime::new(EnvelopeKeyring::new()).with_ledger(ledger.clone());
        let act4 = runtime4.activate(plan(4, &[2, 4], &[1, 3])).await.unwrap();
        assert_eq!(
            act4.retired_epochs,
            vec![1, 3],
            "both retired epochs are known by their key id"
        );
        assert_eq!(ledger.read().await.unwrap().0.retired_epochs, vec![1, 3]);
        assert!(
            ledger
                .read()
                .await
                .unwrap()
                .0
                .kek_ids
                .contains(&(3, kek(3).id())),
            "the retiring boot recorded the epoch's key id, so its records are recognised"
        );
    }

    /// A fresh deployment configured at a later epoch with the earlier one
    /// already retired boots: the epoch is derived and swept like any
    /// other (it holds nothing, so the sweep is trivial), the retirement is
    /// recorded when the sweep comes back clean, and the one-way rule
    /// still holds afterwards.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn test_fresh_deployment_with_a_never_open_retired_epoch_boots() {
        let b = InMemoryBackend::open(&[
            NamespaceConfig::new("records"),
            NamespaceConfig::new("store_meta"),
        ]);
        let ledger = Arc::new(KvEpochLedger::new(b.namespace("store_meta")));
        let ring = EnvelopeKeyring::new();
        let store = sealed(&b, EnvelopeConfig::default(), ring.clone());
        let runtime = EnvelopeRuntime::new(ring.clone())
            .with_target(Arc::new(sealed(
                &b,
                EnvelopeConfig::default(),
                ring.clone(),
            )))
            .with_ledger(ledger.clone());

        let act = runtime
            .activate(plan_with_keys(2, &[2], &[1]))
            .await
            .expect("epoch 2 with epoch 1 retired boots on an empty store");
        assert_eq!(act.current_epoch, 2);
        assert_eq!(
            act.open_epochs,
            vec![1, 2],
            "the retiring epoch stays open for the boot that sweeps it"
        );
        assert!(act.retired_epochs.is_empty(), "not retired until swept");
        assert_eq!(act.retiring_epochs, vec![1]);
        assert!(act.sweeping);
        for _ in 0..50 {
            if ledger.read().await.unwrap().0.retired_epochs == vec![1] {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        }
        assert_eq!(
            ledger.read().await.unwrap().0.retired_epochs,
            vec![1],
            "a sweep over an epoch that holds nothing is clean, so the retirement is recorded"
        );

        store.put(b"a", b"v").await.unwrap();
        assert_eq!(store.get(b"a").await.unwrap(), Some(b"v".to_vec()));

        // Retirement stays one-way: a later boot cannot reopen epoch 1.
        let runtime2 = EnvelopeRuntime::new(EnvelopeKeyring::new()).with_ledger(ledger);
        let err = runtime2
            .activate(plan_with_keys(2, &[1, 2], &[]))
            .await
            .unwrap_err()
            .to_string();
        assert!(err.contains("cannot be reopened"), "{err}");
    }

    /// Re-wrap-then-retire (RFC-0014): a record a straggler wrote under an
    /// epoch that is now being retired is moved to the current epoch
    /// before the retirement is recorded, not erased where it lies.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn test_retiring_an_epoch_rewraps_the_records_still_under_it() {
        let b = InMemoryBackend::open(&[
            NamespaceConfig::new("records"),
            NamespaceConfig::new("store_meta"),
        ]);
        let ledger = Arc::new(KvEpochLedger::new(b.namespace("store_meta")));

        // Epoch 1 → 2, sweep completed.
        let ring = EnvelopeKeyring::new();
        let runtime = EnvelopeRuntime::new(ring.clone())
            .with_target(Arc::new(sealed(
                &b,
                EnvelopeConfig::default(),
                ring.clone(),
            )))
            .with_ledger(ledger.clone());
        runtime
            .activate(plan_with_keys(2, &[1, 2], &[]))
            .await
            .unwrap();
        for _ in 0..50 {
            if ledger.read().await.unwrap().0.rewrapped_through == 2 {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        }
        assert_eq!(ledger.read().await.unwrap().0.rewrapped_through, 2);

        // An instance still running epoch 1 writes after that sweep.
        sealed(
            &b,
            EnvelopeConfig::default(),
            EnvelopeKeyring::with_key(kek(1)),
        )
        .put(b"straggler", b"live")
        .await
        .unwrap();

        // The boot that retires epoch 1 sweeps first.
        let ring2 = EnvelopeKeyring::new();
        let store2 = sealed(&b, EnvelopeConfig::default(), ring2.clone());
        let runtime2 = EnvelopeRuntime::new(ring2.clone())
            .with_target(Arc::new(sealed(
                &b,
                EnvelopeConfig::default(),
                ring2.clone(),
            )))
            .with_ledger(ledger.clone());
        let act = runtime2
            .activate(plan_with_keys(2, &[2], &[1]))
            .await
            .unwrap();
        assert!(act.sweeping);
        assert_eq!(act.retiring_epochs, vec![1]);
        assert!(
            act.retired_epochs.is_empty(),
            "epoch 1 stays open until its records have moved"
        );
        for _ in 0..50 {
            if ledger.read().await.unwrap().0.retired_epochs == vec![1] {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        }
        assert_eq!(ledger.read().await.unwrap().0.retired_epochs, vec![1]);
        assert_eq!(
            record_kek_id(
                &b.namespace("records")
                    .get(b"straggler")
                    .await
                    .unwrap()
                    .expect("the record is re-wrapped, not deleted")
            ),
            Some(kek(2).id())
        );
        assert_eq!(
            store2.get(b"straggler").await.unwrap(),
            Some(b"live".to_vec())
        );
    }

    /// A store sealed under epoch 1 by a build that had no epoch ledger
    /// (RFC-0010) is re-wrapped when its epoch is retired, not wedged: the
    /// retiring boot derives epoch 1's key even though the ledger has no
    /// `kek_id` for it, records the id, sweeps, and only then retires.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn test_a_pre_ledger_store_is_rewrapped_when_its_epoch_is_retired() {
        let b = store_and_meta();
        // Sealed before the ledger existed: nothing in `store_meta`.
        sealed(
            &b,
            EnvelopeConfig::default(),
            EnvelopeKeyring::with_key(kek(1)),
        )
        .put(b"c-1", b"token")
        .await
        .unwrap();
        assert_eq!(b.namespace("store_meta").list_all().await.unwrap().len(), 0);

        // The first boot on the new build, configured as the ops guide's
        // shortcut does it: epoch 2 with epoch 1 already retired.
        let ring = EnvelopeKeyring::new();
        let store = sealed(&b, EnvelopeConfig::default(), ring.clone());
        let ledger = Arc::new(KvEpochLedger::new(b.namespace("store_meta")));
        let runtime = EnvelopeRuntime::new(ring.clone())
            .with_target(Arc::new(sealed(
                &b,
                EnvelopeConfig::default(),
                ring.clone(),
            )))
            .with_ledger(ledger.clone());
        let act = runtime
            .activate(plan_with_keys(2, &[2], &[1]))
            .await
            .unwrap();
        assert_eq!(act.retiring_epochs, vec![1]);
        assert!(act.retired_epochs.is_empty(), "not before the sweep");

        let l = Arc::clone(&ledger);
        assert!(
            eventually(move || {
                let l = Arc::clone(&l);
                Box::pin(async move { l.read().await.unwrap().0.retired_epochs == vec![1] })
            })
            .await,
            "the retirement is recorded once the sweep is clean"
        );
        // The record is readable, under the current epoch, and the scans
        // that a wedged store fails (janitor, `find_by`) work.
        assert_eq!(store.get(b"c-1").await.unwrap(), Some(b"token".to_vec()));
        assert_eq!(
            record_kek_id(&b.namespace("records").get(b"c-1").await.unwrap().unwrap()),
            Some(kek(2).id())
        );
        assert_eq!(store.list_all().await.unwrap().len(), 1);
        assert!(
            ledger
                .read()
                .await
                .unwrap()
                .0
                .kek_ids
                .contains(&(1, kek(1).id())),
            "the ledger learned the retiring epoch's key id"
        );
    }

    /// Fail closed: a deriver that cannot produce the retiring epoch's key
    /// defers the retirement to the next boot instead of recording an
    /// erasure this boot cannot carry out.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn test_a_deriver_that_refuses_defers_the_retirement() {
        let b = store_and_meta();
        sealed(
            &b,
            EnvelopeConfig::default(),
            EnvelopeKeyring::with_key(kek(1)),
        )
        .put(b"c-1", b"token")
        .await
        .unwrap();
        let ledger = Arc::new(KvEpochLedger::new(b.namespace("store_meta")));
        let ring = EnvelopeKeyring::new();
        let runtime = EnvelopeRuntime::new(ring.clone())
            .with_target(Arc::new(sealed(
                &b,
                EnvelopeConfig::default(),
                ring.clone(),
            )))
            .with_ledger(ledger.clone());
        // The enclave answers for every epoch but the one being retired.
        let deriver: Arc<dyn EpochKeyDeriver> = Arc::new(|epoch: u32| {
            (epoch != 1)
                .then(|| u8::try_from(epoch).ok().map(kek))
                .flatten()
        });
        let act = runtime
            .activate(plan_with_deriver(2, &[2], &[1], Some(deriver)))
            .await
            .expect("the boot goes on; only the retirement waits");
        assert!(act.retiring_epochs.is_empty());
        assert!(act.retired_epochs.is_empty());

        // Give any sweep time to run, then check nothing was erased.
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        assert!(
            ledger.read().await.unwrap().0.retired_epochs.is_empty(),
            "the retirement is not recorded without the key"
        );
        assert_eq!(
            record_kek_id(&b.namespace("records").get(b"c-1").await.unwrap().unwrap()),
            Some(kek(1).id()),
            "the record is still there, still under epoch 1"
        );
    }

    /// A plan with no deriver at all cannot retire: refusing is the only
    /// fail-closed answer, since the boot could neither re-wrap nor
    /// recognise what is left under the epoch.
    #[tokio::test]
    async fn test_retiring_without_a_deriver_is_refused() {
        let b = store_and_meta();
        let ledger = Arc::new(KvEpochLedger::new(b.namespace("store_meta")));
        let runtime = EnvelopeRuntime::new(EnvelopeKeyring::new()).with_ledger(ledger);
        let err = runtime
            .activate(plan_with_deriver(2, &[2], &[1], None))
            .await
            .unwrap_err()
            .to_string();
        assert!(err.contains("cannot retire epoch 1"), "{err}");
        assert!(err.contains("key deriver"), "{err}");
    }

    /// `tee.store_envelope.epoch = 0` is refused (epochs start at 1).
    #[tokio::test]
    async fn test_epoch_zero_is_refused() {
        let b = store_and_meta();
        let ledger = Arc::new(KvEpochLedger::new(b.namespace("store_meta")));
        let runtime = EnvelopeRuntime::new(EnvelopeKeyring::new()).with_ledger(ledger);
        let err = runtime
            .activate(plan_with_keys(0, &[1], &[]))
            .await
            .unwrap_err()
            .to_string();
        assert!(err.contains("must be at least 1"), "{err}");
    }

    /// The straggler residual: a record written under an epoch *after* the
    /// sweep that retired it stays until a sweep deletes it, and
    /// `erased_through` is what makes the next boot run that sweep.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn test_the_next_boot_sweeps_a_straggler_written_after_the_retirement() {
        let b = store_and_meta();
        let ledger = Arc::new(KvEpochLedger::new(b.namespace("store_meta")));
        let cfg = EnvelopeConfig::default();

        // The boot that retires epoch 1.
        let ring = EnvelopeKeyring::new();
        let runtime = EnvelopeRuntime::new(ring.clone())
            .with_target(Arc::new(sealed(&b, cfg, ring.clone())))
            .with_ledger(ledger.clone());
        runtime
            .activate(plan_with_keys(2, &[2], &[1]))
            .await
            .unwrap();
        let l = Arc::clone(&ledger);
        assert!(
            eventually(move || {
                let l = Arc::clone(&l);
                Box::pin(async move { l.read().await.unwrap().0.retired_epochs == vec![1] })
            })
            .await
        );
        assert_eq!(
            ledger.read().await.unwrap().0.erased_through,
            0,
            "a sweep cannot have deleted what is written after it"
        );

        // An instance still on epoch 1 writes after that sweep.
        sealed(&b, cfg, EnvelopeKeyring::with_key(kek(1)))
            .put(b"straggler", b"live")
            .await
            .unwrap();

        // The next boot sweeps once more and deletes it.
        let ring2 = EnvelopeKeyring::new();
        let runtime2 = EnvelopeRuntime::new(ring2.clone())
            .with_target(Arc::new(sealed(&b, cfg, ring2.clone())))
            .with_ledger(ledger.clone());
        let act2 = runtime2
            .activate(plan_with_keys(2, &[2], &[1]))
            .await
            .unwrap();
        assert!(
            act2.sweeping,
            "the rows left under a retired epoch have not been swept yet"
        );
        let l = Arc::clone(&ledger);
        assert!(
            eventually(move || {
                let l = Arc::clone(&l);
                Box::pin(async move { l.read().await.unwrap().0.erased_through == 1 })
            })
            .await,
            "the sweep records that it emptied the retired epoch"
        );
        assert_eq!(
            b.namespace("records").get(b"straggler").await.unwrap(),
            None,
            "the straggler's row is deleted, not merely unreadable"
        );

        // And the boot after that has nothing to sweep.
        let ring3 = EnvelopeKeyring::new();
        let runtime3 = EnvelopeRuntime::new(ring3.clone())
            .with_target(Arc::new(sealed(&b, cfg, ring3.clone())))
            .with_ledger(ledger.clone());
        let act3 = runtime3
            .activate(plan_with_keys(2, &[2], &[1]))
            .await
            .unwrap();
        assert!(!act3.sweeping, "everything is swept; no scan at boot");
    }

    /// A record under a key id this deployment never derived (another
    /// deployment's row) is reported and left alone: it must not defer the
    /// retirement of an unrelated epoch for ever.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn test_a_foreign_record_does_not_defer_a_retirement() {
        let b = store_and_meta();
        let cfg = EnvelopeConfig::default();
        sealed(&b, cfg, EnvelopeKeyring::with_key(kek(1)))
            .put(b"ours", b"v")
            .await
            .unwrap();
        // Another deployment's record, dropped into the namespace.
        b.namespace("records")
            .put(b"theirs", &seal(&kek(9), b"records", b"theirs", b"v"))
            .await
            .unwrap();

        let ledger = Arc::new(KvEpochLedger::new(b.namespace("store_meta")));
        let ring = EnvelopeKeyring::new();
        let runtime = EnvelopeRuntime::new(ring.clone())
            .with_target(Arc::new(sealed(&b, cfg, ring.clone())))
            .with_ledger(ledger.clone());
        runtime
            .activate(plan_with_keys(2, &[2], &[1]))
            .await
            .unwrap();
        let l = Arc::clone(&ledger);
        assert!(
            eventually(move || {
                let l = Arc::clone(&l);
                Box::pin(async move { l.read().await.unwrap().0.retired_epochs == vec![1] })
            })
            .await,
            "a foreign record does not hold the retirement"
        );
        assert!(
            b.namespace("records")
                .get(b"theirs")
                .await
                .unwrap()
                .is_some(),
            "and it is left where it is"
        );
    }

    /// A ledger store that lets another instance write between the read and
    /// the compare-and-swap, once — the simultaneous-first-boot race.
    #[derive(Clone)]
    struct RaceOnce {
        inner: InMemoryNamespace,
        raced: Arc<AtomicBool>,
    }

    impl KvStore for RaceOnce {
        async fn get(&self, key: &[u8]) -> Result<Option<Vec<u8>>, KvError> {
            self.inner.get(key).await
        }
        async fn put(&self, key: &[u8], value: &[u8]) -> Result<(), KvError> {
            self.inner.put(key, value).await
        }
        async fn delete(&self, key: &[u8]) -> Result<(), KvError> {
            self.inner.delete(key).await
        }
        async fn list_all(&self) -> Result<Vec<(Vec<u8>, Vec<u8>)>, KvError> {
            self.inner.list_all().await
        }
        async fn get_versioned(&self, key: &[u8]) -> Result<Option<Versioned>, KvError> {
            self.inner.get_versioned(key).await
        }
        async fn put_if_version(
            &self,
            key: &[u8],
            expected: Option<u64>,
            value: &[u8],
        ) -> Result<CasOutcome, KvError> {
            if !self.raced.swap(true, Ordering::SeqCst) {
                // The other instance got there first with the same plan.
                let theirs = crate::versioned::serialize(
                    LEDGER_MAGIC,
                    LEDGER_VERSION,
                    &EpochLedgerState {
                        current_epoch: 1,
                        retired_epochs: Vec::new(),
                        rewrapped_through: 0,
                        kek_ids: vec![(1, kek(1).id())],
                        erased_through: 0,
                    },
                )
                .expect("serialize");
                self.inner.put(key, &theirs).await?;
            }
            self.inner.put_if_version(key, expected, value).await
        }
    }

    /// Two instances booting together against an empty ledger: the one that
    /// loses the compare-and-swap re-reads and goes on, instead of panicking
    /// the process.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn test_a_lost_ledger_race_on_first_boot_is_retried() {
        let b = store_and_meta();
        let ledger = KvEpochLedger::new(RaceOnce {
            inner: b.namespace("store_meta"),
            raced: Arc::new(AtomicBool::new(false)),
        });
        let ring = EnvelopeKeyring::new();
        let runtime = EnvelopeRuntime::new(ring).with_ledger(Arc::new(ledger));
        let act = runtime
            .activate(plan_with_keys(1, &[1], &[]))
            .await
            .expect("a lost first-boot race is retried, not a boot failure");
        assert_eq!(act.current_epoch, 1);
        let (state, _) = KvEpochLedger::new(b.namespace("store_meta"))
            .read()
            .await
            .unwrap();
        assert_eq!(state.kek_ids, vec![(1, kek(1).id())]);
    }

    /// A ledger written before `erased_through` existed reads back with the
    /// rest of its fields intact.
    #[tokio::test]
    async fn test_a_version_1_ledger_record_still_reads() {
        #[derive(serde::Serialize)]
        struct V1 {
            current_epoch: u32,
            retired_epochs: Vec<u32>,
            rewrapped_through: u32,
            kek_ids: Vec<(u32, [u8; KEK_ID_LEN])>,
        }
        let b = InMemoryBackend::open(&[NamespaceConfig::new("store_meta")]);
        let v1 = V1 {
            current_epoch: 2,
            retired_epochs: vec![1],
            rewrapped_through: 2,
            kek_ids: vec![(1, kek(1).id()), (2, kek(2).id())],
        };
        b.namespace("store_meta")
            .put(
                LEDGER_KEY,
                &crate::versioned::serialize(LEDGER_MAGIC, 1, &v1).unwrap(),
            )
            .await
            .unwrap();

        let ledger = KvEpochLedger::new(b.namespace("store_meta"));
        let (state, _) = ledger.read().await.unwrap();
        assert_eq!(state.current_epoch, 2);
        assert_eq!(state.retired_epochs, vec![1]);
        assert_eq!(state.rewrapped_through, 2);
        assert_eq!(state.kek_ids.len(), 2);
        assert_eq!(
            state.erased_through, 0,
            "unknown to the old format: assume the sweep still has to run"
        );
        // The next write upgrades it in place.
        ledger.mark_erased(1).await.unwrap();
        let (state, _) = ledger.read().await.unwrap();
        assert_eq!(state.erased_through, 1);
        assert_eq!(state.retired_epochs, vec![1]);
        let raw = b
            .namespace("store_meta")
            .get(LEDGER_KEY)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&raw[..4], LEDGER_MAGIC);
        assert_eq!(raw[4], LEDGER_VERSION);
    }

    #[tokio::test]
    async fn test_another_deployments_key_is_named() {
        let b = backend();
        sealed(
            &b,
            EnvelopeConfig::default(),
            EnvelopeKeyring::with_key(kek(1)),
        )
        .put(b"k", b"v")
        .await
        .unwrap();
        let theirs = sealed(
            &b,
            EnvelopeConfig::default(),
            EnvelopeKeyring::with_key(kek(2)),
        );
        let err = theirs.get(b"k").await.unwrap_err().to_string();
        assert!(err.contains("sealed under key"), "{err}");
    }
}
