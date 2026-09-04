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
    /// Records that could not be re-wrapped (tampered, foreign key).
    pub unreadable: usize,
}

impl<S: KvStore> EnvelopeKvStore<S> {
    /// Move every record of the namespace to the current epoch (RFC-0014).
    ///
    /// Each write is conditioned on the record's version, so a record
    /// updated during the sweep is skipped: its own write sealed it under
    /// the current key already, or the next sweep gets it.
    pub async fn rewrap_all(&self) -> Result<RewrapReport, KvError> {
        let mut report = RewrapReport {
            namespace: String::from_utf8_lossy(&self.namespace).into_owned(),
            ..RewrapReport::default()
        };
        if !self.config.enabled {
            return Ok(report);
        }
        let keys = self.keyring.get()?;
        for (key, _) in self.inner.list_all().await? {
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
                            tracing::warn!(namespace = %report.namespace, error = %e, "record cannot be re-wrapped");
                            report.unreadable += 1;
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
                            Some(_) => report.conflicts += 1,
                            // Deleted concurrently: nothing left to erase.
                            None => {}
                        }
                        continue;
                    }
                    Err(e) => {
                        tracing::warn!(namespace = %report.namespace, error = %e, "record cannot be re-wrapped");
                        report.unreadable += 1;
                        continue;
                    }
                },
                // A pre-envelope plaintext record: seal it.
                None => seal(&keys.current, &self.namespace, &key, &value),
            };
            match self
                .inner
                .put_if_version(&key, Some(version), &replacement)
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
                CasOutcome::Conflict { .. } => report.conflicts += 1,
            }
        }
        Ok(report)
    }
}

/// Object-safe view of [`EnvelopeKvStore::rewrap_all`], so a binary can
/// hand its sealed namespaces to the [`EnvelopeRuntime`] whatever the
/// backend.
pub trait Rewrapper: Send + Sync {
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
const LEDGER_VERSION: u8 = 1;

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
}

/// Before and after a [`EpochLedger::reconcile`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Reconciled {
    pub before: EpochLedgerState,
    pub after: EpochLedgerState,
}

/// Persistence of [`EpochLedgerState`] (the `store_meta` namespace).
pub trait EpochLedger: Send + Sync {
    /// Record `current`, `retired` and the ids of the `open` epochs' keys if
    /// they do not roll the ledger back; returns the state before and after.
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
}

const LEDGER_KEY: &[u8] = b"envelope";

/// [`EpochLedger`] over a KV namespace, with compare-and-swap.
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
            Some(Versioned { value, version }) => Ok((
                crate::versioned::deserialize(LEDGER_MAGIC, LEDGER_VERSION, &value)
                    .map_err(|e| EnvelopeError::Epoch(e.to_string()))?,
                Some(version),
            )),
            None => Ok((EpochLedgerState::default(), None)),
        }
    }

    async fn write(
        &self,
        version: Option<u64>,
        state: &EpochLedgerState,
    ) -> Result<(), EnvelopeError> {
        let bytes = crate::versioned::serialize(LEDGER_MAGIC, LEDGER_VERSION, state)
            .map_err(|e| EnvelopeError::Epoch(e.to_string()))?;
        match self
            .store
            .put_if_version(LEDGER_KEY, version, &bytes)
            .await
            .map_err(|e| EnvelopeError::Epoch(e.to_string()))?
        {
            CasOutcome::Stored { .. } => Ok(()),
            CasOutcome::Conflict { .. } => Err(EnvelopeError::Epoch(
                "the epoch ledger changed concurrently; another instance is rotating, retry".into(),
            )),
        }
    }
}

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
            let (before, version) = self.read().await?;
            if current < before.current_epoch {
                return Err(EnvelopeError::Epoch(format!(
                    "configured epoch {current} is below the recorded epoch {}: a rollback; \
                     restore tee.store_envelope.epoch",
                    before.current_epoch
                )));
            }
            // Retirement is one-way: an epoch the ledger records as retired
            // is never derived again, whatever the configuration says now
            // (otherwise "erased by retirement" would mean "erased until
            // someone edits a file").
            if let Some((e, _)) = open.iter().find(|(e, _)| before.retired_epochs.contains(e)) {
                return Err(EnvelopeError::Epoch(format!(
                    "epoch {e} is recorded as retired and cannot be reopened; remove it from the \
                     open epochs (tee.store_envelope.retired_epochs must keep it)"
                )));
            }
            if let Some(e) = retired.iter().find(|e| !before.retired_epochs.contains(e)) {
                if *e >= current {
                    return Err(EnvelopeError::Epoch(format!(
                        "cannot retire epoch {e}: not below the current epoch {current}"
                    )));
                }
                if before.rewrapped_through < *e {
                    tracing::warn!(
                        epoch = e,
                        rewrapped_through = before.rewrapped_through,
                        "retiring an epoch whose re-wrap sweep never completed: records still \
                         under it are now unreadable"
                    );
                }
            }
            let mut retired_all = before.retired_epochs.clone();
            for e in retired {
                if !retired_all.contains(&e) {
                    retired_all.push(e);
                }
            }
            retired_all.sort_unstable();
            let mut kek_ids = before.kek_ids.clone();
            for (e, id) in open {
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
            };
            if after != before || version.is_none() {
                self.write(version, &after).await?;
            }
            Ok(Reconciled { before, after })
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
    /// The epochs this configuration retires. One that was open here is
    /// swept before the retirement is recorded; one that never was is a
    /// recorded no-op.
    pub retired: Vec<u32>,
    /// How to derive the key of an epoch this boot retires (RFC-0014).
    /// A retired epoch's key is never derived again, but the boot that
    /// retires one needs it once: records still sealed under it are
    /// re-wrapped to the current epoch before the retirement is recorded,
    /// so a straggler's writes are not erased. Without a deriver such
    /// records are erased where they lie.
    pub deriver: Option<Arc<dyn EpochKeyDeriver>>,
}

/// What a binary hands `run_server`: the keyring the stores were built
/// with, the sealed namespaces to sweep, and the ledger.
#[derive(Clone)]
pub struct EnvelopeRuntime {
    pub keyring: EnvelopeKeyring,
    targets: Vec<Arc<dyn Rewrapper>>,
    ledger: Option<Arc<dyn EpochLedger>>,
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
    pub fn with_target(mut self, target: Arc<dyn Rewrapper>) -> Self {
        self.targets.push(target);
        self
    }

    pub fn with_ledger(mut self, ledger: Arc<dyn EpochLedger>) -> Self {
        self.ledger = Some(ledger);
        self
    }

    /// Reconcile the ledger with `plan`, install the keys, and start a
    /// re-wrap sweep if the epoch advanced, an earlier sweep never
    /// finished, or a retirement is pending.
    ///
    /// Retirement is re-wrap-then-retire (RFC-0014): an epoch this boot
    /// retires that was ever open here stays open until the sweep has
    /// moved the records still sealed under it to the current epoch, and
    /// only then is recorded as retired. An epoch that was never open
    /// (a fresh deployment configured at a later epoch) is recorded
    /// straight away — nothing can be sealed under it. Retirement stays
    /// one-way either way: a recorded epoch is never reopened.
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
        // Retirements this boot asks for that the ledger does not know yet,
        // split by whether anything can still be sealed under them.
        let mut retire_now: Vec<u32> = Vec::new();
        let mut retire_after_sweep: Vec<u32> = Vec::new();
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
            let Some(recorded) = after
                .kek_ids
                .iter()
                .find(|(e, _)| *e == epoch)
                .map(|(_, id)| *id)
            else {
                // Never open here: no record can be sealed under it, so the
                // retirement is a recorded no-op rather than a refusal that
                // wedges the ledger (a fresh deployment configured at a
                // later epoch boots).
                retire_now.push(epoch);
                continue;
            };
            match plan.deriver.as_ref().and_then(|d| d.derive(epoch)) {
                Some(kek) if kek.id != recorded => {
                    return Err(EnvelopeError::Epoch(format!(
                        "epoch {epoch} derives a different key than recorded: the enclave \
                         identity changed; this store belongs to another deployment"
                    )))
                }
                Some(kek) if !self.targets.is_empty() => {
                    keks.push((epoch, kek));
                    retire_after_sweep.push(epoch);
                }
                // No namespace to sweep: there is nothing to move, so the
                // retirement is recorded straight away.
                Some(_) => retire_now.push(epoch),
                None => {
                    tracing::warn!(
                        epoch,
                        "retiring an epoch without its key: records still sealed under it are \
                         erased where they lie"
                    );
                    retire_now.push(epoch);
                }
            }
        }
        if !retire_now.is_empty() {
            after = ledger
                .reconcile(plan.current, retire_now, open_ids.clone())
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
        // A retirement is pending, the epoch advanced, or an earlier sweep
        // never finished: in each case one scan moves everything to the
        // current epoch and deletes what is under a retired one.
        let sweeping = !self.targets.is_empty()
            && (before.rewrapped_through < current_epoch
                || !retire_after_sweep.is_empty()
                || after.retired_epochs != before.retired_epochs);
        let retiring_epochs = retire_after_sweep.clone();
        if sweeping {
            let targets = self.targets.clone();
            let ledger = Arc::clone(ledger);
            tokio::spawn(async move {
                let mut clean = true;
                for target in &targets {
                    match target.rewrap_all_boxed().await {
                        Ok(report) => {
                            tracing::info!(?report, "store envelope re-wrap sweep");
                            if report.conflicts > 0 || report.unreadable > 0 {
                                clean = false;
                            }
                        }
                        Err(e) => {
                            tracing::warn!(error = %e, "store envelope re-wrap sweep failed");
                            clean = false;
                        }
                    }
                }
                if clean {
                    // Only now: every record that was still under a retiring
                    // epoch is re-wrapped, so recording the retirement erases
                    // nothing that was live at this boot.
                    if !retire_after_sweep.is_empty() {
                        match ledger
                            .reconcile(current_epoch, retire_after_sweep.clone(), open_ids)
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
                    }
                    match ledger.mark_rewrapped(current_epoch).await {
                        Ok(()) => tracing::info!(
                            epoch = current_epoch,
                            "every consent record is sealed under the current epoch; earlier \
                             epochs may be retired"
                        ),
                        Err(e) => tracing::warn!(error = %e, "could not record the re-wrap"),
                    }
                } else {
                    if !retire_after_sweep.is_empty() {
                        tracing::warn!(
                            epochs = ?retire_after_sweep,
                            "retirement deferred: the sweep left records behind, so the epochs \
                             stay open and the next boot tries again"
                        );
                    }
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
    bytes.iter().map(|b| format!("{b:02x}")).collect()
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
                unreadable: 0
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
        // An epoch that was never open here is a recorded no-op, not a
        // refusal: nothing can be sealed under it, and refusing would wedge
        // the ledger both ways.
        let runtime4 = EnvelopeRuntime::new(EnvelopeKeyring::new()).with_ledger(ledger.clone());
        let act4 = runtime4.activate(plan(4, &[2, 4], &[1, 3])).await.unwrap();
        assert_eq!(act4.retired_epochs, vec![1], "epoch 3 has no key to retire");
        assert_eq!(ledger.read().await.unwrap().0.retired_epochs, vec![1, 3]);
    }

    /// A fresh deployment configured at a later epoch with the earlier one
    /// already retired boots: the retirement is recorded, nothing is
    /// derived for it, and the one-way rule still holds afterwards.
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
        assert_eq!(act.open_epochs, vec![2]);
        assert!(
            act.retired_epochs.is_empty(),
            "epoch 1 was never open, so there is no key to refuse"
        );
        assert!(act.retiring_epochs.is_empty());
        assert_eq!(ledger.read().await.unwrap().0.retired_epochs, vec![1]);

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
