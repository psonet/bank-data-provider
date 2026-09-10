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
//! # Migration
//!
//! A value without the magic prefix is a record written before the
//! envelope existed. With `accept_plaintext` it is returned as is (logged
//! once) and re-sealed by the next write of that key; without it, it is a
//! read error.

use std::fmt;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, OnceLock};

use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use rand_core::{OsRng, RngCore};
use sha2::{Digest, Sha256};

use bdp_kv_store::{CasOutcome, KvError, KvStore, Versioned};

/// The `EnclaveOperations::derive_key` label of the store envelope key.
pub const STORE_KEK_LABEL: &[u8] = b"bdp-store-kek-v1";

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

// ── EnvelopeKeyring ──────────────────────────────────────────────────────

/// Holder of the store key, filled in once the enclave has booted.
///
/// The stores are constructed before the enclave (they do not depend on
/// it); the binary creates a keyring, hands clones to every
/// [`EnvelopeKvStore`], and installs the derived key after
/// `build_enclave`. Reads and writes before that fail with
/// [`EnvelopeError::KeyNotInstalled`].
#[derive(Clone, Default, Debug)]
pub struct EnvelopeKeyring(Arc<OnceLock<StoreKek>>);

impl EnvelopeKeyring {
    /// An empty keyring.
    pub fn new() -> Self {
        Self::default()
    }

    /// A keyring with `kek` already installed.
    pub fn with_key(kek: StoreKek) -> Self {
        let ring = Self::new();
        ring.install(kek).expect("fresh keyring");
        ring
    }

    /// Install the deployment key. Installing the same key twice is a
    /// no-op; a different key is refused.
    pub fn install(&self, kek: StoreKek) -> Result<(), EnvelopeError> {
        let id = kek.id;
        let installed = self.0.get_or_init(|| kek);
        if installed.id == id {
            Ok(())
        } else {
            Err(EnvelopeError::KeyAlreadyInstalled)
        }
    }

    /// The installed key's id, if any.
    pub fn kek_id(&self) -> Option<[u8; KEK_ID_LEN]> {
        self.0.get().map(|k| k.id)
    }

    fn get(&self) -> Result<&StoreKek, EnvelopeError> {
        self.0.get().ok_or(EnvelopeError::KeyNotInstalled)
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
pub struct EnvelopeKvStore<S> {
    inner: S,
    namespace: Vec<u8>,
    keyring: EnvelopeKeyring,
    config: EnvelopeConfig,
    legacy_logged: AtomicBool,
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
            legacy_logged: AtomicBool::new(false),
        }
    }

    /// The wrapped store (what the backend actually holds).
    pub fn inner(&self) -> &S {
        &self.inner
    }

    fn encode(&self, key: &[u8], value: &[u8]) -> Result<Vec<u8>, EnvelopeError> {
        if !self.config.enabled {
            return Ok(value.to_vec());
        }
        Ok(seal(self.keyring.get()?, &self.namespace, key, value))
    }

    fn decode(&self, key: &[u8], stored: Vec<u8>) -> Result<Vec<u8>, EnvelopeError> {
        if is_sealed(&stored) {
            if !self.config.enabled {
                return Err(EnvelopeError::Disabled);
            }
            return open(self.keyring.get()?, &self.namespace, key, &stored);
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
            Some(stored) => Ok(Some(self.decode(key, stored)?)),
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
        for (key, stored) in self.inner.list_all().await? {
            let value = self.decode(&key, stored)?;
            out.push((key, value));
        }
        Ok(out)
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
