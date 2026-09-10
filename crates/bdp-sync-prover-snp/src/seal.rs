//! Sealed identity cache (RFC-0009 Stage 1).
//!
//! An SEV-SNP enclave's signing key lives in guest memory. To survive a
//! restart on the same host without asking a peer, the 32-byte seed is
//! stored on disk **encrypted under a key only this guest can derive**:
//!
//! ```text
//! derived   = SNP_GET_DERIVED_KEY(root = VCEK, fields = guest_policy [+ measurement])
//! cache_key = HKDF-SHA256(derived, info = "bdp-identity-cache-v1")
//! blob      = "BDPSEAL1" ‖ flags(1) ‖ nonce(24) ‖ XChaCha20-Poly1305(cache_key, nonce, seed, aad)
//! aad       = "BDPSEAL1" ‖ flags ‖ enclave_type_id
//! ```
//!
//! The derived key is a function of the chip's secrets and of the guest
//! properties selected by `flags`. Guest policy is always mixed in; the
//! measurement is mixed in by default, so a different binary on the same
//! host cannot unseal the blob (at the cost of the cache not surviving an
//! upgrade). The blob is a **cache, not the authority**: any failure to
//! unseal makes boot fall through to the peer path or to a fresh key.
//!
//! Device access sits behind [`Sealer`] so the cache is testable off
//! hardware; [`DeviceSealer`] exists on Linux only.

use std::fmt;
use std::path::{Path, PathBuf};

use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use hkdf::Hkdf;
use rand_core::{OsRng, RngCore};
use sha2::Sha256;

use crate::SnpError;

// ── Constants ────────────────────────────────────────────────────────────

/// File magic and format version of the sealed blob.
pub const SEAL_MAGIC: &[u8; 8] = b"BDPSEAL1";

/// HKDF info string for the cache key (REQ-SEC2: unique, versioned).
const CACHE_KEY_INFO: &[u8] = b"bdp-identity-cache-v1";

/// XChaCha20-Poly1305 nonce length.
const NONCE_LEN: usize = 24;

/// Poly1305 tag length.
const TAG_LEN: usize = 16;

/// Length of the sealed seed.
const SEED_LEN: usize = 32;

/// Total blob length: magic ‖ flags ‖ nonce ‖ ciphertext(seed + tag).
const BLOB_LEN: usize = SEAL_MAGIC.len() + 1 + NONCE_LEN + SEED_LEN + TAG_LEN;

// ── SealFlags ────────────────────────────────────────────────────────────

/// Which guest properties the derived key mixes in.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SealFlags {
    /// Mix the launch measurement into the derived key. On: a different
    /// binary cannot unseal the blob, and the cache does not survive an
    /// upgrade. Off: guest policy alone.
    pub with_measurement: bool,
}

impl SealFlags {
    const BIT_MEASUREMENT: u8 = 0x01;

    fn to_byte(self) -> u8 {
        if self.with_measurement {
            Self::BIT_MEASUREMENT
        } else {
            0
        }
    }

    fn from_byte(b: u8) -> Result<Self, SnpError> {
        if b & !Self::BIT_MEASUREMENT != 0 {
            return Err(SnpError::Seal(format!("unknown seal flags 0x{b:02x}")));
        }
        Ok(Self {
            with_measurement: b & Self::BIT_MEASUREMENT != 0,
        })
    }
}

impl Default for SealFlags {
    fn default() -> Self {
        Self {
            with_measurement: true,
        }
    }
}

// ── Sealer ───────────────────────────────────────────────────────────────

/// Source of the guest-bound derived key.
pub trait Sealer: Send + Sync {
    /// The 32-byte key the platform derives for this guest under `flags`.
    fn derived_key(&self, flags: SealFlags) -> Result<[u8; 32], SnpError>;
}

/// `SNP_GET_DERIVED_KEY` against `/dev/sev-guest`. Linux only.
#[cfg(target_os = "linux")]
#[derive(Debug, Clone, Copy, Default)]
pub struct DeviceSealer;

#[cfg(target_os = "linux")]
impl Sealer for DeviceSealer {
    fn derived_key(&self, flags: SealFlags) -> Result<[u8; 32], SnpError> {
        use sev::firmware::guest::{DerivedKey, Firmware, GuestFieldSelect};

        let mut fields = GuestFieldSelect(0);
        fields.set_guest_policy(true);
        // The operator's ID block (FAMILY_ID, IMAGE_ID) binds the key to
        // this operator's image family rather than to every guest on the
        // chip with the same policy byte; a guest launched without an ID
        // block mixes in zeros, which is no worse than before.
        fields.set_family_id(true);
        fields.set_image_id(true);
        fields.set_measurement(flags.with_measurement);
        // Root the derivation in the VCEK (chip-bound); VMPL 0, guest SVN 0
        // and TCB 0 so the key does not move with firmware updates.
        let request = DerivedKey::new(false, fields, 0, 0, 0, None);
        let mut firmware = Firmware::open().map_err(|e| SnpError::Device(e.to_string()))?;
        // MSG_KEY_REQ version 1, explicitly. `sev` 8 defaults to version 2
        // (firmware 1.58), which insists on a launch mitigation vector; the
        // mainline `sev-guest` driver still carries the 24-byte version 1
        // request, so the vector would never reach the firmware anyway.
        // Bit 6 is clear above, so the vector is not mixed in either way and
        // the key is the same under both versions.
        firmware
            .get_derived_key(Some(1), request)
            .map_err(|e| SnpError::Device(e.to_string()))
    }
}

// ── IdentityCache ────────────────────────────────────────────────────────

/// Where the sealed seed lives and how it is sealed.
#[derive(Clone)]
pub struct IdentityCache {
    path: PathBuf,
    flags: SealFlags,
}

impl fmt::Debug for IdentityCache {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("IdentityCache")
            .field("path", &self.path)
            .field("flags", &self.flags)
            .finish()
    }
}

impl IdentityCache {
    /// A cache at `path`, sealed under `flags`.
    pub fn new(path: impl Into<PathBuf>, flags: SealFlags) -> Self {
        Self {
            path: path.into(),
            flags,
        }
    }

    /// The blob's location.
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Unseal the cached seed, if a blob exists and this guest can open it.
    ///
    /// `Ok(None)` means no blob. Any other failure (unknown flags, wrong
    /// derived key, tampering, truncation) is an error the caller treats
    /// as "cache miss" while logging the reason.
    pub fn load(
        &self,
        sealer: &dyn Sealer,
        enclave_type_id: &str,
    ) -> Result<Option<[u8; SEED_LEN]>, SnpError> {
        let blob = match std::fs::read(&self.path) {
            Ok(b) => b,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(SnpError::Seal(format!("read {}: {e}", self.path.display()))),
        };
        Ok(Some(unseal(sealer, enclave_type_id, &blob, self.flags)?))
    }

    /// Seal `seed` and write the blob (atomically: temp file + rename).
    pub fn store(
        &self,
        sealer: &dyn Sealer,
        enclave_type_id: &str,
        seed: &[u8; SEED_LEN],
    ) -> Result<(), SnpError> {
        let blob = seal(sealer, self.flags, enclave_type_id, seed)?;
        let tmp = self.path.with_extension("tmp");
        let write = || -> std::io::Result<()> {
            use std::io::Write as _;
            let mut options = std::fs::OpenOptions::new();
            options.write(true).create(true).truncate(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt as _;
                options.mode(0o600);
            }
            options.open(&tmp)?.write_all(&blob)?;
            std::fs::rename(&tmp, &self.path)
        };
        write().map_err(|e| SnpError::Seal(format!("write {}: {e}", self.path.display())))
    }
}

/// Seal `seed` into a blob under the derived key for `flags`.
pub fn seal(
    sealer: &dyn Sealer,
    flags: SealFlags,
    enclave_type_id: &str,
    seed: &[u8; SEED_LEN],
) -> Result<Vec<u8>, SnpError> {
    let cipher = cipher_for(sealer, flags)?;
    let mut nonce = [0u8; NONCE_LEN];
    OsRng.fill_bytes(&mut nonce);
    let aad = aad(flags, enclave_type_id);
    let ciphertext = cipher
        .encrypt(
            &XNonce::from(nonce),
            Payload {
                msg: seed,
                aad: &aad,
            },
        )
        .map_err(|_| SnpError::Seal("encryption failed".into()))?;

    let mut blob = Vec::with_capacity(BLOB_LEN);
    blob.extend_from_slice(SEAL_MAGIC);
    blob.push(flags.to_byte());
    blob.extend_from_slice(&nonce);
    blob.extend_from_slice(&ciphertext);
    Ok(blob)
}

/// Open a blob produced by [`seal`]. The blob names the flags it was
/// sealed under, but they must equal `expected` — the flags this guest is
/// configured with: a blob sealed under a weaker selection (policy only)
/// must not be accepted by a guest that seals under the measurement, or
/// whoever can derive the weaker key could hand this guest a seed.
pub fn unseal(
    sealer: &dyn Sealer,
    enclave_type_id: &str,
    blob: &[u8],
    expected: SealFlags,
) -> Result<[u8; SEED_LEN], SnpError> {
    if blob.len() != BLOB_LEN {
        return Err(SnpError::Seal(format!(
            "blob is {} bytes, expected {BLOB_LEN}",
            blob.len()
        )));
    }
    let (magic, rest) = blob.split_at(SEAL_MAGIC.len());
    if magic != SEAL_MAGIC {
        return Err(SnpError::Seal("bad magic".into()));
    }
    let flags = SealFlags::from_byte(rest[0])?;
    if flags != expected {
        return Err(SnpError::Seal(format!(
            "blob was sealed under other flags ({flags:?}) than this guest is configured with \
             ({expected:?}); refusing to open it"
        )));
    }
    let (nonce, ciphertext) = rest[1..].split_at(NONCE_LEN);

    let cipher = cipher_for(sealer, flags)?;
    let plaintext = cipher
        .decrypt(
            &XNonce::from(<[u8; NONCE_LEN]>::try_from(nonce).expect("split at NONCE_LEN")),
            Payload {
                msg: ciphertext,
                aad: &aad(flags, enclave_type_id),
            },
        )
        .map_err(|_| {
            SnpError::Seal("authentication failed (wrong guest, binary, or tampered blob)".into())
        })?;
    plaintext
        .try_into()
        .map_err(|_| SnpError::Seal("unexpected plaintext length".into()))
}

fn cipher_for(sealer: &dyn Sealer, flags: SealFlags) -> Result<XChaCha20Poly1305, SnpError> {
    let derived = sealer.derived_key(flags)?;
    let mut key = [0u8; 32];
    Hkdf::<Sha256>::new(None, &derived)
        .expand(CACHE_KEY_INFO, &mut key)
        .map_err(|e| SnpError::Seal(format!("HKDF: {e}")))?;
    Ok(XChaCha20Poly1305::new((&key).into()))
}

fn aad(flags: SealFlags, enclave_type_id: &str) -> Vec<u8> {
    let mut out = Vec::with_capacity(SEAL_MAGIC.len() + 1 + enclave_type_id.len());
    out.extend_from_slice(SEAL_MAGIC);
    out.push(flags.to_byte());
    out.extend_from_slice(enclave_type_id.as_bytes());
    out
}

#[cfg(test)]
pub(crate) mod test_support {
    //! A sealer whose derived key is a function of a fixed per-"chip" secret
    //! and the flags, like the real one.

    use sha2::{Digest, Sha256};

    use super::{SealFlags, Sealer};
    use crate::SnpError;

    #[derive(Debug, Clone)]
    pub struct FakeSealer {
        pub chip_secret: [u8; 32],
        pub measurement: [u8; 48],
    }

    impl FakeSealer {
        pub fn new(chip: u8, measurement: u8) -> Self {
            Self {
                chip_secret: [chip; 32],
                measurement: [measurement; 48],
            }
        }
    }

    impl Sealer for FakeSealer {
        fn derived_key(&self, flags: SealFlags) -> Result<[u8; 32], SnpError> {
            let mut h = Sha256::new();
            h.update(self.chip_secret);
            h.update([u8::from(flags.with_measurement)]);
            if flags.with_measurement {
                h.update(self.measurement);
            }
            Ok(h.finalize().into())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::test_support::FakeSealer;
    use super::*;

    const ID: &str = "bdp-sync-prover-snp";

    fn tmp_path(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("bdp-seal-{}", std::process::id()));
        std::fs::create_dir_all(&dir).expect("tmp dir");
        dir.join(name)
    }

    #[test]
    fn test_seal_unseal_round_trip_and_blob_layout() {
        let sealer = FakeSealer::new(1, 7);
        let seed = [0xA5; 32];
        let blob = seal(&sealer, SealFlags::default(), ID, &seed).expect("seal");
        assert_eq!(blob.len(), BLOB_LEN);
        assert_eq!(&blob[..8], SEAL_MAGIC);
        assert_eq!(blob[8], 0x01);
        assert_eq!(
            unseal(&sealer, ID, &blob, SealFlags::default()).expect("unseal"),
            seed
        );

        // Fresh nonce every time: two seals of the same seed differ.
        let again = seal(&sealer, SealFlags::default(), ID, &seed).expect("seal");
        assert_ne!(blob, again);
    }

    #[test]
    fn test_other_chip_other_binary_or_tampering_fail_to_unseal() {
        let sealer = FakeSealer::new(1, 7);
        let seed = [0xA5; 32];
        let blob = seal(&sealer, SealFlags::default(), ID, &seed).expect("seal");

        // Another chip.
        assert!(matches!(
            unseal(&FakeSealer::new(2, 7), ID, &blob, SealFlags::default()),
            Err(SnpError::Seal(_))
        ));
        // Same chip, different measurement (an upgraded binary).
        assert!(unseal(&FakeSealer::new(1, 8), ID, &blob, SealFlags::default()).is_err());
        // Another enclave type (AAD).
        assert!(unseal(
            &sealer,
            "bdp-sync-prover-local",
            &blob,
            SealFlags::default()
        )
        .is_err());
        // Tampered ciphertext / flags / magic / length.
        let mut t = blob.clone();
        t[40] ^= 1;
        assert!(unseal(&sealer, ID, &t, SealFlags::default()).is_err());
        let mut f = blob.clone();
        f[8] = 0x00;
        assert!(unseal(&sealer, ID, &f, SealFlags::default()).is_err());
        let mut m = blob.clone();
        m[0] = b'X';
        assert!(unseal(&sealer, ID, &m, SealFlags::default()).is_err());
        assert!(unseal(&sealer, ID, &blob[..BLOB_LEN - 1], SealFlags::default()).is_err());
        let mut unknown = blob.clone();
        unknown[8] = 0x80;
        assert!(matches!(
            unseal(&sealer, ID, &unknown, SealFlags::default()),
            Err(SnpError::Seal(_))
        ));
    }

    /// Without the measurement bit the cache survives a binary upgrade on
    /// the same chip — the operator's choice.
    #[test]
    fn test_policy_only_seal_survives_measurement_change() {
        let flags = SealFlags {
            with_measurement: false,
        };
        let seed = [0x11; 32];
        let blob = seal(&FakeSealer::new(1, 7), flags, ID, &seed).expect("seal");
        assert_eq!(
            unseal(&FakeSealer::new(1, 8), ID, &blob, flags).expect("same chip, new binary"),
            seed
        );
        assert!(unseal(&FakeSealer::new(2, 7), ID, &blob, flags).is_err());
        // A guest configured to seal under the measurement refuses a
        // policy-only blob, whoever produced it.
        assert!(matches!(
            unseal(&FakeSealer::new(1, 7), ID, &blob, SealFlags::default()),
            Err(SnpError::Seal(ref m)) if m.contains("other flags")
        ));
    }

    #[test]
    fn test_cache_store_and_load() {
        let sealer = FakeSealer::new(3, 3);
        let cache = IdentityCache::new(tmp_path("identity.seal"), SealFlags::default());
        let _ = std::fs::remove_file(cache.path());

        assert_eq!(cache.load(&sealer, ID).expect("no blob"), None);
        cache.store(&sealer, ID, &[0x42; 32]).expect("store");
        assert_eq!(cache.load(&sealer, ID).expect("load"), Some([0x42; 32]));
        assert!(!cache.path().with_extension("tmp").exists());

        // Overwrite replaces.
        cache.store(&sealer, ID, &[0x43; 32]).expect("store");
        assert_eq!(cache.load(&sealer, ID).expect("load"), Some([0x43; 32]));

        // Corrupt on disk → error, not a silent wrong key.
        std::fs::write(cache.path(), b"garbage").expect("write");
        assert!(cache.load(&sealer, ID).is_err());
        let _ = std::fs::remove_file(cache.path());
    }
}
