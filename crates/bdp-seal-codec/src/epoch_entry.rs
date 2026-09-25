//! The fingerprint service's **epoch directory entry**: the canonical bytes
//! an external verifier checks a committee epoch by, and what this side
//! does with one.
//!
//! ```text
//! canonical = u8(version = 1) ‖ u32be(epoch) ‖ pk_att(256) ‖ u8(len(dst)) ‖ dst
//!           ‖ u32be(start_wwd) ‖ members_hash(32) ‖ prev_hash(32)
//! digest    = keccak256(canonical)
//! ```
//!
//! `pk_att` is the epoch's attestation key — the key every seal certificate
//! of the epoch verifies under, `SealAnswer.group_key` — in the EIP-2537 G2
//! layout: `x.c0 ‖ x.c1 ‖ y.c0 ‖ y.c1`, each limb 16 zero bytes then the
//! 48-byte big-endian field element. `prev_hash` is the digest of the entry
//! before it (zero for epoch 0), and `sig_prev` — delivered beside the
//! entry, not inside it — is the previous committee's threshold BLS
//! signature over `digest`, under the previous entry's `pk_att` and `dst`,
//! in the EIP-2537 G1 layout (128 bytes). A verifier walking the chain from
//! epoch 0 therefore trusts one key and checks the rest.
//!
//! **A cross-repo wire contract**: the fingerprint service writes these
//! bytes (`fp-core`'s `epoch_entry`), the L2 `FsEpochRegistry` recomputes
//! the digest from the same fields (`digestOf`) and verifies `sig_prev`,
//! and `tests/fixtures/fs_epoch_parity.json` pins the layout on every side.
//! The layout is frozen; a change is a new `version`, never an edit.
//!
//! # What is checked here, and what is not
//!
//! The enclave receives the entry with every seal and checks it is
//! *consistent* ([`EpochEntry::check`]): the canonical bytes parse, the
//! digest is theirs, the decoded fields the service echoes beside them
//! agree, and `pk_att` and `dst` are the very key and tag the handle
//! verified under. That is the difference between a directory entry for
//! this epoch's key and tag and one for some other pair, and both halves
//! matter: a verifier re-checks the handle signature under the tag the
//! entry names, and the registry checks `sig_prev` under it too.
//! `sig_prev` is **not** verified here — it needs the previous epoch's
//! key, which this side does not hold and does not pin, and the chain is
//! verified at L2, epoch by epoch, from its anchor.

use ark_bls12_381::{Fq, Fq2, G2Affine};
use ark_ec::AffineRepr;
use ark_ff::{BigInteger, PrimeField};
use sha3::{Digest, Keccak256};

use crate::group_key::{decode_group_key, GROUP_KEY_LEN};

/// The entry layout version this module reads and writes.
const ENTRY_VERSION: u8 = 1;
/// An EIP-2537 G2 point (`pk_att`): four 64-byte limbs.
pub const PK_ATT_LEN: usize = 256;
/// An EIP-2537 G1 point (`sig_prev`): two 64-byte limbs.
pub const SIG_PREV_LEN: usize = 128;
/// A 48-byte field element sits after 16 zero bytes in each EIP-2537 limb.
const PAD: usize = 16;
/// One EIP-2537 limb.
const LIMB: usize = 64;
/// The fixed part of a canonical entry: everything but `dst`.
const FIXED_LEN: usize = 1 + 4 + PK_ATT_LEN + 1 + 4 + 32 + 32;

/// Why an entry is not one this side accepts.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum EpochEntryError {
    /// The canonical bytes do not start with the version this module reads.
    #[error("epoch entry version {0}, expected {ENTRY_VERSION}")]
    Version(u8),
    /// The canonical bytes are not exactly one entry.
    #[error("epoch entry canonical bytes are {actual} long, expected {expected}")]
    Length { expected: usize, actual: usize },
    /// `dst` must be 1..=255 bytes.
    #[error("epoch entry dst is {0} bytes, expected 1..=255")]
    DstLength(usize),
    /// The delivered digest is not `keccak256(canonical)`.
    #[error("epoch entry digest is not keccak256 of its canonical bytes")]
    Digest,
    /// A field the service delivered beside the canonical bytes disagrees
    /// with what the canonical bytes decode to.
    #[error("epoch entry field `{0}` disagrees with its canonical bytes")]
    Field(&'static str),
    /// The entry is for another epoch than the one it was delivered for.
    #[error("epoch entry is for epoch {entry}, delivered for epoch {expected}")]
    Epoch { entry: u32, expected: u32 },
    /// `pk_att` is not the key the seal was verified under.
    #[error("epoch entry pk_att is not the committee key the handle verified under")]
    KeyMismatch,
    /// `dst` is not the tag the seal was verified under.
    #[error("epoch entry dst is not the tag the handle verified under")]
    TagMismatch,
    /// The committee key the entry is compared against does not decode.
    #[error("{0}")]
    GroupKey(String),
    /// `pk_att` is not an EIP-2537 encoding of a G2 point of the prime-order
    /// subgroup.
    #[error("epoch entry pk_att: {0}")]
    PkAtt(String),
    /// `sig_prev` is present but not an EIP-2537 G1 point's length.
    #[error("epoch entry sig_prev is {0} bytes, expected {SIG_PREV_LEN} or none")]
    SigPrevLength(usize),
}

/// The fields a canonical entry encodes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EntryFields {
    /// The epoch number.
    pub epoch: u32,
    /// The attestation key `PK_att`, EIP-2537 G2 layout.
    pub pk_att: [u8; PK_ATT_LEN],
    /// The RFC 9380 tag signatures under `pk_att` verify under, 1..=255 bytes.
    pub dst: Vec<u8>,
    /// The `YYYYMMDD` worldwide day the epoch opens on.
    pub start_wwd: u32,
    /// The committee's `members_hash`, opaque here.
    pub members_hash: [u8; 32],
    /// The previous entry's digest; zero for epoch 0.
    pub prev_hash: [u8; 32],
}

impl EntryFields {
    /// Decode canonical bytes, refusing anything that is not exactly one
    /// version-1 entry.
    pub fn parse(canonical: &[u8]) -> Result<Self, EpochEntryError> {
        let version = *canonical.first().ok_or(EpochEntryError::Length {
            expected: FIXED_LEN + 1,
            actual: 0,
        })?;
        if version != ENTRY_VERSION {
            return Err(EpochEntryError::Version(version));
        }
        let dst_len = usize::from(*canonical.get(1 + 4 + PK_ATT_LEN).ok_or(
            EpochEntryError::Length {
                expected: FIXED_LEN + 1,
                actual: canonical.len(),
            },
        )?);
        if dst_len == 0 {
            return Err(EpochEntryError::DstLength(0));
        }
        let expected = FIXED_LEN + dst_len;
        if canonical.len() != expected {
            return Err(EpochEntryError::Length {
                expected,
                actual: canonical.len(),
            });
        }
        let mut at = 1;
        let mut take = |n: usize| {
            let slice = &canonical[at..at + n];
            at += n;
            slice
        };
        let epoch = u32::from_be_bytes(take(4).try_into().expect("four bytes"));
        let pk_att: [u8; PK_ATT_LEN] = take(PK_ATT_LEN).try_into().expect("256 bytes");
        take(1);
        let dst = take(dst_len).to_vec();
        let start_wwd = u32::from_be_bytes(take(4).try_into().expect("four bytes"));
        let members_hash: [u8; 32] = take(32).try_into().expect("32 bytes");
        let prev_hash: [u8; 32] = take(32).try_into().expect("32 bytes");
        Ok(Self {
            epoch,
            pk_att,
            dst,
            start_wwd,
            members_hash,
            prev_hash,
        })
    }

    /// The canonical bytes. Fails only on a `dst` the layout cannot carry.
    pub fn canonical(&self) -> Result<Vec<u8>, EpochEntryError> {
        let dst_len = u8::try_from(self.dst.len())
            .ok()
            .filter(|n| *n > 0)
            .ok_or(EpochEntryError::DstLength(self.dst.len()))?;
        let mut out = Vec::with_capacity(FIXED_LEN + self.dst.len());
        out.push(ENTRY_VERSION);
        out.extend_from_slice(&self.epoch.to_be_bytes());
        out.extend_from_slice(&self.pk_att);
        out.push(dst_len);
        out.extend_from_slice(&self.dst);
        out.extend_from_slice(&self.start_wwd.to_be_bytes());
        out.extend_from_slice(&self.members_hash);
        out.extend_from_slice(&self.prev_hash);
        Ok(out)
    }

    /// The entry as the fingerprint service delivers it, with `sig_prev`
    /// beside it — every echoed field agreeing with the canonical bytes.
    pub fn delivered(&self, sig_prev: Vec<u8>) -> Result<EpochEntry, EpochEntryError> {
        let canonical = self.canonical()?;
        Ok(EpochEntry {
            epoch: self.epoch,
            digest: digest(&canonical).to_vec(),
            canonical,
            sig_prev,
            pk_att: self.pk_att.to_vec(),
            dst: String::from_utf8_lossy(&self.dst).into_owned(),
            start_wwd: self.start_wwd,
            members_hash: self.members_hash.to_vec(),
            prev_hash: self.prev_hash.to_vec(),
        })
    }
}

/// `keccak256(canonical)`.
pub fn digest(canonical: &[u8]) -> [u8; 32] {
    Keccak256::digest(canonical).into()
}

/// One epoch of the directory as the fingerprint service delivers it:
/// the canonical bytes and digest a verifier hashes and checks, the
/// previous committee's signature over the digest, and the decoded fields
/// beside them for convenience. Nothing here is trusted until
/// [`check`](Self::check) says the pieces agree.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EpochEntry {
    /// The epoch the entry is for.
    pub epoch: u32,
    /// The exact canonical bytes.
    pub canonical: Vec<u8>,
    /// `keccak256(canonical)`, as delivered.
    pub digest: Vec<u8>,
    /// The previous committee's signature over `digest`, EIP-2537 G1 (128
    /// bytes). Empty for epoch 0, and while the service has not recovered
    /// it.
    pub sig_prev: Vec<u8>,
    /// `PK_att`, EIP-2537 G2 (256 bytes), as delivered.
    pub pk_att: Vec<u8>,
    /// The hash-to-curve tag, as delivered.
    pub dst: String,
    /// The `YYYYMMDD` worldwide day the epoch opens on, as delivered.
    pub start_wwd: u32,
    /// The committee digest, as delivered.
    pub members_hash: Vec<u8>,
    /// The previous entry's digest, as delivered.
    pub prev_hash: Vec<u8>,
}

impl EpochEntry {
    /// The consistency check: the canonical bytes parse to an entry for
    /// `epoch`, `digest` is their keccak, every echoed field is what they
    /// decode to, `pk_att` is a subgroup point and `sig_prev` is absent or
    /// one signature long. `sig_prev` itself is not verified (see the
    /// module docs).
    pub fn check(&self, epoch: u32) -> Result<EntryFields, EpochEntryError> {
        let fields = EntryFields::parse(&self.canonical)?;
        if fields.epoch != epoch {
            return Err(EpochEntryError::Epoch {
                entry: fields.epoch,
                expected: epoch,
            });
        }
        if self.epoch != epoch {
            return Err(EpochEntryError::Field("epoch"));
        }
        if self.digest.as_slice() != digest(&self.canonical) {
            return Err(EpochEntryError::Digest);
        }
        if self.pk_att.as_slice() != fields.pk_att {
            return Err(EpochEntryError::Field("pk_att"));
        }
        if self.dst.as_bytes() != fields.dst.as_slice() {
            return Err(EpochEntryError::Field("dst"));
        }
        if self.start_wwd != fields.start_wwd {
            return Err(EpochEntryError::Field("start_wwd"));
        }
        if self.members_hash.as_slice() != fields.members_hash {
            return Err(EpochEntryError::Field("members_hash"));
        }
        if self.prev_hash.as_slice() != fields.prev_hash {
            return Err(EpochEntryError::Field("prev_hash"));
        }
        // Only the validity of the point matters here, not the point.
        let _ = g2_from_eip2537(&fields.pk_att).map_err(EpochEntryError::PkAtt)?;
        if !self.sig_prev.is_empty() && self.sig_prev.len() != SIG_PREV_LEN {
            return Err(EpochEntryError::SigPrevLength(self.sig_prev.len()));
        }
        Ok(fields)
    }

    /// [`check`](Self::check), and the entry must name the pair a seal
    /// certificate was verified under: `pk_att` the compressed committee
    /// key `group_key`, and `dst` the hash-to-curve tag the handle
    /// signature was hashed under. Both halves are the statement — the
    /// registry verifies the next epoch's signature under this entry's
    /// `dst`, so an entry naming another tag describes a key nobody can
    /// re-check this seal under.
    pub fn check_certifies(
        &self,
        epoch: u32,
        group_key: &[u8],
        dst: &[u8],
    ) -> Result<EntryFields, EpochEntryError> {
        let fields = self.check(epoch)?;
        let expected = g2_to_eip2537(group_key).map_err(EpochEntryError::GroupKey)?;
        if fields.pk_att != expected {
            return Err(EpochEntryError::KeyMismatch);
        }
        if fields.dst != dst {
            return Err(EpochEntryError::TagMismatch);
        }
        Ok(fields)
    }

    /// The two things a verifier needs from a delivered entry.
    pub fn signed(&self) -> SignedEpochEntry {
        SignedEpochEntry {
            canonical: self.canonical.clone(),
            sig_prev: self.sig_prev.clone(),
        }
    }
}

/// What a seal carries of the entry once the enclave has checked it: the
/// canonical bytes, and the previous committee's signature over their
/// digest. The decoded fields are recoverable from the bytes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignedEpochEntry {
    /// The exact canonical bytes.
    pub canonical: Vec<u8>,
    /// EIP-2537 G1 (128 bytes), or empty for epoch 0.
    pub sig_prev: Vec<u8>,
}

/// One EIP-2537 limb: 16 zero bytes then the 48-byte big-endian element.
fn limb(out: &mut [u8], element: &Fq) {
    out[PAD..].copy_from_slice(&element.into_bigint().to_bytes_be());
}

/// A compressed committee key (96 bytes) in the EIP-2537 G2 layout.
///
/// Decoding is [`decode_group_key`]'s, so an off-curve, small-subgroup or
/// identity key is refused here exactly as it is before a handle is
/// verified.
pub fn g2_to_eip2537(group_key: &[u8]) -> Result<[u8; PK_ATT_LEN], String> {
    let point = decode_group_key(group_key)?;
    let (x, y) = point
        .xy()
        .ok_or_else(|| "committee key is the identity element".to_string())?;
    let mut out = [0u8; PK_ATT_LEN];
    limb(&mut out[..LIMB], &x.c0);
    limb(&mut out[LIMB..2 * LIMB], &x.c1);
    limb(&mut out[2 * LIMB..3 * LIMB], &y.c0);
    limb(&mut out[3 * LIMB..], &y.c1);
    Ok(out)
}

/// One field element out of an EIP-2537 limb: zero-padded, canonical
/// (below the modulus).
fn element(limb: &[u8]) -> Result<Fq, String> {
    if limb[..PAD].iter().any(|b| *b != 0) {
        return Err("limb is not zero-padded".to_string());
    }
    let bytes = &limb[PAD..];
    let value = Fq::from_be_bytes_mod_order(bytes);
    if value.into_bigint().to_bytes_be() != bytes {
        return Err("limb is not a canonical field element".to_string());
    }
    Ok(value)
}

/// The inverse of [`g2_to_eip2537`]: the point an EIP-2537 G2 layout
/// names, refused unless it is on the curve, in the prime-order subgroup
/// and not the identity — the same bar as a compressed committee key.
fn g2_from_eip2537(bytes: &[u8; PK_ATT_LEN]) -> Result<G2Affine, String> {
    // EIP-2537 encodes the point at infinity as all zero bytes.
    if bytes.iter().all(|b| *b == 0) {
        return Err("the identity element".to_string());
    }
    let x = Fq2::new(element(&bytes[..LIMB])?, element(&bytes[LIMB..2 * LIMB])?);
    let y = Fq2::new(
        element(&bytes[2 * LIMB..3 * LIMB])?,
        element(&bytes[3 * LIMB..])?,
    );
    let point = G2Affine::new_unchecked(x, y);
    if !point.is_on_curve() {
        return Err("not a point on the curve".to_string());
    }
    if !point.is_in_correct_subgroup_assuming_on_curve() {
        return Err("not a point of the prime-order subgroup".to_string());
    }
    Ok(point)
}

#[cfg(test)]
mod tests {
    use super::*;
    use ark_ec::CurveGroup;

    /// The compressed form of an EIP-2537 G2 key: what a seal discloses as
    /// `fs_group_key` for an epoch whose entry names `pk_att`.
    fn g2_compress(point: &G2Affine) -> Vec<u8> {
        use ark_serialize::CanonicalSerialize;
        let mut out = Vec::with_capacity(GROUP_KEY_LEN);
        point
            .serialize_compressed(&mut out)
            .expect("a G2 point serialises into a Vec");
        out
    }

    fn h(s: &str) -> Vec<u8> {
        hex::decode(s).expect("hex")
    }

    pub(crate) fn key(scalar: u64) -> Vec<u8> {
        g2_compress(&(G2Affine::generator() * ark_bls12_381::Fr::from(scalar)).into_affine())
    }

    fn fields(scalar: u64) -> EntryFields {
        EntryFields {
            epoch: 7,
            pk_att: g2_to_eip2537(&key(scalar)).expect("a key"),
            dst: b"PSO-FP-v1-SEAL_BLS12381G1_XMD:SHA-256_SSWU_RO_".to_vec(),
            start_wwd: 20_260_910,
            members_hash: [0x33; 32],
            prev_hash: [0x44; 32],
        }
    }

    /// The G2 generator in the EIP-2537 layout — the published constants,
    /// so the limb order (`c0` before `c1`) and the 16-byte padding are
    /// pinned against an external reference, not this code's own output.
    #[test]
    fn test_the_generator_converts_to_the_eip2537_layout() {
        let mut want = Vec::new();
        for limb in [
            "024aa2b2f08f0a91260805272dc51051c6e47ad4fa403b02b4510b647ae3d1770bac0326a805bbefd48056c8c121bdb8",
            "13e02b6052719f607dacd3a088274f65596bd0d09920b61ab5da61bbdc7f5049334cf11213945d57e5ac7d055d042b7e",
            "0ce5d527727d6e118cc9cdc6da2e351aadfd9baa8cbdd3a76d429a695160d12c923ac9cc3baca289e193548608b82801",
            "0606c4a02ea734cc32acd2b02bc28b99cb3e287e85a763af267492ab572e99ab3f370d275cec1da1aaa9075ff05f79be",
        ] {
            want.extend([0u8; PAD]);
            want.extend(h(limb));
        }
        let wide = g2_to_eip2537(&key(1)).expect("the generator is a key");
        assert_eq!(wide.to_vec(), want, "x.c0, x.c1, y.c0, y.c1");
        assert_eq!(
            g2_compress(&g2_from_eip2537(&wide).expect("round trip")),
            key(1)
        );
    }

    #[test]
    fn test_eip2537_decoding_refuses_junk() {
        let wide = g2_to_eip2537(&key(7)).expect("a key");
        let mut padded = wide;
        padded[3] = 1;
        assert!(g2_from_eip2537(&padded)
            .expect_err("a non-zero pad byte")
            .contains("zero-padded"));
        let mut off_curve = wide;
        off_curve[255] ^= 1;
        assert!(g2_from_eip2537(&off_curve)
            .expect_err("an off-curve y")
            .contains("curve"));
        let mut above_modulus = wide;
        above_modulus[PAD..LIMB].fill(0xFF);
        assert!(g2_from_eip2537(&above_modulus)
            .expect_err("above the modulus")
            .contains("canonical"));
        assert!(g2_from_eip2537(&[0u8; PK_ATT_LEN])
            .expect_err("all zero")
            .contains("identity"));
        assert!(g2_to_eip2537(&[0xFF; GROUP_KEY_LEN]).is_err());
    }

    #[test]
    fn test_canonical_round_trips_through_parse() {
        let f = fields(7);
        let canonical = f.canonical().expect("encodes");
        assert_eq!(canonical.len(), FIXED_LEN + f.dst.len());
        assert_eq!(canonical[0], ENTRY_VERSION);
        assert_eq!(EntryFields::parse(&canonical).expect("parses"), f);
    }

    #[test]
    fn test_parse_refuses_a_malformed_entry() {
        let canonical = fields(7).canonical().expect("encodes");
        let mut other_version = canonical.clone();
        other_version[0] = 2;
        assert_eq!(
            EntryFields::parse(&other_version),
            Err(EpochEntryError::Version(2))
        );
        assert_eq!(
            EntryFields::parse(&canonical[..canonical.len() - 1]),
            Err(EpochEntryError::Length {
                expected: canonical.len(),
                actual: canonical.len() - 1
            })
        );
        let mut trailing = canonical.clone();
        trailing.push(0);
        assert!(matches!(
            EntryFields::parse(&trailing),
            Err(EpochEntryError::Length { .. })
        ));
        let mut empty_dst = canonical.clone();
        empty_dst[1 + 4 + PK_ATT_LEN] = 0;
        assert_eq!(
            EntryFields::parse(&empty_dst),
            Err(EpochEntryError::DstLength(0))
        );
        assert!(matches!(
            EntryFields::parse(&[]),
            Err(EpochEntryError::Length { .. })
        ));
        assert!(matches!(
            EntryFields::parse(&[ENTRY_VERSION]),
            Err(EpochEntryError::Length { .. })
        ));
        let long_dst = EntryFields {
            dst: vec![b'x'; 256],
            ..fields(7)
        };
        assert_eq!(long_dst.canonical(), Err(EpochEntryError::DstLength(256)));
    }

    #[test]
    fn test_a_consistent_entry_certifies_its_key() {
        let f = fields(7);
        let entry = f.delivered(vec![0x11; SIG_PREV_LEN]).expect("delivers");
        assert_eq!(entry.check(7), Ok(f.clone()));
        assert_eq!(entry.check_certifies(7, &key(7), &f.dst), Ok(f.clone()));
        // Epoch 0 carries no signature, and a signature the service has
        // not recovered is delivered empty; both are entries.
        let genesis = EntryFields {
            epoch: 0,
            prev_hash: [0; 32],
            ..f.clone()
        }
        .delivered(Vec::new())
        .expect("delivers");
        assert!(genesis.check_certifies(0, &key(7), &f.dst).is_ok());
        assert_eq!(
            entry.signed(),
            SignedEpochEntry {
                canonical: f.canonical().expect("encodes"),
                sig_prev: vec![0x11; SIG_PREV_LEN]
            }
        );
    }

    #[test]
    fn test_an_inconsistent_entry_is_refused_by_name() {
        let f = fields(7);
        let good = f.delivered(vec![0x11; SIG_PREV_LEN]).expect("delivers");

        assert_eq!(
            good.check(8),
            Err(EpochEntryError::Epoch {
                entry: 7,
                expected: 8
            })
        );
        assert_eq!(
            EpochEntry {
                epoch: 8,
                ..good.clone()
            }
            .check(7),
            Err(EpochEntryError::Field("epoch"))
        );
        let mut digest = good.clone();
        digest.digest[0] ^= 1;
        assert_eq!(digest.check(7), Err(EpochEntryError::Digest));
        let mut canonical = good.clone();
        canonical.canonical[300] ^= 1;
        assert_eq!(canonical.check(7), Err(EpochEntryError::Digest));
        let mut pk = good.clone();
        pk.pk_att[20] ^= 1;
        assert_eq!(pk.check(7), Err(EpochEntryError::Field("pk_att")));
        assert_eq!(
            EpochEntry {
                dst: "other".into(),
                ..good.clone()
            }
            .check(7),
            Err(EpochEntryError::Field("dst"))
        );
        assert_eq!(
            EpochEntry {
                start_wwd: 1,
                ..good.clone()
            }
            .check(7),
            Err(EpochEntryError::Field("start_wwd"))
        );
        assert_eq!(
            EpochEntry {
                members_hash: vec![0; 32],
                ..good.clone()
            }
            .check(7),
            Err(EpochEntryError::Field("members_hash"))
        );
        assert_eq!(
            EpochEntry {
                prev_hash: vec![0; 32],
                ..good.clone()
            }
            .check(7),
            Err(EpochEntryError::Field("prev_hash"))
        );
        assert_eq!(
            EpochEntry {
                sig_prev: vec![0x11; 48],
                ..good.clone()
            }
            .check(7),
            Err(EpochEntryError::SigPrevLength(48))
        );
        // A canonical entry naming bytes that are not a key.
        let junk = EntryFields {
            pk_att: [0x01; PK_ATT_LEN],
            ..f.clone()
        }
        .delivered(Vec::new())
        .expect("delivers");
        assert!(matches!(junk.check(7), Err(EpochEntryError::PkAtt(_))));
        // A consistent entry for another committee's key, and one for the
        // right key under another tag: the entry names the pair or neither.
        assert_eq!(
            good.check_certifies(7, &key(8), &f.dst),
            Err(EpochEntryError::KeyMismatch)
        );
        assert_eq!(
            good.check_certifies(
                7,
                &key(7),
                b"PSO-FP-v1-OTHER_BLS12381G1_XMD:SHA-256_SSWU_RO_"
            ),
            Err(EpochEntryError::TagMismatch)
        );
        assert!(matches!(
            good.check_certifies(7, &[0xAA; 96], &f.dst),
            Err(EpochEntryError::GroupKey(_))
        ));
    }
}
