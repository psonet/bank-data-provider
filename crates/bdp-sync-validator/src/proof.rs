//! RFC-0003 proof verification for a transaction change (RFC-0010,
//! RFC-0011).
//!
//! Every `TransactionChange` on the wire carries a post-mutation proof
//! (`curr_proof`) and a pre-mutation proof (`prev_proof`). Both are KZG
//! openings under the SRS the prover disclosed in its runtime manifest
//! (`srs_digest`); a verifier first loads the same SRS (see
//! [`check_srs_digest`]) and then checks:
//!
//! - `curr_proof` opens `commitment_root` at `SHA-256(transaction_id)` to
//!   `content_hash` (ADDED / MODIFIED) or to absence (REMOVED);
//! - `prev_proof`, for an ADDED change, opens `prev_commitment_root` at the
//!   same key to absence: the transaction was genuinely new, not silently
//!   swallowed and re-announced. Since RFC-0011 every key has an absence
//!   proof, so an ADDED change without one **fails**
//!   ([`ProofVerificationError::MissingPreviousProof`]): a prover that
//!   omits it is hiding whether the key was new.
//! - `prev_proof`, for a MODIFIED or REMOVED change, opens
//!   `prev_commitment_root` at the same key to `prev_value`, the field
//!   element the tree held there before the change: the key really was
//!   committed under the previous root, with that value. A previous proof
//!   without a value **fails** ([`ProofVerificationError::MissingPreviousValue`])
//!   for the same reason: the prover always holds it, and omitting it
//!   hides the previous state. `prev_value` is not signed; it need not be,
//!   since the signed proof opens to exactly one value.

use std::fmt;

use ark_ff::PrimeField;
use bdp_sync_commitment::CommitmentProof;
use bdp_sync_commitment_verkle::{dev_srs_digest, explicit_srs_digest};

use crate::{verify, Commitment};

type BlsFr = ark_bls12_381::Fr;

/// Change type discriminants as carried in the signed payload.
const CHANGE_ADDED: u8 = 1;
const CHANGE_MODIFIED: u8 = 2;
const CHANGE_REMOVED: u8 = 3;

/// The parts of a change a proof check needs.
#[derive(Debug, Clone, Copy)]
pub struct ProofFields<'a> {
    /// 1 = ADDED, 2 = MODIFIED, 3 = REMOVED.
    pub change_type: u8,
    /// `SHA-256(transaction_id)`: the tree key.
    pub id_hash: &'a [u8; 32],
    /// `SHA-256(content fields)`: the tree value (ignored for REMOVED).
    pub content_hash: &'a [u8; 32],
    /// Pre-mutation proof bytes, empty when the prover had none.
    pub prev_proof: &'a [u8],
    /// The previous value the pre-mutation proof opens to (MODIFIED /
    /// REMOVED): 32 little-endian bytes of the field element; empty for
    /// ADDED and when the prover sent none.
    pub prev_value: &'a [u8],
    /// Post-mutation proof bytes.
    pub curr_proof: &'a [u8],
}

/// What could be established about the pre-mutation proof.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PreviousProof {
    /// A MODIFIED or REMOVED change carried no previous proof; nothing to
    /// check. (An ADDED change without one is an error.)
    NotProvided,
    /// An ADDED change's previous proof opens the previous root to absence.
    VerifiedAbsence,
    /// A MODIFIED or REMOVED change's previous proof opens the previous
    /// root to `prev_value`.
    VerifiedMembership,
}

/// Why a proof check failed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProofVerificationError {
    /// No SRS was explicitly installed in this process; nothing can be
    /// verified (a silent default to the development SRS would let a dev
    /// prover pass).
    SrsNotInstalled,
    /// The prover's SRS is not the one loaded in this process.
    SrsMismatch {
        disclosed: [u8; 32],
        loaded: [u8; 32],
    },
    /// A root is not a 48-byte compressed G1 point.
    InvalidRoot { what: &'static str, len: usize },
    /// The change type is not ADDED / MODIFIED / REMOVED.
    UnknownChangeType(u8),
    /// The change has no post-mutation proof.
    MissingCurrentProof,
    /// An ADDED change has no pre-mutation absence proof (RFC-0011): the
    /// prover cannot show the key was new.
    MissingPreviousProof,
    /// A MODIFIED or REMOVED change carries a pre-mutation proof but no
    /// `prev_value` to check it against: the prover hid the previous state.
    MissingPreviousValue,
    /// `prev_value` is not a 32-byte field element.
    InvalidPreviousValue { len: usize },
    /// `curr_proof` does not open `commitment_root` to the change's value.
    CurrentProofInvalid,
    /// `prev_proof` does not open `prev_commitment_root` to the previous
    /// state: absence for ADDED, `prev_value` for MODIFIED / REMOVED.
    PreviousProofInvalid,
}

impl fmt::Display for ProofVerificationError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::SrsNotInstalled => f.write_str("no KZG SRS installed in this process"),
            Self::SrsMismatch { disclosed, loaded } => write!(
                f,
                "prover's SRS digest {} differs from the loaded SRS {}",
                hex::encode(disclosed),
                hex::encode(loaded)
            ),
            Self::InvalidRoot { what, len } => {
                write!(f, "{what} is {len} bytes, expected a 48-byte commitment")
            }
            Self::UnknownChangeType(t) => write!(f, "unknown change type {t}"),
            Self::MissingCurrentProof => f.write_str("change carries no post-mutation proof"),
            Self::MissingPreviousProof => f.write_str(
                "ADDED change carries no previous-state absence proof (cannot show the key was new)",
            ),
            Self::MissingPreviousValue => f.write_str(
                "MODIFIED/REMOVED change carries a pre-mutation proof but no prev_value to check it against",
            ),
            Self::InvalidPreviousValue { len } => {
                write!(f, "prev_value is {len} bytes, expected a 32-byte field element")
            }
            Self::CurrentProofInvalid => {
                f.write_str("post-mutation proof does not open the commitment root")
            }
            Self::PreviousProofInvalid => f.write_str(
                "pre-mutation proof does not open the previous root to the previous state",
            ),
        }
    }
}

impl std::error::Error for ProofVerificationError {}

/// Whether `digest` is the compiled-in development SRS (public trapdoor).
pub fn is_dev_srs(digest: &[u8; 32]) -> bool {
    *digest == dev_srs_digest()
}

/// The SRS this process explicitly installed, or `SrsNotInstalled`.
fn loaded_srs_digest() -> Result<[u8; 32], ProofVerificationError> {
    explicit_srs_digest().ok_or(ProofVerificationError::SrsNotInstalled)
}

/// Check that the SRS the prover disclosed is the SRS loaded in this
/// process, so the openings below are checked under the right basis.
///
/// Fails with [`ProofVerificationError::SrsNotInstalled`] when the caller
/// never installed an SRS (`install_srs_from_spec`, or
/// `install_embedded_dev_srs` for development): this never installs the
/// development SRS as a side effect.
pub fn check_srs_digest(disclosed: &[u8; 32]) -> Result<(), ProofVerificationError> {
    let loaded = loaded_srs_digest()?;
    if *disclosed == loaded {
        Ok(())
    } else {
        Err(ProofVerificationError::SrsMismatch {
            disclosed: *disclosed,
            loaded,
        })
    }
}

fn root_of(bytes: &[u8], what: &'static str) -> Result<Commitment, ProofVerificationError> {
    bytes
        .try_into()
        .map_err(|_| ProofVerificationError::InvalidRoot {
            what,
            len: bytes.len(),
        })
}

/// Verify a change's proofs against the stream's roots.
///
/// `commitment_root` is the root the proofs were made under after the
/// mutation; `prev_commitment_root` before it (may be empty on an initial
/// sync). Uses the process-wide SRS; call [`check_srs_digest`] first.
pub fn verify_change_proof(
    commitment_root: &[u8],
    prev_commitment_root: &[u8],
    fields: &ProofFields<'_>,
) -> Result<PreviousProof, ProofVerificationError> {
    loaded_srs_digest()?;
    let value = match fields.change_type {
        CHANGE_ADDED | CHANGE_MODIFIED => Some(BlsFr::from_le_bytes_mod_order(fields.content_hash)),
        CHANGE_REMOVED => None,
        other => return Err(ProofVerificationError::UnknownChangeType(other)),
    };
    if fields.curr_proof.is_empty() {
        return Err(ProofVerificationError::MissingCurrentProof);
    }
    let root = root_of(commitment_root, "commitment_root")?;
    let curr = CommitmentProof {
        proof_data: fields.curr_proof.to_vec(),
    };
    if !verify(&root, fields.id_hash, value.as_ref(), &curr) {
        return Err(ProofVerificationError::CurrentProofInvalid);
    }

    if fields.prev_proof.is_empty() {
        return if fields.change_type == CHANGE_ADDED {
            Err(ProofVerificationError::MissingPreviousProof)
        } else {
            Ok(PreviousProof::NotProvided)
        };
    }
    // What the previous proof must open to: absence for ADDED, the value
    // the prover disclosed for MODIFIED / REMOVED.
    let (previous, verified) = if fields.change_type == CHANGE_ADDED {
        (None, PreviousProof::VerifiedAbsence)
    } else if fields.prev_value.is_empty() {
        return Err(ProofVerificationError::MissingPreviousValue);
    } else if fields.prev_value.len() != 32 {
        return Err(ProofVerificationError::InvalidPreviousValue {
            len: fields.prev_value.len(),
        });
    } else {
        (
            Some(BlsFr::from_le_bytes_mod_order(fields.prev_value)),
            PreviousProof::VerifiedMembership,
        )
    };
    let prev_root = root_of(prev_commitment_root, "prev_commitment_root")?;
    let prev = CommitmentProof {
        proof_data: fields.prev_proof.to_vec(),
    };
    if verify(&prev_root, fields.id_hash, previous.as_ref(), &prev) {
        Ok(verified)
    } else {
        Err(ProofVerificationError::PreviousProofInvalid)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Tests share the process-global SRS; every test records the dev SRS
    /// as the explicit choice so verification is allowed.
    fn ensure_dev_srs() -> [u8; 32] {
        bdp_sync_commitment_verkle::install_embedded_dev_srs().expect("dev SRS")
    }
    use bdp_sync_commitment::SyncCommitment;
    use bdp_sync_commitment_verkle::VerkleSyncCommitment;

    const KEY: [u8; 32] = [0x42; 32];
    const CONTENT: [u8; 32] = [0x77; 32];

    fn value(content: &[u8; 32]) -> BlsFr {
        BlsFr::from_le_bytes_mod_order(content)
    }

    #[test]
    fn test_added_and_modified_proofs_verify_and_tampering_fails() {
        ensure_dev_srs();
        let mut tree = VerkleSyncCommitment::new();
        tree.insert(KEY, value(&CONTENT));
        let root = tree.root();
        let curr = tree.prove(KEY).unwrap().proof_data;

        let fields = ProofFields {
            change_type: CHANGE_ADDED,
            id_hash: &KEY,
            content_hash: &CONTENT,
            prev_proof: &[],
            prev_value: &[],
            curr_proof: &curr,
        };
        assert_eq!(
            verify_change_proof(&root, &[], &fields),
            Err(ProofVerificationError::MissingPreviousProof)
        );

        let wrong_content = [0x78; 32];
        let tampered = ProofFields {
            content_hash: &wrong_content,
            ..fields
        };
        assert_eq!(
            verify_change_proof(&root, &[], &tampered),
            Err(ProofVerificationError::CurrentProofInvalid)
        );

        let mut other = root;
        other[5] ^= 1;
        assert!(matches!(
            verify_change_proof(&other, &[], &fields),
            Err(ProofVerificationError::CurrentProofInvalid)
        ));
        assert_eq!(
            verify_change_proof(&root[..47], &[], &fields),
            Err(ProofVerificationError::InvalidRoot {
                what: "commitment_root",
                len: 47
            })
        );
        assert_eq!(
            verify_change_proof(
                &root,
                &[],
                &ProofFields {
                    curr_proof: &[],
                    ..fields
                }
            ),
            Err(ProofVerificationError::MissingCurrentProof)
        );
        assert_eq!(
            verify_change_proof(
                &root,
                &[],
                &ProofFields {
                    change_type: 9,
                    ..fields
                }
            ),
            Err(ProofVerificationError::UnknownChangeType(9))
        );
    }

    #[test]
    fn test_removed_change_proves_absence() {
        ensure_dev_srs();
        let mut tree = VerkleSyncCommitment::new();
        tree.insert(KEY, value(&CONTENT));
        tree.remove(KEY);
        let root = tree.root();
        let curr = tree.prove(KEY).unwrap().proof_data;
        let fields = ProofFields {
            change_type: CHANGE_REMOVED,
            id_hash: &KEY,
            content_hash: &[0u8; 32],
            prev_proof: &[],
            prev_value: &[],
            curr_proof: &curr,
        };
        assert_eq!(
            verify_change_proof(&root, &[], &fields),
            Ok(PreviousProof::NotProvided)
        );
        // The same proof does not prove the key is present.
        let as_added = ProofFields {
            change_type: CHANGE_ADDED,
            content_hash: &CONTENT,
            ..fields
        };
        assert_eq!(
            verify_change_proof(&root, &[], &as_added),
            Err(ProofVerificationError::CurrentProofInvalid)
        );
    }

    #[test]
    fn test_previous_proof_semantics() {
        ensure_dev_srs();
        // Previous tree: key present then cleared, so an absence proof exists.
        let mut tree = VerkleSyncCommitment::new();
        tree.insert(KEY, value(&CONTENT));
        tree.remove(KEY);
        let prev_root = tree.root();
        let prev = tree.prove(KEY).unwrap().proof_data;

        tree.insert(KEY, value(&CONTENT));
        let root = tree.root();
        let curr = tree.prove(KEY).unwrap().proof_data;

        let added = ProofFields {
            change_type: CHANGE_ADDED,
            id_hash: &KEY,
            content_hash: &CONTENT,
            prev_proof: &prev,
            prev_value: &[],
            curr_proof: &curr,
        };
        assert_eq!(
            verify_change_proof(&root, &prev_root, &added),
            Ok(PreviousProof::VerifiedAbsence)
        );
        // A previous proof that opens to a value, not absence, is rejected.
        let not_absent = ProofFields {
            prev_proof: &curr,
            ..added
        };
        assert_eq!(
            verify_change_proof(&root, &root, &not_absent),
            Err(ProofVerificationError::PreviousProofInvalid)
        );
        // MODIFIED with a previous proof but no previous value: the prover
        // hid the previous state.
        let modified = ProofFields {
            change_type: CHANGE_MODIFIED,
            ..added
        };
        assert_eq!(
            verify_change_proof(&root, &prev_root, &modified),
            Err(ProofVerificationError::MissingPreviousValue)
        );
    }

    #[test]
    fn test_modified_and_removed_previous_proofs_verify_against_prev_value() {
        use ark_ff::BigInteger;
        ensure_dev_srs();
        // Previous tree: the key holds CONTENT.
        let mut tree = VerkleSyncCommitment::new();
        tree.insert(KEY, value(&CONTENT));
        let prev_root = tree.root();
        let prev = tree.prove(KEY).unwrap().proof_data;
        let prev_value = value(&CONTENT).into_bigint().to_bytes_le();

        // MODIFIED: the key now holds NEW.
        let new_content = [0x99; 32];
        tree.insert(KEY, value(&new_content));
        let root = tree.root();
        let curr = tree.prove(KEY).unwrap().proof_data;
        let modified = ProofFields {
            change_type: CHANGE_MODIFIED,
            id_hash: &KEY,
            content_hash: &new_content,
            prev_proof: &prev,
            prev_value: &prev_value,
            curr_proof: &curr,
        };
        assert_eq!(
            verify_change_proof(&root, &prev_root, &modified),
            Ok(PreviousProof::VerifiedMembership)
        );
        // A tampered previous value does not open the previous root.
        let wrong = value(&[0x78; 32]).into_bigint().to_bytes_le();
        assert_eq!(
            verify_change_proof(
                &root,
                &prev_root,
                &ProofFields {
                    prev_value: &wrong,
                    ..modified
                }
            ),
            Err(ProofVerificationError::PreviousProofInvalid)
        );
        // Nor does the right value under the wrong previous root.
        assert_eq!(
            verify_change_proof(&root, &root, &modified),
            Err(ProofVerificationError::PreviousProofInvalid)
        );
        assert_eq!(
            verify_change_proof(
                &root,
                &prev_root,
                &ProofFields {
                    prev_value: &prev_value[..31],
                    ..modified
                }
            ),
            Err(ProofVerificationError::InvalidPreviousValue { len: 31 })
        );

        // REMOVED: the key is cleared; its previous proof opens to CONTENT.
        let mut tree = VerkleSyncCommitment::new();
        tree.insert(KEY, value(&CONTENT));
        let prev_root = tree.root();
        let prev = tree.prove(KEY).unwrap().proof_data;
        tree.remove(KEY);
        let root = tree.root();
        let curr = tree.prove(KEY).unwrap().proof_data;
        let removed = ProofFields {
            change_type: CHANGE_REMOVED,
            id_hash: &KEY,
            content_hash: &[0u8; 32],
            prev_proof: &prev,
            prev_value: &prev_value,
            curr_proof: &curr,
        };
        assert_eq!(
            verify_change_proof(&root, &prev_root, &removed),
            Ok(PreviousProof::VerifiedMembership)
        );
    }

    #[test]
    fn test_srs_digest_check() {
        let loaded = ensure_dev_srs();
        assert!(is_dev_srs(&loaded));
        assert_eq!(check_srs_digest(&loaded), Ok(()));
        let other = [0xAB; 32];
        assert_eq!(
            check_srs_digest(&other),
            Err(ProofVerificationError::SrsMismatch {
                disclosed: other,
                loaded
            })
        );
    }
}
