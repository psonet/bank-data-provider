//! Cross-repo parity of the epoch directory entry: every vector of the
//! vendored `fixtures/fs_epoch_parity.json` — copied verbatim from
//! `fingerprint-service-next` at `59d8d49`,
//! `crates/fp-core/tests/fixtures/fs_epoch_parity.json`, the file the
//! fingerprint service writes and the L2 `FsEpochRegistry` parity test
//! consumes — must parse to its fields, re-encode to its canonical bytes
//! and digest to its keccak byte-for-byte, and the vectors chain through
//! `prev_hash`.
//!
//! The vectors' keys are synthetic (not curve points): the fixture pins the
//! byte layout, and the point checks are covered where a real key is made.

use bdp_seal_codec::epoch_entry::{digest, EntryFields, EpochEntryError};

/// The vendored fixture, byte for byte.
const FIXTURE: &str = include_str!("fixtures/fs_epoch_parity.json");

fn hex(v: &serde_json::Value) -> Vec<u8> {
    let s = v.as_str().expect("hex string");
    ::hex::decode(s.strip_prefix("0x").unwrap_or(s)).expect("hex")
}

fn fixed<const N: usize>(v: &serde_json::Value) -> [u8; N] {
    hex(v)
        .try_into()
        .expect("a fixed-width fixture field of the expected length")
}

fn u32_of(v: &serde_json::Value) -> u32 {
    u32::try_from(v.as_u64().expect("an integer")).expect("fits u32")
}

#[test]
fn test_every_fixture_vector_encodes_and_digests_identically() {
    let fixture: serde_json::Value = serde_json::from_str(FIXTURE).expect("fixture json");
    assert_eq!(fixture["schema_version"], 1);
    let vectors = fixture["vectors"].as_array().expect("vectors array");
    assert!(!vectors.is_empty());

    let mut prev_digest = [0u8; 32];
    for (i, v) in vectors.iter().enumerate() {
        let fields = EntryFields {
            epoch: u32_of(&v["epoch"]),
            pk_att: fixed::<256>(&v["pk_att"]),
            dst: hex(&v["dst"]),
            start_wwd: u32_of(&v["start_wwd"]),
            members_hash: fixed::<32>(&v["members_hash"]),
            prev_hash: fixed::<32>(&v["prev_hash"]),
        };
        let canonical = hex(&v["canonical"]);
        assert_eq!(
            fields.canonical().expect("encodes"),
            canonical,
            "vector {i}: canonical bytes"
        );
        assert_eq!(
            EntryFields::parse(&canonical).expect("parses"),
            fields,
            "vector {i}: the canonical bytes decode to the fields"
        );
        assert_eq!(
            digest(&canonical),
            fixed::<32>(&v["digest"]),
            "vector {i}: digest"
        );
        assert_eq!(
            fields.prev_hash, prev_digest,
            "vector {i}: prev_hash chains to the previous digest"
        );
        prev_digest = digest(&canonical);
    }
}

/// A vector delivered with an altered digest, or a canonical byte flipped,
/// is refused: the fixture's bytes are the only bytes their digest names.
#[test]
fn test_a_tampered_fixture_vector_is_refused() {
    let fixture: serde_json::Value = serde_json::from_str(FIXTURE).expect("fixture json");
    let v = &fixture["vectors"][0];
    let canonical = hex(&v["canonical"]);
    let mut flipped = canonical.clone();
    flipped[5] ^= 1;
    assert_ne!(digest(&flipped), fixed::<32>(&v["digest"]));
    let mut other_version = canonical;
    other_version[0] = 0;
    assert_eq!(
        EntryFields::parse(&other_version),
        Err(EpochEntryError::Version(0))
    );
}
