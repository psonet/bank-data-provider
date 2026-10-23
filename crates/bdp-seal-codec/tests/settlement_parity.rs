//! Cross-repo parity of the settlement statement: every vector of
//! `fixtures/settlement_parity.json` must encode to its `signing_message`
//! byte for byte. This crate writes the file; the L2 `SpendingUnitV2`
//! parity test consumes a verbatim copy and settles each vector against the
//! message it rebuilds, so a layout drift on either side fails a test
//! rather than every seal on chain.

use bdp_seal_codec::settlement::SettlementFields;

/// The fixture, byte for byte.
const FIXTURE: &str = include_str!("fixtures/settlement_parity.json");

fn hex(v: &serde_json::Value) -> Vec<u8> {
    let s = v.as_str().expect("hex string");
    ::hex::decode(s.strip_prefix("0x").unwrap_or(s)).expect("hex")
}

fn fixed<const N: usize>(v: &serde_json::Value) -> [u8; N] {
    hex(v)
        .try_into()
        .expect("a fixed-width fixture field of the expected length")
}

fn u64_of(v: &serde_json::Value) -> u64 {
    v.as_u64().expect("an integer")
}

fn u32_of(v: &serde_json::Value) -> u32 {
    u32::try_from(u64_of(v)).expect("fits u32")
}

#[test]
fn test_every_fixture_vector_encodes_identically() {
    let fixture: serde_json::Value = serde_json::from_str(FIXTURE).expect("fixture json");
    assert_eq!(fixture["schema_version"], 1);
    let vectors = fixture["vectors"].as_array().expect("vectors array");
    assert!(!vectors.is_empty());

    for (i, v) in vectors.iter().enumerate() {
        let context = fixed::<32>(&v["context"]);
        let seal_id = hex(&v["seal_id"]);
        let fs_group_key = hex(&v["fs_group_key"]);
        let rm_digest = fixed::<32>(&v["rm_digest"]);
        let commitment_root = hex(&v["commitment_root"]);
        let f_fold = fixed::<32>(&v["f_fold"]);
        let fields = SettlementFields {
            context: &context,
            seal_id: &seal_id,
            fs_epoch: u32_of(&v["fs_epoch"]),
            fs_group_key: &fs_group_key,
            rm_digest: &rm_digest,
            commitment_root: &commitment_root,
            sequence: u64_of(&v["sequence"]),
            currency: u16::try_from(u64_of(&v["currency"])).expect("fits u16"),
            units: u64_of(&v["units"]),
            atto: u64_of(&v["atto"]),
            worldwide_day: u64_of(&v["worldwide_day"]),
            count: u64_of(&v["count"]),
            f_fold: &f_fold,
            pool_epoch: u32_of(&v["pool_epoch"]),
        };
        assert_eq!(
            fields.signing_message(),
            hex(&v["signing_message"]),
            "vector {i}: signing message"
        );
    }
}

/// The pool is inside the message, and it is not the signing epoch: the
/// same seal under another pool is another statement.
#[test]
fn test_the_pool_is_part_of_the_statement() {
    let fixture: serde_json::Value = serde_json::from_str(FIXTURE).expect("fixture json");
    let v = &fixture["vectors"][0];
    let message = hex(&v["signing_message"]);
    let pool = u32_of(&v["pool_epoch"]);
    assert_ne!(
        pool,
        u32_of(&v["fs_epoch"]),
        "vector 0 keeps the two epochs apart"
    );
    assert_eq!(&message[message.len() - 4..], &pool.to_le_bytes());
}
