//! Cross-repo parity of the settlement: every vector of
//! `fixtures/settlement_parity.json` must derive to its ids and encode to
//! its `signing_message` byte for byte. This crate writes the file; the L2
//! `SpendingUnitV2` parity test consumes a verbatim copy and settles the
//! batch against the message it rebuilds, so a drift on either side fails a
//! test rather than every settlement on chain. The fold sum over the BN254
//! field is checked where the field is, in `bdp-sync-prover`'s fold module.

use bdp_seal_codec::settlement::{seal_id, settlement_id, SettlementFields, MAX_SEALS};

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

fn fixture() -> serde_json::Value {
    let fixture: serde_json::Value = serde_json::from_str(FIXTURE).expect("fixture json");
    assert_eq!(fixture["schema_version"], 3);
    fixture
}

/// The signing message a settlement vector's inputs encode to.
fn message_of(v: &serde_json::Value) -> Vec<u8> {
    let context = fixed::<32>(&v["context"]);
    let rm_digest = fixed::<32>(&v["rm_digest"]);
    let commitment_root = hex(&v["commitment_root"]);
    let f_fold = fixed::<32>(&v["f_fold"]);
    SettlementFields {
        context: &context,
        rm_digest: &rm_digest,
        commitment_root: &commitment_root,
        sequence: u64_of(&v["sequence"]),
        currency: u16::try_from(u64_of(&v["currency"])).expect("fits u16"),
        units: u64_of(&v["units"]),
        atto: u64_of(&v["atto"]),
        worldwide_day: u64_of(&v["worldwide_day"]),
        count: u64_of(&v["count"]),
        f_fold: &f_fold,
    }
    .signing_message()
}

#[test]
fn test_every_seal_and_settlement_id_derives_identically() {
    let fixture = fixture();
    let seal_ids = fixture["seal_ids"].as_array().expect("seal_ids array");
    assert!(!seal_ids.is_empty());
    for (i, v) in seal_ids.iter().enumerate() {
        let id = seal_id(
            &fixed::<32>(&v["context"]),
            u64_of(&v["sequence"]),
            u32_of(&v["pool_epoch"]),
            u64_of(&v["count"]),
            &fixed::<32>(&v["f_fold"]),
        );
        assert_eq!(id.to_vec(), hex(&v["seal_id"]), "seal id vector {i}");
    }
    let settlement_ids = fixture["settlement_ids"]
        .as_array()
        .expect("settlement_ids array");
    assert!(!settlement_ids.is_empty());
    for (i, v) in settlement_ids.iter().enumerate() {
        let id = settlement_id(&fixed::<32>(&v["context"]), u64_of(&v["sequence"]));
        assert_eq!(
            id.to_vec(),
            hex(&v["settlement_id"]),
            "settlement id vector {i}"
        );
    }
}

#[test]
fn test_every_settlement_vector_encodes_identically() {
    let fixture = fixture();
    let vectors = fixture["vectors"].as_array().expect("vectors array");
    assert!(!vectors.is_empty());
    for (i, v) in vectors.iter().enumerate() {
        assert_eq!(
            message_of(v),
            hex(&v["signing_message"]),
            "vector {i}: signing message"
        );
    }
}

/// The batch: its seals' ids derive from their own contents under the
/// batch's context and sequence, its count is the seals' sum, no seal
/// carries a day (the batch's is the one the request named, RFC-0019), and
/// its message encodes those totals.
#[test]
fn test_the_batch_is_its_seals_totals() {
    let fixture = fixture();
    assert_eq!(u64_of(&fixture["max_seals"]), MAX_SEALS as u64);
    let batch = &fixture["batch"];
    let context = fixed::<32>(&batch["context"]);
    let sequence = u64_of(&batch["sequence"]);
    let seals = batch["seals"].as_array().expect("seals array");
    assert!((1..=MAX_SEALS).contains(&seals.len()));
    for (i, s) in seals.iter().enumerate() {
        let id = seal_id(
            &context,
            sequence,
            u32_of(&s["pool_epoch"]),
            u64_of(&s["count"]),
            &fixed::<32>(&s["f_fold"]),
        );
        assert_eq!(id.to_vec(), hex(&s["seal_id"]), "batch seal {i}");
    }
    let pools: Vec<u32> = seals.iter().map(|s| u32_of(&s["pool_epoch"])).collect();
    assert!(pools.windows(2).all(|w| w[0] < w[1]), "ascending pools");
    assert_eq!(
        seals.iter().map(|s| u64_of(&s["count"])).sum::<u64>(),
        u64_of(&batch["count"])
    );
    for (i, s) in seals.iter().enumerate() {
        let mut fields: Vec<&str> = s
            .as_object()
            .expect("a seal object")
            .keys()
            .map(String::as_str)
            .collect();
        fields.sort_unstable();
        assert_eq!(
            fields,
            ["count", "f_fold", "pool_epoch", "seal_id"],
            "batch seal {i}: a seal names its pool, count and fold only",
        );
    }
    assert_eq!(
        settlement_id(&context, sequence).to_vec(),
        hex(&batch["settlement_id"])
    );
    assert_eq!(message_of(batch), hex(&batch["signing_message"]));
}
