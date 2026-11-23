//! `cli fs-epoch`: assembling the fingerprint service's epoch chain for the
//! L2 `FsEpochRegistry`.
//!
//! The registry holds the committee's per-epoch attestation keys, each
//! epoch signed by the key of the epoch before it, and `advance` appends
//! signed epochs from `head + 1` in order. The entries come from the
//! fingerprint service (`GetEpoch`), the head from the node
//! (`fsEpoch_head`), and this module joins the two: it reads the head,
//! fetches `head + 1 ..= to`, checks each entry is consistent and links to
//! the one before it, and encodes `advance(chain)`.
//!
//! What is checked here is what the contract checks except the signature:
//! an entry that would revert `BadPrevHash`, `StartWwdNotIncreasing`,
//! `InvalidKey` or `InvalidDst` is refused before anything is signed, by
//! name. `sigPrev` needs the previous epoch's key to verify and the
//! contract holds it; a missing signature is refused here since the
//! contract would refuse it too.

use std::borrow::Cow;

use alloy_primitives::{Bytes, FixedBytes};
use alloy_provider::Provider;
use alloy_sol_types::SolCall;
use bdp_fingerprint::{EpochEntry, FingerprintClient};
use bdp_seal_codec::epoch_entry::{digest, EntryFields};
use pso_chain_abi::interfaces::IFsEpochRegistry;
use serde::Deserialize;
use serde_json::{json, Value};

use crate::l2::{node_says, Client};

/// The most epochs one `advance` carries.
///
/// Each element costs the registry a bounded BLS pairing (210,000 gas
/// forwarded), the hash-to-G1 in front of it (two MODEXP and two
/// `MAP_FP_TO_G1` at 5,500 each, a G1ADD and five SHA-256 rounds), a
/// bounded G2 subgroup check on the new key (45,000) and the fifteen
/// storage words an entry occupies — nine for the 256-byte `pkAtt`, three
/// for the 46-byte tag, one each for `startWwd`, `membersHash` and
/// `prevHash` — at 20,000 a fresh word, 300,000. With the calldata, the
/// digest and the event that is about 650,000 an epoch. The transaction is
/// stamped with the same gas limit every registry call in this CLI gets,
/// 8,000,000, so eight epochs leave room for that estimate, read off the
/// contract's own bounds, to be wrong by a fifth. A longer catch-up is a
/// sequence of calls, each naming its own `--to`.
const MAX_EPOCHS_PER_ADVANCE: u32 = 8;

/// What `fsEpoch_head` says about the registry: whether epoch 0 is
/// installed, the highest stored epoch, the worldwide day it opens on and
/// its digest — what the next epoch's `prevHash` must equal.
///
/// The node serves it by reading the contract's views over its own
/// finalized state, so one round trip answers what four `eth_call`s would;
/// it is the same read the chain's own CLI prints.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct FsEpochHead {
    /// Whether epoch 0 is installed; the other fields are zero until it is.
    pub anchored: bool,
    /// The highest stored epoch.
    pub head: u32,
    /// The `YYYYMMDD` worldwide day the head epoch opens on.
    pub start_wwd: u32,
    /// `digestOf(head)`: what the next epoch's `prevHash` must equal.
    pub digest: FixedBytes<32>,
}

/// The chain from the registry's head to `to`, ready to send.
#[derive(Debug, Clone)]
pub struct Chain {
    /// The registry's head when the chain was assembled.
    pub head: FsEpochHead,
    /// The epoch the chain ends at.
    pub to: u32,
    /// The entries `head + 1 ..= to`, as the service delivered them.
    /// Empty when the head is at or past `to`.
    pub entries: Vec<EpochEntry>,
    /// `advance(entries)`; empty when there is nothing to advance.
    pub calldata: Vec<u8>,
}

impl Chain {
    /// The chain as a JSON document: the head, the target, every entry
    /// with its decoded fields, and the calldata.
    pub fn to_json(&self) -> Value {
        let hex0x = |bytes: &[u8]| format!("0x{}", hex::encode(bytes));
        json!({
            "registry_head": {
                "anchored": self.head.anchored,
                "head": self.head.head,
                "start_wwd": self.head.start_wwd,
                "digest": hex0x(self.head.digest.as_slice()),
            },
            "to": self.to,
            "chain": self.entries.iter().map(|e| json!({
                "epoch": e.epoch,
                "canonical": hex0x(&e.canonical),
                "digest": hex0x(&e.digest),
                "sig_prev": hex0x(&e.sig_prev),
                "pk_att": hex0x(&e.pk_att),
                "dst": e.dst,
                "start_wwd": e.start_wwd,
                "members_hash": hex0x(&e.members_hash),
                "prev_hash": hex0x(&e.prev_hash),
            })).collect::<Vec<_>>(),
            "calldata": hex0x(&self.calldata),
        })
    }
}

/// One element of `advance`, from the fields the entry's canonical bytes
/// decode to.
///
/// The bytes are the statement: their digest is what the previous
/// committee signed and what the contract recomputes with `digestOf`, so
/// the struct is built from what they parse to rather than from the fields
/// the service echoes beside them. The field names are the ABI's, so a
/// pair of `bytes` arguments cannot be swapped past the compiler.
fn signed(epoch: u32, fields: &EntryFields, sig_prev: &[u8]) -> IFsEpochRegistry::SignedEpoch {
    IFsEpochRegistry::SignedEpoch {
        epoch,
        entry: IFsEpochRegistry::Epoch {
            pkAtt: Bytes::copy_from_slice(&fields.pk_att),
            dst: Bytes::copy_from_slice(&fields.dst),
            startWwd: fields.start_wwd,
            membersHash: FixedBytes(fields.members_hash),
            prevHash: FixedBytes(fields.prev_hash),
        },
        sigPrev: Bytes::copy_from_slice(sig_prev),
    }
}

/// Check that `entries` are `head + 1 ..= head + entries.len()` in order,
/// each consistent, linked to the digest before it, opening after it and
/// signed; the result is what `advance` takes.
fn link(
    head: &FsEpochHead,
    entries: &[EpochEntry],
) -> Result<Vec<IFsEpochRegistry::SignedEpoch>, String> {
    let mut prev_digest = *head.digest;
    let mut prev_start = head.start_wwd;
    let mut chain = Vec::with_capacity(entries.len());
    for (i, entry) in entries.iter().enumerate() {
        let epoch = head.head + 1 + u32::try_from(i).map_err(|_| "too many entries")?;
        let fields = entry
            .check(epoch)
            .map_err(|e| format!("epoch {epoch}: {e}"))?;
        if fields.prev_hash != prev_digest {
            return Err(format!(
                "epoch {epoch}: prev_hash 0x{} is not the digest of epoch {} (0x{})",
                hex::encode(fields.prev_hash),
                epoch - 1,
                hex::encode(prev_digest)
            ));
        }
        if fields.start_wwd <= prev_start {
            return Err(format!(
                "epoch {epoch}: start_wwd {} does not open after epoch {}'s {prev_start}",
                fields.start_wwd,
                epoch - 1
            ));
        }
        if entry.sig_prev.is_empty() {
            return Err(format!(
                "epoch {epoch}: the service has not recovered the previous committee's signature \
                 over it; the registry refuses an unsigned epoch"
            ));
        }
        prev_digest = digest(&entry.canonical);
        prev_start = fields.start_wwd;
        chain.push(signed(epoch, &fields, &entry.sig_prev));
    }
    Ok(chain)
}

/// `fsEpoch_head` on the node `client` talks to.
///
/// The failure names what it was reading, never where: alloy quotes the
/// endpoint it failed on, and that endpoint is a credential when the node
/// authenticates through it.
async fn read_head(client: &Client) -> Result<FsEpochHead, String> {
    client
        .provider()
        .raw_request(Cow::Borrowed("fsEpoch_head"), ())
        .await
        .map_err(|e| format!("reading the epoch registry's head: {}", node_says(&e)))
}

/// Read the head, fetch what lies between it and `to`, link it and encode
/// `advance`. Nothing is sent.
pub async fn assemble(client: &Client, fs: &FingerprintClient, to: u32) -> Result<Chain, String> {
    let head = read_head(client).await?;
    if !head.anchored {
        return Err(
            "the registry is not anchored: epoch 0 is installed by the registry's admin \
             (`anchor`), and `advance` appends after it"
                .to_string(),
        );
    }
    if head.head >= to {
        return Ok(Chain {
            head,
            to,
            entries: Vec::new(),
            calldata: Vec::new(),
        });
    }
    let span = to - head.head;
    if span > MAX_EPOCHS_PER_ADVANCE {
        return Err(format!(
            "epochs {}..={to} are {span} epochs and one advance carries {MAX_EPOCHS_PER_ADVANCE}: \
             each one costs the registry a pairing and an entry's worth of storage. Advance in \
             steps, starting with --to {}.",
            head.head + 1,
            head.head + MAX_EPOCHS_PER_ADVANCE
        ));
    }
    let mut entries = Vec::with_capacity(span as usize);
    for epoch in head.head + 1..=to {
        let entry = fs
            .get_epoch(epoch)
            .await
            .map_err(|e| format!("fingerprint service, epoch {epoch}: {e}"))?
            .ok_or_else(|| {
                format!(
                    "fingerprint service holds no directory entry for epoch {epoch}: it is not \
                     finalized there, or its chain back to epoch 0 is incomplete"
                )
            })?;
        entries.push(entry);
    }
    let chain = link(&head, &entries)?;
    Ok(Chain {
        head,
        to,
        entries,
        calldata: IFsEpochRegistry::advanceCall { chain }.abi_encode(),
    })
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;

    use bdp_fingerprint::client::wire_epoch_entry;
    use bdp_fingerprint::v2::{
        ClaimBatchRequest, ClaimBatchResponse, ComputeBatchFingerprintRequest,
        ComputeBatchFingerprintResponse, FingerprintService, FingerprintServiceServer,
        GetEpochRequest, GetEpochResponse, GetSealedBatchRequest, GetSealedBatchResponse,
        SealBatchRequest, SealBatchResponse,
    };
    use bdp_fingerprint::FingerprintConfig;
    use bdp_seal_codec::epoch_entry::{g2_to_eip2537, SIG_PREV_LEN};
    use bdp_sync_prover::seal::stand_in::StandInCommittee;
    use bdp_sync_prover::AttesterKey;
    use volo_grpc::{Code, Request, Response, Status};
    use wiremock::matchers::{body_partial_json, method};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    use super::*;

    /// A well-known development key (the first account of every anvil /
    /// hardhat node). Nothing here signs a transaction; the client needs a
    /// key to exist.
    fn dev_key() -> AttesterKey {
        AttesterKey::from_seed([7u8; 32]).expect("a valid scalar")
    }

    /// A consistent entry for epoch `epoch` under its own committee key,
    /// opening on `start_wwd` and linking to `prev_hash`.
    fn entry(epoch: u32, start_wwd: u32, prev_hash: [u8; 32]) -> EpochEntry {
        let committee = StandInCommittee::new(u64::from(epoch) + 100, epoch);
        EntryFields {
            epoch,
            pk_att: g2_to_eip2537(&committee.group_key()).expect("a key"),
            dst: committee.dst,
            start_wwd,
            members_hash: [u8::try_from(epoch).expect("small"); 32],
            prev_hash,
        }
        .delivered(if epoch == 0 {
            Vec::new()
        } else {
            vec![0x5E; SIG_PREV_LEN]
        })
        .expect("delivers")
    }

    /// `link` refused, with its message. The generated structs carry no
    /// `Debug`, so the accepted side is measured rather than printed.
    fn refused(result: Result<Vec<IFsEpochRegistry::SignedEpoch>, String>) -> String {
        result.map(|chain| chain.len()).expect_err("refused")
    }

    fn digest_of(entry: &EpochEntry) -> [u8; 32] {
        entry.digest.as_slice().try_into().expect("32 bytes")
    }

    /// Epochs 0..=n, chained.
    fn chain_to(n: u32) -> Vec<EpochEntry> {
        let mut out = vec![entry(0, 20_260_101, [0; 32])];
        for epoch in 1..=n {
            let prev = digest_of(&out[out.len() - 1]);
            out.push(entry(epoch, 20_260_101 + epoch, prev));
        }
        out
    }

    fn head_at(chain: &[EpochEntry], head: u32) -> FsEpochHead {
        FsEpochHead {
            anchored: true,
            head,
            start_wwd: chain[head as usize].start_wwd,
            digest: FixedBytes(digest_of(&chain[head as usize])),
        }
    }

    /// `advance` of two epochs, against the vector `cast calldata` produces
    /// for the same arguments. The argument is an array of structs holding
    /// two dynamic `bytes` each, so every offset in it moves when a field
    /// moves: the vector fails on a swapped `pkAtt`/`dst`, on `sigPrev`
    /// encoded inside the inner struct rather than beside it, and on an
    /// `Epoch` whose head is not two offsets followed by three words. The
    /// two elements carry `dst`s of different length, so the array's
    /// element-offset table and the tail offsets inside each element are
    /// pinned too, not just one element's layout.
    #[test]
    fn test_advance_calldata_matches_the_reference_vector() {
        let first = EntryFields {
            epoch: 1,
            pk_att: [0xAA; 256],
            dst: b"dst".to_vec(),
            start_wwd: 20_260_101,
            members_hash: [0x11; 32],
            prev_hash: [0x22; 32],
        };
        let second = EntryFields {
            epoch: 2,
            pk_att: [0xBB; 256],
            dst: b"dst-second".to_vec(),
            start_wwd: 20_260_201,
            members_hash: [0x44; 32],
            prev_hash: [0x55; 32],
        };
        let chain = vec![
            signed(1, &first, &[0x33; 128]),
            signed(2, &second, &[0x66; 128]),
        ];
        let calldata = IFsEpochRegistry::advanceCall { chain }.abi_encode();
        assert_eq!(
            hex::encode(&calldata),
            "ef9e868f00000000000000000000000000000000000000000000000000000000\
             0000002000000000000000000000000000000000000000000000000000000000\
             0000000200000000000000000000000000000000000000000000000000000000\
             0000004000000000000000000000000000000000000000000000000000000000\
             0000034000000000000000000000000000000000000000000000000000000000\
             0000000100000000000000000000000000000000000000000000000000000000\
             0000006000000000000000000000000000000000000000000000000000000000\
             0000026000000000000000000000000000000000000000000000000000000000\
             000000a000000000000000000000000000000000000000000000000000000000\
             000001c000000000000000000000000000000000000000000000000000000000\
             0135250511111111111111111111111111111111111111111111111111111111\
             1111111122222222222222222222222222222222222222222222222222222222\
             2222222200000000000000000000000000000000000000000000000000000000\
             00000100aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\
             aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\
             aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\
             aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\
             aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\
             aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\
             aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\
             aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\
             aaaaaaaa00000000000000000000000000000000000000000000000000000000\
             0000000364737400000000000000000000000000000000000000000000000000\
             0000000000000000000000000000000000000000000000000000000000000000\
             0000008033333333333333333333333333333333333333333333333333333333\
             3333333333333333333333333333333333333333333333333333333333333333\
             3333333333333333333333333333333333333333333333333333333333333333\
             3333333333333333333333333333333333333333333333333333333333333333\
             3333333300000000000000000000000000000000000000000000000000000000\
             0000000200000000000000000000000000000000000000000000000000000000\
             0000006000000000000000000000000000000000000000000000000000000000\
             0000026000000000000000000000000000000000000000000000000000000000\
             000000a000000000000000000000000000000000000000000000000000000000\
             000001c000000000000000000000000000000000000000000000000000000000\
             0135256944444444444444444444444444444444444444444444444444444444\
             4444444455555555555555555555555555555555555555555555555555555555\
             5555555500000000000000000000000000000000000000000000000000000000\
             00000100bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb\
             bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb\
             bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb\
             bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb\
             bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb\
             bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb\
             bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb\
             bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb\
             bbbbbbbb00000000000000000000000000000000000000000000000000000000\
             0000000a6473742d7365636f6e64000000000000000000000000000000000000\
             0000000000000000000000000000000000000000000000000000000000000000\
             0000008066666666666666666666666666666666666666666666666666666666\
             6666666666666666666666666666666666666666666666666666666666666666\
             6666666666666666666666666666666666666666666666666666666666666666\
             6666666666666666666666666666666666666666666666666666666666666666\
             66666666"
                .replace(['\n', ' '], "")
        );
    }

    #[test]
    fn test_a_linked_chain_is_accepted_and_encodes() {
        let chain = chain_to(4);
        let head = head_at(&chain, 1);
        let signed = link(&head, &chain[2..]).expect("links");
        assert_eq!(signed.len(), 3);
        assert_eq!(signed[0].epoch, 2);
        assert_eq!(signed[0].sigPrev.as_ref(), chain[2].sig_prev.as_slice());
        assert_eq!(signed[0].entry.pkAtt.as_ref(), chain[2].pk_att.as_slice());
        // Nothing past the head: an empty, valid chain.
        assert!(link(&head, &[]).expect("links").is_empty());
    }

    #[test]
    fn test_a_broken_link_is_refused_by_name() {
        let chain = chain_to(3);
        let head = head_at(&chain, 1);

        // An entry that does not link to the head's digest.
        let unlinked = chain[2].clone();
        let unlinked = EntryFields {
            prev_hash: [0xEE; 32],
            ..EntryFields::parse(&unlinked.canonical).expect("parses")
        }
        .delivered(unlinked.sig_prev)
        .expect("delivers");
        let err = refused(link(&head, &[unlinked]));
        assert!(err.contains("epoch 2: prev_hash"), "{err}");

        // A window that does not open after the head's.
        let stale = entry(2, head.start_wwd, *head.digest);
        let err = refused(link(&head, &[stale]));
        assert!(err.contains("does not open after"), "{err}");

        // A signature the service has not recovered.
        let unsigned = EpochEntry {
            sig_prev: Vec::new(),
            ..chain[2].clone()
        };
        let err = refused(link(&head, &[unsigned]));
        assert!(err.contains("not recovered"), "{err}");

        // The second entry must link to the first, not to the head.
        let err = refused(link(
            &head,
            &[chain[2].clone(), entry(3, 20_260_104, *head.digest)],
        ));
        assert!(err.contains("epoch 3: prev_hash"), "{err}");
    }

    /// A fingerprint service that serves a directory and nothing else.
    #[derive(Clone)]
    struct Directory(HashMap<u32, EpochEntry>);

    impl FingerprintService for Directory {
        async fn compute_batch_fingerprint(
            &self,
            _: Request<ComputeBatchFingerprintRequest>,
        ) -> Result<Response<ComputeBatchFingerprintResponse>, Status> {
            Err(Status::new(Code::Unimplemented, "directory only"))
        }

        async fn claim_batch(
            &self,
            _: Request<ClaimBatchRequest>,
        ) -> Result<Response<ClaimBatchResponse>, Status> {
            Err(Status::new(Code::Unimplemented, "directory only"))
        }

        async fn seal_batch(
            &self,
            _: Request<SealBatchRequest>,
        ) -> Result<Response<SealBatchResponse>, Status> {
            Err(Status::new(Code::Unimplemented, "directory only"))
        }

        async fn get_sealed_batch(
            &self,
            _: Request<GetSealedBatchRequest>,
        ) -> Result<Response<GetSealedBatchResponse>, Status> {
            Err(Status::new(Code::Unimplemented, "directory only"))
        }

        async fn get_epoch(
            &self,
            req: Request<GetEpochRequest>,
        ) -> Result<Response<GetEpochResponse>, Status> {
            let epoch = req.into_inner().epoch;
            let entry = self.0.get(&epoch).ok_or_else(|| {
                Status::new(
                    Code::NotFound,
                    format!("epoch {epoch} has no directory entry here"),
                )
            })?;
            Ok(Response::new(GetEpochResponse {
                entry: Some(wire_epoch_entry(entry)),
                _unknown_fields: Default::default(),
            }))
        }
    }

    async fn serve(directory: Directory) -> FingerprintClient {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("a free port");
        let port = listener.local_addr().expect("bound").port();
        tokio::spawn(async move {
            let _ = volo_grpc::server::Server::new()
                .add_service(
                    volo_grpc::server::ServiceBuilder::new(FingerprintServiceServer::new(
                        directory,
                    ))
                    .build(),
                )
                .run(volo::net::incoming::DefaultIncoming::from(listener))
                .await;
        });
        FingerprintClient::new(
            &FingerprintConfig::new(format!("127.0.0.1:{port}")).expect("valid endpoint"),
        )
        .expect("plaintext needs no TLS setup")
    }

    async fn node_with_head(head: &FsEpochHead) -> MockServer {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(body_partial_json(json!({ "method": "fsEpoch_head" })))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "jsonrpc": "2.0", "id": 1,
                "result": {
                    "anchored": head.anchored,
                    "head": head.head,
                    "startWwd": head.start_wwd,
                    "digest": format!("0x{}", hex::encode(head.digest)),
                }
            })))
            .mount(&server)
            .await;
        server
    }

    fn client(node: &MockServer) -> Client {
        Client::new(&node.uri(), dev_key()).expect("a client")
    }

    /// The whole path against a stub node and a stub directory: the head
    /// is read, the epochs after it fetched, linked and encoded.
    #[tokio::test]
    async fn test_assemble_reads_the_head_and_fetches_the_rest() {
        let chain = chain_to(3);
        let head = head_at(&chain, 1);
        let node = node_with_head(&head).await;
        let fs = serve(Directory(
            chain.iter().map(|e| (e.epoch, e.clone())).collect(),
        ))
        .await;

        let assembled = assemble(&client(&node), &fs, 3).await.expect("assembles");
        assert_eq!(assembled.head, head);
        assert_eq!(assembled.to, 3);
        assert_eq!(assembled.entries, chain[2..].to_vec());
        assert_eq!(
            assembled.calldata,
            IFsEpochRegistry::advanceCall {
                chain: link(&head, &chain[2..]).expect("links")
            }
            .abi_encode()
        );
        let doc = assembled.to_json();
        assert_eq!(doc["registry_head"]["head"], 1);
        assert_eq!(doc["chain"].as_array().expect("array").len(), 2);
        assert_eq!(doc["chain"][0]["epoch"], 2);
        assert_eq!(
            doc["calldata"],
            format!("0x{}", hex::encode(&assembled.calldata))
        );

        // Up to date: nothing fetched, nothing to send.
        let done = assemble(&client(&node), &fs, 1).await.expect("assembles");
        assert!(done.entries.is_empty() && done.calldata.is_empty());
    }

    #[tokio::test]
    async fn test_assemble_refuses_what_it_cannot_link_or_fetch() {
        let chain = chain_to(3);
        let head = head_at(&chain, 1);
        let node = node_with_head(&head).await;

        // The directory stops at epoch 2.
        let fs = serve(Directory(
            chain[..3].iter().map(|e| (e.epoch, e.clone())).collect(),
        ))
        .await;
        let err = assemble(&client(&node), &fs, 3)
            .await
            .expect_err("epoch 3 is missing");
        assert!(err.contains("no directory entry for epoch 3"), "{err}");

        // More epochs than one transaction's gas pays for.
        let err = assemble(&client(&node), &fs, 1 + MAX_EPOCHS_PER_ADVANCE + 1)
            .await
            .expect_err("too many epochs");
        assert!(
            err.contains("Advance in steps, starting with --to 9"),
            "{err}"
        );

        // A registry nobody anchored.
        let unanchored = node_with_head(&FsEpochHead {
            anchored: false,
            head: 0,
            start_wwd: 0,
            digest: FixedBytes::ZERO,
        })
        .await;
        let err = assemble(&client(&unanchored), &fs, 2)
            .await
            .expect_err("not anchored");
        assert!(err.contains("not anchored"), "{err}");
    }

    /// A node that answers the head read with an error does not put its
    /// endpoint in the message: the URL is a credential when the node
    /// authenticates through it.
    #[tokio::test]
    async fn test_a_refused_head_read_does_not_name_the_endpoint() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "jsonrpc": "2.0", "id": 1,
                "error": { "code": -32601, "message": "method not found" }
            })))
            .mount(&server)
            .await;
        let endpoint = format!("{}/v2/s3cr3t-path-key", server.uri());
        let err = read_head(&Client::new(&endpoint, dev_key()).expect("a client"))
            .await
            .expect_err("refused");
        assert!(err.contains("reading the epoch registry's head"), "{err}");
        assert!(err.contains("method not found"), "{err}");
        assert!(!err.contains("s3cr3t-path-key"), "{err}");
        assert!(!err.contains(&server.uri()), "{err}");
    }
}
