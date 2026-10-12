//! A one-process stand-in for the fingerprint service, for BDP/TEE end-to-end
//! runs where the real four-node committee is not the thing under test.
//!
//! What it does, the way the real service does it: answers every claim
//! `FIRST` with a fingerprint derived from the item id, keeps the won
//! fingerprints per cursor, and on `SealBatch` recovers the attester from
//! `attester_sig` over the canonical request bytes, requires it to be one of
//! the configured addresses, checks the declared `count` and `f_fold` against
//! its own pool, and certifies the batch with a stand-in BLS committee (one
//! key, its own tag). A seal request proposes an attempt: the identical
//! request gets the same certificate back, a new `seal_id` over the pool as
//! it stands is a sibling attempt (a sync re-run from the same cursor), and
//! the same `seal_id` with other contents is refused. `GetSealedBatch`
//! returns an attempt's certificate, by `seal_id` or the latest.
//!
//! What it is not: a committee. One key signs, nothing is replicated, nothing
//! survives a restart. A verifier accepts its certificates because the CLI
//! checks `settle_sig` under the key the seal discloses; the key's legitimacy
//! is L2's check, which this run does not make.
//!
//! ```text
//! FS_STANDIN_LISTEN=0.0.0.0:9443 FS_STANDIN_ATTESTERS=0xabc…,0xdef… \
//!   cargo run -p bdp-sync-fingerprint --example fs_standin
//! ```
//!
//! `FS_STANDIN_AUTHENTICATE=false` is the service's `attesters {
//! authenticate = false }`: `attester_sig` is ignored and the declared
//! attester recorded as is, so a provider without an attester key seals.
use std::collections::{BTreeSet, HashMap, HashSet};
use std::sync::{Arc, Mutex};

use bdp_fingerprint::net::pso::transaction_fingerprinting::common::v1::{
    AttesterRejectedError, DedupRejectedError,
};
use bdp_fingerprint::net::pso::transaction_fingerprinting::fingerprint::v2::{
    compute_batch_fingerprint_response::ItemFingerprint, ComputeBatchFingerprintRequest,
    ComputeBatchFingerprintResponse, DedupStatus, EpochEntry as WireEpochEntry, Fingerprint,
    FingerprintService, FingerprintServiceServer, GetEpochRequest, GetEpochResponse,
    GetSealedBatchRequest, GetSealedBatchResponse, SealBatchRequest, SealBatchResponse, SealState,
};
use bdp_sync_fingerprint::seal_request_message;
use bdp_sync_prover::fold::FoldAccumulator;
use bdp_sync_prover::seal::handle_message;
use bdp_sync_prover::seal::stand_in::StandInCommittee;
use pilota::pb::well_known_types::any::Any;
use pilota::pb::{Message, PbMessage};
use pilota::{Bytes, FastStr};
use sha3::{Digest, Keccak256};
use tracing::{info, warn};
use volo_grpc::{Code, Request, Response, Status};

/// A proposed seal attempt: the answer, and the attester, seal id, count and
/// fold it was made for.
type Sealed = (SealBatchResponse, [u8; 20], [u8; 32], u64, [u8; 32]);

#[derive(Clone)]
struct StandIn {
    committee: Arc<StandInCommittee>,
    attesters: Arc<HashSet<[u8; 20]>>,
    /// `false`: seals are accepted without authenticating the attester.
    authenticate: bool,
    /// The distinct fingerprints each cursor won.
    pool: Arc<Mutex<HashMap<[u8; 32], BTreeSet<[u8; 32]>>>>,
    /// The attempts proposed per cursor, in order.
    sealed: Arc<Mutex<HashMap<[u8; 32], Vec<Sealed>>>>,
}

impl StandIn {
    fn certificate(
        &self,
        ctx: &[u8; 32],
        attester: &[u8; 20],
        id: &[u8; 32],
        count: u64,
        f_fold: &[u8; 32],
    ) -> SealBatchResponse {
        let epoch = self.committee.epoch;
        let day = self.committee.worldwide_day;
        let handle_sig = self.committee.sign(&handle_message(
            attester, ctx, id, count, f_fold, epoch, day,
        ));
        SealBatchResponse {
            sealed: true,
            applied_height: 1,
            fs_epoch: epoch,
            worldwide_day: day,
            group_key: Bytes::from(self.committee.group_key()),
            dst: FastStr::from(
                String::from_utf8(self.committee.dst.clone()).expect("an ASCII tag"),
            ),
            handle_sig: Bytes::from(handle_sig),
            epoch_entry: Some(self.epoch_entry()),
            _unknown_fields: Default::default(),
        }
    }

    /// The stand-in's directory entry in its wire form: consistent and
    /// naming the stand-in key and tag, so the enclave accepts it; its
    /// `sig_prev` is not a previous committee's signature, so L2 would not.
    fn epoch_entry(&self) -> WireEpochEntry {
        (&self.committee.epoch_entry()).into()
    }

    fn fold_of(&self, ctx: &[u8; 32]) -> (u64, [u8; 32]) {
        let won = self
            .pool
            .lock()
            .expect("lock poisoned")
            .get(ctx)
            .cloned()
            .unwrap_or_default();
        let mut fold = FoldAccumulator::new();
        for f in &won {
            fold.add(f, ctx);
        }
        (won.len() as u64, fold.root_bytes())
    }
}

/// A typed detail in the trailer, the way the service packs one.
fn refusal(code: Code, name: &str, detail: &impl Message) -> Status {
    let any = Any {
        type_url: format!(
            "type.googleapis.com/net.pso.transaction_fingerprinting.common.v1.{name}"
        ),
        value: detail.encode_to_vec(&mut Default::default()),
        ..Default::default()
    };
    Status::with_details(
        code,
        "refused",
        Bytes::from(any.write_to_bytes().expect("Any serializes")),
    )
}

fn attester_rejected(reason: &str) -> Status {
    warn!(reason, "SealBatch refused");
    refusal(
        Code::PermissionDenied,
        "AttesterRejectedError",
        &AttesterRejectedError {
            reason: FastStr::from(reason.to_string()),
            ..Default::default()
        },
    )
}

fn dedup_rejected(message: &str) -> Status {
    warn!(message, "SealBatch refused");
    refusal(
        Code::Aborted,
        "DedupRejectedError",
        &DedupRejectedError {
            message: FastStr::from(message.to_string()),
            ..Default::default()
        },
    )
}

/// Recover the Ethereum address that signed `message`, as the service does:
/// keccak256 of the canonical bytes, no EIP-191 prefix, low-s only.
fn recover_attester(message: &[u8], sig: &[u8; 65]) -> Option<[u8; 20]> {
    use k256::ecdsa::{RecoveryId, Signature, VerifyingKey};

    let recovery = match sig[64] {
        v @ (27 | 28) => v - 27,
        v @ (0 | 1) => v,
        _ => return None,
    };
    let signature = Signature::from_slice(&sig[..64]).ok()?;
    if signature.normalize_s().is_some() {
        return None;
    }
    let key = VerifyingKey::recover_from_prehash(
        &Keccak256::digest(message),
        &signature,
        RecoveryId::try_from(recovery).ok()?,
    )
    .ok()?;
    let uncompressed = key.to_encoded_point(false);
    let digest = Keccak256::digest(&uncompressed.as_bytes()[1..]);
    Some(digest[12..32].try_into().expect("20 bytes"))
}

#[expect(
    clippy::result_large_err,
    reason = "the service trait's own error type; boxing it would not match the signature"
)]
fn fixed<const N: usize>(bytes: &[u8], field: &str) -> Result<[u8; N], Status> {
    bytes
        .try_into()
        .map_err(|_| Status::invalid_argument(format!("{field} is not {N} bytes")))
}

impl FingerprintService for StandIn {
    async fn compute_batch_fingerprint(
        &self,
        req: Request<ComputeBatchFingerprintRequest>,
    ) -> Result<Response<ComputeBatchFingerprintResponse>, Status> {
        let req = req.into_inner();
        let results: Vec<ItemFingerprint> = req
            .transaction_batch
            .iter()
            .map(|item| {
                // Distinct per item id, reproducible across restarts of this
                // process: a re-delivered record maps to the same fingerprint.
                let f: [u8; 32] = Keccak256::new()
                    .chain_update(b"fs-standin-v1")
                    .chain_update(item.item_id.as_bytes())
                    .finalize()
                    .into();
                ItemFingerprint {
                    item_id: item.item_id.clone(),
                    fingerprint: Some(Fingerprint {
                        fingerprint: f.to_vec().into(),
                        compact_fingerprint: Default::default(),
                        _unknown_fields: Default::default(),
                    }),
                    dedup_status: DedupStatus::DEDUP_STATUS_FIRST,
                    winning_context: Default::default(),
                    // One pool: the stand-in holds no calendar.
                    fs_epoch: self.committee.epoch,
                }
            })
            .collect();
        if let Ok(ctx) = <[u8; 32]>::try_from(req.loader_context.as_ref()) {
            let mut pool = self.pool.lock().expect("lock poisoned");
            let won = pool.entry(ctx).or_default();
            for result in &results {
                if let Some(f) = &result.fingerprint {
                    if let Ok(f) = <[u8; 32]>::try_from(f.fingerprint.as_ref()) {
                        won.insert(f);
                    }
                }
            }
            info!(
                ctx = hex::encode(ctx),
                items = results.len(),
                won = won.len(),
                "claim page"
            );
        }
        Ok(Response::new(ComputeBatchFingerprintResponse {
            results,
            _unknown_fields: Default::default(),
        }))
    }

    async fn seal_batch(
        &self,
        req: Request<SealBatchRequest>,
    ) -> Result<Response<SealBatchResponse>, Status> {
        let req = req.into_inner();
        let ctx = fixed::<32>(req.loader_context.as_ref(), "loader_context")?;
        let f_fold = fixed::<32>(req.f_fold.as_ref(), "f_fold")?;
        let attester = fixed::<20>(req.attester.as_ref(), "attester")?;
        let id = fixed::<32>(req.seal_id.as_ref(), "seal_id")?;
        if self.authenticate {
            let signature = fixed::<65>(req.attester_sig.as_ref(), "attester_sig")?;
            let message = seal_request_message(&ctx, &id, req.count, &f_fold, req.fs_epoch);
            let signer = recover_attester(&message, &signature)
                .ok_or_else(|| attester_rejected("attester_sig does not recover a signer"))?;
            if signer != attester {
                return Err(attester_rejected(
                    "attester_sig recovers a different address than the request's attester",
                ));
            }
            if !self.attesters.contains(&signer) {
                return Err(attester_rejected(
                    "the signing address is not an active attester of this network",
                ));
            }
        }

        // A known attempt: the identical tuple gets the same certificate, the
        // same id with other contents is a conflict.
        let attempts = self
            .sealed
            .lock()
            .expect("lock poisoned")
            .get(&ctx)
            .cloned()
            .unwrap_or_default();
        if let Some((response, by, _, count, fold)) = attempts
            .iter()
            .find(|(_, _, sealed_id, ..)| *sealed_id == id)
        {
            if *by == attester && *count == req.count && *fold == f_fold {
                info!(
                    ctx = hex::encode(ctx),
                    "SealBatch: a known attempt, same certificate"
                );
                return Ok(Response::new(response.clone()));
            }
            return Err(dedup_rejected(
                "this seal_id was proposed with other contents (seal conflict)",
            ));
        }
        if attempts.first().is_some_and(|(_, by, ..)| *by != attester) {
            return Err(dedup_rejected(
                "the cursor's first attempt named another attester (seal conflict)",
            ));
        }

        let (count, fold) = self.fold_of(&ctx);
        if req.count != count || f_fold != fold {
            return Err(dedup_rejected(
                "the declared count or fold is not this cursor's finalized claims",
            ));
        }

        let response = self.certificate(&ctx, &attester, &id, req.count, &f_fold);
        self.sealed
            .lock()
            .expect("lock poisoned")
            .entry(ctx)
            .or_default()
            .push((response.clone(), attester, id, req.count, f_fold));
        info!(
            ctx = hex::encode(ctx),
            attester = format!("0x{}", hex::encode(attester)),
            count,
            "SealBatch certified"
        );
        Ok(Response::new(response))
    }

    async fn get_sealed_batch(
        &self,
        req: Request<GetSealedBatchRequest>,
    ) -> Result<Response<GetSealedBatchResponse>, Status> {
        let req = req.into_inner();
        let ctx = fixed::<32>(req.loader_context.as_ref(), "loader_context")?;
        let attempts = self
            .sealed
            .lock()
            .expect("lock poisoned")
            .get(&ctx)
            .cloned()
            .unwrap_or_default();
        let record = if req.seal_id.is_empty() {
            attempts.last().cloned()
        } else {
            let wanted = fixed::<32>(req.seal_id.as_ref(), "seal_id")?;
            attempts.into_iter().find(|(_, _, id, ..)| *id == wanted)
        };
        let Some((record, attester, seal_id, count, fold)) = record else {
            return Ok(Response::new(GetSealedBatchResponse {
                sealed: false,
                ..Default::default()
            }));
        };
        Ok(Response::new(GetSealedBatchResponse {
            sealed: true,
            count,
            applied_height: record.applied_height,
            f_fold: Bytes::from(fold.to_vec()),
            fs_epoch: record.fs_epoch,
            worldwide_day: record.worldwide_day,
            group_key: record.group_key,
            dst: record.dst,
            handle_sig: record.handle_sig,
            attester: Bytes::copy_from_slice(&attester),
            seal_id: Bytes::copy_from_slice(&seal_id),
            epoch_entry: record.epoch_entry,
            // Nothing here settles, so no attempt is ever chosen.
            state: SealState::SEAL_STATE_PROPOSED,
            _unknown_fields: Default::default(),
        }))
    }

    async fn get_epoch(
        &self,
        req: Request<GetEpochRequest>,
    ) -> Result<Response<GetEpochResponse>, Status> {
        let epoch = req.into_inner().epoch;
        if epoch != self.committee.epoch {
            return Err(Status::new(
                Code::NotFound,
                format!("epoch {epoch} has no directory entry here"),
            ));
        }
        Ok(Response::new(GetEpochResponse {
            entry: Some(self.epoch_entry()),
            _unknown_fields: Default::default(),
        }))
    }
}

fn parse_attesters(list: &str) -> HashSet<[u8; 20]> {
    list.split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|s| {
            let bytes = bdp_misc::decode_hex0x(s)
                .expect("FS_STANDIN_ATTESTERS: comma-separated hex addresses");
            <[u8; 20]>::try_from(bytes.as_slice())
                .expect("FS_STANDIN_ATTESTERS: each address is 20 bytes")
        })
        .collect()
}

#[tokio::main]
async fn main() {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")),
        )
        .init();

    let listen = std::env::var("FS_STANDIN_LISTEN").unwrap_or_else(|_| "127.0.0.1:9443".into());
    let attesters = parse_attesters(&std::env::var("FS_STANDIN_ATTESTERS").unwrap_or_default());
    let authenticate = std::env::var("FS_STANDIN_AUTHENTICATE")
        .map(|v| {
            v.parse::<bool>()
                .expect("FS_STANDIN_AUTHENTICATE is true or false")
        })
        .unwrap_or(true);
    let epoch: u32 = std::env::var("FS_STANDIN_EPOCH")
        .ok()
        .map(|e| e.parse().expect("FS_STANDIN_EPOCH is a u32"))
        .unwrap_or(1);
    // The day is today's `YYYYMMDD` date (the stand-in's own default): the
    // enclave refuses a seal dated to a day that cannot belong to the batch,
    // and a genesis-relative index is not a date at all.
    let committee = StandInCommittee::random(epoch);
    if !authenticate {
        warn!("FS_STANDIN_AUTHENTICATE=false: every SealBatch is accepted unauthenticated");
    } else if attesters.is_empty() {
        warn!("FS_STANDIN_ATTESTERS is empty: every SealBatch will be refused");
    }
    info!(
        listen,
        authenticate,
        attesters = attesters.len(),
        fs_epoch = committee.epoch,
        worldwide_day = committee.worldwide_day,
        group_key = hex::encode(committee.group_key()),
        "fs-standin ready — serving FingerprintService v2 (claims FIRST, seals certified by one stand-in key)"
    );

    let service = StandIn {
        committee: Arc::new(committee),
        attesters: Arc::new(attesters),
        authenticate,
        pool: Arc::default(),
        sealed: Arc::default(),
    };
    let listener = tokio::net::TcpListener::bind(&listen)
        .await
        .expect("bind FS_STANDIN_LISTEN");
    volo_grpc::server::Server::new()
        .add_service(
            volo_grpc::server::ServiceBuilder::new(FingerprintServiceServer::new(service)).build(),
        )
        .run(volo::net::incoming::DefaultIncoming::from(listener))
        .await
        .expect("serve");
}
