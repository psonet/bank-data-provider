//! A one-process stand-in for the fingerprint service, for BDP/TEE end-to-end
//! runs where the real four-node committee is not the thing under test.
//!
//! What it does, the way the real service does it: authenticates every claim
//! page and every seal — the enclave's Ed25519 signature over the bytes it
//! rebuilds from the request, under `enclave_pk`, which must be one of the
//! configured deployments of the declared attester (its stand-in for L2's
//! `EnclaveRegistry`) — answers every claim `FIRST` with a fingerprint derived
//! from the item id, keeps the won fingerprints per cursor, and on `SealBatch`
//! checks the declared `count` and `f_fold` against its own pool and certifies
//! the batch with a stand-in BLS committee (one key, its own tag). A seal request proposes an attempt: the identical
//! request gets the same certificate back, a new `seal_id` over the pool as
//! it stands is a sibling attempt (a sync re-run from the same cursor), and
//! the same `seal_id` with other contents is refused. `GetSealedBatch`
//! returns an attempt's certificate, by `seal_id` or the latest.
//!
//! What it is not: a committee. One key signs, nothing is replicated, nothing
//! survives a restart. The enclave verifies its certificates under the key
//! each seal discloses and the CLI checks the sync's `settle_sig`; the key's
//! legitimacy is L2's check, which this run does not make.
//!
//! ```text
//! FS_STANDIN_LISTEN=0.0.0.0:9443 FS_STANDIN_ENCLAVES=<enclave_pk>=<attester>,… \
//!   cargo run -p bdp-sync-fingerprint --example fs_standin
//! ```
//!
//! `FS_STANDIN_ENCLAVES` lists the deployments it accepts, each as the
//! enclave public key (the `enclave_public_key` the provider logs at boot)
//! and the attester address it is registered under, both hex.
//! `FS_STANDIN_AUTHENTICATE=false` is the service's `authenticate = false`:
//! signatures are not checked and the declared attester is recorded as is.
//! The provider still sends nothing until its own registration is installed
//! (`tee.deployment_registration_file`).
use std::collections::{BTreeSet, HashMap};
use std::sync::{Arc, Mutex};

use bdp_fingerprint::net::pso::transaction_fingerprinting::common::v1::{
    DedupRejectedError, EnclaveRejectedError,
};
use bdp_fingerprint::net::pso::transaction_fingerprinting::fingerprint::v2::{
    compute_batch_fingerprint_response::ItemFingerprint, ComputeBatchFingerprintRequest,
    ComputeBatchFingerprintResponse, DedupStatus, EpochEntry as WireEpochEntry, Fingerprint,
    FingerprintService, FingerprintServiceServer, GetEpochRequest, GetEpochResponse,
    GetSealedBatchRequest, GetSealedBatchResponse, SealBatchRequest, SealBatchResponse, SealState,
};
use bdp_seal_codec::request::{ClaimPageFields, ClaimPageItem, SealRequestFields};
use bdp_sync_prover::fold::FoldAccumulator;
use bdp_sync_prover::seal::handle_message;
use bdp_sync_prover::seal::stand_in::StandInCommittee;
use pilota::pb::well_known_types::any::Any;
use pilota::pb::{Message, PbMessage};
use pilota::{Bytes, FastStr};
use sha2::{Digest, Sha256};
use tracing::{info, warn};
use volo_grpc::{Code, Request, Response, Status};

/// A proposed seal attempt: the answer, and the attester, seal id, count and
/// fold it was made for.
type Sealed = (SealBatchResponse, [u8; 20], [u8; 32], u64, [u8; 32]);

#[derive(Clone)]
struct StandIn {
    committee: Arc<StandInCommittee>,
    /// The deployments it accepts requests from: enclave key → attester.
    enclaves: Arc<HashMap<[u8; 32], [u8; 20]>>,
    /// `false`: requests are accepted without checking their signature.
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

fn enclave_rejected(reason: &str) -> Status {
    warn!(reason, "request refused");
    refusal(
        Code::PermissionDenied,
        "EnclaveRejectedError",
        &EnclaveRejectedError {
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

impl StandIn {
    /// The service's check of a request: the enclave signature over
    /// `message` verifies under `enclave_pk`, a configured deployment of
    /// `attester`.
    #[expect(
        clippy::result_large_err,
        reason = "the service trait's own error type; boxing it would not match the signature"
    )]
    fn authenticate(
        &self,
        message: &[u8],
        attester: &[u8; 20],
        enclave_pk: &[u8],
        signature: &[u8],
    ) -> Result<(), Status> {
        use ed25519_dalek::{Signature, VerifyingKey};

        if !self.authenticate {
            return Ok(());
        }
        let enclave_pk = fixed::<32>(enclave_pk, "enclave_pk")?;
        let signature = fixed::<64>(signature, "the enclave signature")?;
        VerifyingKey::from_bytes(&enclave_pk)
            .and_then(|key| key.verify_strict(message, &Signature::from_bytes(&signature)))
            .map_err(|_| enclave_rejected("the signature does not verify under enclave_pk"))?;
        match self.enclaves.get(&enclave_pk) {
            None => Err(enclave_rejected(&format!(
                "enclave_pk {} is not a configured deployment (FS_STANDIN_ENCLAVES)",
                hex::encode(enclave_pk)
            ))),
            Some(registered) if registered != attester => Err(enclave_rejected(
                "enclave_pk is configured under another attester",
            )),
            Some(_) => Ok(()),
        }
    }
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
        let attester = fixed::<20>(req.attester.as_ref(), "attester")?;
        let ctx = fixed::<32>(req.loader_context.as_ref(), "loader_context")?;
        let items: Vec<ClaimPageItem<'_>> = req
            .transaction_batch
            .iter()
            .map(|item| {
                let data = item.transaction_data.as_ref();
                let amount = data.and_then(|d| d.amount.as_ref());
                ClaimPageItem {
                    item_id: item.item_id.as_str(),
                    bank_identifier: data.map_or("", |d| d.bank_identifier.as_str()),
                    currency: amount.map_or(0, |a| u32::try_from(a.currency.inner()).unwrap_or(0)),
                    units: amount.map_or(0, |a| a.units),
                    atto: amount.map_or(0, |a| a.atto),
                    settlement_date: data.map_or(0, |d| d.settlement_date),
                    direction: data.map_or(0, |d| u8::try_from(d.direction.inner()).unwrap_or(0)),
                }
            })
            .collect();
        let message = ClaimPageFields {
            attester: &attester,
            loader_context: &ctx,
            items: &items,
        }
        .signing_message();
        self.authenticate(&message, &attester, &req.enclave_pk, &req.page_sig)?;

        let results: Vec<ItemFingerprint> = req
            .transaction_batch
            .iter()
            .map(|item| {
                // Distinct per item id, reproducible across restarts of this
                // process: a re-delivered record maps to the same fingerprint.
                let f: [u8; 32] = Sha256::new()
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
        {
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
        let message = SealRequestFields {
            attester: &attester,
            ctx: &ctx,
            seal_id: &id,
            count: req.count,
            f_fold: &f_fold,
            pool_epoch: req.fs_epoch,
        }
        .signing_message();
        self.authenticate(&message, &attester, &req.enclave_pk, &req.enclave_sig)?;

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

fn parse_enclaves(list: &str) -> HashMap<[u8; 32], [u8; 20]> {
    list.split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|entry| {
            let (pk, attester) = entry
                .split_once('=')
                .expect("FS_STANDIN_ENCLAVES: comma-separated <enclave_pk>=<attester> pairs");
            let pk = bdp_misc::decode_hex0x(pk.trim())
                .expect("FS_STANDIN_ENCLAVES: the enclave key is hex");
            let attester = bdp_misc::decode_hex0x(attester.trim())
                .expect("FS_STANDIN_ENCLAVES: the attester is a hex address");
            (
                <[u8; 32]>::try_from(pk.as_slice())
                    .expect("FS_STANDIN_ENCLAVES: each enclave key is 32 bytes"),
                <[u8; 20]>::try_from(attester.as_slice())
                    .expect("FS_STANDIN_ENCLAVES: each attester is 20 bytes"),
            )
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
    let enclaves = parse_enclaves(&std::env::var("FS_STANDIN_ENCLAVES").unwrap_or_default());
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
        warn!("FS_STANDIN_AUTHENTICATE=false: every request is accepted unauthenticated");
    } else if enclaves.is_empty() {
        warn!("FS_STANDIN_ENCLAVES is empty: every claim page and seal will be refused");
    }
    info!(
        listen,
        authenticate,
        enclaves = enclaves.len(),
        fs_epoch = committee.epoch,
        worldwide_day = committee.worldwide_day,
        group_key = hex::encode(committee.group_key()),
        "fs-standin ready — serving FingerprintService v2 (claims FIRST, seals certified by one stand-in key)"
    );

    let service = StandIn {
        committee: Arc::new(committee),
        enclaves: Arc::new(enclaves),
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
