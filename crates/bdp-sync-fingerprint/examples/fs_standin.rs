//! Scratch stand-in fingerprint service for local e2e runs (not committed).
use bdp_fingerprint::net::pso::transaction_fingerprinting::fingerprint::v2::{
    compute_batch_fingerprint_response::ItemFingerprint, ComputeBatchFingerprintRequest,
    ComputeBatchFingerprintResponse, DedupStatus, Fingerprint, FingerprintService,
    FingerprintServiceServer, GetSealedBatchRequest, GetSealedBatchResponse, SealBatchRequest,
    SealBatchResponse,
};
use volo_grpc::{Request, Response, Status};

#[derive(Clone, Default)]
struct FakeFs;

impl FingerprintService for FakeFs {
    async fn compute_batch_fingerprint(
        &self,
        req: Request<ComputeBatchFingerprintRequest>,
    ) -> Result<Response<ComputeBatchFingerprintResponse>, Status> {
        let req = req.into_inner();
        let results = req
            .transaction_batch
            .iter()
            .map(|item| {
                let mut f = [0u8; 32];
                f[0] = u8::try_from(item.item_id.len()).unwrap_or(u8::MAX);
                f[1] = item.item_id.as_bytes().last().copied().unwrap_or(0);
                ItemFingerprint {
                    item_id: item.item_id.clone(),
                    fingerprint: Some(Fingerprint {
                        fingerprint: f.to_vec().into(),
                        compact_fingerprint: Default::default(),
                        _unknown_fields: Default::default(),
                    }),
                    dedup_status: DedupStatus::DEDUP_STATUS_FIRST,
                    winning_context: Default::default(),
                }
            })
            .collect();
        Ok(Response::new(ComputeBatchFingerprintResponse {
            results,
            _unknown_fields: Default::default(),
        }))
    }
    async fn seal_batch(
        &self,
        _req: Request<SealBatchRequest>,
    ) -> Result<Response<SealBatchResponse>, Status> {
        Err(Status::unimplemented("stand-in"))
    }
    async fn get_sealed_batch(
        &self,
        _req: Request<GetSealedBatchRequest>,
    ) -> Result<Response<GetSealedBatchResponse>, Status> {
        Err(Status::unimplemented("stand-in"))
    }
}

#[tokio::main]
async fn main() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:9443")
        .await
        .unwrap();
    volo_grpc::server::Server::new()
        .add_service(
            volo_grpc::server::ServiceBuilder::new(FingerprintServiceServer::new(FakeFs)).build(),
        )
        .run(volo::net::incoming::DefaultIncoming::from(listener))
        .await
        .unwrap();
}
