//! Key distribution over RA-TLS (RFC-0009 Stage 3).
//!
//! A joining instance opens an RA-TLS session to a member and asks for the
//! deployment's enclave seed. Both certificates were verified in the
//! handshake under the [`PeerPolicy`] (roots, measurement allow-list,
//! same runtime manifest), so by the time bytes flow each side knows the
//! other runs approved code against the same configuration; the identity
//! logged afterwards is the handshake's own result, not a second
//! verification.
//!
//! ```text
//! client → server : "JOIN" ‖ 0x01
//! server → client : 0x00 ‖ seed(32)        accepted
//!                   0x01                     refused
//! ```
//!
//! The seed travels only inside the TLS session; the server never logs it.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio_rustls::{TlsAcceptor, TlsConnector};
use tracing::{info, warn};

use crate::cert::{TlsIdentity, ENCLAVE_SAN};
use crate::tls::{client_config_with_verifier, server_config_with_verifier, RaTlsVerifier};
use crate::verify::PeerPolicy;
use crate::RaTlsError;

/// Request magic.
const JOIN_MAGIC: &[u8; 4] = b"JOIN";
/// Protocol version.
const JOIN_VERSION: u8 = 1;
/// Status bytes.
const STATUS_OK: u8 = 0;
const STATUS_REFUSED: u8 = 1;

/// Source of the seed a member hands out.
pub trait SeedProvider: Send + Sync {
    /// The 32-byte enclave seed.
    fn seed(&self) -> [u8; 32];
}

/// Ask `peer` for the enclave seed.
///
/// The server's certificate must satisfy `policy`; the server, in turn,
/// verifies ours. Fails on connection errors, a rejected handshake, a
/// refusal, or `timeout` elapsing.
pub async fn fetch_seed(
    peer: &str,
    identity: &TlsIdentity,
    policy: &PeerPolicy,
    timeout: Duration,
) -> Result<[u8; 32], RaTlsError> {
    tokio::time::timeout(timeout, fetch_seed_inner(peer, identity, policy))
        .await
        .map_err(|_| RaTlsError::Peer(format!("{peer}: timed out after {timeout:?}")))?
}

async fn fetch_seed_inner(
    peer: &str,
    identity: &TlsIdentity,
    policy: &PeerPolicy,
) -> Result<[u8; 32], RaTlsError> {
    let (config, verifier) = client_config_with_verifier(identity, policy.clone())?;
    let connector = TlsConnector::from(Arc::new(config));
    let tcp = TcpStream::connect(peer)
        .await
        .map_err(|e| RaTlsError::Peer(format!("{peer}: connect: {e}")))?;
    let name = rustls_pki_types::ServerName::try_from(ENCLAVE_SAN)
        .map_err(|e| RaTlsError::Peer(e.to_string()))?;
    let mut tls = connector
        .connect(name, tcp)
        .await
        .map_err(|e| RaTlsError::Peer(format!("{peer}: handshake: {e}")))?;
    let server = verifier.verified_identity(tls.get_ref().1)?;

    let mut request = JOIN_MAGIC.to_vec();
    request.push(JOIN_VERSION);
    tls.write_all(&request)
        .await
        .map_err(|e| RaTlsError::Peer(format!("{peer}: write: {e}")))?;

    let mut status = [0u8; 1];
    tls.read_exact(&mut status)
        .await
        .map_err(|e| RaTlsError::Peer(format!("{peer}: read status: {e}")))?;
    if status[0] != STATUS_OK {
        return Err(RaTlsError::Peer(format!(
            "{peer}: refused to distribute the enclave key"
        )));
    }
    let mut seed = [0u8; 32];
    tls.read_exact(&mut seed)
        .await
        .map_err(|e| RaTlsError::Peer(format!("{peer}: read seed: {e}")))?;
    info!(
        peer,
        enclave_type = %server.enclave_type,
        measurement = %hex::encode(&server.measurement),
        "received the deployment enclave key from an attested peer"
    );
    Ok(seed)
}

/// A member's key-distribution listener.
pub struct KeyDistributionServer {
    listener: TcpListener,
    acceptor: TlsAcceptor,
    verifier: Arc<RaTlsVerifier>,
    seeds: Arc<dyn SeedProvider>,
}

impl std::fmt::Debug for KeyDistributionServer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("KeyDistributionServer")
            .field("local_addr", &self.listener.local_addr().ok())
            .finish_non_exhaustive()
    }
}

impl KeyDistributionServer {
    /// Bind `addr` and present `identity`; only clients satisfying `policy`
    /// complete the handshake and receive the seed.
    pub async fn bind(
        addr: &str,
        identity: &TlsIdentity,
        policy: PeerPolicy,
        seeds: Arc<dyn SeedProvider>,
    ) -> Result<Self, RaTlsError> {
        let listener = TcpListener::bind(addr)
            .await
            .map_err(|e| RaTlsError::Peer(format!("bind {addr}: {e}")))?;
        let (config, verifier) = server_config_with_verifier(identity, policy)?;
        let acceptor = TlsAcceptor::from(Arc::new(config));
        Ok(Self {
            listener,
            acceptor,
            verifier,
            seeds,
        })
    }

    /// The bound address (useful when binding port 0).
    pub fn local_addr(&self) -> Option<SocketAddr> {
        self.listener.local_addr().ok()
    }

    /// Serve joiners until the task is dropped.
    ///
    /// Each connection gets one bounded slot and a deadline covering the
    /// handshake and the exchange: an unauthenticated client cannot hold a
    /// task forever or flood the listener with handshakes (each of which
    /// costs a full chain verification).
    pub async fn run(self) {
        let slots = Arc::new(tokio::sync::Semaphore::new(MAX_CONCURRENT_JOINS));
        loop {
            let (tcp, from) = match self.listener.accept().await {
                Ok(c) => c,
                Err(e) => {
                    warn!(error = %e, "key distribution: accept failed");
                    // EMFILE and friends: do not spin.
                    tokio::time::sleep(std::time::Duration::from_millis(100)).await;
                    continue;
                }
            };
            let Ok(permit) = Arc::clone(&slots).try_acquire_owned() else {
                warn!(%from, "key distribution: too many concurrent joiners, dropping connection");
                drop(tcp);
                continue;
            };
            let acceptor = self.acceptor.clone();
            let verifier = Arc::clone(&self.verifier);
            let seeds = Arc::clone(&self.seeds);
            tokio::spawn(async move {
                let _permit = permit;
                match tokio::time::timeout(
                    JOIN_DEADLINE,
                    serve_one(tcp, acceptor, &verifier, seeds.as_ref()),
                )
                .await
                {
                    Ok(Ok(())) => {}
                    // A fatal alert from the client means the *joiner* did
                    // not accept this member's certificate (its own policy:
                    // measurement or manifest) and walked away; anything
                    // else is this member refusing the joiner.
                    Ok(Err(e)) if e.to_string().contains("received fatal alert") => info!(
                        %from,
                        error = %e,
                        "key distribution: a joiner aborted the handshake; it did not accept this member's attestation or manifest (see the joiner's log)"
                    ),
                    Ok(Err(e)) => warn!(%from, error = %e, "key distribution: joiner rejected"),
                    Err(_) => warn!(%from, "key distribution: joiner timed out"),
                }
            });
        }
    }
}

/// Concurrent joiner handshakes the listener will hold at once.
const MAX_CONCURRENT_JOINS: usize = 16;
/// Handshake plus exchange must finish within this.
const JOIN_DEADLINE: std::time::Duration = std::time::Duration::from_secs(15);

async fn serve_one(
    tcp: TcpStream,
    acceptor: TlsAcceptor,
    verifier: &RaTlsVerifier,
    seeds: &dyn SeedProvider,
) -> Result<(), RaTlsError> {
    // The handshake already enforced the policy on the client certificate;
    // read its result for the log line.
    let mut tls = acceptor
        .accept(tcp)
        .await
        .map_err(|e| RaTlsError::Peer(format!("handshake: {e}")))?;
    let joiner = verifier.verified_identity(tls.get_ref().1)?;

    let mut request = [0u8; 5];
    tls.read_exact(&mut request)
        .await
        .map_err(|e| RaTlsError::Peer(format!("read request: {e}")))?;
    if &request[..4] != JOIN_MAGIC || request[4] != JOIN_VERSION {
        tls.write_all(&[STATUS_REFUSED]).await.ok();
        return Err(RaTlsError::Peer("bad JOIN request".into()));
    }

    let mut response = vec![STATUS_OK];
    response.extend_from_slice(&seeds.seed());
    tls.write_all(&response)
        .await
        .map_err(|e| RaTlsError::Peer(format!("write seed: {e}")))?;
    tls.shutdown().await.ok();
    info!(
        enclave_type = %joiner.enclave_type,
        measurement = %hex::encode(&joiner.measurement),
        "distributed the deployment enclave key to an attested joiner"
    );
    Ok(())
}
