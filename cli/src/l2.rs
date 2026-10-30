//! The L2 transaction path: ABI calldata for the `EnclaveRegistry`, the
//! feeless transaction shape this chain accepts, and the alloy wallet
//! provider that signs it with the attester key, sends it and reads the
//! outcome back (RFC-0008, addendum of 2026-09-22).
//!
//! The calldata and the revert decoding come from the `sol!` bindings
//! `pso-chain-abi` generates from the compiled contract ABIs, so a
//! signature or a selector here cannot drift from the deployed contract.
//! That same dependency carries the alloy client stack: the envelope, the
//! signature, the nonce, the hash, the transport and the receipt poll are
//! alloy's, on the send path the chain's own CLI uses. What remains is what
//! this chain does not share with a public one — the transaction shape
//! ([`feeless`]), the guards that run before anything is signed
//! ([`Client::prepare`]), the bounded wait and the reading of a revert.

use std::time::Duration;

use alloy_network::{EthereumWallet, NetworkTransactionBuilder, TransactionBuilder};
use alloy_primitives::Bytes;
use alloy_provider::transport::TransportError;
use alloy_provider::{
    DynProvider, PendingTransactionError, Provider, ProviderBuilder, WatchTxError,
};
use alloy_rpc_types_eth::{BlockId, TransactionReceipt, TransactionRequest};
use bdp_sync_prover::AttesterSigner;

use crate::attester::TxAttester;

pub use alloy_primitives::Address;

/// Per-call bound on the JSON-RPC transport. A node that accepts the
/// connection and never answers would hang the command: `--tx-timeout`
/// bounds the receipt poll alone. Every read, the send and the revert
/// replay inherit this one bound from the HTTP client they share.
const RPC_TIMEOUT: Duration = Duration::from_secs(30);

/// Gas limit stamped on every registry transaction.
///
/// Pinned rather than estimated: `eth_estimateGas` is one more call a node
/// can refuse, and a fixed limit leaves the provider's gas filler nothing
/// to fetch, so `--dry-run` prints the transaction a real run signs. Unused
/// gas costs a feeless sender nothing; it only has to fit the 30,000,000
/// block limit. `register` is the widest verb — report, VCEK, registration
/// and manifest as calldata, then a report verification on chain — and
/// 8,000,000 covers it with room to spare.
const REGISTRY_GAS_LIMIT: u64 = 8_000_000;

/// The `IEnclaveRegistry` bindings an attester sends against, and the
/// contract's error catalogue for reading a revert — both from the `sol!`
/// bindings `pso-chain-abi` generates out of the compiled ABI. Callers
/// encode a verb by building its generated call struct, whose fields are
/// named: `register`, `reattest` and `addMeasurement` each take several
/// `bytes` arguments, and a wrapper taking them positionally is the one
/// place two of them could be swapped past the compiler.
pub mod registry {
    use alloy_sol_types::{Panic, Revert, SolError, SolInterface};
    pub use pso_chain_abi::interfaces::IEnclaveRegistry as Contract;
    /// The epoch registry `cli fs-epoch advance` sends to. Its errors
    /// decode here beside the enclave registry's, so one decoder serves
    /// every call this CLI makes; the two catalogues share no selector
    /// except the two errors they spell the same, which decode to the
    /// same text either way.
    pub use pso_chain_abi::interfaces::IFsEpochRegistry as FsEpoch;

    /// One decoded error as its signature followed by `name=value` per
    /// field: which enclave key, measurement or TCB the contract refused is
    /// what the operator needs. The generated types carry no `Debug`, so
    /// the names are spelt out; listing them keeps the match exhaustive, so
    /// an error the contract gains cannot fall silently into the hex tail.
    macro_rules! describe {
        ($contract:ident::$errors:ident, $error:expr, $($variant:ident $(($($field:ident),+))?),+ $(,)?) => {
            match $error {
                $($contract::$errors::$variant(_fields) => {
                    // An error without fields appends nothing.
                    #[allow(unused_mut)]
                    let mut text = <$contract::$variant as SolError>::SIGNATURE.to_string();
                    $($(
                        text.push_str(&format!(" {}={}", stringify!($field), _fields.$field));
                    )+)?
                    text
                })+
            }
        };
    }

    /// `text` escaped and then cut to `limit` characters. The node chooses
    /// its own message, the revert reason and the blob length, so none of
    /// them can flood the operator's screen or forge lines around itself.
    /// Escaping comes first because it expands — an ESC costs six
    /// characters — so cutting after it is what bounds the printed width.
    pub(super) fn clip(text: &str, limit: usize) -> String {
        let escaped: String = text.escape_debug().collect();
        let head: String = escaped.chars().take(limit).collect();
        let ellipsis = if head.len() < escaped.len() {
            "\u{2026}"
        } else {
            ""
        };
        format!("{head}{ellipsis}")
    }

    /// Name the error behind revert `data`: the contract's own error with
    /// its fields, Solidity's `Error(string)` or `Panic(uint256)`, or the
    /// leading bytes of the hex when nothing decodes it.
    pub(super) fn describe_revert(data: &[u8]) -> String {
        if data.is_empty() {
            return "no revert data".to_string();
        }
        if let Ok(error) = Contract::IEnclaveRegistryErrors::abi_decode(data) {
            return describe!(
                Contract::IEnclaveRegistryErrors,
                error,
                AlreadyInitialized,
                AlreadyKnownMeasurement(measurementHash),
                AlreadyRegistered(enclavePk),
                AttesterKeyMismatch,
                AttesterNotActive,
                AttesterNotPermitted,
                BaseUrlMismatch,
                ChipRevoked(chipIdHash),
                DebugPolicy,
                DeploymentNotLive(enclavePk),
                DevnetRegistrationDisabled,
                EnvironmentNotAllowed,
                IdentityBindingMismatch,
                InputTooLarge,
                InvalidRegistrationSignature,
                MalformedManifest,
                MalformedRegistration,
                ManifestMismatch,
                MeasurementNotAllowed(measurementHash),
                MeasurementNotCertified(measurementHash),
                MigrationPolicy,
                NotAdmin,
                NotRegistered(enclavePk),
                NotReleaseBuild,
                NotTheAttester,
                NotVmpl0,
                ProductMismatch(reported, recorded),
                ProviderNotAllowed(providerId),
                ReportRefused,
                TcbBelowFloor(reported, floor),
                TooManyEntries,
                UnknownMeasurement(measurementHash),
                UnsupportedManifestSchema(schema),
                UnsupportedRegistrationVersion(version),
                ZeroAddress,
            );
        }
        if let Ok(error) = FsEpoch::IFsEpochRegistryErrors::abi_decode(data) {
            return describe!(
                FsEpoch::IFsEpochRegistryErrors,
                error,
                AlreadyAnchored,
                BadEpochSignature(epoch),
                BadPrevHash(epoch),
                EpochGap(epoch, head),
                EpochMismatch(epoch),
                EpochUnknown(epoch),
                InvalidDst,
                InvalidKey,
                InvalidKeyLength,
                NotAdmin,
                NotAnchored,
                StartWwdNotIncreasing(epoch),
                ZeroAddress,
            );
        }
        if let Ok(revert) = Revert::abi_decode(data) {
            return format!("revert: {}", clip(&revert.reason, 64));
        }
        if let Ok(panic) = Panic::abi_decode(data) {
            return panic.to_string();
        }
        format!(
            "unknown error 0x{} ({} bytes)",
            clip(&hex::encode(data), 128),
            data.len()
        )
    }
}

/// Stamp the feeless shape onto `req`: EIP-1559 with BOTH fee fields zero
/// and the explicit [`REGISTRY_GAS_LIMIT`]. Every send passes through here.
///
/// The L2 is feeless and its senders hold no balance. The pool skips the
/// balance check; block execution does not. A transaction carrying any
/// non-zero fee is accepted by `eth_sendRawTransaction` — the CLI prints a
/// hash — and then never built, so the command waits on a receipt that
/// cannot arrive and the operator reads it as a wedged node. A stock client
/// produces exactly that: its estimator reads a chain of zero rewards and
/// falls back to a one-wei minimum. Both fields are set because the gas
/// filler only skips estimating when both are already `Some`.
fn feeless(req: TransactionRequest) -> TransactionRequest {
    req.with_max_fee_per_gas(0)
        .with_max_priority_fee_per_gas(0)
        .with_gas_limit(REGISTRY_GAS_LIMIT)
}

/// Why a transaction did not land. The split is the one a caller acts on:
/// a transaction the node may hold must not be sent again, everything else
/// touched no state at all.
///
/// No variant carries the endpoint. Alloy quotes the URL it failed on, and
/// that URL is a credential when the node authenticates through it — in its
/// userinfo or in a path segment a hosted RPC hands out — so a failure is
/// named by what it was, never by where it happened (DH-3, DH-6).
#[derive(Debug, thiserror::Error)]
pub enum L2Error {
    /// The node may hold the transaction: it answered with a hash and did
    /// not mine it within the wait, the wait itself failed, it gave no
    /// readable answer to the send at all, or it refused the send because
    /// it already holds these exact bytes. A resend under a fresh nonce
    /// would put the same call on the chain twice.
    #[error("{0}; check it before sending again")]
    Live(String),
    /// No state changed and a resend is safe: a send the node answered and
    /// refused, a mined revert, a node that refuses a read, the wrong
    /// chain, a registry address without code.
    #[error("{0}")]
    Failed(String),
}

/// One L2 node, signing with the attester key.
#[derive(Debug)]
pub struct Client {
    provider: DynProvider,
    /// Sender of every transaction built here, and the account the registry
    /// holds to be the attester.
    from: Address,
}

impl Client {
    /// Connect to `url`, signing through `signer`: the attester key in this
    /// process, or the remote signer that holds it. Either way no seed is
    /// handed to alloy. The error is an unparseable `--rpc`, which the
    /// caller reports as the argument error it is rather than as an outcome
    /// on the chain.
    pub fn new<S: AttesterSigner + 'static>(url: &str, signer: S) -> Result<Self, String> {
        let signer = TxAttester(signer);
        let from = signer.address();
        let url = url.trim().parse().map_err(|e| format!("{e}"))?;
        Ok(Self {
            provider: ProviderBuilder::new()
                .wallet(EthereumWallet::from(signer))
                .with_reqwest(url, |http| {
                    http.timeout(RPC_TIMEOUT)
                        .build()
                        .expect("a client carrying only a timeout is valid")
                })
                .erased(),
            from,
        })
    }

    /// The attester address these transactions are sent from.
    pub const fn address(&self) -> Address {
        self.from
    }

    /// The provider underneath, for a read this client has no verb of its
    /// own for. Every send still goes through [`Client::submit`].
    pub const fn provider(&self) -> &DynProvider {
        &self.provider
    }

    /// The transaction this attester sends to `to`, fully specified — chain
    /// id, nonce, gas and both fees — so `--dry-run` prints what a send
    /// puts on the wire.
    ///
    /// Two refusals come before anything is signed: the node is not on
    /// `expected_chain`, or `to` holds no code and the call would be mined
    /// as a no-op with status 1 and read as a success. The chain is not
    /// optional — the registry is a predeploy, so it holds code on every
    /// sibling chain and only the chain id tells them apart.
    pub async fn prepare(
        &self,
        to: Address,
        calldata: Vec<u8>,
        expected_chain: u64,
    ) -> Result<TransactionRequest, L2Error> {
        let chain_id = read(self.provider.get_chain_id().await, "the chain id")?;
        if chain_id != expected_chain {
            return Err(L2Error::Failed(format!(
                "expected chain id {expected_chain}, the node reports {chain_id}"
            )));
        }
        if read(self.provider.get_code_at(to).await, "the registry code")?.is_empty() {
            return Err(L2Error::Failed(format!(
                "registry {to}: no contract code at this address on chain {chain_id}"
            )));
        }
        let nonce = read(
            self.provider
                .get_transaction_count(self.from)
                .pending()
                .await,
            "the attester nonce",
        )?;
        Ok(feeless(
            TransactionRequest::default()
                .with_from(self.from)
                .with_to(to)
                .with_input(Bytes::from(calldata))
                .with_chain_id(chain_id)
                .with_nonce(nonce),
        ))
    }

    /// Sign `tx`, send it and wait a bounded time for its receipt; a mined
    /// revert is replayed for its reason. The shared tail of every command
    /// that sends to the registry.
    ///
    /// The wait is bounded because a transaction this chain accepts and
    /// never builds would otherwise be waited on forever. On expiry the
    /// hash is reported and nothing is resent: the transaction is still
    /// live in the pool, and a resend under a fresh nonce would put the
    /// same call on the chain twice.
    ///
    /// Only a send the node itself answered and refused is a refusal.
    /// Anything else that fails on the way out — a proxy error, a reset
    /// connection, the request bound — is reported as live, because the
    /// node may hold the transaction with no hash read back for it.
    pub async fn submit(
        &self,
        tx: TransactionRequest,
        timeout: Duration,
    ) -> Result<TransactionReceipt, L2Error> {
        // Re-stamped rather than assumed: the shape is what this chain
        // mines, so nothing signed here can lose it. `prepare` already
        // applies it, and applying it twice changes nothing.
        let tx = feeless(tx);
        let pending = self
            .provider
            .send_transaction(tx.clone())
            .await
            .map_err(|e| match e.as_error_resp() {
                // The node holds these exact bytes: the signature is
                // deterministic, so two runs at the same pending nonce
                // rebuild the same transaction. It is live, not refused.
                Some(payload) if payload.message.contains("already known") => L2Error::Live(
                    "the node already holds this transaction under this nonce".to_string(),
                ),
                // The node answered and refused it: nothing was admitted.
                Some(_) => L2Error::Failed(format!(
                    "the node rejected the transaction: {}",
                    node_says(&e)
                )),
                // A dropped connection, a proxy error, the request bound —
                // the node may have taken it before the answer was lost.
                None => L2Error::Live(
                    "the send got no readable answer and the node may hold the transaction"
                        .to_string(),
                ),
            })?;
        let hash = *pending.tx_hash();
        let receipt = pending
            .with_timeout(Some(timeout))
            .get_receipt()
            .await
            .map_err(|e| {
                L2Error::Live(format!(
                    "transaction {hash} is still live — {}",
                    match e {
                        PendingTransactionError::TxWatcher(WatchTxError::Timeout) => format!(
                            "the node accepted it and did not mine it within {}s",
                            timeout.as_secs()
                        ),
                        _ => "the wait for its receipt failed".to_string(),
                    }
                ))
            })?;
        if receipt.status() {
            return Ok(receipt);
        }
        Err(L2Error::Failed(format!(
            "transaction {hash} reverted; {}",
            match self.revert_data(&tx, receipt.block_number).await {
                Some(data) => format!(
                    "a replay at its block reports: {}",
                    registry::describe_revert(&data)
                ),
                None => "no reason could be read back".to_string(),
            }
        )))
    }

    /// Replay a mined call with `eth_call` at its block for the revert data
    /// the node reports; best effort, anything else yields `None`. The
    /// reason is the replay's and is reported as such: `eth_call` at block
    /// N runs against the state the whole of block N produced, so another
    /// transaction in that block can change what the replay answers.
    async fn revert_data(&self, tx: &TransactionRequest, block: Option<u64>) -> Option<Bytes> {
        let mut call = self.provider.call(tx.clone());
        if let Some(number) = block {
            call = call.block(BlockId::number(number));
        }
        call.await.err()?.as_error_resp()?.as_revert_data()
    }
}

/// A read that failed with nothing on the wire, named by what it was
/// reading rather than by where.
fn read<T>(result: Result<T, TransportError>, what: &str) -> Result<T, L2Error> {
    result.map_err(|e| L2Error::Failed(format!("reading {what}: {}", node_says(&e))))
}

/// What a failed call says, without saying where: the node's own words
/// escaped, plus the contract error its revert data decodes to. Anything
/// that is not an error response is reported by kind alone, because alloy
/// spells the endpoint into its transport errors.
pub(crate) fn node_says(e: &TransportError) -> String {
    let Some(payload) = e.as_error_resp() else {
        return "the node gave no readable answer".to_string();
    };
    let message = registry::clip(&payload.message, 256);
    match payload.as_revert_data() {
        Some(data) => format!("{message}: {}", registry::describe_revert(&data)),
        None => message,
    }
}

#[cfg(test)]
mod tests {
    use alloy_primitives::FixedBytes;
    use alloy_sol_types::{Panic, PanicKind, Revert, SolCall, SolError};
    use serde_json::{json, Value};
    use wiremock::matchers::{body_partial_json, method};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    use bdp_sync_prover::AttesterKey;

    use super::registry::Contract;
    use super::*;

    /// A well-known development key (the first account of every anvil /
    /// hardhat node); its address is `0xf39F…2266`.
    const DEV_KEY: &str = "ac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80";
    const DEV_ADDRESS: &str = "0xf39Fd6e51aad88F6F4ce6aB8827279cffFb92266";
    const REGISTRY: Address = Address::new([
        0x52, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x02,
    ]);

    fn dev_key() -> AttesterKey {
        let seed: [u8; 32] = hex::decode(DEV_KEY).expect("hex").try_into().expect("32");
        AttesterKey::from_seed(seed).expect("scalar")
    }

    /// `retire(enclavePk)` calldata, the one verb these tests send.
    fn retire(enclave_pk: [u8; 32]) -> Vec<u8> {
        Contract::retireCall {
            enclavePk: FixedBytes(enclave_pk),
        }
        .abi_encode()
    }

    /// A revert names the error and the fields it carries. Anything that
    /// does not decode falls back to hex rather than panicking.
    #[test]
    fn test_describe_revert_names_registry_errors() {
        let mut data = Contract::AlreadyRegistered::SELECTOR.to_vec();
        data.extend_from_slice(&[0x11; 32]);
        assert_eq!(
            registry::describe_revert(&data),
            format!("AlreadyRegistered(bytes32) enclavePk=0x{}", "11".repeat(32))
        );
        assert_eq!(
            registry::describe_revert(&Contract::NotTheAttester::SELECTOR),
            "NotTheAttester()"
        );
        let mut mismatch = Contract::ProductMismatch::SELECTOR.to_vec();
        mismatch.extend_from_slice(&[0; 31]);
        mismatch.push(2);
        mismatch.extend_from_slice(&[0; 31]);
        mismatch.push(3);
        assert_eq!(
            registry::describe_revert(&mismatch),
            "ProductMismatch(uint8,uint8) reported=2 recorded=3"
        );
        assert_eq!(
            registry::describe_revert(&Revert::from("nope").abi_encode()),
            "revert: nope"
        );
        assert_eq!(
            registry::describe_revert(&Panic::from(PanicKind::DivisionByZero).abi_encode()),
            "panic: division or modulo by zero (0x12)"
        );
        // An `Error(string)` whose offset points past the data, an unknown
        // selector, a blob of any size, nothing at all.
        let mut huge = Revert::SELECTOR.to_vec();
        huge.extend_from_slice(&[0xff; 32]);
        assert_eq!(
            registry::describe_revert(&huge),
            format!("unknown error 0x08c379a0{} (36 bytes)", "ff".repeat(32))
        );
        assert_eq!(registry::describe_revert(&[]), "no revert data");
    }

    /// The epoch registry's errors decode beside the enclave registry's,
    /// so a `cli fs-epoch advance` revert reaches the operator by name.
    /// The two errors the catalogues spell the same share one selector and
    /// decode to the same text whichever contract reverted.
    #[test]
    fn test_describe_revert_names_fs_epoch_registry_errors() {
        use super::registry::FsEpoch;

        assert_eq!(
            registry::describe_revert(&FsEpoch::EpochGap { epoch: 5, head: 3 }.abi_encode()),
            "EpochGap(uint32,uint32) epoch=5 head=3"
        );
        assert_eq!(
            registry::describe_revert(&FsEpoch::BadEpochSignature { epoch: 4 }.abi_encode()),
            "BadEpochSignature(uint32) epoch=4"
        );
        assert_eq!(
            registry::describe_revert(&FsEpoch::NotAnchored {}.abi_encode()),
            "NotAnchored()"
        );
        assert_eq!(
            registry::describe_revert(&FsEpoch::NotAdmin {}.abi_encode()),
            "NotAdmin()"
        );
    }

    /// The hash the stub node answers a send with.
    const RETIRE_HASH: &str = "0x380a92f9c2b62c30736dfa0e717f8bb935777d567a1a24cdcef89cdc070b0696";

    fn result(value: Value) -> ResponseTemplate {
        let mut body = json!({ "jsonrpc": "2.0", "id": 1 });
        body["result"] = value;
        ResponseTemplate::new(200).set_body_json(body)
    }

    fn error(message: &str, data: &str) -> ResponseTemplate {
        let err = json!({ "code": 3, "message": message, "data": data });
        ResponseTemplate::new(200).set_body_json(json!({ "jsonrpc": "2.0", "id": 1, "error": err }))
    }

    /// Mocks match on the JSON-RPC method alone, so a client may point at
    /// any path of the server, and the first mount to match wins.
    async fn mount(server: &MockServer, rpc_method: &str, response: ResponseTemplate) {
        Mock::given(method("POST"))
            .and(body_partial_json(json!({ "method": rpc_method })))
            .respond_with(response)
            .mount(server)
            .await;
    }

    /// A stub node answering the three reads `prepare` makes. Alloy talks to
    /// it exactly as it would to a real one.
    async fn ready_node() -> MockServer {
        let server = MockServer::start().await;
        mount(&server, "eth_chainId", result(json!("0x7a69"))).await;
        mount(&server, "eth_getCode", result(json!("0x6080"))).await;
        mount(&server, "eth_getTransactionCount", result(json!("0x0"))).await;
        server
    }

    /// The node accepts the send and answers with the reference hash.
    async fn accepts(server: &MockServer) {
        mount(server, "eth_sendRawTransaction", result(json!(RETIRE_HASH))).await;
    }

    /// The receipt poll answers with the reference transaction `status` in
    /// `block`, or with null for a transaction that is never mined.
    async fn mines(server: &MockServer, status: Option<(&str, &str)>) {
        let body = status.map_or(Value::Null, |(status, block)| {
            json!({
                "type": "0x2",
                "status": status,
                "cumulativeGasUsed": "0x5208",
                "logs": [],
                "logsBloom": format!("0x{}", "00".repeat(256)),
                "transactionHash": RETIRE_HASH,
                "transactionIndex": "0x0",
                "blockHash": format!("0x{}", "11".repeat(32)),
                "blockNumber": block,
                "gasUsed": "0x5208",
                "effectiveGasPrice": "0x0",
                "from": DEV_ADDRESS,
                "to": REGISTRY.to_checksum(None),
                "contractAddress": Value::Null,
            })
        });
        mount(server, "eth_getTransactionReceipt", result(body)).await;
    }

    async fn retire_tx(client: &Client) -> TransactionRequest {
        client
            .prepare(REGISTRY, retire([0x01; 32]), 31337)
            .await
            .expect("prepared")
    }

    /// The full path against a stub node: the reads, the feeless fields on
    /// the request that gets signed, then the receipt.
    #[tokio::test]
    async fn test_submit_sends_the_feeless_transaction_and_returns_the_receipt() {
        let server = ready_node().await;
        accepts(&server).await;
        mines(&server, Some(("0x1", "0x2a"))).await;

        let client = Client::new(&server.uri(), dev_key()).expect("client");
        assert_eq!(client.address().to_checksum(None), DEV_ADDRESS);
        let tx = retire_tx(&client).await;
        // Fully specified, so a dry run prints what the send puts on the
        // wire and no filler makes a round trip of its own.
        assert_eq!(tx.chain_id, Some(31337));
        assert_eq!(tx.nonce, Some(0));
        assert_eq!(tx.gas, Some(REGISTRY_GAS_LIMIT));
        assert_eq!(tx.max_fee_per_gas, Some(0));
        assert_eq!(tx.max_priority_fee_per_gas, Some(0));

        let receipt = client
            .submit(tx, Duration::from_secs(5))
            .await
            .expect("mined");
        assert_eq!(receipt.transaction_hash.to_string(), RETIRE_HASH);
        assert_eq!(receipt.block_number, Some(42));
    }

    /// The raw transaction the stub node was sent.
    async fn sent_raw(server: &MockServer) -> Vec<u8> {
        let requests = server.received_requests().await.expect("recording");
        let send = requests
            .iter()
            .map(|r| serde_json::from_slice::<Value>(&r.body).expect("JSON-RPC"))
            .find(|body| body["method"] == "eth_sendRawTransaction")
            .expect("a send");
        let raw = send["params"][0].as_str().expect("hex");
        hex::decode(raw.trim_start_matches("0x")).expect("hex")
    }

    /// The address that signed `raw`, recovered the way the node does.
    fn sender(raw: &[u8]) -> Address {
        use alloy_network::eip2718::Decodable2718;

        let envelope =
            alloy_consensus::TxEnvelope::decode_2718(&mut &raw[..]).expect("an envelope");
        let signed = envelope.as_eip1559().expect("an EIP-1559 transaction");
        signed
            .signature()
            .recover_address_from_prehash(&signed.signature_hash())
            .expect("recoverable")
    }

    const SIGNER_KEY_ID: &str = "6f1c2a51-3f0e-4d3c-9a0b-6a2f9e8d7c41";

    /// A stand-in Pop Signer holding the development key: the key read,
    /// and each posted prehash signed as `r || s` with no recovery id.
    async fn pop_signer() -> MockServer {
        use base64::Engine as _;

        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(wiremock::matchers::path(format!(
                "/v1/keys/{SIGNER_KEY_ID}"
            )))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({ "data": {
                "id": SIGNER_KEY_ID,
                "name": "sra-attester",
                "namespace_id": "0b8e6f0e-0000-4000-8000-000000000001",
                "public_key": hex::encode(dev_key().public_key()),
                "address": "unused",
                "algorithm": "secp256k1",
                "exportable": false,
                "created_at": "2026-10-17T00:00:00Z",
            }})))
            .mount(&server)
            .await;
        Mock::given(method("POST"))
            .and(wiremock::matchers::path(format!(
                "/v1/keys/{SIGNER_KEY_ID}/sign"
            )))
            .and(body_partial_json(json!({ "prehashed": true })))
            .respond_with(|request: &wiremock::Request| {
                let body: Value = serde_json::from_slice(&request.body).expect("JSON");
                let b64 = base64::engine::general_purpose::STANDARD;
                let prehash = b64
                    .decode(body["data"].as_str().expect("data"))
                    .expect("b64");
                let seed: [u8; 32] = hex::decode(DEV_KEY).expect("hex").try_into().expect("32");
                let key = k256::ecdsa::SigningKey::from_bytes(&seed.into()).expect("scalar");
                let (sig, _) = key.sign_prehash_recoverable(&prehash).expect("a prehash");
                ResponseTemplate::new(200).set_body_json(json!({ "data": {
                    "key_id": SIGNER_KEY_ID,
                    "signature": b64.encode(sig.to_bytes()),
                    "public_key": hex::encode(dev_key().public_key()),
                }}))
            })
            .mount(&server)
            .await;
        server
    }

    /// One `retire` sent through `client`'s attester; the raw bytes sent.
    async fn retire_sent_by(client: Client, node: &MockServer) -> Vec<u8> {
        let tx = retire_tx(&client).await;
        client
            .submit(tx, Duration::from_secs(5))
            .await
            .expect("mined");
        sent_raw(node).await
    }

    /// A key held by a Pop Signer signs the transaction the seed file
    /// signs, byte for byte, and the node recovers the attester from it.
    #[tokio::test]
    async fn test_a_pop_signer_sends_the_transaction_the_seed_file_sends() {
        let node = ready_node().await;
        accepts(&node).await;
        mines(&node, Some(("0x1", "0x2a"))).await;
        let by_key =
            retire_sent_by(Client::new(&node.uri(), dev_key()).expect("client"), &node).await;
        assert_eq!(sender(&by_key).to_checksum(None), DEV_ADDRESS);

        let signer_server = pop_signer().await;
        let config = bdp_attester_signer::SignerConfig::new(
            &signer_server.uri(),
            SIGNER_KEY_ID,
            "api-key",
            true,
            5,
        )
        .expect("config");
        let signer = bdp_attester_signer::PopSigner::connect(&config)
            .await
            .expect("the stand-in holds the key");
        let node = ready_node().await;
        accepts(&node).await;
        mines(&node, Some(("0x1", "0x2a"))).await;
        let client = Client::new(&node.uri(), signer).expect("client");
        assert_eq!(client.address().to_checksum(None), DEV_ADDRESS);
        let by_signer = retire_sent_by(client, &node).await;

        assert_eq!(by_signer, by_key, "the same signed transaction");
    }

    /// A transaction mined with status 0 is replayed with `eth_call` at its
    /// block and the revert data decoded to a named error, attributed to the
    /// replay: `eth_call` there sees the state the whole block produced.
    #[tokio::test]
    async fn test_submit_replays_a_mined_revert_for_its_reason() {
        let server = ready_node().await;
        accepts(&server).await;
        mines(&server, Some(("0x0", "0x10"))).await;
        Mock::given(method("POST"))
            .and(body_partial_json(json!({
                "method": "eth_call",
                "params": [{ "to": REGISTRY.to_checksum(None).to_lowercase() }, "0x10"]
            })))
            .respond_with(error(
                "execution reverted",
                &format!("0x{}", hex::encode(Contract::NotTheAttester::SELECTOR)),
            ))
            .expect(1)
            .mount(&server)
            .await;

        let client = Client::new(&server.uri(), dev_key()).expect("client");
        let tx = retire_tx(&client).await;
        let err = client
            .submit(tx, Duration::from_secs(5))
            .await
            .expect_err("reverted");
        assert!(
            err.to_string()
                .contains("reverted; a replay at its block reports: NotTheAttester()"),
            "{err}"
        );
    }

    /// `prepare` refuses a node on another chain than the pinned one, and a
    /// registry address without code — both before anything is signed.
    #[tokio::test]
    async fn test_prepare_refuses_a_foreign_chain_and_a_codeless_registry() {
        let server = ready_node().await;
        accepts(&server).await;
        let err = Client::new(&server.uri(), dev_key())
            .expect("client")
            .prepare(REGISTRY, retire([1; 32]), 1)
            .await
            .expect_err("wrong chain");
        assert_eq!(
            err.to_string(),
            "expected chain id 1, the node reports 31337"
        );

        // Mocks match in mount order, so the codeless node is a new one.
        let server = MockServer::start().await;
        mount(&server, "eth_chainId", result(json!("0x7a69"))).await;
        mount(&server, "eth_getCode", result(json!("0x"))).await;
        let err = Client::new(&server.uri(), dev_key())
            .expect("client")
            .prepare(REGISTRY, retire([1; 32]), 31337)
            .await
            .expect_err("no code");
        assert!(err.to_string().contains("no contract code"), "{err}");
        assert!(err.to_string().contains("0x5200"), "{err}");
    }

    /// A transaction the pool accepts and the chain never builds is what a
    /// non-zero fee produces here. The wait is bounded, so it ends by naming
    /// the live transaction rather than hanging, and nothing is resent.
    #[tokio::test]
    async fn test_submit_reports_a_transaction_that_is_never_mined() {
        let server = ready_node().await;
        accepts(&server).await;
        mines(&server, None).await;
        let client = Client::new(&server.uri(), dev_key()).expect("client");
        let tx = retire_tx(&client).await;
        let err = client
            .submit(tx, Duration::from_secs(1))
            .await
            .expect_err("never mined");
        let text = err.to_string();
        assert!(matches!(err, L2Error::Live(_)), "{text}");
        assert!(text.contains(RETIRE_HASH), "{text}");
        assert!(text.contains("still live"), "{text}");
    }

    /// A send that fails with no answer the node stands behind — a proxy
    /// error, a dropped connection, the request bound — leaves a
    /// transaction the node may hold, so it is reported as live rather than
    /// as a refusal a wrapper may safely send again.
    #[tokio::test]
    async fn test_a_send_with_no_readable_answer_is_reported_as_live() {
        let server = ready_node().await;
        mount(
            &server,
            "eth_sendRawTransaction",
            ResponseTemplate::new(502),
        )
        .await;
        let client = Client::new(&server.uri(), dev_key()).expect("client");
        let tx = retire_tx(&client).await;
        let err = client
            .submit(tx, Duration::from_secs(5))
            .await
            .expect_err("no answer");
        let text = err.to_string();
        assert!(matches!(err, L2Error::Live(_)), "{text}");
        assert!(text.contains("may hold the transaction"), "{text}");
    }

    /// `already known` is the node saying it holds this exact transaction:
    /// a refusal by status code, a live transaction in fact.
    #[tokio::test]
    async fn test_a_send_the_node_already_holds_is_reported_as_live() {
        let server = ready_node().await;
        mount(
            &server,
            "eth_sendRawTransaction",
            error("already known", "0x"),
        )
        .await;
        let client = Client::new(&server.uri(), dev_key()).expect("client");
        let tx = retire_tx(&client).await;
        let err = client
            .submit(tx, Duration::from_secs(5))
            .await
            .expect_err("already known");
        let text = err.to_string();
        assert!(matches!(err, L2Error::Live(_)), "{text}");
        assert!(text.contains("already holds this transaction"), "{text}");
    }

    /// A node that refuses the send with revert data has named a contract
    /// error; it reaches the operator decoded and escaped. What does not
    /// reach the operator is the endpoint, a credential when the node
    /// authenticates through it: no error names where it happened.
    #[tokio::test]
    async fn test_a_refused_send_names_the_contract_error_and_not_the_endpoint() {
        let server = ready_node().await;
        let mut data = Contract::AlreadyRegistered::SELECTOR.to_vec();
        data.extend_from_slice(&[0x01; 32]);
        mount(
            &server,
            "eth_sendRawTransaction",
            error(
                &format!("execution \u{1b}[2Jreverted{}", "x".repeat(100_000)),
                &format!("0x{}", hex::encode(&data)),
            ),
        )
        .await;
        let endpoint = format!("{}/v2/s3cr3t-path-key", server.uri());
        let client = Client::new(&endpoint, dev_key()).expect("client");
        let tx = retire_tx(&client).await;
        let err = client
            .submit(tx, Duration::from_secs(5))
            .await
            .expect_err("refused");
        let text = err.to_string();
        assert!(matches!(err, L2Error::Failed(_)), "{text}");
        assert!(
            text.contains("AlreadyRegistered(bytes32) enclavePk=0x0101"),
            "{text}"
        );
        assert!(text.contains("execution \\u{1b}[2Jreverted"), "{text}");
        // The node chooses its own message as freely as the revert reason,
        // so it is capped as well as escaped: 256 characters and an
        // ellipsis, no flood and no forged line.
        assert!(
            text.contains(&format!("{}\u{2026}", "x".repeat(229))),
            "{text}"
        );
        assert!(text.len() < 1000, "{}", text.len());
        assert!(!text.contains("s3cr3t-path-key"), "{text}");
        assert!(!text.contains(&server.uri()), "{text}");
    }
}
