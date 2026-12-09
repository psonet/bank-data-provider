#![allow(clippy::print_stdout, clippy::print_stderr, clippy::exit)]
// CLI binary — stdout/stderr output and process::exit are the intended interface

use std::net::SocketAddr;
use std::time::Instant;

use alloy_primitives::{Bytes, FixedBytes};
use alloy_sol_types::SolCall;
use clap::{Parser, Subcommand, ValueEnum};
use pilota::pb::Message as _;
use pilota::pb::PbMessage as _;
use tabular::{Row, Table};
use tokio_stream::StreamExt;

// Consent service types
use bdp_grpc::net::pso::sra::provider::consent::v1::{
    Consent, ConsentErrorCode, ConsentFeature as ProtoConsentFeature, ConsentIntegrationDetails,
    ConsentServiceClient, ConsentServiceClientBuilder, ConsentStatus, DeleteConsentRequest,
    ExtendConsentRequest, GetConsentRequest, InitializeConsentRequest, RecoverConsentRequest,
    RevokeConsentRequest,
};

// Account service types
use bdp_grpc::net::pso::sra::provider::account::v1::{
    AccountServiceClient, AccountServiceClientBuilder, ListAccountsRequest,
};

// Transaction service types
use bdp_grpc::net::pso::sra::provider::transaction::v1::{
    list_transactions_request::After, list_transactions_response_item, ChangeType,
    ListTransactionsRequest, ReferenceEvidence as ProtoReferenceEvidence, TransactionServiceClient,
    TransactionServiceClientBuilder, TransactionStatus,
};

// Attestation types
use bdp_grpc::net::pso::sra::provider::attestation::v1::TeePlatform as ProtoTeePlatform;

// Common types
use bdp_grpc::google::protobuf::Timestamp;
use bdp_grpc::net::pso::common::v1::Currency as ProtoCurrency;
use bdp_grpc::net::pso::sra::provider::common::v1::Locale;

// Error detail types
use bdp_grpc::error::{status_detail, ProtoTypeUrl};
use bdp_grpc::net::pso::sra::provider::common::v1::{
    ConsentFeatureNotSupportedError, ConsentNotFoundError, InvalidConsentStatus,
    InvalidRequestError, OperationNotSupportedError, PendingConsentExists, ReauthorizationRequired,
};
use pilota::pb::well_known_types::any::Any;

// Verification
use bdp_seal_codec::settlement::{seal_id, settlement_id};
use bdp_sync_prover::fold::sum_folds;
use bdp_sync_validator::{
    check_srs_digest, compute_content_hash, compute_id_hash, crl_ders, currency_code,
    currency_name, decode_committee_key, decode_seal_fold, evidence_digest, install_srs_from_spec,
    is_dev_srs, manifest_digest, money_to_decimal, pem_certificates, verify_change_proof,
    verify_change_signature, verify_commitment_signature, verify_local_attestation,
    verify_reference_evidence_digest, verify_reference_route, verify_reference_sources,
    verify_registration, verify_settlement_claim_signature, verify_settlement_signature,
    verify_snp_attestation_with_crls, AttestationPolicy, ChainError, ChangeFields,
    CommitmentFields, Deviation, ManifestFields, PreviousProof, ProofFields,
    ProofVerificationError, ReferenceEvidence, ReferenceRow, ReferenceSource, RegistrationFields,
    RevocationFacts, RouteFields, SettlementClaimFields, SettlementFields, SnpProduct, SnpRoots,
    SourcePolicy, SourceReport, SrsFormat, SrsSpec, VerifierRegistry, NO_REFERRER,
    REFERENCE_MODE_REFUSE, REFERENCE_MODE_WARN,
};
use sha2::{Digest, Sha256};

/// The attester credential: a seed file, or the key a Pop Signer holds.
mod attester;
/// `cli fs-epoch`: the fingerprint service's epoch chain for the L2
/// `FsEpochRegistry`.
mod fs_epoch;
/// The L2 transaction path shared by every command that sends to the
/// enclave registry.
mod l2;

// ── CLI argument definitions ────────────────────────────────────────────────

#[derive(Parser)]
#[command(about = "CLI client for the bank data provider gRPC service")]
struct Cli {
    /// Server address
    #[arg(long, default_value = "[::1]:8080", global = true)]
    addr: SocketAddr,

    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Consent management operations
    Consent {
        #[command(subcommand)]
        action: ConsentAction,
    },
    /// Account operations
    Account {
        #[command(subcommand)]
        action: AccountAction,
    },
    /// Transaction operations
    Transaction {
        #[command(subcommand)]
        action: TransactionAction,
    },
    /// Operator attester key: certify an enclave's identity (RFC-0008 §2.2)
    Attester {
        #[command(subcommand)]
        action: AttesterAction,
    },
    /// TEE image tooling
    Tee {
        #[command(subcommand)]
        action: TeeAction,
    },
    /// The fingerprint service's epoch chain on the L2 `FsEpochRegistry`
    FsEpoch {
        #[command(subcommand)]
        action: FsEpochAction,
    },
    /// Release signing of verifier-registry fragments (RFC-0016)
    Release {
        #[command(subcommand)]
        action: ReleaseAction,
    },
}

#[derive(Subcommand)]
enum ReleaseAction {
    /// Generate a release signing key. Writes the 32-byte Ed25519 seed as
    /// hex to `--out`; prints the public key verifiers list under
    /// `release_signers`.
    Keygen {
        #[arg(long)]
        out: String,
    },
    /// Sign a registry fragment's measurements and binaries. Appends to
    /// its `signatures`; other fields are left as they are.
    Sign {
        /// The fragment to sign (e.g. attestation-registry-<version>.json).
        #[arg(long, value_name = "FILE")]
        registry: String,
        /// Seed file written by `release keygen`.
        #[arg(long, value_name = "FILE", conflicts_with = "key_env")]
        key: Option<String>,
        /// Name of an environment variable holding the hex seed (for CI,
        /// where the secret should not touch the disk).
        #[arg(long = "key-env", value_name = "VAR")]
        key_env: Option<String>,
        /// Label recorded with the signature.
        #[arg(long, value_name = "TEXT", default_value = "")]
        label: String,
        /// Where to write the signed fragment. Default: in place.
        #[arg(long, value_name = "FILE")]
        out: Option<String>,
    },
    /// Check a fragment's signatures; with `--signer`, require one of them
    /// to be by that key. Exit 1 when a signature or field is missing or
    /// wrong; exit 2 when the file cannot be read as a registry of this
    /// schema; exit 3 when it is signed, but by none of the accepted keys.
    Verify {
        #[arg(long, value_name = "FILE")]
        registry: String,
        /// Accepted signer public key, hex (repeatable).
        #[arg(long, value_name = "HEX")]
        signer: Vec<String>,
    },
}

#[derive(Subcommand)]
enum TeeAction {
    /// Precompute the SEV-SNP launch measurement of a guest image, before it
    /// ever boots: the value for `tee.snp.peer_measurements`, for
    /// `attester sign --measurement`, and for `--accept-measurement`.
    ///
    /// The measurement covers the whole initial guest memory (OVMF, and with
    /// measured direct boot the kernel, initrd and command line) plus the
    /// vCPU count and model — not just the BDP binary. Use the exact files
    /// and settings the VMM will launch with.
    Measure {
        /// OVMF firmware image (the AmdSev/SEV-SNP build with metadata).
        #[arg(long, value_name = "PATH")]
        ovmf: String,
        /// Kernel image, for measured direct boot.
        #[arg(long, value_name = "PATH")]
        kernel: Option<String>,
        /// Initrd, for measured direct boot (requires --kernel).
        #[arg(long, value_name = "PATH", requires = "kernel")]
        initrd: Option<String>,
        /// Kernel command line, for measured direct boot (requires --kernel).
        #[arg(long, value_name = "STRING", requires = "kernel")]
        cmdline: Option<String>,
        /// Number of vCPUs the guest is launched with.
        #[arg(long, default_value_t = 1)]
        vcpus: u32,
        /// vCPU model as the `sev` crate names it, e.g. EPYC-Milan, EPYC-Genoa,
        /// EPYC-Turin, EPYC-v4.
        #[arg(long = "cpu-type", default_value = "EPYC-Milan")]
        cpu_type: String,
        /// Virtual machine monitor: qemu, ec2 or krun.
        #[arg(long, default_value = "qemu")]
        vmm: String,
        /// Emit a verifier-registry fragment (RFC-0013) with this one
        /// measurement on stdout instead of the bare hex.
        #[arg(long)]
        json: bool,
        /// Label for the registry entry (with --json). Default: the profile.
        #[arg(long, value_name = "TEXT")]
        label: Option<String>,
        /// Precomputed OVMF hash (hex) to use instead of hashing --ovmf's pages.
        #[arg(long = "ovmf-hash", value_name = "HEX")]
        ovmf_hash: Option<String>,
        /// The guest's SEV_FEATURES (VMSA guest features) as a hex value,
        /// e.g. 0x1 (SNPActive only, the default) or 0x21 (with debug-swap).
        /// They are part of the launch digest: a guest launched with other
        /// features never lands on a measurement computed without them.
        #[arg(long = "guest-features", value_name = "HEX", default_value = "0x1")]
        guest_features: String,
    },
}

#[derive(Subcommand)]
enum AttesterAction {
    /// Generate an attester key: the SRA's secp256k1 wallet key. Writes the
    /// 32-byte scalar as hex to `--out`; prints the compressed public key
    /// and the EIP-55 checksummed Ethereum address that is the SRA's L2
    /// identity.
    Keygen {
        /// Where to write the seed. The attester key is the SRA's secp256k1
        /// wallet key — the organisation's credential (RFC-0015): keep it in
        /// the secret store, from which the submitter and this CLI load it.
        /// The BDP does not hold it: its requests are signed by its enclave,
        /// which this key registers. A key generated inside a Pop Signer
        /// instead never leaves it: this CLI signs through the signer
        /// (`--signer-url`), and no seed exists to keep.
        #[arg(long)]
        out: String,
    },
    /// Sign a deployment registration from an enclave's identity request
    /// (`tee.identity_request_file`): the attestation document in it is
    /// verified first, and the enclave key, measurement, manifest digest and
    /// TCB are taken from the verified document, never from the command line.
    Sign {
        /// Who signs the registration.
        #[command(flatten)]
        attester: attester::AttesterArgs,
        /// The identity request the enclave wrote at boot (JSON).
        #[arg(long = "identity-request", value_name = "FILE")]
        identity_request: String,
        /// Additional accepted launch measurement, hex (repeatable): the
        /// next release during a rolling upgrade. The verified document's
        /// own measurement is always included.
        #[arg(long = "also-measurement", value_name = "HEX")]
        also_measurement: Vec<String>,
        /// AMD CRL(s), PEM or DER, consulted for the SEV-SNP chain (repeatable).
        #[arg(long = "amd-crl", value_name = "FILE")]
        amd_crl: Vec<String>,
        /// Sign for a local-profile (software) enclave. Development only: the
        /// document is self-signed, so this certifies configuration, not
        /// hardware.
        #[arg(long = "allow-local")]
        allow_local: bool,
        /// Sign a version-1 registration when the identity request carries no
        /// `attester_binding`. Only a registry whose `minRegistrationVersion`
        /// is still 1 accepts it; a chain minted with pso-chain 0.35 or later
        /// starts at 2 and refuses it.
        #[arg(long = "allow-unbound")]
        allow_unbound: bool,
        /// Where to write the hex registration (`tee.deployment_registration_file`).
        #[arg(long)]
        out: String,
    },
    /// Decode and check a registration file.
    Show {
        /// Registration hex file.
        #[arg(long)]
        registration: String,
    },
    /// Register a deployment on the L2 enclave registry: verifies the
    /// identity request exactly as `sign` does, checks the registration
    /// certifies it and was signed by `--key`, and sends
    /// `register(registration, report, vcek, product, manifest)` from the
    /// attester's address. SEV-SNP only: the contract verifies the report.
    Register {
        #[command(flatten)]
        l2: L2Args,
        /// The registration `sign` wrote (hex file).
        #[arg(long, value_name = "FILE")]
        registration: String,
        /// The identity request the enclave wrote at boot (JSON), with its
        /// runtime manifest bytes.
        #[arg(long = "identity-request", value_name = "FILE")]
        identity_request: String,
        /// The AMD product line the enclave attested on. Read from the
        /// VCEK's issuer; when given it must agree, and it stands in only
        /// for an issuer the CLI does not know.
        #[arg(long, value_name = "LINE", value_parser = parse_product)]
        product: Option<SnpProduct>,
        /// AMD CRL(s), PEM or DER, consulted for the SEV-SNP chain (repeatable).
        #[arg(long = "amd-crl", value_name = "FILE")]
        amd_crl: Vec<String>,
    },
    /// Re-attest a live deployment under a measurement its record already
    /// certifies: `reattest(enclavePk, report, vcek, product)` raises the
    /// recorded TCB and records the chip. Verifies the identity request first.
    Reattest(ReportArgs),
    /// Certify another launch measurement for a live deployment (a rolling
    /// upgrade): `addMeasurement(enclavePk, report, vcek, product)` with the
    /// report of an instance running the new measurement. Verifies the
    /// identity request first.
    AddMeasurement(ReportArgs),
    /// Start retiring a deployment: `retire(enclavePk)`. The record stays
    /// active for the registry's grace period so consumers can drain it.
    Retire {
        #[command(flatten)]
        l2: L2Args,
        /// The registered enclave key, hex.
        #[arg(
            long = "enclave-pk",
            value_name = "HEX",
            required_unless_present = "identity_request"
        )]
        enclave_pk: Option<String>,
        /// Or the identity request naming it (JSON): the key is read
        /// straight from its `enclave_public_key` field, with no
        /// attestation check, and echoed before the send.
        #[arg(
            long = "identity-request",
            value_name = "FILE",
            conflicts_with = "enclave_pk"
        )]
        identity_request: Option<String>,
    },
}

/// The evidence `reattest` and `add-measurement` prove a record with: an
/// instance's identity request, the record it belongs to, and the AMD
/// product line. The two verbs take the same four arguments because the
/// contract's two calls do.
#[derive(clap::Args)]
struct ReportArgs {
    #[command(flatten)]
    l2: L2Args,
    /// The identity request of the instance whose report is submitted (JSON).
    #[arg(long = "identity-request", value_name = "FILE")]
    identity_request: String,
    /// The registered enclave key, hex. Default: the identity request's;
    /// when given it must be the key the request's report binds.
    #[arg(long = "enclave-pk", value_name = "HEX")]
    enclave_pk: Option<String>,
    /// The AMD product line. Read from the VCEK's issuer; when given it
    /// must agree, and it stands in only for an unknown issuer.
    #[arg(long, value_name = "LINE", value_parser = parse_product)]
    product: Option<SnpProduct>,
    /// AMD CRL(s), PEM or DER (repeatable).
    #[arg(long = "amd-crl", value_name = "FILE")]
    amd_crl: Vec<String>,
}

#[derive(Subcommand)]
enum FsEpochAction {
    /// Read the registry's head, fetch the epochs after it from the
    /// fingerprint service (`GetEpoch`), check each one is consistent and
    /// links to the one before it, and send `advance(chain)`. The contract
    /// takes the call from any sender — every element certifies itself —
    /// except the first append after an admin `truncate`, which it reserves
    /// for its admin (`NotAdmin`); otherwise `--key` only has to be a key
    /// the chain lets send. The head is read from the node, so `--registry`
    /// is refused unless it is the address the chain publishes for this
    /// contract. `--dry-run` stops after printing the chain and its
    /// calldata.
    Advance(FsEpochArgs),
}

/// Where an epoch chain is read from, on top of where the transaction goes.
#[derive(clap::Args)]
struct FsEpochArgs {
    #[command(flatten)]
    l2: L2Args,
    /// The fingerprint service, `host:port`, plaintext unless `--fs-tls`.
    #[arg(long, value_name = "HOST:PORT")]
    fs: String,
    /// Dial the fingerprint service over TLS, verified against the
    /// platform's root certificates.
    #[arg(long = "fs-tls")]
    fs_tls: bool,
    /// The last epoch to include.
    #[arg(long, value_name = "EPOCH")]
    to: u32,
    /// Write the chain (head, every entry, calldata) as JSON here.
    #[arg(long, value_name = "FILE")]
    out: Option<String>,
}

impl FsEpochArgs {
    /// The fingerprint service client for `--fs`; a malformed endpoint
    /// exits before anything is read.
    fn fingerprint_client(&self) -> bdp_fingerprint::FingerprintClient {
        let config = bdp_fingerprint::FingerprintConfig::new(&self.fs)
            .map(|config| bdp_fingerprint::FingerprintConfig {
                tls_enabled: self.fs_tls,
                ..config
            })
            .unwrap_or_else(|e| {
                eprintln!("--fs: {e}");
                std::process::exit(2);
            });
        bdp_fingerprint::FingerprintClient::new(&config).unwrap_or_else(|e| {
            eprintln!("--fs: {e}");
            std::process::exit(2);
        })
    }
}

/// Where an L2 transaction goes and who sends it.
#[derive(clap::Args)]
struct L2Args {
    /// L2 JSON-RPC endpoint (`http://` or `https://`).
    #[arg(long, value_name = "URL")]
    rpc: String,
    /// Who signs the transaction: its address is the sender the contract
    /// holds to be the attester.
    #[command(flatten)]
    attester: attester::AttesterArgs,
    /// The registry proxy address (`0x`-prefixed hex; mixed case is
    /// checked as an EIP-55 checksum). Defaults to the predeploy address
    /// the chain publishes for the registry the verb sends to — `0x52…02`
    /// for the enclave registry, `0x52…03` for the epoch registry; pass it
    /// for a chain that holds the contract somewhere else. The address must
    /// hold code on the node's chain.
    #[arg(long, value_name = "ADDRESS")]
    registry: Option<String>,
    /// The chain id the node must report; the transaction is not signed
    /// when it reports another. Required: the registry is a predeploy and
    /// holds code on every sibling chain, so nothing else distinguishes
    /// the chain an operator means from the one `--rpc` happens to reach.
    #[arg(long = "chain-id", value_name = "ID")]
    chain_id: u64,
    /// Print the calldata and the transaction fields; send nothing.
    #[arg(long = "dry-run")]
    dry_run: bool,
    /// How long to wait for a sent transaction to be MINED before failing
    /// loudly. Not a resend: on expiry the transaction may still land, so
    /// the command reports its hash and refuses to guess. It exits 3 for
    /// that outcome, and for any other that leaves the node possibly
    /// holding the transaction; 1 is a refusal that put nothing on chain.
    #[arg(long = "tx-timeout", value_name = "SECS", default_value_t = 120)]
    tx_timeout: u64,
}

impl L2Args {
    const fn tx_timeout(&self) -> std::time::Duration {
        std::time::Duration::from_secs(self.tx_timeout)
    }

    /// `--registry` as an address, or `predeploy` when it was not given.
    /// Read first in every command that sends, so a misspelt address exits
    /// before any evidence is verified (AR-2).
    fn registry_address(&self, predeploy: l2::Address) -> l2::Address {
        let Some(text) = &self.registry else {
            return predeploy;
        };
        parse_address(text).unwrap_or_else(|e| {
            eprintln!("--registry: {e}");
            std::process::exit(2);
        })
    }
}

/// `--product`, spelt as AMD names the line and matched without regard to
/// case. A parser rather than a `ValueEnum` because the type is the one
/// `SnpProduct::from_vek` reads out of the VCEK issuer, so the flag and
/// the certificate are compared without a conversion between them.
fn parse_product(line: &str) -> Result<SnpProduct, String> {
    match line.to_ascii_lowercase().as_str() {
        "milan" => Ok(SnpProduct::Milan),
        "genoa" => Ok(SnpProduct::Genoa),
        "turin" => Ok(SnpProduct::Turin),
        _ => Err("expected milan, genoa or turin".to_string()),
    }
}

/// The enclave registry's product code: 1 Milan, 2 Genoa, 3 Turin.
const fn product_code(line: SnpProduct) -> u8 {
    match line {
        SnpProduct::Milan => 1,
        SnpProduct::Genoa => 2,
        SnpProduct::Turin => 3,
    }
}

#[derive(Subcommand)]
enum ConsentAction {
    /// Initialize a new consent (returns authorization URL)
    Init {
        /// Provider-native institution identifier
        #[arg(long)]
        institution: String,
        /// ISO 3166-1 alpha-2 country code of the institution
        #[arg(long)]
        country_code: String,
        /// Installation identifier
        #[arg(long)]
        installation: String,
        /// Redirect URL for callback after user authorization
        #[arg(long)]
        redirect_url: String,
        /// Locale for the authorization flow
        #[arg(long, value_enum, default_value_t = CliLocale::En)]
        locale: CliLocale,
    },
    /// Get current consent status
    Get {
        /// Consent ID
        #[arg(long)]
        consent: String,
        /// Force refresh consent status from the downstream provider
        #[arg(long, default_value_t = false)]
        force_refresh: bool,
    },
    /// Revoke an active consent
    Revoke {
        /// Consent ID
        #[arg(long)]
        consent: String,
    },
    /// Delete a previously revoked/expired/errored consent and its data
    Delete {
        /// Consent ID
        #[arg(long)]
        consent: String,
    },
    /// Recover a consent that needs reauthorization
    Recover {
        /// Consent ID
        #[arg(long)]
        consent: String,
        /// Locale for the re-authorization flow
        #[arg(long, value_enum, default_value_t = CliLocale::En)]
        locale: CliLocale,
    },
    /// Extend an active consent (PSD2 90-day reconfirmation)
    Extend {
        /// Consent ID
        #[arg(long)]
        consent: String,
    },
}

#[derive(Subcommand)]
enum AccountAction {
    /// List bank accounts for a consent
    List {
        /// Consent ID
        #[arg(long)]
        consent: String,
    },
}

#[derive(Subcommand)]
enum TransactionAction {
    /// Initial load: fetches transactions from start to end
    Load {
        #[arg(long)]
        consent: String,
        #[arg(long)]
        account: String,
        /// Start date: "now", -Nd/-Nw/-Nh/-Nm, DD.MM.YYYY, YYYY-MM-DD, or epoch seconds
        #[arg(long, value_parser = parse_timestamp)]
        start: i64,
        /// End date: "now", -Nd/-Nw/-Nh/-Nm, DD.MM.YYYY, YYYY-MM-DD, or epoch seconds
        #[arg(long, value_parser = parse_timestamp)]
        end: i64,
        /// The worldwide day (YYYYMMDD) this sync settles under (RFC-0019).
        /// Required: `--end` must end local day D in some UTC offset, and a
        /// first sync's `--start` must be `--end` minus 24 hours. The
        /// settlement must carry this day.
        #[arg(long = "worldwide-day", value_name = "YYYYMMDD")]
        worldwide_day: u64,
        /// Reject the stream unless the disclosed runtime manifest passes the
        /// production source policy (RFC-0008 §4.5): real provider, release
        /// build, production host and environment, non-zero sealing key.
        #[arg(long)]
        require_production: bool,
        /// Accept only these launch measurements (hex; repeatable). With none
        /// given any measurement passes (development).
        #[arg(long = "accept-measurement", value_name = "HEX")]
        accept_measurement: Vec<String>,
        /// Minimum TCB component version, `name=version` (repeatable), e.g.
        /// `snp=21`, `microcode=209`. SEV-SNP only.
        #[arg(long = "tcb-floor", value_name = "NAME=VER")]
        tcb_floor: Vec<String>,
        /// KZG SRS to verify the RFC-0003 proofs under (RFC-0010): a file
        /// path, `file://` or `http(s)://` URL of the Ethereum KZG ceremony
        /// file. Without it the embedded development SRS is used, which a
        /// production prover does not run.
        #[arg(long = "srs", value_name = "PATH|URL")]
        srs: Option<String>,
        /// Layout of `--srs`: `ethereum-kzg-json` (default) or
        /// `bdp-srs-bin` — the canonical bytes of
        /// `bdp-sync-commitment-verkle` (`KzgSrs::canonical_bytes`, i.e.
        /// `parse_ethereum_kzg_json(..)?.canonical_bytes()`), which no
        /// shipped tool writes today; the validator's C ABI
        /// `bdp_install_srs` accepts only that format.
        #[arg(
            long = "srs-format",
            value_name = "FORMAT",
            default_value = "ethereum-kzg-json"
        )]
        srs_format: String,
        /// SHA-256 (hex) of the `--srs` bytes. Required with `--srs`.
        #[arg(long = "srs-sha256", value_name = "HEX")]
        srs_sha256: Option<String>,
        /// The last commitment accepted for this account, as
        /// `<sequence>:<commitment_root hex>` (RFC-0012): the stream must
        /// carry sequence + 1 with that root as its previous root.
        #[arg(long = "after", value_name = "SEQ:ROOT")]
        after: Option<String>,
        /// Verifier registry file (RFC-0013; repeatable, merged): YOUR
        /// policy — accepted measurements, TCB floors,
        /// accepted SRS digests, release signers, require_production. The
        /// flags above add to it.
        #[arg(long = "registry", value_name = "FILE")]
        registry: Vec<String>,
        /// A release's published registry fragment (RFC-0016; repeatable):
        /// contributes measurements and binaries only, and only when a key
        /// listed under your policy's `release_signers` signed it.
        #[arg(long = "release-fragment", value_name = "FILE")]
        release_fragment: Vec<String>,
        /// AMD certificate revocation list, PEM or DER (RFC-0016;
        /// repeatable; the registry's `amd_crls` add to it). The one issued
        /// by the chain's ARK is verified and consulted; the production
        /// policy rejects a chain it cannot check.
        #[arg(long = "amd-crl", value_name = "FILE")]
        amd_crl: Vec<String>,
        /// The currency to settle in (RFC-0017; ISO 4217 alpha-3 or
        /// numeric, e.g. `EUR`). Required: the provider rejects a request
        /// without one. Every converted change carries its rate and the
        /// reference route the enclave judged it by (RFC-0018), which this
        /// command recomputes.
        #[arg(long = "settlement-currency", value_name = "CODE")]
        settlement_currency: String,
        /// Base URL of the provider's management HTTP surface, e.g.
        /// `http://provider.example:9090`: the certificate chains the
        /// reference evidence names by leaf hash are fetched from
        /// `<BASE>/tee/reference-certs/{hex}` (RFC-0018). Without it, and
        /// without a `--reference-cert` for the leaf, a source's chain is
        /// unresolved, which `--require-production` rejects.
        #[arg(long = "reference-certs-url", value_name = "BASE")]
        reference_certs_url: Option<String>,
        /// A certificate chain a bank presented, PEM, leaf first
        /// (RFC-0018; repeatable): resolves the leaf hash it starts with
        /// without asking the provider, e.g. from a CT log.
        #[arg(long = "reference-cert", value_name = "FILE")]
        reference_cert: Vec<String>,
        /// Extra root certificates (PEM; repeatable) bank chains may
        /// validate against, on top of the bundled Mozilla roots and the
        /// registry's `reference_roots` (RFC-0018).
        #[arg(long = "reference-root", value_name = "FILE")]
        reference_root: Vec<String>,
    },
    /// Continue from a previous cursor
    Continue {
        #[arg(long)]
        consent: String,
        #[arg(long)]
        account: String,
        /// End date: "now", -Nd/-Nw/-Nh/-Nm, DD.MM.YYYY, YYYY-MM-DD, or epoch seconds
        #[arg(long, value_parser = parse_timestamp)]
        end: i64,
        /// The worldwide day (YYYYMMDD) this sync settles under (RFC-0019):
        /// later than the day `--cursor` carries.
        #[arg(long = "worldwide-day", value_name = "YYYYMMDD")]
        worldwide_day: u64,
        #[arg(long)]
        cursor: String,
        /// Reject the stream unless the disclosed runtime manifest passes the
        /// production source policy (RFC-0008 §4.5).
        #[arg(long)]
        require_production: bool,
        /// Accept only these launch measurements (hex; repeatable).
        #[arg(long = "accept-measurement", value_name = "HEX")]
        accept_measurement: Vec<String>,
        /// Minimum TCB component version, `name=version` (repeatable).
        #[arg(long = "tcb-floor", value_name = "NAME=VER")]
        tcb_floor: Vec<String>,
        /// KZG SRS to verify the RFC-0003 proofs under (RFC-0010).
        #[arg(long = "srs", value_name = "PATH|URL")]
        srs: Option<String>,
        /// Layout of `--srs`: `ethereum-kzg-json` (default) or
        /// `bdp-srs-bin` — the canonical bytes of
        /// `bdp-sync-commitment-verkle` (`KzgSrs::canonical_bytes`, i.e.
        /// `parse_ethereum_kzg_json(..)?.canonical_bytes()`), which no
        /// shipped tool writes today; the validator's C ABI
        /// `bdp_install_srs` accepts only that format.
        #[arg(
            long = "srs-format",
            value_name = "FORMAT",
            default_value = "ethereum-kzg-json"
        )]
        srs_format: String,
        /// SHA-256 (hex) of the `--srs` bytes. Required with `--srs`.
        #[arg(long = "srs-sha256", value_name = "HEX")]
        srs_sha256: Option<String>,
        /// The last commitment accepted, `<sequence>:<commitment_root hex>`
        /// (RFC-0012).
        #[arg(long = "after", value_name = "SEQ:ROOT")]
        after: Option<String>,
        /// Verifier registry file (RFC-0013; repeatable, merged).
        #[arg(long = "registry", value_name = "FILE")]
        registry: Vec<String>,
        /// A release's published registry fragment (RFC-0016; repeatable).
        #[arg(long = "release-fragment", value_name = "FILE")]
        release_fragment: Vec<String>,
        /// AMD certificate revocation list, PEM or DER (RFC-0016; repeatable).
        #[arg(long = "amd-crl", value_name = "FILE")]
        amd_crl: Vec<String>,
        /// The currency to settle in (RFC-0017). Required.
        #[arg(long = "settlement-currency", value_name = "CODE")]
        settlement_currency: String,
        /// Base URL of the provider's management HTTP surface (RFC-0018).
        #[arg(long = "reference-certs-url", value_name = "BASE")]
        reference_certs_url: Option<String>,
        /// A bank's certificate chain, PEM, leaf first (RFC-0018; repeatable).
        #[arg(long = "reference-cert", value_name = "FILE")]
        reference_cert: Vec<String>,
        /// Extra root certificates, PEM (RFC-0018; repeatable).
        #[arg(long = "reference-root", value_name = "FILE")]
        reference_root: Vec<String>,
    },
}

/// The RFC-0018 inputs of `transaction load` / `continue` that are not the
/// registry's: where chains come from and which roots they may chain to.
struct ReferenceInputs {
    settlement_currency: String,
    certs_url: Option<String>,
    cert_files: Vec<String>,
    root_files: Vec<String>,
}

/// Load and merge the verifier's `--registry` policy files and the
/// `--release-fragment` files it was handed (RFC-0016): fragments
/// contribute measurements and binaries only, and only when a listed
/// release signer signed them.
///
/// A `--registry` file carrying `signatures` is a release fragment and is
/// refused: as policy its trust-expanding fields would be taken at face
/// value. Under production — the `--require-production` flag or any
/// policy file's `require_production`, since the two are OR-ed — fragments
/// without a `release_signers` entry to check them against are refused
/// too. Both exit 2 (configuration).
fn load_registries(
    require_production: bool,
    policy_paths: &[String],
    fragment_paths: &[String],
) -> VerifierRegistry {
    let load = |flag: &str, path: &String| {
        VerifierRegistry::load(path).unwrap_or_else(|e| {
            eprintln!("{flag} {path}: {e}");
            std::process::exit(2);
        })
    };
    let mut policy: Vec<VerifierRegistry> = Vec::with_capacity(policy_paths.len() + 1);
    for (path, registry) in policy_paths
        .iter()
        .map(|p| (p, load("--registry", p)))
        .collect::<Vec<_>>()
    {
        if registry.is_fragment() {
            eprintln!(
                "--registry {path}: this file carries release signatures, so it is a release \
                 fragment, not a policy; pass it as --release-fragment"
            );
            std::process::exit(2);
        }
        policy.push(registry);
    }
    if require_production {
        // The flag is OR-ed into the registry below; the merge must see it
        // so an unsigned fragment is refused for a flag-only production run.
        policy.push(VerifierRegistry {
            require_production: true,
            ..VerifierRegistry::default()
        });
    }
    let fragments = fragment_paths
        .iter()
        .map(|p| load("--release-fragment", p))
        .collect();
    let merged = VerifierRegistry::merge_all(policy, fragments).unwrap_or_else(|e| {
        eprintln!("--registry: {e}");
        std::process::exit(2);
    });
    for ignored in &merged.ignored {
        eprintln!(
            "--release-fragment {}: {} measurement(s) and {} binar{} ignored: {}",
            fragment_paths[ignored.index],
            ignored.measurements,
            ignored.binaries,
            if ignored.binaries == 1 { "y" } else { "ies" },
            ignored.reason
        );
    }
    for index in &merged.stripped {
        eprintln!(
            "--release-fragment {}: carries policy fields (attesters, signers, pins, keys, \
             floors); a fragment has no say over them, dropped",
            fragment_paths[*index]
        );
    }
    if merged.unsigned_fragments_accepted && !fragment_paths.is_empty() {
        eprintln!(
            "warning: no release_signers listed in --registry; the release fragments' \
             measurements were accepted without a signature check"
        );
    }
    merged.registry
}

fn handle_release(action: ReleaseAction) {
    use ed25519_dalek::SigningKey;
    use zeroize::Zeroize as _;

    fn load_signing_key(key: Option<String>, key_env: Option<String>) -> SigningKey {
        let mut seed_hex = match (key, key_env) {
            (Some(path), _) => std::fs::read_to_string(&path).unwrap_or_else(|e| {
                eprintln!("cannot read {path}: {e}");
                std::process::exit(1);
            }),
            (None, Some(var)) => std::env::var(&var).unwrap_or_else(|_| {
                eprintln!("environment variable {var} is not set");
                std::process::exit(1);
            }),
            (None, None) => {
                eprintln!("pass --key <file> or --key-env <VAR>");
                std::process::exit(2);
            }
        };
        let mut seed = decode_hex32("release signing seed", &seed_hex);
        let signing_key = SigningKey::from_bytes(&seed);
        // The release identity lives no longer in this process than
        // building the key takes.
        seed.zeroize();
        seed_hex.zeroize();
        signing_key
    }

    match action {
        ReleaseAction::Keygen { out } => {
            let key = SigningKey::generate(&mut rand_core::OsRng);
            if let Err(e) = write_secret_file(&out, &hex::encode(key.to_bytes())) {
                eprintln!("cannot write {out}: {e}");
                std::process::exit(1);
            }
            eprintln!("Release signing seed written to {out} (secret)");
            eprintln!(
                "  Public key: {}  (verifiers list it under release_signers)",
                hex::encode(key.verifying_key().as_bytes())
            );
        }
        ReleaseAction::Sign {
            registry,
            key,
            key_env,
            label,
            out,
        } => {
            let signing_key = load_signing_key(key, key_env);
            let mut fragment = VerifierRegistry::load(&registry).unwrap_or_else(|e| {
                eprintln!("{registry}: {e}");
                std::process::exit(2);
            });
            if let Err(e) = fragment.sign_release(&signing_key, &label) {
                eprintln!("{registry}: {e}");
                std::process::exit(2);
            }
            let out = out.unwrap_or(registry);
            if let Err(e) = std::fs::write(&out, fragment.to_json()) {
                eprintln!("cannot write {out}: {e}");
                std::process::exit(1);
            }
            eprintln!(
                "Signed {} measurement(s) and {} binar{} in {out} as {}",
                fragment.measurements.len(),
                fragment.binaries.len(),
                if fragment.binaries.len() == 1 {
                    "y"
                } else {
                    "ies"
                },
                hex::encode(signing_key.verifying_key().as_bytes())
            );
        }
        ReleaseAction::Verify { registry, signer } => {
            let accepted: Vec<[u8; 32]> =
                signer.iter().map(|s| decode_hex32("--signer", s)).collect();
            // `load` already refuses a signature that does not verify.
            let fragment = VerifierRegistry::load(&registry).unwrap_or_else(|e| {
                eprintln!("{registry}: {e}");
                std::process::exit(if e.is_content_failure() { 1 } else { 2 });
            });
            let signers = fragment
                .verified_release_signers()
                .expect("validated on load");
            if signers.is_empty() {
                eprintln!("{registry}: unsigned");
                std::process::exit(1);
            }
            for s in &signers {
                eprintln!(
                    "{registry}: signature by {} verified \u{2713}",
                    hex::encode(s)
                );
            }
            if !accepted.is_empty() && !signers.iter().any(|s| accepted.contains(s)) {
                eprintln!("{registry}: signed, but by none of the --signer keys");
                std::process::exit(3);
            }
        }
    }
}

/// Parse `--after <sequence>:<root hex>` into the last accepted head.
///
/// The error is the message to print; the caller decides what to do with it
/// (the CLI prints it and exits 2).
fn parse_after(after: &str) -> Result<(u64, [u8; 48]), String> {
    let (seq, root) = after
        .split_once(':')
        .ok_or_else(|| "--after must be <sequence>:<commitment_root hex>".to_string())?;
    let seq: u64 = seq
        .parse()
        .map_err(|_| format!("--after: '{seq}' is not a sequence number"))?;
    let root =
        bdp_misc::decode_hex0x(root).map_err(|_| "--after: the root must be hex".to_string())?;
    let root: [u8; 48] = root.as_slice().try_into().map_err(|_| {
        format!(
            "--after: the root must be a 48-byte compressed commitment (got {} bytes)",
            root.len()
        )
    })?;
    Ok((seq, root))
}

/// [`parse_after`] on the optional flag; a malformed value exits 2.
fn parse_after_or_exit(after: Option<String>) -> Option<(u64, [u8; 48])> {
    after
        .map(|a| parse_after(&a))
        .transpose()
        .unwrap_or_else(|e| {
            eprintln!("{e}");
            std::process::exit(2);
        })
}

/// The RFC-0012 continuity verdict for a finished stream.
///
/// `commitment` is the `(sequence, prev_commitment_root)` of the stream's
/// last `SyncCommitment`, or `None` when the stream ended without one, in
/// which case there is nothing a consumer can check continuity or policy
/// against: under `--after` (the caller expects a successor) or
/// `--require-production` that is a refusal; with neither it passes, with
/// nothing verified. A commitment that arrives without a usable enclave key
/// or commitment signature fails the run whatever the flags. `after` is what
/// `--after` last accepted; the next commitment must be its successor.
fn continuity_verdict(
    after: Option<&(u64, [u8; 48])>,
    commitment: Option<(u64, &[u8])>,
    require_production: bool,
) -> Result<(), String> {
    let Some((sequence, prev_root)) = commitment else {
        return if after.is_some() || require_production {
            Err("the stream ended without a SyncCommitment".to_string())
        } else {
            Ok(())
        };
    };
    let Some((after_seq, after_root)) = after else {
        return Ok(());
    };
    if sequence == after_seq.saturating_add(1) && prev_root == after_root.as_slice() {
        Ok(())
    } else {
        Err(format!(
            "commitment #{sequence} does not follow #{after_seq} (prev root {})",
            hex::encode(prev_root)
        ))
    }
}

/// Build the SRS spec from the CLI flags.
fn srs_spec(srs: Option<String>, srs_format: &str, srs_sha256: Option<String>) -> SrsSpec {
    let Some(source) = srs else {
        if srs_sha256.is_some() {
            eprintln!("--srs-sha256 given without --srs: nothing to pin");
            std::process::exit(2);
        }
        if srs_format != "ethereum-kzg-json" {
            eprintln!("--srs-format given without --srs: nothing to parse");
            std::process::exit(2);
        }
        return SrsSpec::default();
    };
    let format = match srs_format {
        "ethereum-kzg-json" => SrsFormat::EthereumKzgJson,
        "bdp-srs-bin" => SrsFormat::BdpSrsBin,
        other => {
            eprintln!("Unknown --srs-format '{other}' (expected ethereum-kzg-json or bdp-srs-bin)");
            std::process::exit(2);
        }
    };
    if srs_sha256.is_none() {
        eprintln!("--srs requires --srs-sha256 <hex>: the SRS bytes must be pinned");
        std::process::exit(2);
    }
    SrsSpec {
        source,
        format,
        sha256: srs_sha256,
    }
}

/// Build the attestation policy from the CLI flags.
///
/// With `--require-production` debugging and migration must be disabled;
/// without it only the explicitly given measurements and floors apply.
///
/// A `--accept-measurement` naming a measurement the registry revokes is
/// refused: RFC-0016 says a revoked measurement is never accepted, and the
/// registry's own policy filters them, so a flag that re-admitted one
/// would be the single way around a withdrawal.
fn attestation_policy(
    require_production: bool,
    accept_measurement: &[String],
    tcb_floor: &[String],
    registry: &VerifierRegistry,
) -> Result<AttestationPolicy, String> {
    let revoked = registry
        .revoked_measurement_bytes()
        .map_err(|e| e.to_string())?;
    let mut measurements: Vec<Vec<u8>> = registry
        .measurement_bytes()
        .map_err(|e| e.to_string())?
        .into_iter()
        .filter(|m| !revoked.contains(m))
        .collect();
    for m in accept_measurement {
        let bytes =
            bdp_misc::decode_hex0x(m).map_err(|e| format!("--accept-measurement {m}: {e}"))?;
        if revoked.contains(&bytes) {
            return Err(format!(
                "--accept-measurement {m}: the registry revokes this measurement \
                 (revoked_measurements); a withdrawn release is never accepted"
            ));
        }
        measurements.push(bytes);
    }
    let mut floor = registry.tcb_floors.clone();
    for f in tcb_floor {
        let (name, ver) = f
            .split_once('=')
            .ok_or_else(|| format!("--tcb-floor {f}: expected name=version"))?;
        let ver: u32 = ver.parse().map_err(|e| format!("--tcb-floor {f}: {e}"))?;
        let entry = floor.entry(name.to_string()).or_insert(0);
        *entry = (*entry).max(ver);
    }
    let mut policy = if require_production {
        AttestationPolicy::production(measurements, floor)
    } else {
        AttestationPolicy {
            accepted_measurements: measurements,
            tcb_floor: floor,
            ..AttestationPolicy::permissive()
        }
    };
    // RFC-0016: the verifier's own revocations and trusted local keys.
    policy.revoked_chip_ids = registry
        .revoked_chip_id_bytes()
        .map_err(|e| e.to_string())?;
    policy.local_attestation_keys = registry
        .local_attestation_key_bytes()
        .map_err(|e| e.to_string())?;
    Ok(policy)
}

#[derive(Clone, ValueEnum)]
enum CliLocale {
    En,
    Fr,
    De,
    It,
    Es,
}

impl From<CliLocale> for Locale {
    fn from(l: CliLocale) -> Locale {
        match l {
            CliLocale::En => Locale::LOCALE_ENGLISH,
            CliLocale::Fr => Locale::LOCALE_FRENCH,
            CliLocale::De => Locale::LOCALE_GERMAN,
            CliLocale::It => Locale::LOCALE_ITALIAN,
            CliLocale::Es => Locale::LOCALE_SPANISH,
        }
    }
}

// ── Main ────────────────────────────────────────────────────────────────────

#[volo::main]
async fn main() {
    let cli = Cli::parse();

    match cli.command {
        Command::Consent { action } => handle_consent(cli.addr, action).await,
        Command::Account { action } => handle_account(cli.addr, action).await,
        Command::Transaction { action } => handle_transaction(cli.addr, action).await,
        Command::Attester { action } => handle_attester(action).await,
        Command::Tee { action } => handle_tee(action),
        Command::FsEpoch { action } => handle_fs_epoch(action).await,
        Command::Release { action } => handle_release(action),
    }
}

/// Assemble the chain `--to` names, report it, write `--out` and send it.
async fn handle_fs_epoch(action: FsEpochAction) {
    let FsEpochAction::Advance(args) = action;
    // Read first, so a misspelt address exits before anything is fetched.
    let registry = args
        .l2
        .registry_address(pso_chain_abi::addresses::FS_EPOCH_REGISTRY);
    // `fsEpoch_head` carries no address: the node answers for the registry
    // its own `[l2] fs_epoch_registry` names. A send pointed anywhere else
    // would chain onto a head read from a different contract, so the flag
    // that only the send can follow is refused rather than half-honoured.
    if registry != pso_chain_abi::addresses::FS_EPOCH_REGISTRY {
        eprintln!(
            "--registry {registry}: the head this chain links onto comes from the node's \
             `fsEpoch_head`, which answers for the registry the node is configured with rather \
             than for an address on the command line. Advancing {registry} means an --rpc node \
             configured for it and no --registry."
        );
        std::process::exit(2);
    }
    let attester = attester::Attester::load(&args.l2.attester).await;
    // One client: the head read and the send go to the same node over the
    // same connection, and an unparseable `--rpc` is caught before either.
    let client = l2_client(&args.l2.rpc, attester);
    let fs = args.fingerprint_client();
    let chain = match fs_epoch::assemble(&client, &fs, args.to).await {
        Ok(chain) => chain,
        Err(e) => {
            eprintln!("{e}");
            std::process::exit(1);
        }
    };
    eprintln!(
        "FsEpochRegistry head: epoch {} (opens {}, digest {})",
        chain.head.head,
        chain.head.start_wwd,
        hex::encode(&chain.head.digest[..8])
    );
    for entry in &chain.entries {
        eprintln!(
            "  Epoch {}:        opens {}, key {}…, digest {}…",
            entry.epoch,
            entry.start_wwd,
            hex::encode(&entry.pk_att[16..24]),
            hex::encode(&entry.digest[..8]),
        );
    }
    if let Some(path) = &args.out {
        let doc = serde_json::to_string_pretty(&chain.to_json()).expect("a JSON document");
        if let Err(e) = std::fs::write(path, doc) {
            eprintln!("cannot write {path}: {e}");
            std::process::exit(1);
        }
        eprintln!("Chain written to {path}");
    }
    if chain.entries.is_empty() {
        eprintln!(
            "Nothing to advance: the registry's head is epoch {}, --to is {}.",
            chain.head.head, chain.to
        );
        return;
    }
    let label = format!("advance (epochs {}..={})", chain.head.head + 1, chain.to);
    send_registry_call(&args.l2, &client, registry, None, chain.calldata, &label).await;
}

fn handle_tee(action: TeeAction) {
    use std::path::PathBuf;

    use sev::measurement::snp::{snp_calc_launch_digest, SnpMeasurementArgs};
    use sev::measurement::vcpu_types::CpuType;
    use sev::measurement::vmsa::{GuestFeatures, VMMType};

    match action {
        TeeAction::Measure {
            ovmf,
            kernel,
            initrd,
            cmdline,
            vcpus,
            cpu_type,
            vmm,
            json,
            label,
            ovmf_hash,
            guest_features,
        } => {
            let features = u64::from_str_radix(
                guest_features
                    .trim()
                    .trim_start_matches("0x")
                    .trim_start_matches("0X"),
                16,
            )
            .unwrap_or_else(|e| {
                eprintln!("--guest-features {guest_features}: not a hex value: {e}");
                std::process::exit(2);
            });
            if features & 1 == 0 {
                eprintln!(
                    "--guest-features {features:#x}: bit 0 (SNPActive) is clear; no SEV-SNP guest \
                     launches with these features, so the digest could never be reported"
                );
                std::process::exit(2);
            }
            let guest_features_value = {
                use sev::parser::Decoder;
                GuestFeatures::decode(&mut std::io::Cursor::new(features.to_le_bytes()), ())
                    .unwrap_or_else(|e| {
                        eprintln!("--guest-features: {e}");
                        std::process::exit(2);
                    })
            };
            let vcpu_type = CpuType::try_from(cpu_type.as_str()).unwrap_or_else(|e| {
                eprintln!("--cpu-type {cpu_type}: {e}");
                std::process::exit(2);
            });
            let vmm_type: VMMType = vmm.parse().unwrap_or_else(|e| {
                eprintln!("--vmm {vmm}: {e}");
                std::process::exit(2);
            });
            let args = SnpMeasurementArgs {
                vcpus,
                vcpu_type,
                ovmf_file: PathBuf::from(&ovmf),
                guest_features: guest_features_value,
                kernel_file: kernel.as_ref().map(PathBuf::from),
                initrd_file: initrd.as_ref().map(PathBuf::from),
                append: cmdline.as_deref(),
                ovmf_hash_str: ovmf_hash.as_deref(),
                vmm_type: Some(vmm_type),
            };
            let digest = snp_calc_launch_digest(args).unwrap_or_else(|e| {
                eprintln!("cannot compute the launch measurement: {e}");
                std::process::exit(1);
            });
            eprintln!("SEV-SNP launch measurement");
            eprintln!("  OVMF:       {ovmf}");
            if let Some(k) = &kernel {
                eprintln!("  Kernel:     {k}");
            }
            if let Some(i) = &initrd {
                eprintln!("  Initrd:     {i}");
            }
            if let Some(c) = &cmdline {
                eprintln!("  Cmdline:    {c}");
            }
            eprintln!("  vCPUs:      {vcpus} × {cpu_type} on {vmm}");
            eprintln!("  Features:   {features:#x} (SEV_FEATURES)");
            if json {
                // A registry fragment: what a release publishes and a
                // verifier passes to --registry (RFC-0013).
                let label = label.unwrap_or_else(|| {
                    let boot = if kernel.is_some() {
                        "direct boot"
                    } else {
                        "OVMF"
                    };
                    format!("{vcpus} vCPU · {cpu_type} · {vmm} · {boot} · features {features:#x}")
                });
                let fragment = VerifierRegistry {
                    measurements: vec![bdp_sync_validator::MeasurementEntry {
                        measurement: format!("{digest:x}"),
                        label,
                        platform: Some("snp".to_string()),
                    }],
                    ..VerifierRegistry::default()
                };
                eprintln!("  Registry fragment (JSON, stdout):");
                println!("{}", fragment.to_json());
            } else {
                eprintln!("  Measurement (hex, stdout):");
                println!("{digest:x}");
            }
        }
    }
}

/// Write a secret (a seed) readable by its owner only, refusing to overwrite.
fn write_secret_file(path: &str, contents: &str) -> std::io::Result<()> {
    use std::io::Write as _;
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        options.mode(0o600);
    }
    options.open(path)?.write_all(contents.as_bytes())
}

/// The disclosed manifest's `upstream_pins` as SHA-256 digests.
///
/// A pin of any other length is not a digest this verifier can compare,
/// and silently dropping it would surface later as an unexplained
/// manifest digest mismatch: name the entry and stop.
/// The disclosed reference evidence (RFC-0018), read back into the canonical
/// type — `from_parts` re-sorts, so a provider that shuffled the wire order
/// still yields the digest of the set, and a change's indices are checked
/// against the canonical order the enclave used.
fn decode_reference_evidence(
    evidence: &ProtoReferenceEvidence,
) -> Result<ReferenceEvidence, String> {
    let mut sources = Vec::with_capacity(evidence.sources.len());
    for (i, s) in evidence.sources.iter().enumerate() {
        let leaf: [u8; 32] = s.leaf_sha256.as_ref().try_into().map_err(|_| {
            format!(
                "reference_evidence.sources[{i}]: leaf_sha256 is {} bytes, expected 32",
                s.leaf_sha256.len()
            )
        })?;
        let observed_at = s
            .observed_at
            .as_ref()
            .ok_or_else(|| format!("reference_evidence.sources[{i}]: observed_at is missing"))?;
        sources.push(ReferenceSource {
            source_key: s.source_key.to_string(),
            host: s.host.to_string(),
            observed_at_secs: observed_at.seconds,
            leaf_sha256: leaf,
        });
    }
    let mut rows = Vec::with_capacity(evidence.rows.len());
    for (i, r) in evidence.rows.iter().enumerate() {
        let value_date = chrono::NaiveDate::parse_from_str(r.value_date.as_ref(), "%Y-%m-%d")
            .map_err(|e| {
                format!(
                    "reference_evidence.rows[{i}]: value_date {:?}: {e}",
                    r.value_date.as_ref() as &str
                )
            })?;
        let rate: rust_decimal::Decimal = r.rate.parse().map_err(|e| {
            format!(
                "reference_evidence.rows[{i}]: rate {:?}: {e}",
                r.rate.as_ref() as &str
            )
        })?;
        rows.push(ReferenceRow {
            source_key: r.source_key.to_string(),
            base: u16::try_from(r.base.inner())
                .map_err(|_| format!("reference_evidence.rows[{i}]: base {}", r.base.inner()))?,
            quote: u16::try_from(r.quote.inner())
                .map_err(|_| format!("reference_evidence.rows[{i}]: quote {}", r.quote.inner()))?,
            value_date,
            rate,
        });
    }
    let decoded = ReferenceEvidence::from_parts(sources.clone(), rows.clone());
    if decoded.sources().len() != sources.len() || decoded.rows().len() != rows.len() {
        return Err("reference_evidence carries duplicate sources or rows".to_string());
    }
    Ok(decoded)
}

/// `REFERENCE_SKIP_REASON_*` for the summary.
fn reference_skip_label(reason: i32) -> &'static str {
    match reason {
        0 => "checked",
        1 => "disabled",
        2 => "no route",
        3 => "unavailable",
        4 => "same currency",
        5 => "outside window",
        _ => "unknown",
    }
}

fn disclosed_upstream_pins<B: AsRef<[u8]>>(pins: &[B]) -> Vec<[u8; 32]> {
    pins.iter()
        .enumerate()
        .map(|(index, pin)| {
            let pin = pin.as_ref();
            pin.try_into().unwrap_or_else(|_| {
                eprintln!(
                    "runtime manifest: upstream_pins[{index}] is {} bytes, expected a 32-byte SHA-256 digest",
                    pin.len()
                );
                std::process::exit(2);
            })
        })
        .collect()
}

fn decode_hex32(what: &str, text: &str) -> [u8; 32] {
    let bytes = bdp_misc::decode_hex0x(text).unwrap_or_else(|e| {
        eprintln!("{what}: invalid hex: {e}");
        std::process::exit(2);
    });
    bytes.try_into().unwrap_or_else(|v: Vec<u8>| {
        eprintln!("{what}: expected 32 bytes, got {}", v.len());
        std::process::exit(2);
    })
}

/// What the attester's verification read out of an identity request's
/// attestation document — the values a registration or an L2 transaction
/// is built from, never the file's own copies.
struct VerifiedIdentity {
    enclave_pk: [u8; 32],
    rm_digest: [u8; 32],
    /// The raw attestation document.
    report: Vec<u8>,
    /// DER, leaf first (SNP only).
    cert_chain: Vec<Vec<u8>>,
    measurement: Vec<u8>,
    platform_tcb: Vec<bdp_sync_prover::attestation::TcbComponent>,
}

fn load_identity_request(path: &str) -> bdp_sync_prover::IdentityRequest {
    let text = std::fs::read_to_string(path).unwrap_or_else(|e| {
        eprintln!("cannot read {path}: {e}");
        std::process::exit(1);
    });
    bdp_sync_prover::IdentityRequest::from_json(&text).unwrap_or_else(|e| {
        eprintln!("{path}: {e}");
        std::process::exit(2);
    })
}

/// Verify the attestation document of an identity request and read the
/// facts out of it.
///
/// What is certified or submitted is what the verified document says, not
/// what the file claims: a host cannot obtain a certification for an
/// enclave key no measured enclave produced. On SEV-SNP: the chain to
/// AMD's roots, the report signature, the identity binding of
/// `enclave_pk ‖ rm_digest`, debug and migration off, and the CRL when
/// passed. A local-profile document is self-signed and only accepted with
/// `allow_local`.
fn verify_identity_request(
    path: &str,
    request: &bdp_sync_prover::IdentityRequest,
    amd_crl: &[String],
    allow_local: bool,
) -> VerifiedIdentity {
    use bdp_sync_prover::attestation::TcbComponent;

    let enclave_pk = decode_hex32(
        "identity request enclave_public_key",
        &request.enclave_public_key,
    );
    let rm_digest = decode_hex32("identity request rm_digest", &request.rm_digest);
    let report = hex::decode(&request.report).unwrap_or_else(|e| {
        eprintln!("identity request report: invalid hex: {e}");
        std::process::exit(2);
    });
    let cert_chain: Vec<Vec<u8>> = request
        .cert_chain
        .iter()
        .map(|c| {
            hex::decode(c).unwrap_or_else(|e| {
                eprintln!("identity request cert_chain: invalid hex: {e}");
                std::process::exit(2);
            })
        })
        .collect();

    let (measurement, platform_tcb): (Vec<u8>, Vec<TcbComponent>) = match request.platform.as_str()
    {
        "local" => {
            if !allow_local {
                eprintln!(
                    "{path}: a local-profile (software) enclave; its document is self-signed and \
                     certifies configuration, not hardware. Pass --allow-local to sign it for \
                     development."
                );
                std::process::exit(1);
            }
            let summary = verify_local_attestation(
                &report,
                &request.enclave_type_version,
                &enclave_pk,
                &rm_digest,
            )
            .unwrap_or_else(|e| {
                eprintln!("{path}: the local document does not verify: {e}");
                std::process::exit(1);
            });
            eprintln!(
                "Local document verified (self-signed by {})",
                hex::encode(&summary.signing_key)
            );
            (summary.measurement, Vec::new())
        }
        "snp" => {
            let mut crls = Vec::new();
            for crl_path in amd_crl {
                let bytes = std::fs::read(crl_path).unwrap_or_else(|e| {
                    eprintln!("--amd-crl {crl_path}: {e}");
                    std::process::exit(2);
                });
                crls.extend(crl_ders(&bytes).unwrap_or_else(|e| {
                    eprintln!("--amd-crl {crl_path}: {e}");
                    std::process::exit(2);
                }));
            }
            // The signer asks "is this a genuine report of this key and
            // manifest on a non-debug guest at VMPL 0"; which measurements
            // and floors verifiers accept is their policy, applied by them
            // against what is signed here.
            let mut policy = AttestationPolicy::permissive();
            policy.require_debug_disabled = true;
            policy.require_migration_disabled = true;
            policy.require_vmpl0 = true;
            policy.require_revocation_check = !crls.is_empty();
            let roots = SnpRoots::amd().expect("AMD root certificates ship with the CLI");
            let summary = verify_snp_attestation_with_crls(
                &report,
                &cert_chain,
                &roots,
                &enclave_pk,
                &rm_digest,
                &policy,
                &crls,
            )
            .unwrap_or_else(|e| {
                eprintln!("{path}: the SEV-SNP report does not verify: {e}");
                std::process::exit(1);
            });
            eprintln!(
                "SEV-SNP report verified: chain to AMD's roots, identity binding, debug and \
                 migration off, VMPL 0{}",
                if crls.is_empty() {
                    " (no CRL passed: revocation not checked)"
                } else {
                    ", chain not revoked"
                }
            );
            let tcb = summary
                .platform_tcb
                .iter()
                .map(|(name, version)| TcbComponent {
                    name: name.clone(),
                    version: *version,
                })
                .collect();
            (summary.measurement, tcb)
        }
        other => {
            eprintln!("{path}: platform '{other}' cannot be verified by this CLI");
            std::process::exit(1);
        }
    };
    if hex::encode(&measurement) != request.measurement.to_lowercase() {
        eprintln!(
            "{path}: the file's measurement differs from the verified document's ({} vs {}); \
             using the verified one",
            request.measurement,
            hex::encode(&measurement)
        );
    }
    VerifiedIdentity {
        enclave_pk,
        rm_digest,
        report,
        cert_chain,
        measurement,
        platform_tcb,
    }
}

/// What an L2 verb submits from an identity request: the verified SEV-SNP
/// facts, the VCEK that signed the report, and the product line — read
/// from the VCEK's issuer unless the operator named it.
fn l2_evidence(
    path: &str,
    request: &bdp_sync_prover::IdentityRequest,
    amd_crl: &[String],
    product: Option<SnpProduct>,
) -> (VerifiedIdentity, Vec<u8>, SnpProduct) {
    if request.platform != "snp" {
        eprintln!(
            "{path}: a '{}' deployment cannot be registered on the L2: the enclave registry \
             verifies an SEV-SNP report natively and has no root of trust for anything else",
            request.platform
        );
        std::process::exit(1);
    }
    let identity = verify_identity_request(path, request, amd_crl, false);
    let vcek = identity.cert_chain.first().cloned().unwrap_or_else(|| {
        eprintln!("{path}: cert_chain is empty; the VCEK that signed the report is required");
        std::process::exit(2);
    });
    let product = match (SnpProduct::from_vek(&vcek), product) {
        (Ok(line), Some(flag)) if line != flag => {
            eprintln!(
                "--product {flag} but the VCEK issuer names {line}; the contract checks the \
                 report against the product line it is told"
            );
            std::process::exit(1);
        }
        (Ok(line), _) => {
            eprintln!("Product line: {line} (from the VCEK issuer)");
            line
        }
        (Err(bdp_sync_validator::SnpVerificationError::UnknownProduct(issuer)), Some(flag)) => {
            eprintln!("Product line: {flag} (--product; the VCEK issuer is {issuer})");
            flag
        }
        (Err(e), _) => {
            eprintln!("{path}: cannot derive the product line from the VCEK: {e}");
            std::process::exit(2);
        }
    };
    (identity, vcek, product)
}

/// The enclave key an L2 verb names: `--enclave-pk` when given, which must
/// be the key the verified report binds, else that key.
fn registered_enclave_pk(flag: Option<&str>, identity: &VerifiedIdentity) -> [u8; 32] {
    let Some(text) = flag else {
        return identity.enclave_pk;
    };
    let pk = decode_hex32("--enclave-pk", text);
    if pk != identity.enclave_pk {
        eprintln!(
            "--enclave-pk {} names another deployment than the one the identity request's report \
             binds ({}); the contract holds the report to the record's key",
            hex::encode(pk),
            hex::encode(identity.enclave_pk)
        );
        std::process::exit(1);
    }
    pk
}

/// A 20-byte address from hex. Mixed case is an EIP-55 checksum and must
/// hold: a flipped digit in a checksummed address is caught here, not by
/// a transaction to the wrong address.
fn parse_address(text: &str) -> Result<l2::Address, String> {
    let trimmed = text.trim();
    let address: l2::Address = trimmed
        .parse()
        .map_err(|e| format!("expected a 20-byte 0x-prefixed address: {e}"))?;
    let digits = trimmed
        .strip_prefix("0x")
        .or_else(|| trimmed.strip_prefix("0X"))
        .unwrap_or(trimmed);
    let mixed = digits.bytes().any(|b| b.is_ascii_uppercase())
        && digits.bytes().any(|b| b.is_ascii_lowercase());
    // The checksum is alloy's, over the digits: the prefix carries none,
    // and `parse_checksummed` only accepts a lower-case `0x` one.
    if mixed && l2::Address::parse_checksummed(format!("0x{digits}"), None).is_err() {
        return Err(format!(
            "{trimmed} fails its EIP-55 checksum (the checksummed spelling of these bytes is \
             {}); a typo?",
            address.to_checksum(None)
        ));
    }
    Ok(address)
}

/// The L2 client for `--rpc`, signing as `attester`. An endpoint that does
/// not parse is an argument error, not an outcome on the chain.
fn l2_client(rpc: &str, attester: attester::Attester) -> l2::Client {
    l2::Client::new(rpc, attester).unwrap_or_else(|e| {
        eprintln!("--rpc: {e}");
        std::process::exit(2);
    })
}

/// Build the feeless transaction for `calldata`, then print it (`--dry-run`)
/// or sign, send and wait for the receipt.
async fn send_registry_call(
    l2: &L2Args,
    client: &l2::Client,
    to: l2::Address,
    enclave_pk: Option<[u8; 32]>,
    calldata: Vec<u8>,
    label: &str,
) {
    // The URL is not echoed: an authenticated endpoint carries its
    // credential in it, and the operator knows which --rpc they passed.
    //
    // Exit 3 separates the outcomes that leave a transaction the node may
    // still mine from the refusals that leave nothing on the chain, so a
    // wrapper reads "do not send this again" off the status rather than
    // off the message.
    let exit = |e: l2::L2Error| -> ! {
        let code = match &e {
            l2::L2Error::Live(_) => 3,
            l2::L2Error::Failed(_) => 1,
        };
        eprintln!("{label}: {e}");
        std::process::exit(code);
    };
    let data = hex::encode(&calldata);
    let tx = match client.prepare(to, calldata, l2.chain_id).await {
        Ok(tx) => tx,
        Err(e) => exit(e),
    };
    eprintln!("{label} transaction");
    eprintln!("  From:                 {} (attester)", client.address());
    if let Some(pk) = enclave_pk {
        eprintln!("  Enclave key:          0x{}", hex::encode(pk));
    }
    eprintln!("  To:                   {to}");
    // Every field is read off the request that was just built, so the
    // report describes the transaction that gets signed rather than the
    // one this code means to build.
    eprintln!(
        "  Chain id:             {}",
        tx.chain_id.unwrap_or_default()
    );
    eprintln!("  Nonce:                {}", tx.nonce.unwrap_or_default());
    eprintln!("  Gas limit:            {}", tx.gas.unwrap_or_default());
    eprintln!(
        "  maxFeePerGas:         {}",
        tx.max_fee_per_gas.unwrap_or_default()
    );
    eprintln!(
        "  maxPriorityFeePerGas: {}",
        tx.max_priority_fee_per_gas.unwrap_or_default()
    );
    eprintln!("  Value:                {}", tx.value.unwrap_or_default());
    eprintln!("  Calldata:             {} bytes", data.len() / 2);
    if l2.dry_run {
        eprintln!("Dry run: nothing sent. Calldata follows on stdout.");
        println!("0x{data}");
        return;
    }
    match client.submit(tx, l2.tx_timeout()).await {
        Ok(receipt) => {
            eprintln!(
                "{label}: mined in block {}, status ok, gas used {}",
                receipt.block_number.unwrap_or_default(),
                receipt.gas_used
            );
            println!("{}", receipt.transaction_hash);
        }
        Err(e) => exit(e),
    }
}

/// `reattest` and `add-measurement`: the same evidence and the same checks,
/// then one of the contract's two calls on the identical four arguments.
async fn send_report(args: ReportArgs, add_measurement: bool) {
    let ReportArgs {
        l2,
        identity_request,
        enclave_pk,
        product,
        amd_crl,
    } = args;
    let attester = attester::Attester::load(&l2.attester).await;
    let registry = l2.registry_address(pso_chain_abi::addresses::ENCLAVE_REGISTRY);
    let request = load_identity_request(&identity_request);
    let (identity, vcek, product) = l2_evidence(&identity_request, &request, &amd_crl, product);
    let pk = registered_enclave_pk(enclave_pk.as_deref(), &identity);
    let enclave_pk = FixedBytes(pk);
    let report = Bytes::copy_from_slice(&identity.report);
    let vcek = Bytes::copy_from_slice(&vcek);
    let product = product_code(product);
    let (calldata, label) = if add_measurement {
        (
            l2::registry::Contract::addMeasurementCall {
                enclavePk: enclave_pk,
                report,
                vcek,
                product,
            }
            .abi_encode(),
            "addMeasurement",
        )
    } else {
        (
            l2::registry::Contract::reattestCall {
                enclavePk: enclave_pk,
                report,
                vcek,
                product,
            }
            .abi_encode(),
            "reattest",
        )
    };
    send_registry_call(
        &l2,
        &l2_client(&l2.rpc, attester),
        registry,
        Some(pk),
        calldata,
        label,
    )
    .await;
}

async fn handle_attester(action: AttesterAction) {
    use bdp_sync_prover::registration::ATTESTER_PUBLIC_KEY_LEN;
    use bdp_sync_prover::{
        sign_registration, AttesterKey, AttesterSigner as _, DeploymentRegistration,
        RegistrationPayload,
    };

    match action {
        AttesterAction::Keygen { out } => {
            let key = AttesterKey::generate();
            if let Err(e) = write_secret_file(&out, &hex::encode(key.seed().as_slice())) {
                eprintln!("cannot write {out}: {e}");
                std::process::exit(1);
            }
            eprintln!("Attester seed written to {out} (secret — the SRA's wallet key, the organisation's credential)");
            eprintln!("  Public key:       {}", hex::encode(key.public_key()));
            eprintln!("  Attester address: {}", key.address().to_checksum());
        }
        AttesterAction::Sign {
            attester: credential,
            identity_request,
            also_measurement,
            amd_crl,
            allow_local,
            allow_unbound,
            out,
        } => {
            let attester = attester::Attester::load(&credential).await;
            let request = load_identity_request(&identity_request);
            let VerifiedIdentity {
                enclave_pk,
                rm_digest,
                measurement,
                platform_tcb,
                ..
            } = verify_identity_request(&identity_request, &request, &amd_crl, allow_local);
            let mut measurements = vec![measurement.clone()];
            for m in &also_measurement {
                let bytes = hex::decode(m).unwrap_or_else(|e| {
                    eprintln!("--also-measurement {m}: invalid hex: {e}");
                    std::process::exit(2);
                });
                if bytes.len() != measurement.len() {
                    eprintln!(
                        "--also-measurement {m}: {} bytes, the verified measurement has {}",
                        bytes.len(),
                        measurement.len()
                    );
                    std::process::exit(2);
                }
                if !measurements.contains(&bytes) {
                    measurements.push(bytes);
                }
            }
            // The enclave's consent to THIS attester, taken in-TEE at boot.
            // Without it the registration is version 1, which the L2 registry
            // refuses once its floor is 2 (from genesis on a chain minted with
            // pso-chain 0.35 or later), so refuse to write it unless asked.
            let enclave_attester_sig = match request.attester_binding_bytes() {
                Ok(sig) => sig,
                Err(e) => {
                    eprintln!("{identity_request}: {e}");
                    std::process::exit(2);
                }
            };
            match enclave_attester_sig {
                Some(_) => eprintln!("  Enclave binding:  present (payload version 2)"),
                None if allow_unbound => eprintln!(
                    "warning: {identity_request} carries no attester_binding, so this \
                     registration is version 1. Only a registry whose \
                     minRegistrationVersion is 1 accepts it."
                ),
                None => {
                    eprintln!(
                        "{identity_request} carries no attester_binding, so this registration \
                         would be version 1, which the L2 registry refuses once its \
                         minRegistrationVersion is 2. Reboot the enclave with \
                         fingerprint.attester set to {} and sign the new identity request, or \
                         pass --allow-unbound for a registry still at version 1.",
                        attester.address().to_checksum()
                    );
                    std::process::exit(2);
                }
            }
            let registration = sign_registration(
                &attester,
                RegistrationPayload {
                    enclave_public_key: enclave_pk,
                    measurements,
                    platform_tcb,
                    rm_digest,
                    // Overwritten with the attester's compressed point.
                    attester_public_key: [0; ATTESTER_PUBLIC_KEY_LEN],
                    enclave_attester_sig,
                },
            )
            .await
            .unwrap_or_else(|e| {
                eprintln!("the attester signer did not sign the registration: {e}");
                std::process::exit(1);
            });
            // The binding names an address; if it is not this key's, the
            // registration cannot be registered, so refuse to write it.
            if let Err(e) = registration.verify_enclave_binding(&attester.address()) {
                eprintln!(
                    "{identity_request}: {e} — the enclave was configured for another \
                     attester, so this key cannot register it"
                );
                std::process::exit(2);
            }
            if let Err(e) = std::fs::write(&out, registration.to_hex()) {
                eprintln!("cannot write {out}: {e}");
                std::process::exit(1);
            }
            eprintln!("Registration written to {out}");
            eprintln!("  Attester address: {}", attester.address().to_checksum());
            eprintln!("  Enclave key:      {}", request.enclave_public_key);
            eprintln!("  Measurement:      {}", hex::encode(&measurement));
            eprintln!("  Manifest digest:  {}", request.rm_digest);
        }
        AttesterAction::Register {
            l2,
            registration,
            identity_request,
            product,
            amd_crl,
        } => {
            let attester = attester::Attester::load(&l2.attester).await;
            let registry = l2.registry_address(pso_chain_abi::addresses::ENCLAVE_REGISTRY);
            let request = load_identity_request(&identity_request);
            let (identity, vcek, product) =
                l2_evidence(&identity_request, &request, &amd_crl, product);
            let manifest = request
                .runtime_manifest_bytes()
                .unwrap_or_else(|e| {
                    eprintln!("{identity_request}: {e}");
                    std::process::exit(2);
                })
                .unwrap_or_else(|| {
                    eprintln!(
                        "{identity_request}: carries no runtime_manifest; the enclave that wrote it \
                         predates the field. Boot it from a release that writes the manifest bytes \
                         and sign again: the contract recomputes rm_digest from them."
                    );
                    std::process::exit(2);
                });
            let text = std::fs::read_to_string(&registration).unwrap_or_else(|e| {
                eprintln!("cannot read {registration}: {e}");
                std::process::exit(1);
            });
            let reg = DeploymentRegistration::from_hex(&text).unwrap_or_else(|e| {
                eprintln!("{registration}: {e}");
                std::process::exit(1);
            });
            let signer = reg.verify_signature().unwrap_or_else(|e| {
                eprintln!("{registration}: {e}");
                std::process::exit(1);
            });
            if signer != attester.address() {
                eprintln!(
                    "{registration}: signed by attester {}, but this command signs as {}; the \
                     contract requires the sender to be the attester the registration recovers to",
                    signer.to_checksum(),
                    attester.address().to_checksum()
                );
                std::process::exit(1);
            }
            if let Err(e) = reg.certifies(
                &identity.enclave_pk,
                &identity.measurement,
                &identity.rm_digest,
            ) {
                eprintln!("{registration}: does not certify {identity_request}: {e}");
                std::process::exit(1);
            }
            eprintln!(
                "Registration certifies the verified document (attester {})",
                signer.to_checksum()
            );
            let calldata = l2::registry::Contract::registerCall {
                registration: Bytes::from(reg.to_bytes()),
                report: Bytes::copy_from_slice(&identity.report),
                vcek: Bytes::copy_from_slice(&vcek),
                product: product_code(product),
                manifest: Bytes::copy_from_slice(&manifest),
            }
            .abi_encode();
            send_registry_call(
                &l2,
                &l2_client(&l2.rpc, attester),
                registry,
                Some(identity.enclave_pk),
                calldata,
                "register",
            )
            .await;
        }
        AttesterAction::Reattest(args) => send_report(args, false).await,
        AttesterAction::AddMeasurement(args) => send_report(args, true).await,
        AttesterAction::Retire {
            l2,
            enclave_pk,
            identity_request,
        } => {
            let attester = attester::Attester::load(&l2.attester).await;
            let registry = l2.registry_address(pso_chain_abi::addresses::ENCLAVE_REGISTRY);
            let pk = match (enclave_pk, identity_request) {
                (Some(hex), _) => decode_hex32("--enclave-pk", &hex),
                (None, Some(path)) => decode_hex32(
                    "identity request enclave_public_key",
                    &load_identity_request(&path).enclave_public_key,
                ),
                // clap requires one of the two.
                (None, None) => unreachable!("--enclave-pk or --identity-request is required"),
            };
            let calldata = l2::registry::Contract::retireCall {
                enclavePk: FixedBytes(pk),
            }
            .abi_encode();
            send_registry_call(
                &l2,
                &l2_client(&l2.rpc, attester),
                registry,
                Some(pk),
                calldata,
                "retire",
            )
            .await;
        }
        AttesterAction::Show { registration } => {
            let text = std::fs::read_to_string(&registration).unwrap_or_else(|e| {
                eprintln!("cannot read {registration}: {e}");
                std::process::exit(1);
            });
            let reg = DeploymentRegistration::from_hex(&text).unwrap_or_else(|e| {
                eprintln!("{registration}: {e}");
                std::process::exit(1);
            });
            // The address is what the signature recovers to; an
            // unverifiable registration has no attester to name.
            let (sig, address) = match reg.verify_signature() {
                Ok(address) => ("valid \u{2713}".to_string(), address.to_checksum()),
                Err(e) => (
                    format!("INVALID \u{2717} ({e})"),
                    reg.attester_address()
                        .map_or_else(|| "unknown".to_string(), |a| a.to_checksum()),
                ),
            };
            eprintln!("Deployment registration");
            eprintln!("  Attester address: {address}");
            eprintln!(
                "  Attester key:     {}",
                hex::encode(reg.payload.attester_public_key)
            );
            eprintln!("  Signature:        {sig}");
            eprintln!(
                "  Enclave key:      {}",
                hex::encode(reg.payload.enclave_public_key)
            );
            eprintln!("  rm_digest:        {}", hex::encode(reg.payload.rm_digest));
            for m in &reg.payload.measurements {
                eprintln!("  Measurement:      {}", hex::encode(m));
            }
            for c in &reg.payload.platform_tcb {
                eprintln!("  TCB:              {}={}", c.name, c.version);
            }
        }
    }
}

// ── Consent handlers ────────────────────────────────────────────────────────

async fn handle_consent(addr: SocketAddr, action: ConsentAction) {
    let client: ConsentServiceClient = ConsentServiceClientBuilder::new("bank-data-provider-cli")
        .address(volo::net::Address::from(addr))
        .build();

    match action {
        ConsentAction::Init {
            institution,
            country_code,
            installation,
            redirect_url,
            locale,
        } => {
            eprintln!("Connecting to {addr} ...");
            eprintln!(
                "Initializing consent for institution={institution} installation={installation}"
            );

            let req = InitializeConsentRequest {
                institution_id: institution.into(),
                country_code: country_code.into(),
                installation_id: installation.into(),
                locale: Locale::from(locale),
                redirect_url: redirect_url.into(),
                ..Default::default()
            };

            match client.initialize_consent(req).await {
                Ok(resp) => {
                    let resp = resp.into_inner();
                    eprintln!();
                    eprintln!("--- Consent initialized ---");
                    eprintln!("  Consent ID:        {}", resp.consent_id);
                    eprintln!("  Authorization URL: {}", resp.authorization_url);
                    eprintln!(
                        "  URL Expiration:    {}",
                        format_opt_timestamp(&resp.authorization_url_expires_at)
                    );
                }
                Err(e) => {
                    print_grpc_error(&e);
                    std::process::exit(1);
                }
            }
        }

        ConsentAction::Get {
            consent,
            force_refresh,
        } => {
            eprintln!("Connecting to {addr} ...");
            if force_refresh {
                eprintln!("Getting consent {consent} (force refresh)");
            } else {
                eprintln!("Getting consent {consent}");
            }

            let req = GetConsentRequest {
                consent_id: consent.into(),
                force_refresh,
                ..Default::default()
            };

            match client.get_consent(req).await {
                Ok(resp) => {
                    let resp = resp.into_inner();
                    eprintln!();
                    eprintln!("--- Consent details ---");
                    if let Some(ref consent) = resp.consent {
                        print_consent(consent);
                    } else {
                        eprintln!("  (no consent data returned)");
                    }
                }
                Err(e) => {
                    print_grpc_error(&e);
                    std::process::exit(1);
                }
            }
        }

        ConsentAction::Revoke { consent } => {
            eprintln!("Connecting to {addr} ...");
            eprintln!("Revoking consent {consent}");

            let req = RevokeConsentRequest {
                consent_id: consent.into(),
                ..Default::default()
            };

            match client.revoke_consent(req).await {
                Ok(resp) => {
                    let resp = resp.into_inner();
                    eprintln!();
                    eprintln!("--- Consent revoked ---");
                    eprintln!("  Consent ID: {}", resp.consent_id);
                }
                Err(e) => {
                    print_grpc_error(&e);
                    std::process::exit(1);
                }
            }
        }

        ConsentAction::Delete { consent } => {
            eprintln!("Connecting to {addr} ...");
            eprintln!("Deleting consent {consent}");

            let req = DeleteConsentRequest {
                consent_id: consent.into(),
                ..Default::default()
            };

            match client.delete_consent(req).await {
                Ok(resp) => {
                    let resp = resp.into_inner();
                    eprintln!();
                    eprintln!("--- Consent deleted ---");
                    eprintln!("  Consent ID: {}", resp.consent_id);
                }
                Err(e) => {
                    print_grpc_error(&e);
                    std::process::exit(1);
                }
            }
        }

        ConsentAction::Recover { consent, locale } => {
            eprintln!("Connecting to {addr} ...");
            eprintln!("Recovering consent {consent}");

            let req = RecoverConsentRequest {
                consent_id: consent.into(),
                locale: Locale::from(locale),
                ..Default::default()
            };

            match client.recover_consent(req).await {
                Ok(resp) => {
                    let resp = resp.into_inner();
                    eprintln!();
                    eprintln!("--- Consent recovered ---");
                    eprintln!("  Consent ID:        {}", resp.consent_id);
                    eprintln!("  Authorization URL: {}", resp.authorization_url);
                    eprintln!(
                        "  URL Expiration:    {}",
                        format_opt_timestamp(&resp.authorization_url_expires_at)
                    );
                }
                Err(e) => {
                    print_grpc_error(&e);
                    std::process::exit(1);
                }
            }
        }

        ConsentAction::Extend { consent } => {
            eprintln!("Connecting to {addr} ...");
            eprintln!("Extending consent {consent}");

            let now = chrono::Utc::now();
            let req = ExtendConsentRequest {
                consent_id: consent.into(),
                user_confirmed_at: Some(Timestamp {
                    seconds: now.timestamp(),
                    nanos: 0,
                    ..Default::default()
                }),
                ..Default::default()
            };

            match client.extend_consent(req).await {
                Ok(resp) => {
                    let resp = resp.into_inner();
                    eprintln!();
                    eprintln!("--- Consent extended ---");
                    eprintln!("  Consent ID:    {}", resp.consent_id);
                    eprintln!(
                        "  Reconfirm By:  {}",
                        format_opt_timestamp(&resp.reconfirm_by)
                    );
                }
                Err(e) => {
                    print_grpc_error(&e);
                    std::process::exit(1);
                }
            }
        }
    }
}

// ── Account handlers ───────────────────────────────────────────────────────

async fn handle_account(addr: SocketAddr, action: AccountAction) {
    let client: AccountServiceClient = AccountServiceClientBuilder::new("bank-data-provider-cli")
        .address(volo::net::Address::from(addr))
        .build();

    match action {
        AccountAction::List { consent } => {
            eprintln!("Connecting to {addr} ...");
            eprintln!("Listing accounts for consent={consent}");
            eprintln!();

            let req = ListAccountsRequest {
                consent_id: consent.into(),
                ..Default::default()
            };

            match client.list_accounts(req).await {
                Ok(resp) => {
                    let resp = resp.into_inner();
                    let accounts = &resp.accounts;

                    let mut table = Table::new("{:>}  {:<}  {:<}  {:<}  {:<}");
                    table.add_row(
                        Row::new()
                            .with_cell("#")
                            .with_cell("ID")
                            .with_cell("NAME")
                            .with_cell("OFFICIAL NAME")
                            .with_cell("URN"),
                    );

                    for (i, account) in accounts.iter().enumerate() {
                        table.add_row(
                            Row::new()
                                .with_cell(i + 1)
                                .with_cell(&account.id)
                                .with_cell(account.name.as_deref().unwrap_or(""))
                                .with_cell(account.official_name.as_deref().unwrap_or(""))
                                .with_cell(account.urn.as_deref().unwrap_or("")),
                        );
                    }

                    eprint!("{table}");
                    eprintln!("--- {} account(s) found ---", accounts.len());
                }
                Err(e) => {
                    print_grpc_error(&e);
                    std::process::exit(1);
                }
            }
        }
    }
}

// ── Transaction handlers ────────────────────────────────────────────────────

/// Buffered change data used for deferred signature verification.
///
/// The enclave public key arrives in the final `SyncCommitment`, so
/// signatures cannot be verified during streaming.  Each change is
/// buffered here and verified after the commitment is received.
struct BufferedChange {
    /// Change type discriminant (1=ADDED, 2=MODIFIED, 3=REMOVED).
    change_type: u8,
    /// SHA-256(transaction_id).
    id_hash: [u8; 32],
    /// SHA-256(content fields), or zeros for REMOVED.
    content_hash: [u8; 32],
    /// Pre-mutation proof bytes.
    prev_proof: Vec<u8>,
    /// The previous value the pre-mutation proof opens to (MODIFIED /
    /// REMOVED), empty otherwise.
    prev_value: Vec<u8>,
    /// Post-mutation proof bytes.
    curr_proof: Vec<u8>,
    /// Ed25519 signature (64 bytes).
    signature: Vec<u8>,
    /// The rate the change was converted at and the reference route it
    /// discloses (RFC-0018), when it carries an `exchange_rate`.
    reference: Option<DisclosedRoute>,
}

/// A change's `exchange_rate`, as far as the reference check reads it.
struct DisclosedRoute {
    route: Vec<u32>,
    from: u16,
    to: u16,
    service_units: u64,
    service_atto: u64,
    has_settlement_amount: bool,
    skip_reason: i32,
    /// Whether the record is posted: only a settled record is rated.
    posted: bool,
    /// The UTC day of the record's settlement instant, which bounds the
    /// dates of the route's rows.
    settlement_day: Option<chrono::NaiveDate>,
}

/// Fetch the chain a leaf hash names from the provider's retrieval
/// endpoint (RFC-0018): `<base>/tee/reference-certs/{hex}`, PEM, leaf
/// first. `Ok(None)` when the provider never observed that leaf.
async fn fetch_reference_chain(
    client: &reqwest::Client,
    base: &str,
    leaf: &[u8; 32],
) -> Result<Option<Vec<Vec<u8>>>, String> {
    let url = format!(
        "{}/tee/reference-certs/{}",
        base.trim_end_matches('/'),
        hex::encode(leaf)
    );
    let response = client
        .get(&url)
        .send()
        .await
        .map_err(|e| format!("{url}: {e}"))?;
    if response.status() == reqwest::StatusCode::NOT_FOUND {
        return Ok(None);
    }
    if !response.status().is_success() {
        return Err(format!("{url}: HTTP {}", response.status()));
    }
    let pem = response.text().await.map_err(|e| format!("{url}: {e}"))?;
    pem_certificates(&pem)
        .map(Some)
        .map_err(|e| format!("{url}: {e}"))
}

#[allow(clippy::cast_sign_loss, clippy::cast_possible_truncation)]
async fn handle_transaction(addr: SocketAddr, action: TransactionAction) {
    let client: TransactionServiceClient =
        TransactionServiceClientBuilder::new("bank-data-provider-cli")
            .address(volo::net::Address::from(addr))
            .build();

    let (
        consent_id,
        account_id,
        end,
        worldwide_day,
        after,
        require_production,
        accept_measurement,
        tcb_floor,
        srs,
        after_head,
        registry,
        amd_crl,
        reference_inputs,
    ) = match action {
        TransactionAction::Load {
            consent,
            account,
            start,
            end,
            worldwide_day,
            require_production,
            accept_measurement,
            tcb_floor,
            srs,
            srs_format,
            srs_sha256,
            after,
            registry,
            release_fragment,
            amd_crl,
            settlement_currency,
            reference_certs_url,
            reference_cert,
            reference_root,
        } => (
            consent,
            account,
            end,
            worldwide_day,
            After::StartTimestamp(Timestamp {
                seconds: start,
                nanos: 0,
                ..Default::default()
            }),
            require_production,
            accept_measurement,
            tcb_floor,
            srs_spec(srs, &srs_format, srs_sha256),
            parse_after_or_exit(after),
            load_registries(require_production, &registry, &release_fragment),
            amd_crl,
            ReferenceInputs {
                settlement_currency,
                certs_url: reference_certs_url,
                cert_files: reference_cert,
                root_files: reference_root,
            },
        ),
        TransactionAction::Continue {
            consent,
            account,
            end,
            worldwide_day,
            cursor,
            require_production,
            accept_measurement,
            tcb_floor,
            srs,
            srs_format,
            srs_sha256,
            after,
            registry,
            release_fragment,
            amd_crl,
            settlement_currency,
            reference_certs_url,
            reference_cert,
            reference_root,
        } => (
            consent,
            account,
            end,
            worldwide_day,
            After::Cursor(cursor.into()),
            require_production,
            accept_measurement,
            tcb_floor,
            srs_spec(srs, &srs_format, srs_sha256),
            parse_after_or_exit(after),
            load_registries(require_production, &registry, &release_fragment),
            amd_crl,
            ReferenceInputs {
                settlement_currency,
                certs_url: reference_certs_url,
                cert_files: reference_cert,
                root_files: reference_root,
            },
        ),
    };
    // RFC-0018: the roots bank chains may validate against, and the chains
    // handed in by file (keyed by the leaf hash they start with).
    let mut reference_roots = registry
        .reference_root_set()
        .expect("registry validated on load");
    for path in &reference_inputs.root_files {
        let pem = std::fs::read_to_string(path).unwrap_or_else(|e| {
            eprintln!("--reference-root {path}: {e}");
            std::process::exit(2);
        });
        reference_roots.add_pem(&pem).unwrap_or_else(|e| {
            eprintln!("--reference-root {path}: {e}");
            std::process::exit(2);
        });
    }
    let mut reference_chains: std::collections::BTreeMap<[u8; 32], Vec<Vec<u8>>> =
        std::collections::BTreeMap::new();
    for path in &reference_inputs.cert_files {
        let pem = std::fs::read_to_string(path).unwrap_or_else(|e| {
            eprintln!("--reference-cert {path}: {e}");
            std::process::exit(2);
        });
        let chain = pem_certificates(&pem).unwrap_or_else(|e| {
            eprintln!("--reference-cert {path}: {e}");
            std::process::exit(2);
        });
        let leaf: [u8; 32] = Sha256::digest(&chain[0]).into();
        reference_chains.insert(leaf, chain);
    }
    let settlement_currency = {
        let code = reference_inputs.settlement_currency.as_str();
        currency_code(code).unwrap_or_else(|| {
            eprintln!("--settlement-currency {code}: not an ISO 4217 code in force");
            std::process::exit(2);
        })
    };
    // RFC-0016: revocation lists from the registry and the flags.
    let mut amd_crls = registry
        .amd_crl_bytes()
        .expect("registry validated on load");
    for path in &amd_crl {
        let bytes = std::fs::read(path).unwrap_or_else(|e| {
            eprintln!("--amd-crl {path}: {e}");
            std::process::exit(2);
        });
        amd_crls.extend(crl_ders(&bytes).unwrap_or_else(|e| {
            eprintln!("--amd-crl {path}: {e}");
            std::process::exit(2);
        }));
    }
    // RFC-0013: the registry is the base; the flags add to it.
    let require_production = require_production || registry.require_production;
    if !registry.measurements.is_empty()
        || !registry.tcb_floors.is_empty()
        || !registry.srs_digests.is_empty()
    {
        eprintln!(
            "Verifier registry: {} measurement(s), {} TCB floor(s), {} SRS digest(s){}",
            registry.measurements.len(),
            registry.tcb_floors.len(),
            registry.srs_digests.len(),
            if registry.require_production {
                ", require_production"
            } else {
                ""
            }
        );
    }

    // Load the SRS the proofs will be checked under (RFC-0010) before the
    // stream so a bad pin fails fast and the digest is known for the
    // manifest comparison below.
    let srs_load_start = Instant::now();
    let loaded_srs_digest = match install_srs_from_spec(&srs).await {
        Ok(d) => d,
        Err(e) => {
            eprintln!("Failed to load the SRS from --srs: {e}");
            std::process::exit(2);
        }
    };
    let srs_load_elapsed = srs_load_start.elapsed();
    let policy = match attestation_policy(
        require_production,
        &accept_measurement,
        &tcb_floor,
        &registry,
    ) {
        Ok(p) => p,
        Err(e) => {
            eprintln!("{e}");
            std::process::exit(2);
        }
    };

    eprintln!("Connecting to {addr} ...");
    eprintln!("consent={consent_id} account={account_id} end={end} worldwide_day={worldwide_day}");
    eprintln!();

    let req = ListTransactionsRequest {
        consent_id: consent_id.clone().into(),
        account_id: account_id.clone().into(),
        after: Some(after),
        end_timestamp: Some(Timestamp {
            seconds: end,
            nanos: 0,
            ..Default::default()
        }),
        settlement_currency: ProtoCurrency::from(i32::from(settlement_currency)),
        worldwide_day,
        ..Default::default()
    };

    let rpc_start = Instant::now();

    let response = match client.list_transactions(req).await {
        Ok(r) => r,
        Err(e) => {
            print_grpc_error(&e);
            std::process::exit(1);
        }
    };

    let rpc_connect_elapsed = rpc_start.elapsed();
    let mut stream = response.into_inner();
    let mut count = 0u64;
    let mut next_cursor = String::new();
    let mut commitment_root = Vec::new();
    let mut prev_commitment_root = Vec::new();
    let mut commitment_sequence: u64 = 0;
    struct DisclosedSeal {
        seal_id: Vec<u8>,
        /// The claim pool the seal certifies, inside `seal_id`, and the
        /// epoch whose committee key certified it (RFC-0019).
        pool_epoch: u32,
        /// The committee key the enclave verified the handle under, as the
        /// seal discloses it (RFC-0015).
        fs_group_key: Vec<u8>,
        /// The hash-to-curve tag that key was used with.
        handle_dst: String,
        /// The distinct fingerprints the batch claimed, as the seal
        /// discloses them (RFC-0015).
        count: u64,
        /// Their fold under the context, as disclosed — 32 bytes, or
        /// absent on a seal older than the v3 contract.
        f_fold: Vec<u8>,
    }
    /// The sync's settlement over its seals (RFC-0015).
    struct DisclosedSettlement {
        context: [u8; 32],
        settlement_id: Vec<u8>,
        currency: u16,
        units: u64,
        atto: u64,
        worldwide_day: u64,
        count: u64,
        f_fold: Vec<u8>,
        settle_sig: Vec<u8>,
        referrer: Vec<u8>,
        claim_sig: Vec<u8>,
    }
    let mut disclosed_seals: Vec<DisclosedSeal> = Vec::new();
    let mut disclosed_settlement: Option<DisclosedSettlement> = None;
    let mut commitment_tx_count = 0u64;

    // Timing accumulators.
    let mut time_first_change: Option<std::time::Duration> = None;
    let stream_start = Instant::now();
    let mut hash_duration = std::time::Duration::ZERO;

    // Buffered changes for deferred signature verification.
    let mut buffered_changes: Vec<BufferedChange> = Vec::new();

    // Attestation data (populated when SyncCommitment arrives).
    let mut enclave_public_key: Option<[u8; 32]> = None;
    let mut commitment_signature: Option<[u8; 64]> = None;
    let mut sync_timestamp_secs: Option<i64> = None;

    /// The disclosed runtime manifest, owned so it outlives the stream.
    struct DisclosedManifest {
        schema_version: u16,
        provider: String,
        build_profile: String,
        effective_base_url: String,
        provider_environment: String,
        bank_identifier_scheme: String,
        credential_id: String,
        sealing_key_is_zero: bool,
        peer_measurements: Vec<Vec<u8>>,
        srs_digest: [u8; 32],
        jurisdiction: String,
        upstream_pins: Vec<[u8; 32]>,
        exchange_rate_endpoint: String,
        exchange_rate_pins: Vec<[u8; 32]>,
        reference_sources: Vec<(String, String)>,
        max_deviation_bps: u32,
        reference_mode: u8,
        lookback_days: u32,
        fingerprint_genesis_secs: u64,
        fingerprint_day_secs: u32,
    }
    impl DisclosedManifest {
        fn fields(&self) -> ManifestFields<'_> {
            ManifestFields {
                schema_version: self.schema_version,
                provider: &self.provider,
                build_profile: &self.build_profile,
                effective_base_url: &self.effective_base_url,
                provider_environment: &self.provider_environment,
                bank_identifier_scheme: &self.bank_identifier_scheme,
                credential_id: &self.credential_id,
                sealing_key_is_zero: self.sealing_key_is_zero,
                peer_measurements: &self.peer_measurements,
                srs_digest: &self.srs_digest,
                jurisdiction: &self.jurisdiction,
                upstream_pins: &self.upstream_pins,
                exchange_rate_endpoint: &self.exchange_rate_endpoint,
                exchange_rate_pins: &self.exchange_rate_pins,
                reference_sources: &self.reference_sources,
                max_deviation_bps: self.max_deviation_bps,
                reference_mode: self.reference_mode,
                lookback_days: self.lookback_days,
                fingerprint_genesis_secs: self.fingerprint_genesis_secs,
                fingerprint_day_secs: self.fingerprint_day_secs,
            }
        }
    }
    let mut runtime_manifest: Option<DisclosedManifest> = None;
    // RFC-0018: the reference evidence, decoded back into the canonical
    // type so its digest recomputes; a malformed one is a rejection.
    let mut reference_evidence: Option<ReferenceEvidence> = None;
    let mut reference_evidence_error: Option<String> = None;

    /// The disclosed deployment registration, owned. The enclave key and
    /// manifest digest it certifies are the commitment's own (RFC-0008).
    struct DisclosedRegistration {
        measurements: Vec<Vec<u8>>,
        platform_tcb: Vec<(String, u32)>,
        /// The compressed secp256k1 attester key, as it arrived: a wrong
        /// length is a rejection with a reason, not a dropped field.
        attester_public_key: Vec<u8>,
        signature: Vec<u8>,
        /// The enclave's consent to the attester (payload version 2), empty
        /// when the stream carries the version-1 shape.
        enclave_attester_sig: Vec<u8>,
    }
    impl DisclosedRegistration {
        fn fields<'a>(
            &'a self,
            enclave_public_key: &'a [u8; 32],
            rm_digest: &'a [u8; 32],
        ) -> RegistrationFields<'a> {
            RegistrationFields {
                enclave_public_key,
                measurements: &self.measurements,
                platform_tcb: &self.platform_tcb,
                rm_digest,
                attester_public_key: &self.attester_public_key,
                signature: &self.signature,
                enclave_attester_sig: &self.enclave_attester_sig,
            }
        }
    }
    let mut deployment_registration: Option<DisclosedRegistration> = None;
    let mut attestation_report: Option<Vec<u8>> = None;
    let mut attestation_cert_chain: Vec<Vec<u8>> = Vec::new();
    let mut attestation_platform: Option<ProtoTeePlatform> = None;
    let mut attestation_enclave_type_id: Option<String> = None;
    let mut attestation_enclave_type_version: Option<String> = None;

    // Table rows collected during streaming (display deferred until verification).
    struct DisplayRow {
        count: u64,
        change_label: &'static str,
        id_display: String,
        bank_identifier: String,
        amount_str: String,
        status: &'static str,
        init_date: String,
        settle_date: String,
        is_consumption: bool,
        proof_str: String,
        name: String,
    }
    let mut display_rows: Vec<DisplayRow> = Vec::new();

    loop {
        match stream.next().await {
            Some(Ok(item)) => match item.result {
                Some(list_transactions_response_item::Result::Change(change)) => {
                    let change_label = match change.change_type {
                        c if c == ChangeType::CHANGE_TYPE_ADDED => "ADDED",
                        c if c == ChangeType::CHANGE_TYPE_MODIFIED => "MODIFIED",
                        c if c == ChangeType::CHANGE_TYPE_REMOVED => "REMOVED",
                        _ => "UNKNOWN",
                    };

                    let change_type_byte = match change.change_type {
                        c if c == ChangeType::CHANGE_TYPE_ADDED => 1u8,
                        c if c == ChangeType::CHANGE_TYPE_MODIFIED => 2u8,
                        c if c == ChangeType::CHANGE_TYPE_REMOVED => 3u8,
                        _ => 0u8,
                    };

                    // Compute proof size (prev + curr)
                    let prev_proof_bytes = change
                        .prev_proof
                        .as_ref()
                        .map(|p| p.proof_data.to_vec())
                        .unwrap_or_default();
                    let curr_proof_bytes = change
                        .curr_proof
                        .as_ref()
                        .map(|p| p.proof_data.to_vec())
                        .unwrap_or_default();
                    let proof_size = prev_proof_bytes.len() + curr_proof_bytes.len();
                    let proof_str = format_byte_size(proof_size);

                    let signature = change.signature.to_vec();

                    if let Some(tx) = change.transaction.as_ref() {
                        count += 1;
                        if time_first_change.is_none() {
                            time_first_change = Some(stream_start.elapsed());
                        }

                        // Compute id_hash and content_hash from proto fields.
                        let hash_start = Instant::now();
                        let tx_id: &str = tx.id.as_ref();
                        let id_hash = compute_id_hash(tx_id);

                        let content_hash = if change_type_byte == 3 {
                            // REMOVED: content_hash is all zeros
                            [0u8; 32]
                        } else {
                            let bic: &str = tx.bank_identifier.as_ref();
                            let name: &str = tx.name.as_ref();
                            let status = tx.status.inner() as u8;
                            let currency = tx
                                .amount
                                .as_ref()
                                .map(|m| m.currency.inner() as u16)
                                .unwrap_or(0);
                            let base = tx.amount.as_ref().map(|m| m.units).unwrap_or(0);
                            let atto = tx.amount.as_ref().map(|m| m.atto).unwrap_or(0);
                            let init_ts = tx
                                .initialization_timestamp
                                .as_ref()
                                .map(|t| t.seconds)
                                .unwrap_or(0);
                            let settle_ts = tx
                                .settlement_timestamp
                                .as_ref()
                                .map(|t| t.seconds)
                                .unwrap_or(0);
                            let is_spending = tx.is_consumption;

                            compute_content_hash(
                                tx_id,
                                bic,
                                name,
                                status,
                                currency,
                                base,
                                atto,
                                init_ts,
                                settle_ts,
                                is_spending,
                            )
                        };

                        hash_duration += hash_start.elapsed();

                        // RFC-0018: the rate and the route the enclave
                        // judged it by, recomputed once the evidence arrives.
                        let reference = change.exchange_rate.as_ref().map(|xr| DisclosedRoute {
                            route: xr.reference_route.clone(),
                            from: xr.source.inner() as u16,
                            to: xr
                                .rate
                                .as_ref()
                                .map(|m| m.currency.inner() as u16)
                                .unwrap_or(0),
                            service_units: xr.rate.as_ref().map(|m| m.units).unwrap_or(0),
                            service_atto: xr.rate.as_ref().map(|m| m.atto).unwrap_or(0),
                            has_settlement_amount: change.settlement_amount.is_some(),
                            skip_reason: xr.reference_skip_reason.inner(),
                            posted: tx.status == TransactionStatus::TRANSACTION_STATUS_POSTED,
                            settlement_day: tx
                                .settlement_timestamp
                                .as_ref()
                                .and_then(|t| chrono::DateTime::from_timestamp(t.seconds, 0))
                                .map(|t| t.date_naive()),
                        });

                        // Buffer for deferred verification.
                        buffered_changes.push(BufferedChange {
                            change_type: change_type_byte,
                            id_hash,
                            content_hash,
                            prev_proof: prev_proof_bytes,
                            prev_value: change.prev_value.to_vec(),
                            curr_proof: curr_proof_bytes,
                            signature,
                            reference,
                        });

                        let init_date = tx
                            .initialization_timestamp
                            .as_ref()
                            .map(format_timestamp)
                            .unwrap_or_else(|| "N/A".to_string());

                        let settle_date = tx
                            .settlement_timestamp
                            .as_ref()
                            .map(format_timestamp)
                            .unwrap_or_else(|| "-".to_string());

                        let status = match tx.status {
                            s if s == TransactionStatus::TRANSACTION_STATUS_POSTED => "POSTED",
                            s if s == TransactionStatus::TRANSACTION_STATUS_PENDING => "PENDING",
                            s if s == TransactionStatus::TRANSACTION_STATUS_CANCELLED => {
                                "CANCELLED"
                            }
                            _ => "UNKNOWN",
                        };

                        let amount_str = tx
                            .amount
                            .as_ref()
                            .map(|m| {
                                let cur = m.currency.to_string();
                                format!("{}.{:018} {}", m.units, m.atto, cur)
                            })
                            .unwrap_or_else(|| "N/A".to_string());

                        let id_display = tx_id[..8.min(tx_id.len())].to_string();

                        display_rows.push(DisplayRow {
                            count,
                            change_label,
                            id_display,
                            bank_identifier: tx.bank_identifier.to_string(),
                            amount_str,
                            status,
                            init_date,
                            settle_date,
                            is_consumption: tx.is_consumption,
                            proof_str,
                            name: tx.name.to_string(),
                        });
                    }
                }
                Some(list_transactions_response_item::Result::Commitment(commitment)) => {
                    next_cursor = commitment.next_cursor.to_string();
                    commitment_root = commitment.commitment_root.to_vec();
                    prev_commitment_root = commitment.prev_commitment_root.to_vec();
                    commitment_tx_count = commitment.transaction_count;
                    commitment_sequence = commitment.sequence;
                    // RFC-0015: the seals of this sync and its settlement.
                    disclosed_seals = commitment
                        .seals
                        .iter()
                        .map(|seal| DisclosedSeal {
                            seal_id: seal.seal_id.to_vec(),
                            pool_epoch: seal.pool_epoch,
                            fs_group_key: seal.fs_group_key.to_vec(),
                            handle_dst: seal.handle_dst.to_string(),
                            count: seal.count,
                            f_fold: seal.f_fold.to_vec(),
                        })
                        .collect();
                    disclosed_settlement =
                        commitment
                            .settlement
                            .as_ref()
                            .map(|settlement| DisclosedSettlement {
                                context: settlement
                                    .context
                                    .as_ref()
                                    .try_into()
                                    .unwrap_or([0u8; 32]),
                                settlement_id: settlement.settlement_id.to_vec(),
                                currency: settlement
                                    .certified_total
                                    .as_ref()
                                    .map(|m| m.currency.inner() as u16)
                                    .unwrap_or(0),
                                units: settlement
                                    .certified_total
                                    .as_ref()
                                    .map(|m| m.units)
                                    .unwrap_or(0),
                                atto: settlement
                                    .certified_total
                                    .as_ref()
                                    .map(|m| m.atto)
                                    .unwrap_or(0),
                                worldwide_day: settlement.worldwide_day,
                                count: settlement.count,
                                f_fold: settlement.f_fold.to_vec(),
                                settle_sig: settlement.settle_sig.to_vec(),
                                referrer: settlement.referrer.to_vec(),
                                claim_sig: settlement.claim_sig.to_vec(),
                            });

                    // Extract enclave public key.
                    let pk_bytes: &[u8] = commitment.enclave_public_key.as_ref();
                    if pk_bytes.len() == 32 {
                        let mut pk = [0u8; 32];
                        pk.copy_from_slice(pk_bytes);
                        enclave_public_key = Some(pk);
                    }

                    // Extract the identity binding inputs and the commitment
                    // signature (RFC-0008).
                    let cs_bytes: &[u8] = commitment.commitment_signature.as_ref();
                    if cs_bytes.len() == 64 {
                        let mut cs = [0u8; 64];
                        cs.copy_from_slice(cs_bytes);
                        commitment_signature = Some(cs);
                    }
                    sync_timestamp_secs = commitment.sync_timestamp.as_ref().map(|t| t.seconds);
                    deployment_registration =
                        commitment.deployment_registration.as_ref().map(|r| {
                            DisclosedRegistration {
                                measurements: r.measurements.iter().map(|m| m.to_vec()).collect(),
                                platform_tcb: r
                                    .platform_tcb
                                    .iter()
                                    .map(|c| (c.name.to_string(), c.version))
                                    .collect(),
                                attester_public_key: r.attester_public_key.to_vec(),
                                signature: r.signature.to_vec(),
                                enclave_attester_sig: r.enclave_attester_sig.to_vec(),
                            }
                        });
                    runtime_manifest =
                        commitment
                            .runtime_manifest
                            .as_ref()
                            .map(|m| DisclosedManifest {
                                schema_version: u16::try_from(m.schema_version).unwrap_or(u16::MAX),
                                provider: m.provider.to_string(),
                                build_profile: m.build_profile.to_string(),
                                effective_base_url: m.effective_base_url.to_string(),
                                provider_environment: m.provider_environment.to_string(),
                                bank_identifier_scheme: m.bank_identifier_scheme.to_string(),
                                credential_id: m.credential_id.to_string(),
                                sealing_key_is_zero: m.sealing_key_is_zero,
                                peer_measurements: m
                                    .peer_measurements
                                    .iter()
                                    .map(|pm| pm.to_vec())
                                    .collect(),
                                srs_digest: m.srs_digest.as_ref().try_into().unwrap_or([0u8; 32]),
                                jurisdiction: m.jurisdiction.to_string(),
                                upstream_pins: disclosed_upstream_pins(&m.upstream_pins),
                                exchange_rate_endpoint: m.exchange_rate_endpoint.to_string(),
                                exchange_rate_pins: disclosed_upstream_pins(&m.exchange_rate_pins),
                                reference_sources: m
                                    .reference_sources
                                    .iter()
                                    .map(|s| (s.source_key.to_string(), s.host.to_string()))
                                    .collect(),
                                max_deviation_bps: m.max_deviation_bps,
                                reference_mode: u8::try_from(m.reference_mode).unwrap_or(u8::MAX),
                                lookback_days: m.lookback_days,
                                fingerprint_genesis_secs: m.fingerprint_genesis_secs,
                                fingerprint_day_secs: m.fingerprint_day_secs,
                            });
                    match commitment
                        .reference_evidence
                        .as_ref()
                        .map(decode_reference_evidence)
                    {
                        Some(Ok(evidence)) => reference_evidence = Some(evidence),
                        Some(Err(e)) => reference_evidence_error = Some(e),
                        None => {}
                    }

                    // Extract attestation fields.
                    if let Some(att) = commitment.attestation.as_ref() {
                        attestation_report = Some(att.report.to_vec());
                        attestation_platform = Some(att.platform);
                        attestation_enclave_type_id = Some(att.enclave_type_id.to_string());
                        attestation_enclave_type_version =
                            Some(att.enclave_type_version.to_string());

                        attestation_cert_chain =
                            att.cert_chain.iter().map(|c| c.to_vec()).collect();
                    }
                }
                None => {}
            },
            Some(Err(e)) => {
                eprintln!();
                print_grpc_error(&e);
                std::process::exit(1);
            }
            None => break,
        }
    }

    let stream_elapsed = stream_start.elapsed();

    // -- Verify signatures --

    let sig_verify_start = Instant::now();
    let mut sig_results: Vec<bool> = Vec::with_capacity(buffered_changes.len());

    if let Some(ref pubkey) = enclave_public_key {
        for bc in &buffered_changes {
            let sig: &[u8] = &bc.signature;
            let ok = if sig.len() == 64 {
                let sig_arr: &[u8; 64] = sig.try_into().expect("length checked");
                verify_change_signature(
                    &consent_id,
                    &account_id,
                    &ChangeFields {
                        change_type: bc.change_type,
                        id_hash: &bc.id_hash,
                        content_hash: &bc.content_hash,
                        prev_proof: &bc.prev_proof,
                        curr_proof: &bc.curr_proof,
                    },
                    sig_arr,
                    pubkey,
                )
                .is_ok()
            } else {
                false
            };
            sig_results.push(ok);
        }
    } else {
        // No public key — mark all as unverified.
        sig_results.resize(buffered_changes.len(), false);
    }
    let sig_verify_elapsed = sig_verify_start.elapsed();

    // -- Verify commitment proofs (RFC-0003 under the RFC-0010 SRS) --
    //
    // Proofs are only meaningful under the SRS the prover disclosed; when it
    // differs from the loaded one they are reported as unchecked rather
    // than as failed.
    let disclosed_srs_digest = runtime_manifest.as_ref().map(|m| m.srs_digest);
    let srs_matches = disclosed_srs_digest.as_ref().map(check_srs_digest);
    let proof_verify_start = Instant::now();
    let mut proof_results: Vec<Result<PreviousProof, ProofVerificationError>> =
        Vec::with_capacity(buffered_changes.len());
    if commitment_root.is_empty() {
        // No commitment: nothing to verify against.
    } else if matches!(srs_matches, Some(Ok(()))) {
        for bc in &buffered_changes {
            proof_results.push(verify_change_proof(
                &commitment_root,
                &prev_commitment_root,
                &ProofFields {
                    change_type: bc.change_type,
                    id_hash: &bc.id_hash,
                    content_hash: &bc.content_hash,
                    prev_proof: &bc.prev_proof,
                    prev_value: &bc.prev_value,
                    curr_proof: &bc.curr_proof,
                },
            ));
        }
    }
    let proofs_checked = !proof_results.is_empty();
    let proof_verify_elapsed = proof_verify_start.elapsed();

    // -- RFC-0018: reference evidence — digest, sources, routes --
    //
    // The digest is not on the wire: it is recomputed from the disclosed
    // evidence (all zero when none) and fed into the commitment signature
    // below, so a swapped evidence set fails the signature. Chains are
    // resolved once per leaf hash — from `--reference-cert` files first,
    // then the provider's retrieval endpoint — and every disclosed route is
    // rebuilt with the enclave's arithmetic.
    let reference_start = Instant::now();
    let changes_carry_routes = buffered_changes
        .iter()
        .any(|c| c.reference.as_ref().is_some_and(|r| !r.route.is_empty()));
    let signed_evidence_digest = evidence_digest(reference_evidence.as_ref());
    let evidence_digest_check = verify_reference_evidence_digest(
        reference_evidence.as_ref(),
        &signed_evidence_digest,
        changes_carry_routes,
    );
    let mut chain_fetch_errors: Vec<String> = Vec::new();
    if let Some(evidence) = reference_evidence.as_ref() {
        if let Some(base) = reference_inputs.certs_url.as_deref() {
            let http = reqwest::Client::new();
            for source in evidence.sources() {
                if reference_chains.contains_key(&source.leaf_sha256) {
                    continue; // memoized: one fetch per leaf
                }
                match fetch_reference_chain(&http, base, &source.leaf_sha256).await {
                    Ok(Some(chain)) => {
                        reference_chains.insert(source.leaf_sha256, chain);
                    }
                    Ok(None) => chain_fetch_errors.push(format!(
                        "leaf {}: not observed by this provider (404)",
                        hex::encode(source.leaf_sha256)
                    )),
                    Err(e) => chain_fetch_errors.push(e),
                }
            }
        }
    }
    let source_policy = registry
        .source_policy()
        .expect("registry validated on load");
    let source_report = match (reference_evidence.as_ref(), runtime_manifest.as_ref()) {
        (Some(evidence), Some(m)) => Some(verify_reference_sources(
            evidence,
            &m.fields(),
            &reference_chains,
            &reference_roots,
            &source_policy,
        )),
        _ => None,
    };
    let verified_keys = source_report
        .as_ref()
        .map(SourceReport::verified_keys)
        .unwrap_or_default();
    let route_results: Vec<Option<Result<Deviation, String>>> = buffered_changes
        .iter()
        .map(|bc| {
            let r = bc.reference.as_ref()?;
            if r.route.is_empty() {
                return None;
            }
            let (Some(evidence), Some(m)) =
                (reference_evidence.as_ref(), runtime_manifest.as_ref())
            else {
                return Some(Err(
                    "no reference evidence or manifest to resolve the route in".into(),
                ));
            };
            Some(
                verify_reference_route(
                    &RouteFields {
                        route: &r.route,
                        from: r.from,
                        to: r.to,
                        service_rate: money_to_decimal(r.service_units, r.service_atto),
                        has_settlement_amount: r.has_settlement_amount,
                        posted: r.posted,
                        settlement_day: r.settlement_day,
                    },
                    evidence,
                    &verified_keys,
                    &m.fields(),
                )
                .map_err(|e| e.to_string()),
            )
        })
        .collect();
    let reference_elapsed = reference_start.elapsed();

    // -- Print table with SIG column --

    let mut table = Table::new(
        "{:>}  {:<}  {:<}  {:<}  {:>}  {:<}  {:<}  {:<}  {:<}  {:>}  {:<}  {:<}  {:<}  {:<}",
    );
    table.add_row(
        Row::new()
            .with_cell("#")
            .with_cell("CHANGE")
            .with_cell("ID")
            .with_cell("BANK_ID")
            .with_cell("AMOUNT")
            .with_cell("STATUS")
            .with_cell("INITIATED")
            .with_cell("SETTLED")
            .with_cell("CONS")
            .with_cell("PROOF")
            .with_cell("NAME")
            .with_cell("SIG")
            .with_cell("PRF")
            .with_cell("REF"),
    );

    for (i, row) in display_rows.iter().enumerate() {
        let sig_icon = if sig_results.get(i).copied().unwrap_or(false) {
            "\u{2713}" // ✓
        } else {
            "\u{2717}" // ✗
        };
        let proof_icon = match proof_results.get(i) {
            Some(Ok(_)) => "\u{2713}",  // ✓
            Some(Err(_)) => "\u{2717}", // ✗
            None => "-",                // not checked
        };
        let tx_type = if row.is_consumption { "\u{2713}" } else { "" };
        // RFC-0018: the recomputed deviation of the change's rate from its
        // central-bank reference, a warning sign on a breach.
        let ref_cell = match route_results.get(i) {
            Some(Some(Ok(d))) if d.breach => format!("\u{26a0} {}bps", d.deviation_bps),
            Some(Some(Ok(d))) => format!("{}bps", d.deviation_bps),
            Some(Some(Err(_))) => "\u{2717}".to_string(),
            _ => "-".to_string(),
        };

        table.add_row(
            Row::new()
                .with_cell(row.count)
                .with_cell(row.change_label)
                .with_cell(&row.id_display)
                .with_cell(&row.bank_identifier)
                .with_cell(&row.amount_str)
                .with_cell(row.status)
                .with_cell(&row.init_date)
                .with_cell(&row.settle_date)
                .with_cell(tx_type)
                .with_cell(&row.proof_str)
                .with_cell(&row.name)
                .with_cell(sig_icon)
                .with_cell(proof_icon)
                .with_cell(&ref_cell),
        );
    }

    print!("{table}");
    eprintln!("--- Stream complete: {count} change(s) ---");

    let mut source_policy_failed = false;

    // RFC-0012: continuity against what the caller last accepted, decided
    // once for both shapes of the stream (with and without a commitment).
    let commitment_received = !commitment_root.is_empty();
    let continuity = continuity_verdict(
        after_head.as_ref(),
        commitment_received.then_some((commitment_sequence, prev_commitment_root.as_slice())),
        require_production,
    );
    if continuity.is_err() {
        source_policy_failed = true;
    }

    if commitment_received {
        eprintln!();
        eprintln!("--- Sync Commitment (RFC-0003 / RFC-0010) ---");
        eprintln!("  Root:           {}", hex::encode(&commitment_root));
        eprintln!("  Prev root:      {}", hex::encode(&prev_commitment_root));
        eprintln!("  Transactions:   {commitment_tx_count}");
        eprintln!("  Sequence:       {commitment_sequence}");
        if let Some((after_seq, _)) = &after_head {
            if continuity.is_ok() {
                eprintln!("  Continuity:     follows #{after_seq} \u{2713}");
            } else {
                eprintln!(
                    "  Continuity:     does NOT follow #{after_seq} \u{2717} (sequence {commitment_sequence}, prev root {})",
                    hex::encode(&prev_commitment_root)
                );
            }
        }

        // RFC-0010: which SRS the proofs are under, and whether they hold.
        let srs_label = |d: &[u8; 32]| {
            if is_dev_srs(d) {
                format!("{} (DEVELOPMENT SRS, public trapdoor)", hex::encode(d))
            } else {
                hex::encode(d)
            }
        };
        eprintln!("  SRS loaded:     {}", srs_label(&loaded_srs_digest));
        match (disclosed_srs_digest.as_ref(), &srs_matches) {
            (Some(d), Some(Ok(()))) => {
                eprintln!("  SRS disclosed:  {} (matches) \u{2713}", srs_label(d));
                let ok = proof_results.iter().filter(|r| r.is_ok()).count();
                let absence = proof_results
                    .iter()
                    .filter(|r| matches!(r, Ok(PreviousProof::VerifiedAbsence)))
                    .count();
                let membership = proof_results
                    .iter()
                    .filter(|r| matches!(r, Ok(PreviousProof::VerifiedMembership)))
                    .count();
                let total = proof_results.len();
                let mark = if ok == total { "\u{2713}" } else { "\u{2717}" };
                // Every change's previous state is checked too: absence for
                // ADDED, the disclosed prev_value for MODIFIED / REMOVED.
                let previous: Vec<String> = [(absence, "absence"), (membership, "membership")]
                    .into_iter()
                    .filter(|(n, _)| *n > 0)
                    .map(|(n, kind)| format!("{n} {kind}"))
                    .collect();
                eprintln!(
                    "  Proofs:         {ok}/{total} verified against the root {mark}{}",
                    if previous.is_empty() {
                        String::new()
                    } else {
                        format!(" (previous-state proofs: {})", previous.join(", "))
                    }
                );
                for (i, r) in proof_results.iter().enumerate() {
                    if let Err(e) = r {
                        eprintln!("    - change #{}: {e}", i + 1);
                    }
                }
                if ok != total {
                    source_policy_failed = true;
                }
                // RFC-0011: every ADDED change can prove the key was absent
                // before; one that does not fails verification above
                // (`MissingPreviousProof`), whatever the policy flags say.
                let added_without_absence = proof_results
                    .iter()
                    .filter(|r| matches!(r, Err(ProofVerificationError::MissingPreviousProof)))
                    .count();
                if added_without_absence > 0 {
                    eprintln!(
                        "  Absence:        {added_without_absence} ADDED change(s) carry no \
                         previous-state absence proof \u{2717}"
                    );
                }
                let without_prev_value = proof_results
                    .iter()
                    .filter(|r| matches!(r, Err(ProofVerificationError::MissingPreviousValue)))
                    .count();
                if without_prev_value > 0 {
                    eprintln!(
                        "  Previous:       {without_prev_value} MODIFIED/REMOVED change(s) carry no \
                         prev_value for their previous-state proof \u{2717}"
                    );
                }
            }
            (Some(d), Some(Err(_))) => {
                eprintln!(
                    "  SRS disclosed:  {} (DIFFERS from the loaded SRS) \u{2717}",
                    srs_label(d)
                );
                eprintln!("  Proofs:         not checked; pass --srs with the prover's SRS");
                if require_production {
                    source_policy_failed = true;
                }
            }
            _ => {
                eprintln!("  SRS disclosed:  none (manifest not disclosed)");
                eprintln!("  Proofs:         not checked");
            }
        }
    } else if continuity.is_err() {
        // A stream that ends without a SyncCommitment was refused above
        // (--after or --require-production); say so where the commitment
        // would have been printed.
        eprintln!();
        eprintln!("--- Sync Commitment (RFC-0003 / RFC-0010) ---");
        eprintln!("  Root:           none (the stream ended without a SyncCommitment) \u{2717}");
    }

    // -- Verify attestation and print verification summary --

    let attestation_start = Instant::now();
    let mut attestation_ok = false;

    if let Some(pk) = enclave_public_key {
        eprintln!();
        eprintln!("--- Verification (RFC-0004 / RFC-0008) ---");

        // Signature summary.
        let verified = sig_results.iter().filter(|v| **v).count();
        let total = sig_results.len();
        if verified == total && total > 0 {
            eprintln!("  Signatures:     {verified}/{total} verified \u{2713}");
        } else {
            eprintln!("  Signatures:     {verified}/{total} verified \u{2717}");
            // A forged or missing signature is a rejection, whatever the
            // policy flags say.
            if total > 0 {
                source_policy_failed = true;
            }
        }

        // Runtime manifest: its digest is not on the wire; recompute it, then
        // apply the source policy. Everything below that binds the manifest
        // (identity report, commitment signature, registration) uses this
        // digest, so a swapped manifest fails all of them.
        let rm_digest: Option<[u8; 32]> = if let Some(m) = &runtime_manifest {
            let fields = m.fields();
            eprintln!(
                "  Manifest:       provider={} build={} base_url={} env={} jurisdiction={} scheme={} credential={} zero_key={}",
                m.provider,
                m.build_profile,
                if m.effective_base_url.is_empty() {
                    "-"
                } else {
                    &m.effective_base_url
                },
                m.provider_environment,
                if m.jurisdiction.is_empty() {
                    "-"
                } else {
                    &m.jurisdiction
                },
                m.bank_identifier_scheme,
                if m.credential_id.is_empty() {
                    "-"
                } else {
                    &m.credential_id
                },
                m.sealing_key_is_zero,
            );
            if !m.peer_measurements.is_empty() {
                eprintln!(
                    "    peer admission: {}",
                    m.peer_measurements
                        .iter()
                        .map(hex::encode)
                        .collect::<Vec<_>>()
                        .join(", ")
                );
            }
            eprintln!(
                "    upstream pins:  {}",
                if m.upstream_pins.is_empty() {
                    "none (platform root store)".to_string()
                } else {
                    m.upstream_pins
                        .iter()
                        .map(hex::encode)
                        .collect::<Vec<_>>()
                        .join(", ")
                }
            );
            // RFC-0018: the rate service and the reference policy.
            eprintln!(
                "    rate service:   {} (CA pins: {})",
                if m.exchange_rate_endpoint.is_empty() {
                    "-"
                } else {
                    &m.exchange_rate_endpoint
                },
                if m.exchange_rate_pins.is_empty() {
                    "none, plaintext or platform root store".to_string()
                } else {
                    m.exchange_rate_pins
                        .iter()
                        .map(hex::encode)
                        .collect::<Vec<_>>()
                        .join(", ")
                }
            );
            eprintln!(
                "    reference:      {}; tolerance {} bps; mode {}",
                if m.reference_sources.is_empty() {
                    "disabled (no source enabled)".to_string()
                } else {
                    m.reference_sources
                        .iter()
                        .map(|(k, h)| format!("{k}@{h}"))
                        .collect::<Vec<_>>()
                        .join(", ")
                },
                m.max_deviation_bps,
                match m.reference_mode {
                    REFERENCE_MODE_WARN => "warn".to_string(),
                    REFERENCE_MODE_REFUSE => "refuse".to_string(),
                    other => format!("unknown ({other})"),
                }
            );
            // RFC-0020: the fingerprint epoch calendar.
            eprintln!(
                "    fp calendar:    genesis {}; day {} s",
                m.fingerprint_genesis_secs, m.fingerprint_day_secs
            );
            match source_policy.evaluate(&fields) {
                Ok(()) if require_production => eprintln!("  Source policy:  production \u{2713}"),
                Ok(()) => {
                    eprintln!("  Source policy:  permissive (pass --require-production to enforce)")
                }
                Err(violations) => {
                    source_policy_failed = true;
                    eprintln!("  Source policy:  REJECTED \u{2717}");
                    for v in violations {
                        eprintln!("    - {v}");
                    }
                }
            }
            match manifest_digest(&fields) {
                Ok(rm) => Some(rm),
                Err(e) => {
                    eprintln!("  Manifest:       REJECTED \u{2717} ({e})");
                    source_policy_failed = true;
                    None
                }
            }
        } else {
            eprintln!("  Manifest:       not disclosed \u{2717}");
            source_policy_failed = true;
            None
        };

        // Commitment signature over the session-level facts.
        if let (Some(rm), Some(cs), Some(ts)) =
            (&rm_digest, &commitment_signature, sync_timestamp_secs)
        {
            let fields = CommitmentFields {
                prev_commitment_root: &prev_commitment_root,
                commitment_root: &commitment_root,
                next_cursor: &next_cursor,
                transaction_count: commitment_tx_count,
                sync_timestamp_secs: ts,
                rm_digest: rm,
                sequence: commitment_sequence,
                evidence_digest: &signed_evidence_digest,
            };
            match verify_commitment_signature(&consent_id, &account_id, &fields, cs, &pk) {
                Ok(()) => eprintln!(
                    "  Commitment sig: roots + cursor + count + time + manifest + sequence + evidence verified \u{2713}"
                ),
                Err(e) => {
                    eprintln!("  Commitment sig: FAILED \u{2717} ({e})");
                    source_policy_failed = true;
                }
            }
        } else {
            source_policy_failed = true;
            if commitment_signature.is_none() {
                eprintln!("  Commitment sig: not disclosed \u{2717}");
            }
            if sync_timestamp_secs.is_none() {
                eprintln!("  Sync time:      not disclosed \u{2717}");
            }
            if commitment_signature.is_some() {
                let missing: Vec<&str> = [
                    (rm_digest.is_none(), "manifest"),
                    (sync_timestamp_secs.is_none(), "sync time"),
                ]
                .into_iter()
                .filter_map(|(missing, input)| missing.then_some(input))
                .collect();
                eprintln!(
                    "  Commitment sig: not checked (no {})",
                    missing.join(", no ")
                );
            }
        }

        // RFC-0018: the reference evidence — what the digest under the
        // signature above stands for, the banks' certificates, the routes.
        if let Some(e) = &reference_evidence_error {
            eprintln!("  Evidence:       REJECTED \u{2717} ({e})");
            source_policy_failed = true;
        }
        match (&evidence_digest_check, reference_evidence.as_ref()) {
            (Ok(()), Some(evidence)) => {
                eprintln!(
                    "  Evidence:       {} source(s), {} row(s), digest {} \u{2713}",
                    evidence.sources().len(),
                    evidence.rows().len(),
                    hex::encode(&signed_evidence_digest[..8]),
                );
            }
            (Ok(()), None) => {
                eprintln!("  Evidence:       none (no reference used; zero digest signed)")
            }
            (Err(e), _) => {
                eprintln!("  Evidence:       REJECTED \u{2717} ({e})");
                source_policy_failed = true;
            }
        }
        for e in &chain_fetch_errors {
            eprintln!("    chain fetch:    {e}");
        }
        if let Some(report) = &source_report {
            let mut unresolved = false;
            for v in &report.verdicts {
                let when = chrono::DateTime::from_timestamp(v.source.observed_at_secs, 0)
                    .map(|t| t.format("%Y-%m-%d %H:%M:%SZ").to_string())
                    .unwrap_or_else(|| v.source.observed_at_secs.to_string());
                match &v.result {
                    Ok(()) => eprintln!(
                        "  Source:         {}@{} leaf {} observed {} \u{2713}",
                        v.source.source_key,
                        v.source.host,
                        hex::encode(&v.source.leaf_sha256[..8]),
                        when,
                    ),
                    Err(e) => {
                        unresolved |= matches!(e, ChainError::ChainUnavailable { .. });
                        eprintln!(
                            "  Source:         {}@{} leaf {} observed {} \u{2717} ({e})",
                            v.source.source_key,
                            v.source.host,
                            hex::encode(&v.source.leaf_sha256[..8]),
                            when,
                        );
                    }
                }
            }
            if !report.all_verified() {
                if unresolved && reference_inputs.certs_url.is_none() {
                    eprintln!(
                        "    (pass --reference-certs-url http://<management host:port> or \
                         --reference-cert <pem> to resolve the leaf hashes)"
                    );
                }
                if require_production {
                    source_policy_failed = true;
                } else {
                    eprintln!("    (a source that did not verify is a rejection under --require-production)");
                }
            }
        }
        let checked = route_results.iter().flatten().count();
        if checked > 0 {
            let ok = route_results.iter().flatten().filter(|r| r.is_ok()).count();
            let breaches = route_results
                .iter()
                .flatten()
                .filter(|r| matches!(r, Ok(d) if d.breach))
                .count();
            let mark = if ok == checked {
                "\u{2713}"
            } else {
                "\u{2717}"
            };
            eprintln!(
                "  Routes:         {ok}/{checked} recomputed from the disclosed rows {mark}{}",
                if breaches > 0 {
                    format!(" ({breaches} over tolerance, reported)")
                } else {
                    String::new()
                }
            );
            for (i, r) in route_results.iter().enumerate() {
                match r {
                    Some(Err(e)) => eprintln!("    - change #{}: {e}", i + 1),
                    Some(Ok(d)) if d.breach => {
                        let bc = &buffered_changes[i];
                        let (from, to) = bc
                            .reference
                            .as_ref()
                            .map(|r| (currency_name(r.from), currency_name(r.to)))
                            .unwrap_or_default();
                        eprintln!(
                            "    - change #{}: {from}/{to} deviates {} bps from reference {} over {} hop(s)",
                            i + 1,
                            d.deviation_bps,
                            d.reference.normalize(),
                            d.route_len,
                        );
                    }
                    _ => {}
                }
            }
            // A route that does not resolve, or a breach under refuse, is
            // the enclave contradicting itself: a rejection whatever the
            // policy flags say.
            if ok != checked {
                source_policy_failed = true;
            }
        }
        let skipped: Vec<(&'static str, usize)> = {
            let mut counts: std::collections::BTreeMap<&'static str, usize> =
                std::collections::BTreeMap::new();
            for bc in &buffered_changes {
                if let Some(r) = &bc.reference {
                    if r.route.is_empty() {
                        *counts
                            .entry(reference_skip_label(r.skip_reason))
                            .or_insert(0) += 1;
                    }
                }
            }
            counts.into_iter().collect()
        };
        if !skipped.is_empty() {
            eprintln!(
                "  Unreferenced:   {}",
                skipped
                    .iter()
                    .map(|(label, n)| format!("{n} {label}"))
                    .collect::<Vec<_>>()
                    .join(", ")
            );
        }

        // Platform attestation. The measurement comes out of the verified
        // document, never off the wire; the identity binding of `pk` and the
        // manifest digest is checked inside.
        let mut verified_measurement: Option<Vec<u8>> = None;
        if let (Some(ref report_bytes), Some(ref version), Some(ref rm), Some(platform)) = (
            &attestation_report,
            &attestation_enclave_type_version,
            &rm_digest,
            attestation_platform,
        ) {
            let enclave_label = attestation_enclave_type_id.as_deref().unwrap_or("unknown");

            if platform == ProtoTeePlatform::TEE_PLATFORM_LOCAL {
                match verify_local_attestation(report_bytes, version, &pk, rm) {
                    Ok(summary) => {
                        attestation_ok = true;
                        eprintln!("  Attestation:    Local TEE COSE_Sign1 + identity binding verified \u{2713} (self-signed, no hardware root)");
                        eprintln!(
                            "  Measurement:    {enclave_label}@{version} {}",
                            hex::encode(&summary.measurement)
                        );
                        // RFC-0016: whose statement this is. A listed set of
                        // keys turns "some holder of a sealing key" into a
                        // party the verifier chose to trust.
                        eprintln!(
                            "  Local key:      {}{}",
                            hex::encode(&summary.signing_key),
                            if policy.local_attestation_keys.is_empty() {
                                " (any key accepted; list local_attestation_keys to pin)"
                            } else if policy.accepts_local_key(&summary.signing_key) {
                                " (listed in local_attestation_keys \u{2713})"
                            } else {
                                ""
                            }
                        );
                        // The Local profile runs through the same policy
                        // engine as hardware: honest flags of a software
                        // enclave (nothing enforced), no TCB, no chip, no
                        // CRL, its signing key.
                        let facts = bdp_sync_validator::ReportFacts {
                            measurement: &summary.measurement,
                            platform_tcb: &[],
                            policy_bits: bdp_sync_validator::PolicyBits {
                                debug_enabled: true,
                                migration_enabled: true,
                                smt_enabled: true,
                            },
                            vmpl: None,
                            chip_id: None,
                            cert_chip_id: None,
                            signing_key: None,
                            revocation: RevocationFacts::NotChecked,
                            local_signing_key: Some(&summary.signing_key),
                        };
                        if let Err(violations) = policy.evaluate(&facts) {
                            eprintln!("  Policy:         REJECTED \u{2717}");
                            for v in violations {
                                eprintln!("    - {v}");
                            }
                            source_policy_failed = true;
                        } else {
                            eprintln!("  Policy:         passed");
                        }
                        verified_measurement = Some(summary.measurement);
                    }
                    Err(e) => {
                        eprintln!("  Attestation:    FAILED \u{2717} ({e})");
                        source_policy_failed = true;
                    }
                }
                if require_production {
                    eprintln!(
                        "  Platform:       REJECTED \u{2717} Local profile is not a hardware TEE"
                    );
                    source_policy_failed = true;
                }
            } else if platform == ProtoTeePlatform::TEE_PLATFORM_AMD_SEV_SNP {
                let roots = SnpRoots::amd().expect("AMD root certificates ship with the verifier");
                match verify_snp_attestation_with_crls(
                    report_bytes,
                    &attestation_cert_chain,
                    &roots,
                    &pk,
                    rm,
                    &policy,
                    &amd_crls,
                ) {
                    Ok(summary) => {
                        attestation_ok = true;
                        eprintln!("  Attestation:    AMD SEV-SNP chain + report signature + identity binding verified \u{2713}");
                        eprintln!(
                            "  Measurement:    {enclave_label}@{version} {}",
                            hex::encode(&summary.measurement)
                        );
                        eprintln!(
                            "  Guest policy:   debug={} migration={} smt={}",
                            summary.policy_bits.debug_enabled,
                            summary.policy_bits.migration_enabled,
                            summary.policy_bits.smt_enabled
                        );
                        let tcb: Vec<String> = summary
                            .platform_tcb
                            .iter()
                            .map(|(n, v)| format!("{n}={v}"))
                            .collect();
                        eprintln!("  Reported TCB:   {}", tcb.join(" "));
                        // The chip id AMD certified (the VCEK's hwID) is the
                        // one revocation is judged on; the report's own field
                        // is zero when the host set MASK_CHIP_ID (RFC-0016).
                        match summary.cert_chip_id {
                            Some(hw_id) if hw_id == summary.chip_id => eprintln!(
                                "  Chip id:        {} (VCEK hwID \u{2713})",
                                hex::encode(hw_id)
                            ),
                            Some(hw_id) => eprintln!(
                                "  Chip id:        {} (VCEK hwID; the report says {})",
                                hex::encode(hw_id),
                                hex::encode(summary.chip_id)
                            ),
                            None => eprintln!(
                                "  Chip id:        {} (report only: the certificate carries no hwID)",
                                hex::encode(summary.chip_id)
                            ),
                        }
                        match &summary.revocation {
                            RevocationFacts::Checked { current } => {
                                eprintln!(
                                    "  Revocation:     CRL by the chain's ARK consulted \u{2713}{}",
                                    if *current {
                                        ""
                                    } else {
                                        " (past its next update: refresh it)"
                                    }
                                );
                            }
                            RevocationFacts::NotChecked => eprintln!(
                                "  Revocation:     not checked (no CRL for the chain's ARK; pass --amd-crl)"
                            ),
                            RevocationFacts::Revoked { .. } => {
                                unreachable!("a revoked chain fails the policy above")
                            }
                        }
                        verified_measurement = Some(summary.measurement);
                    }
                    Err(e) => {
                        eprintln!("  Attestation:    FAILED \u{2717} ({e})");
                        source_policy_failed = true;
                    }
                }
            } else {
                eprintln!(
                    "  Attestation:    {enclave_label}@{version} (platform verification not implemented)"
                );
                if require_production {
                    source_policy_failed = true;
                }
            }
        } else {
            eprintln!("  Attestation:    not available");
            if require_production {
                source_policy_failed = true;
            }
        }

        // Deployment registration: which operator stands behind this enclave.
        // It certifies the commitment's key and manifest digest and the
        // measurement the verified report carries.
        if let (Some(reg), Some(meas), Some(rm)) =
            (&deployment_registration, &verified_measurement, &rm_digest)
        {
            let fields = reg.fields(&pk, rm);
            // Which attester signed is established here; whether it is a
            // registered one is L2's AttestersRegistry's question, asked by
            // the transaction processor, not by this verifier.
            match verify_registration(&fields, &pk, meas, rm) {
                Ok(address) => {
                    eprintln!("  Registration:   certified by attester {address} \u{2713}")
                }
                Err(e) => {
                    eprintln!("  Registration:   REJECTED \u{2717} ({e})");
                    source_policy_failed = true;
                }
            }
        } else if deployment_registration.is_some() {
            eprintln!("  Registration:   present but the attestation did not verify, so it cannot be checked");
            source_policy_failed = true;
        } else {
            eprintln!("  Registration:   none (unregistered deployment)");
            if require_production {
                source_policy_failed = true;
            }
        }

        // RFC-0015: the sync's one settle_sig under the stream's enclave
        // key, over totals its seals must add up to, each seal's id
        // rederived from its own contents. Nothing is configured for this.
        // Whether each seal's committee key is the committee's key for its
        // epoch, and the handle signature under it, are L2's checks against
        // the committee's directory.
        if !disclosed_seals.is_empty() {
            // `None`: no manifest, so nothing to rebuild the signed message
            // with; the settlement is not checked.
            let check_settlement = |rm: &[u8; 32]| -> Result<(), String> {
                let Some(s) = disclosed_settlement.as_ref() else {
                    return Err("absent: nothing settles these seals".into());
                };
                let f_fold = decode_seal_fold(&s.f_fold)?;
                let expected_settlement_id = settlement_id(&s.context, commitment_sequence);
                if s.settlement_id != expected_settlement_id {
                    return Err("settlement_id is not this sync's".into());
                }
                if !disclosed_seals
                    .windows(2)
                    .all(|w| w[0].pool_epoch < w[1].pool_epoch)
                {
                    return Err("seals are not in strictly ascending pool order".into());
                }
                let mut folds = Vec::with_capacity(disclosed_seals.len());
                for seal in &disclosed_seals {
                    let fold = decode_seal_fold(&seal.f_fold)?;
                    let id = seal_id(
                        &s.context,
                        commitment_sequence,
                        seal.pool_epoch,
                        seal.count,
                        &fold,
                    );
                    if seal.seal_id != id {
                        return Err(format!(
                            "the seal of pool {} does not derive its seal_id from its contents",
                            seal.pool_epoch
                        ));
                    }
                    folds.push(fold);
                }
                let count = disclosed_seals
                    .iter()
                    .try_fold(0u64, |sum, seal| sum.checked_add(seal.count));
                if count != Some(s.count) || sum_folds(&folds) != f_fold {
                    return Err("the seals do not add up to the settlement's totals".into());
                }
                // RFC-0019: the settlement signs the day the request named;
                // any other is a provider defect.
                if s.worldwide_day != worldwide_day {
                    return Err(format!(
                        "the settlement is for day {}, the request named {worldwide_day}",
                        s.worldwide_day
                    ));
                }
                let fields = SettlementFields {
                    context: &s.context,
                    rm_digest: rm,
                    commitment_root: &commitment_root,
                    sequence: commitment_sequence,
                    currency: s.currency,
                    units: s.units,
                    atto: s.atto,
                    worldwide_day: s.worldwide_day,
                    count: s.count,
                    f_fold: &f_fold,
                };
                <&[u8; 64]>::try_from(s.settle_sig.as_slice())
                    .ok()
                    .filter(|sig| verify_settlement_signature(&fields, sig, &pk).is_ok())
                    .ok_or_else(|| "settle_sig FAILED".to_string())?;
                // RFC-0023: this request named no referrer, so the claim
                // states none.
                if !s.referrer.is_empty() {
                    return Err("the settlement names a referrer the request did not".into());
                }
                let claim = SettlementClaimFields {
                    context: &s.context,
                    settlement_id: &expected_settlement_id,
                    rm_digest: rm,
                    currency: s.currency,
                    units: s.units,
                    atto: s.atto,
                    worldwide_day: s.worldwide_day,
                    referrer: &NO_REFERRER,
                };
                <&[u8; 64]>::try_from(s.claim_sig.as_slice())
                    .ok()
                    .filter(|sig| verify_settlement_claim_signature(&claim, sig, &pk).is_ok())
                    .map(|_| ())
                    .ok_or_else(|| "claim_sig FAILED".to_string())
            };
            let settled = rm_digest.as_ref().map(check_settlement);
            let mut verified = 0usize;
            let mut unverifiable = 0usize;
            for (i, seal) in disclosed_seals.iter().enumerate() {
                eprintln!(
                    "  Seal #{}:        pool {}, committee key {} dst {}",
                    i + 1,
                    seal.pool_epoch,
                    hex::encode(&seal.fs_group_key[..seal.fs_group_key.len().min(8)]),
                    if seal.handle_dst.is_empty() {
                        "-"
                    } else {
                        &seal.handle_dst
                    },
                );
                // A key that is not a point verified no handle, so the
                // seal certifies nothing: a failure, not a seal this
                // verifier merely cannot judge.
                if let Err(why) = decode_committee_key(&seal.fs_group_key) {
                    eprintln!("  Seal #{}:        {why} \u{2717}", i + 1);
                    continue;
                }
                match &settled {
                    None => unverifiable += 1,
                    Some(Ok(())) => verified += 1,
                    Some(Err(_)) => {}
                }
            }
            match &settled {
                None => eprintln!("  Settlement:     no manifest, not checked"),
                Some(Ok(())) => {
                    if let Some(s) = &disclosed_settlement {
                        eprintln!(
                            "  Settlement:     {} claimed record(s) in {} pool(s), {} units of {} on day {}, ctx {} \u{2713}",
                            s.count,
                            disclosed_seals.len(),
                            s.units,
                            s.currency,
                            s.worldwide_day,
                            hex::encode(s.context),
                        );
                    }
                }
                Some(Err(why)) => eprintln!("  Settlement:     {why} \u{2717}"),
            }
            let total = disclosed_seals.len();
            let (mark, reject_under_production) = seal_summary(verified, unverifiable, total);
            eprintln!(
                "  Seals:          {verified}/{total} settled under the enclave key {mark}{}",
                if unverifiable > 0 {
                    format!(" ({unverifiable} not verifiable)")
                } else {
                    String::new()
                }
            );
            if mark == SEAL_MARK_FAILED || (require_production && reject_under_production) {
                source_policy_failed = true;
            }
        }

        // Enclave public key display.
        eprintln!("  Enclave key:    {}", hex::encode(pk));
    } else if commitment_received {
        eprintln!("  Enclave key:    not disclosed (unattested stream) \u{2717}");
        source_policy_failed = true;
    } else {
        eprintln!("  Enclave key:    none (no SyncCommitment, nothing verified)");
    }
    let attestation_elapsed = attestation_start.elapsed();
    let total_elapsed = rpc_start.elapsed();

    // -- Timing summary --
    eprintln!();
    eprintln!("--- Timing ---");
    eprintln!("  RPC connect:          {:>8.2?}", rpc_connect_elapsed);
    if let Some(ttfc) = time_first_change {
        eprintln!("  First change:         {:>8.2?}", ttfc);
    }
    eprintln!("  Stream (all changes): {:>8.2?}", stream_elapsed);
    eprintln!("  Hashing ({count} tx):     {:>8.2?}", hash_duration);
    eprintln!("  Sig verify ({count} tx):  {:>8.2?}", sig_verify_elapsed);
    eprintln!("  SRS load:             {:>8.2?}", srs_load_elapsed);
    if proofs_checked {
        eprintln!("  Proof verify ({count} tx):{:>8.2?}", proof_verify_elapsed);
    }
    if attestation_ok {
        eprintln!("  Attestation verify:   {:>8.2?}", attestation_elapsed);
    }
    if reference_evidence.is_some() {
        eprintln!("  Reference verify:     {:>8.2?}", reference_elapsed);
    }
    eprintln!("  ─────────────────────────────");
    eprintln!("  Total:                {:>8.2?}", total_elapsed);

    if !next_cursor.is_empty() {
        eprintln!();
        eprintln!("Next cursor:");
        println!("{next_cursor}");
    }

    if source_policy_failed {
        eprintln!();
        eprintln!("Rejected: the stream does not satisfy the requested policy (see the verification summary).");
        std::process::exit(1);
    }
}

/// Every seal verified.
const SEAL_MARK_OK: &str = "\u{2713}";
/// A seal this verifier could not check: the stream disclosed no runtime
/// manifest, whose digest the signature covers.
const SEAL_MARK_UNVERIFIABLE: &str = "?";
/// A seal whose committee key is not a point, or whose settlement did not
/// verify: absent, ids that do not rederive, sums that do not add up, or a
/// `settle_sig` that does not verify.
const SEAL_MARK_FAILED: &str = "\u{2717}";

/// The mark for the seal summary line and whether the stream is rejected
/// under `--require-production` (RFC-0015).
///
/// A seal nobody could check has not verified: the tick is only for a
/// stream whose every seal is settled by a settlement that verified, `?` is
/// for one this verifier lacks the manifest to judge, and `✗` for one that
/// failed — a settlement that did not verify, or a committee key that is
/// not a point — which is a rejection for any verifier, production or not.
fn seal_summary(verified: usize, unverifiable: usize, total: usize) -> (&'static str, bool) {
    let failed = total.saturating_sub(verified + unverifiable);
    if failed > 0 {
        (SEAL_MARK_FAILED, true)
    } else if unverifiable > 0 {
        (SEAL_MARK_UNVERIFIABLE, true)
    } else {
        (SEAL_MARK_OK, false)
    }
}

/// Format a byte size for display (e.g. "128B", "1.2K")
fn format_byte_size(bytes: usize) -> String {
    if bytes < 1024 {
        format!("{bytes}B")
    } else {
        // A display helper rounded to one decimal; losing precision here is
        // the whole point of the format.
        #[expect(
            clippy::cast_precision_loss,
            reason = "human-readable size, rendered to one decimal place"
        )]
        let kib = bytes as f64 / 1024.0;
        format!("{kib:.1}K")
    }
}

// ── Helpers ─────────────────────────────────────────────────────────────────

fn parse_timestamp(s: &str) -> Result<i64, String> {
    if s == "now" {
        return Ok(chrono::Utc::now().timestamp());
    }

    // Relative time: -30d, -2w, -6h, -90m
    if let Some(rest) = s.strip_prefix('-') {
        if let Some(num) = rest.strip_suffix('d') {
            let days: i64 = num
                .parse()
                .map_err(|_| format!("invalid relative days: '{s}'"))?;
            return Ok((chrono::Utc::now() - chrono::Duration::days(days)).timestamp());
        }
        if let Some(num) = rest.strip_suffix('w') {
            let weeks: i64 = num
                .parse()
                .map_err(|_| format!("invalid relative weeks: '{s}'"))?;
            return Ok((chrono::Utc::now() - chrono::Duration::weeks(weeks)).timestamp());
        }
        if let Some(num) = rest.strip_suffix('h') {
            let hours: i64 = num
                .parse()
                .map_err(|_| format!("invalid relative hours: '{s}'"))?;
            return Ok((chrono::Utc::now() - chrono::Duration::hours(hours)).timestamp());
        }
        if let Some(num) = rest.strip_suffix('m') {
            let mins: i64 = num
                .parse()
                .map_err(|_| format!("invalid relative minutes: '{s}'"))?;
            return Ok((chrono::Utc::now() - chrono::Duration::minutes(mins)).timestamp());
        }
    }

    // Try epoch seconds
    if let Ok(epoch) = s.parse::<i64>() {
        return Ok(epoch);
    }

    // Try date formats: DD.MM.YYYY or YYYY-MM-DD
    let naive = chrono::NaiveDate::parse_from_str(s, "%d.%m.%Y")
        .or_else(|_| chrono::NaiveDate::parse_from_str(s, "%Y-%m-%d"))
        .map_err(|_| {
            format!("invalid timestamp: expected epoch seconds, 'now', -Nd/-Nw/-Nh/-Nm, DD.MM.YYYY, or YYYY-MM-DD, got '{s}'")
        })?;

    Ok(naive
        .and_hms_opt(0, 0, 0)
        .expect("midnight is a valid time on every date")
        .and_utc()
        .timestamp())
}

fn format_timestamp(ts: &Timestamp) -> String {
    // protobuf Timestamp.nanos is i32 and must be 0..=999_999_999; anything
    // else is malformed, and falls through to the seconds-only rendering the
    // unwrap_or_else already provides.
    u32::try_from(ts.nanos)
        .ok()
        .and_then(|nanos| chrono::DateTime::from_timestamp(ts.seconds, nanos))
        .map(|d| d.format("%Y-%m-%d %H:%M:%S UTC").to_string())
        .unwrap_or_else(|| format!("{}s", ts.seconds))
}

fn format_opt_timestamp(ts: &Option<Timestamp>) -> String {
    ts.as_ref()
        .map(format_timestamp)
        .unwrap_or_else(|| "N/A".to_string())
}

fn format_status(status: ConsentStatus) -> &'static str {
    match status {
        s if s == ConsentStatus::CONSENT_STATUS_PENDING => "PENDING",
        s if s == ConsentStatus::CONSENT_STATUS_ACTIVE => "ACTIVE",
        s if s == ConsentStatus::CONSENT_STATUS_REVOKED => "REVOKED",
        s if s == ConsentStatus::CONSENT_STATUS_EXPIRED => "EXPIRED",
        s if s == ConsentStatus::CONSENT_STATUS_ERROR => "ERROR",
        s if s == ConsentStatus::CONSENT_STATUS_REAUTHORIZATION_REQUIRED => {
            "REAUTHORIZATION_REQUIRED"
        }
        _ => "UNSPECIFIED",
    }
}

fn format_feature(feature: ProtoConsentFeature) -> &'static str {
    match feature {
        f if f == ProtoConsentFeature::CONSENT_FEATURE_EXTENSION => "EXTENSION",
        _ => "UNKNOWN",
    }
}

fn format_error_code(code: ConsentErrorCode) -> &'static str {
    match code {
        c if c == ConsentErrorCode::CONSENT_ERROR_CODE_UNKNOWN => "UNKNOWN",
        c if c == ConsentErrorCode::CONSENT_ERROR_CODE_URL_EXPIRED => "URL_EXPIRED",
        c if c == ConsentErrorCode::CONSENT_ERROR_CODE_UNEXPECTED_BANK => "UNEXPECTED_BANK",
        c if c == ConsentErrorCode::CONSENT_ERROR_CODE_PROVIDER_ERROR => "PROVIDER_ERROR",
        c if c == ConsentErrorCode::CONSENT_ERROR_CODE_USER_ACTION_REQUIRED => {
            "USER_ACTION_REQUIRED"
        }
        _ => "UNSPECIFIED",
    }
}

fn print_consent(consent: &Consent) {
    eprintln!("  Consent ID:   {}", consent.consent_id);
    eprintln!("  Institution ID: {}", consent.institution_id);
    eprintln!("  Installation ID: {}", consent.installation_id);
    eprintln!("  Status:       {}", format_status(consent.status));
    eprintln!("  Redirect URL: {}", consent.redirect_url);
    if !consent.features.is_empty() {
        let feature_strs: Vec<&str> = consent
            .features
            .iter()
            .map(|f| format_feature(*f))
            .collect();
        eprintln!("  Features:     {}", feature_strs.join(", "));
    }
    if let Some(details) = &consent.integration_details {
        print_integration_details(details);
    }
}

fn print_integration_details(details: &ConsentIntegrationDetails) {
    if let Some(code) = details.error_code {
        eprintln!("  Error Code:   {}", format_error_code(code));
    }
    if let Some(ref detail) = details.error_detail {
        eprintln!("  Error Detail: {}", detail);
    }
    eprintln!(
        "  Last Successful Update: {}",
        format_opt_timestamp(&details.last_successful_transactions_update)
    );
    eprintln!(
        "  Last Failed Update:     {}",
        format_opt_timestamp(&details.last_failed_transactions_update)
    );
}

/// Prints a structured gRPC error, extracting typed details from the
/// `grpc-status-details-bin` trailer when available.
///
/// The server packs the typed error detail as the `google.protobuf.Any` of a
/// `google.rpc.Status` in `Status::details()`. This function decodes it,
/// matches on the `type_url`, and prints the domain-specific fields.
fn print_grpc_error(status: &volo_grpc::Status) {
    eprintln!(
        "gRPC error: {} ({})",
        status.message(),
        format_grpc_code(status.code())
    );

    let Some(any) = status_detail(status) else {
        return;
    };

    let type_url: &str = &any.type_url;
    let value = pilota::Bytes::from(any.value);

    // Match on the type_url and decode the typed error detail.
    if type_url == ConsentNotFoundError::type_url() {
        if let Ok(err) = ConsentNotFoundError::decode(value) {
            eprintln!("  Error:      ConsentNotFound");
            eprintln!("  Consent ID: {}", err.consent_id);
        }
    } else if type_url == PendingConsentExists::type_url() {
        if let Ok(err) = PendingConsentExists::decode(value) {
            eprintln!("  Error:       PendingConsentExists");
            eprintln!("  Installation ID: {}", err.installation_id);
            eprintln!("  Institution ID: {}", err.institution_id);
        }
    } else if type_url == InvalidConsentStatus::type_url() {
        if let Ok(err) = InvalidConsentStatus::decode(value) {
            eprintln!("  Error:      InvalidConsentStatus");
            eprintln!("  Consent ID: {}", err.consent_id);
        }
    } else if type_url == ReauthorizationRequired::type_url() {
        if let Ok(err) = ReauthorizationRequired::decode(value) {
            eprintln!("  Error:      ReauthorizationRequired");
            eprintln!("  Consent ID: {}", err.consent_id);
        }
    } else if type_url == InvalidRequestError::type_url() {
        if let Ok(err) = InvalidRequestError::decode(value) {
            eprintln!("  Error:   InvalidRequest");
            eprintln!("  Detail:  {}", err.message);
        }
    } else if type_url == OperationNotSupportedError::type_url() {
        if let Ok(err) = OperationNotSupportedError::decode(value) {
            eprintln!("  Error:   OperationNotSupported");
            eprintln!("  Detail:  {}", err.message);
        }
    } else if type_url == ConsentFeatureNotSupportedError::type_url() {
        if let Ok(err) = ConsentFeatureNotSupportedError::decode(value) {
            eprintln!("  Error:      ConsentFeatureNotSupported");
            eprintln!("  Consent ID: {}", err.consent_id);
            eprintln!("  Feature:    {}", err.feature);
        }
    } else {
        eprintln!("  Detail type: {type_url}");
    }
}

fn format_grpc_code(code: volo_grpc::Code) -> &'static str {
    match code {
        volo_grpc::Code::Ok => "OK",
        volo_grpc::Code::Cancelled => "CANCELLED",
        volo_grpc::Code::Unknown => "UNKNOWN",
        volo_grpc::Code::InvalidArgument => "INVALID_ARGUMENT",
        volo_grpc::Code::DeadlineExceeded => "DEADLINE_EXCEEDED",
        volo_grpc::Code::NotFound => "NOT_FOUND",
        volo_grpc::Code::AlreadyExists => "ALREADY_EXISTS",
        volo_grpc::Code::PermissionDenied => "PERMISSION_DENIED",
        volo_grpc::Code::ResourceExhausted => "RESOURCE_EXHAUSTED",
        volo_grpc::Code::FailedPrecondition => "FAILED_PRECONDITION",
        volo_grpc::Code::Aborted => "ABORTED",
        volo_grpc::Code::OutOfRange => "OUT_OF_RANGE",
        volo_grpc::Code::Unimplemented => "UNIMPLEMENTED",
        volo_grpc::Code::Internal => "INTERNAL",
        volo_grpc::Code::Unavailable => "UNAVAILABLE",
        volo_grpc::Code::DataLoss => "DATA_LOSS",
        volo_grpc::Code::Unauthenticated => "UNAUTHENTICATED",
    }
}

#[cfg(test)]
mod attestation_policy_tests {
    use super::attestation_policy;
    use bdp_sync_validator::VerifierRegistry;

    /// A withdrawn 48-byte launch measurement, and one still in service.
    fn withdrawn() -> String {
        "8c".repeat(48)
    }
    fn current() -> String {
        "7b".repeat(48)
    }

    fn registry() -> VerifierRegistry {
        VerifierRegistry::from_json(&format!(
            r#"{{ "measurements": [ {{ "measurement": "{}" }} ],
                  "revoked_measurements": [ "{}" ] }}"#,
            current(),
            withdrawn()
        ))
        .expect("fixture registry")
    }

    /// The registry's own measurements still reach the policy.
    #[test]
    fn test_a_measurement_flag_extends_the_registry() {
        let extra = "1a".repeat(48);
        let policy = attestation_policy(false, std::slice::from_ref(&extra), &[], &registry())
            .expect("an unrelated measurement is accepted");
        assert!(policy
            .accepted_measurements
            .contains(&hex::decode(current()).unwrap()));
        assert!(policy
            .accepted_measurements
            .contains(&hex::decode(&extra).unwrap()));
    }

    /// RFC-0016: `--accept-measurement` must not be the way around a
    /// withdrawal — with or without `0x`, in either case.
    #[test]
    fn test_a_revoked_measurement_cannot_be_re_admitted_by_flag() {
        for written in [
            withdrawn(),
            format!("0x{}", withdrawn()),
            withdrawn().to_uppercase(),
        ] {
            let err = attestation_policy(true, std::slice::from_ref(&written), &[], &registry())
                .expect_err("a revoked measurement must be refused");
            assert!(err.contains("revokes this measurement"), "{written}: {err}");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Lower case and upper case carry no checksum; mixed case must be
    /// the EIP-55 spelling of the bytes.
    #[test]
    fn test_parse_address_checks_an_eip55_checksum_when_the_case_is_mixed() {
        let checksummed = "0xf39Fd6e51aad88F6F4ce6aB8827279cffFb92266";
        let bytes = parse_address(checksummed).expect("checksummed");
        assert_eq!(parse_address(&checksummed.to_lowercase()), Ok(bytes));
        assert_eq!(
            parse_address(&format!("0X{}", checksummed[2..].to_uppercase())),
            Ok(bytes)
        );
        // The prefix carries no checksum: the same mixed-case digits pass
        // bare and behind `0X`, both of which the parser accepts.
        assert_eq!(parse_address(&checksummed[2..]), Ok(bytes));
        assert_eq!(
            parse_address(&format!("0X{}", &checksummed[2..])),
            Ok(bytes)
        );
        // One flipped digit under mixed case.
        let flipped = "0xf39Fd6e51aad88F6F4ce6aB8827279cffFb92267";
        let err = parse_address(flipped).expect_err("bad checksum");
        assert!(err.contains("EIP-55"), "{err}");
        assert!(parse_address(&flipped[2..]).is_err(), "bare hex too");
        assert!(parse_address("0x1234").is_err());
    }

    /// `--registry` defaults to a published registry address, which the
    /// docs and the chain's own tools spell with `to_checksum`, and
    /// `parse_address` checks that spelling: the two have to agree, or an
    /// operator passing the default back is refused over it.
    #[test]
    fn test_the_registry_defaults_pass_their_own_checksum_check() {
        for published in [
            pso_chain_abi::addresses::ENCLAVE_REGISTRY,
            pso_chain_abi::addresses::FS_EPOCH_REGISTRY,
        ] {
            assert_eq!(
                parse_address(&published.to_checksum(None)),
                Ok(published),
                "a default --registry spelling must parse back to its bytes"
            );
        }
    }

    /// The L2 argument definitions, as clap resolves them: `--registry`
    /// defaults to the published predeploy, `--chain-id` is required, and
    /// `retire` takes exactly one of its two key sources — the pairing
    /// the command's `(None, None)` arm relies on. `debug_assert` catches
    /// a definition clap would reject at runtime.
    #[test]
    fn test_the_attester_retire_arguments_resolve_as_defined() {
        use clap::CommandFactory;

        Cli::command().debug_assert();
        let pk = "00".repeat(32);
        let base = [
            "cli",
            "attester",
            "retire",
            "--rpc",
            "http://l2.invalid",
            "--key",
            "attester.seed",
        ];
        let parse = |extra: &[&str]| {
            let mut argv = base.to_vec();
            argv.extend_from_slice(extra);
            Cli::try_parse_from(argv)
        };

        let cli = parse(&["--chain-id", "31337", "--enclave-pk", &pk]).expect("one key source");
        let l2 = match cli.command {
            Command::Attester {
                action: AttesterAction::Retire { l2, .. },
            } => Some(l2),
            _ => None,
        }
        .expect("`attester retire` parses into its own arm");
        assert_eq!(
            l2.registry_address(pso_chain_abi::addresses::ENCLAVE_REGISTRY),
            **pso_chain_abi::addresses::ENCLAVE_REGISTRY,
            "--registry defaults to the published predeploy"
        );
        assert_eq!(l2.chain_id, 31337);

        assert!(
            parse(&["--enclave-pk", &pk]).is_err(),
            "--chain-id is required: the registry predeploy holds code on every sibling chain"
        );
        assert!(
            parse(&["--chain-id", "31337"]).is_err(),
            "retire names no enclave key"
        );
        assert!(
            parse(&[
                "--chain-id",
                "31337",
                "--enclave-pk",
                &pk,
                "--identity-request",
                "identity-request.json"
            ])
            .is_err(),
            "retire names the key twice"
        );
    }

    #[test]
    fn test_seal_summary_marks_and_the_production_gate() {
        assert_eq!(
            seal_summary(2, 0, 2),
            (SEAL_MARK_OK, false),
            "every seal verified"
        );
        assert_eq!(
            seal_summary(1, 1, 2),
            (SEAL_MARK_UNVERIFIABLE, true),
            "one seal could not be checked: no tick, and production rejects"
        );
        assert_eq!(
            seal_summary(1, 0, 2),
            (SEAL_MARK_FAILED, true),
            "one settle_sig did not verify"
        );
        assert_eq!(
            seal_summary(0, 1, 2),
            (SEAL_MARK_FAILED, true),
            "a failure outranks an unverifiable seal"
        );
    }
}

#[cfg(test)]
mod write_secret_file_tests {
    use super::write_secret_file;

    /// A fresh path is created with owner-only permissions (0600 on unix).
    #[test]
    fn test_write_secret_file_creates_with_owner_only_mode() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("seed.hex");
        write_secret_file(path.to_str().expect("utf8 path"), "deadbeef").expect("write");

        let contents = std::fs::read_to_string(&path).expect("read back");
        assert_eq!(contents, "deadbeef");

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            let mode = std::fs::metadata(&path)
                .expect("metadata")
                .permissions()
                .mode();
            assert_eq!(
                mode & 0o777,
                0o600,
                "secret file must be owner-read/write only, got {mode:o}"
            );
        }
    }

    /// A second write to the same path must not silently overwrite the
    /// first secret.
    #[test]
    fn test_write_secret_file_refuses_to_overwrite() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("seed.hex");
        write_secret_file(path.to_str().expect("utf8 path"), "first").expect("first write");

        let err = write_secret_file(path.to_str().expect("utf8 path"), "second")
            .expect_err("a second write to the same path must fail");
        assert_eq!(err.kind(), std::io::ErrorKind::AlreadyExists);

        // The original contents are untouched.
        let contents = std::fs::read_to_string(&path).expect("read back");
        assert_eq!(contents, "first");
    }
}

#[cfg(test)]
mod continuity_tests {
    use super::{continuity_verdict, parse_after};

    fn root(byte: u8) -> [u8; 48] {
        [byte; 48]
    }

    #[test]
    fn test_a_stream_without_a_commitment_is_refused_under_after() {
        let after = (7, root(1));
        let err = continuity_verdict(Some(&after), None, false).unwrap_err();
        assert!(err.contains("without a SyncCommitment"), "{err}");
    }

    #[test]
    fn test_a_stream_without_a_commitment_is_refused_under_require_production() {
        let err = continuity_verdict(None, None, true).unwrap_err();
        assert!(err.contains("without a SyncCommitment"), "{err}");
    }

    #[test]
    fn test_a_stream_without_a_commitment_passes_when_nothing_was_asked() {
        assert_eq!(continuity_verdict(None, None, false), Ok(()));
    }

    #[test]
    fn test_a_commitment_that_follows_is_accepted() {
        let after = (7, root(1));
        assert!(continuity_verdict(Some(&after), Some((8, &root(1))), true).is_ok());
        // Without --after any commitment passes the continuity check.
        assert!(continuity_verdict(None, Some((8, &root(2))), true).is_ok());
    }

    #[test]
    fn test_a_sequence_gap_or_a_wrong_prev_root_is_refused() {
        let after = (7, root(1));
        let gap = continuity_verdict(Some(&after), Some((9, &root(1))), false).unwrap_err();
        assert!(gap.contains("does not follow #7"), "{gap}");
        let forked = continuity_verdict(Some(&after), Some((8, &root(2))), false).unwrap_err();
        assert!(forked.contains("does not follow #7"), "{forked}");
    }

    #[test]
    fn test_parse_after_accepts_a_sequence_and_a_48_byte_root() {
        let (seq, r) = parse_after(&format!("7:{}", hex::encode(root(0xab)))).unwrap();
        assert_eq!(seq, 7);
        assert_eq!(r, root(0xab));
        // The 0x prefix is optional.
        assert_eq!(
            parse_after(&format!("0:0x{}", hex::encode(root(0)))).unwrap(),
            (0, root(0))
        );
    }

    #[test]
    fn test_parse_after_rejects_a_wrong_length_root() {
        let err = parse_after("7:0102030405").unwrap_err();
        assert!(err.contains("48-byte"), "{err}");
    }

    #[test]
    fn test_parse_after_rejects_a_non_numeric_sequence() {
        let err = parse_after(&format!("seven:{}", hex::encode(root(1)))).unwrap_err();
        assert!(err.contains("not a sequence number"), "{err}");
        let err = parse_after("7").unwrap_err();
        assert!(err.contains("<sequence>:<commitment_root hex>"), "{err}");
    }
}
