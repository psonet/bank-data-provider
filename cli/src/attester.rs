//! The attester credential a command signs with: the seed file `attester
//! keygen` writes, or the key a Pop Signer holds for the SRA, so the
//! operator's machine never holds it either.
//!
//! Both sign the same bytes (see [`AttesterSigner`]): a registration signed
//! through the signer is the registration the seed file would sign, and an
//! L2 transaction is the same transaction.

use alloy_consensus::SignableTransaction;
use alloy_network::TxSigner;
use alloy_primitives::{Address, Signature};
use bdp_attester_signer::{
    PopSigner, SignError, SignerConfig, SignerConfigError, DEFAULT_TIMEOUT_SECS,
};
use bdp_sync_prover::registration::{ATTESTER_PUBLIC_KEY_LEN, SIGNATURE_LEN};
use bdp_sync_prover::{AttesterAddress, AttesterKey, AttesterSigner};

/// The environment variable the signer's API key is read from. Never a
/// flag: a flag lands in shell history and in the process list.
pub const API_KEY_ENV: &str = "POPSIGNER_API_KEY";

/// Who signs as the attester: `--key`, or `--signer-url` with
/// `--signer-key-id`.
#[derive(clap::Args)]
#[group(skip)]
#[command(group(clap::ArgGroup::new("attester_credential").required(true)))]
pub struct AttesterArgs {
    /// Attester seed file from `keygen` (32-byte secp256k1 scalar, hex).
    #[arg(long, value_name = "FILE", group = "attester_credential")]
    key: Option<String>,
    /// A Pop Signer holding the attester key, instead of a seed file:
    /// `https://`, or `http://` to a private IP literal with
    /// `--signer-allow-private-ips`. The API key is read from
    /// POPSIGNER_API_KEY.
    #[arg(
        long = "signer-url",
        value_name = "URL",
        group = "attester_credential",
        requires = "signer_key_id"
    )]
    signer_url: Option<String>,
    /// The attester key's UUID in the signer.
    #[arg(long = "signer-key-id", value_name = "UUID", requires = "signer_url")]
    signer_key_id: Option<String>,
    /// Accept a plain `http://` signer URL whose host is a non-global IP
    /// literal (loopback, RFC 1918, CGNAT, link-local).
    #[arg(long = "signer-allow-private-ips", requires = "signer_url")]
    signer_allow_private_ips: bool,
}

/// The attester credential a command signs with.
#[derive(Debug)]
pub enum Attester {
    /// The seed file, read into this process.
    Key(AttesterKey),
    /// The signer that holds the key.
    Signer(PopSigner),
}

impl Attester {
    /// The credential `args` name: the seed file read, or the signer's key
    /// read from the signer. Exits 1 when neither can be used.
    pub async fn load(args: &AttesterArgs) -> Self {
        match (&args.key, &args.signer_url, &args.signer_key_id) {
            (Some(path), _, _) => match AttesterKey::from_seed_file(path) {
                Ok(key) => Self::Key(key),
                Err(e) => exit(&e),
            },
            (None, Some(url), Some(key_id)) => {
                let api_key = std::env::var(API_KEY_ENV).unwrap_or_default();
                let config = SignerConfig::new(
                    url,
                    key_id,
                    &api_key,
                    args.signer_allow_private_ips,
                    DEFAULT_TIMEOUT_SECS,
                )
                .unwrap_or_else(|e| exit(&flag_error(e)));
                match PopSigner::connect(&config).await {
                    Ok(signer) => Self::Signer(signer),
                    Err(e) => exit(&e),
                }
            }
            // clap requires one of the two forms.
            _ => exit(&"--key, or --signer-url with --signer-key-id, is required"),
        }
    }
}

/// A refused signer configuration, named by the flags that set it rather
/// than the config keys a provider reads.
fn flag_error(e: SignerConfigError) -> String {
    match e {
        SignerConfigError::NoApiKey => format!(
            "{API_KEY_ENV} is not set: --signer-url reads the signer's API key from the environment"
        ),
        SignerConfigError::KeyId(why) => format!("--signer-key-id is not a UUID: {why}"),
        SignerConfigError::Url(why) => format!("--signer-url is not a URL: {why}"),
        SignerConfigError::Insecure(url) => format!(
            "--signer-url must be https://; plain http:// is accepted only to a non-global IP \
             literal with --signer-allow-private-ips (got {url})"
        ),
        other @ SignerConfigError::NoTimeout => other.to_string(),
    }
}

fn exit(e: &dyn std::fmt::Display) -> ! {
    eprintln!("{e}");
    std::process::exit(1)
}

impl AttesterSigner for Attester {
    type Error = SignError;

    fn address(&self) -> AttesterAddress {
        match self {
            Self::Key(key) => key.address(),
            Self::Signer(signer) => signer.address(),
        }
    }

    fn public_key(&self) -> [u8; ATTESTER_PUBLIC_KEY_LEN] {
        match self {
            Self::Key(key) => key.public_key(),
            Self::Signer(signer) => signer.public_key(),
        }
    }

    async fn sign_prehash(&self, prehash: [u8; 32]) -> Result<[u8; SIGNATURE_LEN], SignError> {
        match self {
            Self::Key(key) => AttesterSigner::sign_prehash(key, prehash)
                .await
                .map_err(|never| match never {}),
            Self::Signer(signer) => signer.sign_prehash(prehash).await,
        }
    }
}

/// An [`AttesterSigner`] as alloy's transaction signer, so the wallet
/// provider signs L2 transactions through it: the transaction's signature
/// hash is the prehash.
pub struct TxAttester<S>(pub S);

impl<S: AttesterSigner> TxAttester<S> {
    /// The attester's address, as alloy spells it.
    pub fn address(&self) -> Address {
        Address::from(*self.0.address().as_bytes())
    }
}

#[async_trait::async_trait]
impl<S: AttesterSigner + 'static> TxSigner<Signature> for TxAttester<S> {
    fn address(&self) -> Address {
        Self::address(self)
    }

    async fn sign_transaction(
        &self,
        tx: &mut dyn SignableTransaction<Signature>,
    ) -> alloy_signer::Result<Signature> {
        let raw = self
            .0
            .sign_prehash(tx.signature_hash().0)
            .await
            .map_err(alloy_signer::Error::other)?;
        // `v` is 27 or 28; `from_raw` reads either convention.
        Signature::from_raw(&raw).map_err(alloy_signer::Error::other)
    }
}
