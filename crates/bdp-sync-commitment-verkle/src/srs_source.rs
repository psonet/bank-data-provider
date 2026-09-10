//! Loading the KZG SRS from a pinned trusted source (RFC-0010).
//!
//! The production curve is BLS12-381 and the Ethereum KZG ceremony
//! (EIP-4844) published exactly the material the Verkle tree needs:
//! `g1_monomial` (4096 points, the first 256 are used) and `g2_monomial`
//! (`G₂`, `τ·G₂`, …). A deployment names the source, its format and the
//! SHA-256 of the raw bytes:
//!
//! ```hocon
//! commitment.srs {
//!   source = "https://raw.githubusercontent.com/ethereum/consensus-specs/<commit>/presets/mainnet/trusted_setups/trusted_setup_4096.json"
//!   format = "ethereum-kzg-json"   # | "bdp-srs-bin" | "embedded-dev"
//!   sha256 = "f8e44a31…616f"
//! }
//! ```
//!
//! Startup fetches the bytes, checks the pin, parses, derives the Lagrange
//! basis and installs the SRS process-wide; the installed SRS's digest goes
//! into the runtime manifest, so verifiers can tell which SRS the proofs
//! were made under. `embedded-dev` selects the compiled-in development SRS
//! (public trapdoor) and needs no pin; its digest is a known constant that
//! production source policies reject.

use std::path::Path;

use ark_bls12_381::{Bls12_381, G1Affine, G2Affine};
use ark_serialize::CanonicalDeserialize;
use serde::Deserialize;
use sha2::{Digest, Sha256};

use crate::kzg::{
    embedded_dev_srs, install_bls12_381_srs, install_embedded_dev_srs, KzgSrs, SrsError, NODE_WIDTH,
};

// ── SrsFormat / SrsSpec ──────────────────────────────────────────────────

/// How the bytes at `source` are laid out.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum SrsFormat {
    /// The Ethereum KZG ceremony JSON (`g1_monomial`, `g2_monomial`, …).
    EthereumKzgJson,
    /// This crate's canonical bytes (`[256 G1 lagrange][256 G1 monomial][τG2][G2]`).
    ///
    /// Produced by [`KzgSrs::canonical_bytes`] only — no shipped tool
    /// writes such a file today, so a deployment that wants one converts
    /// the ceremony JSON itself
    /// (`parse_ethereum_kzg_json(..)?.canonical_bytes()`). The validator's
    /// C ABI `bdp_install_srs` accepts this format and no other.
    BdpSrsBin,
    /// The compiled-in development SRS. Public trapdoor; never for production.
    #[default]
    EmbeddedDev,
}

/// The `commitment.srs { … }` section.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SrsSpec {
    /// `file:///path`, a bare path, or `http(s)://…` (with the `fetch`
    /// feature). Ignored for `embedded-dev`.
    #[serde(default)]
    pub source: String,
    /// Layout of the bytes at `source`.
    #[serde(default)]
    pub format: SrsFormat,
    /// SHA-256 (hex) of the raw bytes at `source`. Mandatory for every
    /// format except `embedded-dev`.
    #[serde(default)]
    pub sha256: Option<String>,
}

impl Default for SrsSpec {
    fn default() -> Self {
        Self {
            source: String::new(),
            format: SrsFormat::EmbeddedDev,
            sha256: None,
        }
    }
}

// ── Parsing ──────────────────────────────────────────────────────────────

#[derive(Deserialize)]
struct EthereumKzgSetup {
    g1_monomial: Vec<String>,
    g2_monomial: Vec<String>,
}

/// Parse the Ethereum KZG ceremony JSON into an SRS for this crate: the
/// first 256 monomial G₁ powers, `G₂ = g2_monomial[0]`, `τ·G₂ = g2_monomial[1]`.
pub fn parse_ethereum_kzg_json(bytes: &[u8]) -> Result<KzgSrs<Bls12_381>, SrsError> {
    let setup: EthereumKzgSetup =
        serde_json::from_slice(bytes).map_err(|e| SrsError::Malformed(format!("json: {e}")))?;
    if setup.g1_monomial.len() < NODE_WIDTH {
        return Err(SrsError::WrongLength {
            what: "g1_monomial",
            expected: NODE_WIDTH,
            actual: setup.g1_monomial.len(),
        });
    }
    if setup.g2_monomial.len() < 2 {
        return Err(SrsError::WrongLength {
            what: "g2_monomial",
            expected: 2,
            actual: setup.g2_monomial.len(),
        });
    }
    let g1_monomial = setup
        .g1_monomial
        .iter()
        .take(NODE_WIDTH)
        .map(|h| point::<G1Affine>(h, "g1_monomial"))
        .collect::<Result<Vec<_>, _>>()?;
    let g2_gen = point::<G2Affine>(&setup.g2_monomial[0], "g2_monomial[0]")?;
    let tau_g2 = point::<G2Affine>(&setup.g2_monomial[1], "g2_monomial[1]")?;
    KzgSrs::from_monomial(g1_monomial, tau_g2, g2_gen)
}

fn point<T: CanonicalDeserialize>(hex_text: &str, what: &str) -> Result<T, SrsError> {
    let bytes = hex::decode(hex_text.trim().trim_start_matches("0x"))
        .map_err(|e| SrsError::Malformed(format!("{what}: not hex: {e}")))?;
    T::deserialize_compressed(&bytes[..])
        .map_err(|e| SrsError::Malformed(format!("{what}: not a valid compressed point: {e}")))
}

/// Parse bytes in the given format (not `EmbeddedDev`).
pub fn parse_srs(bytes: &[u8], format: SrsFormat) -> Result<KzgSrs<Bls12_381>, SrsError> {
    match format {
        SrsFormat::EthereumKzgJson => parse_ethereum_kzg_json(bytes),
        SrsFormat::BdpSrsBin => KzgSrs::from_canonical_bytes(bytes),
        SrsFormat::EmbeddedDev => Ok(embedded_dev_srs()),
    }
}

// ── Loading ──────────────────────────────────────────────────────────────

/// Fetch the bytes at `source` (`file://`, a bare path, or with the
/// `fetch` feature `http(s)://`).
///
/// There is no retry, no size cap and — for `http(s)://` — only reqwest's
/// default timeout: this runs once at startup, the bytes are pinned by
/// SHA-256 before they are parsed, and a source that does not answer is a
/// startup failure the operator sees.
pub async fn fetch_source_bytes(source: &str) -> Result<Vec<u8>, SrsError> {
    let err = |reason: String| SrsError::Source {
        location: redacted_source(source),
        reason,
    };
    if let Some(path) = source.strip_prefix("file://") {
        return std::fs::read(path).map_err(|e| err(e.to_string()));
    }
    if source.starts_with("http://") || source.starts_with("https://") {
        #[cfg(feature = "fetch")]
        {
            let response = reqwest::get(source).await.map_err(|e| err(e.to_string()))?;
            if !response.status().is_success() {
                return Err(err(format!("HTTP {}", response.status())));
            }
            return response
                .bytes()
                .await
                .map(|b| b.to_vec())
                .map_err(|e| err(e.to_string()));
        }
        #[cfg(not(feature = "fetch"))]
        {
            return Err(err(
                "http(s) sources need the `fetch` feature of bdp-sync-commitment-verkle".into(),
            ));
        }
    }
    std::fs::read(Path::new(source)).map_err(|e| err(e.to_string()))
}

/// Fetch, pin-check and parse the SRS a spec names. Does not install it.
///
/// For `embedded-dev` the compiled-in SRS is returned without touching
/// `source` or `sha256`. For the other formats `sha256` is mandatory and
/// checked over the raw fetched bytes before parsing; the parsed setup
/// must then pass [`KzgSrs::is_consistent`] (standard generators, shared
/// `τ`).
pub async fn load_srs(spec: &SrsSpec) -> Result<KzgSrs<Bls12_381>, SrsError> {
    if spec.format == SrsFormat::EmbeddedDev {
        return Ok(embedded_dev_srs());
    }
    let expected = spec.sha256.as_deref().ok_or_else(|| SrsError::Source {
        location: redacted_source(&spec.source),
        reason: "commitment.srs.sha256 is required for a non-embedded SRS".into(),
    })?;
    let bytes = fetch_source_bytes(&spec.source).await?;
    let actual = hex::encode(Sha256::digest(&bytes));
    if actual
        != expected
            .trim()
            .trim_start_matches("0x")
            .to_ascii_lowercase()
    {
        return Err(SrsError::PinMismatch {
            expected: expected.to_string(),
            actual,
        });
    }
    let srs = parse_srs(&bytes, spec.format)?;
    if !srs.is_consistent() {
        return Err(SrsError::Inconsistent);
    }
    Ok(srs)
}

/// Load and install the SRS for this process; returns its digest for the
/// runtime manifest.
///
/// The SRS is process-global and can be installed once (`AlreadyInstalled`
/// otherwise), so call this before anything touches the tree. Choosing
/// `embedded-dev` records the choice explicitly (see
/// [`install_embedded_dev_srs`]) so verifiers in this process may run.
pub async fn install_srs_from_spec(spec: &SrsSpec) -> Result<[u8; 32], SrsError> {
    let digest = if spec.format == SrsFormat::EmbeddedDev {
        install_embedded_dev_srs()?
    } else {
        install_bls12_381_srs(load_srs(spec).await?)?
    };
    if spec.format == SrsFormat::EmbeddedDev {
        tracing::warn!(
            srs_digest = %hex::encode(digest),
            "commitment.srs is the embedded DEVELOPMENT SRS: proofs are forgeable and verifiers \\
             applying a production source policy will reject this deployment"
        );
    } else {
        tracing::info!(
            source = %redacted_source(&spec.source),
            format = ?spec.format,
            srs_digest = %hex::encode(digest),
            "KZG SRS installed from pinned source"
        );
    }
    Ok(digest)
}

/// The part of an SRS source that may be logged or put in an error: its
/// scheme, host and path.
///
/// An `http(s)` source can carry credentials the deployment must not leak
/// into logs or error strings (DH-2, DH-3): a presigned S3 URL puts its
/// signature in the query string, and an authority may carry
/// `user:password@`. Both are dropped. Bare paths and `file://` sources
/// have neither component and are returned unchanged.
fn redacted_source(source: &str) -> String {
    let Some((scheme, rest)) = source
        .split_once("://")
        .filter(|(scheme, _)| *scheme == "http" || *scheme == "https")
    else {
        return source.to_string();
    };
    // Everything from the first `?` or `#` is query and fragment.
    let authority_and_path = rest.split(['?', '#']).next().unwrap_or(rest);
    let (authority, path) = match authority_and_path.split_once('/') {
        Some((authority, path)) => (authority, Some(path)),
        None => (authority_and_path, None),
    };
    // `userinfo@host` — keep the host only.
    let host = authority.rsplit('@').next().unwrap_or(authority);
    match path {
        Some(path) => format!("{scheme}://{host}/{path}"),
        None => format!("{scheme}://{host}"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The first 256 monomial G₁ points and the first two G₂ points of the
    /// Ethereum KZG ceremony's `trusted_setup_4096.json` (consensus-specs).
    const CEREMONY_HEAD: &[u8] = include_bytes!("../data/ethereum_kzg_4096_head.json");

    /// A point given as non-ASCII text is refused, not sliced mid-character.
    #[test]
    fn test_non_ascii_point_text_is_refused_without_panicking() {
        for text in ["a€", "0x€€", "zz"] {
            let err = point::<G1Affine>(text, "g1_monomial[0]").expect_err(text);
            assert!(
                matches!(err, SrsError::Malformed(ref m) if m.contains("not hex")),
                "{err}"
            );
        }
    }

    #[test]
    fn test_ceremony_head_parses_and_is_a_genuine_setup() {
        let srs = parse_ethereum_kzg_json(CEREMONY_HEAD).expect("parse");
        // e(τ·G₁, G₂) = e(G₁, τ·G₂): the published G₁ and G₂ halves share τ.
        assert!(srs.is_consistent());
        // And it is not the dev SRS.
        assert_ne!(srs.digest(), embedded_dev_srs().digest());
        // Canonical round trip.
        let again = KzgSrs::<Bls12_381>::from_canonical_bytes(&srs.canonical_bytes()).expect("bin");
        assert_eq!(again.digest(), srs.digest());
    }

    #[test]
    fn test_malformed_ceremony_files_are_rejected() {
        assert!(matches!(
            parse_ethereum_kzg_json(b"{}"),
            Err(SrsError::Malformed(_))
        ));
        let short = r#"{"g1_monomial":["0x97"],"g2_monomial":["0x93","0x93"]}"#;
        assert!(matches!(
            parse_ethereum_kzg_json(short.as_bytes()),
            Err(SrsError::WrongLength {
                what: "g1_monomial",
                ..
            })
        ));
        let mut text = String::from_utf8(CEREMONY_HEAD.to_vec()).expect("utf8");
        // Corrupt one G₁ point (keeps hex, breaks the curve point or τ).
        text = text.replacen("0x97f1d3a73197d794", "0x97f1d3a73197d795", 1);
        assert!(
            parse_ethereum_kzg_json(text.as_bytes()).is_err()
                || !parse_ethereum_kzg_json(text.as_bytes())
                    .expect("parsed")
                    .is_consistent()
        );
    }

    #[test]
    fn test_redacted_source_drops_query_fragment_and_credentials() {
        // A presigned S3 URL carries its signature in the query string.
        assert_eq!(
            redacted_source(
                "https://bucket.s3.eu-west-1.amazonaws.com/srs/trusted_setup.json\
                 ?X-Amz-Credential=AKIAEXAMPLE&X-Amz-Signature=deadbeef"
            ),
            "https://bucket.s3.eu-west-1.amazonaws.com/srs/trusted_setup.json"
        );
        assert_eq!(
            redacted_source("http://example.test/srs.bin#frag"),
            "http://example.test/srs.bin"
        );
        assert_eq!(
            redacted_source("https://token:s3cret@example.test/srs.bin?sig=x"),
            "https://example.test/srs.bin"
        );
        // No path, no query: unchanged but for the parse round trip.
        assert_eq!(
            redacted_source("https://example.test"),
            "https://example.test"
        );
        // Bare paths and `file://` are left alone, `?` and `#` included:
        // they are filename characters there, not URL delimiters.
        assert_eq!(
            redacted_source("file:///etc/bdp/trusted_setup_4096.json"),
            "file:///etc/bdp/trusted_setup_4096.json"
        );
        assert_eq!(
            redacted_source("/etc/bdp/odd?name#1.json"),
            "/etc/bdp/odd?name#1.json"
        );
        assert_eq!(redacted_source(""), "");
    }

    #[tokio::test]
    async fn test_fetch_error_does_not_carry_the_query_string() {
        let spec = SrsSpec {
            source: "https://example.invalid/srs.json?X-Amz-Signature=deadbeef".into(),
            format: SrsFormat::EthereumKzgJson,
            sha256: None,
        };
        let error = load_srs(&spec)
            .await
            .err()
            .expect("an unpinned source must fail");
        assert!(
            matches!(&error, SrsError::Source { location, .. }
                if location == "https://example.invalid/srs.json"),
            "the error must not carry the query string: {error:?}"
        );
    }

    #[tokio::test]
    async fn test_load_checks_the_pin_and_rejects_the_missing_one() {
        let dir = std::env::temp_dir().join(format!("bdp-srs-{}", std::process::id()));
        std::fs::create_dir_all(&dir).expect("tmp");
        let path = dir.join("head.json");
        std::fs::write(&path, CEREMONY_HEAD).expect("write");
        let source = format!("file://{}", path.display());
        let pin = hex::encode(Sha256::digest(CEREMONY_HEAD));

        let ok = SrsSpec {
            source: source.clone(),
            format: SrsFormat::EthereumKzgJson,
            sha256: Some(format!("0x{}", pin.to_uppercase())),
        };
        let srs = load_srs(&ok).await.expect("pinned load");
        assert!(srs.is_consistent());

        let wrong = SrsSpec {
            sha256: Some("00".repeat(32)),
            ..ok.clone()
        };
        assert!(matches!(
            load_srs(&wrong).await,
            Err(SrsError::PinMismatch { .. })
        ));
        let unpinned = SrsSpec {
            sha256: None,
            ..ok.clone()
        };
        assert!(matches!(
            load_srs(&unpinned).await,
            Err(SrsError::Source { .. })
        ));
        let missing = SrsSpec {
            source: format!("file://{}", dir.join("nope").display()),
            ..ok
        };
        assert!(matches!(
            load_srs(&missing).await,
            Err(SrsError::Source { .. })
        ));

        // Embedded dev needs no pin and is the dev digest.
        let dev = load_srs(&SrsSpec::default()).await.expect("dev");
        assert_eq!(dev.digest(), crate::kzg::dev_srs_digest());
        let _ = std::fs::remove_dir_all(&dir);
    }
}
