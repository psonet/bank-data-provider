//! AMD Key Distribution Service fallback (RFC-0013 Stage 1).
//!
//! The extended report's certificate table is provisioned by the
//! hypervisor from AMD's KDS. Hosts that provision nothing leave the guest
//! without a VCEK → ASK → ARK chain; this module fetches it the way the
//! hypervisor would have, keyed by the report's own `CHIP_ID` and
//! `REPORTED_TCB`:
//!
//! ```text
//! VCEK      GET {base}/vcek/v1/{Product}/{chip_id hex}?blSPL=..&teeSPL=..&snpSPL=..&ucodeSPL=..  → DER
//! ASK, ARK  GET {base}/vcek/v1/{Product}/cert_chain                                            → PEM bundle
//! ```
//!
//! The result is verified like a provisioned chain before the enclave
//! starts (RFC-0008), so a wrong or hostile answer fails the boot rather
//! than weakening the identity.

use std::io::Read;
use std::time::Duration;

use serde::Deserialize;
use sev::firmware::guest::AttestationReport as SnpReport;
use sev::parser::ByteParser;
use tracing::{info, warn};

use crate::{normalise_der, RawSnpReport, ReportSource, SnpError, CERT_CHAIN_LEN};

/// AMD's public KDS.
pub const AMD_KDS_URL: &str = "https://kdsintf.amd.com";

/// The `tee.snp.kds { … }` section.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct KdsConfig {
    /// Fetch the chain when the host provided none. On by default; a host
    /// that provisions the table never contacts the KDS.
    #[serde(default = "default_true")]
    pub enabled: bool,
    /// The KDS to ask; override for a mirror or an egress proxy.
    #[serde(default = "default_base_url")]
    pub base_url: String,
    /// `auto` (from the report's CPUID family and model), or `Milan`,
    /// `Genoa`, `Turin` for firmware that does not report them.
    #[serde(default = "default_product")]
    pub product: String,
    /// Per request.
    #[serde(default = "default_timeout_secs")]
    pub timeout_secs: u64,
    /// Allow a plain `http://` `base_url` (a local stand-in or an egress
    /// proxy on the loopback). Off by default: the chain is verified to
    /// AMD's roots either way, but the chip id and TCB travel in the URL,
    /// and redirects are never followed.
    #[serde(default)]
    pub allow_insecure_base_url: bool,
}

/// Largest KDS answer read: a VCEK is ~1.5 KiB, the ASK+ARK bundle ~4 KiB.
/// Bounds what a mirror or proxy can make the guest buffer at boot.
pub const MAX_KDS_BODY: usize = 64 * 1024;

fn default_true() -> bool {
    true
}
fn default_base_url() -> String {
    AMD_KDS_URL.to_string()
}
fn default_product() -> String {
    "auto".to_string()
}
fn default_timeout_secs() -> u64 {
    10
}

impl Default for KdsConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            base_url: default_base_url(),
            product: default_product(),
            timeout_secs: default_timeout_secs(),
            allow_insecure_base_url: false,
        }
    }
}

/// The AMD product line a chip belongs to; names the KDS path segment.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Product {
    Milan,
    Genoa,
    Turin,
}

impl Product {
    /// The KDS path segment.
    pub fn kds_name(self) -> &'static str {
        match self {
            Self::Milan => "Milan",
            Self::Genoa => "Genoa",
            Self::Turin => "Turin",
        }
    }

    /// From a configured name.
    pub fn parse(name: &str) -> Option<Self> {
        match name.to_ascii_lowercase().as_str() {
            "milan" => Some(Self::Milan),
            "genoa" => Some(Self::Genoa),
            "turin" => Some(Self::Turin),
            _ => None,
        }
    }

    /// From the report's CPUID family and model (version 3 reports).
    ///
    /// Family 0x19 is Zen 3/4: models 0x00–0x0F are Milan, 0x10–0x1F Genoa
    /// (Bergamo and Siena, 0xA0–0xAF, share Genoa's KDS endpoint). Family
    /// 0x1A is Turin.
    pub fn infer(family: u8, model: u8) -> Option<Self> {
        match (family, model) {
            (0x19, 0x00..=0x0F) => Some(Self::Milan),
            (0x19, 0x10..=0x1F) | (0x19, 0xA0..=0xAF) => Some(Self::Genoa),
            (0x1A, _) => Some(Self::Turin),
            _ => None,
        }
    }
}

/// What the KDS is asked for a report.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KdsRequest {
    pub product: Product,
    pub chip_id: [u8; 64],
    pub bootloader: u8,
    pub tee: u8,
    pub snp: u8,
    pub microcode: u8,
}

impl KdsRequest {
    /// Derive the request from a report, inferring the product unless
    /// `configured` names one.
    ///
    /// Refuses, by name, the two reports the KDS cannot serve: one signed
    /// by a VLEK (`KEY_INFO.SIGNING_KEY = 1`; the `/vcek/` endpoint serves
    /// VCEKs only, and the host must provision the VLEK table) and one
    /// whose `CHIP_ID` is all zeros (the host set `MASK_CHIP_ID`; the KDS
    /// cannot name the chip's VCEK).
    pub fn from_report(report: &SnpReport, configured: &str) -> Result<Self, SnpError> {
        match report.key_info.signing_key() {
            0 => {}
            1 => {
                return Err(SnpError::Kds(
                    "report is signed by the VLEK (KEY_INFO.SIGNING_KEY = 1); the KDS fallback \
                     serves VCEKs only — the host must provision the VLEK certificate table"
                        .into(),
                ))
            }
            other => {
                return Err(SnpError::Kds(format!(
                    "report KEY_INFO.SIGNING_KEY = {other}: not signed by a VCEK; the KDS cannot serve it"
                )))
            }
        }
        if report.chip_id.iter().all(|b| *b == 0) {
            return Err(SnpError::Kds(
                "report CHIP_ID is all zeros (the host set MASK_CHIP_ID); the KDS cannot name \
                 this chip's VCEK — unmask the chip id on the host or provision the certificate \
                 table"
                    .into(),
            ));
        }
        let product = if configured.eq_ignore_ascii_case("auto") {
            match (report.cpuid_fam_id, report.cpuid_mod_id) {
                (Some(fam), Some(model)) => Product::infer(fam, model).ok_or_else(|| {
                    SnpError::Kds(format!(
                        "no KDS product for CPUID family {fam:#x} model {model:#x}; set tee.snp.kds.product"
                    ))
                })?,
                _ => {
                    return Err(SnpError::Kds(
                        "report does not carry CPUID family/model (version < 3); set tee.snp.kds.product"
                            .into(),
                    ))
                }
            }
        } else {
            Product::parse(configured).ok_or_else(|| {
                SnpError::Kds(format!(
                    "tee.snp.kds.product '{configured}' is not one of auto, Milan, Genoa, Turin"
                ))
            })?
        };
        Ok(Self {
            product,
            chip_id: report.chip_id,
            bootloader: report.reported_tcb.bootloader,
            tee: report.reported_tcb.tee,
            snp: report.reported_tcb.snp,
            microcode: report.reported_tcb.microcode,
        })
    }

    /// URL of the VCEK that signed the report.
    pub fn vcek_url(&self, base_url: &str) -> String {
        format!(
            "{}/vcek/v1/{}/{}?blSPL={}&teeSPL={}&snpSPL={}&ucodeSPL={}",
            base_url.trim_end_matches('/'),
            self.product.kds_name(),
            hex(&self.chip_id),
            self.bootloader,
            self.tee,
            self.snp,
            self.microcode
        )
    }

    /// URL of the product's ASK + ARK bundle.
    pub fn cert_chain_url(&self, base_url: &str) -> String {
        format!(
            "{}/vcek/v1/{}/cert_chain",
            base_url.trim_end_matches('/'),
            self.product.kds_name()
        )
    }
}

/// Split a PEM bundle into DER certificates, in order.
pub fn split_pem_bundle(pem: &[u8]) -> Result<Vec<Vec<u8>>, SnpError> {
    const END: &str = "-----END CERTIFICATE-----";
    let text = std::str::from_utf8(pem)
        .map_err(|e| SnpError::MalformedCertificate(format!("PEM bundle is not UTF-8: {e}")))?;
    let mut out = Vec::new();
    let mut rest = text;
    while let Some(start) = rest.find("-----BEGIN CERTIFICATE-----") {
        let Some(end_rel) = rest[start..].find(END) else {
            return Err(SnpError::MalformedCertificate(
                "PEM bundle: unterminated certificate".into(),
            ));
        };
        let end = start + end_rel + END.len();
        out.push(normalise_der(&rest.as_bytes()[start..end])?);
        rest = &rest[end..];
    }
    if out.is_empty() {
        return Err(SnpError::MalformedCertificate(
            "PEM bundle holds no certificate".into(),
        ));
    }
    Ok(out)
}

/// Fetches chains from a KDS.
#[derive(Debug, Clone)]
pub struct KdsClient {
    config: KdsConfig,
}

impl KdsClient {
    pub fn new(config: KdsConfig) -> Self {
        Self { config }
    }

    fn get(&self, url: &str) -> Result<Vec<u8>, SnpError> {
        // Blocking HTTP on a plain thread: the boot runs inside the async
        // runtime, and a blocking client must not run on one of its workers.
        let timeout = Duration::from_secs(self.config.timeout_secs);
        let insecure = self.config.allow_insecure_base_url;
        let url_owned = url.to_string();
        std::thread::scope(|s| {
            s.spawn(move || {
                // AMD's KDS never redirects; following one could move the
                // chip id and TCB onto plaintext. `https_only` covers the
                // configured URL and anything reqwest would connect to.
                let client = reqwest::blocking::Client::builder()
                    .timeout(timeout)
                    .https_only(!insecure)
                    .redirect(reqwest::redirect::Policy::none())
                    .build()
                    .map_err(|e| SnpError::Kds(format!("HTTP client: {e}")))?;
                let mut response = client
                    .get(&url_owned)
                    .send()
                    .map_err(|e| SnpError::Kds(format!("GET {url_owned}: {e}")))?;
                let status = response.status();
                if let Some(len) = response.content_length() {
                    if len > MAX_KDS_BODY as u64 {
                        return Err(SnpError::Kds(format!(
                            "GET {url_owned}: body of {len} bytes exceeds the {MAX_KDS_BODY}-byte limit"
                        )));
                    }
                }
                let mut body = Vec::new();
                (&mut response)
                    .take(MAX_KDS_BODY as u64 + 1)
                    .read_to_end(&mut body)
                    .map_err(|e| SnpError::Kds(format!("GET {url_owned}: reading body: {e}")))?;
                if body.len() > MAX_KDS_BODY {
                    return Err(SnpError::Kds(format!(
                        "GET {url_owned}: body exceeds the {MAX_KDS_BODY}-byte limit"
                    )));
                }
                if !status.is_success() {
                    let excerpt: String = String::from_utf8_lossy(&body[..body.len().min(120)])
                        .trim()
                        .chars()
                        .take(120)
                        .collect();
                    let detail = if excerpt.is_empty() {
                        String::new()
                    } else {
                        format!(" ({excerpt})")
                    };
                    return Err(SnpError::Kds(format!(
                        "GET {url_owned}: HTTP {status}{detail}"
                    )));
                }
                Ok(body.to_vec())
            })
            .join()
            .unwrap_or_else(|_| Err(SnpError::Kds("fetch thread panicked".into())))
        })
    }

    /// Fetch `[VCEK, ASK, ARK]` (DER) for `report`.
    pub fn fetch_chain(&self, report_bytes: &[u8]) -> Result<Vec<Vec<u8>>, SnpError> {
        let report = SnpReport::from_bytes(report_bytes)
            .map_err(|e| SnpError::MalformedReport(e.to_string()))?;
        let request = KdsRequest::from_report(&report, &self.config.product)?;
        info!(
            product = request.product.kds_name(),
            chip_id = %hex(&request.chip_id),
            bootloader = request.bootloader,
            tee = request.tee,
            snp = request.snp,
            microcode = request.microcode,
            base_url = %self.config.base_url,
            "certificate table incomplete: fetching the VCEK chain from the KDS"
        );
        let vcek = normalise_der(&self.get(&request.vcek_url(&self.config.base_url))?)?;
        let bundle = split_pem_bundle(&self.get(&request.cert_chain_url(&self.config.base_url))?)?;
        let [ask, ark] = <[Vec<u8>; 2]>::try_from(bundle).map_err(|b| {
            SnpError::Kds(format!(
                "cert_chain bundle holds {} certificates, expected ASK and ARK",
                b.len()
            ))
        })?;
        Ok(vec![vcek, ask, ark])
    }
}

/// A report source that completes an incomplete chain from the KDS.
#[derive(Debug, Clone)]
pub struct KdsReportSource<S> {
    inner: S,
    client: KdsClient,
}

impl<S> KdsReportSource<S> {
    pub fn new(inner: S, config: KdsConfig) -> Self {
        Self {
            inner,
            client: KdsClient::new(config),
        }
    }
}

impl<S: ReportSource> ReportSource for KdsReportSource<S> {
    fn identity_report(&self, report_data: [u8; 64]) -> Result<RawSnpReport, SnpError> {
        let mut raw = self.inner.identity_report(report_data)?;
        if raw.cert_chain.len() == CERT_CHAIN_LEN {
            return Ok(raw);
        }
        if !self.client.config.enabled {
            return Err(SnpError::IncompleteChain(format!(
                "the host provided {} of {CERT_CHAIN_LEN} certificates and tee.snp.kds.enabled is false",
                raw.cert_chain.len()
            )));
        }
        warn!(
            provided = raw.cert_chain.len(),
            "the host did not provision a complete certificate table"
        );
        raw.cert_chain = self.client.fetch_chain(&raw.report)?;
        Ok(raw)
    }
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Read, Write};
    use std::net::TcpListener;

    const REPORT_HEX: &str =
        include_str!("../../bdp-sync-validator/tests/fixtures/amd/report_milan.hex");
    const VCEK_DER: &[u8] =
        include_bytes!("../../bdp-sync-validator/tests/fixtures/amd/vcek_milan.der");

    fn milan_report() -> Vec<u8> {
        let hex: String = REPORT_HEX.chars().filter(|c| !c.is_whitespace()).collect();
        (0..hex.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
            .collect()
    }

    fn milan_bundle_pem() -> Vec<u8> {
        use sev::certs::snp::builtin::milan;
        let mut pem = milan::ask().unwrap().to_pem().unwrap();
        pem.extend(milan::ark().unwrap().to_pem().unwrap());
        pem
    }

    #[test]
    fn test_product_inference_and_names() {
        assert_eq!(Product::infer(0x19, 0x01), Some(Product::Milan));
        assert_eq!(Product::infer(0x19, 0x11), Some(Product::Genoa));
        assert_eq!(Product::infer(0x19, 0xA1), Some(Product::Genoa));
        assert_eq!(Product::infer(0x1A, 0x02), Some(Product::Turin));
        assert_eq!(Product::infer(0x17, 0x31), None);
        assert_eq!(Product::parse("milan"), Some(Product::Milan));
        assert_eq!(
            Product::parse("Turin").map(Product::kds_name),
            Some("Turin")
        );
        assert_eq!(Product::parse("rome"), None);
    }

    #[test]
    fn test_request_urls_follow_the_report() {
        let report = SnpReport::from_bytes(&milan_report()).unwrap();
        let req = KdsRequest::from_report(&report, "Milan").unwrap();
        let url = req.vcek_url("https://kds.example/");
        assert!(
            url.starts_with("https://kds.example/vcek/v1/Milan/"),
            "{url}"
        );
        assert!(url.contains(&hex(&report.chip_id)));
        assert!(url.contains(&format!("&snpSPL={}&", report.reported_tcb.snp)));
        assert_eq!(
            req.cert_chain_url("https://kds.example"),
            "https://kds.example/vcek/v1/Milan/cert_chain"
        );
        assert!(matches!(
            KdsRequest::from_report(&report, "Rome"),
            Err(SnpError::Kds(_))
        ));
        // The fixture report is version 2: no CPUID fields, so auto fails
        // with a pointer to the setting.
        if report.cpuid_fam_id.is_none() {
            let err = KdsRequest::from_report(&report, "auto").unwrap_err();
            assert!(err.to_string().contains("tee.snp.kds.product"), "{err}");
        }
    }

    #[test]
    fn test_pem_bundle_splits_in_order() {
        let ders = split_pem_bundle(&milan_bundle_pem()).unwrap();
        assert_eq!(ders.len(), 2);
        use sev::certs::snp::builtin::milan;
        assert_eq!(ders[0], milan::ask().unwrap().to_der().unwrap());
        assert_eq!(ders[1], milan::ark().unwrap().to_der().unwrap());
        assert!(split_pem_bundle(b"nothing here").is_err());
    }

    /// A stand-in KDS: answers the VCEK and cert_chain paths, 404 elsewhere.
    fn serve_kds(vcek: Vec<u8>, bundle: Vec<u8>) -> String {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        std::thread::spawn(move || {
            for stream in listener.incoming() {
                let Ok(mut stream) = stream else { break };
                let mut buf = [0u8; 4096];
                let n = stream.read(&mut buf).unwrap_or(0);
                let request = String::from_utf8_lossy(&buf[..n]).to_string();
                let path = request.split_whitespace().nth(1).unwrap_or("").to_string();
                let (status, body): (&str, Vec<u8>) = if path.ends_with("/cert_chain") {
                    ("200 OK", bundle.clone())
                } else if path.starts_with("/vcek/v1/Milan/") && path.contains("?blSPL=") {
                    ("200 OK", vcek.clone())
                } else {
                    ("404 Not Found", b"no such certificate".to_vec())
                };
                let _ = write!(
                    stream,
                    "HTTP/1.1 {status}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    body.len()
                );
                let _ = stream.write_all(&body);
            }
        });
        base
    }

    #[derive(Clone)]
    struct TableLess {
        report: Vec<u8>,
        chain: Vec<Vec<u8>>,
        calls: std::sync::Arc<std::sync::atomic::AtomicUsize>,
    }
    impl ReportSource for TableLess {
        fn identity_report(&self, _report_data: [u8; 64]) -> Result<RawSnpReport, SnpError> {
            self.calls.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            Ok(RawSnpReport {
                report: self.report.clone(),
                cert_chain: self.chain.clone(),
            })
        }
    }

    fn config(base_url: &str, product: &str) -> KdsConfig {
        KdsConfig {
            enabled: true,
            base_url: base_url.to_string(),
            product: product.to_string(),
            timeout_secs: 5,
            allow_insecure_base_url: true,
        }
    }

    /// The Milan fixture, signed by a VLEK (`KEY_INFO.SIGNING_KEY = 1`)
    /// and/or with `CHIP_ID` zeroed as `MASK_CHIP_ID` leaves it.
    fn mutated_report(vlek: bool, masked: bool) -> SnpReport {
        use sev::parser::Decoder;
        let mut report = SnpReport::from_bytes(&milan_report()).expect("parses");
        if vlek {
            report.key_info = sev::firmware::guest::KeyInfo::decode(
                &mut std::io::Cursor::new(4u32.to_le_bytes()),
                (),
            )
            .expect("key info");
        }
        if masked {
            report.chip_id = [0u8; 64];
        }
        report
    }

    #[test]
    fn test_reports_the_kds_cannot_serve_are_refused_by_name() {
        let vlek = KdsRequest::from_report(&mutated_report(true, false), "Milan").unwrap_err();
        assert!(vlek.to_string().contains("VLEK"), "{vlek}");
        let masked = KdsRequest::from_report(&mutated_report(false, true), "Milan").unwrap_err();
        assert!(masked.to_string().contains("MASK_CHIP_ID"), "{masked}");
        assert!(KdsRequest::from_report(&mutated_report(false, false), "Milan").is_ok());
    }

    #[test]
    fn test_plain_http_is_refused_unless_allowed() {
        let base = serve_kds(VCEK_DER.to_vec(), milan_bundle_pem());
        let mut strict = config(&base, "Milan");
        strict.allow_insecure_base_url = false;
        let err = KdsClient::new(strict)
            .fetch_chain(&milan_report())
            .unwrap_err();
        assert!(matches!(err, SnpError::Kds(_)), "{err}");
        assert!(KdsClient::new(config(&base, "Milan"))
            .fetch_chain(&milan_report())
            .is_ok());
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn test_incomplete_table_is_completed_and_verifies_to_amd_roots() {
        let base = serve_kds(VCEK_DER.to_vec(), milan_bundle_pem());
        let source = KdsReportSource::new(
            TableLess {
                report: milan_report(),
                chain: Vec::new(),
                calls: Default::default(),
            },
            config(&base, "Milan"),
        );
        let raw = source.identity_report([0u8; 64]).unwrap();
        assert_eq!(raw.cert_chain.len(), 3);
        assert_eq!(raw.cert_chain[0], VCEK_DER);
        // The completed chain is a genuine Milan chain.
        let roots = bdp_sync_validator::SnpRoots::amd().unwrap();
        bdp_sync_validator::verify_snp_report(&raw.report, &raw.cert_chain, &roots)
            .expect("fetched chain verifies to AMD's roots");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn test_complete_table_never_contacts_the_kds() {
        let source = KdsReportSource::new(
            TableLess {
                report: milan_report(),
                chain: vec![vec![1], vec![2], vec![3]],
                calls: Default::default(),
            },
            config("http://127.0.0.1:1", "Milan"),
        );
        let raw = source.identity_report([0u8; 64]).unwrap();
        assert_eq!(raw.cert_chain, vec![vec![1], vec![2], vec![3]]);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn test_failures_are_named() {
        let base = serve_kds(VCEK_DER.to_vec(), milan_bundle_pem());
        let table_less = TableLess {
            report: milan_report(),
            chain: Vec::new(),
            calls: Default::default(),
        };
        // Disabled: the boot fails with the reason.
        let mut disabled = config(&base, "Milan");
        disabled.enabled = false;
        let err = KdsReportSource::new(table_less.clone(), disabled)
            .identity_report([0u8; 64])
            .unwrap_err();
        assert!(
            matches!(err, SnpError::IncompleteChain(ref m) if m.contains("kds.enabled")),
            "{err}"
        );
        // Wrong product: the stand-in has no Genoa material (404).
        let err = KdsReportSource::new(table_less.clone(), config(&base, "Genoa"))
            .identity_report([0u8; 64])
            .unwrap_err();
        assert!(
            matches!(err, SnpError::Kds(ref m) if m.contains("HTTP 404")),
            "{err}"
        );
        // Unreachable KDS.
        let err = KdsReportSource::new(table_less, config("http://127.0.0.1:1", "Milan"))
            .identity_report([0u8; 64])
            .unwrap_err();
        assert!(matches!(err, SnpError::Kds(_)), "{err}");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn test_vcek_for_another_chip_fails_verification() {
        // The stand-in hands out a VCEK that does not match the report.
        let mut other_vcek = VCEK_DER.to_vec();
        let n = other_vcek.len();
        other_vcek[n - 1] ^= 0x01;
        let base = serve_kds(other_vcek, milan_bundle_pem());
        let source = KdsReportSource::new(
            TableLess {
                report: milan_report(),
                chain: Vec::new(),
                calls: Default::default(),
            },
            config(&base, "Milan"),
        );
        // Either the certificate does not decode, or the chain does not verify.
        match source.identity_report([0u8; 64]) {
            Err(e) => assert!(
                matches!(e, SnpError::MalformedCertificate(_) | SnpError::Kds(_)),
                "{e}"
            ),
            Ok(raw) => {
                let roots = bdp_sync_validator::SnpRoots::amd().unwrap();
                assert!(bdp_sync_validator::verify_snp_report(
                    &raw.report,
                    &raw.cert_chain,
                    &roots
                )
                .is_err());
            }
        }
    }
}
