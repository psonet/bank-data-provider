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
    /// Retries per request on a transient failure (connection error, 429,
    /// 5xx), with exponential backoff and jitter (AR-4). The KDS rate-limits.
    #[serde(default = "default_retries")]
    pub retries: u32,
    /// Allow a plain-`http://` `base_url`. The chain is verified to AMD's
    /// roots afterwards whatever the transport, but a cleartext mirror is
    /// still an on-path tampering surface; tests and lab proxies only.
    #[serde(default)]
    pub allow_insecure_base_url: bool,
}

fn default_true() -> bool {
    true
}
fn default_retries() -> u32 {
    4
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
            retries: default_retries(),
            allow_insecure_base_url: false,
        }
    }
}

impl KdsConfig {
    /// Fail fast on a configuration that would only be found wanting on the
    /// first table-less boot (AR-2).
    pub fn validate(&self) -> Result<(), SnpError> {
        if !self.enabled {
            return Ok(());
        }
        let url = reqwest::Url::parse(&self.base_url)
            .map_err(|e| SnpError::Config(format!("kds.base_url '{}': {e}", self.base_url)))?;
        match url.scheme() {
            "https" => {}
            "http" if self.allow_insecure_base_url => {}
            "http" => {
                return Err(SnpError::Config(format!(
                    "kds.base_url '{}' is plain http; set kds.allow_insecure_base_url = true \
                     for a lab mirror",
                    self.base_url
                )))
            }
            other => {
                return Err(SnpError::Config(format!(
                    "kds.base_url '{}': unsupported scheme '{other}'",
                    self.base_url
                )))
            }
        }
        if self.product != "auto" && Product::parse(&self.product).is_none() {
            return Err(SnpError::Config(format!(
                "kds.product '{}' is not auto, Milan, Genoa or Turin",
                self.product
            )));
        }
        if self.timeout_secs == 0 {
            return Err(SnpError::Config(
                "kds.timeout_secs must be at least 1".into(),
            ));
        }
        if self.retries > 10 {
            return Err(SnpError::Config("kds.retries must be at most 10".into()));
        }
        Ok(())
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
    pub fn from_report(report: &SnpReport, configured: &str) -> Result<Self, SnpError> {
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
        // A blocking reqwest client panics when built inside a Tokio runtime
        // context, and the boot runs inside one, so the fetch lives on a
        // plain thread. The caller still waits for it: this is boot, and
        // nothing else can proceed without the chain.
        let timeout = Duration::from_secs(self.config.timeout_secs);
        let retries = self.config.retries;
        let url_owned = url.to_string();
        std::thread::scope(|s| {
            s.spawn(move || {
                let client = reqwest::blocking::Client::builder()
                    .timeout(timeout)
                    .build()
                    .map_err(|e| SnpError::Kds(format!("HTTP client: {e}")))?;
                let mut attempt = 0u32;
                loop {
                    match Self::get_once(&client, &url_owned) {
                        Ok(body) => return Ok(body),
                        Err(Transient(e, retry_after)) if attempt < retries => {
                            // Exponential backoff with jitter, capped, honouring
                            // Retry-After when the server states one.
                            let base = Duration::from_millis(500u64 << attempt.min(4));
                            let jitter = Duration::from_millis(u64::from(rand_core::RngCore::next_u32(
                                &mut rand_core::OsRng,
                            ) % 250));
                            let wait = retry_after.unwrap_or(base + jitter).min(Duration::from_secs(15));
                            warn!(url = %url_owned, attempt = attempt + 1, error = %e, wait_ms = u64::try_from(wait.as_millis()).unwrap_or(u64::MAX), "KDS request failed; retrying");
                            std::thread::sleep(wait);
                            attempt += 1;
                        }
                        Err(Transient(e, _)) => return Err(SnpError::Kds(format!("GET {url_owned}: {e} (after {retries} retries)"))),
                        Err(Permanent(e)) => return Err(SnpError::Kds(e)),
                    }
                }
            })
            .join()
            .unwrap_or_else(|_| Err(SnpError::Kds("fetch thread panicked".into())))
        })
    }

    /// One attempt; the error says whether another may help.
    fn get_once(client: &reqwest::blocking::Client, url: &str) -> Result<Vec<u8>, GetError> {
        let response = client
            .get(url)
            .send()
            .map_err(|e| Transient(e.to_string(), None))?;
        let status = response.status();
        let retry_after = response
            .headers()
            .get(reqwest::header::RETRY_AFTER)
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.parse::<u64>().ok())
            .map(Duration::from_secs);
        let body = response
            .bytes()
            .map_err(|e| Transient(format!("reading body: {e}"), None))?;
        if status.is_success() {
            return Ok(body.to_vec());
        }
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
        let message = format!("GET {url}: HTTP {status}{detail}");
        if status.as_u16() == 429 || status.is_server_error() {
            Err(Transient(message, retry_after))
        } else {
            Err(Permanent(message))
        }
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

/// Why one request failed, and whether another may help.
enum GetError {
    Transient(String, Option<Duration>),
    Permanent(String),
}
use GetError::{Permanent, Transient};

/// A report source that completes an incomplete chain from the KDS and
/// verifies the chain — provisioned or fetched — before the enclave
/// starts (RFC-0013).
#[derive(Clone)]
pub struct KdsReportSource<S> {
    inner: S,
    client: KdsClient,
    roots: bdp_sync_validator::SnpRoots,
}

impl<S: std::fmt::Debug> std::fmt::Debug for KdsReportSource<S> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("KdsReportSource")
            .field("inner", &self.inner)
            .field("client", &self.client)
            .finish_non_exhaustive()
    }
}

impl<S> KdsReportSource<S> {
    /// Trusting AMD's roots for the fetched chain.
    pub fn new(inner: S, config: KdsConfig) -> Self {
        Self::with_roots(
            inner,
            config,
            bdp_sync_validator::SnpRoots::amd()
                .expect("AMD root certificates ship with the verifier"),
        )
    }

    /// Trusting `roots` (tests inject a generated PKI).
    pub fn with_roots(inner: S, config: KdsConfig, roots: bdp_sync_validator::SnpRoots) -> Self {
        Self {
            inner,
            client: KdsClient::new(config),
            roots,
        }
    }
}

impl<S: ReportSource> ReportSource for KdsReportSource<S> {
    fn identity_report(&self, report_data: [u8; 64]) -> Result<RawSnpReport, SnpError> {
        let mut raw = self.inner.identity_report(report_data)?;
        let (chain, origin) = if raw.cert_chain.len() == CERT_CHAIN_LEN {
            (std::mem::take(&mut raw.cert_chain), "host-provisioned")
        } else {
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
            (self.client.fetch_chain(&raw.report)?, "fetched")
        };
        // The RFC's promise: a wrong or hostile chain is a startup failure,
        // not a stream every verifier rejects later. Whichever way the
        // chain arrived — provisioned by the host or fetched from the KDS,
        // both host-controlled — run the same check a consumer runs: chain
        // to the trusted roots, report signed by the VCEK, before it is
        // ever presented.
        bdp_sync_validator::verify_snp_report(&raw.report, &chain, &self.roots).map_err(|e| {
            SnpError::UnverifiedChain(format!(
                "the {origin} chain does not verify for this report: {e}"
            ))
        })?;
        raw.cert_chain = chain;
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
            retries: 2,
            allow_insecure_base_url: true,
        }
    }

    /// A stand-in that fails `failures` times with 503, then serves.
    fn serve_flaky_kds(vcek: Vec<u8>, bundle: Vec<u8>, failures: usize) -> String {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        std::thread::spawn(move || {
            let mut remaining = failures;
            for stream in listener.incoming() {
                let Ok(mut stream) = stream else { break };
                let mut buf = [0u8; 4096];
                let n = stream.read(&mut buf).unwrap_or(0);
                let request = String::from_utf8_lossy(&buf[..n]).to_string();
                let path = request.split_whitespace().nth(1).unwrap_or("").to_string();
                if remaining > 0 {
                    remaining -= 1;
                    let _ = write!(
                        stream,
                        "HTTP/1.1 503 Service Unavailable\r\nRetry-After: 0\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                    );
                    continue;
                }
                let body: Vec<u8> = if path.ends_with("/cert_chain") {
                    bundle.clone()
                } else {
                    vcek.clone()
                };
                let _ = write!(
                    stream,
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    body.len()
                );
                let _ = stream.write_all(&body);
            }
        });
        base
    }

    #[test]
    fn test_config_validation_fails_fast() {
        let mut c = KdsConfig::default();
        assert!(c.validate().is_ok(), "the default (AMD, https) validates");
        c.base_url = "http://mirror.internal".into();
        assert!(c.validate().unwrap_err().to_string().contains("plain http"));
        c.allow_insecure_base_url = true;
        assert!(c.validate().is_ok());
        c.product = "Rome".into();
        assert!(c
            .validate()
            .unwrap_err()
            .to_string()
            .contains("kds.product"));
        c.product = "Milan".into();
        c.timeout_secs = 0;
        assert!(c.validate().is_err());
        c.timeout_secs = 5;
        c.base_url = "ftp://x".into();
        assert!(c.validate().is_err());
        c.enabled = false;
        assert!(c.validate().is_ok(), "disabled: nothing to validate");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn test_transient_kds_failures_are_retried() {
        let base = serve_flaky_kds(VCEK_DER.to_vec(), milan_bundle_pem(), 2);
        let source = KdsReportSource::new(
            TableLess {
                report: milan_report(),
                chain: Vec::new(),
                calls: Default::default(),
            },
            config(&base, "Milan"),
        );
        let raw = source
            .identity_report([0u8; 64])
            .expect("served after two 503s");
        assert_eq!(raw.cert_chain.len(), 3);
        // More failures than retries: the boot fails and says so.
        let base = serve_flaky_kds(VCEK_DER.to_vec(), milan_bundle_pem(), 5);
        let err = KdsReportSource::new(
            TableLess {
                report: milan_report(),
                chain: Vec::new(),
                calls: Default::default(),
            },
            config(&base, "Milan"),
        )
        .identity_report([0u8; 64])
        .unwrap_err();
        assert!(err.to_string().contains("after 2 retries"), "{err}");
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
        // The source itself verified the completed chain to AMD's roots
        // before returning it; a consumer's check agrees.
        let roots = bdp_sync_validator::SnpRoots::amd().unwrap();
        bdp_sync_validator::verify_snp_report(&raw.report, &raw.cert_chain, &roots)
            .expect("fetched chain verifies to AMD's roots");
    }

    /// The chain a host provisions for the fixture report: the same three
    /// certificates the KDS would serve.
    fn milan_chain() -> Vec<Vec<u8>> {
        use sev::certs::snp::builtin::milan;
        vec![
            VCEK_DER.to_vec(),
            milan::ask().unwrap().to_der().unwrap(),
            milan::ark().unwrap().to_der().unwrap(),
        ]
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn test_complete_table_never_contacts_the_kds() {
        let source = KdsReportSource::new(
            TableLess {
                report: milan_report(),
                chain: milan_chain(),
                calls: Default::default(),
            },
            // Unreachable: any fetch would fail the boot.
            config("http://127.0.0.1:1", "Milan"),
        );
        let raw = source.identity_report([0u8; 64]).unwrap();
        assert_eq!(raw.cert_chain, milan_chain());
    }

    /// A host that provisions a complete but wrong table — another chip's
    /// VCEK, a stale TCB, a chain to a non-AMD root — is refused at boot,
    /// exactly like a bad KDS answer.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn test_provisioned_chain_that_does_not_verify_is_refused_at_boot() {
        let mut chain = milan_chain();
        // Another chip's VCEK: the report is no longer signed by it.
        let last = chain[0].len() - 1;
        chain[0][last] ^= 0x01;
        let err = KdsReportSource::new(
            TableLess {
                report: milan_report(),
                chain,
                calls: Default::default(),
            },
            config("http://127.0.0.1:1", "Milan"),
        )
        .identity_report([0u8; 64])
        .unwrap_err();
        assert!(
            matches!(err, SnpError::UnverifiedChain(ref m) if m.contains("host-provisioned")),
            "{err}"
        );

        // An internally consistent chain to another root is refused too.
        let pki = bdp_sync_validator::test_pki::TestPki::get();
        let err = KdsReportSource::new(
            TableLess {
                report: milan_report(),
                chain: pki.chain.clone(),
                calls: Default::default(),
            },
            config("http://127.0.0.1:1", "Milan"),
        )
        .identity_report([0u8; 64])
        .unwrap_err();
        assert!(matches!(err, SnpError::UnverifiedChain(_)), "{err}");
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
        // The boot fails: either the certificate does not decode, or the
        // chain does not verify for this report. It never returns a chain
        // every verifier would reject.
        let err = source.identity_report([0u8; 64]).unwrap_err();
        assert!(
            matches!(
                err,
                SnpError::MalformedCertificate(_) | SnpError::UnverifiedChain(_)
            ),
            "{err}"
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn test_a_chain_from_another_pki_is_refused_at_boot() {
        // A KDS (or an on-path party) that hands out an internally valid
        // chain for another root: refused before the enclave starts.
        let pki = bdp_sync_validator::test_pki::TestPki::get();
        let bundle = format!(
            "-----BEGIN CERTIFICATE-----\n{}\n-----END CERTIFICATE-----\n-----BEGIN CERTIFICATE-----\n{}\n-----END CERTIFICATE-----\n",
            base64_encode(&pki.chain[1]),
            base64_encode(&pki.chain[2])
        );
        let base = serve_kds(pki.chain[0].clone(), bundle.into_bytes());
        let source = KdsReportSource::new(
            TableLess {
                report: milan_report(),
                chain: Vec::new(),
                calls: Default::default(),
            },
            config(&base, "Milan"),
        );
        let err = source.identity_report([0u8; 64]).unwrap_err();
        assert!(
            matches!(err, SnpError::UnverifiedChain(ref m) if m.contains("fetched")),
            "{err}"
        );
    }

    fn base64_encode(bytes: &[u8]) -> String {
        const T: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        let mut out = String::new();
        for chunk in bytes.chunks(3) {
            let b = [
                chunk[0],
                *chunk.get(1).unwrap_or(&0),
                *chunk.get(2).unwrap_or(&0),
            ];
            let n = (u32::from(b[0]) << 16) | (u32::from(b[1]) << 8) | u32::from(b[2]);
            out.push(T[(n >> 18) as usize & 63] as char);
            out.push(T[(n >> 12) as usize & 63] as char);
            out.push(if chunk.len() > 1 {
                T[(n >> 6) as usize & 63] as char
            } else {
                '='
            });
            out.push(if chunk.len() > 2 {
                T[n as usize & 63] as char
            } else {
                '='
            });
        }
        // PEM wants 64-character lines.
        out.as_bytes()
            .chunks(64)
            .map(|l| String::from_utf8_lossy(l).into_owned())
            .collect::<Vec<_>>()
            .join("\n")
    }
}
