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
use std::path::{Path, PathBuf};
use std::time::Duration;

use serde::Deserialize;
use sev::firmware::guest::AttestationReport as SnpReport;
use sev::parser::ByteParser;
use tracing::{info, warn};

use sev::Generation;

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
    /// Where a verified chain is kept between process starts, so a restart
    /// loop does not ask the KDS for the same immutable material every few
    /// seconds; it throttles. Unset: the directory of `identity_cache_path`;
    /// with neither, no cache.
    #[serde(default)]
    pub cache_dir: Option<String>,
    /// Allow a plain-`http://` `base_url`. The chain is verified to AMD's
    /// roots afterwards whatever the transport, but a cleartext mirror is
    /// still an on-path tampering surface; tests and lab proxies only.
    #[serde(default)]
    pub allow_insecure_base_url: bool,
}

/// Largest KDS answer read: a VCEK is ~1.5 KiB, the ASK+ARK bundle ~4 KiB.
/// Bounds what a mirror or proxy can make the guest buffer at boot.
pub const MAX_KDS_BODY: usize = 64 * 1024;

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
            cache_dir: None,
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
        if self.product != "auto" && parse_product(&self.product).is_none() {
            return Err(SnpError::Config(format!(
                "kds.product '{}' is not auto or one of {PRODUCT_NAMES}",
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

/// The product names `tee.snp.kds.product` accepts besides `auto`, as the
/// error messages list them. `sev` also takes the Genoa-family aliases
/// `bergamo` and `siena`.
const PRODUCT_NAMES: &str = "Milan, Genoa, Turin, Venice";

/// A configured product name, through `sev`'s own table (case-insensitive;
/// the SEV-only generations are compiled out, so `rome` is refused).
fn parse_product(name: &str) -> Option<Generation> {
    Generation::try_from(name.to_string()).ok()
}

/// What the KDS is asked for a report.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KdsRequest {
    /// The KDS path segment for the chip's product line (`Milan`, `Genoa`,
    /// `Turin`, `Venice`), from [`sev::Generation::titlecase`].
    pub product: String,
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
        // The same CPUID table `sev` picks the report's TCB layout with, so
        // the product the report decodes under and the one the KDS is asked
        // for cannot drift apart.
        let generation = if configured.eq_ignore_ascii_case("auto") {
            match (report.cpuid_fam_id, report.cpuid_mod_id) {
                (Some(fam), Some(model)) => Generation::identify_cpu(fam, model).map_err(|_| {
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
            parse_product(configured).ok_or_else(|| {
                SnpError::Kds(format!(
                    "tee.snp.kds.product '{configured}' is not one of auto, {PRODUCT_NAMES}"
                ))
            })?
        };
        Ok(Self {
            product: generation.titlecase(),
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
            self.product,
            hex::encode(self.chip_id),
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
            self.product
        )
    }
}

/// Split a PEM bundle into DER certificates, in order.
pub fn split_pem_bundle(pem: &[u8]) -> Result<Vec<Vec<u8>>, SnpError> {
    use x509_cert::der::Encode;

    let certs = x509_cert::Certificate::load_pem_chain(pem)
        .map_err(|e| SnpError::MalformedCertificate(format!("PEM bundle: {e}")))?;
    if certs.is_empty() {
        return Err(SnpError::MalformedCertificate(
            "PEM bundle holds no certificate".into(),
        ));
    }
    certs
        .iter()
        .map(|cert| {
            cert.to_der()
                .map_err(|e| SnpError::MalformedCertificate(format!("PEM bundle: {e}")))
        })
        .collect()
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

    /// Run `fetch` against a fresh HTTP client on a plain thread, and wait
    /// for it.
    ///
    /// The blocking reqwest client refuses to be built or waited on inside
    /// a Tokio runtime context (it runs its own runtime on an internal
    /// thread, and its `Drop` joins that thread), and the boot runs inside
    /// one; so the client lives and dies on a thread of its own, one per
    /// fetch rather than one per URL. The caller waits: this is boot, and
    /// nothing proceeds without the chain. `boot_cluster` wraps the
    /// synchronous boot steps in `block_in_place` on a multi-thread
    /// runtime, so the wait does not hold an executor thread hostage.
    fn on_fetch_thread<T: Send>(
        &self,
        fetch: impl FnOnce(&reqwest::blocking::Client) -> Result<T, SnpError> + Send,
    ) -> Result<T, SnpError> {
        let timeout = Duration::from_secs(self.config.timeout_secs);
        let insecure = self.config.allow_insecure_base_url;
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
                fetch(&client)
            })
            .join()
            .unwrap_or_else(|_| Err(SnpError::Kds("fetch thread panicked".into())))
        })
    }

    /// GET `url` on its own fetch thread.
    fn get(&self, url: &str) -> Result<Vec<u8>, SnpError> {
        self.on_fetch_thread(|client| self.get_with_retries(client, url))
    }

    /// GET `url` with `client`, retrying transient failures up to
    /// `kds.retries` times.
    fn get_with_retries(
        &self,
        client: &reqwest::blocking::Client,
        url: &str,
    ) -> Result<Vec<u8>, SnpError> {
        let retries = self.config.retries;
        let mut attempt = 0u32;
        loop {
            match Self::get_once(client, url) {
                Ok(body) => return Ok(body),
                Err(Transient(e, retry_after)) if attempt < retries => {
                    // Exponential backoff with jitter, capped, honouring
                    // Retry-After when the server states one.
                    let base = Duration::from_millis(500u64 << attempt.min(4));
                    let jitter = Duration::from_millis(u64::from(
                        rand_core::RngCore::next_u32(&mut rand_core::OsRng) % 250,
                    ));
                    let wait = retry_after
                        .unwrap_or(base + jitter)
                        .min(Duration::from_secs(15));
                    warn!(
                        url,
                        attempt = attempt + 1,
                        error = %e,
                        wait_ms = u64::try_from(wait.as_millis()).unwrap_or(u64::MAX),
                        "KDS request failed; retrying"
                    );
                    std::thread::sleep(wait);
                    attempt += 1;
                }
                Err(Transient(e, _)) => {
                    return Err(SnpError::Kds(format!(
                        "GET {url}: {e} (after {retries} retries)"
                    )))
                }
                Err(Permanent(e)) => return Err(SnpError::Kds(e)),
            }
        }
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
        if let Some(len) = response.content_length() {
            if len > MAX_KDS_BODY as u64 {
                return Err(Permanent(format!(
                    "GET {url}: body of {len} bytes exceeds the {MAX_KDS_BODY}-byte limit"
                )));
            }
        }
        let mut body = Vec::new();
        let mut response = response;
        (&mut response)
            .take(MAX_KDS_BODY as u64 + 1)
            .read_to_end(&mut body)
            .map_err(|e| Transient(format!("reading body: {e}"), None))?;
        if body.len() > MAX_KDS_BODY {
            return Err(Permanent(format!(
                "GET {url}: body exceeds the {MAX_KDS_BODY}-byte limit"
            )));
        }
        if status.is_success() {
            return Ok(body);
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

    /// `[VCEK, ASK, ARK]` (DER) for `report`, from the files if they hold it
    /// and from the KDS otherwise.
    pub fn fetch_chain(&self, report_bytes: &[u8]) -> Result<FetchedChain, SnpError> {
        let report = SnpReport::from_bytes(report_bytes)
            .map_err(|e| SnpError::MalformedReport(e.to_string()))?;
        let request = KdsRequest::from_report(&report, &self.config.product)?;
        let cached = self.cache_paths(&request);
        if let Some((vcek_path, chain_path)) = &cached {
            match read_cached(vcek_path, chain_path) {
                Ok(Some((vcek, bundle))) => match assemble_chain(&vcek, &bundle) {
                    Ok(chain) => {
                        info!(
                            path = %vcek_path.display(),
                            "VCEK chain read from the local cache; the KDS was not asked"
                        );
                        return Ok(FetchedChain {
                            chain,
                            pending: None,
                        });
                    }
                    // A damaged entry must not stop the boot for ever.
                    Err(e) => warn!(error = %e, "cached VCEK chain is unusable; fetching it again"),
                },
                Ok(None) => {}
                Err(e) => warn!(error = %e, "could not read the cached VCEK chain"),
            }
        }

        info!(
            product = %request.product,
            chip_id = %hex::encode(request.chip_id),
            bootloader = request.bootloader,
            tee = request.tee,
            snp = request.snp,
            microcode = request.microcode,
            base_url = %self.config.base_url,
            "the host provisioned no complete certificate table: fetching the VCEK chain from the KDS (RFC-0013)"
        );
        let vcek_url = request.vcek_url(&self.config.base_url);
        let chain_url = request.cert_chain_url(&self.config.base_url);
        let (vcek, bundle) = self.on_fetch_thread(|client| {
            Ok((
                self.get_with_retries(client, &vcek_url)?,
                self.get_with_retries(client, &chain_url)?,
            ))
        })?;
        let chain = assemble_chain(&vcek, &bundle)?;
        Ok(FetchedChain {
            chain,
            pending: cached.map(|(vcek_path, chain_path)| PendingCache {
                vcek_path,
                chain_path,
                vcek,
                bundle,
            }),
        })
    }

    /// Where this chip and TCB keep their copy, if a cache is configured.
    fn cache_paths(&self, request: &KdsRequest) -> Option<(PathBuf, PathBuf)> {
        let dir = PathBuf::from(self.config.cache_dir.as_ref()?);
        let key = format!(
            "{}-{}-bl{}-tee{}-snp{}-uc{}",
            request.product,
            hex::encode(request.chip_id),
            request.bootloader,
            request.tee,
            request.snp,
            request.microcode
        );
        Some((
            dir.join(format!("kds-{key}.vcek")),
            dir.join(format!("kds-{key}.chain")),
        ))
    }
}

/// A chain, and what to keep once the caller has verified it. The files are
/// written only then: a mirror that answered wrongly once would otherwise hold
/// that answer for every later start, where before this a new start healed it.
#[derive(Debug)]
pub struct FetchedChain {
    pub chain: Vec<Vec<u8>>,
    pending: Option<PendingCache>,
}

#[derive(Debug)]
struct PendingCache {
    vcek_path: PathBuf,
    chain_path: PathBuf,
    vcek: Vec<u8>,
    bundle: Vec<u8>,
}

impl FetchedChain {
    /// A chain the host provisioned: there is nothing to keep.
    fn host_provisioned(chain: Vec<Vec<u8>>) -> Self {
        Self {
            chain,
            pending: None,
        }
    }

    /// Keep what the KDS answered, now that it has verified for this host.
    pub fn keep(&self) {
        let Some(p) = &self.pending else { return };
        match write_cached(&p.vcek_path, &p.chain_path, &p.vcek, &p.bundle) {
            Ok(()) => info!(path = %p.vcek_path.display(), "VCEK chain cached"),
            Err(e) => warn!(error = %e, "could not cache the VCEK chain"),
        }
    }
}

/// Parse and shape what the KDS answers, from the network or from the cache.
fn assemble_chain(vcek: &[u8], bundle: &[u8]) -> Result<Vec<Vec<u8>>, SnpError> {
    let vcek = normalise_der(vcek)?;
    let bundle = split_pem_bundle(bundle)?;
    let [ask, ark] = <[Vec<u8>; 2]>::try_from(bundle).map_err(|b| {
        SnpError::Kds(format!(
            "cert_chain bundle holds {} certificates, expected ASK and ARK",
            b.len()
        ))
    })?;
    Ok(vec![vcek, ask, ark])
}

/// `Ok(None)` when no entry exists yet, which is the first boot on a host.
fn read_cached(
    vcek_path: &Path,
    chain_path: &Path,
) -> Result<Option<(Vec<u8>, Vec<u8>)>, SnpError> {
    let read = |p: &Path| -> Result<Option<Vec<u8>>, SnpError> {
        match std::fs::read(p) {
            Ok(b) if b.is_empty() || b.len() > MAX_KDS_BODY => Err(SnpError::Kds(format!(
                "cached {}: {} bytes is not a certificate",
                p.display(),
                b.len()
            ))),
            Ok(b) => Ok(Some(b)),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(SnpError::Kds(format!("read {}: {e}", p.display()))),
        }
    };
    match (read(vcek_path)?, read(chain_path)?) {
        (Some(v), Some(c)) => Ok(Some((v, c))),
        _ => Ok(None),
    }
}

/// Write both files, owner-only, through a temporary name so a reader never
/// sees half of one.
fn write_cached(
    vcek_path: &Path,
    chain_path: &Path,
    vcek: &[u8],
    bundle: &[u8],
) -> Result<(), SnpError> {
    for (path, bytes) in [(vcek_path, vcek), (chain_path, bundle)] {
        // One temp name per file: two instances sharing a directory must not
        // leave a VCEK where the bundle belongs.
        let tmp = path.with_extension(format!(
            "{}.tmp",
            path.extension().unwrap_or_default().to_string_lossy()
        ));
        let write = || -> std::io::Result<()> {
            use std::io::Write as _;
            let mut options = std::fs::OpenOptions::new();
            options.write(true).create(true).truncate(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt as _;
                options.mode(0o600);
            }
            options.open(&tmp)?.write_all(bytes)?;
            std::fs::rename(&tmp, path)
        };
        write().map_err(|e| SnpError::Kds(format!("write {}: {e}", path.display())))?;
    }
    Ok(())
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
        let (fetched, origin) = if raw.cert_chain.len() == CERT_CHAIN_LEN {
            (
                FetchedChain::host_provisioned(std::mem::take(&mut raw.cert_chain)),
                "host-provisioned",
            )
        } else {
            if !self.client.config.enabled {
                return Err(SnpError::IncompleteChain(format!(
                    "the host provided {} of {CERT_CHAIN_LEN} certificates and tee.snp.kds.enabled is false",
                    raw.cert_chain.len()
                )));
            }
            // Not a warning: `fetch_chain` logs that it is completing the
            // table, and a wrong chain fails the boot below by name.
            (self.client.fetch_chain(&raw.report)?, "fetched")
        };
        // The RFC's promise: a wrong or hostile chain is a startup failure,
        // not a stream every verifier rejects later. Whichever way the
        // chain arrived — provisioned by the host or fetched from the KDS,
        // both host-controlled — run the same check a consumer runs: chain
        // to the trusted roots, report signed by the VCEK, before it is
        // ever presented.
        bdp_sync_validator::verify_snp_report(&raw.report, &fetched.chain, &self.roots).map_err(
            |e| {
                SnpError::UnverifiedChain(format!(
                    "the {origin} chain does not verify for this report: {e}"
                ))
            },
        )?;
        // Only here: the files then hold a chain that verified on this host.
        fetched.keep();
        raw.cert_chain = fetched.chain;
        Ok(raw)
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)] // test code: a panic is the report

    use super::*;
    use std::io::{Read, Write};
    use std::net::TcpListener;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Arc;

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
    fn test_product_inference_and_names_follow_sev() {
        // `sev` owns the CPUID table; this pins what the KDS path is built
        // from, including the Venice models the old local table folded into
        // Turin and the Genoa-family aliases it refused.
        let infer = |fam, model| {
            Generation::identify_cpu(fam, model)
                .ok()
                .map(|g| g.titlecase())
        };
        assert_eq!(infer(0x19, 0x01).as_deref(), Some("Milan"));
        assert_eq!(infer(0x19, 0x11).as_deref(), Some("Genoa"));
        assert_eq!(infer(0x19, 0xA1).as_deref(), Some("Genoa"));
        assert_eq!(infer(0x1A, 0x02).as_deref(), Some("Turin"));
        assert_eq!(infer(0x1A, 0x50).as_deref(), Some("Venice"));
        assert_eq!(infer(0x17, 0x31), None);
        let parse = |name| parse_product(name).map(|g| g.titlecase());
        assert_eq!(parse("milan").as_deref(), Some("Milan"));
        assert_eq!(parse("Turin").as_deref(), Some("Turin"));
        assert_eq!(parse("bergamo").as_deref(), Some("Genoa"));
        assert_eq!(parse("rome"), None);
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
        assert!(url.contains(&hex::encode(report.chip_id)));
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
            cache_dir: None,
            allow_insecure_base_url: true,
        }
    }

    /// The chain is immutable for one chip at one TCB, so a second start must
    /// read the files and leave the KDS alone.
    #[test]
    fn test_a_kept_chain_is_used_and_the_kds_is_not_asked_again() {
        let dir = std::env::temp_dir().join(format!("bdp-kds-cache-{}", std::process::id()));
        std::fs::create_dir_all(&dir).expect("cache dir");

        let base = serve_kds(VCEK_DER.to_vec(), milan_bundle_pem());
        let mut first_cfg = config(&base, "Milan");
        first_cfg.cache_dir = Some(dir.to_string_lossy().into_owned());
        let first = KdsClient::new(first_cfg)
            .fetch_chain(&milan_report())
            .expect("the first start fetches");
        assert_eq!(first.chain.len(), CERT_CHAIN_LEN);
        assert!(
            std::fs::read_dir(&dir).unwrap().next().is_none(),
            "nothing is kept until the caller has verified the chain"
        );
        first.keep();
        assert_eq!(
            std::fs::read_dir(&dir).unwrap().count(),
            2,
            "the VCEK and the bundle are both kept"
        );

        // Nothing listens on this port, so only the cache can answer.
        let mut offline = config("http://127.0.0.1:1", "Milan");
        offline.cache_dir = Some(dir.to_string_lossy().into_owned());
        offline.retries = 0;
        let second = KdsClient::new(offline)
            .fetch_chain(&milan_report())
            .expect("the second start reads the cache");
        assert_eq!(
            second.chain, first.chain,
            "the kept chain is the fetched chain"
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A file that no longer parses must not lock a host out of its chain:
    /// the start says so and asks the KDS again.
    #[test]
    fn test_a_damaged_entry_is_replaced_rather_than_obeyed() {
        let dir = std::env::temp_dir().join(format!("bdp-kds-damaged-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("cache dir");

        let base = serve_kds(VCEK_DER.to_vec(), milan_bundle_pem());
        let mut cfg = config(&base, "Milan");
        cfg.cache_dir = Some(dir.to_string_lossy().into_owned());
        let client = KdsClient::new(cfg);
        client
            .fetch_chain(&milan_report())
            .expect("the first start fetches")
            .keep();

        let vcek_file = std::fs::read_dir(&dir)
            .unwrap()
            .filter_map(Result::ok)
            .map(|e| e.path())
            .find(|p| p.extension().is_some_and(|e| e == "vcek"))
            .expect("the VCEK was kept");
        std::fs::write(&vcek_file, b"not a certificate").expect("damage it");

        let again = client
            .fetch_chain(&milan_report())
            .expect("a damaged entry falls through to the KDS");
        assert_eq!(again.chain.len(), CERT_CHAIN_LEN);
        again.keep();
        assert_eq!(
            std::fs::read(&vcek_file).expect("read back"),
            VCEK_DER.to_vec(),
            "the damaged file is replaced by what the KDS answered"
        );

        let _ = std::fs::remove_dir_all(&dir);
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

    /// A stand-in that answers every request with `bytes` of body, with or
    /// without a `Content-Length`, and counts the requests it served.
    fn serve_oversized(bytes: usize, content_length: bool) -> (String, Arc<AtomicUsize>) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        let served = Arc::new(AtomicUsize::new(0));
        let counter = Arc::clone(&served);
        std::thread::spawn(move || {
            for stream in listener.incoming() {
                let Ok(mut stream) = stream else { break };
                let mut buf = [0u8; 4096];
                let _ = stream.read(&mut buf);
                counter.fetch_add(1, Ordering::SeqCst);
                let body = vec![b'A'; bytes];
                if content_length {
                    let _ = write!(
                        stream,
                        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        body.len()
                    );
                } else {
                    // No length: the body ends when the connection does.
                    let _ = write!(stream, "HTTP/1.1 200 OK\r\nConnection: close\r\n\r\n");
                }
                let _ = stream.write_all(&body);
            }
        });
        (base, served)
    }

    /// A KDS (or anything on the path) that answers with a body past the
    /// cap is refused, whether or not it declares a `Content-Length`, and
    /// the refusal is permanent: the client does not retry it.
    #[test]
    fn test_an_oversized_body_is_refused_and_not_retried() {
        for content_length in [true, false] {
            let (base, served) = serve_oversized(MAX_KDS_BODY + 1024, content_length);
            let client = KdsClient::new(config(&base, "Milan"));
            let err = client
                .get(&format!("{base}/vcek/v1/Milan/cert_chain"))
                .unwrap_err();
            assert!(
                matches!(&err, SnpError::Kds(m) if m.contains("limit")),
                "content_length={content_length}: {err}"
            );
            assert_eq!(
                served.load(Ordering::SeqCst),
                1,
                "an oversized body is permanent, not a transient failure to retry \
                 (content_length={content_length})"
            );
        }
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
