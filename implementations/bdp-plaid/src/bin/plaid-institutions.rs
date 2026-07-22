#![allow(clippy::print_stdout, clippy::print_stderr, clippy::exit)]
// CLI tool — stdout/stderr output and process::exit are the intended interface.

//! CLI tool that generates a HOCON catalog of Plaid-supported financial
//! institutions from the live Plaid `/institutions/get` API.
//!
//! Shares its record model, override merge, HOCON formatting, and common CLI
//! flags with `yapily-institutions` via the `bdp-institution-catalog` crate;
//! only the provider-specific parts (auth, product/country filters, coverage
//! CSV, ABA identifiers) live here. The emitted record shape is:
//!
//! ```hocon
//! institutions = [
//!   {iid:"ins_127254",c:["US"],name:"Newton Federal Bank",brand:"...",gids:["aba:261170371"]}
//! ]
//! ```
//!
//! By default the coverage CSV for the requested countries is downloaded to
//! populate `brand`. An `--override` CSV can replace fields or supply missing
//! `gids` (rescuing records the API left without one — see the shared crate).
//!
//! Usage:
//!
//! ```sh
//! cargo run --bin plaid-institutions -- \
//!     --client-id YOUR_CLIENT_ID --secret YOUR_SECRET \
//!     --env production --country US \
//!     --override overrides.csv \
//!     --output resources/institutions.conf
//! ```

use std::collections::HashMap;
use std::fs;

use bdp_institution_catalog::cli::CommonArgs;
use bdp_institution_catalog::{
    apply_overrides, format_hocon, format_override_csv, parse_override_csv, resolve_brand,
    unique_sorted, Override, Record,
};
use bdp_plaid::{PlaidClient, PlaidInstitution};
use clap::{Parser, ValueEnum};

/// Maximum institutions per page accepted by `/institutions/get`.
const MAX_PAGE_SIZE: u32 = 500;

/// A Plaid API environment, selecting the base URL to target.
#[derive(Clone, Copy, Debug, ValueEnum)]
enum PlaidEnv {
    /// `https://sandbox.plaid.com` — test data, limited institution set.
    Sandbox,
    /// `https://development.plaid.com` — real data against live institutions.
    Development,
    /// `https://production.plaid.com` — production traffic.
    Production,
}

impl PlaidEnv {
    /// The Plaid API base URL for this environment.
    fn base_url(self) -> &'static str {
        match self {
            PlaidEnv::Sandbox => "https://sandbox.plaid.com",
            PlaidEnv::Development => "https://development.plaid.com",
            PlaidEnv::Production => "https://production.plaid.com",
        }
    }
}

/// Products an institution must support to be included, by default. Applied as
/// Plaid's server-side product filter (institution must support **all**).
const DEFAULT_PRODUCTS: [&str; 3] = ["auth", "transactions", "transactions_refresh"];

/// Plaid's downloadable US institution coverage CSV.
const US_COVERAGE_URL: &str = "https://plaid.com/documents/us_institution_coverage.csv";

/// Plaid's downloadable Europe institution coverage CSV.
const EU_COVERAGE_URL: &str = "https://plaid.com/documents/eu_institution_coverage.csv";

/// ISO codes the `EU` `--country` group expands to — also the set covered by
/// Plaid's Europe coverage CSV. GB is intentionally excluded (use `UK`/`GB`).
const EU_COUNTRIES: [&str; 17] = [
    "IE", "FR", "ES", "NL", "DE", "IT", "PL", "DK", "NO", "SE", "EE", "LT", "LV", "PT", "BE", "AT",
    "FI",
];

/// Generate a HOCON catalog of Plaid-supported financial institutions.
#[derive(Parser)]
#[command(about = "Generate a HOCON catalog of Plaid-supported financial institutions")]
struct Cli {
    /// Flags common to every provider's institution-catalog tool.
    #[command(flatten)]
    common: CommonArgs,

    /// Country to include. An ISO 3166-1 alpha-2 code, or a group alias:
    /// `EU` (expands to Plaid's European coverage set) or `UK` (→ `GB`).
    /// Repeat for multiple.
    #[arg(long = "country", default_values_t = [String::from("US")])]
    countries: Vec<String>,

    /// Plaid product an institution must support. Repeat for multiple; an
    /// institution is kept only if it supports all of them. Pass
    /// `--product ""` once to disable product filtering entirely.
    #[arg(long = "product", default_values_t = DEFAULT_PRODUCTS.map(String::from))]
    products: Vec<String>,

    /// Plaid API environment to target (ignored when `--base-url` is set).
    #[arg(long, value_enum, default_value_t = PlaidEnv::Production)]
    env: PlaidEnv,

    /// Path to a local Plaid institution coverage CSV used to populate `brand`,
    /// instead of downloading it. Repeat to merge several. Both the US
    /// (`institution_id,name,...`) and Europe (`id,brand_name,...`) schemas are
    /// auto-detected. When omitted, the coverage CSV for the requested
    /// countries is downloaded automatically.
    #[arg(long = "coverage-csv", value_name = "FILE")]
    coverage_csv: Vec<String>,

    /// Skip coverage entirely: do not download or read any coverage CSV.
    #[arg(long)]
    no_coverage: bool,

    /// Number of institutions to request per page (clamped to 1..=500).
    #[arg(long, default_value_t = MAX_PAGE_SIZE)]
    page_size: u32,
}

#[tokio::main]
async fn main() {
    let cli = Cli::parse();

    // An explicit --base-url wins; otherwise derive it from --env.
    let base_url = cli
        .common
        .base_url
        .clone()
        .unwrap_or_else(|| cli.env.base_url().to_string());

    let client = PlaidClient::new(&base_url, &cli.common.client_id, &cli.common.secret);
    // Expand group aliases (EU, UK) into concrete ISO codes.
    let countries = expand_countries(&cli.countries);
    let country_refs: Vec<&str> = countries.iter().map(String::as_str).collect();
    // A single `--product ""` disables filtering.
    let product_refs: Vec<&str> = cli
        .products
        .iter()
        .map(String::as_str)
        .filter(|p| !p.is_empty())
        .collect();

    eprintln!(
        "Fetching institutions from Plaid ({base_url}) for {countries:?}, products {product_refs:?}...",
    );

    let mut institutions: Vec<PlaidInstitution> = Vec::new();
    let mut offset: u64 = 0;
    loop {
        let page = client
            .institutions_get(cli.page_size, offset, &country_refs, &product_refs)
            .await
            .unwrap_or_else(|e| {
                eprintln!("Failed to fetch institutions: {e}");
                std::process::exit(1);
            });
        let fetched = page.institutions.len() as u64;
        institutions.extend(page.institutions);
        offset += fetched;
        eprintln!(
            "Fetched {}/{} institutions...",
            institutions.len(),
            page.total
        );
        if fetched == 0 || offset >= page.total {
            break;
        }
    }

    if institutions.is_empty() {
        eprintln!("No institutions returned for the requested filters.");
        std::process::exit(0);
    }

    // Brand names from coverage CSV (optional).
    let brands = if cli.no_coverage {
        HashMap::new()
    } else if cli.coverage_csv.is_empty() {
        download_brands(&coverage_urls_for(&countries)).await
    } else {
        load_brands_from_files(&cli.coverage_csv)
    };
    if !brands.is_empty() {
        eprintln!("Loaded {} brand names from coverage CSV(s).", brands.len());
    }

    // Build catalog records. gids come from valid ABA routing numbers (US);
    // other jurisdictions may have none until an override supplies them.
    // `brand` = the coverage-CSV brand when known, else derived from the name.
    let fetched = institutions.len();
    let mut records: Vec<Record> = institutions
        .into_iter()
        .map(|i| Record {
            gids: unique_sorted(
                i.routing_numbers
                    .iter()
                    .filter(|r| is_valid_aba(r))
                    .map(|r| format!("aba:{r}")),
            ),
            brand: resolve_brand(brands.get(&i.institution_id).map(String::as_str), &i.name),
            iid: i.institution_id,
            countries: i.country_codes,
            name: i.name,
        })
        .collect();

    // Merge operator overrides, then keep only records with a gid — so an
    // override that supplies gids rescues a record the API left without one.
    let overrides = load_overrides(&cli.common.overrides);
    let applied = apply_overrides(&mut records, &overrides);
    if !overrides.is_empty() {
        eprintln!(
            "Loaded {} override rows; applied to {applied} institutions.",
            overrides.len(),
        );
    }

    // Partition into kept (has a gid) and dropped (no gid). Overrides have
    // already run, so only genuinely gid-less institutions drop out.
    let (mut records, mut dropped): (Vec<Record>, Vec<Record>) =
        records.into_iter().partition(|r| !r.gids.is_empty());
    eprintln!(
        "{fetched} institutions fetched; dropped {} with no gid, keeping {}.",
        dropped.len(),
        records.len(),
    );

    // Optionally write the dropped (no-gid) institutions as an override-ready CSV.
    if let Some(path) = &cli.common.dropped_output {
        dropped.sort_by(|a, b| a.iid.cmp(&b.iid));
        let csv = format_override_csv(&dropped);
        fs::write(path, &csv).unwrap_or_else(|e| {
            eprintln!("Failed to write {path}: {e}");
            std::process::exit(1);
        });
        eprintln!("Wrote {} no-gid institutions to {path}", dropped.len());
    }

    if records.is_empty() {
        eprintln!("No institutions with a gid remain.");
        std::process::exit(0);
    }

    records.sort_by(|a, b| a.iid.cmp(&b.iid));
    let hocon = format_hocon(&records, "Plaid /institutions/get");

    match cli.common.output {
        Some(path) => {
            fs::write(&path, &hocon).unwrap_or_else(|e| {
                eprintln!("Failed to write {path}: {e}");
                std::process::exit(1);
            });
            eprintln!("Wrote {} institutions to {path}", records.len());
        }
        None => print!("{hocon}"),
    }
}

/// Validate a US ABA routing transit number (9 digits, mod-10 checksum).
fn is_valid_aba(routing: &str) -> bool {
    if routing.len() != 9 || !routing.bytes().all(|b| b.is_ascii_digit()) {
        return false;
    }
    let d: Vec<u32> = routing.bytes().map(|b| u32::from(b - b'0')).collect();
    let sum = 3 * (d[0] + d[3] + d[6]) + 7 * (d[1] + d[4] + d[7]) + (d[2] + d[5] + d[8]);
    sum % 10 == 0
}

// ── Override CSV (shared parser, local file IO) ────────────────────────

/// Load and merge override CSVs. An unreadable/invalid file is fatal.
fn load_overrides(paths: &[String]) -> HashMap<String, Override> {
    let mut map = HashMap::new();
    for path in paths {
        let file = fs::File::open(path).unwrap_or_else(|e| {
            eprintln!("Failed to open override CSV {path}: {e}");
            std::process::exit(1);
        });
        parse_override_csv(file, &mut map).unwrap_or_else(|e| {
            eprintln!("Failed to parse override CSV {path}: {e}");
            std::process::exit(1);
        });
    }
    map
}

// ── Coverage CSV (brand names) ─────────────────────────────────────────

/// Decide which coverage CSV URLs to download for the requested countries.
fn coverage_urls_for(countries: &[String]) -> Vec<&'static str> {
    let mut urls = Vec::new();
    if countries.iter().any(|c| c == "US") {
        urls.push(US_COVERAGE_URL);
    }
    if countries.iter().any(|c| EU_COUNTRIES.contains(&c.as_str())) {
        urls.push(EU_COVERAGE_URL);
    }
    urls
}

/// Expand `--country` group aliases into concrete ISO 3166-1 alpha-2 codes:
/// `EU` → the [`EU_COUNTRIES`] set, `UK` → `GB`; any other value passes through.
/// The result is de-duplicated and sorted.
fn expand_countries(input: &[String]) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for c in input {
        match c.as_str() {
            "EU" => out.extend(EU_COUNTRIES.iter().map(|s| (*s).to_string())),
            "UK" => out.push("GB".to_string()),
            other => out.push(other.to_string()),
        }
    }
    unique_sorted(out)
}

/// Download coverage CSVs and merge brand names. A failure only warns.
async fn download_brands(urls: &[&str]) -> HashMap<String, String> {
    let mut map = HashMap::new();
    for url in urls {
        eprintln!("Downloading coverage CSV: {url}");
        match download_text(url).await {
            Ok(body) => {
                if let Err(e) = parse_brand_csv(body.as_bytes(), &mut map) {
                    eprintln!("Warning: failed to parse coverage CSV {url}: {e} (skipping)");
                }
            }
            Err(e) => eprintln!("Warning: failed to download coverage CSV {url}: {e} (skipping)"),
        }
    }
    map
}

/// Fetch a URL and return its body as text.
async fn download_text(url: &str) -> Result<String, reqwest::Error> {
    reqwest::get(url).await?.error_for_status()?.text().await
}

/// Load brand names from local coverage CSVs. An unreadable file is fatal.
fn load_brands_from_files(paths: &[String]) -> HashMap<String, String> {
    let mut map = HashMap::new();
    for path in paths {
        let file = fs::File::open(path).unwrap_or_else(|e| {
            eprintln!("Failed to open coverage CSV {path}: {e}");
            std::process::exit(1);
        });
        parse_brand_csv(file, &mut map).unwrap_or_else(|e| {
            eprintln!("Failed to parse coverage CSV {path}: {e}");
            std::process::exit(1);
        });
    }
    map
}

/// Parse one coverage CSV into `institution_id -> brand`. Auto-detects the US
/// (`institution_id,name,...`) and Europe (`id,brand_name,...`) schemas.
fn parse_brand_csv<R: std::io::Read>(
    reader: R,
    map: &mut HashMap<String, String>,
) -> Result<(), csv::Error> {
    let mut rdr = csv::ReaderBuilder::new()
        .comment(Some(b'#'))
        .flexible(true)
        .from_reader(reader);

    let headers = rdr.headers()?.clone();
    let col = |name: &str| headers.iter().position(|h| h == name);
    let id_idx = col("institution_id").or_else(|| col("id"));
    let brand_idx = col("brand_name").or_else(|| col("name"));

    let (Some(id_idx), Some(brand_idx)) = (id_idx, brand_idx) else {
        eprintln!("Coverage CSV header not recognized: {headers:?}");
        std::process::exit(1);
    };

    for record in rdr.records() {
        let record = record?;
        if let (Some(id), Some(brand)) = (record.get(id_idx), record.get(brand_idx)) {
            let (id, brand) = (id.trim(), brand.trim());
            if !id.is_empty() && !brand.is_empty() {
                map.insert(id.to_string(), brand.to_string());
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn accepts_and_rejects_aba_numbers() {
        assert!(is_valid_aba("261170371"));
        assert!(is_valid_aba("021000021"));
        assert!(!is_valid_aba("261170372"), "bad checksum");
        assert!(!is_valid_aba("12345678"), "too short");
        assert!(!is_valid_aba("12345678X"), "non-digit");
    }

    #[test]
    fn coverage_urls_follow_requested_countries() {
        assert_eq!(
            coverage_urls_for(&[String::from("US")]),
            vec![US_COVERAGE_URL]
        );
        assert_eq!(
            coverage_urls_for(&[String::from("DE")]),
            vec![EU_COVERAGE_URL]
        );
        assert_eq!(
            coverage_urls_for(&[String::from("US"), String::from("FR")]),
            vec![US_COVERAGE_URL, EU_COVERAGE_URL],
        );
        assert!(coverage_urls_for(&[String::from("CA")]).is_empty());
    }

    #[test]
    fn expands_country_groups() {
        assert_eq!(expand_countries(&[String::from("US")]), vec!["US"]);
        assert_eq!(expand_countries(&[String::from("UK")]), vec!["GB"]);

        let eu = expand_countries(&[String::from("EU")]);
        assert_eq!(eu.len(), EU_COUNTRIES.len());
        assert!(eu.contains(&"DE".to_string()) && eu.contains(&"FR".to_string()));
        assert!(
            !eu.contains(&"GB".to_string()),
            "GB is not part of the EU group"
        );

        // Group + duplicates collapse to a unique, sorted set.
        assert_eq!(
            expand_countries(&[String::from("US"), String::from("US"), String::from("UK")]),
            vec!["GB", "US"],
        );
        // EU group is expanded even when combined with US.
        let mixed = expand_countries(&[String::from("US"), String::from("EU")]);
        assert!(mixed.contains(&"US".to_string()) && mixed.contains(&"DE".to_string()));
    }

    #[test]
    fn parses_us_and_europe_coverage_schemas() {
        let us = "# gen\ninstitution_id,name,country\nins_1,Newton Federal Bank,US\n";
        let eu = "# gen\nid,brand_name,institution_name,country_code\nins_2,ABN AMRO,ABN AMRO - Corporate,BE\n";
        let mut map = HashMap::new();
        parse_brand_csv(us.as_bytes(), &mut map).unwrap();
        parse_brand_csv(eu.as_bytes(), &mut map).unwrap();
        assert_eq!(
            map.get("ins_1").map(String::as_str),
            Some("Newton Federal Bank")
        );
        assert_eq!(map.get("ins_2").map(String::as_str), Some("ABN AMRO"));
    }
}
