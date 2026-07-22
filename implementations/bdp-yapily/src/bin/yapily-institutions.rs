#![allow(clippy::print_stdout, clippy::print_stderr, clippy::exit)]
// CLI tool — stdout/stderr output and process::exit are the intended interface.

//! CLI tool that generates a HOCON catalog of Yapily-supported financial
//! institutions from the live Yapily `/institutions` API.
//!
//! Shares its record model, override merge, HOCON formatting, and common CLI
//! flags with `plaid-institutions` via the `bdp-institution-catalog` crate; the
//! two emit the **same record shape** and accept the **same flags**. Only the
//! provider-specific parts (auth, BIC identifiers) live here. Every institution
//! Yapily supports that ends up with at least one BIC gid is included:
//!
//! ```hocon
//! institutions = [
//!   {iid:"hsbc",c:["GB"],name:"HSBC Holdings plc",brand:"HSBC",gids:["bic:HBUKGB4B"]}
//! ]
//! ```
//!
//! An `--override` CSV can replace fields or supply missing `gids` (rescuing a
//! record the API left without one — see the shared crate).
//!
//! Usage:
//!
//! ```sh
//! cargo run --bin yapily-institutions -- \
//!     --client-id YOUR_KEY --secret YOUR_SECRET \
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
use bdp_yapily::YapilyClient;
use clap::Parser;

/// Yapily production API base URL — the default target.
const DEFAULT_BASE_URL: &str = "https://api.yapily.com";

/// Generate a HOCON catalog of Yapily-supported financial institutions.
#[derive(Parser)]
#[command(about = "Generate a HOCON catalog of Yapily-supported financial institutions")]
struct Cli {
    /// Flags common to every provider's institution-catalog tool.
    #[command(flatten)]
    common: CommonArgs,
}

#[tokio::main]
async fn main() {
    let cli = Cli::parse();

    // Shared `--base-url` is optional; default to Yapily production.
    let base_url = cli
        .common
        .base_url
        .clone()
        .unwrap_or_else(|| DEFAULT_BASE_URL.to_string());

    let client =
        YapilyClient::new_with_base_url(&base_url, &cli.common.client_id, &cli.common.secret);

    eprintln!("Fetching institutions from Yapily ({base_url})...");

    let institutions = client.list_institutions().await.unwrap_or_else(|e| {
        eprintln!("Failed to fetch institutions: {e}");
        std::process::exit(1);
    });
    eprintln!("Fetched {} institutions.", institutions.len());
    let fetched = institutions.len();

    // Build catalog records. gids come from valid BICs; `brand` is the short
    // name (dropped at format time when equal to `name`).
    let mut records: Vec<Record> = institutions
        .into_iter()
        .map(|inst| {
            let countries = unique_sorted(
                inst.countries
                    .iter()
                    .map(|c| c.country_code.clone())
                    .filter(|c| !c.is_empty()),
            );
            let gids = unique_sorted(
                inst.countries
                    .iter()
                    .filter_map(|c| c.bic.as_deref())
                    .filter(|bic| is_valid_bic(bic))
                    .map(|bic| format!("bic:{bic}")),
            );
            let name = inst
                .full_name
                .clone()
                .or_else(|| inst.name.clone())
                .unwrap_or_else(|| inst.id.clone());
            // `brand` = the API short name when present, else derived from the
            // (full) name; both routed through the shared normalization.
            let brand = resolve_brand(inst.name.as_deref(), &name);
            Record {
                brand,
                iid: inst.id,
                countries,
                name,
                gids,
            }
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
    // already run, so only genuinely gid-less banks drop out.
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
    let hocon = format_hocon(&records, "Yapily /institutions");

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

/// Validate a BIC / SWIFT code (ISO 9362): 8 or 11 chars — 6 letters
/// (bank + country), 2 alphanumerics (location), optional 3 alphanumerics
/// (branch).
fn is_valid_bic(bic: &str) -> bool {
    let b = bic.as_bytes();
    if b.len() != 8 && b.len() != 11 {
        return false;
    }
    if !b[0..6].iter().all(u8::is_ascii_alphabetic) {
        return false;
    }
    if !b[6..8].iter().all(u8::is_ascii_alphanumeric) {
        return false;
    }
    if b.len() == 11 && !b[8..11].iter().all(u8::is_ascii_alphanumeric) {
        return false;
    }
    true
}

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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn accepts_valid_bics() {
        assert!(is_valid_bic("HBUKGB4B"), "8-char BIC");
        assert!(is_valid_bic("HBUKGB4B123"), "11-char BIC with branch");
        assert!(is_valid_bic("NWBKGB2L"));
    }

    #[test]
    fn rejects_invalid_bics() {
        assert!(!is_valid_bic("HBUK"), "too short");
        assert!(!is_valid_bic("HBUKGB4B12"), "10 chars");
        assert!(!is_valid_bic("1234GB4B"), "digits in bank code");
        assert!(!is_valid_bic("HBUK4B4B"), "digits in country code");
        assert!(!is_valid_bic(""), "empty");
    }
}
