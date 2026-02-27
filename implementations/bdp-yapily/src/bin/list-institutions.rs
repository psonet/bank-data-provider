#![allow(clippy::print_stdout, clippy::print_stderr, clippy::exit)]
// CLI tool — stdout/stderr output and process::exit are the intended interface

//! CLI tool to list Yapily institutions and generate a BIC-to-institution
//! mapping for the `config.conf` file.
//!
//! Usage:
//!
//! ```sh
//! cargo run --bin list-institutions -- --api-key YOUR_KEY --api-secret YOUR_SECRET
//! ```
//!
//! Or to generate a ready-to-paste HOCON config block:
//!
//! ```sh
//! cargo run --bin list-institutions -- --api-key YOUR_KEY --api-secret YOUR_SECRET --hocon
//! ```

use std::collections::BTreeMap;

use bdp_yapily::YapilyClient;

/// A BIC → institution mapping entry.
struct BicMapping {
    bic: String,
    institution_id: String,
    institution_name: Option<String>,
    country_code: String,
}

#[tokio::main]
async fn main() {
    let args: Vec<String> = std::env::args().collect();

    let (api_key, api_secret, hocon_mode) = parse_args(&args).unwrap_or_else(|msg| {
        eprintln!("Error: {}", msg);
        eprintln!();
        print_usage();
        std::process::exit(1);
    });

    let client = YapilyClient::new(&api_key, &api_secret);

    eprintln!("Fetching institutions from Yapily API...");

    let institutions = client.list_institutions().await.unwrap_or_else(|e| {
        eprintln!("Failed to fetch institutions: {}", e);
        std::process::exit(1);
    });

    eprintln!("Found {} institutions.", institutions.len());

    // Collect BIC → institution mappings.
    //
    // An institution can appear in multiple countries with different BIC
    // codes; each (BIC, institution_id) pair is a separate mapping entry.
    let mut mappings: Vec<BicMapping> = Vec::new();

    for inst in &institutions {
        for country in &inst.countries {
            if let Some(ref bic) = country.bic {
                if !bic.is_empty() {
                    mappings.push(BicMapping {
                        bic: bic.clone(),
                        institution_id: inst.id.clone(),
                        institution_name: inst.name.clone(),
                        country_code: country.country_code.clone(),
                    });
                }
            }
        }
    }

    if mappings.is_empty() {
        eprintln!("No BIC codes found in institution data.");
        std::process::exit(0);
    }

    // Sort by BIC for deterministic output.
    mappings.sort_by(|a, b| {
        a.bic
            .cmp(&b.bic)
            .then(a.institution_id.cmp(&b.institution_id))
    });

    if hocon_mode {
        print_hocon(&mappings);
    } else {
        print_table(&mappings);
    }
}

fn parse_args(args: &[String]) -> Result<(String, String, bool), String> {
    let mut api_key = None;
    let mut api_secret = None;
    let mut hocon = false;

    let mut i = 1;
    while i < args.len() {
        match args[i].as_str() {
            "--api-key" => {
                i += 1;
                api_key = Some(args.get(i).ok_or("--api-key requires a value")?.clone());
            }
            "--api-secret" => {
                i += 1;
                api_secret = Some(args.get(i).ok_or("--api-secret requires a value")?.clone());
            }
            "--hocon" => {
                hocon = true;
            }
            "--help" | "-h" => {
                print_usage();
                std::process::exit(0);
            }
            other => {
                return Err(format!("Unknown argument: {}", other));
            }
        }
        i += 1;
    }

    let api_key = api_key.ok_or("--api-key is required")?;
    let api_secret = api_secret.ok_or("--api-secret is required")?;

    Ok((api_key, api_secret, hocon))
}

fn print_usage() {
    eprintln!("Usage: list-institutions --api-key <KEY> --api-secret <SECRET> [--hocon]");
    eprintln!();
    eprintln!("Options:");
    eprintln!("  --api-key <KEY>      Yapily API key");
    eprintln!("  --api-secret <SECRET> Yapily API secret");
    eprintln!("  --hocon              Output as HOCON config block (ready to paste)");
    eprintln!("  --help, -h           Show this help message");
}

/// Print a human-readable table of BIC mappings.
fn print_table(mappings: &[BicMapping]) {
    println!(
        "{:<15} {:<35} {:<30} {}",
        "BIC", "INSTITUTION_ID", "NAME", "COUNTRY"
    );
    println!("{}", "-".repeat(90));

    for m in mappings {
        println!(
            "{:<15} {:<35} {:<30} {}",
            m.bic,
            m.institution_id,
            m.institution_name.as_deref().unwrap_or("-"),
            m.country_code,
        );
    }

    eprintln!();
    eprintln!(
        "Total: {} BIC mappings across {} institutions.",
        mappings.len(),
        mappings
            .iter()
            .map(|m| &m.institution_id)
            .collect::<std::collections::HashSet<_>>()
            .len(),
    );
}

/// Print a HOCON config block ready to paste into `config.conf`.
fn print_hocon(mappings: &[BicMapping]) {
    // Group by BIC. If a BIC maps to multiple institutions, comment-out
    // duplicates so the user can pick the right one.
    let mut by_bic: BTreeMap<&str, Vec<&BicMapping>> = BTreeMap::new();
    for m in mappings {
        by_bic.entry(&m.bic).or_default().push(m);
    }

    println!("# ── Institution mapping (auto-generated) ──────────────────────────");
    println!("# Maps BIC codes to Yapily institution identifiers.");
    println!("# Each entry requires institution_id and country_code.");
    println!("# Review and adjust as needed for your application.");
    println!("institutions {{");

    for (bic, entries) in &by_bic {
        if entries.len() == 1 {
            let e = entries[0];
            let name = e.institution_name.as_deref().unwrap_or("?");
            println!(
                "    \"{}\" {{ institution_id = \"{}\", country_code = \"{}\" }}  # {}",
                bic, e.institution_id, e.country_code, name
            );
        } else {
            // Multiple institutions share this BIC — user must choose.
            println!(
                "    # BIC {} maps to multiple institutions — pick one:",
                bic
            );
            for (idx, e) in entries.iter().enumerate() {
                let name = e.institution_name.as_deref().unwrap_or("?");
                if idx == 0 {
                    println!(
                        "    \"{}\" {{ institution_id = \"{}\", country_code = \"{}\" }}  # {}",
                        bic, e.institution_id, e.country_code, name
                    );
                } else {
                    println!(
                        "    # \"{}\" {{ institution_id = \"{}\", country_code = \"{}\" }}  # {}",
                        bic, e.institution_id, e.country_code, name
                    );
                }
            }
        }
    }

    println!("}}");
}
