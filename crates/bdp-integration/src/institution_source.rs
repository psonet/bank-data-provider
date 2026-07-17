//! Institutions CSV source.
//!
//! Providers can load their supported-institution list from a CSV file
//! produced by the bank-data pipeline instead of inline configuration
//! (gated start: the file is read once at startup and any error must fail
//! the start). The parser is source-agnostic — bytes in, records out — so
//! the file can later come from a mount, HTTP, or an archive without
//! touching this module.
//!
//! Expected format (header required, name may be blank):
//!
//! ```csv
//! local_bank_id,provider_bank_id,country_code,name
//! bic:BARCGB22XXX,ins_118272,GB,Barclays
//! ```

use std::collections::HashSet;
use std::path::Path;

use anyhow::{bail, Context};

use crate::bank_identifier::BankIdentifier;

/// One row of the institutions CSV.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InstitutionRecord {
    /// Stable schema-qualified bank identifier (e.g. `bic:BARCGB22XXX`).
    pub local_bank_id: BankIdentifier,
    /// The provider's own id for the institution, raw/unhashed.
    pub provider_bank_id: String,
    /// ISO 3166-1 alpha-2 country code of the institution.
    pub country_code: String,
    /// Human-readable institution name; blank cell means absent.
    pub name: Option<String>,
}

const EXPECTED_HEADER: [&str; 4] = ["local_bank_id", "provider_bank_id", "country_code", "name"];

/// Parse and validate an institutions CSV.
///
/// Rejects a missing/mismatched header, rows with an unparsable
/// `local_bank_id`, empty `provider_bank_id`, a non-alpha-2 uppercase
/// `country_code`, duplicate `local_bank_id`s, and files without any data
/// row — a provider configured with a CSV must advertise at least one
/// institution, so a truncated file cannot silently disable bank
/// validation.
pub fn parse_institutions_csv(bytes: &[u8]) -> anyhow::Result<Vec<InstitutionRecord>> {
    let mut reader = csv::ReaderBuilder::new()
        .trim(csv::Trim::All)
        .from_reader(bytes);

    let header = reader.headers().context("failed to read CSV header")?;
    let header: Vec<&str> = header.iter().collect();
    if header != EXPECTED_HEADER {
        bail!(
            "unexpected CSV header {header:?}; expected {}",
            EXPECTED_HEADER.join(",")
        );
    }

    let mut seen = HashSet::new();
    let mut records = Vec::new();
    for (index, row) in reader.records().enumerate() {
        // Line 1 is the header, data starts on line 2. Rows whose column
        // count differs from the header already fail here: the reader is
        // non-flexible, so ragged rows surface as csv errors.
        let line = index + 2;
        let row =
            row.with_context(|| format!("line {line}: malformed CSV row (expected 4 columns)"))?;

        let local_bank_id = BankIdentifier::parse(&row[0]).with_context(|| {
            format!(
                "line {line}: local_bank_id {:?} is not a valid \"<scheme>:<value>\" identifier",
                &row[0]
            )
        })?;
        if local_bank_id.value.is_empty() {
            bail!(
                "line {line}: local_bank_id {:?} has an empty value",
                &row[0]
            );
        }
        if !seen.insert(local_bank_id.to_wire_string()) {
            bail!("line {line}: duplicate local_bank_id {:?}", &row[0]);
        }

        let provider_bank_id = row[1].to_string();
        if provider_bank_id.is_empty() {
            bail!("line {line}: provider_bank_id is empty");
        }

        let country_code = row[2].to_string();
        if country_code.len() != 2 || !country_code.chars().all(|c| c.is_ascii_uppercase()) {
            bail!(
                "line {line}: country_code {country_code:?} is not an uppercase \
                 ISO 3166-1 alpha-2 code"
            );
        }

        let name = Some(row[3].to_string()).filter(|name| !name.is_empty());

        records.push(InstitutionRecord {
            local_bank_id,
            provider_bank_id,
            country_code,
            name,
        });
    }

    if records.is_empty() {
        bail!("CSV contains no institution rows");
    }
    Ok(records)
}

/// Read and parse an institutions CSV from `path`.
pub fn load_institutions_csv(path: &Path) -> anyhow::Result<Vec<InstitutionRecord>> {
    let bytes = std::fs::read(path)
        .with_context(|| format!("failed to read institutions CSV {}", path.display()))?;
    parse_institutions_csv(&bytes)
        .with_context(|| format!("invalid institutions CSV {}", path.display()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::bank_identifier::BankIdentifierScheme;

    fn parse(csv: &str) -> anyhow::Result<Vec<InstitutionRecord>> {
        parse_institutions_csv(csv.as_bytes())
    }

    #[test]
    fn test_parses_valid_rows() {
        let records = parse(
            "local_bank_id,provider_bank_id,country_code,name\n\
             bic:BARCGB22XXX,ins_118272,GB,Barclays\n\
             aba:021000021,ins_56,US,\"Chase Bank, N.A.\"\n",
        )
        .unwrap();

        assert_eq!(records.len(), 2);
        assert_eq!(records[0].local_bank_id.scheme, BankIdentifierScheme::Bic);
        assert_eq!(records[0].local_bank_id.value, "BARCGB22XXX");
        assert_eq!(records[0].provider_bank_id, "ins_118272");
        assert_eq!(records[0].country_code, "GB");
        assert_eq!(records[0].name.as_deref(), Some("Barclays"));
        assert_eq!(records[1].local_bank_id.scheme, BankIdentifierScheme::Aba);
        assert_eq!(records[1].name.as_deref(), Some("Chase Bank, N.A."));
    }

    #[test]
    fn test_blank_name_is_absent() {
        let records = parse(
            "local_bank_id,provider_bank_id,country_code,name\n\
             bic:BARCGB22XXX,ins_1,GB,\n",
        )
        .unwrap();
        assert_eq!(records[0].name, None);
    }

    #[test]
    fn test_parses_dbc_values_with_embedded_colon() {
        // Dbc values are themselves "{country}:{bank}"; only the first colon
        // separates the scheme.
        let records = parse(
            "local_bank_id,provider_bank_id,country_code,name\n\
             dbc:GB:NWBK,natwest-sandbox,GB,NatWest\n",
        )
        .unwrap();
        assert_eq!(records[0].local_bank_id.scheme, BankIdentifierScheme::Dbc);
        assert_eq!(records[0].local_bank_id.value, "GB:NWBK");
        assert_eq!(records[0].local_bank_id.to_wire_string(), "dbc:GB:NWBK");
    }

    #[test]
    fn test_rejects_ragged_rows() {
        let err = parse(
            "local_bank_id,provider_bank_id,country_code,name\n\
             bic:BARCGB22XXX,ins_1,GB\n",
        )
        .unwrap_err();
        assert!(format!("{err:#}").contains("line 2"), "{err:#}");
    }

    #[test]
    fn test_accepts_crlf_line_endings() {
        let records = parse(
            "local_bank_id,provider_bank_id,country_code,name\r\n\
             bic:BARCGB22XXX,ins_1,GB,Barclays\r\n",
        )
        .unwrap();
        assert_eq!(records.len(), 1);
    }

    #[test]
    fn test_rejects_wrong_header() {
        let err = parse(
            "bank_id,institution_id,country,name\n\
             bic:BARCGB22XXX,ins_1,GB,Barclays\n",
        )
        .unwrap_err();
        assert!(err.to_string().contains("unexpected CSV header"), "{err}");
    }

    #[test]
    fn test_rejects_unknown_scheme() {
        let err = parse(
            "local_bank_id,provider_bank_id,country_code,name\n\
             sortcode:123456,ins_1,GB,Bank\n",
        )
        .unwrap_err();
        assert!(err.to_string().contains("line 2"), "{err}");
    }

    #[test]
    fn test_rejects_missing_scheme_prefix() {
        let err = parse(
            "local_bank_id,provider_bank_id,country_code,name\n\
             BARCGB22XXX,ins_1,GB,Bank\n",
        )
        .unwrap_err();
        assert!(err.to_string().contains("local_bank_id"), "{err}");
    }

    #[test]
    fn test_rejects_empty_provider_bank_id() {
        let err = parse(
            "local_bank_id,provider_bank_id,country_code,name\n\
             bic:BARCGB22XXX,,GB,Bank\n",
        )
        .unwrap_err();
        assert!(err.to_string().contains("provider_bank_id"), "{err}");
    }

    #[test]
    fn test_rejects_bad_country_codes() {
        for bad in ["USA", "us", "U1", ""] {
            let err = parse(&format!(
                "local_bank_id,provider_bank_id,country_code,name\n\
                 bic:BARCGB22XXX,ins_1,{bad},Bank\n"
            ))
            .unwrap_err();
            assert!(err.to_string().contains("country_code"), "{bad}: {err}");
        }
    }

    #[test]
    fn test_rejects_duplicate_local_bank_id() {
        let err = parse(
            "local_bank_id,provider_bank_id,country_code,name\n\
             bic:BARCGB22XXX,ins_1,GB,Bank\n\
             bic:BARCGB22XXX,ins_2,GB,Bank\n",
        )
        .unwrap_err();
        assert!(err.to_string().contains("line 3"), "{err}");
        assert!(err.to_string().contains("duplicate"), "{err}");
    }

    #[test]
    fn test_rejects_empty_and_header_only_files() {
        for content in ["", "local_bank_id,provider_bank_id,country_code,name\n"] {
            assert!(parse(content).is_err(), "{content:?}");
        }
    }

    #[test]
    fn test_loads_from_file_path() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("institutions.csv");
        std::fs::write(
            &path,
            "local_bank_id,provider_bank_id,country_code,name\n\
             bic:BARCGB22XXX,ins_1,GB,Barclays\n",
        )
        .unwrap();

        let records = load_institutions_csv(&path).unwrap();
        assert_eq!(records.len(), 1);

        let missing = dir.path().join("missing.csv");
        let err = load_institutions_csv(&missing).unwrap_err();
        assert!(err.to_string().contains("missing.csv"), "{err}");
    }
}
