//! Shared model and helpers for the provider institution-catalog CLIs
//! (`plaid-institutions`, `yapily-institutions`).
//!
//! Both tools emit the same compact HOCON record shape
//! `{iid, c, name, brand?, gids}`, accept the same override CSV, and share the
//! same common CLI flags (see [`cli::CommonArgs`]). This crate owns everything
//! provider-agnostic: the [`Record`] model, the [`Override`] merge, and HOCON
//! formatting. Provider-specific concerns (auth, fetching, identifier
//! extraction) stay in each tool.
//!
//! # Record fields
//!
//! - `iid` — provider institution id
//! - `c` — supported ISO 3166-1 alpha-2 country codes
//! - `name` — official institution name
//! - `brand` — optional brand name; omitted when unknown or identical to `name`
//! - `gids` — global bank identifiers in canonical `scheme:value` form
//!   (e.g. `aba:261170371`, `bic:HBUKGB4B`)

use std::collections::{BTreeSet, HashMap};

pub mod cli;

/// A resolved catalog record, identical across providers.
#[derive(Debug, Clone)]
pub struct Record {
    /// Provider institution id.
    pub iid: String,
    /// Supported ISO 3166-1 alpha-2 country codes (unique, sorted).
    pub countries: Vec<String>,
    /// Official institution name.
    pub name: String,
    /// Optional brand name (omitted at format time when equal to `name`).
    pub brand: Option<String>,
    /// Global bank identifiers in `scheme:value` form (unique, sorted).
    pub gids: Vec<String>,
}

/// Field overrides for a single institution id, parsed from an override CSV.
/// A `None` field means "no override; keep the API-derived value".
#[derive(Debug, Default, Clone)]
pub struct Override {
    /// Replacement country codes.
    pub countries: Option<Vec<String>>,
    /// Replacement official name.
    pub name: Option<String>,
    /// Replacement brand.
    pub brand: Option<String>,
    /// Replacement global bank identifiers.
    pub gids: Option<Vec<String>>,
}

/// Errors from parsing an override CSV.
#[derive(Debug, thiserror::Error)]
pub enum OverrideError {
    /// The header has neither an `iid` nor an `institution_id` column.
    #[error("override CSV must have an `iid` (or `institution_id`) column")]
    MissingKeyColumn,
    /// Underlying CSV read/parse error.
    #[error(transparent)]
    Csv(#[from] csv::Error),
}

/// Collect strings into a unique, deterministically ordered vector.
pub fn unique_sorted<I: IntoIterator<Item = String>>(items: I) -> Vec<String> {
    items
        .into_iter()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect()
}

/// Split a `;`-separated multi-value override cell into trimmed, non-empty parts.
pub fn split_multi(cell: &str) -> Vec<String> {
    cell.split(';')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(String::from)
        .collect()
}

// ── Brand derivation ───────────────────────────────────────────────────

/// Legal-entity suffixes stripped from brand candidates, matched
/// case-insensitively and ignoring punctuation (so `S.A.`, `S.p.A.`, `plc`,
/// `GmbH` all match). Kept conservative to avoid stripping real name words.
const LEGAL_SUFFIXES: &[&str] = &[
    "plc",
    "ltd",
    "limited",
    "llc",
    "inc",
    "incorporated",
    "corp",
    "corporation",
    "gmbh",
    "ag",
    "sa",
    "spa",
    "srl",
    "nv",
    "bv",
    "oyj",
    "sarl",
    "sas",
];

/// Strip trailing legal-entity suffixes from a name.
///
/// `HSBC Holdings plc` → `HSBC Holdings`, `Foo S.p.A.` → `Foo`,
/// `Deutsche Bank AG` → `Deutsche Bank`. A single-token name is returned
/// unchanged, and matching ignores case and punctuation.
pub fn strip_legal_suffix(name: &str) -> String {
    let mut s = name.trim().to_string();
    loop {
        let trimmed = s.trim_end_matches([' ', ',', '.']);
        // `rsplit_once` keeps us on char boundaries: names carry non-ASCII
        // whitespace (e.g. U+00A0) that byte-offset arithmetic would split.
        let Some((head, last)) = trimmed.rsplit_once(char::is_whitespace) else {
            return trimmed.to_string();
        };
        let norm: String = last
            .chars()
            .filter(char::is_ascii_alphanumeric)
            .map(|c| c.to_ascii_lowercase())
            .collect();
        if LEGAL_SUFFIXES.contains(&norm.as_str()) {
            s = head.trim_end().to_string();
        } else {
            return trimmed.to_string();
        }
    }
}

/// Derive a brand from an institution name: take the segment before the first
/// ` - ` (the `Brand - Region` convention) and strip legal suffixes. Returns
/// `None` when the result is empty or unchanged from `name` (no useful brand).
pub fn derive_brand(name: &str) -> Option<String> {
    let head = name.split(" - ").next().unwrap_or(name).trim();
    let candidate = strip_legal_suffix(head);
    if candidate.is_empty() || candidate == name {
        None
    } else {
        Some(candidate)
    }
}

/// Resolve a record's brand: use the `explicit` (authoritative) brand when
/// present — normalized via [`strip_legal_suffix`] — otherwise derive one from
/// `name` via [`derive_brand`]. A brand equal to `name` is dropped later at
/// format time, so this may return a value equal to `name`.
pub fn resolve_brand(explicit: Option<&str>, name: &str) -> Option<String> {
    explicit
        .map(strip_legal_suffix)
        .filter(|b| !b.is_empty())
        .or_else(|| derive_brand(name))
}

/// Parse an override CSV into `map`, keyed by `iid` (or `institution_id`).
///
/// Recognized value columns are `c`, `name`, `brand`, `gids`; `c` and `gids`
/// are `;`-split (and, for `gids`, de-duplicated). Empty cells leave a field
/// untouched, and unrecognized columns are ignored. Comment lines starting with
/// `#` are skipped. Merging is additive per field, so later files win only on
/// the fields they populate.
pub fn parse_override_csv<R: std::io::Read>(
    reader: R,
    map: &mut HashMap<String, Override>,
) -> Result<(), OverrideError> {
    let mut rdr = csv::ReaderBuilder::new()
        .comment(Some(b'#'))
        .flexible(true)
        .from_reader(reader);

    let headers = rdr.headers()?.clone();
    let col = |name: &str| headers.iter().position(|h| h == name);
    let id_idx = col("iid")
        .or_else(|| col("institution_id"))
        .ok_or(OverrideError::MissingKeyColumn)?;
    let (c_idx, name_idx, brand_idx, gids_idx) = (col("c"), col("name"), col("brand"), col("gids"));

    for record in rdr.records() {
        let record = record?;
        let cell = |idx: Option<usize>| {
            idx.and_then(|i| record.get(i))
                .map(str::trim)
                .filter(|s| !s.is_empty())
        };
        let Some(iid) = cell(Some(id_idx)) else {
            continue;
        };
        let entry = map.entry(iid.to_string()).or_default();
        if let Some(v) = cell(c_idx) {
            entry.countries = Some(split_multi(v));
        }
        if let Some(v) = cell(name_idx) {
            entry.name = Some(v.to_string());
        }
        if let Some(v) = cell(brand_idx) {
            entry.brand = Some(v.to_string());
        }
        if let Some(v) = cell(gids_idx) {
            entry.gids = Some(unique_sorted(split_multi(v)));
        }
    }
    Ok(())
}

/// Apply overrides onto records in place. Returns how many records matched.
pub fn apply_overrides(records: &mut [Record], overrides: &HashMap<String, Override>) -> usize {
    let mut applied = 0;
    for r in records.iter_mut() {
        let Some(o) = overrides.get(&r.iid) else {
            continue;
        };
        if let Some(c) = &o.countries {
            r.countries = c.clone();
        }
        if let Some(n) = &o.name {
            r.name = n.clone();
        }
        if o.brand.is_some() {
            r.brand = o.brand.clone();
        }
        if let Some(g) = &o.gids {
            r.gids = g.clone();
        }
        applied += 1;
    }
    applied
}

/// Render the catalog as a HOCON document. `source_note` names the data source
/// for the header comment (e.g. `"Plaid /institutions/get"`).
pub fn format_hocon(records: &[Record], source_note: &str) -> String {
    let mut out = String::new();
    out.push_str("# Auto-generated institution catalog. Do not edit by hand.\n");
    out.push_str(&format!(
        "# Supported financial institutions, sourced from {source_note}.\n"
    ));
    out.push_str("institutions = [\n");
    for rec in records {
        out.push_str("  ");
        out.push_str(&format_record(rec));
        out.push('\n');
    }
    out.push_str("]\n");
    out
}

/// Render one record as a compact single-line HOCON record. `brand` is omitted
/// when absent or identical to `name`, keeping the schema uniform.
pub fn format_record(rec: &Record) -> String {
    let brand_field = match rec.brand.as_deref() {
        Some(b) if b != rec.name => format!(",brand:{}", quote(b)),
        _ => String::new(),
    };
    format!(
        "{{iid:{},c:{},name:{}{},gids:{}}}",
        quote(&rec.iid),
        string_array(&rec.countries),
        quote(&rec.name),
        brand_field,
        string_array(&rec.gids),
    )
}

/// Quote and escape a string for embedding in a HOCON value.
fn quote(s: &str) -> String {
    let escaped = s.replace('\\', "\\\\").replace('"', "\\\"");
    format!("\"{escaped}\"")
}

/// Render a list of strings as a HOCON array literal (e.g. `["US","GB"]`).
fn string_array(items: &[String]) -> String {
    let inner = items.iter().map(|s| quote(s)).collect::<Vec<_>>().join(",");
    format!("[{inner}]")
}

/// Render records as an override-ready CSV (`iid,c,name,brand,gids`).
///
/// Intended for the institutions that ended up with no `gids`: fill the `gids`
/// column (e.g. `bic:XXX;bic:YYY`) and feed the file back via `--override`. The
/// leading `#` comment is skipped by [`parse_override_csv`], so the output
/// round-trips as an override input unchanged.
pub fn format_override_csv(records: &[Record]) -> String {
    let mut out = String::from(
        "# Institutions with no gid. Fill the `gids` column (e.g. bic:XXX;bic:YYY), \
         then pass this file via --override.\n",
    );
    out.push_str("iid,c,name,brand,gids\n");
    for r in records {
        let fields = [
            r.iid.clone(),
            r.countries.join(";"),
            r.name.clone(),
            r.brand.clone().unwrap_or_default(),
            r.gids.join(";"),
        ];
        let row = fields
            .iter()
            .map(|f| csv_field(f))
            .collect::<Vec<_>>()
            .join(",");
        out.push_str(&row);
        out.push('\n');
    }
    out
}

/// Escape a CSV field per RFC 4180: quote it (doubling inner quotes) when it
/// contains a comma, quote, or newline.
fn csv_field(s: &str) -> String {
    if s.contains(',') || s.contains('"') || s.contains('\n') {
        format!("\"{}\"", s.replace('"', "\"\""))
    } else {
        s.to_string()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde::Deserialize;

    #[derive(Deserialize)]
    struct Rec {
        iid: String,
        c: Vec<String>,
        name: String,
        #[serde(default)]
        brand: Option<String>,
        gids: Vec<String>,
    }
    #[derive(Deserialize)]
    struct Root {
        institutions: Vec<Rec>,
    }

    fn rec(iid: &str, c: &[&str], name: &str, brand: Option<&str>, gids: &[&str]) -> Record {
        Record {
            iid: iid.to_string(),
            countries: c.iter().copied().map(String::from).collect(),
            name: name.to_string(),
            brand: brand.map(String::from),
            gids: gids.iter().copied().map(String::from).collect(),
        }
    }

    #[test]
    fn split_and_unique() {
        assert_eq!(split_multi("a; b ;;c"), vec!["a", "b", "c"]);
        assert_eq!(
            unique_sorted(["b".to_string(), "a".to_string(), "b".to_string()]),
            vec!["a", "b"]
        );
    }

    #[test]
    fn record_brand_present_absent_and_equal() {
        assert_eq!(
            format_record(&rec(
                "i",
                &["US"],
                "Full Name",
                Some("Brand"),
                &["aba:021000021"]
            )),
            r#"{iid:"i",c:["US"],name:"Full Name",brand:"Brand",gids:["aba:021000021"]}"#,
        );
        assert!(
            !format_record(&rec("i", &["US"], "X", None, &["aba:021000021"])).contains("brand:")
        );
        assert!(
            !format_record(&rec("i", &["US"], "X", Some("X"), &["aba:021000021"]))
                .contains("brand:")
        );
    }

    #[test]
    fn override_missing_key_column_errors() {
        let mut map = HashMap::new();
        let csv = "name,gids\nfoo,bic:AAAABBCC\n";
        let err = parse_override_csv(csv.as_bytes(), &mut map)
            .expect_err("missing key column must error");
        assert!(matches!(err, OverrideError::MissingKeyColumn));
    }

    #[test]
    fn override_replaces_and_rescues() {
        let mut records = vec![
            rec("eu", &["DE"], "Some Bank", None, &[]), // no gids -> rescued
            rec("us", &["US"], "Bank B", Some("Old"), &["aba:021000021"]),
        ];
        let mut ov = HashMap::new();
        // `institution_id` alias, `c` override, `;`-split gids, ignored `note` col.
        let csv = "institution_id,brand,gids,c,note\n\
             eu,Brand EU,bic:HBUKGB4B;bic:HBUKGB4B123,DE;FR,x\n\
             us,New Brand,,,y\n";
        parse_override_csv(csv.as_bytes(), &mut ov).expect("override CSV must parse");
        assert_eq!(apply_overrides(&mut records, &ov), 2);
        assert_eq!(records[0].gids, vec!["bic:HBUKGB4B", "bic:HBUKGB4B123"]);
        assert_eq!(records[0].brand.as_deref(), Some("Brand EU"));
        assert_eq!(records[0].countries, vec!["DE", "FR"]);
        assert_eq!(records[1].brand.as_deref(), Some("New Brand"));
        assert_eq!(
            records[1].gids,
            vec!["aba:021000021"],
            "empty cell leaves gids"
        );
    }

    #[test]
    fn hocon_round_trips() {
        let records = vec![
            rec(
                "ins_1",
                &["US"],
                "FSNB",
                Some("Fort Sill National Bank"),
                &["aba:261170371"],
            ),
            rec(
                "ins_2",
                &["GB", "IE"],
                r#"Chase "Bank""#,
                None,
                &["bic:HBUKGB4B"],
            ),
        ];
        let hocon = format_hocon(&records, "test");
        let root: Root = hocon::HoconLoader::new()
            .load_str(&hocon)
            .and_then(hocon::HoconLoader::resolve)
            .expect("generated HOCON must parse");
        assert_eq!(root.institutions.len(), 2);
        assert_eq!(
            root.institutions[0].brand.as_deref(),
            Some("Fort Sill National Bank")
        );
        assert_eq!(root.institutions[0].gids, vec!["aba:261170371"]);
        assert_eq!(root.institutions[1].name, r#"Chase "Bank""#);
        assert_eq!(root.institutions[1].brand, None);
    }

    #[test]
    fn strips_legal_suffixes() {
        assert_eq!(strip_legal_suffix("HSBC Holdings plc"), "HSBC Holdings");
        assert_eq!(strip_legal_suffix("Foo S.p.A."), "Foo");
        assert_eq!(strip_legal_suffix("Deutsche Bank AG"), "Deutsche Bank");
        assert_eq!(strip_legal_suffix("Banco Foo, S.A."), "Banco Foo");
        // Unchanged: no legal suffix, and single-token names.
        assert_eq!(strip_legal_suffix("Modelo Bank"), "Modelo Bank");
        assert_eq!(strip_legal_suffix("HSBC"), "HSBC");
        // Multi-byte whitespace must not be sliced mid-char.
        assert_eq!(
            strip_legal_suffix("Sparkasse\u{a0}Celle-Gifhorn-Wolfsburg"),
            "Sparkasse\u{a0}Celle-Gifhorn-Wolfsburg",
        );
        assert_eq!(
            strip_legal_suffix("Deutsche\u{a0}Bank\u{a0}AG"),
            "Deutsche\u{a0}Bank"
        );
    }

    #[test]
    fn derives_brand_from_name() {
        assert_eq!(
            derive_brand("Banque Populaire - Bourgogne Franche Comté").as_deref(),
            Some("Banque Populaire"),
        );
        assert_eq!(
            derive_brand("Sparkasse - Berliner Sparkasse - Landesbank Berlin").as_deref(),
            Some("Sparkasse"),
        );
        assert_eq!(derive_brand("Foo Ltd").as_deref(), Some("Foo"));
        // No delimiter and no legal suffix -> nothing to derive.
        assert_eq!(derive_brand("Modelo Bank"), None);
    }

    #[test]
    fn resolves_brand_explicit_then_derived() {
        // Explicit (authoritative) brand wins and is normalized.
        assert_eq!(
            resolve_brand(Some("HSBC"), "HSBC Holdings plc").as_deref(),
            Some("HSBC"),
        );
        assert_eq!(
            resolve_brand(Some("Foo Ltd"), "Foo Bank").as_deref(),
            Some("Foo"),
        );
        // No explicit brand -> derive from the name.
        assert_eq!(
            resolve_brand(None, "Crédit Agricole - Alpes Provence").as_deref(),
            Some("Crédit Agricole"),
        );
        assert_eq!(resolve_brand(None, "Modelo Bank"), None);
    }

    #[test]
    fn override_csv_escapes_and_round_trips() {
        // A dropped record: no gids, name with a comma and quotes.
        let dropped = vec![rec(
            "no-bic",
            &["GB", "IE"],
            r#"Bank, "X" Ltd"#,
            Some("Brand"),
            &[],
        )];
        let csv = format_override_csv(&dropped);

        // Feeds straight back into the override parser (leading `#` skipped).
        let mut map = HashMap::new();
        parse_override_csv(csv.as_bytes(), &mut map).expect("override CSV must round-trip");
        let o = map.get("no-bic").expect("row present");
        assert_eq!(
            o.name.as_deref(),
            Some(r#"Bank, "X" Ltd"#),
            "comma/quote escaping"
        );
        assert_eq!(o.countries, Some(vec!["GB".to_string(), "IE".to_string()]));
        assert_eq!(o.brand.as_deref(), Some("Brand"));
        assert!(o.gids.is_none(), "empty gids column yields no override");
    }
}
