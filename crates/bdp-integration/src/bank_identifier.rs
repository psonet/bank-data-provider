//! Bank identifier types.
//!
//! A [`BankIdentifier`] pairs a country-appropriate [`BankIdentifierScheme`]
//! with the identifier value. The wire/hash representation is
//! `"{scheme}:{value}"` (e.g. `"bic:NWBKGB2L"`, `"aba:021000021"`).

use std::fmt;
use std::str::FromStr;

// ── Scheme ──────────────────────────────────────────────────────────────────

/// Bank identifier scheme.
///
/// Each variant but [`Plaid`](Self::Plaid) corresponds to a nationally or
/// internationally recognized bank code system. The SRA operator configures
/// which of those applies to their deployment; the scheme is stored on each
/// consent at initialization. An account whose bank issues it no identifier
/// under that scheme (a card account has no routing number or IBAN) is
/// identified by its provider's own institution id instead.
///
/// See ISO 20022 Clearing System Member Identification for reference.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[cfg_attr(feature = "serde", serde(rename_all = "snake_case"))]
pub enum BankIdentifierScheme {
    /// SWIFT/BIC (ISO 9362) — SEPA, international.
    Bic,
    /// ABA Routing Transit Number — US FedWire / ACH (9 digits).
    Aba,
    /// Australian Bank State Branch code (6 digits).
    Aubsb,
    /// Canadian Payments Association routing number (9 digits).
    Cacpa,
    /// China National Advanced Payment System code (12 digits).
    Cnaps,
    /// Hong Kong bank code (3 digits).
    Hkncc,
    /// Indian Financial System Code (11 alphanumeric).
    Infsc,
    /// Japan Zengin clearing code (7 digits).
    Jpzgn,
    /// New Zealand national clearing code (6 digits).
    Nzncc,
    /// Russian Central Bank ID code (9 digits).
    Rucbc,
    /// Singapore IBG sort code (7 digits).
    Sgibg,
    /// South African national clearing code (6 digits).
    Zancc,
    /// Taiwan national clearing code (7 digits).
    Twncc,
    /// Mexico CLABE (18 digits).
    Clabe,
    /// Argentina CBU — Clave Bancaria Uniforme (22 digits).
    Cbu,
    /// Domestic bank code derived from IBAN's BBAN segment.
    /// Value format: `"{country_code}:{bank_identifier}"`.
    #[cfg_attr(feature = "serde", serde(rename = "dbc"))]
    Dbc,
    /// Plaid's own institution id (`ins_…`), for an account Plaid has no
    /// bank-issued identifier for. Value format: the `institution_id`.
    /// Not a bank code: another provider names the same bank differently,
    /// so it deduplicates only against other Plaid deployments.
    Plaid,
}

impl fmt::Display for BankIdentifierScheme {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let s = match self {
            Self::Bic => "bic",
            Self::Aba => "aba",
            Self::Aubsb => "aubsb",
            Self::Cacpa => "cacpa",
            Self::Cnaps => "cnaps",
            Self::Hkncc => "hkncc",
            Self::Infsc => "infsc",
            Self::Jpzgn => "jpzgn",
            Self::Nzncc => "nzncc",
            Self::Rucbc => "rucbc",
            Self::Sgibg => "sgibg",
            Self::Zancc => "zancc",
            Self::Twncc => "twncc",
            Self::Clabe => "clabe",
            Self::Cbu => "cbu",
            Self::Dbc => "dbc",
            Self::Plaid => "plaid",
        };
        f.write_str(s)
    }
}

/// Error returned when parsing an unknown scheme string.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UnknownScheme(pub String);

impl fmt::Display for UnknownScheme {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "unknown bank identifier scheme: {:?}", self.0)
    }
}

impl std::error::Error for UnknownScheme {}

impl FromStr for BankIdentifierScheme {
    type Err = UnknownScheme;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "bic" => Ok(Self::Bic),
            "aba" => Ok(Self::Aba),
            "aubsb" => Ok(Self::Aubsb),
            "cacpa" => Ok(Self::Cacpa),
            "cnaps" => Ok(Self::Cnaps),
            "hkncc" => Ok(Self::Hkncc),
            "infsc" => Ok(Self::Infsc),
            "jpzgn" => Ok(Self::Jpzgn),
            "nzncc" => Ok(Self::Nzncc),
            "rucbc" => Ok(Self::Rucbc),
            "sgibg" => Ok(Self::Sgibg),
            "zancc" => Ok(Self::Zancc),
            "twncc" => Ok(Self::Twncc),
            "clabe" => Ok(Self::Clabe),
            "cbu" => Ok(Self::Cbu),
            "dbc" => Ok(Self::Dbc),
            "plaid" => Ok(Self::Plaid),
            other => Err(UnknownScheme(other.to_string())),
        }
    }
}

// ── BankIdentifier ──────────────────────────────────────────────────────────

/// A typed bank identifier: scheme + value.
///
/// The wire representation (used in proto and content hash for V1 consents)
/// is `"{scheme}:{value}"`, e.g. `"bic:NWBKGB2L"` or `"aba:021000021"`.
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct BankIdentifier {
    pub scheme: BankIdentifierScheme,
    pub value: String,
}

impl BankIdentifier {
    pub fn new(scheme: BankIdentifierScheme, value: String) -> Self {
        Self { scheme, value }
    }

    /// Wire/hash representation: `"{scheme}:{value}"`.
    pub fn to_wire_string(&self) -> String {
        format!("{}:{}", self.scheme, self.value)
    }

    /// Parse from wire format `"{scheme}:{value}"`.
    ///
    /// Returns `None` if the string is empty, has no `:` separator,
    /// or the scheme prefix is unrecognized.
    pub fn parse(s: &str) -> Option<Self> {
        let (scheme_str, value) = s.split_once(':')?;
        let scheme = scheme_str.parse().ok()?;
        Some(Self {
            scheme,
            value: value.to_string(),
        })
    }
}

impl fmt::Display for BankIdentifier {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}:{}", self.scheme, self.value)
    }
}

// ── Tests ───────────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_scheme_display_and_parse_roundtrip() {
        let schemes = [
            BankIdentifierScheme::Bic,
            BankIdentifierScheme::Aba,
            BankIdentifierScheme::Aubsb,
            BankIdentifierScheme::Cacpa,
            BankIdentifierScheme::Cnaps,
            BankIdentifierScheme::Hkncc,
            BankIdentifierScheme::Infsc,
            BankIdentifierScheme::Jpzgn,
            BankIdentifierScheme::Nzncc,
            BankIdentifierScheme::Rucbc,
            BankIdentifierScheme::Sgibg,
            BankIdentifierScheme::Zancc,
            BankIdentifierScheme::Twncc,
            BankIdentifierScheme::Clabe,
            BankIdentifierScheme::Cbu,
            BankIdentifierScheme::Dbc,
            BankIdentifierScheme::Plaid,
        ];
        for scheme in schemes {
            let s = scheme.to_string();
            let parsed: BankIdentifierScheme = s.parse().unwrap();
            assert_eq!(parsed, scheme);
        }
    }

    #[test]
    fn test_unknown_scheme_parse_error() {
        let err = "nope".parse::<BankIdentifierScheme>().unwrap_err();
        assert_eq!(err.0, "nope");
    }

    #[test]
    fn test_bank_identifier_wire_roundtrip() {
        let bi = BankIdentifier::new(BankIdentifierScheme::Bic, "NWBKGB2L".into());
        let wire = bi.to_wire_string();
        assert_eq!(wire, "bic:NWBKGB2L");

        let parsed = BankIdentifier::parse(&wire).unwrap();
        assert_eq!(parsed, bi);
    }

    #[test]
    fn test_bank_identifier_parse_aba() {
        let parsed = BankIdentifier::parse("aba:021000021").unwrap();
        assert_eq!(parsed.scheme, BankIdentifierScheme::Aba);
        assert_eq!(parsed.value, "021000021");
    }

    #[test]
    fn test_bank_identifier_wire_roundtrip_dbc() {
        let bi = BankIdentifier::new(BankIdentifierScheme::Dbc, "GB:NWBK".into());
        let wire = bi.to_wire_string();
        assert_eq!(wire, "dbc:GB:NWBK");

        let parsed = BankIdentifier::parse(&wire).unwrap();
        assert_eq!(parsed.scheme, BankIdentifierScheme::Dbc);
        assert_eq!(parsed.value, "GB:NWBK");
    }

    #[test]
    fn test_bank_identifier_parse_empty_returns_none() {
        assert!(BankIdentifier::parse("").is_none());
    }

    #[test]
    fn test_bank_identifier_parse_no_colon_returns_none() {
        assert!(BankIdentifier::parse("NWBKGB2L").is_none());
    }

    #[test]
    fn test_bank_identifier_parse_unknown_scheme_returns_none() {
        assert!(BankIdentifier::parse("unknown:12345").is_none());
    }

    #[test]
    fn test_bank_identifier_display() {
        let bi = BankIdentifier::new(BankIdentifierScheme::Infsc, "SBIN0001234".into());
        assert_eq!(format!("{bi}"), "infsc:SBIN0001234");
    }
}
