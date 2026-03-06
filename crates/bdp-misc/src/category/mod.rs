mod mcc;

pub use mcc::{MccCategory, MccCode, MccParseError, MccQuery};

/// Look up an MCC entry from any supported input type.
///
/// Delegates to the internal lookup table via [`MccQuery::to_mcc_code`].
///
/// # Errors
///
/// Returns [`MccParseError`] if the input cannot be parsed as a valid
/// MCC code (0–9999).
pub fn query<Q: MccQuery + ?Sized>(input: &Q) -> Result<Option<&'static MccCode>, MccParseError> {
    mcc::query(input)
}

/// Check whether a merchant category code represents a consumption
/// transaction.
///
/// Returns `false` for codes that cannot be parsed (out-of-range,
/// invalid format).
#[inline]
pub fn is_consumption<Q: MccQuery + ?Sized>(input: &Q) -> bool {
    mcc::is_consumption_query(input).ok().unwrap_or(false)
}
