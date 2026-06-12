//! Processing version for the sync pipeline.
//!
//! [`ProcessingVersion`] is stored on each [`ConsentRecord`](crate::consent::ConsentRecord)
//! and passed as context through [`LoadingOptions`](crate::integration::transaction::LoadingOptions).
//! All behavioral changes in the pipeline key off this version rather than
//! individual feature flags.

use std::fmt;

/// Controls all behavioral changes in the processing pipeline.
///
/// Stored on `ConsentRecord` at initialization time. Passed through
/// `LoadingOptions` so that every pipeline stage can adapt its behavior.
///
/// # Versioning strategy
///
/// - **V0** — Legacy. Bank identifier is empty, content hash input = `""`.
///   Old consents without this field deserialize to `V0` via `serde(default)`.
/// - **V1** — Bank identifier populated per-account. Content hash input =
///   `"{scheme}:{value}"` (e.g. `"bic:NWBKGB2L"`).
///
/// New consents always receive the latest version at initialization.
/// Old and new versions coexist indefinitely — no migration required.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[repr(u16)]
pub enum ProcessingVersion {
    /// 0. Legacy processing. Empty bank identifier, original hash format.
    Legacy,
    /// 1. Bank identifier populated, `{scheme}:{value}` in the content hash.
    #[default]
    WithBankIdentifierScheme,
}

impl ProcessingVersion {
    pub fn current() -> Self {
        Self::WithBankIdentifierScheme
    }
    pub fn previous() -> Self {
        Self::Legacy
    }
}

impl fmt::Display for ProcessingVersion {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Legacy => f.write_str("Legacy"),
            Self::WithBankIdentifierScheme => f.write_str("WithBankIdentifierScheme"),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_default_is_latest() {
        assert_eq!(
            ProcessingVersion::default(),
            ProcessingVersion::WithBankIdentifierScheme
        );
    }

    #[test]
    fn test_display() {
        assert_eq!(ProcessingVersion::Legacy.to_string(), "Legacy");
        assert_eq!(
            ProcessingVersion::WithBankIdentifierScheme.to_string(),
            "WithBankIdentifierScheme"
        );
    }
}
