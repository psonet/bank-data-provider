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
/// - **V1** — Bank identifier populated per-account. Content hash input =
///   `"{scheme}:{value}"` (e.g. `"bic:NWBKGB2L"`).
///
/// New consents always receive the latest version at initialization.
/// A behavioral change adds a variant here; versions then coexist
/// indefinitely, each stage branching on the record's own version.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[repr(u16)]
pub enum ProcessingVersion {
    /// 1. Bank identifier populated, `{scheme}:{value}` in the content hash.
    #[default]
    WithBankIdentifierScheme = 1,
}

impl ProcessingVersion {
    /// The version assigned to consents created by this build.
    pub fn current() -> Self {
        Self::WithBankIdentifierScheme
    }
}

impl fmt::Display for ProcessingVersion {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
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
        assert_eq!(
            ProcessingVersion::WithBankIdentifierScheme.to_string(),
            "WithBankIdentifierScheme"
        );
    }
}
