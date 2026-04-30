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
pub enum ProcessingVersion {
    /// Legacy processing. Empty bank identifier, original hash format.
    #[default]
    V0,
    /// Bank identifier populated, `{scheme}:{value}` in content hash.
    V1,
}

impl ProcessingVersion {
    pub fn current() -> Self {
        Self::V1
    }
    pub fn previous() -> Self {
        Self::V0
    }
}

impl fmt::Display for ProcessingVersion {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::V0 => f.write_str("v0"),
            Self::V1 => f.write_str("v1"),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_default_is_v0() {
        assert_eq!(ProcessingVersion::default(), ProcessingVersion::V0);
    }

    #[test]
    fn test_display() {
        assert_eq!(ProcessingVersion::V0.to_string(), "v0");
        assert_eq!(ProcessingVersion::V1.to_string(), "v1");
    }
}
