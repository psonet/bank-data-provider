//! The wire cursor every canonical encoding is written and read with.
//!
//! ```text
//! u32le(n)   = n as four little-endian bytes
//! lp(x)      = u32le(len x) ‖ x
//! ```
//!
//! Writing never truncates: a length that does not fit `u32` is a
//! programming error (the wire carries proofs, roots and certificates of a
//! few KiB), so it panics rather than encoding a wrong prefix. Reading is
//! from untrusted bytes: every cut is bounds-checked, and a length or count
//! above [`MAX_FIELD_LEN`] is refused before anything is allocated from it.

use std::fmt;

/// The largest length prefix or item count a reader accepts.
///
/// Nothing on the wire comes close (an SNP report is 1184 bytes, a
/// certificate a few KiB, a count a handful); the cap exists so a hostile
/// prefix can never turn into a multi-gigabyte allocation.
pub const MAX_FIELD_LEN: usize = 1 << 20;

/// Why a read failed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WireError {
    /// The buffer ended before the field did.
    Truncated,
    /// A length prefix or count above [`MAX_FIELD_LEN`].
    Oversized(usize),
    /// A length-prefixed field that was declared a string is not UTF-8.
    Utf8(String),
}

impl fmt::Display for WireError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Truncated => write!(f, "truncated"),
            Self::Oversized(n) => write!(f, "length {n} exceeds the wire cap of {MAX_FIELD_LEN}"),
            Self::Utf8(e) => write!(f, "utf-8: {e}"),
        }
    }
}

impl std::error::Error for WireError {}

/// Append `u32le(n)`.
///
/// # Panics
///
/// If `n` does not fit `u32`: a programming error, never a data condition.
pub fn push_u32(out: &mut Vec<u8>, n: usize) {
    let n = u32::try_from(n).expect("wire field length or count exceeds u32");
    out.extend_from_slice(&n.to_le_bytes());
}

/// Append `u32le(len) ‖ bytes`.
///
/// # Panics
///
/// If the length does not fit `u32`; see [`push_u32`].
pub fn push_len_prefixed(out: &mut Vec<u8>, bytes: &[u8]) {
    push_u32(out, bytes.len());
    out.extend_from_slice(bytes);
}

/// A bounds-checked cursor over untrusted bytes.
#[derive(Debug, Clone)]
pub struct Reader<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> Reader<'a> {
    /// Start reading at the first byte.
    pub fn new(bytes: &'a [u8]) -> Self {
        Self { bytes, pos: 0 }
    }

    /// How many bytes have been consumed.
    pub fn position(&self) -> usize {
        self.pos
    }

    /// Whether every byte has been consumed.
    pub fn is_at_end(&self) -> bool {
        self.pos == self.bytes.len()
    }

    /// Cut the next `n` bytes.
    pub fn take(&mut self, n: usize) -> Result<&'a [u8], WireError> {
        if n > MAX_FIELD_LEN {
            return Err(WireError::Oversized(n));
        }
        let end = self
            .pos
            .checked_add(n)
            .filter(|end| *end <= self.bytes.len())
            .ok_or(WireError::Truncated)?;
        let out = &self.bytes[self.pos..end];
        self.pos = end;
        Ok(out)
    }

    /// One byte.
    pub fn u8(&mut self) -> Result<u8, WireError> {
        Ok(self.take(1)?[0])
    }

    /// A `u32le` length or count, refused above [`MAX_FIELD_LEN`] so a
    /// caller may size an allocation from it.
    pub fn u32(&mut self) -> Result<usize, WireError> {
        let n = usize::try_from(u32::from_le_bytes(self.array::<4>()?))
            .map_err(|_| WireError::Oversized(usize::MAX))?;
        if n > MAX_FIELD_LEN {
            return Err(WireError::Oversized(n));
        }
        Ok(n)
    }

    /// A fixed-size field.
    pub fn array<const N: usize>(&mut self) -> Result<[u8; N], WireError> {
        let mut out = [0u8; N];
        out.copy_from_slice(self.take(N)?);
        Ok(out)
    }

    /// A length-prefixed field: `lp(x)`.
    pub fn len_prefixed(&mut self) -> Result<&'a [u8], WireError> {
        let len = self.u32()?;
        self.take(len)
    }

    /// A length-prefixed UTF-8 string.
    pub fn string(&mut self) -> Result<String, WireError> {
        String::from_utf8(self.len_prefixed()?.to_vec()).map_err(|e| WireError::Utf8(e.to_string()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_round_trip() {
        let mut out = Vec::new();
        out.push(7);
        push_len_prefixed(&mut out, b"hello");
        push_u32(&mut out, 3);
        out.extend_from_slice(&[1, 2, 3, 4]);
        let mut r = Reader::new(&out);
        assert_eq!(r.u8(), Ok(7));
        assert_eq!(r.string().as_deref(), Ok("hello"));
        assert_eq!(r.u32(), Ok(3));
        assert_eq!(r.array::<4>(), Ok([1, 2, 3, 4]));
        assert!(r.is_at_end());
        assert_eq!(r.position(), out.len());
    }

    #[test]
    fn test_truncated_and_oversized_are_refused_before_allocation() {
        let mut r = Reader::new(&[1, 2]);
        assert_eq!(r.array::<4>(), Err(WireError::Truncated));
        // A hostile length prefix: 0xFFFF_FFFF bytes announced, none present.
        let mut r = Reader::new(&[0xFF; 4]);
        assert!(matches!(r.u32(), Err(WireError::Oversized(_))));
        let mut r = Reader::new(&[0xFF; 4]);
        assert!(matches!(r.len_prefixed(), Err(WireError::Oversized(_))));
        // At the cap exactly, still bounded by the buffer.
        let at_cap = u32::try_from(MAX_FIELD_LEN).expect("fits").to_le_bytes();
        let mut r = Reader::new(&at_cap);
        assert_eq!(r.len_prefixed(), Err(WireError::Truncated));
    }

    #[test]
    fn test_string_must_be_utf8() {
        let mut out = Vec::new();
        push_len_prefixed(&mut out, &[0xFF, 0xFE]);
        assert!(matches!(
            Reader::new(&out).string(),
            Err(WireError::Utf8(_))
        ));
    }
}
