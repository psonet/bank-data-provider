pub mod category;
#[cfg(feature = "discover")]
pub mod discover;
pub mod endpoint;

/// Decode hex that may carry a `0x`/`0X` prefix and surrounding whitespace.
///
/// The form every operator-supplied digest, measurement and address is
/// written in.
pub fn decode_hex0x(s: &str) -> Result<Vec<u8>, hex::FromHexError> {
    let s = s.trim();
    hex::decode(
        s.strip_prefix("0x")
            .or_else(|| s.strip_prefix("0X"))
            .unwrap_or(s),
    )
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)] // test code: a panic is the report

    use super::decode_hex0x;

    #[test]
    fn decodes_with_and_without_the_prefix() {
        assert_eq!(decode_hex0x(" 0xAb01 ").unwrap(), vec![0xAB, 0x01]);
        assert_eq!(decode_hex0x("0XAB01").unwrap(), vec![0xAB, 0x01]);
        assert_eq!(decode_hex0x("ab01").unwrap(), vec![0xAB, 0x01]);
        // Not a prefix strip: `0x` is only stripped at the front.
        assert!(decode_hex0x("ab0x01").is_err());
    }
}
