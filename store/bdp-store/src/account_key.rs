//! The account id as one part of a `:`-joined store key.

use std::borrow::Cow;

/// An id without `:` is the part as it is. One that contains `:` becomes an
/// empty part followed by its hex, which no id without `:` can produce.
pub(crate) fn account_key_part(account_id: &str) -> Cow<'_, str> {
    if account_id.contains(':') {
        Cow::Owned(format!(":{}", hex::encode(account_id)))
    } else {
        Cow::Borrowed(account_id)
    }
}

/// The account id behind a key part made by [`account_key_part`].
pub(crate) fn account_id_of_key_part(part: &str) -> String {
    part.strip_prefix(':')
        .and_then(|encoded| hex::decode(encoded).ok())
        .and_then(|bytes| String::from_utf8(bytes).ok())
        .unwrap_or_else(|| part.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_id_without_the_delimiter_is_its_own_key_part() {
        assert_eq!(
            account_key_part("acc_oiin624kqjrg2mp2ea000"),
            "acc_oiin624kqjrg2mp2ea000"
        );
        assert_eq!(
            account_id_of_key_part("acc_oiin624kqjrg2mp2ea000"),
            "acc_oiin624kqjrg2mp2ea000"
        );
    }

    #[test]
    fn an_id_with_the_delimiter_is_an_empty_part_and_its_hex() {
        assert_eq!(account_key_part("acc:1"), ":6163633a31");
        assert_eq!(account_id_of_key_part(":6163633a31"), "acc:1");
    }
}
