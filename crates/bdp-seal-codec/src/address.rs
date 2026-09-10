//! The SRA identity: the Ethereum address of its attester wallet key.
//!
//! The enclave derives it from its own key, verifiers derive it from a
//! registration's key, so the derivation lives here once.

use core::fmt;

use k256::ecdsa::VerifyingKey;
use sha3::{Digest, Keccak256};

/// Length of an attester address: a 20-byte Ethereum address.
pub const ATTESTER_ADDRESS_LEN: usize = 20;

/// The SRA's identity: the Ethereum address of its attester wallet key,
/// `keccak256(uncompressed_pk[1..])[12..32]`.
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct AttesterAddress([u8; ATTESTER_ADDRESS_LEN]);

impl AttesterAddress {
    /// Derive the address of an attester public key.
    ///
    /// The standard Ethereum derivation: Keccak-256 of the 64 bytes of the
    /// uncompressed point (the `0x04` SEC1 tag dropped), last 20 bytes.
    pub fn of(attester_public_key: &VerifyingKey) -> Self {
        let point = attester_public_key.to_encoded_point(false);
        // `as_bytes()` is `0x04 ‖ X(32) ‖ Y(32)`; the tag is not hashed.
        let digest = Keccak256::digest(&point.as_bytes()[1..]);
        let mut out = [0u8; ATTESTER_ADDRESS_LEN];
        out.copy_from_slice(&digest[digest.len() - ATTESTER_ADDRESS_LEN..]);
        Self(out)
    }

    /// Wrap raw address bytes.
    pub fn from_bytes(bytes: [u8; ATTESTER_ADDRESS_LEN]) -> Self {
        Self(bytes)
    }

    /// Parse `0x`-prefixed or bare hex, in any case.
    ///
    /// The EIP-55 checksum an address is usually written with is a typo
    /// check on the same 20 bytes, so mixed case parses to the same value
    /// as lower case; [`Display`](fmt::Display) writes it back lower case.
    pub fn parse(text: &str) -> Result<Self, hex::FromHexError> {
        let trimmed = text.trim();
        let hex_part = trimmed
            .strip_prefix("0x")
            .or_else(|| trimmed.strip_prefix("0X"))
            .unwrap_or(trimmed);
        let bytes = hex::decode(hex_part)?;
        let arr: [u8; ATTESTER_ADDRESS_LEN] = bytes
            .try_into()
            .map_err(|_| hex::FromHexError::InvalidStringLength)?;
        Ok(Self(arr))
    }

    /// The raw address bytes.
    pub fn as_bytes(&self) -> &[u8; ATTESTER_ADDRESS_LEN] {
        &self.0
    }

    /// The address in EIP-55 checksummed form, `0x` prefixed.
    ///
    /// The mixed case is a typo check, not a different value: a consumer
    /// that lower-cases it gets [`Display`](fmt::Display) back.
    pub fn to_checksum(&self) -> String {
        let lower = hex::encode(self.0);
        let hash = Keccak256::digest(lower.as_bytes());
        let mut out = String::with_capacity(2 + lower.len());
        out.push_str("0x");
        for (i, c) in lower.char_indices() {
            // EIP-55: upper-case a hex letter when the matching nibble of
            // keccak256(lowercase address) is >= 8.
            let nibble = if i % 2 == 0 {
                hash[i / 2] >> 4
            } else {
                hash[i / 2] & 0x0f
            };
            if nibble >= 8 {
                out.extend(c.to_uppercase());
            } else {
                out.push(c);
            }
        }
        out
    }
}

impl fmt::Debug for AttesterAddress {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "AttesterAddress(0x{})", hex::encode(self.0))
    }
}

impl fmt::Display for AttesterAddress {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "0x{}", hex::encode(self.0))
    }
}
