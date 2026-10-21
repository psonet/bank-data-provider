//! Consent URL signing, verification, and HTML escaping.
//!
//! Uses HMAC-SHA256 to produce tamper-proof consent page URLs.
//! Each endpoint (`/consent`, `/consent/authorize`) uses a distinct scope
//! tag so that a signature valid for one endpoint cannot be replayed on another.
//! The key is derived from the enclave key under [`URL_SIGNING_KEY_LABEL`],
//! and every URL carries a signed `expires` time.

use chrono::{DateTime, Utc};
use hmac::{Hmac, Mac};
use sha2::Sha256;

type HmacSha256 = Hmac<Sha256>;

/// Enclave key-derivation label of the consent URL signing key.
pub const URL_SIGNING_KEY_LABEL: &[u8] = b"bdp-mock-consent-url-v1";

/// What [`verify_url`] makes of a signed URL.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UrlStatus {
    Valid,
    /// Signed by us, but `expires` has passed.
    Expired,
    /// Not signed by us for these parameters.
    Invalid,
}

/// Sign `params` and `expires` (unix seconds) under `scope`; checked by
/// [`verify_url`].
pub fn sign_expiring(key: &[u8; 32], scope: &str, params: &[&str], expires: i64) -> String {
    let expires = expires.to_string();
    sign(key, scope, &[params, &[expires.as_str()]].concat())
}

/// Check a URL signed with [`sign_expiring`] at `now`.
pub fn verify_url(
    key: &[u8; 32],
    scope: &str,
    params: &[&str],
    expires: i64,
    sig: &str,
    now: DateTime<Utc>,
) -> UrlStatus {
    let expires_param = expires.to_string();
    if !verify(
        key,
        scope,
        &[params, &[expires_param.as_str()]].concat(),
        sig,
    ) {
        UrlStatus::Invalid
    } else if now.timestamp() > expires {
        UrlStatus::Expired
    } else {
        UrlStatus::Valid
    }
}

/// Compute an HMAC-SHA256 signature over `scope` and arbitrary `params`.
///
/// The message is `"{scope}:{p0}:{p1}:..."` — the scope prefix prevents
/// cross-endpoint replay.
pub fn sign(key: &[u8; 32], scope: &str, params: &[&str]) -> String {
    let mut mac = HmacSha256::new_from_slice(key).expect("valid HMAC key length");
    mac.update(scope.as_bytes());
    for p in params {
        mac.update(b":");
        mac.update(p.as_bytes());
    }
    hex::encode(mac.finalize().into_bytes())
}

/// Verify an HMAC-SHA256 signature (constant-time comparison).
pub fn verify(key: &[u8; 32], scope: &str, params: &[&str], sig: &str) -> bool {
    let Ok(sig_bytes) = hex::decode(sig) else {
        return false;
    };
    let mut mac = HmacSha256::new_from_slice(key).expect("valid HMAC key length");
    mac.update(scope.as_bytes());
    for p in params {
        mac.update(b":");
        mac.update(p.as_bytes());
    }
    mac.verify_slice(&sig_bytes).is_ok()
}

/// Escape a string for safe insertion into HTML content.
pub fn html_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#x27;"),
            _ => out.push(c),
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    const TEST_KEY: [u8; 32] = [0xAB; 32];

    #[test]
    fn sign_verify_round_trip() {
        let sig = sign(&TEST_KEY, "consent", &["id-1", "bank-a"]);
        assert!(verify(&TEST_KEY, "consent", &["id-1", "bank-a"], &sig));
    }

    #[test]
    fn different_scope_rejects() {
        let sig = sign(&TEST_KEY, "consent", &["id-1", "bank-a"]);
        assert!(!verify(&TEST_KEY, "authorize", &["id-1", "bank-a"], &sig));
    }

    #[test]
    fn tampered_param_rejects() {
        let sig = sign(&TEST_KEY, "consent", &["id-1", "bank-a"]);
        assert!(!verify(&TEST_KEY, "consent", &["id-1", "bank-EVIL"], &sig));
    }

    #[test]
    fn wrong_key_rejects() {
        let other_key = [0xCD; 32];
        let sig = sign(&TEST_KEY, "consent", &["id-1", "bank-a"]);
        assert!(!verify(&other_key, "consent", &["id-1", "bank-a"], &sig));
    }

    #[test]
    fn signature_under_the_raw_seed_is_rejected() {
        let seed = [0u8; 32];
        let url_key =
            bdp_sync_prover::enclave::derive_key_from_seed(&seed, URL_SIGNING_KEY_LABEL).unwrap();
        let params = ["id-1", "bank-a", "1767225600"];
        let raw_sig = sign(&seed, "consent", &params);
        assert!(!verify(&url_key, "consent", &params, &raw_sig));
        assert!(verify(
            &url_key,
            "consent",
            &params,
            &sign(&url_key, "consent", &params)
        ));
    }

    #[test]
    fn verify_url_tells_valid_expired_and_invalid_apart() {
        // 2026-01-01T00:00:00Z
        let now = DateTime::from_timestamp(1_767_225_600, 0).unwrap();
        let check = |expires: i64, sig: &str| {
            verify_url(&TEST_KEY, "authorize", &["id-1"], expires, sig, now)
        };
        let signed = |expires: i64| sign_expiring(&TEST_KEY, "authorize", &["id-1"], expires);

        assert_eq!(
            check(1_767_225_600, &signed(1_767_225_600)),
            UrlStatus::Valid
        );
        // Far in the future is fine: only the key holder can sign it.
        assert_eq!(
            check(1_800_000_000, &signed(1_800_000_000)),
            UrlStatus::Valid
        );
        assert_eq!(
            check(1_767_225_599, &signed(1_767_225_599)),
            UrlStatus::Expired
        );
        // A signature over another expiry does not cover this one.
        assert_eq!(
            check(1_800_000_000, &signed(1_767_225_600)),
            UrlStatus::Invalid
        );
    }

    #[test]
    fn invalid_hex_rejects() {
        assert!(!verify(&TEST_KEY, "consent", &["id-1"], "not-hex!!"));
    }

    #[test]
    fn html_escape_special_chars() {
        assert_eq!(
            html_escape(r#"<script>alert("xss")</script>"#),
            "&lt;script&gt;alert(&quot;xss&quot;)&lt;/script&gt;"
        );
    }

    #[test]
    fn html_escape_ampersand_and_quotes() {
        assert_eq!(html_escape("A&B'C"), "A&amp;B&#x27;C");
    }

    #[test]
    fn html_escape_plain_text_unchanged() {
        assert_eq!(html_escape("Mock Bank"), "Mock Bank");
    }
}
