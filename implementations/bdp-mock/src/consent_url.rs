//! Consent URL signing, verification, and HTML escaping.
//!
//! Uses HMAC-SHA256 to produce tamper-proof consent page URLs.
//! Each endpoint (`/consent`, `/consent/authorize`) uses a distinct scope
//! tag so that a signature valid for one endpoint cannot be replayed on another.

use hmac::{Hmac, Mac};
use sha2::Sha256;

type HmacSha256 = Hmac<Sha256>;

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
