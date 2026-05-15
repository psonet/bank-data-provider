//! Client redirect URL construction for the post-authorization flow.
//!
//! Every provider (Plaid, Yapily, mock) builds the same redirect URL when
//! sending the user back to the client app after authorization finishes,
//! so the construction lives here to keep the contract identical.

use tracing::warn;
use url::Url;

/// Append the post-authorization context to the client's `redirect_url`.
///
/// The four query params are the public contract clients rely on:
/// `consentId`, `installationId`, `success`, and (only when `success = false`)
/// `errorMessage`.
///
/// If `redirect_url` does not parse, we fall back to manual string concat so
/// the user is still bounced back to *something* rather than getting stuck on
/// a BDP error page. A warning is logged in that case.
pub fn build_client_redirect(
    redirect_url: &str,
    consent_id: &str,
    installation_id: &str,
    success: bool,
    error_message: Option<&str>,
) -> String {
    match Url::parse(redirect_url) {
        Ok(mut url) => {
            {
                let mut pairs = url.query_pairs_mut();
                pairs.append_pair("consentId", consent_id);
                pairs.append_pair("installationId", installation_id);
                pairs.append_pair("success", if success { "true" } else { "false" });
                if let Some(msg) = error_message {
                    pairs.append_pair("errorMessage", msg);
                }
            }
            url.to_string()
        }
        Err(e) => {
            // Defensive fallback. ConsentRecord.redirect_url comes from a
            // gRPC field we don't validate today, so a malformed value is
            // possible — better to limp than strand the user.
            // The URL itself is intentionally not logged (REQ-DP2: only an
            // allow-list of fields like consent_id/installation_id may go
            // into logs; a client-supplied URL could carry sensitive
            // query parameters).
            warn!(error = %e, %consent_id, %installation_id, "redirect_url failed to parse; falling back to manual encoding");
            let sep = if redirect_url.contains('?') { '&' } else { '?' };
            let mut out = format!(
                "{redirect_url}{sep}consentId={}&installationId={}&success={}",
                encode_component(consent_id),
                encode_component(installation_id),
                if success { "true" } else { "false" },
            );
            if let Some(msg) = error_message {
                out.push_str("&errorMessage=");
                out.push_str(&encode_component(msg));
            }
            out
        }
    }
}

/// Minimal application/x-www-form-urlencoded encoder for the fallback path.
fn encode_component(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for b in value.bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(b as char)
            }
            _ => out.push_str(&format!("%{b:02X}")),
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn appends_success_params_to_bare_url() {
        let out = build_client_redirect(
            "https://app.example.com/done",
            "consent-1",
            "inst-1",
            true,
            None,
        );
        assert_eq!(
            out,
            "https://app.example.com/done?consentId=consent-1&installationId=inst-1&success=true"
        );
    }

    #[test]
    fn appends_failure_params_with_error_message() {
        let out = build_client_redirect(
            "https://app.example.com/done",
            "consent-1",
            "inst-1",
            false,
            Some("bank rejected consent"),
        );
        // Spaces are encoded as `+` by form-urlencoded (url crate default).
        assert_eq!(
            out,
            "https://app.example.com/done?consentId=consent-1&installationId=inst-1&success=false&errorMessage=bank+rejected+consent"
        );
    }

    #[test]
    fn preserves_existing_query_params() {
        let out = build_client_redirect(
            "https://app.example.com/done?foo=bar",
            "consent-1",
            "inst-1",
            true,
            None,
        );
        assert_eq!(
            out,
            "https://app.example.com/done?foo=bar&consentId=consent-1&installationId=inst-1&success=true"
        );
    }

    #[test]
    fn encodes_ampersand_in_error_message() {
        let out = build_client_redirect(
            "https://app.example.com/done",
            "consent-1",
            "inst-1",
            false,
            Some("rate=high&denied"),
        );
        // Critical: `&` inside the message must NOT split the query string.
        assert!(
            out.contains("errorMessage=rate%3Dhigh%26denied"),
            "got: {out}"
        );
    }

    #[test]
    fn falls_back_for_unparseable_redirect_url() {
        // No scheme — url::Url::parse rejects this.
        let out =
            build_client_redirect("not a url", "consent-1", "inst-1", false, Some("oops &= ?"));
        assert!(
            out.starts_with("not a url?consentId=consent-1"),
            "got: {out}"
        );
        assert!(
            out.contains("errorMessage=oops%20%26%3D%20%3F"),
            "got: {out}"
        );
    }
}
