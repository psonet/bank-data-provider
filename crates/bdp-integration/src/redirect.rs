//! Client redirect URL construction for the post-authorization flow.
//!
//! Every provider (Plaid, Yapily, mock) builds the same redirect URL when
//! sending the user back to the client app after authorization finishes,
//! so the construction lives here to keep the contract identical.

use url::Url;

use crate::error::DomainError;

/// Schemes a browser runs or renders in place instead of navigating to a
/// page or handing to an app.
const REFUSED_REDIRECT_SCHEMES: [&str; 7] = [
    "javascript",
    "data",
    "vbscript",
    "file",
    "filesystem",
    "blob",
    "about",
];

/// Returns `true` if `redirect_url` is a well-formed absolute URL a browser
/// navigates to: `http(s)` or an app deep-link scheme. Schemes in
/// `REFUSED_REDIRECT_SCHEMES` are refused (the parser lowercases the scheme).
pub fn is_valid_redirect_url(redirect_url: &str) -> bool {
    Url::parse(redirect_url).is_ok_and(|url| is_navigable(&url))
}

fn is_navigable(url: &Url) -> bool {
    !REFUSED_REDIRECT_SCHEMES.contains(&url.scheme())
}

/// Append the post-authorization context to the client's `redirect_url`.
///
/// The four query params are the public contract clients rely on:
/// `consentId`, `installationId`, `success`, and (only when `success = false`)
/// `errorMessage`.
///
/// `redirect_url` is validated at consent creation (see [`is_valid_redirect_url`])
/// and read back from our own store, so a URL that fails that check here (a
/// record stored before it existed, or a broken invariant) surfaces as
/// [`DomainError::Internal`] rather than a redirect.
pub fn build_client_redirect(
    redirect_url: &str,
    consent_id: &str,
    installation_id: &str,
    success: bool,
    error_message: Option<&str>,
) -> Result<String, DomainError> {
    // The URL itself is deliberately excluded from the error (REQ-DP2: only
    // allow-listed fields like consent_id/installation_id may be logged; a
    // client-supplied URL could carry sensitive query parameters).
    let mut url = Url::parse(redirect_url)
        .ok()
        .filter(is_navigable)
        .ok_or_else(|| DomainError::Internal {
            message: format!(
                "stored redirect_url is not a valid redirect URL (consent_id={consent_id}, installation_id={installation_id})"
            ),
        })?;
    {
        let mut pairs = url.query_pairs_mut();
        pairs.append_pair("consentId", consent_id);
        pairs.append_pair("installationId", installation_id);
        pairs.append_pair("success", if success { "true" } else { "false" });
        if let Some(msg) = error_message {
            pairs.append_pair("errorMessage", msg);
        }
    }
    Ok(url.to_string())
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
        )
        .unwrap();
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
        )
        .unwrap();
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
        )
        .unwrap();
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
        )
        .unwrap();
        // Critical: `&` inside the message must NOT split the query string.
        assert!(
            out.contains("errorMessage=rate%3Dhigh%26denied"),
            "got: {out}"
        );
    }

    #[test]
    fn accepts_http_and_custom_scheme_urls() {
        for url in [
            "https://app.example.com/done",
            "http://localhost:8080/cb?x=1",
            "myapp://callback",
            "com.example.app:/oauth/done",
        ] {
            assert!(is_valid_redirect_url(url), "{url}");
        }
    }

    #[test]
    fn rejects_schemes_the_browser_runs_in_place() {
        for url in [
            "javascript:alert(document.domain)",
            "JavaScript:alert(1)",
            " javascript:alert(1)",
            "data:text/html,<script>alert(1)</script>",
            "DATA:text/html,<script>alert(1)</script>",
            "java\tscript:alert(1)",
            "java\nscript:alert(1)",
            "vbscript:msgbox(1)",
            "file:///etc/passwd",
            "filesystem:https://app.example.com/temporary/x",
            "blob:https://app.example.com/0f8fad5b",
            "about:blank",
        ] {
            assert!(!is_valid_redirect_url(url), "{url}");
        }
    }

    #[test]
    fn rejects_url_without_scheme() {
        // No scheme — url::Url::parse rejects this.
        assert!(!is_valid_redirect_url("not a url"));
    }

    /// A record stored before the scheme check existed still never becomes a
    /// redirect.
    #[test]
    fn refuses_a_stored_script_url() {
        let err = build_client_redirect("javascript:alert(1)", "consent-1", "inst-1", true, None)
            .expect_err("script URL must not become a redirect");
        assert!(matches!(err, DomainError::Internal { .. }));
    }

    #[test]
    fn returns_internal_error_for_unparseable_url() {
        let err = build_client_redirect("not a url", "consent-1", "inst-1", true, None)
            .expect_err("unparseable URL must error");
        assert!(matches!(err, DomainError::Internal { .. }));
    }
}
