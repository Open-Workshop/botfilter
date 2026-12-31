//! Conservative HTTP evidence: missing client hints are not a mismatch.

use serde::{Deserialize, Serialize};

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Browser {
    Firefox,
    Chromium,
    Safari,
    Other,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HintMatch {
    Match,
    Mismatch,
    Unknown,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct Fingerprint {
    pub browser: Browser,
    pub client_hint: HintMatch,
}

/// A limited consistency signal from HTTP headers. It is not a TLS fingerprint.
pub fn assess_http(
    accept: Option<&str>,
    fetch_mode: Option<&str>,
    fetch_site: Option<&str>,
) -> HintMatch {
    let (Some(accept), Some(mode), Some(site)) = (accept, fetch_mode, fetch_site) else {
        return HintMatch::Unknown;
    };
    let valid_site = matches!(site, "same-origin" | "same-site" | "cross-site" | "none");
    let valid_mode = matches!(
        mode,
        "navigate" | "cors" | "no-cors" | "same-origin" | "websocket"
    );
    if !valid_site || !valid_mode {
        return HintMatch::Unknown;
    }
    if mode == "navigate"
        && !contains_ascii(accept, b"text/html")
        && !contains_ascii(accept, b"application/xhtml+xml")
    {
        return HintMatch::Mismatch;
    }
    HintMatch::Match
}

fn contains_ascii(value: &str, needle: &[u8]) -> bool {
    value
        .as_bytes()
        .windows(needle.len())
        .any(|part| part.eq_ignore_ascii_case(needle))
}

/// Explicit browser brands only. Ordinary Chromium and screen sizes do not qualify.
pub fn is_headless(user_agent: &str, client_hint: Option<&str>) -> bool {
    contains_ascii(user_agent, b"headlesschrome")
        || client_hint.is_some_and(|hint| contains_ascii(hint, b"headlesschrome"))
}

/// Compares the claimed browser with an explicitly supplied browser-brand hint.
/// This is only evidence about HTTP headers, not a TLS or HTTP/2 fingerprint.
pub fn assess(user_agent: &str, sec_ch_ua: Option<&str>) -> Fingerprint {
    let browser = if user_agent.contains("Firefox/") || user_agent.contains("FxiOS/") {
        Browser::Firefox
    } else if user_agent.contains("Chrome/")
        || user_agent.contains("Chromium/")
        || user_agent.contains("Edg/")
        || user_agent.contains("OPR/")
    {
        Browser::Chromium
    } else if user_agent.contains("Safari/") && user_agent.contains("Version/") {
        Browser::Safari
    } else {
        Browser::Other
    };

    let client_hint = match sec_ch_ua.filter(|s| !s.trim().is_empty()) {
        None => HintMatch::Unknown,
        Some(hint) => {
            let chromium = hint.contains("\"Chromium\"")
                || hint.contains("\"Google Chrome\"")
                || hint.contains("\"Microsoft Edge\"");
            match (browser, chromium) {
                (Browser::Chromium, true) => HintMatch::Match,
                (Browser::Firefox | Browser::Safari, true) => HintMatch::Mismatch,
                // Unknown brands, proxies and privacy tools must not be treated
                // as conclusive evidence of a mismatch.
                _ => HintMatch::Unknown,
            }
        }
    };
    Fingerprint {
        browser,
        client_hint,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn recognizes_actual_conflict_but_not_absent_hints() {
        let firefox = "Mozilla/5.0 Firefox/140.0";
        assert_eq!(assess(firefox, None).client_hint, HintMatch::Unknown);
        assert_eq!(
            assess(firefox, Some("\"Chromium\";v=\"140\"")).client_hint,
            HintMatch::Mismatch
        );
        assert_eq!(
            assess(
                "Mozilla/5.0 Chrome/140.0 Safari/537.36",
                Some("\"Chromium\";v=\"140\"")
            )
            .client_hint,
            HintMatch::Match
        );
        assert_eq!(
            assess(
                "Mozilla/5.0 Chrome/140.0 Safari/537.36",
                Some("\"Privacy Browser\";v=\"1\"")
            )
            .client_hint,
            HintMatch::Unknown
        );
    }

    #[test]
    fn checks_http_header_consistency_without_inventing_missing_evidence() {
        assert_eq!(assess_http(Some("*/*"), None, None), HintMatch::Unknown);
        assert_eq!(
            assess_http(Some("*/*"), Some("navigate"), Some("none")),
            HintMatch::Mismatch
        );
        assert_eq!(
            assess_http(
                Some("text/html,application/xhtml+xml"),
                Some("navigate"),
                Some("none")
            ),
            HintMatch::Match
        );
        assert_eq!(
            assess_http(Some("application/json"), Some("cors"), Some("same-origin")),
            HintMatch::Match
        );
        assert_eq!(
            assess_http(Some("*/*"), Some("future-mode"), Some("none")),
            HintMatch::Unknown
        );
    }
}
