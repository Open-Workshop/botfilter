//! A precompiled LuaJIT decision function, instantiated once per NGINX worker.

use std::{cell::Cell, net::IpAddr, rc::Rc};

use mlua::{Function, HookTriggers, Lua, LuaOptions, StdLib, Table, VmState};

use crate::{
    fingerprint::{Browser, Fingerprint, HintMatch},
    token::BrowserCheckContext,
};
use serde::Deserialize;

#[derive(Clone, Copy, Debug, Eq, PartialEq, serde::Serialize)]
#[serde(rename_all = "snake_case")]
pub enum CrawlerStatus {
    NotClaimed,
    /// A crawler identity was claimed; verification is running or DNS failed.
    Pending,
    Verified,
    /// A completed verification proved that the claimed identity did not match.
    Impersonated,
    /// Unauthenticated link preview, never a search engine or a session.
    Social,
    /// Unauthenticated AI crawler. Only explicit guest routes are eligible.
    Ai,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Action {
    Allow,
    Check,
    Challenge,
    Deny,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Decision {
    pub action: Action,
    pub reason: String,
    /// Distinguishes normal traffic from exemptions and already validated sessions.
    pub policy_evaluated: bool,
}

impl Decision {
    /// A CAPTCHA already in progress satisfies the challenge requirement once solved.
    /// Neither a denial nor a recursive check can advance the flow.
    pub fn accepts_browser_check(&self) -> bool {
        matches!(self.action, Action::Allow | Action::Challenge)
    }
}

#[cfg(any(feature = "nginx-module", test))]
pub(crate) fn crawler_archive_decision(status: CrawlerStatus) -> Option<Decision> {
    match status {
        CrawlerStatus::Verified => Some(decision(Action::Deny, "crawler_archive_verified")),
        CrawlerStatus::Pending => Some(decision(Action::Deny, "crawler_archive_pending")),
        CrawlerStatus::Social => Some(decision(Action::Deny, "social_archive_denied")),
        CrawlerStatus::Ai => Some(decision(Action::Deny, "ai_archive_denied")),
        CrawlerStatus::NotClaimed | CrawlerStatus::Impersonated => None,
    }
}

pub fn crawler_decision(status: CrawlerStatus) -> Option<Decision> {
    match status {
        CrawlerStatus::Verified => Some(decision(Action::Allow, "crawler_verified")),
        CrawlerStatus::Pending => Some(decision(Action::Allow, "crawler_pending")),
        CrawlerStatus::Impersonated => {
            Some(decision(Action::Challenge, "crawler_identity_mismatch"))
        }
        // The adapter must positively select a permitted preview route.
        CrawlerStatus::Social => Some(decision(Action::Deny, "social_denied")),
        CrawlerStatus::Ai => Some(decision(Action::Deny, "ai_denied")),
        CrawlerStatus::NotClaimed => None,
    }
}

pub struct Request<'a> {
    pub ip: IpAddr,
    pub path: &'a str,
    pub method: &'a str,
    pub user_agent: &'a str,
    pub http_version: &'a str,
    pub fingerprint: Fingerprint,
    pub http_headers: HintMatch,
    pub header_names: &'a [&'a str],
    pub header_names_truncated: bool,
    pub country: Option<&'a str>,
    pub asn: Option<u32>,
    pub direct: bool,
    pub website: bool,
    pub crawler: CrawlerStatus,
    pub has_valid_session: bool,
}

#[derive(Clone, Debug, Deserialize, serde::Serialize)]
#[serde(deny_unknown_fields)]
pub struct BrowserCheckSignals {
    pub webdriver: bool,
    pub languages: u32,
    pub screen_width: u32,
    pub screen_height: u32,
}

/// A policy VM belongs to one worker thread; it is not shared with background
/// threads. No DNS, network or filesystem operations are exposed to the policy.
pub struct Policy {
    lua: Lua,
    function: Function,
    request_function: Function,
    ticks: Rc<Cell<u32>>,
    api_prefixes: Vec<String>,
}

impl Policy {
    pub(crate) fn is_api_path(&self, path: &str) -> bool {
        self.api_prefixes
            .iter()
            .any(|prefix| path_matches(path, prefix))
    }

    /// Shared by regional checks and the response renderer. A resource must
    /// never obtain access just because an interactive page would be useless.
    pub(crate) fn page_path(&self, path: &str) -> bool {
        let path = path.trim_end_matches('/');
        if self.is_api_path(path)
            || path == "/healthz"
            || ["/_app", "/static", "/assets", "/download"]
                .iter()
                .any(|prefix| path_matches(path, prefix))
        {
            return false;
        }
        let leaf = path.rsplit('/').next().unwrap_or_default();
        if leaf == "download" {
            return false;
        }
        leaf.rsplit_once('.')
            .is_none_or(|(_, ext)| ext.eq_ignore_ascii_case("html"))
    }

    pub fn is_api_bot(&self, path: &str, user_agent: &str) -> bool {
        is_declared_api_bot(user_agent) && self.is_api_path(path)
    }

    pub fn new(
        script: &str,
        memory_bytes: usize,
        instruction_limit: u32,
        api_prefixes: Vec<String>,
    ) -> mlua::Result<Self> {
        let lua = Lua::new_with(
            StdLib::TABLE | StdLib::STRING | StdLib::MATH,
            LuaOptions::default(),
        )?;
        lua.set_memory_limit(memory_bytes)?;
        let ticks = Rc::new(Cell::new(0u32));
        let remaining = ticks.clone();
        lua.set_hook(
            HookTriggers::new().every_nth_instruction(1000),
            move |_, _| {
                let next = remaining.get().saturating_add(1000);
                remaining.set(next);
                if next > instruction_limit {
                    return Err(mlua::Error::RuntimeError(
                        "policy instruction limit exceeded".into(),
                    ));
                }
                Ok(VmState::Continue)
            },
        )?;
        let function: Function = lua.load(script).set_name("botfilter policy").eval()?;
        // Transfer fields in one call; Lua builds a fresh table so a scenario
        // cannot observe another request by retaining a previous input table.
        let factory: Function = lua.load(r#"
            return function(policy)
              return function(ip, path, method, ua, version, names_text, truncated, headers, country, asn, browser, hint, direct, website)
                local names = {}
                for name in string.gmatch(names_text, '[^,]+') do names[#names + 1] = string.lower(name) end
                return policy({ stage='request', ip=ip, path=path, method=method,
                  user_agent=ua, http_version=version, header_names=names,
                  header_names_truncated=truncated, http_headers=headers, country=country,
                  asn=asn, browser=browser, client_hint=hint, direct=direct, website=website })
              end
            end
        "#).set_name("botfilter request adapter").eval()?;
        let request_function: Function = factory.call(function.clone())?;
        Ok(Self {
            lua,
            function,
            request_function,
            ticks,
            api_prefixes,
        })
    }

    pub fn decide(&self, request: &Request<'_>) -> mlua::Result<Decision> {
        if request.has_valid_session
            && !matches!(request.crawler, CrawlerStatus::Social | CrawlerStatus::Ai)
        {
            return Ok(decision(Action::Allow, "valid_session"));
        }
        if let Some(decision) = crawler_decision(request.crawler) {
            return Ok(decision);
        }
        if self.is_api_bot(request.path, request.user_agent) {
            return Ok(decision(Action::Allow, "declared_api_bot"));
        }
        self.ticks.set(0);
        let names = request.header_names.join(",");
        let result: Table = self.request_function.call((
            request.ip.to_string(),
            request.path,
            request.method,
            request.user_agent,
            request.http_version,
            names,
            request.header_names_truncated,
            match request.http_headers {
                HintMatch::Match => "match",
                HintMatch::Mismatch => "mismatch",
                HintMatch::Unknown => "unknown",
            },
            request.country,
            request.asn,
            match request.fingerprint.browser {
                Browser::Firefox => "firefox",
                Browser::Chromium => "chromium",
                Browser::Safari => "safari",
                Browser::Other => "other",
            },
            match request.fingerprint.client_hint {
                HintMatch::Match => "match",
                HintMatch::Mismatch => "mismatch",
                HintMatch::Unknown => "unknown",
            },
            request.direct,
            request.website && self.page_path(request.path),
        ))?;
        Self::parse_decision(result)
    }

    pub fn decide_browser_check(
        &self,
        user_agent: &str,
        context: &BrowserCheckContext,
        signals: &BrowserCheckSignals,
    ) -> mlua::Result<Decision> {
        self.ticks.set(0);
        let input = self.lua.create_table()?;
        input.set("stage", "browser_check")?;
        input.set("user_agent", user_agent)?;
        input.set("country", context.country.as_deref())?;
        input.set("asn", context.asn)?;
        input.set("direct", context.direct)?;
        input.set("webdriver", signals.webdriver)?;
        input.set("languages", signals.languages)?;
        input.set("screen_width", signals.screen_width)?;
        input.set("screen_height", signals.screen_height)?;
        self.call(input)
    }

    fn call(&self, input: Table) -> mlua::Result<Decision> {
        let result: Table = self.function.call(input)?;
        Self::parse_decision(result)
    }

    fn parse_decision(result: Table) -> mlua::Result<Decision> {
        let action: String = result.get("action")?;
        let reason: String = result.get("reason")?;
        if reason.is_empty() || reason.len() > 128 || !reason.is_ascii() {
            return Err(mlua::Error::RuntimeError(
                "policy reason must be 1..=128 ASCII bytes".into(),
            ));
        }
        let action = match action.as_str() {
            "allow" => Action::Allow,
            "check" => Action::Check,
            "challenge" => Action::Challenge,
            "deny" => Action::Deny,
            _ => {
                return Err(mlua::Error::RuntimeError(
                    "policy returned an invalid action".into(),
                ));
            }
        };
        Ok(Decision {
            action,
            reason,
            policy_evaluated: true,
        })
    }
}

fn decision(action: Action, reason: &str) -> Decision {
    Decision {
        action,
        reason: reason.into(),
        policy_evaluated: false,
    }
}

fn path_matches(path: &str, prefix: &str) -> bool {
    path == prefix
        || path
            .strip_prefix(prefix)
            .is_some_and(|tail| prefix.ends_with('/') || tail.starts_with('/'))
}

pub(crate) fn is_declared_api_bot(ua: &str) -> bool {
    if !ua.starts_with("ScrapingOWDB/") {
        return false;
    }
    let Some(token) = ua.split_ascii_whitespace().next() else {
        return false;
    };
    let Some(rest) = token.strip_prefix("ScrapingOWDB/") else {
        return false;
    };
    let Some((name, version)) = rest.split_once('/') else {
        return false;
    };
    !name.is_empty()
        && name
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'_' | b'-'))
        && !version.is_empty()
        && version.bytes().all(|c| c.is_ascii_digit())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn request<'a>(ua: &'a str, path: &'a str, crawler: CrawlerStatus) -> Request<'a> {
        Request {
            ip: "192.0.2.1".parse().unwrap(),
            path,
            method: "GET",
            user_agent: ua,
            http_version: "HTTP/2",
            fingerprint: crate::fingerprint::assess(ua, None),
            http_headers: HintMatch::Unknown,
            header_names: &[],
            header_names_truncated: false,
            country: Some("RU"),
            asn: Some(64500),
            direct: false,
            website: true,
            crawler,
            has_valid_session: false,
        }
    }

    #[test]
    fn archive_restriction_applies_to_declared_and_verified_crawlers() {
        let ai = crawler_archive_decision(CrawlerStatus::Ai).unwrap();
        assert_eq!(ai.action, Action::Deny);
        assert_eq!(ai.reason, "ai_archive_denied");
        assert_eq!(
            crawler_archive_decision(CrawlerStatus::Social)
                .unwrap()
                .action,
            Action::Deny
        );
        for status in [CrawlerStatus::Verified, CrawlerStatus::Pending] {
            let blocked = crawler_archive_decision(status).unwrap();
            assert_eq!(blocked.action, Action::Deny);
            assert!(!blocked.policy_evaluated);
            assert_eq!(crawler_decision(status).unwrap().action, Action::Allow);
        }
        for status in [CrawlerStatus::Impersonated, CrawlerStatus::NotClaimed] {
            assert!(crawler_archive_decision(status).is_none());
        }
    }

    #[test]
    fn crawler_and_api_exemptions_are_scoped() {
        let policy = Policy::new(
            "return function(r) return {action='challenge', reason='test'} end",
            2_000_000,
            50_000,
            vec!["/api".into()],
        )
        .unwrap();
        assert_eq!(
            policy
                .decide(&request("Googlebot", "/", CrawlerStatus::Pending))
                .unwrap()
                .reason,
            "crawler_pending"
        );
        assert_eq!(
            policy
                .decide(&request("Googlebot", "/", CrawlerStatus::Verified))
                .unwrap()
                .reason,
            "crawler_verified"
        );
        assert_eq!(
            policy
                .decide(&request("Googlebot", "/", CrawlerStatus::Impersonated))
                .unwrap()
                .action,
            Action::Challenge
        );
        let mut impersonator_with_session = request("Googlebot", "/", CrawlerStatus::Impersonated);
        impersonator_with_session.has_valid_session = true;
        assert_eq!(
            policy.decide(&impersonator_with_session).unwrap().reason,
            "valid_session"
        );
        assert_eq!(
            policy
                .decide(&request(
                    "ScrapingOWDB/foo/123 details",
                    "/api/mods",
                    CrawlerStatus::NotClaimed
                ))
                .unwrap()
                .action,
            Action::Allow
        );
        assert_eq!(
            policy
                .decide(&request(
                    "ScrapingOWDB/foo/123",
                    "/apix",
                    CrawlerStatus::NotClaimed
                ))
                .unwrap()
                .action,
            Action::Challenge
        );
        assert_eq!(
            policy
                .decide(&request(
                    "ScrapingOWDB/foo/nope",
                    "/api/mods",
                    CrawlerStatus::NotClaimed
                ))
                .unwrap()
                .action,
            Action::Challenge
        );
    }

    #[test]
    fn lua_policy_can_use_country_and_fingerprint() {
        let script = "return function(r) if r.asn == 64500 and r.country == 'RU' then return {action='challenge', reason='network'} end return {action='allow', reason='ok'} end";
        let policy = Policy::new(script, 2_000_000, 50_000, vec!["/api".into()]).unwrap();
        assert_eq!(
            policy
                .decide(&request("browser", "/", CrawlerStatus::NotClaimed))
                .unwrap(),
            Decision {
                action: Action::Challenge,
                reason: "network".into(),
                policy_evaluated: true
            }
        );
    }

    #[test]
    fn example_uses_normal_scoring_on_mod_pages() {
        let script = std::fs::read_to_string(
            std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("examples/policy.lua"),
        )
        .unwrap();
        let policy = Policy::new(&script, 2_000_000, 50_000, vec!["/api".into()]).unwrap();
        let mut req = request(
            "Mozilla/5.0 Chrome/140.0 Safari/537.36",
            "/mod/1",
            CrawlerStatus::NotClaimed,
        );
        req.country = Some("CN");
        req.asn = None;
        req.header_names = &["accept-language", "sec-fetch-mode"];
        assert_eq!(policy.decide(&req).unwrap().action, Action::Allow);
        req.fingerprint = crate::fingerprint::assess("unrecognized-bot", None);
        assert_eq!(policy.decide(&req).unwrap().action, Action::Challenge);
        req.fingerprint = crate::fingerprint::assess(req.user_agent, None);
        req.crawler = CrawlerStatus::Verified;
        assert_eq!(policy.decide(&req).unwrap().reason, "crawler_verified");
        req.crawler = CrawlerStatus::Pending;
        assert_eq!(policy.decide(&req).unwrap().reason, "crawler_pending");
        req.crawler = CrawlerStatus::NotClaimed;
        req.has_valid_session = true;
        assert_eq!(policy.decide(&req).unwrap().reason, "valid_session");
        req.has_valid_session = false;
        req.country = Some("RU");
        assert_ne!(policy.decide(&req).unwrap().reason, "country_cn");
        req.country = None;
        assert_ne!(policy.decide(&req).unwrap().reason, "country_cn");
    }

    #[test]
    fn regional_check_leaves_non_page_routes_to_regular_policy() {
        let policy = Policy::new(
            include_str!("../examples/policy.lua"),
            2_000_000,
            50_000,
            vec!["/api".into(), "/v2".into()],
        )
        .unwrap();
        let mut req = request("Firefox/140.0", "/", CrawlerStatus::NotClaimed);
        req.asn = None;
        req.country = Some("SG");
        req.direct = true;
        req.header_names = &["accept-language", "sec-fetch-mode"];
        for path in [
            "/api",
            "/api/catalog",
            "/v2/mods",
            "/healthz",
            "/mod/42/download",
            "/robots.txt",
            "/sitemaps/mods-1.xml",
            "/favicon.ico",
            "/_app/immutable",
            "/static/font.woff2",
            "/assets/image",
            "/mod/42/__data.json",
        ] {
            req.path = path;
            assert_eq!(policy.decide(&req).unwrap().action, Action::Allow, "{path}");
        }
        req.path = "/apiary";
        assert_eq!(policy.decide(&req).unwrap().action, Action::Check);
        req.path = "/api/catalog";
        req.header_names = &[];
        assert_eq!(policy.decide(&req).unwrap().action, Action::Challenge);
    }

    #[test]
    fn browser_decisions_cannot_restart_a_check() {
        assert!(decision(Action::Allow, "ok").accepts_browser_check());
        assert!(decision(Action::Challenge, "risk").accepts_browser_check());
        assert!(!decision(Action::Check, "repeat").accepts_browser_check());
        assert!(!decision(Action::Deny, "automation").accepts_browser_check());
    }

    #[test]
    fn example_uses_browser_check_before_captcha() {
        let script = std::fs::read_to_string(
            std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("examples/policy.lua"),
        )
        .unwrap();
        let policy = Policy::new(&script, 2_000_000, 50_000, vec!["/api".into()]).unwrap();
        let mut req = request(
            "Mozilla/5.0 Chrome/140.0 Safari/537.36",
            "/mod/1",
            CrawlerStatus::NotClaimed,
        );
        req.asn = None;
        req.header_names = &["accept-language", "sec-fetch-mode"];
        for country in ["CN", "SG", "US"] {
            req.country = Some(country);
            req.direct = true;
            for path in ["/", "/mod/1.html", "/modpack/2/", "/user/1/mods", "/mod/1"] {
                req.path = path;
                let result = policy.decide(&req).unwrap();
                assert_eq!(result.action, Action::Check, "{country} {path}");
                assert_eq!(result.reason, "direct_network_profile");
            }
            req.has_valid_session = true;
            assert_eq!(policy.decide(&req).unwrap().reason, "valid_session");
            req.has_valid_session = false;
            req.method = "POST";
            assert_eq!(policy.decide(&req).unwrap().action, Action::Allow);
            req.method = "GET";
            req.website = false;
            assert_eq!(policy.decide(&req).unwrap().action, Action::Allow);
            req.website = true;
            req.direct = false;
            assert_eq!(policy.decide(&req).unwrap().action, Action::Allow);
        }
        req.direct = true;
        req.country = None;
        assert_eq!(policy.decide(&req).unwrap().action, Action::Allow);
        req.country = Some("RU");
        assert_eq!(policy.decide(&req).unwrap().action, Action::Allow);
        req.fingerprint = crate::fingerprint::assess("unrecognized-bot", None);
        assert_eq!(policy.decide(&req).unwrap().action, Action::Challenge);
        let context = BrowserCheckContext {
            gate: crate::token::BrowserGate::Automatic,
            country: Some("CN".into()),
            asn: None,
            direct: true,
        };
        let mut signals = BrowserCheckSignals {
            webdriver: false,
            languages: 2,
            screen_width: 1600,
            screen_height: 1600,
        };
        assert_eq!(
            policy
                .decide_browser_check(req.user_agent, &context, &signals)
                .unwrap()
                .action,
            Action::Challenge
        );
        signals.screen_width = 1920;
        signals.screen_height = 1080;
        assert_eq!(
            policy
                .decide_browser_check(req.user_agent, &context, &signals)
                .unwrap()
                .action,
            Action::Allow
        );
        signals.webdriver = true;
        assert_eq!(
            policy
                .decide_browser_check(req.user_agent, &context, &signals)
                .unwrap()
                .action,
            Action::Deny
        );
    }

    #[test]
    fn screen_check_uses_complete_pairs_in_either_orientation() {
        let policy = Policy::new(
            include_str!("../examples/policy.lua"),
            2_097_152,
            50_000,
            vec![],
        )
        .unwrap();
        let context = BrowserCheckContext {
            gate: crate::token::BrowserGate::Automatic,
            country: Some("SG".into()),
            asn: None,
            direct: true,
        };
        let check = |screen_width, screen_height, webdriver| {
            let signals = BrowserCheckSignals {
                webdriver,
                languages: 2,
                screen_width,
                screen_height,
            };
            policy
                .decide_browser_check("browser", &context, &signals)
                .unwrap()
        };
        for (w, h) in [
            (800, 600),
            (1280, 1024),
            (1366, 768),
            (1680, 1050),
            (1920, 1080),
            (1536, 864),
            (1707, 960),
            (1707, 1067),
            (1097, 617),
            (2195, 1235),
            (2560, 1600),
            (3440, 1440),
            (3840, 1600),
            (5120, 2160),
            (7680, 2160),
            (6016, 3384),
            (6144, 3456),
            (7680, 4320),
            (3024, 1964),
            (1512, 982),
            (280, 653),
            (320, 568),
            (360, 800),
            (375, 812),
            (393, 895),
            (412, 915),
            (440, 956),
            (673, 841),
            (744, 1133),
            (834, 1194),
            (1024, 1366),
        ] {
            assert_eq!(check(w, h, false).action, Action::Allow, "{w}x{h}");
            assert_eq!(check(h, w, false).action, Action::Allow, "{h}x{w}");
        }
        for (w, h) in [
            (1366, 1366),
            (1600, 1600),
            (1280, 1280),
            (1024, 1024),
            (0, 0),
            (1920, 0),
            (0, 1080),
            (u32::MAX, 1),
            (1920, 768),
            (1234, 567),
            (1366, 1080),
            (1280, 1200),
        ] {
            let decision = check(w, h, false);
            assert_eq!(decision.action, Action::Challenge, "{w}x{h}");
            assert_eq!(decision.reason, "unrecognized_screen_size");
            assert_eq!(check(h, w, false).action, Action::Challenge, "{h}x{w}");
            assert_eq!(check(w, h, true).action, Action::Deny);
        }
    }

    #[test]
    fn lua_receives_observed_header_names_and_truncation() {
        let script = "return function(r) if r.header_names[1] == 'accept' and not r.header_names_truncated then return {action='challenge', reason='order'} end return {action='allow', reason='unknown'} end";
        let policy = Policy::new(script, 2_000_000, 50_000, vec!["/api".into()]).unwrap();
        let mut req = request("browser", "/", CrawlerStatus::NotClaimed);
        req.header_names = &["accept", "user-agent"];
        assert_eq!(policy.decide(&req).unwrap().reason, "order");
        req.header_names_truncated = true;
        assert_eq!(policy.decide(&req).unwrap().reason, "unknown");
    }

    #[test]
    fn lua_scenarios_cannot_observe_a_later_request_through_an_old_table() {
        let script = "local previous; return function(r) local answer='first'; if previous then answer=previous.path end; previous=r; return {action='allow', reason=answer} end";
        let policy = Policy::new(script, 2_000_000, 50_000, vec!["/api".into()]).unwrap();
        assert_eq!(
            policy
                .decide(&request("browser", "/first", CrawlerStatus::NotClaimed))
                .unwrap()
                .reason,
            "first"
        );
        assert_eq!(
            policy
                .decide(&request("browser", "/second", CrawlerStatus::NotClaimed))
                .unwrap()
                .reason,
            "/first"
        );
    }

    #[test]
    fn runaway_policy_is_bounded() {
        let policy = Policy::new(
            "return function(r) while true do end end",
            2_000_000,
            10_000,
            vec!["/api".into()],
        )
        .unwrap();
        assert!(
            policy
                .decide(&request("browser", "/", CrawlerStatus::NotClaimed))
                .is_err()
        );
    }
}
