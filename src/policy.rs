//! A precompiled LuaJIT decision function, instantiated once per NGINX worker.

use std::{cell::Cell, net::IpAddr, rc::Rc};

use mlua::{Function, HookTriggers, Lua, LuaOptions, RegistryKey, StdLib, Table, VmState};

use crate::fingerprint::{Browser, Fingerprint, HintMatch};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CrawlerStatus {
    NotClaimed,
    /// A crawler identity was claimed; verification is running or DNS failed.
    Pending,
    Verified,
    /// A completed verification proved that the claimed identity did not match.
    Impersonated,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Action {
    Allow,
    Challenge,
    Deny,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Decision {
    pub action: Action,
    pub reason: String,
}

pub struct Request<'a> {
    pub ip: IpAddr,
    pub path: &'a str,
    pub method: &'a str,
    pub user_agent: &'a str,
    pub http_version: &'a str,
    pub fingerprint: Fingerprint,
    pub http_headers: HintMatch,
    pub country: Option<&'a str>,
    pub asn: Option<u32>,
    pub crawler: CrawlerStatus,
    pub has_valid_session: bool,
}

/// A policy VM belongs to one worker thread; it is not shared with background
/// threads. No DNS, network or filesystem operations are exposed to the policy.
pub struct Policy {
    lua: Lua,
    function: RegistryKey,
    ticks: Rc<Cell<u32>>,
    api_prefixes: Vec<String>,
}

impl Policy {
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
        let function = lua.create_registry_value(function)?;
        Ok(Self {
            lua,
            function,
            ticks,
            api_prefixes,
        })
    }

    pub fn decide(&self, request: &Request<'_>) -> mlua::Result<Decision> {
        match request.crawler {
            CrawlerStatus::Verified | CrawlerStatus::Pending => {
                return Ok(decision(Action::Allow, "crawler_verified_or_pending"));
            }
            CrawlerStatus::Impersonated => {
                return Ok(decision(Action::Deny, "crawler_identity_mismatch"));
            }
            CrawlerStatus::NotClaimed => {}
        }
        if self
            .api_prefixes
            .iter()
            .any(|prefix| path_matches(request.path, prefix))
            && is_declared_api_bot(request.user_agent)
        {
            return Ok(decision(Action::Allow, "declared_api_bot"));
        }
        if request.has_valid_session {
            return Ok(decision(Action::Allow, "valid_session"));
        }
        self.ticks.set(0);
        let input = self.lua.create_table()?;
        input.set("stage", "request")?;
        input.set("ip", request.ip.to_string())?;
        input.set("path", request.path)?;
        input.set("method", request.method)?;
        input.set("user_agent", request.user_agent)?;
        input.set("http_version", request.http_version)?;
        input.set(
            "http_headers",
            match request.http_headers {
                HintMatch::Match => "match",
                HintMatch::Mismatch => "mismatch",
                HintMatch::Unknown => "unknown",
            },
        )?;
        input.set("country", request.country)?;
        input.set("asn", request.asn)?;
        input.set(
            "browser",
            match request.fingerprint.browser {
                Browser::Firefox => "firefox",
                Browser::Chromium => "chromium",
                Browser::Safari => "safari",
                Browser::Other => "other",
            },
        )?;
        input.set(
            "client_hint",
            match request.fingerprint.client_hint {
                HintMatch::Match => "match",
                HintMatch::Mismatch => "mismatch",
                HintMatch::Unknown => "unknown",
            },
        )?;
        self.call(input)
    }

    pub fn decide_browser(
        &self,
        user_agent: &str,
        webdriver: bool,
        languages: u32,
    ) -> mlua::Result<Decision> {
        self.ticks.set(0);
        let input = self.lua.create_table()?;
        input.set("stage", "verification")?;
        input.set("user_agent", user_agent)?;
        input.set("webdriver", webdriver)?;
        input.set("languages", languages)?;
        self.call(input)
    }

    fn call(&self, input: Table) -> mlua::Result<Decision> {
        let function: Function = self.lua.registry_value(&self.function)?;
        let result: Table = function.call(input)?;
        let action: String = result.get("action")?;
        let reason: String = result.get("reason")?;
        if reason.is_empty() || reason.len() > 128 || !reason.is_ascii() {
            return Err(mlua::Error::RuntimeError(
                "policy reason must be 1..=128 ASCII bytes".into(),
            ));
        }
        let action = match action.as_str() {
            "allow" => Action::Allow,
            "challenge" => Action::Challenge,
            "deny" => Action::Deny,
            _ => {
                return Err(mlua::Error::RuntimeError(
                    "policy returned an invalid action".into(),
                ));
            }
        };
        Ok(Decision { action, reason })
    }
}

fn decision(action: Action, reason: &str) -> Decision {
    Decision {
        action,
        reason: reason.into(),
    }
}

fn path_matches(path: &str, prefix: &str) -> bool {
    path == prefix
        || path
            .strip_prefix(prefix)
            .is_some_and(|tail| prefix.ends_with('/') || tail.starts_with('/'))
}

fn is_declared_api_bot(ua: &str) -> bool {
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
            country: Some("RU"),
            asn: Some(64500),
            crawler,
            has_valid_session: false,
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
                .action,
            Action::Allow
        );
        assert_eq!(
            policy
                .decide(&request("Googlebot", "/", CrawlerStatus::Verified))
                .unwrap()
                .action,
            Action::Allow
        );
        assert_eq!(
            policy
                .decide(&request("Googlebot", "/", CrawlerStatus::Impersonated))
                .unwrap()
                .action,
            Action::Deny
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
            decision(Action::Challenge, "network")
        );
    }

    #[test]
    fn lua_can_evaluate_browser_signals_after_challenge() {
        let script = "return function(r) if r.stage == 'verification' and r.webdriver then return {action='deny', reason='automation'} end return {action='allow', reason='ok'} end";
        let policy = Policy::new(script, 2_000_000, 50_000, vec!["/api".into()]).unwrap();
        assert_eq!(
            policy.decide_browser("browser", true, 2).unwrap().action,
            Action::Deny
        );
        assert_eq!(
            policy.decide_browser("browser", false, 2).unwrap().action,
            Action::Allow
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
