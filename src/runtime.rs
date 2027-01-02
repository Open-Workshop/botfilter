//! Preloaded worker state. Construct after the NGINX worker has forked.

use std::{cell::RefCell, fs, net::IpAddr, num::NonZeroUsize, path::Path, sync::Arc};

use anyhow::{Context, ensure};
use caprs::Point;
use lru::LruCache;
use serde::Serialize;
use sha2::{Digest, Sha256};

use crate::{
    captcha::CaptchaPool,
    challenge_page,
    config::{Config, EnforcementMode, NodeMode, parse_origin},
    crawler::{CrawlerIdentity, CrawlerVerifier},
    fingerprint,
    geo::GeoDb,
    pages::{Page, PageWithApiHelp},
    policy::{
        Action, BrowserCheckSignals, CrawlerStatus, Decision, Policy, Request, crawler_decision,
        is_declared_api_bot,
    },
    telemetry::ObservationSink,
    token::{BrowserCheckContext, BrowserGate, FlowContext, RedirectGrant, Tokens},
};

pub struct Incoming<'a> {
    pub ip: IpAddr,
    pub host: &'a str,
    pub path: &'a str,
    pub method: &'a str,
    pub user_agent: &'a str,
    pub http_version: &'a str,
    pub client_hint: Option<&'a str>,
    pub accept: Option<&'a str>,
    pub fetch_mode: Option<&'a str>,
    pub fetch_site: Option<&'a str>,
    pub direct: bool,
    pub header_names: &'a [&'a str],
    pub header_names_truncated: bool,
    pub session: Option<&'a str>,
    pub now: u64,
}

#[derive(Serialize)]
pub struct ChallengeResponse {
    pub click_count: usize,
    pub ticket: String,
    pub altcha: altcha::Challenge,
    pub image_data_url: String,
    pub prompt_data_url: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub return_to: Option<String>,
}

pub struct Runtime {
    config: Config,
    pub challenge_html: Page,
    pub denied_html: PageWithApiHelp,
    pub browser_check_html: PageWithApiHelp,
    pub browser_check_script: Arc<[u8]>,
    policy: Policy,
    geo: Arc<GeoDb>,
    crawlers: CrawlerVerifier,
    captchas: Option<CaptchaPool>,
    tokens: Arc<Tokens>,
    session_cache: RefCell<LruCache<[u8; 32], (u64, u64)>>,
}

/// Immutable resources prepared once per NGINX configuration cycle, before fork.
pub struct PreparedRuntime {
    config: Config,
    policy_source: String,
    challenge_html: Page,
    denied_html: PageWithApiHelp,
    browser_check_html: PageWithApiHelp,
    browser_check_script: Arc<[u8]>,
    key: [u8; 32],
    geo: Arc<GeoDb>,
}

impl PreparedRuntime {
    pub fn load(path: &Path) -> anyhow::Result<Self> {
        let config = Config::load(path)?;
        let policy_source = fs::read_to_string(&config.policy_file).context("read Lua policy")?;
        let challenge_html =
            fs::read_to_string(&config.challenge_template).context("read challenge template")?;
        challenge_page::validate_template(&challenge_html)?;
        let challenge_html = challenge_html.replace("{{BOTFILTER_PREFIX}}", &config.route_prefix);
        let denied_html =
            fs::read_to_string(&config.denied_template).context("read denial template")?;
        let browser_script = fs::read(&config.browser_script).context("read browser script")?;
        let browser_check_html = fs::read_to_string(&config.browser_check_template)
            .context("read browser check template")?;
        crate::browser_check::validate_template(&browser_check_html)?;
        let browser_check_html =
            browser_check_html.replace("{{BOTFILTER_PREFIX}}", &config.route_prefix);
        let browser_check_source =
            fs::read(&config.browser_check_script).context("read browser check script")?;
        ensure!(
            !challenge_html.is_empty()
                && !denied_html.is_empty()
                && !browser_script.is_empty()
                && !browser_check_source.is_empty(),
            "templates and browser script must not be empty"
        );
        let raw_key = fs::read(&config.secret_file).context("read token secret")?;
        let key: [u8; 32] = raw_key
            .try_into()
            .map_err(|_| anyhow::anyhow!("token secret must contain exactly 32 bytes"))?;
        let geo = Arc::new(GeoDb::open(&config.country_database, &config.asn_database)?);
        Policy::new(
            &policy_source,
            config.lua_memory_bytes,
            config.lua_instruction_limit,
            config.api_prefixes.clone(),
        )
        .map_err(|error| anyhow::anyhow!("Lua policy initialization: {error}"))?;
        CaptchaPool::validate(&config.captcha_layout)?;
        let browser_check_script = if config.node_mode == NodeMode::Validator
            || config.enforcement_mode == EnforcementMode::Observe
        {
            Vec::new()
        } else {
            crate::browser_check::prepare_script(&config, &browser_check_source)?
        };
        let challenge_html = Page::scripted(&challenge_html, &browser_script)?;
        let api_url = config.api_help_url()?;
        let browser_check_html = PageWithApiHelp::new(
            &browser_check_html,
            api_url.as_deref(),
            Some(&browser_check_script),
        )?;
        let denied_html = PageWithApiHelp::new(&denied_html, api_url.as_deref(), None)?;
        for language in ["ru", "en", "zh"] {
            let lang = Some(language);
            // Reserve room for the encrypted per-request context and element names.
            let reserve = "x".repeat(1536);
            ensure!(
                challenge_page::render(challenge_html.select(lang), &reserve)?.len()
                    <= crate::pages::HTML_BUDGET
                    && crate::browser_check::render(
                        browser_check_html.select(lang, true),
                        &reserve
                    )
                    .len()
                        <= crate::pages::HTML_BUDGET,
                "localized page with ticket exceeds single-flight budget"
            );
        }
        Ok(Self {
            config,
            policy_source,
            challenge_html,
            denied_html,
            browser_check_html,
            browser_check_script: browser_check_script.into(),
            key,
            geo,
        })
    }

    pub fn config(&self) -> &Config {
        &self.config
    }
}

impl Runtime {
    pub fn validate(path: &Path) -> anyhow::Result<()> {
        PreparedRuntime::load(path).map(|_| ())
    }

    pub fn load(path: &Path, challenge_instance: [u8; 32]) -> anyhow::Result<Self> {
        Self::from_prepared(&PreparedRuntime::load(path)?, challenge_instance, None)
    }

    pub fn from_prepared(
        prepared: &PreparedRuntime,
        challenge_instance: [u8; 32],
        observation: Option<ObservationSink>,
    ) -> anyhow::Result<Self> {
        let config = prepared.config.clone();
        let tokens = Tokens::new(
            &prepared.key,
            config.challenge_ttl_seconds,
            config.session_ttl_seconds,
            config.altcha_cost,
            config.altcha_key_prefix.clone(),
            challenge_instance,
        )?;
        let policy = Policy::new(
            &prepared.policy_source,
            config.lua_memory_bytes,
            config.lua_instruction_limit,
            config.api_prefixes.clone(),
        )
        .map_err(|error| anyhow::anyhow!("Lua policy initialization: {error}"))?;
        let captchas = if config.node_mode == NodeMode::Validator
            || config.enforcement_mode == EnforcementMode::Observe
        {
            None
        } else {
            Some(CaptchaPool::start(
                config.captcha_pool_size,
                config.captcha_workers,
                &config.captcha_layout,
                observation.clone(),
            )?)
        };
        let crawlers = CrawlerVerifier::start_observed(config.crawlers.clone(), observation)?;
        let session_cache = RefCell::new(LruCache::new(
            NonZeroUsize::new(config.session_cache_entries).unwrap(),
        ));
        Ok(Self {
            config,
            challenge_html: prepared.challenge_html.clone(),
            denied_html: prepared.denied_html.clone(),
            browser_check_html: prepared.browser_check_html.clone(),
            browser_check_script: prepared.browser_check_script.clone(),
            policy,
            geo: prepared.geo.clone(),
            crawlers,
            captchas,
            tokens: Arc::new(tokens),
            session_cache,
        })
    }

    pub fn evaluate(&self, incoming: &Incoming<'_>) -> anyhow::Result<Decision> {
        let crawler = self.identify_crawler(incoming);
        if let Some(decision) = self.precheck(incoming, crawler.status) {
            return Ok(decision);
        }
        self.evaluate_policy(incoming)
    }

    pub(crate) fn social_scope(&self, host: &str) -> bool {
        self.config.is_preview_host(host)
            || self.config.is_api_host(host)
            || self.config.node_mode == NodeMode::Validator
    }

    pub(crate) fn ai_scope(&self, host: &str) -> bool {
        self.config.is_ai_page_host(host)
            || self.config.is_api_host(host)
            || self.config.node_mode == NodeMode::Validator
    }

    pub fn identify_crawler(&self, incoming: &Incoming<'_>) -> CrawlerIdentity<'_> {
        // Restrict mixed claims before any search engine lookup or session exemption.
        if self.social_scope(incoming.host)
            && let Some(engine) = crate::social::engine(incoming.user_agent)
        {
            return CrawlerIdentity {
                status: CrawlerStatus::Social,
                engine: Some(engine),
                generation: None,
            };
        }
        if self.ai_scope(incoming.host)
            && let Some(engine) = crate::ai::engine(incoming.user_agent)
        {
            return CrawlerIdentity {
                status: CrawlerStatus::Ai,
                engine: Some(engine),
                generation: None,
            };
        }
        self.crawlers.identify(incoming.ip, incoming.user_agent)
    }

    // A claim is not a credential. Never pass it through session, trusted-device
    // or API exemptions. The website independently restricts the rendered data.
    pub(crate) fn ai_decision(&self, incoming: &Incoming<'_>) -> Decision {
        let read = matches!(incoming.method, "GET" | "HEAD");
        let path = incoming.path;
        let (action, reason) = if self.config.node_mode == NodeMode::Validator {
            if read
                && (path.starts_with("/download/resource/")
                    || path.starts_with("/download/avatar/"))
            {
                (Action::Allow, "ai_image")
            } else {
                (Action::Deny, "ai_storage_denied")
            }
        } else if self.config.is_api_host(incoming.host) || self.policy.is_api_path(path) {
            (Action::Deny, "ai_api_denied")
        } else if read && self.config.is_ai_page_host(incoming.host) && crate::ai::public_path(path)
        {
            (Action::Allow, "ai_page")
        } else {
            (Action::Deny, "ai_denied")
        };
        Decision {
            action,
            reason: reason.into(),
            policy_evaluated: false,
        }
    }

    pub(crate) fn social_decision(&self, incoming: &Incoming<'_>) -> Decision {
        let (action, reason) = if self.config.node_mode == NodeMode::Validator {
            // JPEGs are served by the site. No direct Storage access is necessary.
            (Action::Deny, "social_storage_denied")
        } else if self.config.is_api_host(incoming.host) || self.policy.is_api_path(incoming.path) {
            (Action::Deny, "social_api_denied")
        } else if self.config.is_preview_host(incoming.host)
            && matches!(incoming.method, "GET" | "HEAD")
            && crate::social::preview_path(incoming.path)
        {
            (
                Action::Allow,
                if incoming.path == "/link-cover.jpg" {
                    "social_cover"
                } else if incoming.path == "/robots.txt" {
                    "social_robots"
                } else {
                    "social_preview"
                },
            )
        } else {
            (Action::Deny, "social_denied")
        };
        Decision {
            action,
            reason: reason.into(),
            policy_evaluated: false,
        }
    }

    /// Fast exemptions that do not need header collection or a GeoIP lookup.
    pub(crate) fn precheck(
        &self,
        incoming: &Incoming<'_>,
        crawler: CrawlerStatus,
    ) -> Option<Decision> {
        if crawler == CrawlerStatus::Ai {
            return Some(self.ai_decision(incoming));
        }
        if crawler == CrawlerStatus::Social {
            return Some(self.social_decision(incoming));
        }
        if matches!(incoming.method, "GET" | "HEAD")
            && self
                .config
                .public_paths
                .iter()
                .any(|path| path == incoming.path)
        {
            return Some(Decision {
                action: Action::Allow,
                reason: "public_path".into(),
                policy_evaluated: false,
            });
        }
        if !matches!(crawler, CrawlerStatus::Verified | CrawlerStatus::Pending)
            && fingerprint::is_headless(incoming.user_agent, incoming.client_hint)
        {
            return Some(Decision {
                action: Action::Deny,
                reason: "headless_browser".into(),
                policy_evaluated: false,
            });
        }
        let has_valid_session = incoming.session.is_some_and(|session| {
            self.session_is_valid(session, incoming.user_agent, incoming.now)
        });
        if has_valid_session {
            return Some(Decision {
                action: Action::Allow,
                reason: "valid_session".into(),
                policy_evaluated: false,
            });
        }
        if let Some(decision) = crawler_decision(crawler) {
            return Some(decision);
        }
        if self.policy.is_api_bot(incoming.path, incoming.user_agent)
            || (self.config.is_api_host(incoming.host) && is_declared_api_bot(incoming.user_agent))
        {
            return Some(Decision {
                action: Action::Allow,
                reason: "declared_api_bot".into(),
                policy_evaluated: false,
            });
        }
        None
    }

    fn session_is_valid(&self, token: &str, user_agent: &str, now: u64) -> bool {
        if token.len() != 107 {
            return false;
        }
        let key: [u8; 32] = Sha256::new()
            .chain_update(token.as_bytes())
            .chain_update([0])
            .chain_update(user_agent.as_bytes())
            .finalize()
            .into();
        {
            let mut cache = self.session_cache.borrow_mut();
            if let Some(&(issued, expires)) = cache.get(&key) {
                if now >= issued && now < expires {
                    return true;
                }
                cache.pop(&key);
            }
        }
        let Some(bounds) = self.tokens.session_bounds(token, user_agent, now) else {
            return false;
        };
        self.session_cache.borrow_mut().put(key, bounds);
        true
    }

    /// Evaluate only after `precheck` returns None.
    pub fn evaluate_policy(&self, incoming: &Incoming<'_>) -> anyhow::Result<Decision> {
        let geo = self
            .geo
            .lookup(incoming.ip)
            .context("lookup client network")?;
        let request = Request {
            ip: incoming.ip,
            path: incoming.path,
            method: incoming.method,
            user_agent: incoming.user_agent,
            http_version: incoming.http_version,
            fingerprint: fingerprint::assess(incoming.user_agent, incoming.client_hint),
            http_headers: fingerprint::assess_http(
                incoming.accept,
                incoming.fetch_mode,
                incoming.fetch_site,
            ),
            header_names: incoming.header_names,
            header_names_truncated: incoming.header_names_truncated,
            country: geo.country,
            asn: geo.asn,
            direct: incoming.direct,
            website: self.config.node_mode != NodeMode::Validator
                && !self.config.is_api_host(incoming.host),
            crawler: CrawlerStatus::NotClaimed,
            has_valid_session: false,
        };
        self.policy
            .decide(&request)
            .map_err(|error| anyhow::anyhow!("Lua policy evaluation: {error}"))
    }

    pub fn config(&self) -> &Config {
        &self.config
    }

    pub fn website_path(&self, host: &str, path: &str) -> bool {
        self.config.node_mode != NodeMode::Validator
            && !self.config.is_api_host(host)
            && !self.policy.is_api_path(path)
    }

    /// The validator may hand an actual navigation to the issuer. Its API
    /// prefixes, downloads and subresources never need a redirect.
    pub fn interactive_path(&self, host: &str, path: &str) -> bool {
        !self.config.is_api_host(host) && self.policy.page_path(path)
    }

    pub fn browser_check_context(
        &self,
        ip: IpAddr,
        direct: bool,
        gate: BrowserGate,
    ) -> anyhow::Result<BrowserCheckContext> {
        let geo = self.geo.lookup(ip)?;
        Ok(BrowserCheckContext {
            gate,
            country: geo.country.map(str::to_owned),
            asn: geo.asn,
            direct,
        })
    }

    pub fn evaluate_browser_check(
        &self,
        user_agent: &str,
        flow: &FlowContext,
        signals: &BrowserCheckSignals,
    ) -> anyhow::Result<Decision> {
        self.policy
            .decide_browser_check(user_agent, &flow.browser_check, signals)
            .map_err(|error| anyhow::anyhow!("Lua browser check policy: {error}"))
    }

    pub fn session_after_browser_check(
        &self,
        user_agent: &str,
        now: u64,
    ) -> anyhow::Result<String> {
        ensure!(
            self.config.node_mode != NodeMode::Validator,
            "automatic sessions are not issued by a validator"
        );
        self.tokens.issue_session(user_agent, now)
    }

    pub fn redirect_location(
        &self,
        original_uri: &str,
        user_agent: &str,
        now: u64,
        flow: Option<FlowContext>,
    ) -> anyhow::Result<String> {
        ensure!(
            self.config.node_mode == NodeMode::Validator,
            "redirect only applies to a validator"
        );
        ensure!(
            original_uri.starts_with('/')
                && !original_uri.starts_with("//")
                && !original_uri.contains(['\r', '\n', '#'])
                && original_uri.len() <= 8192,
            "invalid original request URI"
        );
        let public = parse_origin(&self.config.public_origin)?;
        let destination = format!("{}{}", public.origin().ascii_serialization(), original_uri);
        let parsed = url::Url::parse(&destination)?;
        ensure!(
            parsed.origin() == public.origin(),
            "redirect origin mismatch"
        );
        let ticket = self
            .tokens
            .redirect_ticket(parsed.as_str(), user_agent, now, flow)?;
        let issuer = parse_origin(&self.config.issuer_origin)?;
        Ok(format!(
            "{}{}/page?return_token={}",
            issuer.origin().ascii_serialization(),
            self.config.issuer_route_prefix,
            ticket
        ))
    }

    pub fn resolve_redirect(
        &self,
        ticket: &str,
        user_agent: &str,
        now: u64,
    ) -> anyhow::Result<RedirectGrant> {
        ensure!(
            self.config.node_mode == NodeMode::Issuer,
            "redirect tickets are accepted only by an issuer"
        );
        self.tokens
            .resolve_redirect(ticket, user_agent, now, &self.config.allowed_return_origins)
    }

    pub fn verifier(&self) -> Arc<Tokens> {
        self.tokens.clone()
    }

    pub fn challenge(
        &self,
        user_agent: &str,
        now: u64,
        return_to: Option<String>,
        flow: Option<FlowContext>,
    ) -> anyhow::Result<Option<ChallengeResponse>> {
        let Some(pool) = &self.captchas else {
            anyhow::bail!("validator cannot issue challenges")
        };
        let Some(prepared) = pool.try_take() else {
            return Ok(None);
        };
        let click_count = prepared.answer.targets().len();
        let (ticket, altcha) = self
            .tokens
            .challenge(user_agent, prepared.answer, now, flow)?;
        Ok(Some(ChallengeResponse {
            click_count,
            ticket,
            altcha,
            image_data_url: prepared.image_data_url,
            prompt_data_url: prepared.prompt_data_url,
            return_to,
        }))
    }

    /// Run verification outside the NGINX request event loop.
    pub fn verify(
        &self,
        ticket: &str,
        user_agent: &str,
        points: &[Point],
        solution: &altcha::Solution,
        now: u64,
    ) -> anyhow::Result<String> {
        self.tokens
            .verify(ticket, user_agent, points, solution, now)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        thread,
        time::{Duration, Instant, SystemTime, UNIX_EPOCH},
    };

    #[test]
    fn configured_worker_evaluates_requests_and_issues_a_challenge() {
        let project = Path::new(env!("CARGO_MANIFEST_DIR"));
        let dir = tempfile::tempdir().unwrap();
        let secret = dir.path().join("secret");
        fs::write(&secret, [42u8; 32]).unwrap();
        let mut config: toml::Value =
            toml::from_str(&fs::read_to_string(project.join("examples/botfilter.toml")).unwrap())
                .unwrap();
        // Keep unit tests independent of external network services.
        config["crawlers"]["rules"] = toml::Value::Array(vec![toml::from_str::<toml::Value>(
            "name = 'test'\nuser_agent_tokens = ['TestCrawler']\ndns_suffixes = []\nnetworks = ['192.0.2.0/24']\n",
        ).unwrap()]);
        config["monitored_hosts"] =
            toml::Value::Array(vec!["site.example".into(), "api.example".into()]);
        config["api_hosts"] = toml::Value::Array(vec!["api.example".into()]);
        config["social_preview_hosts"] = toml::Value::Array(vec!["site.example".into()]);
        config["ai_page_hosts"] = toml::Value::Array(vec!["site.example".into()]);
        for (field, path) in [
            ("policy_file", project.join("examples/policy.lua")),
            (
                "challenge_template",
                project.join("templates/challenge.html"),
            ),
            ("denied_template", project.join("templates/denied.html")),
            ("browser_script", project.join("assets/challenge.js")),
            (
                "browser_check_template",
                project.join("templates/browser-check.html"),
            ),
            ("browser_check_script", project.join("web/browser-check.js")),
            (
                "browser_check_obfuscator",
                project.join("web/obfuscate.mjs"),
            ),
            (
                "country_database",
                project.join("tests/fixtures/GeoIP2-City-Test.mmdb"),
            ),
            (
                "asn_database",
                project.join("tests/fixtures/GeoLite2-ASN-Test.mmdb"),
            ),
            ("secret_file", secret),
        ] {
            config[field] = toml::Value::String(path.to_str().unwrap().into());
        }
        let path = dir.path().join("botfilter.toml");
        fs::write(&path, toml::to_string(&config).unwrap()).unwrap();
        let prepared = PreparedRuntime::load(&path).unwrap();
        let source = fs::read(&prepared.config.browser_check_script).unwrap();
        assert_ne!(prepared.browser_check_script.as_ref(), source.as_slice());
        let runtime = Runtime::from_prepared(&prepared, [7; 32], None).unwrap();
        assert!(Arc::ptr_eq(
            &prepared.browser_check_script,
            &runtime.browser_check_script
        ));
        assert!(Arc::ptr_eq(&prepared.geo, &runtime.geo));
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let session = runtime.tokens.issue_session("browser", now).unwrap();
        assert!(runtime.session_is_valid(&session, "browser", now));
        assert!(runtime.session_is_valid(&session, "browser", now + 1));
        assert!(!runtime.session_is_valid(&session, "other", now + 1));
        assert!(!runtime.session_is_valid(&session, "browser", now - 1));
        assert!(!runtime.session_is_valid(&session, "browser", now + 3600));
        let request = Incoming {
            ip: "81.2.69.142".parse().unwrap(),
            host: "site.example",
            path: "/mod/1",
            method: "GET",
            user_agent: "Firefox/140.0",
            http_version: "HTTP/2",
            client_hint: Some("\"Chromium\";v=\"140\""),
            accept: None,
            fetch_mode: None,
            fetch_site: None,
            direct: false,
            header_names: &[],
            header_names_truncated: false,
            session: None,
            now,
        };
        let ua = "TestCrawler/1 GPTBot/1.2";
        let valid = runtime.tokens.issue_session(ua, now).unwrap();
        let ai = Incoming {
            user_agent: ua,
            session: Some(&valid),
            ..request
        };
        assert_eq!(
            runtime.identify_crawler(&ai),
            CrawlerIdentity {
                status: CrawlerStatus::Ai,
                engine: Some("gptbot"),
                generation: None
            }
        );
        assert_eq!(runtime.evaluate(&ai).unwrap().reason, "ai_page");
        for (host, method, path) in [
            ("site.example", "POST", "/"),
            ("api.example", "GET", "/mods"),
            ("site.example", "GET", "/mod/1/edit"),
            ("site.example", "GET", "/mod/1/download"),
            ("site.example", "POST", "/api/catalog/translation"),
            ("site.example", "GET", "/api/catalog"),
        ] {
            assert_eq!(
                runtime
                    .evaluate(&Incoming {
                        host,
                        method,
                        path,
                        ..ai
                    })
                    .unwrap()
                    .action,
                Action::Deny
            );
        }
        let ua = "TestCrawler/1 Discordbot/2.0";
        let valid = runtime.tokens.issue_session(ua, now).unwrap();
        let preview = Incoming {
            user_agent: ua,
            session: Some(&valid),
            ..request
        };
        assert_eq!(
            runtime.identify_crawler(&preview),
            CrawlerIdentity {
                status: CrawlerStatus::Social,
                engine: Some("discord"),
                generation: None
            }
        );
        assert_eq!(runtime.evaluate(&preview).unwrap().reason, "social_preview");
        for (host, method, path) in [
            ("api.example", "GET", "/apis"),
            ("site.example", "POST", "/"),
            ("site.example", "GET", "/api/user"),
            ("site.example", "GET", "/mod/1/edit"),
        ] {
            assert_eq!(
                runtime
                    .evaluate(&Incoming {
                        host,
                        method,
                        path,
                        ..preview
                    })
                    .unwrap()
                    .action,
                Action::Deny
            );
        }
        let crawler_session = runtime.tokens.issue_session("TestCrawler/1", now).unwrap();
        let crawler_request = Incoming {
            ip: "192.0.2.1".parse().unwrap(),
            user_agent: "TestCrawler/1",
            session: Some(&crawler_session),
            ..request
        };
        assert_eq!(
            runtime.evaluate(&crawler_request).unwrap().reason,
            "valid_session"
        );
        let crawler_without_session = Incoming {
            session: None,
            ..crawler_request
        };
        assert_eq!(
            runtime.evaluate(&crawler_without_session).unwrap().reason,
            "crawler_verified"
        );
        assert_eq!(
            runtime.evaluate(&request).unwrap().action,
            Action::Challenge
        );
        let public = Incoming {
            path: "/apis",
            ..request
        };
        assert_eq!(runtime.evaluate(&public).unwrap().action, Action::Allow);
        let public_write = Incoming {
            method: "POST",
            ..public
        };
        assert_eq!(
            runtime.evaluate(&public_write).unwrap().action,
            Action::Challenge
        );
        let api_bot = Incoming {
            path: "/api/mods",
            user_agent: "ScrapingOWDB/test/1",
            ..public
        };
        let decision = runtime.evaluate(&api_bot).unwrap();
        assert_eq!(decision.action, Action::Allow);
        assert!(!decision.policy_evaluated);
        let direct_api = Incoming {
            host: "API.example:443",
            path: "/games",
            ..api_bot
        };
        assert_eq!(
            runtime.evaluate(&direct_api).unwrap().reason,
            "declared_api_bot"
        );
        let website = Incoming {
            host: "site.example",
            ..direct_api
        };
        assert_eq!(
            runtime.evaluate(&website).unwrap().action,
            Action::Challenge
        );
        let deadline = Instant::now() + Duration::from_secs(10);
        let challenge = loop {
            if let Some(challenge) = runtime
                .challenge(public.user_agent, now, None, None)
                .unwrap()
            {
                break challenge;
            }
            assert!(Instant::now() < deadline, "CAPTCHA preparation timed out");
            thread::sleep(Duration::from_millis(10));
        };
        assert!(challenge.image_data_url.starts_with("data:image/"));
        assert!(!challenge.ticket.is_empty());
    }
}
