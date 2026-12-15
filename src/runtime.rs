//! Preloaded worker state. Construct after the NGINX worker has forked.

use std::{fs, net::IpAddr, path::Path, sync::Arc};

use anyhow::{Context, ensure};
use caprs::Point;
use serde::Serialize;

use crate::{
    captcha::CaptchaPool,
    config::Config,
    crawler::CrawlerVerifier,
    fingerprint,
    geo::GeoDb,
    policy::{Action, CrawlerStatus, Decision, Policy, Request},
    token::Tokens,
};

pub struct Incoming<'a> {
    pub ip: IpAddr,
    pub path: &'a str,
    pub method: &'a str,
    pub user_agent: &'a str,
    pub http_version: &'a str,
    pub client_hint: Option<&'a str>,
    pub accept: Option<&'a str>,
    pub fetch_mode: Option<&'a str>,
    pub fetch_site: Option<&'a str>,
    pub session: Option<&'a str>,
    pub now: u64,
}

#[derive(Serialize)]
pub struct ChallengeResponse {
    pub ticket: String,
    pub altcha: altcha::Challenge,
    pub image_data_url: String,
    pub prompt_data_url: String,
}

pub struct Runtime {
    config: Config,
    pub challenge_html: String,
    pub denied_html: String,
    pub browser_script: Vec<u8>,
    policy: Policy,
    geo: GeoDb,
    crawlers: CrawlerVerifier,
    captchas: CaptchaPool,
    tokens: Arc<Tokens>,
}

impl Runtime {
    /// Validate files and policy while checking NGINX configuration, without
    /// starting worker threads in the master process.
    pub fn validate(path: &Path) -> anyhow::Result<()> {
        let config = Config::load(path)?;
        let policy_source = fs::read_to_string(&config.policy_file).context("read Lua policy")?;
        Policy::new(
            &policy_source,
            config.lua_memory_bytes,
            config.lua_instruction_limit,
            config.api_prefixes.clone(),
        )
        .map_err(|error| anyhow::anyhow!("Lua policy initialization: {error}"))?;
        let html =
            fs::read_to_string(&config.challenge_template).context("read challenge template")?;
        ensure!(
            html.contains("{{BOTFILTER_PREFIX}}"),
            "challenge template must contain {{BOTFILTER_PREFIX}}"
        );
        ensure!(
            !fs::read(&config.denied_template)?.is_empty(),
            "denial template is empty"
        );
        ensure!(
            !fs::read(&config.browser_script)?.is_empty(),
            "browser script is empty"
        );
        ensure!(
            fs::read(&config.secret_file)?.len() == 32,
            "token secret must contain exactly 32 bytes"
        );
        GeoDb::open(&config.country_database, &config.asn_database)?;
        CaptchaPool::validate(&config.captcha_labels)?;
        Ok(())
    }

    pub fn load(path: &Path) -> anyhow::Result<Self> {
        let config = Config::load(path)?;
        let policy_source = fs::read_to_string(&config.policy_file).context("read Lua policy")?;
        let challenge_html =
            fs::read_to_string(&config.challenge_template).context("read challenge template")?;
        ensure!(
            challenge_html.contains("{{BOTFILTER_PREFIX}}"),
            "challenge template must contain {{BOTFILTER_PREFIX}}"
        );
        let challenge_html = challenge_html.replace("{{BOTFILTER_PREFIX}}", &config.route_prefix);
        let denied_html =
            fs::read_to_string(&config.denied_template).context("read denial template")?;
        let browser_script = fs::read(&config.browser_script).context("read browser script")?;
        ensure!(
            !challenge_html.is_empty() && !denied_html.is_empty() && !browser_script.is_empty(),
            "templates and browser script must not be empty"
        );
        let raw_key = fs::read(&config.secret_file).context("read token secret")?;
        let key: [u8; 32] = raw_key
            .try_into()
            .map_err(|_| anyhow::anyhow!("token secret must contain exactly 32 bytes"))?;
        let tokens = Tokens::new(
            &key,
            config.challenge_ttl_seconds,
            config.session_ttl_seconds,
            config.altcha_cost,
            config.altcha_key_prefix.clone(),
        )?;
        let geo = GeoDb::open(&config.country_database, &config.asn_database)?;
        let policy = Policy::new(
            &policy_source,
            config.lua_memory_bytes,
            config.lua_instruction_limit,
            config.api_prefixes.clone(),
        )
        .map_err(|error| anyhow::anyhow!("Lua policy initialization: {error}"))?;
        let captchas = CaptchaPool::start(
            config.captcha_pool_size,
            config.captcha_workers,
            config.captcha_labels.clone(),
        )?;
        let crawlers = CrawlerVerifier::start(config.crawlers.clone())?;
        Ok(Self {
            config,
            challenge_html,
            denied_html,
            browser_script,
            policy,
            geo,
            crawlers,
            captchas,
            tokens: Arc::new(tokens),
        })
    }

    pub fn evaluate(&self, incoming: &Incoming<'_>) -> anyhow::Result<Decision> {
        if self
            .config
            .public_paths
            .iter()
            .any(|path| path == incoming.path)
        {
            return Ok(Decision {
                action: Action::Allow,
                reason: "public_path".into(),
            });
        }
        let crawler = self.crawlers.status(incoming.ip, incoming.user_agent);
        match crawler {
            CrawlerStatus::Verified | CrawlerStatus::Pending => {
                return Ok(Decision {
                    action: Action::Allow,
                    reason: "crawler_verified_or_pending".into(),
                });
            }
            CrawlerStatus::Impersonated => {
                return Ok(Decision {
                    action: Action::Deny,
                    reason: "crawler_identity_mismatch".into(),
                });
            }
            CrawlerStatus::NotClaimed => {}
        }
        let has_valid_session = incoming.session.is_some_and(|session| {
            self.tokens
                .valid_session(session, incoming.user_agent, incoming.now)
        });
        if has_valid_session {
            return Ok(Decision {
                action: Action::Allow,
                reason: "valid_session".into(),
            });
        }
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
            country: geo.country,
            asn: geo.asn,
            crawler,
            has_valid_session,
        };
        self.policy
            .decide(&request)
            .map_err(|error| anyhow::anyhow!("Lua policy evaluation: {error}"))
    }

    pub fn config(&self) -> &Config {
        &self.config
    }

    pub fn verifier(&self) -> Arc<Tokens> {
        self.tokens.clone()
    }

    pub fn evaluate_browser_signals(
        &self,
        user_agent: &str,
        webdriver: bool,
        languages: u32,
    ) -> anyhow::Result<Decision> {
        self.policy
            .decide_browser(user_agent, webdriver, languages)
            .map_err(|error| anyhow::anyhow!("Lua browser policy: {error}"))
    }

    pub fn challenge(
        &self,
        user_agent: &str,
        now: u64,
    ) -> anyhow::Result<Option<ChallengeResponse>> {
        let Some(prepared) = self.captchas.try_take() else {
            return Ok(None);
        };
        let (ticket, altcha) = self.tokens.challenge(user_agent, prepared.answer, now)?;
        Ok(Some(ChallengeResponse {
            ticket,
            altcha,
            image_data_url: prepared.image_data_url,
            prompt_data_url: prepared.prompt_data_url,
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
        config["crawlers"]["rules"] = toml::Value::Array(Vec::new());
        for (field, path) in [
            ("policy_file", project.join("examples/policy.lua")),
            (
                "challenge_template",
                project.join("templates/challenge.html"),
            ),
            ("denied_template", project.join("templates/denied.html")),
            ("browser_script", project.join("assets/challenge.js")),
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
        let runtime = Runtime::load(&path).unwrap();
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let request = Incoming {
            ip: "81.2.69.142".parse().unwrap(),
            path: "/mod/1",
            method: "GET",
            user_agent: "Firefox/140.0",
            http_version: "HTTP/2",
            client_hint: Some("\"Chromium\";v=\"140\""),
            accept: None,
            fetch_mode: None,
            fetch_site: None,
            session: None,
            now,
        };
        assert_eq!(
            runtime.evaluate(&request).unwrap().action,
            Action::Challenge
        );
        let public = Incoming {
            path: "/apis",
            ..request
        };
        assert_eq!(runtime.evaluate(&public).unwrap().action, Action::Allow);
        let deadline = Instant::now() + Duration::from_secs(10);
        let challenge = loop {
            if let Some(challenge) = runtime.challenge(public.user_agent, now).unwrap() {
                break challenge;
            }
            assert!(Instant::now() < deadline, "CAPTCHA preparation timed out");
            thread::sleep(Duration::from_millis(10));
        };
        assert!(challenge.image_data_url.starts_with("data:image/"));
        assert!(!challenge.ticket.is_empty());
    }
}
