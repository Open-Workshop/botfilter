use std::{
    fs,
    net::IpAddr,
    path::{Path, PathBuf},
};

use crate::{captcha::CaptchaLayout, crawler::CrawlerConfig};
use anyhow::{Context, ensure};
use ipnet::IpNet;
use serde::Deserialize;

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, serde::Serialize)]
#[serde(rename_all = "snake_case")]
pub enum NodeMode {
    Standalone,
    Issuer,
    Validator,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq)]
#[serde(rename_all = "snake_case")]
pub enum EnforcementMode {
    Enforce,
    Observe,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ServiceException {
    pub name: String,
    pub sources: Vec<IpNet>,
    pub hosts: Vec<String>,
    pub methods: Vec<String>,
    pub paths: Vec<String>,
    pub path_prefixes: Vec<String>,
}

/// The service cannot start with a partial configuration.
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    pub policy_file: PathBuf,
    pub challenge_template: PathBuf,
    pub browser_check_template: PathBuf,
    pub browser_check_script: PathBuf,
    pub browser_check_obfuscator: PathBuf,
    pub browser_check_node: PathBuf,
    pub denied_template: PathBuf,
    pub browser_script: PathBuf,
    pub route_prefix: String,
    pub cookie_name: String,
    pub verification_thread_pool: String,
    pub max_verify_body_bytes: usize,
    pub max_fingerprint_headers: usize,
    pub session_cache_entries: usize,
    pub replay_zone_name: String,
    pub replay_zone_bytes: usize,
    pub replay_slots: usize,
    pub node_mode: NodeMode,
    pub enforcement_mode: EnforcementMode,
    pub monitored_hosts: Vec<String>,
    pub service_exceptions: Vec<ServiceException>,
    pub telemetry_queue_capacity: usize,
    pub telemetry_flush_interval_ms: u64,
    pub telemetry_max_field_bytes: usize,
    pub public_origin: String,
    pub issuer_origin: String,
    pub issuer_route_prefix: String,
    pub allowed_return_origins: Vec<String>,
    pub cookie_domain: String,
    pub country_database: PathBuf,
    pub asn_database: PathBuf,
    pub secret_file: PathBuf,
    pub captcha_pool_size: usize,
    pub captcha_workers: usize,
    pub captcha_retry_attempts: u8,
    pub captcha_retry_ms: u64,
    pub captcha_layout: CaptchaLayout,
    pub altcha_cost: u32,
    pub altcha_key_prefix: String,
    pub challenge_ttl_seconds: u64,
    pub session_ttl_seconds: u64,
    pub lua_memory_bytes: usize,
    pub lua_instruction_limit: u32,
    pub api_prefixes: Vec<String>,
    pub api_hosts: Vec<String>,
    /// Only hosts with an upstream that implements social preview responses.
    #[serde(default)]
    pub social_preview_hosts: Vec<String>,
    /// Sites that implement public, anonymous HTML for the "ai" status.
    #[serde(default)]
    pub ai_page_hosts: Vec<String>,
    pub cors_preflight_hosts: Vec<String>,
    pub cors_preflight_origins: Vec<String>,
    pub cors_preflight_methods: Vec<String>,
    pub public_paths: Vec<String>,
    pub crawlers: CrawlerConfig,
}

impl Config {
    pub fn load(path: &Path) -> anyhow::Result<Self> {
        let input = fs::read_to_string(path).with_context(|| format!("read {}", path.display()))?;
        let mut config: Self = toml::from_str(&input).context("parse botfilter configuration")?;
        let base = path.parent().unwrap_or_else(|| Path::new("."));
        for value in [
            &mut config.policy_file,
            &mut config.challenge_template,
            &mut config.browser_check_template,
            &mut config.browser_check_script,
            &mut config.browser_check_obfuscator,
            &mut config.denied_template,
            &mut config.browser_script,
            &mut config.country_database,
            &mut config.asn_database,
            &mut config.secret_file,
        ] {
            if value.is_relative() {
                *value = base.join(&*value);
            }
        }
        config.validate()?;
        Ok(config)
    }

    fn validate(&self) -> anyhow::Result<()> {
        ensure!(
            self.browser_check_node.is_absolute(),
            "browser_check_node must be an absolute executable path"
        );
        for rule in &self.service_exceptions {
            ensure!(
                !rule.name.is_empty()
                    && rule.name.len() <= 40
                    && rule
                        .name
                        .bytes()
                        .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'_'),
                "invalid service exception name"
            );
            ensure!(
                !rule.sources.is_empty() && rule.sources.iter().all(|net| net.prefix_len() > 0),
                "invalid service exception sources"
            );
            ensure!(
                !rule.hosts.is_empty()
                    && rule.hosts.iter().all(|host| self
                        .monitored_hosts
                        .iter()
                        .any(|allowed| host.eq_ignore_ascii_case(allowed))),
                "service exception host is not monitored"
            );
            ensure!(
                !rule.methods.is_empty()
                    && rule.methods.iter().all(|method| !method.is_empty()
                        && method.len() <= 16
                        && method.bytes().all(|c| c.is_ascii_uppercase())),
                "invalid service exception methods"
            );
            ensure!(
                !rule.paths.is_empty() || !rule.path_prefixes.is_empty(),
                "service exception needs paths"
            );
            ensure!(
                rule.paths
                    .iter()
                    .chain(&rule.path_prefixes)
                    .all(|path| path.starts_with('/') && !path.contains(['?', '#'])),
                "invalid service exception path"
            );
            ensure!(
                rule.path_prefixes
                    .iter()
                    .all(|path| path != "/" && !path.ends_with('/')),
                "invalid service exception path prefix"
            );
        }
        ensure!(
            !self.monitored_hosts.is_empty()
                && self.monitored_hosts.iter().all(|host| {
                    !host.is_empty()
                        && host.len() <= 253
                        && host
                            .bytes()
                            .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'.' | b'-'))
                }),
            "monitored_hosts must contain explicit DNS names or IPv4 addresses"
        );
        ensure!(
            self.route_prefix.starts_with('/')
                && !self.route_prefix.ends_with('/')
                && self
                    .route_prefix
                    .bytes()
                    .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'/' | b'_' | b'-'))
                && !self.route_prefix.contains("//"),
            "invalid route_prefix"
        );
        ensure!(
            !self.cookie_name.is_empty()
                && self
                    .cookie_name
                    .bytes()
                    .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'_' | b'-')),
            "invalid cookie_name"
        );
        ensure!(
            (self.node_mode == NodeMode::Validator && self.verification_thread_pool.is_empty())
                || (!self.verification_thread_pool.is_empty()
                    && self
                        .verification_thread_pool
                        .bytes()
                        .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'_' | b'-'))),
            "invalid verification_thread_pool"
        );
        ensure!(
            (1024..=1_048_576).contains(&self.max_verify_body_bytes),
            "invalid maximum verification body size"
        );
        ensure!(
            (1..=256).contains(&self.max_fingerprint_headers),
            "invalid fingerprint header limit"
        );
        ensure!(
            (1..=100_000).contains(&self.telemetry_queue_capacity),
            "invalid telemetry queue capacity"
        );
        ensure!(
            (10..=60_000).contains(&self.telemetry_flush_interval_ms),
            "invalid telemetry flush interval"
        );
        ensure!(
            (64..=8192).contains(&self.telemetry_max_field_bytes),
            "invalid telemetry field limit"
        );
        ensure!(
            self.telemetry_queue_capacity.saturating_mul(
                self.telemetry_max_field_bytes
                    .saturating_mul(4)
                    .saturating_add(512)
            ) <= 64 * 1024 * 1024,
            "telemetry queue exceeds the 64 MiB upper bound"
        );
        ensure!(
            (1..=1_000_000).contains(&self.session_cache_entries),
            "invalid session cache capacity"
        );
        ensure!(
            !self.replay_zone_name.is_empty()
                && self
                    .replay_zone_name
                    .bytes()
                    .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'_' | b'-')),
            "invalid replay_zone_name"
        );
        ensure!(
            (256..=1_000_000).contains(&self.replay_slots),
            "invalid replay slot count"
        );
        ensure!(
            self.replay_zone_bytes >= self.replay_slots.saturating_mul(64).saturating_add(65536)
                && self.replay_zone_bytes <= 134_217_728,
            "invalid replay shared-memory size"
        );
        ensure!(
            self.cookie_domain.is_empty()
                || (self.cookie_domain.is_ascii()
                    && !self.cookie_domain.starts_with('.')
                    && !self.cookie_domain.ends_with('.')
                    && self
                        .cookie_domain
                        .bytes()
                        .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'.' | b'-'))),
            "invalid cookie_domain"
        );
        if self.node_mode != NodeMode::Standalone {
            let public = parse_origin(&self.public_origin)?;
            let issuer = parse_origin(&self.issuer_origin)?;
            ensure!(
                !self.cookie_domain.is_empty(),
                "shared cookie_domain is required"
            );
            ensure!(
                domain_covers(public.host_str().unwrap(), &self.cookie_domain),
                "cookie_domain does not cover public_origin"
            );
            ensure!(
                domain_covers(issuer.host_str().unwrap(), &self.cookie_domain),
                "cookie_domain does not cover issuer_origin"
            );
            ensure!(
                valid_route(&self.issuer_route_prefix),
                "invalid issuer_route_prefix"
            );
            if self.node_mode == NodeMode::Issuer {
                ensure!(
                    public.origin() == issuer.origin(),
                    "issuer public_origin must match issuer_origin"
                );
                ensure!(
                    self.route_prefix == self.issuer_route_prefix,
                    "issuer route prefixes must match"
                );
                ensure!(
                    !self.allowed_return_origins.is_empty(),
                    "issuer requires allowed return origins"
                );
            }
        }
        for origin in &self.allowed_return_origins {
            let origin = parse_origin(origin)?;
            if self.node_mode == NodeMode::Issuer {
                ensure!(
                    domain_covers(origin.host_str().unwrap(), &self.cookie_domain),
                    "cookie_domain does not cover return origin"
                );
            }
        }
        ensure!(
            (1..=1024).contains(&self.captcha_pool_size),
            "captcha_pool_size must be 1..=1024"
        );
        ensure!(
            (1..=16).contains(&self.captcha_workers),
            "captcha_workers must be 1..=16"
        );
        ensure!(
            self.captcha_retry_attempts <= 10 && (100..=5000).contains(&self.captcha_retry_ms),
            "invalid CAPTCHA retry policy"
        );
        ensure!(
            (1..=1_000_000).contains(&self.altcha_cost),
            "altcha_cost is out of range"
        );
        ensure!(
            (1..=4).contains(&self.altcha_key_prefix.len())
                && self
                    .altcha_key_prefix
                    .bytes()
                    .all(|c| c.is_ascii_hexdigit()),
            "altcha_key_prefix must contain 1..=4 hex digits"
        );
        ensure!(
            (1..=3600).contains(&self.challenge_ttl_seconds),
            "challenge_ttl_seconds must be 1..=3600"
        );
        ensure!(
            (1..=3600).contains(&self.session_ttl_seconds),
            "session_ttl_seconds must be 1..=3600"
        );
        ensure!(
            (65536..=67108864).contains(&self.lua_memory_bytes),
            "lua_memory_bytes is out of range"
        );
        ensure!(
            (1000..=10_000_000).contains(&self.lua_instruction_limit),
            "lua_instruction_limit is out of range"
        );
        ensure!(
            !self.api_prefixes.is_empty()
                && self
                    .api_prefixes
                    .iter()
                    .all(|p| p.starts_with('/') && !p.contains('?') && !p.contains('#')),
            "api_prefixes must contain absolute URL paths"
        );
        for host in self.social_preview_hosts.iter().chain(&self.ai_page_hosts) {
            ensure!(
                self.node_mode != NodeMode::Validator
                    && self.monitors_host(host)
                    && !self.is_api_host(host)
                    && !host.contains(':'),
                "crawler page host must be a monitored website"
            );
        }
        for host in self.api_hosts.iter().chain(&self.cors_preflight_hosts) {
            ensure!(
                self.monitored_hosts
                    .iter()
                    .any(|allowed| allowed.eq_ignore_ascii_case(host)),
                "API and CORS hosts must be monitored hosts"
            );
        }
        for origin in &self.cors_preflight_origins {
            let parsed = parse_origin(origin)?;
            ensure!(parsed.scheme() == "https", "CORS origins must use HTTPS");
        }
        ensure!(
            self.cors_preflight_methods
                .iter()
                .all(|method| !method.is_empty()
                    && method.len() <= 16
                    && method.bytes().all(|c| c.is_ascii_uppercase())),
            "invalid CORS preflight method"
        );
        ensure!(
            self.public_paths
                .iter()
                .all(|p| p.starts_with('/') && !p.contains('?') && !p.contains('#')),
            "public_paths must contain absolute URL paths"
        );
        self.crawlers.validate()?;
        Ok(())
    }

    pub fn monitors_host(&self, host: &str) -> bool {
        let host = host.split(':').next().unwrap_or("").trim_end_matches('.');
        self.monitored_hosts
            .iter()
            .any(|allowed| allowed.trim_end_matches('.').eq_ignore_ascii_case(host))
    }

    pub fn api_help_url(&self) -> anyhow::Result<Option<String>> {
        if !self.public_paths.iter().any(|path| path == "/apis") {
            return Ok(None);
        }
        if self.node_mode == NodeMode::Standalone {
            return Ok(Some("/apis".into()));
        }
        let issuer = parse_origin(&self.issuer_origin)?;
        Ok(Some(format!(
            "{}/apis",
            issuer.origin().ascii_serialization()
        )))
    }

    /// Other monitored sites on the same issuer have no workshop API.
    pub fn show_api_help(&self, host: &str) -> bool {
        self.cookie_domain.is_empty() || !cookie_domain_for(host, &self.cookie_domain).is_empty()
    }

    pub fn is_ai_page_host(&self, host: &str) -> bool {
        let host = host.split(':').next().unwrap_or("").trim_end_matches('.');
        self.ai_page_hosts
            .iter()
            .any(|allowed| allowed.trim_end_matches('.').eq_ignore_ascii_case(host))
    }

    pub fn is_preview_host(&self, host: &str) -> bool {
        let host = host.split(':').next().unwrap_or("").trim_end_matches('.');
        self.social_preview_hosts
            .iter()
            .any(|allowed| allowed.trim_end_matches('.').eq_ignore_ascii_case(host))
    }

    pub fn is_api_host(&self, host: &str) -> bool {
        let host = host.split(':').next().unwrap_or("").trim_end_matches('.');
        self.api_hosts
            .iter()
            .any(|allowed| allowed.eq_ignore_ascii_case(host))
    }

    pub fn cors_preflight_allowed(
        &self,
        host: &str,
        method: &str,
        origin: Option<&str>,
        requested_method: Option<&str>,
    ) -> bool {
        let host = host.split(':').next().unwrap_or("").trim_end_matches('.');
        method == "OPTIONS"
            && self
                .cors_preflight_hosts
                .iter()
                .any(|allowed| allowed.eq_ignore_ascii_case(host))
            && origin.is_some_and(|origin| {
                self.cors_preflight_origins
                    .iter()
                    .any(|allowed| allowed == origin)
            })
            && requested_method.is_some_and(|method| {
                self.cors_preflight_methods
                    .iter()
                    .any(|allowed| allowed == method)
            })
    }

    pub fn service_exception(
        &self,
        ip: IpAddr,
        host: &str,
        method: &str,
        path: &str,
    ) -> Option<&str> {
        let host = host.split(':').next().unwrap_or("").trim_end_matches('.');
        self.service_exceptions
            .iter()
            .find(|rule| {
                rule.sources.iter().any(|net| net.contains(&ip))
                    && rule
                        .hosts
                        .iter()
                        .any(|allowed| allowed.trim_end_matches('.').eq_ignore_ascii_case(host))
                    && rule.methods.iter().any(|allowed| allowed == method)
                    && (rule.paths.iter().any(|allowed| allowed == path)
                        || rule.path_prefixes.iter().any(|prefix| {
                            path == prefix
                                || path
                                    .strip_prefix(prefix)
                                    .is_some_and(|tail| tail.starts_with('/'))
                        }))
            })
            .map(|rule| rule.name.as_str())
    }
}

fn valid_route(value: &str) -> bool {
    value.starts_with('/')
        && !value.ends_with('/')
        && !value.contains("//")
        && value
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'/' | b'_' | b'-'))
}

pub fn parse_origin(value: &str) -> anyhow::Result<url::Url> {
    let url = url::Url::parse(value)?;
    ensure!(
        url.scheme() == "https"
            && url.host_str().is_some()
            && url.username().is_empty()
            && url.password().is_none()
            && url.path() == "/"
            && url.query().is_none()
            && url.fragment().is_none(),
        "origin must be an HTTPS origin without path, credentials or query"
    );
    Ok(url)
}

/// Issuers may serve unrelated sites as well. Never widen the configured
/// sharing boundary to their common parent or send an invalid Domain.
pub(crate) fn cookie_domain_for<'a>(host: &str, domain: &'a str) -> &'a str {
    let host = host.split(':').next().unwrap_or("").trim_end_matches('.');
    if !domain.is_empty() && domain_covers(host, domain) {
        domain
    } else {
        ""
    }
}

fn domain_covers(host: &str, domain: &str) -> bool {
    host.eq_ignore_ascii_case(domain)
        || host.len() > domain.len()
            && host.as_bytes().get(host.len() - domain.len() - 1) == Some(&b'.')
            && host.as_bytes()[host.len() - domain.len()..].eq_ignore_ascii_case(domain.as_bytes())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cookies_are_host_only_outside_the_shared_domain() {
        let shared = "workshop.example.test";
        for host in [shared, "API.WORKSHOP.example.test.:443"] {
            assert_eq!(cookie_domain_for(host, shared), shared);
        }
        for host in [
            "example.test",
            "status.example.test",
            "notworkshop.example.test",
            "workshop.example.test.invalid",
            "",
        ] {
            assert_eq!(cookie_domain_for(host, shared), "");
        }
        assert_eq!(cookie_domain_for(shared, ""), "");
    }

    #[test]
    fn example_is_complete_and_resolves_relative_paths() {
        let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("examples/botfilter.toml");
        let config = Config::load(&path).unwrap();
        assert_eq!(
            config.policy_file,
            path.parent().unwrap().join("policy.lua")
        );
        assert_eq!(config.session_ttl_seconds, 3600);
        assert_eq!(config.enforcement_mode, EnforcementMode::Enforce);
    }

    #[test]
    fn incomplete_configuration_fails() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("invalid.toml");
        fs::write(&path, "session_ttl_seconds = 3600\n").unwrap();
        assert!(Config::load(&path).is_err());
    }

    #[test]
    fn observation_configuration_is_explicit_and_bounded() {
        let example = fs::read_to_string(
            Path::new(env!("CARGO_MANIFEST_DIR")).join("examples/botfilter.toml"),
        )
        .unwrap();
        for field in [
            "enforcement_mode",
            "monitored_hosts",
            "service_exceptions",
            "api_hosts",
            "cors_preflight_hosts",
            "cors_preflight_origins",
            "cors_preflight_methods",
            "telemetry_queue_capacity",
            "telemetry_flush_interval_ms",
            "telemetry_max_field_bytes",
        ] {
            let incomplete = example
                .lines()
                .filter(|line| !line.starts_with(&format!("{field} =")))
                .collect::<Vec<_>>()
                .join("\n");
            assert!(
                toml::from_str::<Config>(&incomplete).is_err(),
                "{field} was optional"
            );
        }
        let oversized = example.replace(
            "telemetry_queue_capacity = 2048",
            "telemetry_queue_capacity = 100000",
        );
        let config: Config = toml::from_str(&oversized).unwrap();
        assert!(config.validate().is_err());
        let config: Config = toml::from_str(&example).unwrap();
        assert!(config.monitors_host("EXAMPLE.TEST:443"));
        assert!(config.monitors_host("example.test."));
        assert!(!config.monitors_host("other.example.test"));
    }

    #[test]
    fn preflights_are_limited_to_configured_origin_host_and_method() {
        let example = fs::read_to_string(
            Path::new(env!("CARGO_MANIFEST_DIR")).join("examples/botfilter.toml"),
        )
        .unwrap();
        let example = example
            .replace(
                "cors_preflight_hosts = []",
                "cors_preflight_hosts = ['example.test']",
            )
            .replace(
                "cors_preflight_origins = []",
                "cors_preflight_origins = ['https://site.test']",
            )
            .replace(
                "cors_preflight_methods = []",
                "cors_preflight_methods = ['POST']",
            );
        let config: Config = toml::from_str(&example).unwrap();
        config.validate().unwrap();
        assert!(config.cors_preflight_allowed(
            "EXAMPLE.TEST:443",
            "OPTIONS",
            Some("https://site.test"),
            Some("POST")
        ));
        assert!(!config.cors_preflight_allowed(
            "example.test",
            "POST",
            Some("https://site.test"),
            Some("POST")
        ));
        assert!(!config.cors_preflight_allowed(
            "other.test",
            "OPTIONS",
            Some("https://site.test"),
            Some("POST")
        ));
        assert!(!config.cors_preflight_allowed(
            "example.test",
            "OPTIONS",
            Some("https://evil.test"),
            Some("POST")
        ));
        assert!(!config.cors_preflight_allowed(
            "example.test",
            "OPTIONS",
            Some("https://site.test"),
            Some("DELETE")
        ));
        assert!(!config.cors_preflight_allowed(
            "example.test",
            "OPTIONS",
            Some("https://site.test"),
            None
        ));
    }

    #[test]
    fn service_exceptions_require_source_host_method_and_path() {
        let example = fs::read_to_string(
            Path::new(env!("CARGO_MANIFEST_DIR")).join("examples/botfilter.toml"),
        )
        .unwrap();
        let example = example.replace("service_exceptions = []", "service_exceptions = [{ name = 'storage', sources = ['192.0.2.1/32'], hosts = ['example.test'], methods = ['POST'], paths = ['/internal/access/context'], path_prefixes = ['/transfer/ws'] }]");
        let config: Config = toml::from_str(&example).unwrap();
        config.validate().unwrap();
        let ip = "192.0.2.1".parse().unwrap();
        assert_eq!(
            config.service_exception(ip, "EXAMPLE.TEST:443", "POST", "/internal/access/context"),
            Some("storage")
        );
        assert_eq!(
            config.service_exception(ip, "example.test", "POST", "/transfer/ws/1"),
            Some("storage")
        );
        assert_eq!(
            config.service_exception(
                "192.0.2.2".parse().unwrap(),
                "example.test",
                "POST",
                "/internal/access/context"
            ),
            None
        );
        assert_eq!(
            config.service_exception(ip, "other.test", "POST", "/internal/access/context"),
            None
        );
        assert_eq!(
            config.service_exception(ip, "example.test", "GET", "/internal/access/context"),
            None
        );
        assert_eq!(
            config.service_exception(ip, "example.test", "POST", "/transfer/ws-other"),
            None
        );
        assert_eq!(
            config.service_exception(ip, "example.test", "POST", "/internal/access/context/extra"),
            None
        );
    }

    #[test]
    fn origins_and_cookie_domains_are_validated() {
        assert!(parse_origin("https://storage.example.test:8443").is_ok());
        assert!(parse_origin("http://storage.example.test").is_err());
        assert!(parse_origin("https://example.test@evil.test").is_err());
        assert!(parse_origin("https://example.test/path").is_err());
        assert!(domain_covers("storage.example.test", "example.test"));
        assert!(!domain_covers("evil-example.test", "example.test"));
    }
}
