use std::{
    fs,
    path::{Path, PathBuf},
};

use crate::crawler::CrawlerConfig;
use anyhow::{Context, ensure};
use serde::Deserialize;

/// The service cannot start with a partial configuration.
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    pub policy_file: PathBuf,
    pub challenge_template: PathBuf,
    pub denied_template: PathBuf,
    pub browser_script: PathBuf,
    pub route_prefix: String,
    pub cookie_name: String,
    pub verification_thread_pool: String,
    pub max_verify_body_bytes: usize,
    pub replay_zone_name: String,
    pub replay_zone_bytes: usize,
    pub replay_slots: usize,
    pub country_database: PathBuf,
    pub asn_database: PathBuf,
    pub secret_file: PathBuf,
    pub captcha_pool_size: usize,
    pub captcha_workers: usize,
    pub captcha_labels: Vec<String>,
    pub altcha_cost: u32,
    pub altcha_key_prefix: String,
    pub challenge_ttl_seconds: u64,
    pub session_ttl_seconds: u64,
    pub lua_memory_bytes: usize,
    pub lua_instruction_limit: u32,
    pub api_prefixes: Vec<String>,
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
            !self.verification_thread_pool.is_empty()
                && self
                    .verification_thread_pool
                    .bytes()
                    .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'_' | b'-')),
            "invalid verification_thread_pool"
        );
        ensure!(
            (1024..=1_048_576).contains(&self.max_verify_body_bytes),
            "invalid maximum verification body size"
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
            (1..=1024).contains(&self.captcha_pool_size),
            "captcha_pool_size must be 1..=1024"
        );
        ensure!(
            (1..=16).contains(&self.captcha_workers),
            "captcha_workers must be 1..=16"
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
        ensure!(
            self.public_paths
                .iter()
                .all(|p| p.starts_with('/') && !p.contains('?') && !p.contains('#')),
            "public_paths must contain absolute URL paths"
        );
        self.crawlers.validate()?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn example_is_complete_and_resolves_relative_paths() {
        let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("examples/botfilter.toml");
        let config = Config::load(&path).unwrap();
        assert_eq!(
            config.policy_file,
            path.parent().unwrap().join("policy.lua")
        );
        assert_eq!(config.session_ttl_seconds, 3600);
    }

    #[test]
    fn incomplete_configuration_fails() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("invalid.toml");
        fs::write(&path, "session_ttl_seconds = 3600\n").unwrap();
        assert!(Config::load(&path).is_err());
    }
}
