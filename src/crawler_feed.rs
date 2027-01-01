//! Background refresh of provider-published crawler IP ranges.

use std::{
    collections::{HashMap, HashSet},
    net::IpAddr,
    sync::Arc,
    thread,
    time::{Duration, Instant},
};

use crate::telemetry::diagnostic;
use anyhow::{Context, ensure};
use arc_swap::ArcSwapOption;
use crossbeam_channel::{RecvTimeoutError, Sender, bounded};
use ipnet::IpNet;
use serde::Deserialize;

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FeedConfig {
    pub url: String,
    pub refresh_seconds: u64,
    pub max_age_seconds: u64,
    pub timeout_ms: u64,
    pub max_bytes: u64,
    pub max_entries: usize,
}

impl FeedConfig {
    pub fn validate(&self) -> anyhow::Result<()> {
        ensure!(
            self.url.starts_with("https://") && !self.url.contains('@') && !self.url.contains('#'),
            "crawler feed must use HTTPS"
        );
        ensure!(
            (10..=86_400).contains(&self.refresh_seconds),
            "invalid crawler feed refresh interval"
        );
        ensure!(
            self.max_age_seconds >= self.refresh_seconds && self.max_age_seconds <= 604_800,
            "invalid crawler feed maximum age"
        );
        ensure!(
            (100..=60_000).contains(&self.timeout_ms),
            "invalid crawler feed timeout"
        );
        ensure!(
            (1024..=4_194_304).contains(&self.max_bytes),
            "invalid crawler feed size limit"
        );
        ensure!(
            (1..=100_000).contains(&self.max_entries),
            "invalid crawler feed entry limit"
        );
        Ok(())
    }
}

#[derive(Default)]
struct PrefixSet {
    v4: HashMap<u8, HashSet<u32>>,
    v6: HashMap<u8, HashSet<u128>>,
}

impl PrefixSet {
    fn contains(&self, ip: IpAddr) -> bool {
        match ip {
            IpAddr::V4(ip) => {
                let value = u32::from(ip);
                self.v4
                    .iter()
                    .any(|(&prefix, values)| values.contains(&(value & mask32(prefix))))
            }
            IpAddr::V6(ip) => {
                let value = u128::from(ip);
                self.v6
                    .iter()
                    .any(|(&prefix, values)| values.contains(&(value & mask128(prefix))))
            }
        }
    }
    fn insert(&mut self, network: IpNet) {
        match network {
            IpNet::V4(net) => {
                self.v4
                    .entry(net.prefix_len())
                    .or_default()
                    .insert(u32::from(net.network()));
            }
            IpNet::V6(net) => {
                self.v6
                    .entry(net.prefix_len())
                    .or_default()
                    .insert(u128::from(net.network()));
            }
        }
    }
}
fn mask32(prefix: u8) -> u32 {
    if prefix == 0 {
        0
    } else {
        u32::MAX << (32 - prefix)
    }
}
fn mask128(prefix: u8) -> u128 {
    if prefix == 0 {
        0
    } else {
        u128::MAX << (128 - prefix)
    }
}

#[derive(Deserialize)]
struct Published {
    prefixes: Vec<PublishedPrefix>,
}
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct PublishedPrefix {
    ipv4_prefix: Option<String>,
    ipv6_prefix: Option<String>,
}

fn parse_feed(json: &str, max_entries: usize) -> anyhow::Result<PrefixSet> {
    let data: Published = serde_json::from_str(json).context("parse crawler IP list")?;
    ensure!(
        !data.prefixes.is_empty() && data.prefixes.len() <= max_entries,
        "invalid crawler IP list size"
    );
    let mut set = PrefixSet::default();
    for prefix in data.prefixes {
        let network: IpNet = match (prefix.ipv4_prefix, prefix.ipv6_prefix) {
            (Some(value), None) => match value.parse().context("invalid crawler IPv4 network")? {
                IpNet::V4(net) => IpNet::V4(net),
                _ => anyhow::bail!("expected IPv4 network"),
            },
            (None, Some(value)) => match value.parse().context("invalid crawler IPv6 network")? {
                IpNet::V6(net) => IpNet::V6(net),
                _ => anyhow::bail!("expected IPv6 network"),
            },
            _ => anyhow::bail!("invalid crawler IP list entry"),
        };
        set.insert(network);
    }
    Ok(set)
}

pub struct Snapshot {
    networks: PrefixSet,
    updated: Instant,
    max_age: Duration,
}
impl Snapshot {
    pub fn contains_if_fresh(&self, ip: IpAddr) -> Option<bool> {
        (self.updated.elapsed() <= self.max_age).then(|| self.networks.contains(ip))
    }

    pub fn revision_if_fresh(&self) -> Option<Instant> {
        (self.updated.elapsed() <= self.max_age).then_some(self.updated)
    }
}

#[cfg(test)]
pub(crate) fn fixture(json: &str, age: Duration, max_age: Duration) -> Arc<Snapshot> {
    Arc::new(Snapshot {
        networks: parse_feed(json, 10).unwrap(),
        updated: Instant::now() - age,
        max_age,
    })
}

pub struct FeedHandle {
    pub snapshot: Arc<ArcSwapOption<Snapshot>>,
    _stop: Sender<()>,
}

impl FeedHandle {
    pub fn start(name: String, config: FeedConfig) -> anyhow::Result<Self> {
        config.validate()?;
        let snapshot = Arc::new(ArcSwapOption::empty());
        let shared = snapshot.clone();
        let (stop, receiver) = bounded::<()>(1);
        thread::Builder::new()
            .name("botfilter-crawler-feed".into())
            .spawn(move || {
                let agent: ureq::Agent = ureq::Agent::config_builder()
                    .https_only(true)
                    .max_redirects(0)
                    .timeout_global(Some(Duration::from_millis(config.timeout_ms)))
                    .build()
                    .into();
                let mut last_fetch_ok = false;
                loop {
                    let result = agent
                        .get(&config.url)
                        .call()
                        .map_err(anyhow::Error::from)
                        .and_then(|mut response| {
                            let body = response
                                .body_mut()
                                .with_config()
                                .limit(config.max_bytes)
                                .read_to_string()?;
                            parse_feed(&body, config.max_entries)
                        });
                    match result {
                        Ok(networks) => {
                            shared.store(Some(Arc::new(Snapshot {
                                networks,
                                updated: Instant::now(),
                                max_age: Duration::from_secs(config.max_age_seconds),
                            })));
                            if !last_fetch_ok {
                                diagnostic(format_args!(
                                    "botfilter crawler list loaded for {name}"
                                ));
                            }
                            last_fetch_ok = true;
                        }
                        Err(error) => {
                            last_fetch_ok = false;
                            diagnostic(format_args!(
                                "botfilter crawler list refresh failed for {name}: {error:#}"
                            ));
                        }
                    }
                    match receiver.recv_timeout(Duration::from_secs(config.refresh_seconds)) {
                        Err(RecvTimeoutError::Timeout) => {}
                        _ => break,
                    }
                }
            })
            .context("start crawler list worker")?;
        Ok(Self {
            snapshot,
            _stop: stop,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn provider_prefixes_support_ipv4_ipv6_and_reject_bad_lists() {
        let set = parse_feed(
            r#"{"prefixes":[{"ipv4Prefix":"192.0.2.0/24"},{"ipv6Prefix":"2001:db8::/32"}]}"#,
            10,
        )
        .unwrap();
        assert!(set.contains("192.0.2.5".parse().unwrap()));
        assert!(!set.contains("192.0.3.5".parse().unwrap()));
        assert!(set.contains("2001:db8::9".parse().unwrap()));
        assert!(!set.contains("2001:db9::9".parse().unwrap()));
        assert!(parse_feed(r#"{"prefixes":[]}"#, 10).is_err());
        assert!(parse_feed(r#"{"prefixes":[{"ipv4Prefix":"bad"}]}"#, 10).is_err());
        assert!(parse_feed(r#"{"prefixes":[{"ipv4Prefix":"2001:db8::/32"}]}"#, 10).is_err());
        let expired = fixture(
            r#"{"prefixes":[{"ipv4Prefix":"192.0.2.0/24"}]}"#,
            Duration::from_secs(2),
            Duration::from_secs(1),
        );
        assert_eq!(
            expired.contains_if_fresh("192.0.2.1".parse().unwrap()),
            None
        );
    }

    #[test]
    #[ignore = "requires network access to the official DuckDuckGo list"]
    fn official_duckduckgo_feed_is_refreshed_in_the_background() {
        let feed = FeedHandle::start(
            "duckduckgo".into(),
            FeedConfig {
                url: "https://duckduckgo.com/duckduckbot.json".into(),
                refresh_seconds: 3600,
                max_age_seconds: 7200,
                timeout_ms: 5000,
                max_bytes: 1048576,
                max_entries: 10000,
            },
        )
        .unwrap();
        let deadline = Instant::now() + Duration::from_secs(8);
        loop {
            if let Some(snapshot) = feed.snapshot.load_full() {
                assert!(!snapshot.networks.v4.is_empty() || !snapshot.networks.v6.is_empty());
                break;
            }
            assert!(Instant::now() < deadline, "official list did not load");
            thread::sleep(Duration::from_millis(25));
        }
    }
}
