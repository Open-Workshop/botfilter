//! Non-blocking crawler verification. Create this only after NGINX forks workers.
//!
//! Claims are allowed while verification is pending, as configured by the site
//! owner. A bounded queue and cache prevent DNS from delaying request handling.

use std::{
    net::IpAddr,
    num::NonZeroUsize,
    sync::{
        Arc, Mutex,
        atomic::{AtomicU64, Ordering},
    },
    thread,
    time::{Duration, Instant},
};

use anyhow::{Context, ensure};
use crossbeam_channel::{Receiver, Sender, bounded};
use hickory_resolver::{
    TokioAsyncResolver,
    error::{ResolveError, ResolveErrorKind},
    proto::op::ResponseCode,
};
use ipnet::IpNet;
use lru::LruCache;
use serde::Deserialize;

use crate::policy::CrawlerStatus;

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CrawlerRule {
    pub name: String,
    pub user_agent_token: String,
    /// Full DNS suffixes, without wildcard syntax. Empty means no DNS method.
    pub dns_suffixes: Vec<String>,
    /// Provider-published networks. Refresh and provenance are operator duties.
    pub networks: Vec<IpNet>,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CrawlerConfig {
    pub rules: Vec<CrawlerRule>,
    pub workers: usize,
    pub queue_capacity: usize,
    pub cache_capacity: usize,
    pub result_ttl_seconds: u64,
    pub retry_seconds: u64,
    pub dns_timeout_ms: u64,
}

#[derive(Clone, Copy, Hash, Eq, PartialEq)]
struct Key {
    ip: IpAddr,
    rule: usize,
}

#[derive(Clone, Copy)]
struct Entry {
    status: CrawlerStatus,
    expires: Instant,
    generation: u64,
}

#[derive(Clone, Copy)]
struct Job {
    key: Key,
    generation: u64,
}

type Cache = Arc<Mutex<LruCache<Key, Entry>>>;

pub struct CrawlerVerifier {
    rules: Arc<Vec<CrawlerRule>>,
    cache: Cache,
    queue: Sender<Job>,
    sequence: AtomicU64,
    retry: Duration,
}

impl CrawlerConfig {
    pub fn validate(&self) -> anyhow::Result<()> {
        ensure!(
            (1..=16).contains(&self.workers),
            "crawler workers must be 1..=16"
        );
        ensure!(
            (1..=100_000).contains(&self.queue_capacity),
            "invalid crawler queue capacity"
        );
        ensure!(
            (1..=1_000_000).contains(&self.cache_capacity),
            "invalid crawler cache capacity"
        );
        ensure!(
            (1..=86_400).contains(&self.result_ttl_seconds),
            "invalid crawler result TTL"
        );
        ensure!(
            (1..=3600).contains(&self.retry_seconds),
            "invalid crawler retry interval"
        );
        ensure!(
            (1..=60_000).contains(&self.dns_timeout_ms),
            "invalid crawler DNS timeout"
        );
        for rule in &self.rules {
            ensure!(
                !rule.name.is_empty() && !rule.user_agent_token.is_empty(),
                "crawler name and UA token must not be empty"
            );
            ensure!(
                rule.dns_suffixes.iter().all(|s| !s.is_empty()
                    && !s.starts_with('.')
                    && s.is_ascii()
                    && s.bytes()
                        .all(|c| c.is_ascii_alphanumeric() || c == b'.' || c == b'-')),
                "invalid crawler DNS suffix"
            );
        }
        Ok(())
    }
}

impl CrawlerVerifier {
    /// Starts dedicated background threads. Do not call before an NGINX fork.
    pub fn start(config: CrawlerConfig) -> anyhow::Result<Self> {
        config.validate()?;
        let rules = Arc::new(config.rules);
        let cache = Arc::new(Mutex::new(LruCache::new(
            NonZeroUsize::new(config.cache_capacity).unwrap(),
        )));
        let (sender, receiver) = bounded(config.queue_capacity);
        for index in 0..config.workers {
            let receiver = receiver.clone();
            let cache = cache.clone();
            let rules = rules.clone();
            let timeout = Duration::from_millis(config.dns_timeout_ms);
            let success_ttl = Duration::from_secs(config.result_ttl_seconds);
            let retry = Duration::from_secs(config.retry_seconds);
            thread::Builder::new()
                .name(format!("botfilter-dns-{index}"))
                .spawn(move || {
                    dns_worker(receiver, cache, rules, timeout, success_ttl, retry);
                })
                .context("start crawler DNS worker")?;
        }
        Ok(Self {
            rules,
            cache,
            queue: sender,
            sequence: AtomicU64::new(0),
            retry: Duration::from_secs(config.retry_seconds),
        })
    }

    /// Never waits for a DNS lookup or a busy cache lock.
    pub fn status(&self, ip: IpAddr, user_agent: &str) -> CrawlerStatus {
        let Some((rule_index, rule)) = self
            .rules
            .iter()
            .enumerate()
            .find(|(_, r)| user_agent.contains(&r.user_agent_token))
        else {
            return CrawlerStatus::NotClaimed;
        };
        if rule.networks.iter().any(|net| net.contains(&ip)) {
            return CrawlerStatus::Verified;
        }
        if rule.dns_suffixes.is_empty() {
            return CrawlerStatus::Pending;
        }
        let Ok(mut cache) = self.cache.try_lock() else {
            return CrawlerStatus::Pending;
        };
        let key = Key {
            ip,
            rule: rule_index,
        };
        let now = Instant::now();
        if let Some(entry) = cache.get(&key) {
            if entry.expires > now {
                return entry.status;
            }
        }
        let generation = self.sequence.fetch_add(1, Ordering::Relaxed);
        if self.queue.try_send(Job { key, generation }).is_ok() {
            cache.put(
                key,
                Entry {
                    status: CrawlerStatus::Pending,
                    expires: now + self.retry,
                    generation,
                },
            );
        }
        CrawlerStatus::Pending
    }
}

fn dns_worker(
    receiver: Receiver<Job>,
    cache: Cache,
    rules: Arc<Vec<CrawlerRule>>,
    timeout: Duration,
    success_ttl: Duration,
    retry: Duration,
) {
    let runtime = match tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
    {
        Ok(runtime) => runtime,
        Err(_) => return,
    };
    let resolver = {
        let _entered = runtime.enter();
        TokioAsyncResolver::tokio_from_system_conf()
    };
    while let Ok(job) = receiver.recv() {
        let result = match &resolver {
            Ok(resolver) => runtime.block_on(async {
                tokio::time::timeout(
                    timeout,
                    verify_dns(resolver, job.key.ip, &rules[job.key.rule].dns_suffixes),
                )
                .await
                .unwrap_or(CrawlerStatus::Pending)
            }),
            Err(_) => CrawlerStatus::Pending,
        };
        let ttl = if result == CrawlerStatus::Pending {
            retry
        } else {
            success_ttl
        };
        if let Ok(mut cache) = cache.lock() {
            if cache
                .peek(&job.key)
                .is_some_and(|entry| entry.generation == job.generation)
            {
                cache.put(
                    job.key,
                    Entry {
                        status: result,
                        expires: Instant::now() + ttl,
                        generation: job.generation,
                    },
                );
            }
        }
    }
}

async fn verify_dns(
    resolver: &TokioAsyncResolver,
    ip: IpAddr,
    suffixes: &[String],
) -> CrawlerStatus {
    let ptr = match resolver.reverse_lookup(ip).await {
        Ok(ptr) => ptr,
        Err(err) if definitive_negative(&err) => return CrawlerStatus::Impersonated,
        Err(_) => return CrawlerStatus::Pending,
    };
    let mut matched = false;
    let mut uncertain = false;
    for name in ptr.iter() {
        let host = name.to_utf8();
        if !suffixes.iter().any(|suffix| domain_matches(&host, suffix)) {
            continue;
        }
        matched = true;
        match resolver.lookup_ip(host).await {
            Ok(addresses) if addresses.iter().any(|address| address == ip) => {
                return CrawlerStatus::Verified;
            }
            Ok(_) => {}
            Err(err) if definitive_negative(&err) => {}
            Err(_) => uncertain = true,
        }
    }
    if uncertain {
        CrawlerStatus::Pending
    } else if matched || ptr.iter().next().is_some() {
        CrawlerStatus::Impersonated
    } else {
        CrawlerStatus::Pending
    }
}

fn definitive_negative(err: &ResolveError) -> bool {
    matches!(
        err.kind(),
        ResolveErrorKind::NoRecordsFound {
            trusted: true,
            response_code: ResponseCode::NXDomain | ResponseCode::NoError,
            ..
        }
    )
}

fn domain_matches(host: &str, suffix: &str) -> bool {
    let host = host.trim_end_matches('.');
    let suffix = suffix.trim_end_matches('.');
    host.eq_ignore_ascii_case(suffix)
        || host.len() > suffix.len()
            && host.as_bytes().get(host.len() - suffix.len() - 1) == Some(&b'.')
            && host.as_bytes()[host.len() - suffix.len()..].eq_ignore_ascii_case(suffix.as_bytes())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn suffix_must_be_a_dns_label_boundary() {
        assert!(domain_matches("crawl-1.GOOGLEBOT.com.", "googlebot.com"));
        assert!(!domain_matches("evilgooglebot.com.", "googlebot.com"));
        assert!(!domain_matches(
            "googlebot.com.evil.example.",
            "googlebot.com"
        ));
    }

    #[test]
    fn only_a_trusted_negative_dns_answer_is_conclusive() {
        use hickory_resolver::proto::{
            op::{Query, ResponseCode},
            rr::{Name, RecordType},
        };
        let negative = |trusted| {
            ResolveError::from(ResolveErrorKind::NoRecordsFound {
                query: Box::new(Query::query(
                    Name::from_ascii("1.2.0.192.in-addr.arpa.").unwrap(),
                    RecordType::PTR,
                )),
                soa: None,
                negative_ttl: None,
                response_code: ResponseCode::NXDomain,
                trusted,
            })
        };
        assert!(definitive_negative(&negative(true)));
        assert!(!definitive_negative(&negative(false)));
        assert!(!definitive_negative(&ResolveError::from(
            ResolveErrorKind::Timeout
        )));
    }

    #[test]
    fn only_a_claimed_bot_gets_pending_and_known_networks_are_verified() {
        let config = CrawlerConfig {
            rules: vec![CrawlerRule {
                name: "example".into(),
                user_agent_token: "ExampleBot/".into(),
                dns_suffixes: vec![],
                networks: vec!["192.0.2.0/24".parse().unwrap()],
            }],
            workers: 1,
            queue_capacity: 2,
            cache_capacity: 4,
            result_ttl_seconds: 10,
            retry_seconds: 2,
            dns_timeout_ms: 100,
        };
        let verifier = CrawlerVerifier::start(config).unwrap();
        assert_eq!(
            verifier.status("192.0.2.4".parse().unwrap(), "ExampleBot/1"),
            CrawlerStatus::Verified
        );
        assert_eq!(
            verifier.status("203.0.113.1".parse().unwrap(), "ExampleBot/1"),
            CrawlerStatus::Pending
        );
        assert_eq!(
            verifier.status("192.0.2.4".parse().unwrap(), "browser"),
            CrawlerStatus::NotClaimed
        );
    }
}
