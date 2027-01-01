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
use crossbeam_channel::{Receiver, Sender, TrySendError, bounded};
use hickory_resolver::{
    TokioAsyncResolver,
    error::{ResolveError, ResolveErrorKind},
    proto::op::ResponseCode,
};
use ipnet::IpNet;
use lru::LruCache;
use serde::{Deserialize, Serialize};

pub use crate::crawler_feed::FeedConfig;
use crate::{
    crawler_feed::{FeedHandle, Snapshot},
    policy::CrawlerStatus,
    telemetry::ObservationSink,
};
use arc_swap::ArcSwapOption;

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CrawlerRule {
    pub name: String,
    pub user_agent_tokens: Vec<String>,
    /// Full DNS suffixes, without wildcard syntax. Empty means no DNS method.
    pub dns_suffixes: Vec<String>,
    /// Provider-published networks. Refresh and provenance are operator duties.
    pub networks: Vec<IpNet>,
    pub feed: Option<FeedConfig>,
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
    feed_revision: Option<Instant>,
}

#[derive(Clone, Copy)]
struct Job {
    key: Key,
    generation: u64,
    enqueued: Instant,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum Verification {
    FeedMatch,
    FeedMismatch,
    FeedUnavailable,
    DnsMatch,
    DnsNoPtr,
    DnsSuffixMismatch,
    DnsForwardMismatch,
    DnsTimeout,
    DnsReverseError,
    DnsForwardError,
    ResolverUnavailable,
}

impl Verification {
    pub(crate) fn status(self) -> CrawlerStatus {
        use Verification::*;
        match self {
            FeedMatch | DnsMatch => CrawlerStatus::Verified,
            FeedMismatch | DnsNoPtr | DnsSuffixMismatch | DnsForwardMismatch => {
                CrawlerStatus::Impersonated
            }
            FeedUnavailable | DnsTimeout | DnsReverseError | DnsForwardError
            | ResolverUnavailable => CrawlerStatus::Pending,
        }
    }
}

#[derive(Clone, Copy)]
struct WorkerTiming {
    timeout: Duration,
    success_ttl: Duration,
    retry: Duration,
}

type Cache = Arc<Mutex<LruCache<Key, Entry>>>;

pub struct CrawlerVerifier {
    rules: Arc<Vec<CrawlerRule>>,
    cache: Cache,
    queue: Sender<Job>,
    sequence: AtomicU64,
    observation: Option<ObservationSink>,
    retry: Duration,
    _feeds: Vec<FeedHandle>,
    snapshots: Arc<Vec<Option<Arc<ArcSwapOption<Snapshot>>>>>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct CrawlerIdentity<'a> {
    pub status: CrawlerStatus,
    /// Matched configuration key, including for a disproven claim.
    pub engine: Option<&'a str>,
    /// Generation of the lookup shared by requests in this worker's cache.
    pub(crate) generation: Option<u64>,
}

pub const MAX_ENGINE_LEN: usize = 40;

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
        ensure!(self.rules.len() <= 32, "too many crawler rules");
        ensure!(
            self.rules.iter().filter(|rule| rule.feed.is_some()).count() <= 8,
            "too many crawler feeds"
        );
        for rule in &self.rules {
            ensure!(
                (1..=MAX_ENGINE_LEN).contains(&rule.name.len())
                    && rule.name != "none"
                    && rule.name.bytes().all(|c| c.is_ascii_lowercase()
                        || c.is_ascii_digit()
                        || c == b'_'
                        || c == b'-'),
                "invalid crawler engine key"
            );
            ensure!(
                !rule.user_agent_tokens.is_empty()
                    && rule.user_agent_tokens.len() <= 64
                    && rule.user_agent_tokens.iter().all(|token| !token.is_empty()),
                "crawler UA tokens must not be empty"
            );
            ensure!(
                rule.dns_suffixes.iter().all(|s| !s.is_empty()
                    && !s.starts_with('.')
                    && s.is_ascii()
                    && s.bytes()
                        .all(|c| c.is_ascii_alphanumeric() || c == b'.' || c == b'-')),
                "invalid crawler DNS suffix"
            );
            ensure!(
                !rule.dns_suffixes.is_empty() || !rule.networks.is_empty() || rule.feed.is_some(),
                "crawler needs at least one verification source"
            );
            if let Some(feed) = &rule.feed {
                feed.validate()?;
            }
        }
        Ok(())
    }
}

impl CrawlerVerifier {
    /// Starts dedicated background threads. Do not call before an NGINX fork.
    pub fn start(config: CrawlerConfig) -> anyhow::Result<Self> {
        Self::start_observed(config, None)
    }

    pub(crate) fn start_observed(
        config: CrawlerConfig,
        observation: Option<ObservationSink>,
    ) -> anyhow::Result<Self> {
        config.validate()?;
        let rules = Arc::new(config.rules);
        let mut handles = Vec::new();
        let mut snapshots = Vec::new();
        for rule in rules.iter() {
            if let Some(feed) = &rule.feed {
                let handle = FeedHandle::start(rule.name.clone(), feed.clone())?;
                snapshots.push(Some(handle.snapshot.clone()));
                handles.push(handle);
            } else {
                snapshots.push(None);
            }
        }
        let snapshots = Arc::new(snapshots);
        let cache = Arc::new(Mutex::new(LruCache::new(
            NonZeroUsize::new(config.cache_capacity).unwrap(),
        )));
        let (sender, receiver) = bounded(config.queue_capacity);
        for index in 0..config.workers {
            let receiver = receiver.clone();
            let cache = cache.clone();
            let rules = rules.clone();
            let snapshots = snapshots.clone();
            let sink = observation.clone();
            let timeout = Duration::from_millis(config.dns_timeout_ms);
            let success_ttl = Duration::from_secs(config.result_ttl_seconds);
            let retry = Duration::from_secs(config.retry_seconds);
            thread::Builder::new()
                .name(format!("botfilter-dns-{index}"))
                .spawn(move || {
                    dns_worker(
                        receiver,
                        cache,
                        rules,
                        snapshots,
                        WorkerTiming {
                            timeout,
                            success_ttl,
                            retry,
                        },
                        sink,
                    );
                })
                .context("start crawler DNS worker")?;
        }
        Ok(Self {
            rules,
            cache,
            queue: sender,
            sequence: AtomicU64::new(0),
            observation,
            retry: Duration::from_secs(config.retry_seconds),
            _feeds: handles,
            snapshots,
        })
    }

    /// Never waits for a DNS lookup or a busy cache lock.
    pub fn identify(&self, ip: IpAddr, user_agent: &str) -> CrawlerIdentity<'_> {
        let Some((rule_index, rule)) = self.rules.iter().enumerate().find(|(_, r)| {
            r.user_agent_tokens
                .iter()
                .any(|token| user_agent.contains(token))
        }) else {
            return CrawlerIdentity {
                status: CrawlerStatus::NotClaimed,
                engine: None,
                generation: None,
            };
        };
        let (status, generation) = self.verify(ip, rule_index, rule);
        CrawlerIdentity {
            status,
            engine: Some(&rule.name),
            generation,
        }
    }

    fn verify(
        &self,
        ip: IpAddr,
        rule_index: usize,
        rule: &CrawlerRule,
    ) -> (CrawlerStatus, Option<u64>) {
        if rule.networks.iter().any(|net| net.contains(&ip)) {
            return (CrawlerStatus::Verified, None);
        }
        let skipped = |reason| {
            if let Some(sink) = &self.observation {
                sink.record_crawler_skip(&rule.name, reason);
            }
            (CrawlerStatus::Pending, None)
        };
        if rule.dns_suffixes.is_empty() && rule.feed.is_none() {
            return skipped("no_lookup_source");
        }
        let Ok(mut cache) = self.cache.try_lock() else {
            return skipped("cache_busy");
        };
        let key = Key {
            ip,
            rule: rule_index,
        };
        let now = Instant::now();
        let feed_revision = self.snapshots[rule_index]
            .as_ref()
            .and_then(|feed| feed.load_full())
            .and_then(|snapshot| snapshot.revision_if_fresh());
        if let Some(entry) = cache.get(&key)
            && entry.expires > now
            && entry.feed_revision == feed_revision
        {
            return (entry.status, Some(entry.generation));
        }
        let generation = self.sequence.fetch_add(1, Ordering::Relaxed);
        if let Err(error) = self.queue.try_send(Job {
            key,
            generation,
            enqueued: now,
        }) {
            drop(cache);
            return skipped(match error {
                TrySendError::Full(_) => "queue_full",
                TrySendError::Disconnected(_) => "workers_unavailable",
            });
        }
        cache.put(
            key,
            Entry {
                status: CrawlerStatus::Pending,
                expires: now + self.retry,
                generation,
                feed_revision,
            },
        );
        (CrawlerStatus::Pending, Some(generation))
    }
}

fn dns_worker(
    receiver: Receiver<Job>,
    cache: Cache,
    rules: Arc<Vec<CrawlerRule>>,
    snapshots: Arc<Vec<Option<Arc<ArcSwapOption<Snapshot>>>>>,
    timing: WorkerTiming,
    observation: Option<ObservationSink>,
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
        let queued = job.enqueued.elapsed();
        let rule = &rules[job.key.rule];
        let snapshot = snapshots[job.key.rule]
            .as_ref()
            .and_then(|feed| feed.load_full());
        let feed_revision = snapshot
            .as_ref()
            .and_then(|snapshot| snapshot.revision_if_fresh());
        let feed_result = snapshot.and_then(|snapshot| snapshot.contains_if_fresh(job.key.ip));
        let result = match (feed_result, rule.dns_suffixes.is_empty(), &resolver) {
            (Some(true), _, _) => Verification::FeedMatch,
            (Some(false), true, _) => Verification::FeedMismatch,
            (_, true, _) => Verification::FeedUnavailable,
            (_, false, Ok(resolver)) => runtime.block_on(async {
                tokio::time::timeout(
                    timing.timeout,
                    verify_dns(resolver, job.key.ip, &rule.dns_suffixes),
                )
                .await
                .unwrap_or(Verification::DnsTimeout)
            }),
            _ => Verification::ResolverUnavailable,
        };
        let status = result.status();
        let ttl = if status == CrawlerStatus::Verified {
            timing.success_ttl
        } else {
            timing.retry
        };
        let cached = if let Ok(mut cache) = cache.lock()
            && cache
                .peek(&job.key)
                .is_some_and(|entry| entry.generation == job.generation)
        {
            cache.put(
                job.key,
                Entry {
                    status,
                    expires: Instant::now() + ttl,
                    generation: job.generation,
                    feed_revision,
                },
            );
            true
        } else {
            false
        };
        // A superseded or evicted job still performed work. Keep the outcome
        // without overwriting a newer cache entry or waiting for another hit.
        if let Some(sink) = &observation {
            sink.record_crawler_result(
                &rule.name,
                job.generation,
                result,
                job.enqueued.elapsed(),
                queued,
                cached,
            );
        }
    }
}

async fn verify_dns(
    resolver: &TokioAsyncResolver,
    ip: IpAddr,
    suffixes: &[String],
) -> Verification {
    let ptr = match resolver.reverse_lookup(ip).await {
        Ok(ptr) => ptr,
        Err(err) if definitive_negative(&err) => return Verification::DnsNoPtr,
        Err(err) if matches!(err.kind(), ResolveErrorKind::Timeout) => {
            return Verification::DnsTimeout;
        }
        Err(_) => return Verification::DnsReverseError,
    };
    let mut matched = false;
    let mut uncertain = None;
    for name in ptr.iter() {
        let host = name.to_utf8();
        if !suffixes.iter().any(|suffix| domain_matches(&host, suffix)) {
            continue;
        }
        matched = true;
        match resolver.lookup_ip(host).await {
            Ok(addresses) if addresses.iter().any(|address| address == ip) => {
                return Verification::DnsMatch;
            }
            Ok(_) => {}
            Err(err) if definitive_negative(&err) => {}
            Err(err) if matches!(err.kind(), ResolveErrorKind::Timeout) => {
                uncertain = Some(Verification::DnsTimeout)
            }
            Err(_) => uncertain = Some(Verification::DnsForwardError),
        }
    }
    if let Some(error) = uncertain {
        error
    } else if matched {
        Verification::DnsForwardMismatch
    } else if ptr.iter().next().is_some() {
        Verification::DnsSuffixMismatch
    } else {
        Verification::DnsReverseError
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
    fn reverse_and_forward_dns_must_both_match() {
        use hickory_resolver::{
            config::{LookupIpStrategy, NameServerConfigGroup, ResolverConfig, ResolverOpts},
            proto::{
                op::{Message, MessageType},
                rr::{
                    Name, RData, Record, RecordType,
                    rdata::{A, PTR},
                },
            },
        };
        use std::{
            net::{Ipv4Addr, UdpSocket},
            time::Duration,
        };

        fn run(ptr_name: &'static str, forward: Ipv4Addr) -> Verification {
            let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
            socket
                .set_read_timeout(Some(Duration::from_secs(2)))
                .unwrap();
            let port = socket.local_addr().unwrap().port();
            thread::spawn(move || {
                let mut buffer = [0u8; 2048];
                while let Ok((len, peer)) = socket.recv_from(&mut buffer) {
                    let request = Message::from_vec(&buffer[..len]).unwrap();
                    let query = request.queries()[0].clone();
                    let mut response = Message::new();
                    response
                        .set_id(request.id())
                        .set_message_type(MessageType::Response)
                        .set_recursion_desired(true)
                        .set_recursion_available(true)
                        .add_query(query.clone());
                    let data = match query.query_type() {
                        RecordType::PTR => {
                            Some(RData::PTR(PTR(Name::from_ascii(ptr_name).unwrap())))
                        }
                        RecordType::A => Some(RData::A(A(forward))),
                        _ => None,
                    };
                    if let Some(data) = data {
                        response.add_answer(Record::from_rdata(query.name().clone(), 60, data));
                    }
                    socket.send_to(&response.to_vec().unwrap(), peer).unwrap();
                }
            });
            let mut opts = ResolverOpts::default();
            opts.ip_strategy = LookupIpStrategy::Ipv4Only;
            opts.attempts = 1;
            opts.timeout = Duration::from_secs(1);
            let group =
                NameServerConfigGroup::from_ips_clear(&["127.0.0.1".parse().unwrap()], port, true);
            let config = ResolverConfig::from_parts(None, vec![], group);
            let rt = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap();
            let resolver = {
                let _guard = rt.enter();
                TokioAsyncResolver::tokio(config, opts)
            };
            rt.block_on(verify_dns(
                &resolver,
                "192.0.2.1".parse().unwrap(),
                &["googlebot.com".into()],
            ))
        }
        assert_eq!(
            run("crawl.googlebot.com.", "192.0.2.1".parse().unwrap()),
            Verification::DnsMatch
        );
        assert_eq!(
            run("crawl.googlebot.com.", "192.0.2.2".parse().unwrap()),
            Verification::DnsForwardMismatch
        );
        assert_eq!(
            run("evilgooglebot.com.", "192.0.2.1".parse().unwrap()),
            Verification::DnsSuffixMismatch
        );
    }

    #[test]
    fn only_a_claimed_bot_gets_pending_and_known_networks_are_verified() {
        let config = CrawlerConfig {
            rules: vec![CrawlerRule {
                name: "example".into(),
                user_agent_tokens: vec!["ExampleBot/".into(), "ExampleImages/".into()],
                dns_suffixes: vec![],
                networks: vec!["192.0.2.0/24".parse().unwrap()],
                feed: None,
            }],
            workers: 1,
            queue_capacity: 2,
            cache_capacity: 4,
            result_ttl_seconds: 10,
            retry_seconds: 2,
            dns_timeout_ms: 100,
        };
        for invalid in [
            "none",
            "a\r\nb",
            "has space",
            &"x".repeat(MAX_ENGINE_LEN + 1),
        ] {
            let mut bad = config.clone();
            bad.rules[0].name = invalid.into();
            assert!(bad.validate().is_err());
        }
        let verifier = CrawlerVerifier::start(config).unwrap();
        assert_eq!(
            verifier.identify("192.0.2.4".parse().unwrap(), "ExampleBot/1"),
            CrawlerIdentity {
                status: CrawlerStatus::Verified,
                engine: Some("example"),
                generation: None
            }
        );
        assert_eq!(
            verifier
                .identify("192.0.2.4".parse().unwrap(), "ExampleImages/2")
                .status,
            CrawlerStatus::Verified
        );
        assert_eq!(
            verifier.identify("203.0.113.1".parse().unwrap(), "ExampleBot/1"),
            CrawlerIdentity {
                status: CrawlerStatus::Pending,
                engine: Some("example"),
                generation: None
            }
        );
        assert_eq!(
            verifier.identify("192.0.2.4".parse().unwrap(), "browser"),
            CrawlerIdentity {
                status: CrawlerStatus::NotClaimed,
                engine: None,
                generation: None
            }
        );
    }

    #[test]
    fn example_covers_yandex_rendering_without_matching_yandex_browser() {
        let project = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
        let config: crate::config::Config = toml::from_str(
            &std::fs::read_to_string(project.join("examples/botfilter.toml")).unwrap(),
        )
        .unwrap();
        let mut crawlers = config.crawlers;
        crawlers.rules.retain(|rule| rule.name == "yandex");
        assert_eq!(crawlers.rules.len(), 1);
        crawlers.rules[0].networks = vec!["192.0.2.0/24".parse().unwrap()];
        let verifier = CrawlerVerifier::start(crawlers).unwrap();
        let ip = "192.0.2.1".parse().unwrap();
        for ua in [
            "YandexBot/3.0",
            "YandexRenderResourcesBot/1.0",
            "YandexScreenshotBot/3.0",
            "YandexMobileScreenShotBot/1.0",
            "YandexMetrika/4.0",
            "YaDirectFetcher/1.0",
        ] {
            assert_eq!(
                verifier.identify(ip, ua).status,
                CrawlerStatus::Verified,
                "{ua}"
            );
        }
        assert_eq!(
            verifier.identify(ip, "Mozilla/5.0 YaBrowser/26.1").status,
            CrawlerStatus::NotClaimed
        );
    }

    #[test]
    fn example_search_crawlers_recognize_documented_agents() {
        let project = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
        let config: crate::config::Config = toml::from_str(
            &std::fs::read_to_string(project.join("examples/botfilter.toml")).unwrap(),
        )
        .unwrap();
        let mut crawlers = config.crawlers;
        for rule in &mut crawlers.rules {
            // Exercise the configured UA matching without network access.
            rule.networks = vec!["192.0.2.0/24".parse().unwrap()];
            rule.feed = None;
        }
        let verifier = CrawlerVerifier::start(crawlers).unwrap();
        let ip = "192.0.2.1".parse().unwrap();
        for ua in [
            "Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)",
            "Mozilla/5.0 (X11; Linux x86_64; Storebot-Google/1.0)",
            "Mozilla/5.0 (compatible; bingbot/2.0; +http://www.bing.com/bingbot.htm)",
            "Mozilla/5.0 (compatible; YandexComBot/3.0; +http://ya.cc/bots)",
            "Mozilla/5.0 (compatible; Baiduspider-render/2.0; +http://www.baidu.com/search/spider.html)",
            "DuckDuckBot/1.1; (+http://duckduckgo.com/duckduckbot.html)",
            "Mozilla/5.0 (compatible; OAI-SearchBot/1.4; +https://openai.com/searchbot)",
            "Mozilla/5.0 (Macintosh; Intel Mac OS X) Safari/605.1.15 (Applebot/0.1; +http://www.apple.com/go/applebot)",
            "Mozilla/5.0 (compatible; Yeti/1.1; +https://naver.me/spd)",
            "Mozilla/5.0 (compatible; SeznamBot/4.0; +https://o-seznam.cz/napoveda/vyhledavani/en/seznambot-crawler/)",
            "Mozilla/5.0 (compatible; MojeekBot/1.0; +https://www.mojeek.com/bot.html)",
            "Mozilla/5.0 (compatible; Qwantbot-news/2.0; +https://help.qwant.com/bot/)",
            "Mozilla/5.0 (compatible;PetalBot;+https://webmaster.petalsearch.com/site/petalbot)",
            "Mozilla/5.0 (compatible; PerplexityBot/1.0; +https://perplexity.ai/perplexitybot)",
            "Claude-SearchBot",
        ] {
            assert_eq!(
                verifier.identify(ip, ua).status,
                CrawlerStatus::Verified,
                "{ua}"
            );
        }
        for ua in [
            "Mozilla/5.0 YaBrowser/26.1",
            "Mozilla/5.0 AppleWebKit/605.1.15 Safari/605.1.15",
            "Mozilla/5.0 (compatible; GPTBot/1.2)",
        ] {
            assert_eq!(
                verifier.identify(ip, ua).status,
                CrawlerStatus::NotClaimed,
                "{ua}"
            );
        }
    }

    #[test]
    fn one_result_per_job_even_without_a_return_visit_or_cache_entry() {
        let (sink, lines) = ObservationSink::for_test();
        let rules = Arc::new(vec![CrawlerRule {
            name: "example".into(),
            user_agent_tokens: vec!["Fixture".into()],
            dns_suffixes: vec![],
            networks: vec![],
            feed: Some(FeedConfig {
                url: "https://example.test/robots.json".into(),
                refresh_seconds: 10,
                max_age_seconds: 60,
                timeout_ms: 100,
                max_bytes: 4096,
                max_entries: 10,
            }),
        }]);
        let snapshots = Arc::new(vec![Some(Arc::new(ArcSwapOption::empty()))]);
        let cache = Arc::new(Mutex::new(LruCache::new(NonZeroUsize::new(1).unwrap())));
        let (sender, receiver) = bounded(2);
        let verifier = CrawlerVerifier {
            rules: rules.clone(),
            cache: cache.clone(),
            queue: sender,
            sequence: AtomicU64::new(0),
            retry: Duration::from_secs(30),
            observation: Some(sink.clone()),
            _feeds: vec![],
            snapshots: snapshots.clone(),
        };
        let identify = |ip: &str| verifier.identify(ip.parse().unwrap(), "Fixture");
        let a = identify("192.0.2.1");
        assert_eq!(a.status, CrawlerStatus::Pending);
        assert!(a.generation.is_some());
        assert_eq!(identify("192.0.2.1"), a);
        let b = identify("192.0.2.2"); // evicts the pending first job
        assert_ne!(a.generation, b.generation);
        assert_eq!(identify("192.0.2.3").generation, None); // full queue
        {
            let _guard = cache.lock().unwrap();
            assert_eq!(identify("192.0.2.1").generation, None);
        }
        let next = || -> serde_json::Value {
            serde_json::from_slice(&lines.recv_timeout(Duration::from_secs(3)).unwrap()).unwrap()
        };
        for reason in ["queue_full", "cache_busy"] {
            let v = next();
            assert_eq!(v["event"], "botfilter.crawler_not_started");
            assert_eq!(v["reason"], reason);
            assert!(v.get("duration_ns").is_none());
        }
        let worker = thread::spawn(move || {
            dns_worker(
                receiver,
                cache,
                rules,
                snapshots,
                WorkerTiming {
                    timeout: Duration::from_millis(100),
                    success_ttl: Duration::from_secs(30),
                    retry: Duration::from_secs(1),
                },
                Some(sink),
            )
        });
        let first = next();
        let second = next();
        for v in [&first, &second] {
            assert_eq!(v["event"], "botfilter.crawler_verification");
            assert_eq!(v["crawler_engine"], "example");
            assert_eq!(v["reason"], "feed_unavailable");
            assert_eq!(v["crawler_status"], "pending");
            assert!(v["queue_ns"].as_u64().unwrap() <= v["duration_ns"].as_u64().unwrap());
            assert!(v.get("client_ip").is_none() && v.get("user_agent").is_none());
        }
        assert_eq!(first["cached"], false);
        assert_eq!(second["cached"], true);
        assert_ne!(first["crawler_check_id"], second["crawler_check_id"]);
        assert_eq!(identify("192.0.2.2"), b);
        drop(verifier);
        worker.join().unwrap();
        assert!(matches!(
            lines.recv_timeout(Duration::from_secs(2)),
            Err(crossbeam_channel::RecvTimeoutError::Disconnected)
        ));
    }

    #[test]
    fn claimed_feed_bot_is_allowed_before_background_verification() {
        let feed = FeedConfig {
            url: "https://example.test/robots.json".into(),
            refresh_seconds: 10,
            max_age_seconds: 60,
            timeout_ms: 100,
            max_bytes: 4096,
            max_entries: 10,
        };
        let rules = Arc::new(vec![CrawlerRule {
            name: "test".into(),
            user_agent_tokens: vec!["TestBot".into()],
            dns_suffixes: vec![],
            networks: vec![],
            feed: Some(feed),
        }]);
        let snapshot = crate::crawler_feed::fixture(
            r#"{"prefixes":[{"ipv4Prefix":"192.0.2.0/24"}]}"#,
            Duration::ZERO,
            Duration::from_secs(60),
        );
        let snapshots = Arc::new(vec![Some(Arc::new(ArcSwapOption::from(Some(snapshot))))]);
        let cache = Arc::new(Mutex::new(LruCache::new(NonZeroUsize::new(8).unwrap())));
        let (sender, receiver) = bounded(8);
        let worker_cache = cache.clone();
        let worker_rules = rules.clone();
        let worker_snapshots = snapshots.clone();
        thread::spawn(move || {
            dns_worker(
                receiver,
                worker_cache,
                worker_rules,
                worker_snapshots,
                WorkerTiming {
                    timeout: Duration::from_millis(100),
                    success_ttl: Duration::from_secs(30),
                    retry: Duration::from_secs(2),
                },
                None,
            )
        });
        let verifier = CrawlerVerifier {
            rules,
            cache,
            queue: sender,
            sequence: AtomicU64::new(0),
            observation: None,
            retry: Duration::from_secs(2),
            _feeds: vec![],
            snapshots,
        };
        for (ip, expected) in [
            ("192.0.2.1", CrawlerStatus::Verified),
            ("203.0.113.1", CrawlerStatus::Impersonated),
        ] {
            let ip = ip.parse().unwrap();
            assert_eq!(
                verifier.identify(ip, "TestBot").status,
                CrawlerStatus::Pending
            );
            let deadline = Instant::now() + Duration::from_secs(2);
            loop {
                let CrawlerIdentity { status, engine, .. } = verifier.identify(ip, "TestBot");
                assert_eq!(engine, Some("test"));
                if status == expected {
                    break;
                }
                assert!(
                    Instant::now() < deadline,
                    "verification did not complete: {status:?}"
                );
                thread::sleep(Duration::from_millis(5));
            }
        }
        // A newly published list immediately invalidates previous decisions.
        let changed = crate::crawler_feed::fixture(
            r#"{"prefixes":[{"ipv4Prefix":"203.0.113.0/24"}]}"#,
            Duration::ZERO,
            Duration::from_secs(60),
        );
        verifier.snapshots[0].as_ref().unwrap().store(Some(changed));
        let ip = "203.0.113.1".parse().unwrap();
        assert_eq!(
            verifier.identify(ip, "TestBot").status,
            CrawlerStatus::Pending
        );
        let deadline = Instant::now() + Duration::from_secs(2);
        while verifier.identify(ip, "TestBot").status != CrawlerStatus::Verified {
            assert!(
                Instant::now() < deadline,
                "updated crawler list was not applied"
            );
            thread::sleep(Duration::from_millis(5));
        }
    }
}
