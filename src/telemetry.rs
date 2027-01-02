//! Non-blocking, bounded observation events for the NGINX worker.

use std::{
    io::{self, Write},
    net::IpAddr,
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
    thread,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use crossbeam_channel::{Receiver, Sender, TrySendError, bounded as channel_bounded};
use rand::{TryRngCore, rngs::OsRng};
use serde::Serialize;

use crate::{
    config::{EnforcementMode, NodeMode},
    crawler::{CrawlerIdentity, Verification},
    policy::{Action, CrawlerStatus, Decision},
    token::FlowContext,
};

#[derive(Debug, Serialize)]
pub struct Observation {
    event: &'static str,
    mode: &'static str,
    node_mode: NodeMode,
    would_action: &'static str,
    actual_action: &'static str,
    reason: String,
    policy_evaluated: bool,
    timestamp_unix_ms: u64,
    duration_ns: u64,
    client_ip: IpAddr,
    method: String,
    host: String,
    path: String,
    user_agent: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    crawler_check_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    crawler_status: Option<CrawlerStatus>,
    #[serde(skip_serializing_if = "Option::is_none")]
    crawler_engine: Option<String>,
}

pub struct Context<'a> {
    pub node_mode: NodeMode,
    pub enforcement_mode: EnforcementMode,
    pub timestamp_unix_ms: u64,
    pub duration_ns: u64,
    pub client_ip: IpAddr,
    pub method: &'a str,
    pub host: &'a str,
    /// NGINX's normalized URI, without the query string.
    pub path: &'a str,
    pub user_agent: &'a str,
}

impl Observation {
    pub fn new(context: Context<'_>, decision: Option<&Decision>, max_bytes: usize) -> Self {
        let (would_action, reason, policy_evaluated) = match decision {
            Some(decision) => (
                match decision.action {
                    Action::Allow => "allow",
                    Action::Check => "check",
                    Action::Challenge => "challenge",
                    Action::Deny => "deny",
                },
                decision.reason.clone(),
                decision.policy_evaluated,
            ),
            None => ("error", "policy_error".to_owned(), false),
        };
        Self {
            event: "botfilter.decision",
            mode: match context.enforcement_mode {
                EnforcementMode::Observe => "observe",
                EnforcementMode::Enforce => "enforce",
            },
            node_mode: context.node_mode,
            would_action,
            actual_action: if context.enforcement_mode == EnforcementMode::Observe {
                "allow"
            } else {
                would_action
            },
            reason,
            policy_evaluated,
            timestamp_unix_ms: context.timestamp_unix_ms,
            duration_ns: context.duration_ns,
            client_ip: context.client_ip,
            method: bounded(context.method, max_bytes),
            host: bounded(context.host, max_bytes),
            path: bounded(context.path, max_bytes),
            user_agent: bounded(context.user_agent, max_bytes),
            crawler_check_id: None,
            crawler_status: None,
            crawler_engine: None,
        }
    }
}

fn bounded(value: &str, max_bytes: usize) -> String {
    let mut end = value.len().min(max_bytes);
    while !value.is_char_boundary(end) {
        end -= 1;
    }
    value[..end].to_owned()
}

#[derive(Debug, Serialize)]
pub struct FunnelEvent {
    event: &'static str,
    mode: &'static str,
    node_mode: NodeMode,
    flow_id: String,
    reason: String,
    origin_host: String,
    origin_method: String,
    timestamp_unix_ms: u64,
    challenge_ttl_seconds: u64,
    outcome_detail: Option<String>,
}

impl FunnelEvent {
    pub fn new(
        event: &'static str,
        flow: &FlowContext,
        node_mode: NodeMode,
        timestamp_unix_ms: u64,
        challenge_ttl_seconds: u64,
        outcome_detail: Option<&str>,
    ) -> Self {
        Self {
            event,
            mode: "enforce",
            node_mode,
            flow_id: flow.id.clone(),
            reason: flow.reason.clone(),
            origin_host: flow.origin_host.clone(),
            origin_method: flow.origin_method.clone(),
            timestamp_unix_ms,
            challenge_ttl_seconds,
            outcome_detail: outcome_detail.map(str::to_owned),
        }
    }
}

#[derive(Debug, Serialize)]
#[serde(untagged)]
enum Event {
    Decision(Observation),
    Funnel(FunnelEvent),
    CrawlerResult {
        event: &'static str,
        node_mode: NodeMode,
        timestamp_unix_ms: u64,
        crawler_engine: String,
        crawler_check_id: String,
        crawler_status: CrawlerStatus,
        reason: Verification,
        duration_ns: u64,
        queue_ns: u64,
        cached: bool,
    },
    CrawlerSkipped {
        event: &'static str,
        node_mode: NodeMode,
        timestamp_unix_ms: u64,
        crawler_engine: String,
        reason: &'static str,
    },
    DisplayRejected {
        event: &'static str,
        node_mode: NodeMode,
        timestamp_unix_ms: u64,
        outcome_detail: &'static str,
    },
    CaptchaTiming {
        event: &'static str,
        node_mode: NodeMode,
        timestamp_unix_ms: u64,
        duration_ns: u64,
        outcome_detail: &'static str,
    },
}

pub enum VerificationOutcome {
    Accepted,
    Rejected,
    Error,
}

/// No file or network IO is performed by the request-handling thread.
#[derive(Clone)]
pub struct ObservationSink {
    node_mode: NodeMode,
    worker_id: u64,
    sender: Sender<Event>,
    dropped: Arc<AtomicU64>,
}

impl ObservationSink {
    #[cfg(test)]
    pub(crate) fn for_test() -> (Self, Receiver<Vec<u8>>) {
        struct Lines(Sender<Vec<u8>>);
        impl Write for Lines {
            fn write(&mut self, data: &[u8]) -> io::Result<usize> {
                self.0.send(data.to_vec()).map_err(io::Error::other)?;
                Ok(data.len())
            }
            fn flush(&mut self) -> io::Result<()> {
                Ok(())
            }
        }
        let (sender, lines) = channel_bounded(32);
        let sink = Self::start(
            NodeMode::Validator,
            32,
            Duration::from_secs(1),
            Lines(sender),
        )
        .unwrap();
        (sink, lines)
    }

    pub fn stderr(node_mode: NodeMode, capacity: usize, interval: Duration) -> io::Result<Self> {
        Self::start(node_mode, capacity, interval, io::stderr())
    }

    fn start<W: Write + Send + 'static>(
        node_mode: NodeMode,
        capacity: usize,
        interval: Duration,
        writer: W,
    ) -> io::Result<Self> {
        // Each Nginx worker owns a separate cache and generation counter.
        let worker_id = OsRng.try_next_u64().map_err(io::Error::other)?;
        let (sender, receiver) = bounded_channel(capacity);
        let dropped = Arc::new(AtomicU64::new(0));
        let worker_dropped = Arc::clone(&dropped);
        thread::Builder::new()
            .name("botfilter-telemetry".into())
            .spawn(move || {
                write_observations(receiver, worker_dropped, interval, writer);
            })?;
        Ok(Self {
            node_mode,
            worker_id,
            sender,
            dropped,
        })
    }

    fn crawler_check_id(&self, generation: u64) -> String {
        format!("{:016x}-{:x}", self.worker_id, generation)
    }

    pub fn record(&self, mut observation: Observation, crawler: CrawlerIdentity<'_>) {
        observation.crawler_check_id = crawler.generation.map(|n| self.crawler_check_id(n));
        if matches!(crawler.status, CrawlerStatus::Social | CrawlerStatus::Ai) {
            observation.crawler_status = Some(crawler.status);
            observation.crawler_engine = crawler.engine.map(str::to_owned);
        }
        self.record_event(Event::Decision(observation));
    }

    pub(crate) fn record_crawler_result(
        &self,
        engine: &str,
        generation: u64,
        result: Verification,
        elapsed: Duration,
        queued: Duration,
        cached: bool,
    ) {
        self.record_event(Event::CrawlerResult {
            event: "botfilter.crawler_verification",
            node_mode: self.node_mode,
            timestamp_unix_ms: now_ms(),
            crawler_engine: engine.to_owned(),
            crawler_check_id: self.crawler_check_id(generation),
            crawler_status: result.status(),
            reason: result,
            duration_ns: ns(elapsed),
            queue_ns: ns(queued),
            cached,
        });
    }

    pub(crate) fn record_crawler_skip(&self, engine: &str, reason: &'static str) {
        self.record_event(Event::CrawlerSkipped {
            event: "botfilter.crawler_not_started",
            node_mode: self.node_mode,
            timestamp_unix_ms: now_ms(),
            crawler_engine: engine.to_owned(),
            reason,
        });
    }

    pub fn record_funnel(&self, event: FunnelEvent) {
        self.record_event(Event::Funnel(event));
    }

    pub fn record_display_rejection(&self, outcome_detail: &'static str) {
        self.record_event(Event::DisplayRejected {
            event: "botfilter.display_rejected",
            node_mode: self.node_mode,
            timestamp_unix_ms: now_ms(),
            outcome_detail,
        });
    }

    pub fn record_generation(&self, elapsed: Duration, success: bool) {
        self.captcha_timing(
            "botfilter.captcha_generation",
            elapsed,
            if success { "ready" } else { "error" },
        );
    }

    pub fn record_verification(
        &self,
        queued: Duration,
        elapsed: Duration,
        outcome: VerificationOutcome,
    ) {
        self.captcha_timing("botfilter.captcha_queue", queued, "started");
        self.captcha_timing(
            "botfilter.captcha_verification",
            elapsed,
            match outcome {
                VerificationOutcome::Accepted => "accepted",
                VerificationOutcome::Rejected => "rejected",
                VerificationOutcome::Error => "error",
            },
        );
    }

    fn captcha_timing(&self, event: &'static str, elapsed: Duration, outcome_detail: &'static str) {
        self.record_event(Event::CaptchaTiming {
            event,
            node_mode: self.node_mode,
            timestamp_unix_ms: now_ms(),
            duration_ns: ns(elapsed),
            outcome_detail,
        });
    }

    fn record_event(&self, event: Event) {
        if matches!(
            self.sender.try_send(event),
            Err(TrySendError::Full(_) | TrySendError::Disconnected(_))
        ) {
            self.dropped.fetch_add(1, Ordering::Relaxed);
        }
    }
}

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |time| time.as_millis() as u64)
}

fn ns(elapsed: Duration) -> u64 {
    u64::try_from(elapsed.as_nanos()).unwrap_or(u64::MAX)
}

fn bounded_channel(capacity: usize) -> (Sender<Event>, Receiver<Event>) {
    channel_bounded(capacity)
}

/// Nginx processes share stderr but not Rust's stderr lock. Format before writing
/// so a worker cannot insert a JSON event between a diagnostic and its newline.
pub(crate) fn diagnostic(message: std::fmt::Arguments<'_>) {
    let _ = write_diagnostic(&mut io::stderr(), message);
}

fn write_diagnostic(writer: &mut impl Write, message: std::fmt::Arguments<'_>) -> io::Result<()> {
    let line = format!("{message}\n");
    writer.write_all(line.as_bytes())
}

fn write_json_line<W: Write, T: Serialize>(writer: &mut W, value: &T) -> io::Result<()> {
    let mut line = serde_json::to_vec(value)?;
    line.push(b'\n');
    writer.write_all(&line)
}

fn write_observations<W: Write>(
    receiver: Receiver<Event>,
    dropped: Arc<AtomicU64>,
    interval: Duration,
    mut writer: W,
) {
    loop {
        let result = receiver.recv_timeout(interval);
        if let Ok(ref event) = result
            && write_json_line(&mut writer, event).is_err()
        {
            dropped.fetch_add(1, Ordering::Relaxed);
        }
        let lost = dropped.swap(0, Ordering::Relaxed);
        if lost > 0
            && write_json_line(
                &mut writer,
                &serde_json::json!({"event": "botfilter.telemetry_dropped", "count": lost}),
            )
            .is_err()
        {
            dropped.fetch_add(lost, Ordering::Relaxed);
        }
        if matches!(
            result,
            Err(crossbeam_channel::RecvTimeoutError::Disconnected)
        ) {
            break;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const NO_CRAWLER: CrawlerIdentity<'static> = CrawlerIdentity {
        status: CrawlerStatus::NotClaimed,
        engine: None,
        generation: None,
    };

    fn context<'a>(path: &'a str) -> Context<'a> {
        Context {
            node_mode: NodeMode::Validator,
            enforcement_mode: EnforcementMode::Observe,
            timestamp_unix_ms: 123,
            duration_ns: 456,
            client_ip: "127.0.0.1".parse().unwrap(),
            method: "GET",
            host: "site.example",
            path,
            user_agent: "browser",
        }
    }

    #[test]
    fn observation_keeps_decision_but_records_allow_and_bounds_utf8() {
        let decision = Decision {
            action: Action::Challenge,
            reason: "risk_score".into(),
            policy_evaluated: true,
        };
        let event = Observation::new(context("/мод"), Some(&decision), 4);
        let value = serde_json::to_value(event).unwrap();
        assert_eq!(value["would_action"], "challenge");
        assert_eq!(value["actual_action"], "allow");
        assert_eq!(value["node_mode"], "validator");
        assert_eq!(value["duration_ns"], 456);
        assert_eq!(value["path"], "/м");
    }

    #[test]
    fn policy_errors_are_distinct_from_predicted_rejections() {
        let event = serde_json::to_value(Observation::new(context("/"), None, 64)).unwrap();
        assert_eq!(event["would_action"], "error");
        assert_eq!(event["reason"], "policy_error");
        assert_eq!(event["actual_action"], "allow");
    }

    #[test]
    fn enforced_decisions_report_the_applied_policy_action() {
        let decision = Decision {
            action: Action::Challenge,
            reason: "risk".into(),
            policy_evaluated: true,
        };
        let mut context = context("/");
        context.enforcement_mode = EnforcementMode::Enforce;
        let value = serde_json::to_value(Observation::new(context, Some(&decision), 64)).unwrap();
        assert_eq!(value["mode"], "enforce");
        assert_eq!(value["actual_action"], "challenge");
    }

    #[test]
    fn captcha_costs_keep_queue_time_and_failures_separate() {
        let (sender, receiver) = bounded_channel(5);
        let sink = ObservationSink {
            worker_id: 1,
            node_mode: NodeMode::Issuer,
            sender,
            dropped: Arc::new(AtomicU64::new(0)),
        };
        sink.record_generation(Duration::from_micros(20), false);
        sink.record_verification(
            Duration::from_nanos(50),
            Duration::from_nanos(300),
            VerificationOutcome::Rejected,
        );
        sink.record_verification(
            Duration::ZERO,
            Duration::from_nanos(100),
            VerificationOutcome::Error,
        );
        sink.record_generation(Duration::from_millis(1), true);
        assert_eq!(sink.dropped.load(Ordering::Relaxed), 1);
        for (stage, ns, outcome) in [
            ("generation", 20_000, "error"),
            ("queue", 50, "started"),
            ("verification", 300, "rejected"),
            ("queue", 0, "started"),
            ("verification", 100, "error"),
        ] {
            let item = serde_json::to_value(receiver.try_recv().unwrap()).unwrap();
            assert_eq!(item["event"], format!("botfilter.captcha_{stage}"));
            assert_eq!(item["node_mode"], "issuer");
            assert_eq!(item["duration_ns"], ns);
            assert_eq!(item["outcome_detail"], outcome);
            assert!(item["timestamp_unix_ms"].as_u64().unwrap() > 0);
            assert_eq!(item.as_object().unwrap().len(), 5);
        }
    }

    #[test]
    fn full_queue_does_not_block_and_is_counted() {
        let (sender, receiver) = bounded_channel(1);
        let dropped = Arc::new(AtomicU64::new(0));
        let sink = ObservationSink {
            worker_id: 1,
            node_mode: NodeMode::Validator,
            sender,
            dropped: Arc::clone(&dropped),
        };
        sink.record(Observation::new(context("/first"), None, 64), NO_CRAWLER);
        sink.record(Observation::new(context("/second"), None, 64), NO_CRAWLER);
        assert_eq!(dropped.load(Ordering::Relaxed), 1);
        assert!(
            matches!(receiver.try_recv().unwrap(), Event::Decision(event) if event.path == "/first")
        );
    }

    #[test]
    fn diagnostics_share_stderr_with_json_without_fragmenting_lines() {
        #[derive(Default)]
        struct Writes(Vec<Vec<u8>>);
        impl Write for Writes {
            fn write(&mut self, data: &[u8]) -> io::Result<usize> {
                self.0.push(data.to_vec());
                Ok(data.len())
            }
            fn flush(&mut self) -> io::Result<()> {
                Ok(())
            }
        }
        let mut writer = Writes::default();
        let name = "example";
        write_diagnostic(
            &mut writer,
            format_args!("botfilter crawler list loaded for {name}"),
        )
        .unwrap();
        write_json_line(
            &mut writer,
            &serde_json::json!({"event": "botfilter.captcha_generation"}),
        )
        .unwrap();
        assert_eq!(writer.0.len(), 2);
        assert_eq!(writer.0[0], b"botfilter crawler list loaded for example\n");
        assert_eq!(
            writer.0[1],
            b"{\"event\":\"botfilter.captcha_generation\"}\n"
        );
    }

    #[test]
    fn background_writer_outputs_json_and_reports_losses_when_idle() {
        use std::{sync::Mutex, time::Instant};

        struct Shared(Arc<Mutex<Vec<u8>>>);
        impl Write for Shared {
            fn write(&mut self, data: &[u8]) -> io::Result<usize> {
                self.0.lock().unwrap().extend_from_slice(data);
                Ok(data.len())
            }
            fn flush(&mut self) -> io::Result<()> {
                Ok(())
            }
        }
        let output = Arc::new(Mutex::new(Vec::new()));
        let sink = ObservationSink::start(
            NodeMode::Validator,
            4,
            Duration::from_millis(10),
            Shared(Arc::clone(&output)),
        )
        .unwrap();
        sink.dropped.fetch_add(3, Ordering::Relaxed);
        sink.record(Observation::new(context("/mod"), None, 64), NO_CRAWLER);
        let deadline = Instant::now() + Duration::from_secs(2);
        while Instant::now() < deadline {
            if output
                .lock()
                .unwrap()
                .iter()
                .filter(|&&b| b == b'\n')
                .count()
                >= 2
            {
                break;
            }
            std::thread::sleep(Duration::from_millis(5));
        }
        let lines = String::from_utf8(output.lock().unwrap().clone()).unwrap();
        let values: Vec<serde_json::Value> = lines
            .lines()
            .map(|line| serde_json::from_str(line).unwrap())
            .collect();
        assert!(values.iter().any(|v| v["event"] == "botfilter.decision"));
        assert!(
            values
                .iter()
                .any(|v| v["event"] == "botfilter.telemetry_dropped" && v["count"] == 3)
        );
    }
}
