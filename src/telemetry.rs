//! Non-blocking, bounded observation events for the NGINX worker.

use std::{
    io::{self, Write},
    net::IpAddr,
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
    thread,
    time::Duration,
};

use crossbeam_channel::{Receiver, Sender, TrySendError, bounded as channel_bounded};
use serde::Serialize;

use crate::{
    config::{EnforcementMode, NodeMode},
    policy::{Action, Decision},
    token::FlowContext,
};

#[derive(Debug, Serialize)]
pub struct Observation {
    event: &'static str,
    mode: &'static str,
    node_mode: &'static str,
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
            node_mode: match context.node_mode {
                NodeMode::Standalone => "standalone",
                NodeMode::Issuer => "issuer",
                NodeMode::Validator => "validator",
            },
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
    node_mode: &'static str,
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
            node_mode: match node_mode {
                NodeMode::Standalone => "standalone",
                NodeMode::Issuer => "issuer",
                NodeMode::Validator => "validator",
            },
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
}

/// No file or network IO is performed by the request-handling thread.
pub struct ObservationSink {
    sender: Sender<Event>,
    dropped: Arc<AtomicU64>,
}

impl ObservationSink {
    pub fn stderr(capacity: usize, interval: Duration) -> io::Result<Self> {
        Self::start(capacity, interval, io::stderr())
    }

    fn start<W: Write + Send + 'static>(
        capacity: usize,
        interval: Duration,
        writer: W,
    ) -> io::Result<Self> {
        let (sender, receiver) = bounded_channel(capacity);
        let dropped = Arc::new(AtomicU64::new(0));
        let worker_dropped = Arc::clone(&dropped);
        thread::Builder::new()
            .name("botfilter-telemetry".into())
            .spawn(move || {
                write_observations(receiver, worker_dropped, interval, writer);
            })?;
        Ok(Self { sender, dropped })
    }

    pub fn record(&self, observation: Observation) {
        self.record_event(Event::Decision(observation));
    }

    pub fn record_funnel(&self, event: FunnelEvent) {
        self.record_event(Event::Funnel(event));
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

fn bounded_channel(capacity: usize) -> (Sender<Event>, Receiver<Event>) {
    channel_bounded(capacity)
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
        if let Ok(ref event) = result {
            if write_json_line(&mut writer, event).is_err() {
                dropped.fetch_add(1, Ordering::Relaxed);
            }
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
    fn full_queue_does_not_block_and_is_counted() {
        let (sender, receiver) = bounded_channel(1);
        let dropped = Arc::new(AtomicU64::new(0));
        let sink = ObservationSink {
            sender,
            dropped: Arc::clone(&dropped),
        };
        sink.record(Observation::new(context("/first"), None, 64));
        sink.record(Observation::new(context("/second"), None, 64));
        assert_eq!(dropped.load(Ordering::Relaxed), 1);
        assert!(
            matches!(receiver.try_recv().unwrap(), Event::Decision(event) if event.path == "/first")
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
        let sink =
            ObservationSink::start(4, Duration::from_millis(10), Shared(Arc::clone(&output)))
                .unwrap();
        sink.dropped.fetch_add(3, Ordering::Relaxed);
        sink.record(Observation::new(context("/mod"), None, 64));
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
