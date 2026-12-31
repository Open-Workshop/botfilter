//! Simple local diagnostic, not a production capacity estimate.
use botfilter::{
    fingerprint::{self, HintMatch},
    geo::GeoDb,
    policy::{CrawlerStatus, Policy, Request},
};
use std::{hint::black_box, path::Path, time::Instant};

fn measure(mut callback: impl FnMut(), label: &str) {
    let runs = 500_000u32;
    let now = Instant::now();
    for _ in 0..runs {
        callback();
    }
    println!(
        "{label}: {:.1} ns per call",
        now.elapsed().as_nanos() as f64 / f64::from(runs)
    );
}

fn main() {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures");
    let geo = GeoDb::open(
        &dir.join("GeoIP2-City-Test.mmdb"),
        &dir.join("GeoLite2-ASN-Test.mmdb"),
    )
    .unwrap();
    let ip = "127.0.0.1".parse().unwrap();
    let policy = Policy::new("return function(r) if r.client_hint == 'mismatch' or r.http_headers == 'mismatch' then return {action='challenge', reason='risk'} end return {action='allow', reason='ok'} end", 2_000_000, 50_000, vec!["/api".into()]).unwrap();
    let names = [
        "host",
        "user-agent",
        "accept",
        "accept-language",
        "sec-fetch-mode",
        "sec-fetch-site",
    ];
    let req = Request {
        ip,
        path: "/bench",
        method: "GET",
        user_agent: "Firefox/140.0",
        http_version: "HTTP/1.1",
        fingerprint: fingerprint::assess("Firefox/140.0", None),
        http_headers: HintMatch::Unknown,
        header_names: &names,
        header_names_truncated: false,
        country: None,
        asn: None,
        direct: false,
        website: true,
        crawler: CrawlerStatus::NotClaimed,
        has_valid_session: false,
    };
    measure(
        || {
            black_box(geo.lookup(black_box(ip)).unwrap());
        },
        "geo and ASN",
    );
    measure(
        || {
            black_box(policy.decide(black_box(&req)).unwrap());
        },
        "Lua policy",
    );
    measure(
        || {
            black_box(fingerprint::assess(black_box("Firefox/140.0"), None));
        },
        "UA and hints",
    );
}
