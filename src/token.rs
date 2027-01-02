//! Authenticated encrypted challenge and short-lived browser session tokens.

use altcha::{
    Challenge, CreateChallengeOptions, Solution, VerifySolutionOptions, create_challenge,
    verify_solution,
};
use anyhow::{Context, bail, ensure};
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use caprs::{Point, click::Answer};
use chacha20poly1305::{
    XChaCha20Poly1305, XNonce,
    aead::{Aead, KeyInit, Payload},
};
use rand::{TryRngCore, rngs::OsRng};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;

const CHALLENGE_AAD: &[u8] = b"botfilter/challenge/v1";
const SESSION_AAD: &[u8] = b"botfilter/session/v2";
const REDIRECT_AAD: &[u8] = b"botfilter/redirect/v1";
const FLOW_AAD: &[u8] = b"botfilter/flow/v1";
const BROWSER_CHECK_AAD: &[u8] = b"botfilter/browser-check/v1";
const BROWSER_RESULT_AAD: &[u8] = b"botfilter/browser-result/v1";
const BACKGROUND_AAD: &[u8] = b"botfilter/background/v1";
pub const BACKGROUND_SECONDS: u64 = 300;
const MAX_TOKEN_LEN: usize = 16_384;
const MAX_CAPTCHA_ATTEMPTS: u8 = 3;

/// Internal diagnostics. The HTTP response is identical for every failure.
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum TicketError {
    #[error("invalid ticket")]
    Invalid,
    #[error("challenge instance mismatch")]
    Instance,
    #[error("invalid ticket time")]
    Time,
    #[error("user agent mismatch")]
    UserAgent,
}

impl TicketError {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Invalid => "invalid_ticket",
            Self::Instance => "wrong_instance",
            Self::Time => "ticket_time",
            Self::UserAgent => "changed_user_agent",
        }
    }
}

/// Only an ordinary selection mistake earns a fresh puzzle.
#[derive(Debug, thiserror::Error)]
#[error("incorrect CAPTCHA selection")]
pub struct IncorrectSelection;

#[derive(Serialize, Deserialize)]
struct Ticket {
    issued: u64,
    user_agent: [u8; 32],
    answer: Answer,
    altcha: Challenge,
    flow: Option<FlowContext>,
}

/// A random correlation identifier and the original policy decision. The
/// encoded form is encrypted, authenticated and bound to the browser UA.
#[derive(Clone, Debug, Serialize, Deserialize, Eq, PartialEq)]
pub struct FlowContext {
    pub id: String,
    pub reason: String,
    pub origin_host: String,
    pub origin_method: String,
    pub issued: u64,
    user_agent: [u8; 32],
    pub browser_check: BrowserCheckContext,
    /// Only a rejected, authenticated answer can advance this counter.
    pub captcha_attempt: u8,
}

impl FlowContext {
    pub fn next_attempt(&self) -> Option<Self> {
        (self.captcha_attempt < MAX_CAPTCHA_ATTEMPTS - 1).then(|| Self {
            captcha_attempt: self.captcha_attempt + 1,
            ..self.clone()
        })
    }
}

/// Only an automatic check may grant a session without a completed puzzle.
/// This value travels in the authenticated ticket, never in the browser's signals.
#[derive(Clone, Copy, Debug, Default, Serialize, Deserialize, Eq, PartialEq)]
pub enum BrowserGate {
    #[default]
    None,
    Automatic,
    BeforeCaptcha,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize, Eq, PartialEq)]
pub struct BrowserCheckContext {
    pub gate: BrowserGate,
    pub country: Option<String>,
    pub asn: Option<u32>,
    pub direct: bool,
}

#[derive(Serialize, Deserialize)]
struct BrowserTicket {
    flow: FlowContext,
    issuer_host: String,
}

#[derive(Serialize, Deserialize)]
struct BrowserResult {
    flow: FlowContext,
    signals: crate::policy::BrowserCheckSignals,
}

/// This token can require additional checks, but can never grant a session.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub enum BackgroundState {
    Pending,
    Challenge,
    Denied,
}

#[derive(Serialize, Deserialize)]
pub struct BackgroundCheck {
    pub flow: FlowContext,
    pub state: BackgroundState,
}

impl BackgroundCheck {
    pub fn timed_out(&self, now: u64) -> bool {
        self.state == BackgroundState::Pending
            && now.saturating_sub(self.flow.issued) >= BACKGROUND_SECONDS
    }
}

pub struct RedirectGrant {
    pub destination: String,
    pub flow: Option<FlowContext>,
}

#[derive(Serialize, Deserialize)]
struct RedirectTicket {
    issued: u64,
    user_agent: [u8; 32],
    destination: String,
    flow: Option<FlowContext>,
}

#[derive(Clone)]
pub struct Tokens {
    cipher: XChaCha20Poly1305,
    altcha_secret: String,
    challenge_ttl: u64,
    session_ttl: u64,
    altcha_cost: u32,
    altcha_key_prefix: String,
    challenge_instance: [u8; 32],
}

impl Tokens {
    pub fn new(
        key: &[u8; 32],
        challenge_ttl: u64,
        session_ttl: u64,
        altcha_cost: u32,
        altcha_key_prefix: String,
        challenge_instance: [u8; 32],
    ) -> anyhow::Result<Self> {
        ensure!(
            (1..=3600).contains(&challenge_ttl) && (1..=3600).contains(&session_ttl),
            "invalid token lifetime"
        );
        ensure!(
            (1..=1_000_000).contains(&altcha_cost),
            "invalid ALTCHA cost"
        );
        ensure!(
            (1..=4).contains(&altcha_key_prefix.len())
                && altcha_key_prefix.bytes().all(|c| c.is_ascii_hexdigit()),
            "invalid ALTCHA prefix"
        );
        let secret = Sha256::new()
            .chain_update(b"botfilter/altcha/v1")
            .chain_update(key)
            .finalize();
        let altcha_secret = URL_SAFE_NO_PAD.encode(secret);
        Ok(Self {
            cipher: XChaCha20Poly1305::new(key.into()),
            altcha_secret,
            challenge_ttl,
            session_ttl,
            altcha_cost,
            altcha_key_prefix,
            challenge_instance,
        })
    }

    /// Returns an opaque ticket and the public ALTCHA challenge.
    pub fn challenge(
        &self,
        user_agent: &str,
        answer: Answer,
        now: u64,
        flow: Option<FlowContext>,
    ) -> anyhow::Result<(String, Challenge)> {
        let expires_at = i64::try_from(
            now.checked_add(self.challenge_ttl)
                .context("expiry overflow")?,
        )?;
        let options = CreateChallengeOptions {
            algorithm: "PBKDF2/SHA-256".into(),
            cost: self.altcha_cost,
            key_prefix: self.altcha_key_prefix.clone(),
            expires_at: Some(expires_at),
            hmac_signature_secret: Some(self.altcha_secret.clone()),
            ..Default::default()
        };
        let altcha = create_challenge(options)?;
        let ticket = Ticket {
            issued: now,
            user_agent: hash_ua(user_agent),
            answer,
            altcha: altcha.clone(),
            flow,
        };
        let aad = [CHALLENGE_AAD, self.challenge_instance.as_slice()].concat();
        let sealed = self.seal(&ticket, &aad)?;
        let mut bytes = self.challenge_instance.to_vec();
        bytes.extend(URL_SAFE_NO_PAD.decode(sealed)?);
        Ok((URL_SAFE_NO_PAD.encode(bytes), altcha))
    }

    /// Verifies both components before returning a browser-session token.
    pub fn verify(
        &self,
        token: &str,
        user_agent: &str,
        points: &[Point],
        solution: &Solution,
        now: u64,
    ) -> anyhow::Result<String> {
        let ticket = self.read_ticket(token, user_agent, now)?;
        ensure!(
            verify_solution(VerifySolutionOptions::new(
                &ticket.altcha,
                solution,
                &self.altcha_secret
            ))?
            .verified,
            "invalid ALTCHA solution"
        );
        if !ticket.answer.verify(points, 0) {
            return Err(IncorrectSelection.into());
        }
        self.issue_session(user_agent, now)
    }

    fn read_ticket(&self, token: &str, user_agent: &str, now: u64) -> Result<Ticket, TicketError> {
        if token.len() > MAX_TOKEN_LEN {
            return Err(TicketError::Invalid);
        }
        let bytes = URL_SAFE_NO_PAD
            .decode(token)
            .map_err(|_| TicketError::Invalid)?;
        if bytes.len() < 32 + 24 + 16 {
            return Err(TicketError::Invalid);
        }
        if !bool::from(self.challenge_instance.ct_eq(&bytes[..32])) {
            return Err(TicketError::Instance);
        }
        let aad = [CHALLENGE_AAD, self.challenge_instance.as_slice()].concat();
        let ticket: Ticket = self
            .open(&URL_SAFE_NO_PAD.encode(&bytes[32..]), &aad)
            .map_err(|_| TicketError::Invalid)?;
        check_time(ticket.issued, now, self.challenge_ttl).map_err(|_| TicketError::Time)?;
        if !bool::from(ticket.user_agent.ct_eq(&hash_ua(user_agent))) {
            return Err(TicketError::UserAgent);
        }
        Ok(ticket)
    }

    pub fn ticket_flow(
        &self,
        token: &str,
        user_agent: &str,
        now: u64,
    ) -> Result<Option<FlowContext>, TicketError> {
        Ok(self.read_ticket(token, user_agent, now)?.flow)
    }

    pub fn new_flow(
        &self,
        reason: &str,
        host: &str,
        method: &str,
        user_agent: &str,
        now: u64,
        browser_check: BrowserCheckContext,
    ) -> anyhow::Result<FlowContext> {
        ensure!(
            !reason.is_empty() && reason.len() <= 128 && reason.is_ascii(),
            "invalid flow reason"
        );
        ensure!(
            !host.is_empty() && host.len() <= 253 && host.is_ascii(),
            "invalid flow host"
        );
        ensure!(
            !method.is_empty()
                && method.len() <= 16
                && method.bytes().all(|c| c.is_ascii_uppercase()),
            "invalid flow method"
        );
        let mut id = [0u8; 16];
        OsRng
            .try_fill_bytes(&mut id)
            .context("secure random source unavailable")?;
        Ok(FlowContext {
            captcha_attempt: 0,
            id: URL_SAFE_NO_PAD.encode(id),
            reason: reason.into(),
            origin_host: host.into(),
            origin_method: method.into(),
            issued: now,
            user_agent: hash_ua(user_agent),
            browser_check,
        })
    }

    pub fn seal_flow(&self, flow: &FlowContext) -> anyhow::Result<String> {
        self.seal(flow, FLOW_AAD)
    }

    pub fn open_flow(
        &self,
        token: &str,
        user_agent: &str,
        now: u64,
    ) -> anyhow::Result<FlowContext> {
        let flow: FlowContext = self.open(token, FLOW_AAD)?;
        check_time(flow.issued, now, self.challenge_ttl)?;
        ensure!(
            bool::from(flow.user_agent.ct_eq(&hash_ua(user_agent))),
            "user agent mismatch"
        );
        Ok(flow)
    }

    pub fn seal_browser_check(
        &self,
        flow: &FlowContext,
        issuer_host: &str,
    ) -> anyhow::Result<String> {
        ensure!(
            flow.browser_check.gate != BrowserGate::None,
            "not a browser check"
        );
        let aad = [BROWSER_CHECK_AAD, self.challenge_instance.as_slice()].concat();
        self.seal(
            &BrowserTicket {
                flow: flow.clone(),
                issuer_host: issuer_host.into(),
            },
            &aad,
        )
    }

    pub fn open_browser_check(
        &self,
        ticket: &str,
        host: &str,
        user_agent: &str,
        now: u64,
    ) -> anyhow::Result<FlowContext> {
        let aad = [BROWSER_CHECK_AAD, self.challenge_instance.as_slice()].concat();
        let ticket: BrowserTicket = self.open(ticket, &aad)?;
        ensure!(ticket.issuer_host == host, "browser check host mismatch");
        self.validate_browser_flow(ticket.flow, user_agent, now)
    }

    pub fn seal_browser_result(
        &self,
        flow: &FlowContext,
        signals: &crate::policy::BrowserCheckSignals,
    ) -> anyhow::Result<String> {
        ensure!(
            flow.browser_check.gate != BrowserGate::None,
            "not a browser check"
        );
        self.seal(
            &BrowserResult {
                flow: flow.clone(),
                signals: signals.clone(),
            },
            BROWSER_RESULT_AAD,
        )
    }

    pub fn open_browser_result(
        &self,
        token: &str,
        user_agent: &str,
        now: u64,
    ) -> anyhow::Result<FlowContext> {
        let result: BrowserResult = self.open(token, BROWSER_RESULT_AAD)?;
        self.validate_browser_flow(result.flow, user_agent, now)
    }

    fn validate_browser_flow(
        &self,
        flow: FlowContext,
        user_agent: &str,
        now: u64,
    ) -> anyhow::Result<FlowContext> {
        check_time(flow.issued, now, self.challenge_ttl)?;
        ensure!(
            flow.browser_check.gate != BrowserGate::None,
            "not a browser check"
        );
        ensure!(
            bool::from(flow.user_agent.ct_eq(&hash_ua(user_agent))),
            "user agent mismatch"
        );
        Ok(flow)
    }

    pub fn seal_background(&self, check: &BackgroundCheck) -> anyhow::Result<String> {
        self.seal(check, BACKGROUND_AAD)
    }

    pub fn open_background(
        &self,
        token: &str,
        user_agent: &str,
        now: u64,
    ) -> anyhow::Result<BackgroundCheck> {
        // Keep the original deadline even after expiry. Only success replaces
        // this marker with a session. Reloads cannot restart the grace period.
        let check: BackgroundCheck = self.open(token, BACKGROUND_AAD)?;
        ensure!(check.flow.issued <= now, "future background check");
        ensure!(
            bool::from(check.flow.user_agent.ct_eq(&hash_ua(user_agent))),
            "user agent mismatch"
        );
        Ok(check)
    }

    pub fn valid_session(&self, token: &str, user_agent: &str, now: u64) -> bool {
        self.session_bounds(token, user_agent, now).is_some()
    }

    pub fn session_bounds(&self, token: &str, user_agent: &str, now: u64) -> Option<(u64, u64)> {
        if token.len() != 107 {
            return None;
        }
        let session = self.open_bytes(token, SESSION_AAD).ok()?;
        if session.len() != 40 {
            return None;
        }
        let issued = u64::from_be_bytes(session[..8].try_into().ok()?);
        if check_time(issued, now, self.session_ttl).is_err()
            || !bool::from(session[8..].ct_eq(&hash_ua(user_agent)))
        {
            return None;
        }
        Some((issued, issued.checked_add(self.session_ttl)?))
    }

    pub fn issue_session(&self, user_agent: &str, now: u64) -> anyhow::Result<String> {
        let mut data = [0u8; 40];
        data[..8].copy_from_slice(&now.to_be_bytes());
        data[8..].copy_from_slice(&hash_ua(user_agent));
        self.seal_bytes(&data, SESSION_AAD)
    }

    pub fn redirect_ticket(
        &self,
        destination: &str,
        user_agent: &str,
        now: u64,
        flow: Option<FlowContext>,
    ) -> anyhow::Result<String> {
        ensure!(
            destination.len() <= 8192,
            "redirect destination is too long"
        );
        self.seal(
            &RedirectTicket {
                issued: now,
                user_agent: hash_ua(user_agent),
                destination: destination.into(),
                flow,
            },
            REDIRECT_AAD,
        )
    }

    pub fn resolve_redirect(
        &self,
        token: &str,
        user_agent: &str,
        now: u64,
        allowed_origins: &[String],
    ) -> anyhow::Result<RedirectGrant> {
        let ticket: RedirectTicket = self.open(token, REDIRECT_AAD)?;
        check_time(ticket.issued, now, self.challenge_ttl)?;
        ensure!(
            bool::from(ticket.user_agent.ct_eq(&hash_ua(user_agent))),
            "user agent mismatch"
        );
        let target = url::Url::parse(&ticket.destination)?;
        ensure!(
            target.scheme() == "https"
                && target.username().is_empty()
                && target.password().is_none()
                && target.fragment().is_none(),
            "invalid redirect destination"
        );
        ensure!(
            allowed_origins
                .iter()
                .filter_map(|origin| crate::config::parse_origin(origin).ok())
                .any(|origin| origin.origin() == target.origin()),
            "redirect origin is not allowed"
        );
        Ok(RedirectGrant {
            destination: target.to_string(),
            flow: ticket.flow,
        })
    }

    fn seal<T: Serialize>(&self, data: &T, aad: &[u8]) -> anyhow::Result<String> {
        let plain = serde_json::to_vec(data)?;
        self.seal_bytes(&plain, aad)
    }

    fn seal_bytes(&self, plain: &[u8], aad: &[u8]) -> anyhow::Result<String> {
        let mut nonce = [0u8; 24];
        OsRng
            .try_fill_bytes(&mut nonce)
            .context("secure random source unavailable")?;
        let encrypted = self
            .cipher
            .encrypt(XNonce::from_slice(&nonce), Payload { msg: plain, aad })
            .map_err(|_| anyhow::anyhow!("token encryption failed"))?;
        let mut bytes = nonce.to_vec();
        bytes.extend(encrypted);
        Ok(URL_SAFE_NO_PAD.encode(bytes))
    }

    fn open<T: DeserializeOwned>(&self, encoded: &str, aad: &[u8]) -> anyhow::Result<T> {
        Ok(serde_json::from_slice(&self.open_bytes(encoded, aad)?)?)
    }

    fn open_bytes(&self, encoded: &str, aad: &[u8]) -> anyhow::Result<Vec<u8>> {
        ensure!(encoded.len() <= MAX_TOKEN_LEN, "token too large");
        let bytes = URL_SAFE_NO_PAD.decode(encoded)?;
        ensure!(bytes.len() >= 24 + 16, "short token");
        let plain = self
            .cipher
            .decrypt(
                XNonce::from_slice(&bytes[..24]),
                Payload {
                    msg: &bytes[24..],
                    aad,
                },
            )
            .map_err(|_| anyhow::anyhow!("invalid token"))?;
        Ok(plain)
    }
}

fn hash_ua(ua: &str) -> [u8; 32] {
    Sha256::digest(ua.as_bytes()).into()
}

fn check_time(issued: u64, now: u64, ttl: u64) -> anyhow::Result<()> {
    let Some(age) = now.checked_sub(issued) else {
        bail!("token issued in future")
    };
    ensure!(age < ttl, "token expired");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use caprs::click;

    #[test]
    fn background_marker_is_not_a_pass_and_does_not_expire_into_a_new_grace_period() {
        let tokens = Tokens::new(&[8; 32], 60, 3600, 1, "0".into(), [1; 32]).unwrap();
        let flow = tokens
            .new_flow(
                "background",
                "site.test",
                "GET",
                "browser",
                100,
                BrowserCheckContext::default(),
            )
            .unwrap();
        let marker = BackgroundCheck {
            flow,
            state: BackgroundState::Pending,
        };
        let token = tokens.seal_background(&marker).unwrap();
        assert!(!tokens.valid_session(&token, "browser", 100));
        assert!(tokens.open_flow(&token, "browser", 100).is_err());
        assert!(tokens.open_background(&token, "other", 100).is_err());
        assert!(tokens.open_background(&token, "browser", 99).is_err());
        assert!(
            !tokens
                .open_background(&token, "browser", 399)
                .unwrap()
                .timed_out(399)
        );
        for now in [400, 401, 100000] {
            assert!(
                tokens
                    .open_background(&token, "browser", now)
                    .unwrap()
                    .timed_out(now)
            );
        }
        let session = tokens.issue_session("browser", 110).unwrap();
        assert!(tokens.open_background(&session, "browser", 110).is_err());
    }

    #[test]
    fn challenge_requires_both_answers_and_sessions_are_bounded_and_bound_to_ua() {
        let symbols = crate::pictograms::symbols(&mut rand::rng());
        let (_, answer) = click::Captcha::new(click::Options::default(), symbols)
            .unwrap()
            .generate()
            .unwrap()
            .into_parts();
        let points: Vec<_> = answer
            .targets()
            .iter()
            .map(|target| target.bounds().origin)
            .collect();
        let tokens = Tokens::new(&[5; 32], 60, 300, 1, "0".into(), [1; 32]).unwrap();
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let flow = tokens
            .new_flow(
                "risk",
                "example.test",
                "GET",
                "browser",
                now,
                BrowserCheckContext::default(),
            )
            .unwrap();
        let encoded_flow = tokens.seal_flow(&flow).unwrap();
        assert_eq!(
            tokens.open_flow(&encoded_flow, "browser", now).unwrap(),
            flow
        );
        assert!(tokens.open_flow(&encoded_flow, "other", now).is_err());
        assert!(
            tokens
                .open_flow(&encoded_flow, "browser", now + 60)
                .is_err()
        );
        let (ticket, challenge) = tokens
            .challenge("browser", answer, now, Some(flow.clone()))
            .unwrap();
        assert_eq!(
            tokens.ticket_flow(&ticket, "browser", now).unwrap(),
            Some(flow)
        );
        assert_eq!(
            tokens.ticket_flow(&ticket, "other", now),
            Err(TicketError::UserAgent)
        );
        assert_eq!(
            tokens.ticket_flow(&ticket, "browser", now + 60),
            Err(TicketError::Time)
        );
        assert_eq!(
            tokens.ticket_flow("bad", "browser", now),
            Err(TicketError::Invalid)
        );
        let solution = altcha::solve_challenge(altcha::SolveChallengeOptions::new(&challenge))
            .unwrap()
            .unwrap();
        assert!(
            tokens
                .verify(&ticket, "browser", &[], &solution, now)
                .unwrap_err()
                .is::<IncorrectSelection>()
        );
        assert!(
            tokens
                .verify(&ticket, "other", &points, &solution, now)
                .is_err()
        );
        let session = tokens
            .verify(&ticket, "browser", &points, &solution, now)
            .unwrap();
        assert_eq!(session.len(), 107);
        assert!(tokens.valid_session(&session, "browser", now + 299));
        assert!(!tokens.valid_session(&session, "browser", now + 300));
        assert!(!tokens.valid_session(&session, "other", now));
        assert!(!tokens.valid_session(&ticket, "browser", now));
        let restarted = Tokens::new(&[5; 32], 60, 300, 1, "0".into(), [2; 32]).unwrap();
        assert!(restarted.valid_session(&session, "browser", now));
        assert!(
            restarted
                .verify(&ticket, "browser", &points, &solution, now)
                .is_err()
        );
        let mut damaged = session.into_bytes();
        damaged[10] = if damaged[10] == b'A' { b'B' } else { b'A' };
        assert!(!tokens.valid_session(std::str::from_utf8(&damaged).unwrap(), "browser", now));
        assert!(
            tokens
                .verify(&ticket, "browser", &points, &solution, now + 60)
                .is_err()
        );
    }

    #[test]
    fn redirect_is_bound_to_agent_expiry_and_allowed_origin() {
        let tokens = Tokens::new(&[8; 32], 60, 300, 1, "0".into(), [1; 32]).unwrap();
        let flow = tokens
            .new_flow(
                "country_cn",
                "storage.example.test",
                "GET",
                "browser",
                100,
                BrowserCheckContext::default(),
            )
            .unwrap();
        let ticket = tokens
            .redirect_ticket(
                "https://storage.example.test/file?a=1",
                "browser",
                100,
                Some(flow.clone()),
            )
            .unwrap();
        let allowed = vec!["https://storage.example.test".into()];
        let grant = tokens
            .resolve_redirect(&ticket, "browser", 101, &allowed)
            .unwrap();
        assert_eq!(grant.destination, "https://storage.example.test/file?a=1");
        assert_eq!(grant.flow, Some(flow));
        assert!(
            tokens
                .resolve_redirect(&ticket, "other", 101, &allowed)
                .is_err()
        );
        assert!(
            tokens
                .resolve_redirect(&ticket, "browser", 160, &allowed)
                .is_err()
        );
        assert!(
            tokens
                .resolve_redirect(
                    &ticket,
                    "browser",
                    101,
                    &["https://evil.example.test".into()]
                )
                .is_err()
        );
        let bad = tokens
            .redirect_ticket(
                "https://storage.example.test@evil.example.test/file",
                "browser",
                100,
                None,
            )
            .unwrap();
        assert!(
            tokens
                .resolve_redirect(&bad, "browser", 101, &allowed)
                .is_err()
        );
    }

    #[test]
    fn browser_check_cookies_and_tickets_have_separate_purposes() {
        let tokens = Tokens::new(&[8; 32], 60, 300, 1, "0".into(), [1; 32]).unwrap();
        let mut flow = tokens
            .new_flow(
                "risk",
                "site.test",
                "GET",
                "browser",
                100,
                BrowserCheckContext::default(),
            )
            .unwrap();
        assert!(tokens.seal_browser_check(&flow, "issuer.test").is_err());
        flow.browser_check = BrowserCheckContext {
            gate: BrowserGate::Automatic,
            country: Some("CN".into()),
            asn: None,
            direct: true,
        };
        let ticket = tokens.seal_browser_check(&flow, "issuer.test").unwrap();
        assert_eq!(
            tokens
                .open_browser_check(&ticket, "issuer.test", "browser", 101)
                .unwrap(),
            flow
        );
        assert!(
            tokens
                .open_browser_check(&ticket, "other.test", "browser", 101)
                .is_err()
        );
        assert!(
            tokens
                .open_browser_check(&ticket, "issuer.test", "other", 101)
                .is_err()
        );
        assert!(
            tokens
                .open_browser_check(&ticket, "issuer.test", "browser", 160)
                .is_err()
        );
        let signals = crate::policy::BrowserCheckSignals {
            webdriver: false,
            languages: 1,
            screen_width: 1600,
            screen_height: 1600,
        };
        let result = tokens.seal_browser_result(&flow, &signals).unwrap();
        assert_eq!(
            tokens.open_browser_result(&result, "browser", 101).unwrap(),
            flow
        );
        assert!(!tokens.valid_session(&result, "browser", 101));
        assert!(
            tokens
                .open_browser_check(&result, "issuer.test", "browser", 101)
                .is_err()
        );
        assert!(tokens.open_browser_result(&ticket, "browser", 101).is_err());
    }
}
