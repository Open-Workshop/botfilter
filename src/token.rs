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
const SESSION_AAD: &[u8] = b"botfilter/session/v1";
const MAX_TOKEN_LEN: usize = 16_384;

#[derive(Serialize, Deserialize)]
struct Ticket {
    issued: u64,
    user_agent: [u8; 32],
    answer: Answer,
    altcha: Challenge,
}

#[derive(Serialize, Deserialize)]
struct Session {
    issued: u64,
    user_agent: [u8; 32],
}

#[derive(Clone)]
pub struct Tokens {
    cipher: XChaCha20Poly1305,
    altcha_secret: String,
    challenge_ttl: u64,
    session_ttl: u64,
    altcha_cost: u32,
    altcha_key_prefix: String,
}

impl Tokens {
    pub fn new(
        key: &[u8; 32],
        challenge_ttl: u64,
        session_ttl: u64,
        altcha_cost: u32,
        altcha_key_prefix: String,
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
        })
    }

    /// Returns an opaque ticket and the public ALTCHA challenge.
    pub fn challenge(
        &self,
        user_agent: &str,
        answer: Answer,
        now: u64,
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
        };
        Ok((self.seal(&ticket, CHALLENGE_AAD)?, altcha))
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
        let ticket: Ticket = self.open(token, CHALLENGE_AAD)?;
        check_time(ticket.issued, now, self.challenge_ttl)?;
        ensure!(
            bool::from(ticket.user_agent.ct_eq(&hash_ua(user_agent))),
            "user agent mismatch"
        );
        ensure!(ticket.answer.verify(points, 0), "invalid CAPTCHA answer");
        ensure!(
            verify_solution(VerifySolutionOptions::new(
                &ticket.altcha,
                solution,
                &self.altcha_secret
            ))?
            .verified,
            "invalid ALTCHA solution"
        );
        self.seal(
            &Session {
                issued: now,
                user_agent: hash_ua(user_agent),
            },
            SESSION_AAD,
        )
    }

    pub fn valid_session(&self, token: &str, user_agent: &str, now: u64) -> bool {
        self.open::<Session>(token, SESSION_AAD)
            .is_ok_and(|session| {
                check_time(session.issued, now, self.session_ttl).is_ok()
                    && bool::from(session.user_agent.ct_eq(&hash_ua(user_agent)))
            })
    }

    fn seal<T: Serialize>(&self, data: &T, aad: &[u8]) -> anyhow::Result<String> {
        let plain = serde_json::to_vec(data)?;
        let mut nonce = [0u8; 24];
        OsRng
            .try_fill_bytes(&mut nonce)
            .context("secure random source unavailable")?;
        let encrypted = self
            .cipher
            .encrypt(XNonce::from_slice(&nonce), Payload { msg: &plain, aad })
            .map_err(|_| anyhow::anyhow!("token encryption failed"))?;
        let mut bytes = nonce.to_vec();
        bytes.extend(encrypted);
        Ok(URL_SAFE_NO_PAD.encode(bytes))
    }

    fn open<T: DeserializeOwned>(&self, encoded: &str, aad: &[u8]) -> anyhow::Result<T> {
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
        Ok(serde_json::from_slice(&plain)?)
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
    fn challenge_requires_both_answers_and_sessions_are_bounded_and_bound_to_ua() {
        let symbols = click::Symbols::Text {
            labels: "ABCDEFGHJKLM".chars().map(|c| c.to_string()).collect(),
            fonts: vec![click::Font::bundled().unwrap()],
        };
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
        let tokens = Tokens::new(&[5; 32], 60, 300, 1, "0".into()).unwrap();
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let (ticket, challenge) = tokens.challenge("browser", answer, now).unwrap();
        let solution = altcha::solve_challenge(altcha::SolveChallengeOptions::new(&challenge))
            .unwrap()
            .unwrap();
        assert!(
            tokens
                .verify(&ticket, "browser", &[], &solution, now)
                .is_err()
        );
        assert!(
            tokens
                .verify(&ticket, "other", &points, &solution, now)
                .is_err()
        );
        let session = tokens
            .verify(&ticket, "browser", &points, &solution, now)
            .unwrap();
        assert!(tokens.valid_session(&session, "browser", now + 299));
        assert!(!tokens.valid_session(&session, "browser", now + 300));
        assert!(!tokens.valid_session(&session, "other", now));
        assert!(!tokens.valid_session(&ticket, "browser", now));
        let mut damaged = session.into_bytes();
        damaged[10] = if damaged[10] == b'A' { b'B' } else { b'A' };
        assert!(!tokens.valid_session(std::str::from_utf8(&damaged).unwrap(), "browser", now));
        assert!(
            tokens
                .verify(&ticket, "browser", &points, &solution, now + 60)
                .is_err()
        );
    }
}
