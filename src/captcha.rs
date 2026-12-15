//! Prepares image puzzles on bounded background workers, never on a request.

use std::thread;

use anyhow::{Context, ensure};
use caprs::click::{self, Answer};
use crossbeam_channel::{Receiver, bounded};

/// Answer must remain private: include it only in an authenticated encrypted token.
pub struct PreparedCaptcha {
    pub image_data_url: String,
    pub prompt_data_url: String,
    pub answer: Answer,
}

pub struct CaptchaPool {
    receiver: Receiver<PreparedCaptcha>,
}

impl CaptchaPool {
    pub fn validate(labels: &[String]) -> anyhow::Result<()> {
        let symbols = click::Symbols::Text {
            labels: labels.to_vec(),
            fonts: vec![click::Font::bundled()?],
        };
        click::Captcha::new(click::Options::default(), symbols)?;
        Ok(())
    }

    /// Create after the NGINX worker has forked, never in the master process.
    pub fn start(capacity: usize, workers: usize, labels: Vec<String>) -> anyhow::Result<Self> {
        ensure!(
            (1..=1024).contains(&capacity),
            "invalid CAPTCHA pool capacity"
        );
        ensure!((1..=16).contains(&workers), "invalid CAPTCHA worker count");
        let symbols = click::Symbols::Text {
            labels,
            fonts: vec![click::Font::bundled()?],
        };
        // Validate configuration before any worker is started.
        click::Captcha::new(click::Options::default(), symbols.clone())?;
        let (sender, receiver) = bounded(capacity);
        for index in 0..workers {
            let sender = sender.clone();
            let generator = click::Captcha::new(click::Options::default(), symbols.clone())?;
            thread::Builder::new()
                .name(format!("botfilter-captcha-{index}"))
                .spawn(move || {
                    loop {
                        let result = generator.generate().map_err(anyhow::Error::from).and_then(
                            |challenge| {
                                let (images, answer) = challenge.into_parts();
                                Ok(PreparedCaptcha {
                                    image_data_url: images.master().to_data_url()?,
                                    prompt_data_url: images.prompt().to_data_url()?,
                                    answer,
                                })
                            },
                        );
                        // Fail closed on generation errors rather than spin and burn CPU.
                        let Ok(prepared) = result else { break };
                        if sender.send(prepared).is_err() {
                            break;
                        }
                    }
                })
                .context("start CAPTCHA worker")?;
        }
        drop(sender);
        Ok(Self { receiver })
    }

    /// Empty means return a temporary error; the hot path never generates one.
    pub fn try_take(&self) -> Option<PreparedCaptcha> {
        self.receiver.try_recv().ok()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        thread,
        time::{Duration, Instant},
    };

    #[test]
    fn prepares_once_and_checks_expected_clicks() {
        let labels = "ABCDEFGHJKLM".chars().map(|c| c.to_string()).collect();
        let pool = CaptchaPool::start(1, 1, labels).unwrap();
        let deadline = Instant::now() + Duration::from_secs(10);
        let prepared = loop {
            if let Some(item) = pool.try_take() {
                break item;
            }
            assert!(Instant::now() < deadline, "CAPTCHA generation timed out");
            thread::sleep(Duration::from_millis(10));
        };
        assert!(prepared.image_data_url.starts_with("data:image/"));
        assert!(
            prepared
                .prompt_data_url
                .starts_with("data:image/png;base64,")
        );
        let clicks: Vec<_> = prepared
            .answer
            .targets()
            .iter()
            .map(|target| target.bounds().origin)
            .collect();
        assert!(prepared.answer.verify(&clicks, 0));
        assert!(!prepared.answer.verify(&[], 0));
    }
}
