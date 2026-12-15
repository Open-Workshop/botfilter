//! Prepares image puzzles on bounded background workers, never on a request.

use std::thread;

use anyhow::{Context, ensure};
use caprs::click::{self, Answer};
use crossbeam_channel::{Receiver, bounded};
use serde::Deserialize;

/// Layout and difficulty are explicit so operators can tune generation cost.
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CaptchaLayout {
    pub image_size: [u32; 2],
    pub hint_size: [u32; 2],
    pub symbol_count: [u32; 2],
    pub prompt_count: [u32; 2],
    pub symbol_size: [u32; 2],
    pub hint_symbol_size: [u32; 2],
}

impl CaptchaLayout {
    fn options(&self) -> anyhow::Result<click::Options> {
        for size in [self.image_size, self.hint_size] {
            ensure!(
                (32..=1024).contains(&size[0]) && (32..=1024).contains(&size[1]),
                "invalid CAPTCHA image dimensions"
            );
        }
        for range in [self.symbol_count, self.prompt_count] {
            ensure!(
                range[0] >= 1 && range[0] <= range[1] && range[1] <= 16,
                "invalid CAPTCHA symbol count"
            );
        }
        ensure!(
            self.prompt_count[1] <= self.symbol_count[0],
            "prompt count exceeds available symbols"
        );
        for range in [self.symbol_size, self.hint_symbol_size] {
            ensure!(
                range[0] >= 8 && range[0] <= range[1] && range[1] <= 128,
                "invalid CAPTCHA symbol size"
            );
        }
        // caprs marks Options non-exhaustive, so start with its visual style
        // and override every operational layout and difficulty parameter.
        let mut options = click::Options::default();
        options.image_size = caprs::Size::new(self.image_size[0], self.image_size[1]);
        options.thumbnail_size = caprs::Size::new(self.hint_size[0], self.hint_size[1]);
        options.symbol_count = self.symbol_count[0]..=self.symbol_count[1];
        options.prompt = click::Prompt::Subset(self.prompt_count[0]..=self.prompt_count[1]);
        options.symbol_size = self.symbol_size[0]..=self.symbol_size[1];
        options.thumbnail_symbol_size = self.hint_symbol_size[0]..=self.hint_symbol_size[1];
        Ok(options)
    }
}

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
    pub fn validate(labels: &[String], layout: &CaptchaLayout) -> anyhow::Result<()> {
        let symbols = click::Symbols::Text {
            labels: labels.to_vec(),
            fonts: vec![click::Font::bundled()?],
        };
        click::Captcha::new(layout.options()?, symbols)?;
        Ok(())
    }

    /// Create after the NGINX worker has forked, never in the master process.
    pub fn start(
        capacity: usize,
        workers: usize,
        labels: Vec<String>,
        layout: &CaptchaLayout,
    ) -> anyhow::Result<Self> {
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
        click::Captcha::new(layout.options()?, symbols.clone())?;
        let (sender, receiver) = bounded(capacity);
        for index in 0..workers {
            let sender = sender.clone();
            let generator = click::Captcha::new(layout.options()?, symbols.clone())?;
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
        let layout = CaptchaLayout {
            image_size: [300, 220],
            hint_size: [150, 40],
            symbol_count: [6, 7],
            prompt_count: [2, 4],
            symbol_size: [26, 32],
            hint_symbol_size: [22, 28],
        };
        let pool = CaptchaPool::start(1, 1, labels, &layout).unwrap();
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

    #[test]
    fn rejects_layout_that_cannot_produce_a_valid_prompt() {
        let layout = CaptchaLayout {
            image_size: [300, 220],
            hint_size: [150, 40],
            symbol_count: [2, 4],
            prompt_count: [3, 5],
            symbol_size: [26, 32],
            hint_symbol_size: [22, 28],
        };
        assert!(layout.options().is_err());
    }
}
