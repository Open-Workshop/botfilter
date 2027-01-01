//! Prepares image puzzles on bounded background workers, never on a request.

use std::{thread, time::Instant};

use anyhow::{Context, ensure};
use base64::{Engine as _, engine::general_purpose::STANDARD};
use caprs::{
    click::{self, Answer},
    image::{Rgba, RgbaImage},
};
use crossbeam_channel::{Receiver, bounded};
use rand::Rng;
use serde::Deserialize;

use crate::{pictograms, telemetry::ObservationSink};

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
        ensure!(
            self.hint_size[0] / self.prompt_count[1] >= 24,
            "not enough space for each CAPTCHA clue"
        );
        for range in [self.symbol_size, self.hint_symbol_size] {
            ensure!(
                range[0] >= 8 && range[0] <= range[1] && range[1] <= 128,
                "invalid CAPTCHA symbol size"
            );
        }
        // caprs marks Options non-exhaustive, so start with its visual style
        // and override every operational layout and difficulty parameter.
        let mut options = click::Options::for_shapes();
        options.angles = vec![-28..=-6, 6..=28];
        options.shadow = None;
        options.noise.circles = 0;
        options.noise.lines = 0;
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

// Draw a few irregular bands behind the icons. A small palette keeps the
// PNG compact. No target coordinates are used to draw the pattern.
fn backdrop([width, height]: [u32; 2], rng: &mut impl Rng) -> RgbaImage {
    let mut image = RgbaImage::from_pixel(width, height, Rgba([40, 50, 67, 255]));
    let colors = [[55, 70, 88], [56, 62, 88], [42, 68, 78], [66, 76, 95]];
    for band in 0..4 {
        let [r, g, b] = colors[rng.random_range(0..colors.len())];
        let base = rng.random_range(0.0..height as f32);
        let amplitude = height as f32 * rng.random_range(0.05..0.17);
        let phase = rng.random_range(0.0..std::f32::consts::TAU);
        let freq = rng.random_range(3.0..8.0) / width as f32;
        let thickness = if band < 2 {
            rng.random_range(12..32)
        } else {
            2
        };
        for x in 0..width {
            let y = (base + amplitude * (phase + x as f32 * freq).sin()) as i32;
            for row in y.max(0)..(y + thickness).min(height as i32) {
                image.put_pixel(x, row as u32, Rgba([r, g, b, 255]));
            }
        }
    }
    image
}

fn png(pixels: &RgbaImage) -> anyhow::Result<String> {
    let mut bytes = Vec::new();

    {
        let mut encoder = png::Encoder::new(&mut bytes, pixels.width(), pixels.height());
        encoder.set_color(png::ColorType::Rgb);
        encoder.set_compression(png::Compression::Balanced);
        encoder.set_filter(png::Filter::NoFilter);
        // The two canvases are opaque. Use 16 levels per channel to retain
        // smooth edges without paying for many near-identical blend colors.
        let rgb: Vec<u8> = pixels
            .pixels()
            .flat_map(|p| [p[0], p[1], p[2]])
            .map(|v| v & 0xf0)
            .collect();
        encoder.write_header()?.write_image_data(&rgb)?;
    }
    let mut url = String::from("data:image/png;base64,");
    STANDARD.encode_string(bytes, &mut url);
    Ok(url)
}

pub struct CaptchaPool {
    receiver: Receiver<PreparedCaptcha>,
}

fn prepare(options: &click::Options, rng: &mut impl Rng) -> anyhow::Result<PreparedCaptcha> {
    let size = options.image_size;
    let background = backdrop([size.width, size.height], rng);
    let generator = click::Captcha::new(options.clone(), pictograms::symbols(rng))?
        .with_backgrounds(click::Backgrounds::new(vec![background], vec![]))?;
    let (images, answer) = generator.generate()?.into_parts();
    Ok(PreparedCaptcha {
        image_data_url: png(images.master().pixels())?,
        prompt_data_url: png(&pictograms::hint(options, &answer, rng))?,
        answer,
    })
}

impl CaptchaPool {
    pub fn validate(layout: &CaptchaLayout) -> anyhow::Result<()> {
        click::Captcha::new(layout.options()?, pictograms::symbols(&mut rand::rng()))?;
        Ok(())
    }

    /// Create after the NGINX worker has forked, never in the master process.
    pub fn start(
        capacity: usize,
        workers: usize,
        layout: &CaptchaLayout,
        observation: Option<ObservationSink>,
    ) -> anyhow::Result<Self> {
        ensure!(
            (1..=1024).contains(&capacity),
            "invalid CAPTCHA pool capacity"
        );
        ensure!((1..=16).contains(&workers), "invalid CAPTCHA worker count");
        Self::validate(layout)?;
        let (sender, receiver) = bounded(capacity);
        for index in 0..workers {
            let sender = sender.clone();
            let observation = observation.clone();
            let options = layout.options()?;
            thread::Builder::new()
                .name(format!("botfilter-captcha-{index}"))
                .spawn(move || {
                    let mut rng = rand::rng();
                    loop {
                        // A full pool can block send indefinitely. Only measure preparation.
                        let started = Instant::now();
                        let result = prepare(&options, &mut rng);
                        if let Some(sink) = &observation {
                            sink.record_generation(started.elapsed(), result.is_ok());
                        }
                        // Fail closed on generation errors rather than spin and burn CPU.
                        let Ok(prepared) = result else {
                            break;
                        };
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
        let layout = CaptchaLayout {
            image_size: [300, 220],
            hint_size: [150, 40],
            symbol_count: [8, 8],
            prompt_count: [4, 4],
            symbol_size: [36, 42],
            hint_symbol_size: [26, 30],
        };
        let pool = CaptchaPool::start(1, 1, &layout, None).unwrap();
        let deadline = Instant::now() + Duration::from_secs(10);
        let prepared = loop {
            if let Some(item) = pool.try_take() {
                break item;
            }
            assert!(Instant::now() < deadline, "CAPTCHA generation timed out");
            thread::sleep(Duration::from_millis(10));
        };
        for (url, size) in [
            (&prepared.image_data_url, layout.image_size),
            (&prepared.prompt_data_url, layout.hint_size),
        ] {
            let bytes = STANDARD
                .decode(url.strip_prefix("data:image/png;base64,").unwrap())
                .unwrap();
            let mut reader = png::Decoder::new(std::io::Cursor::new(bytes))
                .read_info()
                .unwrap();
            let mut pixels = vec![0; reader.output_buffer_size().unwrap()];
            let frame = reader.next_frame(&mut pixels).unwrap();
            assert_eq!([frame.width, frame.height], size);
        }
        let clicks: Vec<_> = prepared
            .answer
            .targets()
            .iter()
            .map(|target| target.bounds().origin)
            .collect();
        assert!(prepared.answer.verify(&clicks, 0));
        assert!(!prepared.answer.verify(&[], 0));
        assert!(!prepared.answer.verify(&clicks[..3], 0));
        assert!(!prepared.answer.verify(&[clicks[0]; 4], 0));
        let mut reordered = clicks;
        reordered.swap(0, 1);
        assert!(!prepared.answer.verify(&reordered, 0));
    }

    #[test]
    fn rejects_layout_that_cannot_produce_a_valid_prompt() {
        let layout = CaptchaLayout {
            image_size: [300, 220],
            hint_size: [150, 40],
            symbol_count: [2, 4],
            prompt_count: [3, 5],
            symbol_size: [36, 42],
            hint_symbol_size: [26, 30],
        };
        assert!(layout.options().is_err());
    }
}
