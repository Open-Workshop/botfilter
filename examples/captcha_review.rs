//! Blind, offline regression set. No network, server secrets or live tickets.
//! Share only the images directory. Keep the synthetic reference file local.
use std::{env, fs, path::Path, thread, time::Duration};

use anyhow::{Context, ensure};
use base64::{Engine as _, engine::general_purpose::STANDARD};
use botfilter::captcha::{CaptchaLayout, CaptchaPool};
use caprs::{Point, click::Answer};
use serde::Deserialize;

const COUNT: usize = 120;

#[derive(Deserialize)]
struct Settings {
    captcha_layout: CaptchaLayout,
}

fn generate(dir: &Path) -> anyhow::Result<()> {
    let settings: Settings = toml::from_str(include_str!("botfilter.toml"))?;
    let pool = CaptchaPool::start(4, 1, &settings.captcha_layout, None)?;
    fs::create_dir(dir).context("use a new directory for each run")?;
    let images = dir.join("images");
    fs::create_dir(&images)?;
    let mut reference = Vec::with_capacity(COUNT);
    for id in 1..=COUNT {
        let task = (0..1000)
            .find_map(|_| {
                let item = pool.try_take();
                if item.is_none() {
                    thread::sleep(Duration::from_millis(5));
                }
                item
            })
            .context("timed out waiting for the local generator")?;
        for (name, url) in [
            ("hint", task.prompt_data_url),
            ("field", task.image_data_url),
        ] {
            let data = url
                .strip_prefix("data:image/png;base64,")
                .context("expected PNG")?;
            fs::write(
                images.join(format!("{id:03}-{name}.png")),
                STANDARD.decode(data)?,
            )?;
        }
        reference.push(task.answer);
    }
    fs::write(dir.join("reference.json"), serde_json::to_vec(&reference)?)?;
    println!("{COUNT} puzzles. Only share {}", images.display());
    Ok(())
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Submission {
    id: usize,
    points: Vec<Point>,
}

fn score(dir: &Path, file: &Path) -> anyhow::Result<()> {
    let reference: Vec<Answer> = serde_json::from_slice(&fs::read(dir.join("reference.json"))?)?;
    ensure!(reference.len() == COUNT, "incomplete reference set");
    let results: Vec<Submission> = serde_json::from_slice(&fs::read(file)?)?;
    let mut seen = [false; COUNT];
    let mut passed = 0;
    for result in &results {
        ensure!((1..=COUNT).contains(&result.id), "unknown puzzle");
        let index = result.id - 1;
        ensure!(
            !seen[index],
            "duplicate submission for puzzle {}",
            result.id
        );
        seen[index] = true;
        passed += usize::from(reference[index].verify(&result.points, 0));
    }
    println!(
        "Passed {passed}/{COUNT} ({:.2}%), omitted {}",
        100. * passed as f64 / COUNT as f64,
        COUNT - results.len()
    );
    Ok(())
}

fn main() -> anyhow::Result<()> {
    let args: Vec<_> = env::args_os().skip(1).collect();
    match args.as_slice() {
        [cmd, dir] if cmd == "generate" => generate(Path::new(dir)),
        [cmd, dir, file] if cmd == "score" => score(Path::new(dir), Path::new(file)),
        _ => anyhow::bail!("usage: captcha_review generate NEW_DIR | score DIR RESULTS.json"),
    }
}
