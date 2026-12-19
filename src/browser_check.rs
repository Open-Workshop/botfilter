//! Rendering and bounded input for the automatic browser check.

use std::{
    io::Write,
    process::{Command, Stdio},
};

use anyhow::{Context, ensure};
use serde::Deserialize;

use crate::{config::Config, policy::BrowserCheckSignals};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Submission {
    pub ticket: String,
    pub signals: BrowserCheckSignals,
}

pub fn validate_template(html: &str) -> anyhow::Result<()> {
    for placeholder in ["{{BOTFILTER_PREFIX}}", "{{BOTFILTER_TICKET}}"] {
        ensure!(
            html.contains(placeholder),
            "browser check template must contain {placeholder}"
        );
    }
    Ok(())
}

pub fn render(html: &str, ticket: &str) -> String {
    html.replace("{{BOTFILTER_TICKET}}", ticket)
}

pub fn prepare_script(config: &Config, source: &[u8]) -> anyhow::Result<Vec<u8>> {
    ensure!(!source.is_empty(), "browser check script is empty");
    let mut child = Command::new(&config.browser_check_node)
        .arg(&config.browser_check_obfuscator)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .context("start browser script obfuscator")?;
    let input = child.stdin.take().context("open obfuscator input")?;
    let output = std::thread::scope(|scope| {
        let writer = scope.spawn(move || {
            let mut input = input;
            input.write_all(source)
        });
        let output = child.wait_with_output();
        writer
            .join()
            .map_err(|_| anyhow::anyhow!("obfuscator input writer failed"))??;
        output.context("run browser script obfuscator")
    })?;
    ensure!(
        output.status.success(),
        "browser script preparation failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    ensure!(
        !output.stdout.is_empty(),
        "browser script preparation returned no code"
    );
    Ok(output.stdout)
}
