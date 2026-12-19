//! Rendering and bounded input for the automatic browser check.

use anyhow::ensure;
use serde::Deserialize;

use crate::policy::BrowserCheckSignals;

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
