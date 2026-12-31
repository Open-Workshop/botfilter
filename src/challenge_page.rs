//! Per-response element names for the externally configured CAPTCHA template.

use anyhow::{Context, ensure};
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use rand::{TryRngCore, rngs::OsRng};

const ELEMENTS: [&str; 7] = [
    "{{BOTFILTER_PROMPT}}",
    "{{BOTFILTER_FRAME}}",
    "{{BOTFILTER_IMAGE}}",
    "{{BOTFILTER_STATUS}}",
    "{{BOTFILTER_SUBMIT}}",
    "{{BOTFILTER_RESET}}",
    "{{BOTFILTER_MARKER}}",
];

pub fn validate_template(html: &str) -> anyhow::Result<()> {
    for placeholder in ELEMENTS.into_iter().chain([
        "{{BOTFILTER_PREFIX}}",
        "{{BOTFILTER_FLOW}}",
        "{{BOTFILTER_BINDINGS}}",
    ]) {
        ensure!(
            html.contains(placeholder),
            "challenge template must contain {placeholder}"
        );
    }
    Ok(())
}

pub fn render(html: &str, flow: &str) -> anyhow::Result<String> {
    // Independent names avoid exposing a predictable sequence from one element.
    let mut random = [0u8; 12 * ELEMENTS.len()];
    OsRng
        .try_fill_bytes(&mut random)
        .context("generate CAPTCHA element names")?;
    let names: Vec<_> = random
        .as_chunks::<12>()
        .0
        .iter()
        .map(|bytes| format!("b{}", URL_SAFE_NO_PAD.encode(bytes)))
        .collect();
    let mut rendered = html
        .replace("{{BOTFILTER_FLOW}}", flow)
        .replace("{{BOTFILTER_BINDINGS}}", &names.join(" "));
    for (placeholder, name) in ELEMENTS.iter().zip(names) {
        rendered = rendered.replace(placeholder, &name);
    }
    Ok(rendered)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn generates_distinct_names_and_replaces_all_bindings() {
        let template = include_str!("../templates/challenge.html");
        validate_template(template).unwrap();
        let first = render(template, "encrypted-flow").unwrap();
        let second = render(template, "encrypted-flow").unwrap();
        assert_ne!(first, second);
        assert!(first.contains("data-flow=\"encrypted-flow\""));
        assert!(!first.contains("{{BOTFILTER_BINDINGS}}"));
        for token in ELEMENTS {
            assert!(!first.contains(token));
        }
        assert!(!first.contains("id=\"captcha-image\""));
        assert!(validate_template(&template.replace("{{BOTFILTER_STATUS}}", "missing")).is_err());
    }
}
