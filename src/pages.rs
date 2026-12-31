//! Prepare localized HTML once at Nginx startup. Never send the other languages
//! or interpolate a request header into the page.
use anyhow::ensure;
use std::sync::Arc;

#[derive(Clone)]
pub struct Page(Arc<[String; 3]>);

impl Page {
    pub fn new(template: &str) -> anyhow::Result<Self> {
        let mut pages =
            std::array::from_fn(|_| template.lines().map(str::trim).collect::<String>());
        for (key, translations) in TEXT {
            let token = format!("{{{{i:{key}}}}}");
            if pages[0].contains(&token) {
                for (page, text) in pages.iter_mut().zip(translations) {
                    *page = page.replace(&token, text);
                }
            }
        }
        ensure!(!pages[0].contains("{{i:"), "unknown page translation");
        Ok(Self(Arc::new(pages)))
    }

    pub fn select(&self, accept_language: Option<&str>) -> &str {
        &self.0[language(accept_language.unwrap_or_default())]
    }
}

// Keep the first supported language on ties. Ignore malformed quality values.
fn language(header: &str) -> usize {
    let mut selected = 0;
    let mut best = 0.0;
    for item in header.split(',') {
        let mut fields = item.trim().split(';');
        let tag = fields.next().unwrap_or_default().trim();
        let primary = tag.split('-').next().unwrap_or_default();
        let Some(index) = ["en", "ru", "zh"]
            .iter()
            .position(|l| primary.eq_ignore_ascii_case(l))
        else {
            continue;
        };
        let weight = match fields.next() {
            None => 1.0,
            Some(param) => {
                let Some((name, value)) = param.split_once('=') else {
                    continue;
                };
                if !name.trim().eq_ignore_ascii_case("q") || fields.next().is_some() {
                    continue;
                }
                let Ok(q) = value.trim().parse::<f32>() else {
                    continue;
                };
                q
            }
        };
        if weight > best && weight <= 1.0 {
            selected = index;
            best = weight;
            if best == 1.0 {
                break;
            }
        }
    }
    selected
}

// The same strings serve initial HTML, accessible names and live messages.
const TEXT: &[(&str, [&str; 3])] = &[
    ("lang", ["en", "ru", "zh-Hans"]),
    ("denied", ["Access denied", "Доступ ограничен", "访问受限"]),
    (
        "check",
        [
            "Checking your browser",
            "Проверяем браузер",
            "正在检查浏览器",
        ],
    ),
    (
        "wait",
        [
            "The page will open automatically.",
            "Страница откроется автоматически.",
            "检查完成后页面将自动打开。",
        ],
    ),
    (
        "js",
        [
            "Enable JavaScript and reload the page.",
            "Включите JavaScript и обновите страницу.",
            "请启用 JavaScript 并刷新页面。",
        ],
    ),
    (
        "cookies",
        [
            "Allow cookies and reload the page.",
            "Разрешите cookie и обновите страницу.",
            "请允许使用 Cookie 并刷新页面。",
        ],
    ),
    (
        "error",
        [
            "Check failed. Reload the page.",
            "Проверка не удалась. Обновите страницу.",
            "检查失败，请刷新页面。",
        ],
    ),
    (
        "title",
        [
            "Verify you’re human",
            "Проверим, что вы человек",
            "请完成验证",
        ],
    ),
    (
        "instruction",
        [
            "Select the symbols in the image in the order shown below.",
            "Нажмите на символы на картинке в указанном порядке.",
            "请按下方所示顺序点击大图中的字符。",
        ],
    ),
    ("order", ["Symbol order", "Порядок символов", "字符顺序"]),
    (
        "image",
        ["Select symbols here", "Поле с символами", "字符选择区"],
    ),
    ("submit", ["Verify", "Проверить", "验证"]),
    ("reset", ["Reset", "Сбросить", "重置"]),
    ("busy", ["Checking…", "Проверяем…", "正在验证…"]),
    (
        "again",
        [
            "Check the order and try again.",
            "Проверьте порядок и попробуйте ещё раз.",
            "请检查字符顺序后重试。",
        ],
    ),
    (
        "retry",
        ["Try again later.", "Попробуйте позже.", "请稍后再试。"],
    ),
];

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn language_preferences() {
        for (header, expected) in [
            ("ru-RU,ru;q=0.9", 1),
            ("ZH-hans-CN,en;q=0.8", 2),
            ("fr,zh;q=0.5,ru;q=0.8", 1),
            ("ru;q=0,en-US", 0),
            ("en;q=0.5,ru;q=0.5", 0),
            ("en;q=broken,zh", 2),
            ("*;q=0.1,ru", 1),
            ("fr,de", 0),
            ("", 0),
        ] {
            assert_eq!(language(header), expected);
        }
    }

    #[test]
    fn pages_are_local_brand_free_and_bounded() {
        for (source, limit) in [
            (include_str!("../templates/denied.html"), 400),
            (include_str!("../templates/browser-check.html"), 1600),
            (include_str!("../templates/challenge.html"), 3100),
        ] {
            let page = Page::new(source).unwrap();
            for lang in ["ru", "zh-Hans", "en"] {
                let body = page.select(Some(lang));
                assert!(body.contains(&format!("lang=\"{lang}\"")));
                assert!(!body.contains("{{i:") && !body.contains("Open Workshop"));
                assert!(!body.contains("https://") && !body.contains("http://"));
                assert!(body.len() <= limit, "{lang}: {}", body.len());
                if limit == 400 {
                    assert!(!body.contains("<script") && !body.contains("src="));
                }
            }
        }
        assert!(Page::new("{{i:missing}}").is_err());
    }
}
