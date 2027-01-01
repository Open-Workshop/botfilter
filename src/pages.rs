//! Prepare localized HTML once at Nginx startup. Never send the other languages
//! or interpolate a request header into the page.
use anyhow::ensure;
use std::sync::Arc;

#[derive(Clone)]
pub struct Page(Arc<[String; 3]>);

// Target one IW10 flight even without compression, leaving room for headers
// and TLS. The negotiated MSS and the path can still limit the actual flight.
pub const HTML_BUDGET: usize = 12 * 1024;

impl Page {
    pub fn scripted(template: &str, script: &[u8]) -> anyhow::Result<Self> {
        let script = std::str::from_utf8(script)?;
        ensure!(
            template.matches("{{BOTFILTER_SCRIPT}}").count() == 1,
            "expected one inline script"
        );
        ensure!(
            !script.to_ascii_lowercase().contains("</script") && !script.contains("{{BOTFILTER_"),
            "unsafe inline script"
        );
        // Localize and trim HTML before inserting the script, never rewrite JS.
        let page = Self::new(template)?;
        let pages = page
            .0
            .each_ref()
            .map(|html| html.replace("{{BOTFILTER_SCRIPT}}", script));
        ensure!(
            pages.iter().all(|html| html.len() <= HTML_BUDGET),
            "antibot page exceeds single-flight budget"
        );
        Ok(Self(Arc::new(pages)))
    }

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

/// Both variants are localized before workers start. Never interpolate Host into HTML.
#[derive(Clone)]
pub struct PageWithApiHelp {
    plain: Page,
    api: Option<Page>,
}

impl PageWithApiHelp {
    pub fn new(
        template: &str,
        api_url: Option<&str>,
        script: Option<&[u8]>,
    ) -> anyhow::Result<Self> {
        const SLOT: &str = "{{BOTFILTER_API_HELP}}";
        let prepare = |help: &str| {
            let html = template.replace(SLOT, help);
            match script {
                Some(js) => Page::scripted(&html, js),
                None => Page::new(&html),
            }
        };
        let plain_page = prepare("")?;
        let api = api_url
            .filter(|_| template.contains(SLOT))
            .map(|url| {
                let help = include_str!("../templates/api-help.html")
                    .replace("{{BOTFILTER_API_URL}}", url);
                prepare(&help)
            })
            .transpose()?;
        for page in std::iter::once(&plain_page).chain(&api) {
            ensure!(
                page.0.iter().all(|html| html.len() <= HTML_BUDGET),
                "page exceeds single-flight budget"
            );
        }
        Ok(Self {
            plain: plain_page,
            api,
        })
    }

    pub fn select(&self, language: Option<&str>, show_api: bool) -> &str {
        self.api
            .as_ref()
            .filter(|_| show_api)
            .unwrap_or(&self.plain)
            .select(language)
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
        "api_intro",
        [
            "Building a bot? Use the ",
            "Пишете бота? Используйте ",
            "开发机器人？请使用",
        ],
    ),
    (
        "api_agent",
        [
            ". Put your bot’s name and version number in the User-Agent header.",
            ". Укажите имя бота и номер версии в заголовке User-Agent.",
            "，并在 User-Agent 请求头中注明机器人名称和版本号。",
        ],
    ),
    (
        "js_required",
        [
            "JavaScript required",
            "Требуется JavaScript",
            "需要 JavaScript",
        ],
    ),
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
            "Tap the objects in the order shown.",
            "Нажмите на предметы в том порядке, в котором они показаны в подсказке.",
            "请按提示从左到右的顺序点击大图中的物品。",
        ],
    ),
    ("order", ["Object order", "Порядок нажатий", "点击顺序"]),
    (
        "image",
        ["Select objects here", "Поле с предметами", "物品选择区"],
    ),
    ("submit", ["Verify", "Проверить", "验证"]),
    ("reset", ["Reset", "Сбросить", "重置"]),
    ("busy", ["Checking…", "Проверяем…", "正在验证…"]),
    (
        "again",
        [
            "Incorrect. Try this new puzzle.",
            "Ответ неверный. Попробуйте новое задание.",
            "回答有误，请尝试新题目。",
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
    fn inline_script_is_bounded_and_not_interpreted_as_html() {
        let template = "<script>{{BOTFILTER_SCRIPT}}</script>";
        assert!(Page::scripted(template, b"</ScRiPt>").is_err());
        assert!(Page::scripted(template, &vec![b'x'; HTML_BUDGET]).is_err());
        let page = Page::scripted(template, b"// note\nrun()").unwrap();
        assert_eq!(page.select(None), "<script>// note\nrun()</script>");
    }

    #[test]
    fn api_help_is_localized_and_optional_without_browser_code() {
        let html = include_str!("../templates/denied.html");
        let page = PageWithApiHelp::new(html, Some("/apis"), None).unwrap();
        let check = PageWithApiHelp::new(
            include_str!("../templates/browser-check.html"),
            Some("/apis"),
            Some(b"check()"),
        )
        .unwrap();
        let plain = PageWithApiHelp::new(html, None, None).unwrap();
        for (lang, text, required) in [
            ("ru", "Пишете бота?", "Требуется JavaScript"),
            ("zh", "机器人", "需要 JavaScript"),
            ("en", "Building a bot?", "JavaScript required"),
        ] {
            let minimal = page.select(Some(lang), false);
            assert_eq!(minimal, plain.select(Some(lang), true));
            assert!(minimal.len() <= 400 && !minimal.contains("User-Agent"));
            let body = page.select(Some(lang), true);
            assert!(body.len() <= 1024 && !body.contains("{{") && body.contains(text));
            assert!(body.contains("href=\"/apis\"") && body.contains("User-Agent"));
            assert!(!body.contains("<script") && !body.contains("src="));
            let hint = body.split_once("<aside").unwrap().1;
            let with_check = check.select(Some(lang), true);
            assert!(with_check.contains(&format!("</main><aside{hint}</div>")));
            assert!(with_check.contains(&format!("<title>{required}</title>")));
            assert!(with_check.contains(&format!("<h1>{required}</h1>")));
            assert!(with_check.contains(">check()</script>"));
            assert!(!check.select(Some(lang), false).contains("<aside"));
            let example = body
                .split_once("<code ")
                .unwrap()
                .1
                .split_once('>')
                .unwrap()
                .1
                .split_once("</code>")
                .unwrap()
                .0;
            assert!(crate::policy::is_declared_api_bot(example));
        }
    }

    #[test]
    fn pages_are_local_brand_free_and_bounded() {
        for (source, limit) in [
            (include_str!("../templates/denied.html"), 400),
            (include_str!("../templates/browser-check.html"), 1600),
            (include_str!("../templates/challenge.html"), 3100),
        ] {
            let page = Page::new(&source.replace("{{BOTFILTER_API_HELP}}", "")).unwrap();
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
