//! Declared bulk crawlers only. Search products have their own verification
//! and a fetch requested by a chat user is not a bulk crawl.
pub(crate) fn engine(ua: &str) -> Option<&'static str> {
    for product in ua
        .split(|c: char| c.is_ascii_whitespace() || matches!(c, '(' | ')' | ';' | ',' | '[' | ']'))
    {
        let name = product.split_once('/').map_or(product, |(key, _)| key);
        if !(5..=32).contains(&name.len()) || !name.is_ascii() {
            continue;
        }
        let mut buf = [0; 32];
        let key = &mut buf[..name.len()];
        key.copy_from_slice(name.as_bytes());
        key.make_ascii_lowercase();
        return Some(match &*key {
            b"bytespider" => "bytespider",
            b"gptbot" => "gptbot",
            b"claudebot" | b"anthropic-ai" | b"claude-web" => "claudebot",
            b"meta-externalagent" => "meta-externalagent",
            b"facebookbot" => "facebookbot",
            b"ccbot" => "ccbot",
            b"amazonbot" => "amazonbot",
            b"cohere-ai" | b"cohere-training-data-crawler" => "cohere-ai",
            b"diffbot" => "diffbot",
            b"omgilibot" | b"omgili" => "omgilibot",
            b"ai2bot" | b"ai2bot-dolma" => "ai2bot",
            b"mistralai-training" => "mistralai-training",
            b"deepseekbot" => "deepseekbot",
            b"chatglm-spider" => "chatglm-spider",
            b"pangubot" => "pangubot",
            b"qwenbot" => "qwenbot",
            b"imagesiftbot" => "imagesiftbot",
            b"reflectionbot" => "reflectionbot",
            b"sbintuitionsbot" => "sbintuitionsbot",
            _ => continue,
        });
    }
    None
}

// NGINX passes the normalized path. The app checks the resolved route and visibility.
pub(crate) fn public_path(path: &str) -> bool {
    let path = path.strip_suffix('/').unwrap_or(path);
    if matches!(
        path,
        "" | "/about" | "/apis" | "/robots.txt" | "/sitemap.xml" | "/link-cover.jpg"
    ) || path.starts_with("/_app/")
        || path.starts_with("/assets/")
        || path.starts_with("/legal/")
    {
        return true;
    }
    if let Some(shard) = path
        .strip_prefix("/sitemaps/mods-")
        .and_then(|s| s.strip_suffix(".xml"))
    {
        return !shard.is_empty() && shard.bytes().all(|c| c.is_ascii_digit());
    }
    if let Some(tail) = path.strip_prefix("/user/") {
        let (id, suffix) = tail.split_once('/').unwrap_or((tail, ""));
        return matches!(suffix, "" | "mods" | "modpacks" | "rating/history")
            && crate::social::valid_id(id);
    }
    crate::social::preview_path(path)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn exact_product_names_only() {
        for (ua, expected) in [
            (
                "Mozilla/5.0 (compatible; Bytespider; +https://example.com)",
                "bytespider",
            ),
            (
                "meta-externalagent/1.1 (+https://developers.facebook.com)",
                "meta-externalagent",
            ),
            ("Mozilla/5.0 (compatible; GPTBot/1.2)", "gptbot"),
            ("clAUdeBot/1", "claudebot"),
            ("cohere-training-data-crawler", "cohere-ai"),
            ("Ai2Bot-Dolma", "ai2bot"),
            ("CCBot/2.0", "ccbot"),
        ] {
            assert_eq!(engine(ua), Some(expected), "{ua}");
        }
        for ua in [
            "",
            "ChatGPT-User/1.0",
            "Claude-User",
            "Meta-ExternalFetcher",
            "OAI-SearchBot/1.0",
            "Claude-SearchBot",
            "PerplexityBot/1",
            "Baiduspider",
            "Google-Extended",
            "HatchFeed/1.0",
            "facebookexternalhit/1.1",
            "NotGPTBot",
            "https://x.ai/GPTBot",
            "GPTBot.example",
            "BytespiderFake/1",
            "中文",
            "MyApp/ClaudeBot",
        ] {
            assert_eq!(engine(ua), None, "{ua}");
        }
    }
    #[test]
    fn only_public_routes() {
        for path in [
            "/",
            "/mod/1",
            "/game/2/",
            "/modpack/3",
            "/user/1/mods",
            "/sitemaps/mods-12.xml",
            "/robots.txt",
            "/_app/a.js",
        ] {
            assert!(public_path(path), "{path}");
        }
        for path in [
            "/mod/0",
            "/mod/4/edit",
            "/user/7/settings",
            "/admin/genres",
            "/mod/8/download",
            "/mod/2/__data.json",
            "/api/catalog",
            "/sitemaps/mods-.xml",
            "/user/0",
            "/login",
        ] {
            assert!(!public_path(path), "{path}");
        }
    }
}
