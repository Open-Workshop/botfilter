//! A preview client declares a purpose, never an identity. No network lookups.
//! Only match standalone product names, not domains or ordinary in-app browsers.
pub(crate) fn engine(ua: &str) -> Option<&'static str> {
    // Evaluate browser markers once, even on long, repetitive inputs.
    let webview = ua.contains("Mozilla") || ua.contains("AppleWebKit");
    let telegram_max = ua.contains("TelegramBot/1.0 like Linux");
    let mut generic = None;
    for (pos, part) in ua
        .split(|c: char| c.is_ascii_whitespace() || matches!(c, '(' | ')' | ';' | ',' | '[' | ']'))
        .filter(|s| !s.is_empty())
        .enumerate()
    {
        let token = part.split_once('/').map_or(part, |(product, _)| product);
        if token.len() > 40 || token.is_empty() || !token.is_ascii() {
            continue;
        }
        let mut buf = [0; 40];
        let name = &mut buf[..token.len()];
        name.copy_from_slice(token.as_bytes());
        name.make_ascii_lowercase();
        return Some(match &*name {
            b"discordbot" => "discord",
            b"telegrambot" if telegram_max => "telegram_or_max",
            b"telegrambot" => "telegram",
            b"vkshare" | b"vkbot" | b"vkpreview" | b"vk-link-preview" => "vk",
            b"odklbot" | b"okrupreview" => "ok",
            b"maxpreview" | b"max-link-preview" | b"maxpreviewbot" | b"max.ru-bot" => "max",
            b"tamtambot" | b"tamtampreview" => "tamtam",
            b"icqbot" | b"icqpreview" => "icq",
            b"yandexmessengerbot" | b"yandexmessengerpreview" => "yandex_messenger",
            b"wechat" | b"micromessenger" | b"weixin"
                if pos == 0
                    && !ua.contains("Mozilla")
                    && !ua.contains("AppleWebKit")
                    && ua.contains("LinkPreview") =>
            {
                "wechat"
            }
            b"wechatpreviewbot"
            | b"weixinshare"
            | b"weixinbot"
            | b"wechatbot"
            | b"wechatshare"
            | b"wechatpreview"
            | b"weixinpreview"
            | b"wechat-link-preview" => "wechat",
            b"wecombot" | b"wecompreview" | b"wxworkbot" => "wecom",
            b"qqpreviewbot" | b"qqbot" | b"qqshare" | b"qqpreview" | b"qq-link-preview" => "qq",
            b"qzonebot" | b"qzoneshare" | b"qzonepreview" => "qzone",
            b"weibobot" | b"sinaweibobot" | b"weiboshare" | b"weibocardspider" => "weibo",
            b"larkbot"
            | b"larkpreview"
            | b"lark-link-preview"
            | b"feishubot"
            | b"feishupreview"
            | b"feishu-link-preview" => "feishu",
            b"dingtalkbot" | b"dingtalkpreview" | b"dingtalk-link-preview" => "dingtalk",
            b"douyinshare" | b"douyinpreview" => "douyin",
            b"xiaohongshubot" | b"xhs-link-preview" => "xiaohongshu",
            b"bilibilibot" | b"bilibilipreview" => "bilibili",
            b"line-poker" | b"linespider-preview" => "line",
            b"kakaotalk-scrap" | b"kakaostory-scrap" | b"kakaotalkbot" => "kakao",
            b"naver-blog-scrap" | b"naver-cafe-scrap" => "naver_social",
            b"zalobot" | b"zaloshare" => "zalo",
            b"facebookexternalhit" | b"facebot" => {
                // LINE and iMessage can also include this product name.
                generic = Some("facebook");
                continue;
            }
            b"twitterbot" if generic == Some("facebook") && ua.contains("Facebot") => "imessage",
            b"twitterbot" => "twitter",
            b"whatsapp" if pos == 0 || !webview => "whatsapp",
            b"whatsappbot" => "whatsapp",
            b"viber" if pos == 0 || !webview => "viber",
            b"viberbot" => "viber",
            b"linkedinbot" => "linkedin",
            b"slackbot-linkexpanding" | b"slack-imgproxy" | b"slackbot" => "slack",
            b"skypeuripreview" | b"teamsbot-linkpreview" => "microsoft",
            b"google-chat-link-preview" | b"google-hangouts" => "google_chat",
            b"googlemessages" => "google_messages",
            b"redditbot" => "reddit",
            b"bsky-link-preview" | b"bluesky-link-preview" => "bluesky",
            b"mastodon" | b"pleroma" | b"misskey" | b"akkoma" | b"gotosocial" | b"pixelfed"
            | b"friendica" | b"lemmy"
                if !ua.contains("AppleWebKit") =>
            {
                "fediverse"
            }
            b"pinterestbot" | b"pinterest-pinpreview" => "pinterest",
            b"tumblrbot" | b"tumblr-linkpreview" => "tumblr",
            b"snapchatbot" | b"snap-url-preview" => "snapchat",
            b"tiktokbot" | b"tiktok-link-preview" => "tiktok",
            b"matrix-media-repo" | b"synapse" | b"element-linkpreview" => "matrix",
            b"mattermost-bot" | b"mattermost-link-preview" => "mattermost",
            b"rocketchatbot" | b"rocket.chat-link-preview" => "rocketchat",
            b"zulipbot" | b"zulip-link-preview" => "zulip",
            b"zoominfo-link-preview" | b"zoom-link-preview" | b"zoomurlpreview" => "zoom",
            b"notionbot" | b"notion-link-preview" => "notion",
            b"discoursebot" | b"discourse-onebox" => "discourse",
            b"hatchfeed" => "hatchfeed",
            b"ectobot" => "ecto",
            b"bufferlinkpreviewbot" => "buffer",
            b"pinterest" if ua.contains("pinterest.com/bot") => "pinterest",
            b"bitlybot" => "bitly",
            b"steamchat" | b"steam-link-preview" => "steam",
            b"skypepreview" | b"msteams-link-preview" => "microsoft",
            b"linkexpander" | b"opengraph.io" | b"linkpreview.net" => "link_preview",
            b"embedly" => "embedly",
            b"iframely" | b"iframelybot" => "iframely",
            b"linkpreview" | b"linkpreviewbot" | b"urlpreviewbot" | b"link-preview"
            | b"unfurlbot" | b"opengraphbot" => "link_preview",
            _ => continue,
        });
    }
    generic
}

// Match the normalized URI. The site validates visibility, age and the actual ID.
pub(crate) fn preview_path(path: &str) -> bool {
    if matches!(path, "/" | "/link-cover.jpg" | "/robots.txt") {
        return true;
    }
    let Some((kind, id)) = path.strip_suffix('/').unwrap_or(path).rsplit_once('/') else {
        return false;
    };
    matches!(kind, "/mod" | "/game" | "/modpack") && valid_id(id)
}

pub(crate) fn valid_id(id: &str) -> bool {
    !id.starts_with('0') && id.bytes().all(|c| c.is_ascii_digit()) && id.parse::<i32>().is_ok()
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn previews_are_product_tokens() {
        for (ua, expected) in [
            (
                "Mozilla/5.0 (compatible; Discordbot/2.0; +https://discordapp.com)",
                "discord",
            ),
            ("TelegramBot (like TwitterBot)", "telegram"),
            (
                "Mozilla/5.0 (compatible; TelegramBot/1.0 like Linux)",
                "telegram_or_max",
            ),
            (
                "Mozilla/5.0 (compatible; vkShare; +http://vk.com/dev/Share)",
                "vk",
            ),
            ("OdklBot/1.0 (share@odnoklassniki.ru)", "ok"),
            ("Mozilla/5.0 (compatible; WeChatShare/2)", "wechat"),
            ("GoogleMessages", "google_messages"),
            (
                "HatchFeed/1.0 (+https://agent.meta.ai; link preview)",
                "hatchfeed",
            ),
            ("EctoBot/1.0 (OpenGraph Preview)", "ecto"),
            ("QQShare/1", "qq"),
            ("WeiboCardSpider/1", "weibo"),
            ("facebookexternalhit/1.1;line-poker/1.0", "line"),
            ("facebookexternalhit/1.1 Facebot Twitterbot/1.0", "imessage"),
            ("sLaCkBoT-liNkeXpaNdiNg 1.0", "slack"),
            ("WhatsApp/2.21.1 A", "whatsapp"),
            ("ExampleBot/1 Discordbot/2.0", "discord"),
        ] {
            assert_eq!(engine(ua), Some(expected), "{ua}");
        }
    }
    #[test]
    fn webviews_and_general_crawlers_are_not_preview_agents() {
        for ua in [
            "",
            "Mozilla/5.0 (Android; wv) AppleWebKit/537.36 MicroMessenger/8.0.4 WeChat/8",
            "Mozilla/5.0 MQQBrowser/13.0 QQ/1.0 Qzone/1 Weibo/12 wxwork/3.0",
            "Mozilla/5.0 DingTalk/7.1 Lark/3.0 Feishu/3.0",
            "Mozilla/5.0 (Linux; Android) Chrome/140 Mobile Safari/537.36 WhatsApp/2 Viber/1",
            "Mozilla/5.0 VKAndroidApp/1 MAX/2 Telegram/10 Discord/1",
            "Mozilla/5.0 (X11) YaBrowser/24",
            "Googlebot/2.1",
            "Baiduspider/2",
            "Bytespider",
            "Meta-ExternalAgent/1.1",
            "TwitterbotFake/1",
            "not-vkShare",
            "ScrapingOWDB/LinkPreview/1",
            "https://discordbot.example",
            "你好",
        ] {
            assert_eq!(engine(ua), None, "{ua}");
        }
    }
}
