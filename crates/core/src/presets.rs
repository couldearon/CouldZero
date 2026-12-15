pub struct PresetRuleItem {
    pub name: &'static str,
    pub applications: &'static str,
    pub targets: &'static str,
    pub ports: &'static str,
}

pub struct ServicePreset {
    pub key: &'static str,
    pub name: &'static str,
    pub description: &'static str,
    pub items: &'static [PresetRuleItem],
}

pub const SERVICE_PRESETS: &[ServicePreset] = &[
    ServicePreset {
        key: "youtube",
        name: "YouTube",
        description: "Видео, Shorts и превью",
        items: &[
            PresetRuleItem { name: "youtube.com", applications: "", targets: "*.youtube.com", ports: "" },
            PresetRuleItem { name: "googlevideo.com", applications: "", targets: "*.googlevideo.com", ports: "" },
            PresetRuleItem { name: "ytimg.com", applications: "", targets: "*.ytimg.com", ports: "" },
            PresetRuleItem { name: "ggpht.com", applications: "", targets: "*.ggpht.com", ports: "" },
            PresetRuleItem { name: "youtu.be", applications: "", targets: "youtu.be", ports: "" },
            PresetRuleItem { name: "youtubei.googleapis.com", applications: "", targets: "youtubei.googleapis.com", ports: "" },
            PresetRuleItem { name: "youtube-nocookie.com", applications: "", targets: "*.youtube-nocookie.com", ports: "" },
        ],
    },
    ServicePreset {
        key: "discord",
        name: "Discord",
        description: "Приложение и веб-версия",
        items: &[
            PresetRuleItem { name: "Discord App", applications: "Discord.exe; DiscordPTB.exe; DiscordCanary.exe", targets: "", ports: "" },
            PresetRuleItem { name: "discord.com", applications: "", targets: "*.discord.com", ports: "" },
            PresetRuleItem { name: "discordapp.com", applications: "", targets: "*.discordapp.com", ports: "" },
            PresetRuleItem { name: "discordapp.net", applications: "", targets: "*.discordapp.net", ports: "" },
            PresetRuleItem { name: "discord.gg", applications: "", targets: "*.discord.gg", ports: "" },
            PresetRuleItem { name: "discord.media", applications: "", targets: "*.discord.media", ports: "" },
        ],
    },
    ServicePreset {
        key: "instagram",
        name: "Instagram",
        description: "Лента, Reels и медиа",
        items: &[
            PresetRuleItem { name: "instagram.com", applications: "", targets: "*.instagram.com", ports: "" },
            PresetRuleItem { name: "cdninstagram.com", applications: "", targets: "*.cdninstagram.com", ports: "" },
            PresetRuleItem { name: "fbcdn.net", applications: "", targets: "*.fbcdn.net", ports: "" },
        ],
    },
    ServicePreset {
        key: "x_twitter",
        name: "X (Twitter)",
        description: "X / Twitter и медиа",
        items: &[
            PresetRuleItem { name: "x.com", applications: "", targets: "*.x.com", ports: "" },
            PresetRuleItem { name: "twitter.com", applications: "", targets: "*.twitter.com", ports: "" },
            PresetRuleItem { name: "twimg.com", applications: "", targets: "*.twimg.com", ports: "" },
            PresetRuleItem { name: "t.co", applications: "", targets: "t.co", ports: "" },
        ],
    },
    ServicePreset {
        key: "chatgpt",
        name: "ChatGPT / OpenAI",
        description: "Веб-интерфейс и API",
        items: &[
            PresetRuleItem { name: "chatgpt.com", applications: "", targets: "*.chatgpt.com", ports: "" },
            PresetRuleItem { name: "openai.com", applications: "", targets: "*.openai.com", ports: "" },
            PresetRuleItem { name: "oaistatic.com", applications: "", targets: "*.oaistatic.com", ports: "" },
            PresetRuleItem { name: "oaiusercontent.com", applications: "", targets: "*.oaiusercontent.com", ports: "" },
        ],
    },
    ServicePreset {
        key: "spotify",
        name: "Spotify",
        description: "Приложение и сайт",
        items: &[
            PresetRuleItem { name: "Spotify App", applications: "Spotify.exe", targets: "", ports: "" },
            PresetRuleItem { name: "spotify.com", applications: "", targets: "*.spotify.com", ports: "" },
            PresetRuleItem { name: "scdn.co", applications: "", targets: "*.scdn.co", ports: "" },
            PresetRuleItem { name: "spotifycdn.com", applications: "", targets: "*.spotifycdn.com", ports: "" },
        ],
    },
    ServicePreset {
        key: "telegram",
        name: "Telegram",
        description: "Приложение и веб-версия",
        items: &[
            PresetRuleItem { name: "Telegram App", applications: "Telegram.exe", targets: "", ports: "" },
            PresetRuleItem { name: "telegram.org", applications: "", targets: "*.telegram.org", ports: "" },
            PresetRuleItem { name: "t.me", applications: "", targets: "*.t.me", ports: "" },
        ],
    },
    ServicePreset {
        key: "github",
        name: "GitHub",
        description: "Репозитории и релизы",
        items: &[
            PresetRuleItem { name: "github.com", applications: "", targets: "*.github.com", ports: "" },
            PresetRuleItem { name: "githubusercontent.com", applications: "", targets: "*.githubusercontent.com", ports: "" },
            PresetRuleItem { name: "githubassets.com", applications: "", targets: "*.githubassets.com", ports: "" },
        ],
    },
];

pub fn find_preset(key: &str) -> Option<&'static ServicePreset> {
    SERVICE_PRESETS.iter().find(|p| p.key == key)
}
