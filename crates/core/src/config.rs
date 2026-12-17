use crate::dpapi;
use crate::presets;
use anyhow::{Context, Result};
use base64::Engine;
use serde::{Deserialize, Serialize};
use std::path::PathBuf;
use uuid::Uuid;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ProxyProtocol {
    Socks5,
    Http,
}

impl ProxyProtocol {
    pub fn label(self) -> &'static str {
        match self {
            ProxyProtocol::Socks5 => "SOCKS5",
            ProxyProtocol::Http => "HTTP",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProxyProfile {
    pub id: Uuid,
    pub name: String,
    pub protocol: ProxyProtocol,
    pub host: String,
    pub port: u16,
    pub username: String,
    pub password: String,
}

impl ProxyProfile {
    pub fn new(
        name: impl Into<String>,
        protocol: ProxyProtocol,
        host: impl Into<String>,
        port: u16,
        username: impl Into<String>,
        password: impl Into<String>,
    ) -> Self {
        Self {
            id: Uuid::new_v4(),
            name: name.into(),
            protocol,
            host: host.into(),
            port,
            username: username.into(),
            password: password.into(),
        }
    }

    /// Parses common proxy formats:
    /// - `socks5://user:pass@host:port#Name` (also `socks5h://`, `socks://`, `http://`, `https://`)
    /// - `socks://BASE64(user:pass)@host:port#Name` (v2rayN / Nekoray / Happ URI format)
    /// - `host:port:user:pass` and `user:pass:host:port`
    /// - `user:pass@host:port` and `host:port@user:pass`
    /// - `host:port` and `[ipv6]:port`
    pub fn parse_quick(input: &str) -> Option<Self> {
        let s = input
            .trim()
            .trim_matches(|c| c == '"' || c == '\'' || c == '`')
            .trim();
        if s.is_empty() {
            return None;
        }

        // Extract optional `#fragment` remark for proxy display name
        let (without_frag, custom_name) = match s.split_once('#') {
            Some((before, frag)) => {
                let decoded = percent_decode(frag.trim());
                let name = (!decoded.is_empty()).then_some(decoded);
                (before.trim(), name)
            }
            None => (s, None),
        };

        let (protocol, rest, had_scheme) = if let Some((scheme, after)) = without_frag.split_once("://") {
            let proto = match scheme.to_ascii_lowercase().as_str() {
                "socks5" | "socks5h" | "socks5a" | "socks" => ProxyProtocol::Socks5,
                "http" | "https" => ProxyProtocol::Http,
                _ => return None,
            };
            (proto, after, true)
        } else {
            (ProxyProtocol::Socks5, without_frag, false)
        };

        let rest = rest.split(['/', '?']).next().unwrap_or(rest).trim();
        if rest.is_empty() {
            return None;
        }

        let build_profile = |host: &str, port: u16, user: String, pass: String| -> Option<Self> {
            let clean_host = host.trim();
            if clean_host.is_empty() || clean_host.chars().any(char::is_whitespace) || port == 0 {
                return None;
            }
            let default_name = if clean_host.contains(':') && !clean_host.starts_with('[') {
                format!("[{clean_host}]:{port}")
            } else {
                format!("{clean_host}:{port}")
            };
            let display_host = clean_host
                .strip_prefix('[')
                .and_then(|h| h.strip_suffix(']'))
                .unwrap_or(clean_host);
            Some(Self::new(
                custom_name.clone().unwrap_or(default_name),
                protocol,
                display_host.to_string(),
                port,
                user,
                pass,
            ))
        };

        if let Some((left, right)) = rest.rsplit_once('@') {
            // Standard `user:pass@host:port` (or `socks://BASE64@host:port`)
            if let Some((host, port)) = split_host_port(right) {
                let (user, pass) = parse_auth_token(left, had_scheme);
                return build_profile(host, port, user, pass);
            }
            // Alternative `host:port@user:pass` used by many proxy providers
            if let Some((first_left, rest_right)) = rest.split_once('@') {
                if let Some((host, port)) = split_host_port(first_left) {
                    let (user, pass) = parse_auth_token(rest_right, had_scheme);
                    return build_profile(host, port, user, pass);
                }
            }
            return None;
        }

        // Plain `[ipv6]:port` without auth
        if rest.starts_with('[') {
            if let Some((host, port)) = split_host_port(rest) {
                return build_profile(host, port, String::new(), String::new());
            }
        }

        let parts: Vec<&str> = rest.split(':').collect();
        match parts.as_slice() {
            [host, port_str] => {
                let port: u16 = port_str.trim().parse().ok()?;
                build_profile(host, port, String::new(), String::new())
            }
            [p0, p1, p2, p3] => {
                // Format 1: `host:port:user:pass`
                if let Ok(port) = p1.trim().parse::<u16>() {
                    if p3.trim().parse::<u16>().is_err() || looks_like_host(p0) {
                        return build_profile(
                            p0,
                            port,
                            percent_decode(p2.trim()),
                            percent_decode(p3.trim()),
                        );
                    }
                }
                // Format 2: `user:pass:host:port`
                if let Ok(port) = p3.trim().parse::<u16>() {
                    return build_profile(
                        p2,
                        port,
                        percent_decode(p0.trim()),
                        percent_decode(p1.trim()),
                    );
                }
                None
            }
            _ => None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum RuleAction {
    Direct,
    Block,
    ActiveProxy,
    Proxy(Uuid),
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RuleFolder {
    pub id: Uuid,
    pub name: String,
    pub enabled: bool,
    #[serde(default)]
    pub preset_key: Option<String>,
}

impl RuleFolder {
    pub fn new(name: impl Into<String>) -> Self {
        Self {
            id: Uuid::new_v4(),
            name: name.into(),
            enabled: true,
            preset_key: None,
        }
    }

    pub fn from_preset(name: impl Into<String>, key: impl Into<String>) -> Self {
        Self {
            id: Uuid::new_v4(),
            name: name.into(),
            enabled: true,
            preset_key: Some(key.into()),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RoutingRule {
    pub id: Uuid,
    pub name: String,
    pub enabled: bool,
    #[serde(default)]
    pub folder_id: Option<Uuid>,
    /// Semicolon-separated list of exe names or paths, e.g. `chrome.exe; discord.exe`
    pub applications: String,
    /// Semicolon-separated list of domains / IPs / CIDRs, e.g. `*.youtube.com; 1.1.1.1`
    pub targets: String,
    /// Semicolon-separated ports or ranges, e.g. `80; 443; 8000-8080`
    pub ports: String,
    pub action: RuleAction,
}

impl RoutingRule {
    pub fn new(
        name: impl Into<String>,
        applications: impl Into<String>,
        targets: impl Into<String>,
        ports: impl Into<String>,
        action: RuleAction,
    ) -> Self {
        Self {
            id: Uuid::new_v4(),
            name: name.into(),
            enabled: true,
            folder_id: None,
            applications: applications.into(),
            targets: targets.into(),
            ports: ports.into(),
            action,
        }
    }

    pub fn in_folder(mut self, folder_id: Uuid) -> Self {
        self.folder_id = Some(folder_id);
        self
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AppConfig {
    pub proxies: Vec<ProxyProfile>,
    #[serde(default)]
    pub active_proxy_id: Option<Uuid>,
    #[serde(default)]
    pub folders: Vec<RuleFolder>,
    pub rules: Vec<RoutingRule>,
    pub default_action: RuleAction,
    pub dns_server: String,
    pub block_quic: bool,
}

impl Default for AppConfig {
    fn default() -> Self {
        Self {
            proxies: Vec::new(),
            active_proxy_id: None,
            folders: Vec::new(),
            rules: vec![
                RoutingRule::new("Local Network", "", "127.0.0.0/8; 10.0.0.0/8; 172.16.0.0/12; 192.168.0.0/16", "", RuleAction::Direct),
            ],
            default_action: RuleAction::Direct,
            dns_server: "1.1.1.1:53".to_string(),
            block_quic: true,
        }
    }
}

impl AppConfig {
    pub fn config_path() -> PathBuf {
        let base = std::env::var_os("APPDATA")
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from("."));
        base.join("CouldZero").join("config.json")
    }

    pub fn load() -> Result<Self> {
        let path = Self::config_path();
        if !path.exists() {
            return Ok(Self::default());
        }
        let raw = std::fs::read_to_string(&path)
            .with_context(|| format!("Failed to read config from {}", path.display()))?;
        let mut cfg: Self = serde_json::from_str(&raw).context("Invalid config JSON")?;
        for proxy in &mut cfg.proxies {
            proxy.password = dpapi::unprotect_secret(&proxy.password);
        }
        cfg.sync_preset_folders();
        Ok(cfg)
    }

    pub fn save(&self) -> Result<()> {
        let path = Self::config_path();
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        let mut to_save = self.clone();
        for proxy in &mut to_save.proxies {
            proxy.password = dpapi::protect_secret(&proxy.password);
        }
        let json = serde_json::to_string_pretty(&to_save)?;
        std::fs::write(&path, json)
            .with_context(|| format!("Failed to write config to {}", path.display()))?;
        Ok(())
    }

    pub fn find_proxy(&self, id: Uuid) -> Option<&ProxyProfile> {
        self.proxies.iter().find(|p| p.id == id)
    }

    pub fn resolve_active_proxy(&self) -> Option<&ProxyProfile> {
        if let Some(id) = self.active_proxy_id {
            if let Some(p) = self.find_proxy(id) {
                return Some(p);
            }
        }
        self.proxies.first()
    }

    pub fn is_folder_enabled(&self, folder_id: Uuid) -> bool {
        self.folders
            .iter()
            .find(|f| f.id == folder_id)
            .map(|f| f.enabled)
            .unwrap_or(false)
    }

    pub fn folder_name(&self, folder_id: Uuid) -> Option<&str> {
        self.folders
            .iter()
            .find(|f| f.id == folder_id)
            .map(|f| f.name.as_str())
    }

    pub fn is_preset_enabled(&self, key: &str) -> bool {
        self.folders
            .iter()
            .any(|f| f.preset_key.as_deref() == Some(key) && f.enabled)
    }

    pub fn set_preset_enabled(&mut self, key: &str, enabled: bool) {
        if enabled {
            let Some(preset) = presets::find_preset(key) else {
                return;
            };
            if let Some(existing) = self
                .folders
                .iter_mut()
                .find(|f| f.preset_key.as_deref() == Some(key))
            {
                existing.enabled = true;
                self.sync_preset_folders();
            } else {
                let folder = RuleFolder::from_preset(preset.name, preset.key);
                let fid = folder.id;
                self.folders.push(folder);
                for item in preset.items {
                    self.rules.push(
                        RoutingRule::new(
                            item.name,
                            item.applications,
                            item.targets,
                            item.ports,
                            RuleAction::ActiveProxy,
                        )
                        .in_folder(fid),
                    );
                }
            }
        } else {
            let removed_ids: Vec<Uuid> = self
                .folders
                .iter()
                .filter(|f| f.preset_key.as_deref() == Some(key))
                .map(|f| f.id)
                .collect();
            self.folders
                .retain(|f| f.preset_key.as_deref() != Some(key));
            self.rules.retain(|r| {
                r.folder_id
                    .map(|fid| !removed_ids.contains(&fid))
                    .unwrap_or(true)
            });
        }
    }

    pub fn sync_preset_folders(&mut self) {
        let folder_keys: Vec<(Uuid, String)> = self
            .folders
            .iter()
            .filter_map(|f| f.preset_key.as_ref().map(|k| (f.id, k.clone())))
            .collect();

        for (fid, key) in folder_keys {
            let Some(preset) = presets::find_preset(&key) else {
                continue;
            };
            for item in preset.items {
                let item_apps = item.applications.trim();
                let item_targets = item.targets.trim();
                if let Some(existing_rule) = self.rules.iter_mut().find(|r| {
                    if r.folder_id != Some(fid) {
                        return false;
                    }
                    if r.name.eq_ignore_ascii_case(item.name) {
                        return true;
                    }
                    let apps_match = !item_apps.is_empty()
                        && r.applications.trim().eq_ignore_ascii_case(item_apps);
                    let targets_match =
                        !item_targets.is_empty() && r.targets.trim().eq_ignore_ascii_case(item_targets);
                    apps_match && targets_match
                        || (item_apps.is_empty() && r.applications.trim().is_empty() && targets_match)
                        || (item_targets.is_empty() && r.targets.trim().is_empty() && apps_match)
                }) {
                    if existing_rule.name.eq_ignore_ascii_case(item.name) {
                        merge_semicolon_tokens(&mut existing_rule.applications, item_apps);
                        merge_semicolon_tokens(&mut existing_rule.targets, item_targets);
                    }
                } else {
                    self.rules.push(
                        RoutingRule::new(
                            item.name,
                            item.applications,
                            item.targets,
                            item.ports,
                            RuleAction::ActiveProxy,
                        )
                        .in_folder(fid),
                    );
                }
            }
        }
    }

    pub fn remove_folder(&mut self, folder_id: Uuid) {
        self.folders.retain(|f| f.id != folder_id);
        self.rules.retain(|r| r.folder_id != Some(folder_id));
    }
}

fn split_host_port(addr: &str) -> Option<(&str, u16)> {
    let addr = addr.trim();
    if let Some(rest) = addr.strip_prefix('[') {
        let (ipv6, port_part) = rest.split_once("]:")?;
        let port: u16 = port_part.trim().parse().ok()?;
        if ipv6.is_empty() || port == 0 {
            return None;
        }
        return Some((&addr[..ipv6.len() + 2], port));
    }
    if addr.matches(':').count() == 1 {
        let (host, port_str) = addr.split_once(':')?;
        let port: u16 = port_str.trim().parse().ok()?;
        if !host.trim().is_empty() && port != 0 {
            return Some((host.trim(), port));
        }
    }
    None
}

fn looks_like_host(token: &str) -> bool {
    let t = token.trim();
    t.contains('.') || t.eq_ignore_ascii_case("localhost")
}

fn parse_auth_token(auth: &str, allow_base64: bool) -> (String, String) {
    let auth = auth.trim();
    if let Some((u, p)) = auth.split_once(':') {
        return (percent_decode(u), percent_decode(p));
    }
    if allow_base64 && !auth.is_empty() {
        for engine in [
            &base64::engine::general_purpose::STANDARD,
            &base64::engine::general_purpose::STANDARD_NO_PAD,
            &base64::engine::general_purpose::URL_SAFE,
            &base64::engine::general_purpose::URL_SAFE_NO_PAD,
        ] {
            if let Ok(decoded) = engine.decode(auth.as_bytes()) {
                if let Ok(text) = std::str::from_utf8(&decoded) {
                    if let Some((u, p)) = text.split_once(':') {
                        return (u.to_string(), p.to_string());
                    }
                }
            }
        }
    }
    (percent_decode(auth), String::new())
}

fn percent_decode(input: &str) -> String {
    if !input.as_bytes().contains(&b'%') {
        return input.to_string();
    }
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            let hi = (bytes[i + 1] as char).to_digit(16);
            let lo = (bytes[i + 2] as char).to_digit(16);
            if let (Some(h), Some(l)) = (hi, lo) {
                out.push(((h << 4) | l) as u8);
                i += 3;
                continue;
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8(out).unwrap_or_else(|_| input.to_string())
}

fn merge_semicolon_tokens(existing: &mut String, additions: &str) {
    if additions.trim().is_empty() {
        return;
    }
    for raw in additions
        .split([';', ',', '\n'])
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        let already_present = existing
            .split([';', ',', '\n'])
            .map(str::trim)
            .any(|cur| cur.eq_ignore_ascii_case(raw));
        if !already_present {
            if !existing.trim().is_empty() {
                existing.push_str("; ");
            }
            existing.push_str(raw);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_quick_formats() {
        let p1 = ProxyProfile::parse_quick("socks5://user:pass@1.2.3.4:1080").unwrap();
        assert_eq!(p1.protocol, ProxyProtocol::Socks5);
        assert_eq!(p1.host, "1.2.3.4");
        assert_eq!(p1.port, 1080);
        assert_eq!(p1.username, "user");
        assert_eq!(p1.password, "pass");

        let p2 = ProxyProfile::parse_quick("http://5.6.7.8:8080").unwrap();
        assert_eq!(p2.protocol, ProxyProtocol::Http);
        assert_eq!(p2.host, "5.6.7.8");
        assert_eq!(p2.port, 8080);
        assert!(p2.username.is_empty());
        assert!(p2.password.is_empty());

        let p3 = ProxyProfile::parse_quick("9.8.7.6:3128:alice:secret").unwrap();
        assert_eq!(p3.protocol, ProxyProtocol::Socks5);
        assert_eq!(p3.host, "9.8.7.6");
        assert_eq!(p3.port, 3128);
        assert_eq!(p3.username, "alice");
        assert_eq!(p3.password, "secret");

        let p4 = ProxyProfile::parse_quick("10.0.0.1:9000").unwrap();
        assert_eq!(p4.protocol, ProxyProtocol::Socks5);
        assert_eq!(p4.host, "10.0.0.1");
        assert_eq!(p4.port, 9000);
        assert!(p4.username.is_empty());

        assert!(ProxyProfile::parse_quick("").is_none());
        assert!(ProxyProfile::parse_quick("not_a_proxy").is_none());
        assert!(ProxyProfile::parse_quick("1.2.3.4:abc").is_none());

        // Extended real-world formats: socks5h, URL-encoded auth, #remark, host:port@user:pass, user:pass:host:port, base64 socks://
        let p5 = ProxyProfile::parse_quick("SOCKS5H://user%40mail:p%23ss@proxy.example.com:1080#NL%20Fast").unwrap();
        assert_eq!(p5.protocol, ProxyProtocol::Socks5);
        assert_eq!(p5.name, "NL Fast");
        assert_eq!(p5.host, "proxy.example.com");
        assert_eq!(p5.port, 1080);
        assert_eq!(p5.username, "user@mail");
        assert_eq!(p5.password, "p#ss");

        let p6 = ProxyProfile::parse_quick("185.10.20.30:1080@mobuser:mobpass").unwrap();
        assert_eq!(p6.host, "185.10.20.30");
        assert_eq!(p6.port, 1080);
        assert_eq!(p6.username, "mobuser");
        assert_eq!(p6.password, "mobpass");

        let p7 = ProxyProfile::parse_quick("alice:secret:185.10.20.30:8080").unwrap();
        assert_eq!(p7.host, "185.10.20.30");
        assert_eq!(p7.port, 8080);
        assert_eq!(p7.username, "alice");
        assert_eq!(p7.password, "secret");

        let b64 = base64::engine::general_purpose::STANDARD.encode("neo:trinity");
        let p8 = ProxyProfile::parse_quick(&format!("socks://{b64}@45.67.89.10:2080#Matrix")).unwrap();
        assert_eq!(p8.name, "Matrix");
        assert_eq!(p8.host, "45.67.89.10");
        assert_eq!(p8.port, 2080);
        assert_eq!(p8.username, "neo");
        assert_eq!(p8.password, "trinity");
    }

    #[test]
    fn resolve_active_proxy_falls_back_to_first() {
        let mut cfg = AppConfig::default();
        assert!(cfg.resolve_active_proxy().is_none());

        let p1 = ProxyProfile::new("First", ProxyProtocol::Socks5, "1.1.1.1", 1080, "", "");
        let p2 = ProxyProfile::new("Second", ProxyProtocol::Http, "2.2.2.2", 8080, "", "");
        let id2 = p2.id;
        cfg.proxies = vec![p1, p2];

        assert_eq!(cfg.resolve_active_proxy().unwrap().name, "First");
        cfg.active_proxy_id = Some(id2);
        assert_eq!(cfg.resolve_active_proxy().unwrap().name, "Second");
        cfg.active_proxy_id = Some(Uuid::new_v4());
        assert_eq!(cfg.resolve_active_proxy().unwrap().name, "First");
    }

    #[test]
    fn legacy_config_without_folders_deserializes() {
        let legacy_json = r#"{
            "proxies": [],
            "rules": [
                {
                    "id": "00000000-0000-0000-0000-000000000001",
                    "name": "Local Network",
                    "enabled": true,
                    "applications": "",
                    "targets": "127.0.0.0/8",
                    "ports": "",
                    "action": "Direct"
                }
            ],
            "default_action": "Direct",
            "dns_server": "1.1.1.1:53",
            "block_quic": true
        }"#;
        let cfg: AppConfig = serde_json::from_str(legacy_json).expect("Should parse legacy config");
        assert!(cfg.folders.is_empty());
        assert_eq!(cfg.rules.len(), 1);
        assert!(cfg.rules[0].folder_id.is_none());
    }

    #[test]
    fn sync_preset_folders_appends_missing_rules_without_duplicates_or_enabling() {
        let mut cfg = AppConfig::default();
        let mut folder = RuleFolder::from_preset("ChatGPT / OpenAI", "chatgpt");
        folder.enabled = false;
        let fid = folder.id;
        cfg.folders.push(folder);
        cfg.rules.push(
            RoutingRule::new("chatgpt.com", "", "*.chatgpt.com", "", RuleAction::ActiveProxy)
                .in_folder(fid),
        );

        cfg.sync_preset_folders();
        assert!(!cfg.folders[0].enabled);

        let preset = presets::find_preset("chatgpt").unwrap();
        let folder_rules: Vec<_> = cfg.rules.iter().filter(|r| r.folder_id == Some(fid)).collect();
        assert_eq!(folder_rules.len(), preset.items.len());
        assert!(folder_rules
            .iter()
            .any(|r| r.applications.contains("ChatGPT.exe")));
        assert!(folder_rules
            .iter()
            .any(|r| r.targets == "challenges.cloudflare.com"));

        // Running sync a second time must not duplicate rules
        cfg.sync_preset_folders();
        assert_eq!(
            cfg.rules.iter().filter(|r| r.folder_id == Some(fid)).count(),
            preset.items.len()
        );
    }

    #[test]
    fn sync_preset_folders_merges_new_tokens_into_existing_rule_preserving_custom() {
        let mut cfg = AppConfig::default();
        let folder = RuleFolder::from_preset("Telegram", "telegram");
        let fid = folder.id;
        cfg.folders.push(folder);
        cfg.rules.push(
            RoutingRule::new(
                "Telegram App",
                "Telegram.exe; CustomClient.exe",
                "",
                "",
                RuleAction::ActiveProxy,
            )
            .in_folder(fid),
        );

        cfg.sync_preset_folders();
        let preset = presets::find_preset("telegram").unwrap();
        let folder_rules: Vec<_> = cfg.rules.iter().filter(|r| r.folder_id == Some(fid)).collect();
        assert_eq!(folder_rules.len(), preset.items.len());

        let app_rule = folder_rules.iter().find(|r| r.name == "Telegram App").unwrap();
        assert!(app_rule.applications.contains("Telegram.exe"));
        assert!(app_rule.applications.contains("CustomClient.exe"));
        assert!(app_rule.applications.contains("AyuGram.exe"));
        assert!(app_rule.applications.contains("Unigram.exe"));

        // Re-running sync must not duplicate tokens or rules
        let apps_before = app_rule.applications.clone();
        cfg.sync_preset_folders();
        let app_rule_after = cfg
            .rules
            .iter()
            .find(|r| r.folder_id == Some(fid) && r.name == "Telegram App")
            .unwrap();
        assert_eq!(app_rule_after.applications, apps_before);
    }
}
