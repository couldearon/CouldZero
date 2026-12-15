use crate::dpapi;
use crate::presets;
use anyhow::{Context, Result};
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
    /// - `socks5://user:pass@host:port`
    /// - `http://user:pass@host:port`
    /// - `host:port:user:pass`
    /// - `user:pass@host:port`
    /// - `host:port`
    pub fn parse_quick(input: &str) -> Option<Self> {
        let s = input.trim();
        if s.is_empty() {
            return None;
        }

        let (protocol, rest) = if let Some(r) = s.strip_prefix("socks5://") {
            (ProxyProtocol::Socks5, r)
        } else if let Some(r) = s.strip_prefix("socks://") {
            (ProxyProtocol::Socks5, r)
        } else if let Some(r) = s.strip_prefix("http://") {
            (ProxyProtocol::Http, r)
        } else if let Some(r) = s.strip_prefix("https://") {
            (ProxyProtocol::Http, r)
        } else {
            (ProxyProtocol::Socks5, s)
        };

        let rest = rest.trim_end_matches('/');

        if let Some((auth, addr)) = rest.rsplit_once('@') {
            let (host, port_str) = addr.rsplit_once(':')?;
            let port: u16 = port_str.parse().ok()?;
            let (user, pass) = auth.split_once(':').unwrap_or((auth, ""));
            return Some(Self::new(
                format!("{host}:{port}"),
                protocol,
                host.to_string(),
                port,
                user.to_string(),
                pass.to_string(),
            ));
        }

        let parts: Vec<&str> = rest.split(':').collect();
        match parts.as_slice() {
            [host, port_str] => {
                let port: u16 = port_str.parse().ok()?;
                Some(Self::new(
                    format!("{host}:{port}"),
                    protocol,
                    (*host).to_string(),
                    port,
                    "",
                    "",
                ))
            }
            [host, port_str, user, pass] => {
                let port: u16 = port_str.parse().ok()?;
                Some(Self::new(
                    format!("{host}:{port}"),
                    protocol,
                    (*host).to_string(),
                    port,
                    (*user).to_string(),
                    (*pass).to_string(),
                ))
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
                let fid = existing.id;
                let has_rules = self.rules.iter().any(|r| r.folder_id == Some(fid));
                if !has_rules {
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

    pub fn remove_folder(&mut self, folder_id: Uuid) {
        self.folders.retain(|f| f.id != folder_id);
        self.rules.retain(|r| r.folder_id != Some(folder_id));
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
}
