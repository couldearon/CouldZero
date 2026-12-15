use crate::config::{AppConfig, RoutingRule, RuleAction};
use std::net::Ipv4Addr;

#[derive(Debug, Clone)]
pub struct ConnectionContext {
    pub process_name: String,
    pub process_path: String,
    pub dst_ip: Ipv4Addr,
    pub dst_port: u16,
    pub domain: Option<String>,
}

#[derive(Debug, Clone)]
pub struct RuleDecision {
    pub rule_name: String,
    pub action: RuleAction,
}

pub fn evaluate_rules(cfg: &AppConfig, ctx: &ConnectionContext) -> RuleDecision {
    for rule in &cfg.rules {
        if !rule.enabled {
            continue;
        }
        if let Some(fid) = rule.folder_id {
            if !cfg.is_folder_enabled(fid) {
                continue;
            }
        }
        if rule_matches(rule, ctx) {
            let rule_name = match rule.folder_id.and_then(|fid| cfg.folder_name(fid)) {
                Some(folder) => format!("{folder} / {}", rule.name),
                None => rule.name.clone(),
            };
            return RuleDecision {
                rule_name,
                action: rule.action.clone(),
            };
        }
    }
    RuleDecision {
        rule_name: "Default".to_string(),
        action: cfg.default_action.clone(),
    }
}

/// Evaluates domain-only target rules to decide how a DNS query should be routed
/// (via proxy TCP for proxied domains or direct UDP for Direct domains).
pub fn resolve_dns_proxy_action(cfg: &AppConfig, qname: Option<&str>) -> RuleAction {
    if let Some(domain) = qname {
        for rule in &cfg.rules {
            if !rule.enabled {
                continue;
            }
            if let Some(fid) = rule.folder_id {
                if !cfg.is_folder_enabled(fid) {
                    continue;
                }
            }
            if rule.targets.trim().is_empty() {
                continue;
            }
            if matches_domain_target(&rule.targets, domain) {
                return rule.action.clone();
            }
        }
    }
    cfg.default_action.clone()
}

fn matches_domain_target(patterns: &str, domain: &str) -> bool {
    let dom = domain.to_ascii_lowercase();
    for raw_pat in split_items(patterns) {
        let pat = raw_pat.to_ascii_lowercase();
        if pat.contains('/') || pat.parse::<Ipv4Addr>().is_ok() {
            continue;
        }
        if let Some(suffix) = pat.strip_prefix("*.") {
            if domain_matches_suffix(&dom, suffix) {
                return true;
            }
        } else if domain_matches_suffix(&dom, &pat) || wildcard_match(&pat, &dom) {
            return true;
        }
    }
    false
}

fn rule_matches(rule: &RoutingRule, ctx: &ConnectionContext) -> bool {
    if !rule.applications.trim().is_empty() && !matches_any_app(&rule.applications, ctx) {
        return false;
    }
    if !rule.targets.trim().is_empty() && !matches_any_target(&rule.targets, ctx) {
        return false;
    }
    if !rule.ports.trim().is_empty() && !matches_any_port(&rule.ports, ctx.dst_port) {
        return false;
    }
    true
}

fn split_items(s: &str) -> impl Iterator<Item = &str> {
    s.split([';', ',', '\n'])
        .map(str::trim)
        .filter(|x| !x.is_empty())
}

fn matches_any_app(patterns: &str, ctx: &ConnectionContext) -> bool {
    let name_lower = ctx.process_name.to_ascii_lowercase();
    let path_lower = ctx.process_path.to_ascii_lowercase();
    for raw_pat in split_items(patterns) {
        let pat = raw_pat.to_ascii_lowercase();
        if pat.contains('\\') || pat.contains('/') {
            if wildcard_match(&pat, &path_lower) {
                return true;
            }
        } else if wildcard_match(&pat, &name_lower) {
            return true;
        }
    }
    false
}

fn matches_any_target(patterns: &str, ctx: &ConnectionContext) -> bool {
    let mut ip_str: Option<String> = None;
    let domain_lower = ctx.domain.as_deref().map(str::to_ascii_lowercase);

    for raw_pat in split_items(patterns) {
        let pat = raw_pat.to_ascii_lowercase();
        if let Some((ip_part, prefix_part)) = pat.split_once('/') {
            if let (Ok(net_ip), Ok(prefix)) = (ip_part.parse::<Ipv4Addr>(), prefix_part.parse::<u32>()) {
                if ipv4_in_cidr(ctx.dst_ip, net_ip, prefix) {
                    return true;
                }
            }
            continue;
        }
        if let Ok(exact_ip) = pat.parse::<Ipv4Addr>() {
            if ctx.dst_ip == exact_ip {
                return true;
            }
            continue;
        }
        if (pat.contains('*') || pat.contains('?')) && !pat.bytes().any(|b| b.is_ascii_alphabetic()) {
            let s = ip_str.get_or_insert_with(|| ctx.dst_ip.to_string());
            if wildcard_match(&pat, s) {
                return true;
            }
        }
        if let Some(ref dom) = domain_lower {
            // Treat `example.com` as matching both `example.com` and `*.example.com`
            if let Some(suffix) = pat.strip_prefix("*.") {
                if domain_matches_suffix(dom, suffix) {
                    return true;
                }
            } else if domain_matches_suffix(dom, &pat) || wildcard_match(&pat, dom) {
                return true;
            }
        }
    }
    false
}

fn matches_any_port(patterns: &str, port: u16) -> bool {
    for raw_pat in split_items(patterns) {
        if let Some((a, b)) = raw_pat.split_once('-') {
            if let (Ok(start), Ok(end)) = (a.trim().parse::<u16>(), b.trim().parse::<u16>()) {
                if port >= start && port <= end {
                    return true;
                }
            }
        } else if let Ok(p) = raw_pat.parse::<u16>() {
            if port == p {
                return true;
            }
        }
    }
    false
}

fn ipv4_in_cidr(ip: Ipv4Addr, net: Ipv4Addr, prefix: u32) -> bool {
    if prefix == 0 {
        return true;
    }
    if prefix > 32 {
        return false;
    }
    let mask = !0u32 << (32 - prefix);
    (u32::from(ip) & mask) == (u32::from(net) & mask)
}

fn domain_matches_suffix(dom: &str, suffix: &str) -> bool {
    dom == suffix
        || (dom.len() > suffix.len()
            && dom.ends_with(suffix)
            && dom.as_bytes()[dom.len() - suffix.len() - 1] == b'.')
}

pub fn wildcard_match(pattern: &str, text: &str) -> bool {
    if pattern.is_ascii() && text.is_ascii() {
        let p = pattern.as_bytes();
        let t = text.as_bytes();
        let (mut pi, mut ti) = (0usize, 0usize);
        let (mut star_pi, mut star_ti) = (None, 0usize);

        while ti < t.len() {
            if pi < p.len() && (p[pi] == b'?' || p[pi] == t[ti]) {
                pi += 1;
                ti += 1;
            } else if pi < p.len() && p[pi] == b'*' {
                star_pi = Some(pi);
                star_ti = ti;
                pi += 1;
            } else if let Some(sp) = star_pi {
                pi = sp + 1;
                star_ti += 1;
                ti = star_ti;
            } else {
                return false;
            }
        }
        while pi < p.len() && p[pi] == b'*' {
            pi += 1;
        }
        return pi == p.len();
    }

    let p: Vec<char> = pattern.chars().collect();
    let t: Vec<char> = text.chars().collect();
    let (mut pi, mut ti) = (0, 0);
    let (mut star_pi, mut star_ti) = (None, 0);

    while ti < t.len() {
        if pi < p.len() && (p[pi] == '?' || p[pi] == t[ti]) {
            pi += 1;
            ti += 1;
        } else if pi < p.len() && p[pi] == '*' {
            star_pi = Some(pi);
            star_ti = ti;
            pi += 1;
        } else if let Some(sp) = star_pi {
            pi = sp + 1;
            star_ti += 1;
            ti = star_ti;
        } else {
            return false;
        }
    }
    while pi < p.len() && p[pi] == '*' {
        pi += 1;
    }
    pi == p.len()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{AppConfig, RoutingRule, RuleAction};

    #[test]
    fn evaluates_process_domain_cidr_ports_and_order() {
        let mut cfg = AppConfig::default();
        let mut disabled_rule = RoutingRule::new(
            "Disabled",
            "chrome.exe",
            "",
            "",
            RuleAction::Block,
        );
        disabled_rule.enabled = false;
        cfg.rules.push(disabled_rule);

        cfg.rules.push(RoutingRule::new(
            "YouTube via ActiveProxy",
            "chrome*.exe",
            "*.youtube.com",
            "443; 8000-8080",
            RuleAction::ActiveProxy,
        ));
        cfg.default_action = RuleAction::Direct;

        // Local CIDR rule from AppConfig::default() hits first
        let local_ctx = ConnectionContext {
            process_name: "chrome.exe".to_string(),
            process_path: "C:\\Program Files\\Google\\Chrome\\chrome.exe".to_string(),
            dst_ip: Ipv4Addr::new(192, 168, 1, 10),
            dst_port: 443,
            domain: Some("youtube.com".to_string()),
        };
        let dec_local = evaluate_rules(&cfg, &local_ctx);
        assert_eq!(dec_local.rule_name, "Local Network");
        assert_eq!(dec_local.action, RuleAction::Direct);

        // Exact root domain + subdomain both match `*.youtube.com` on port 443 and 8050
        for dom in ["youtube.com", "www.youtube.com"] {
            let yt_ctx = ConnectionContext {
                process_name: "chrome.exe".to_string(),
                process_path: String::new(),
                dst_ip: Ipv4Addr::new(142, 250, 74, 78),
                dst_port: 8050,
                domain: Some(dom.to_string()),
            };
            let dec = evaluate_rules(&cfg, &yt_ctx);
            assert_eq!(dec.rule_name, "YouTube via ActiveProxy");
            assert_eq!(dec.action, RuleAction::ActiveProxy);
        }

        // Unmatched app falls back to default_action
        let steam_ctx = ConnectionContext {
            process_name: "steam.exe".to_string(),
            process_path: String::new(),
            dst_ip: Ipv4Addr::new(142, 250, 74, 78),
            dst_port: 443,
            domain: Some("www.youtube.com".to_string()),
        };
        let dec_default = evaluate_rules(&cfg, &steam_ctx);
        assert_eq!(dec_default.rule_name, "Default");
        assert_eq!(dec_default.action, RuleAction::Direct);
    }

    #[test]
    fn preset_youtube_folder_matches_and_disables_cleanly() {
        let mut cfg = AppConfig::default();
        cfg.set_preset_enabled("youtube", true);
        assert!(cfg.is_preset_enabled("youtube"));
        assert_eq!(cfg.folders.len(), 1);
        let yt_folder_id = cfg.folders[0].id;
        assert_eq!(
            cfg.rules.iter().filter(|r| r.folder_id == Some(yt_folder_id)).count(),
            7
        );

        for dom in ["www.youtube.com", "rr1---sn-abc.googlevideo.com"] {
            let ctx = ConnectionContext {
                process_name: "firefox.exe".to_string(),
                process_path: String::new(),
                dst_ip: Ipv4Addr::new(142, 250, 74, 78),
                dst_port: 443,
                domain: Some(dom.to_string()),
            };
            let dec = evaluate_rules(&cfg, &ctx);
            assert_eq!(dec.action, RuleAction::ActiveProxy);
            assert!(
                dec.rule_name.starts_with("YouTube / "),
                "Unexpected rule_name: {}",
                dec.rule_name
            );
        }

        // Disabling the folder disables all rules inside it without deleting them
        cfg.folders[0].enabled = false;
        assert!(!cfg.is_preset_enabled("youtube"));
        let ctx = ConnectionContext {
            process_name: "firefox.exe".to_string(),
            process_path: String::new(),
            dst_ip: Ipv4Addr::new(142, 250, 74, 78),
            dst_port: 443,
            domain: Some("www.youtube.com".to_string()),
        };
        assert_eq!(evaluate_rules(&cfg, &ctx).rule_name, "Default");

        // Unchecking preset removes folder and all its rules cleanly
        cfg.set_preset_enabled("youtube", false);
        assert!(cfg.folders.is_empty());
        assert_eq!(cfg.rules.len(), 1); // only Local Network remains
    }

    #[test]
    fn preset_discord_matches_app_and_browser() {
        let mut cfg = AppConfig::default();
        cfg.set_preset_enabled("discord", true);

        let app_ctx = ConnectionContext {
            process_name: "Discord.exe".to_string(),
            process_path: String::new(),
            dst_ip: Ipv4Addr::new(162, 159, 136, 232),
            dst_port: 443,
            domain: None,
        };
        assert_eq!(evaluate_rules(&cfg, &app_ctx).action, RuleAction::ActiveProxy);

        let web_ctx = ConnectionContext {
            process_name: "firefox.exe".to_string(),
            process_path: String::new(),
            dst_ip: Ipv4Addr::new(162, 159, 136, 232),
            dst_port: 443,
            domain: Some("discord.com".to_string()),
        };
        assert_eq!(evaluate_rules(&cfg, &web_ctx).action, RuleAction::ActiveProxy);
    }

    #[test]
    fn dns_action_follows_domain_rules_and_default() {
        let mut cfg = AppConfig::default();
        cfg.default_action = RuleAction::Direct;
        cfg.set_preset_enabled("youtube", true);
        cfg.set_preset_enabled("chatgpt", true);

        assert_eq!(
            resolve_dns_proxy_action(&cfg, Some("www.youtube.com")),
            RuleAction::ActiveProxy
        );
        assert_eq!(
            resolve_dns_proxy_action(&cfg, Some("rr1---sn.googlevideo.com")),
            RuleAction::ActiveProxy
        );
        assert_eq!(
            resolve_dns_proxy_action(&cfg, Some("chatgpt.com")),
            RuleAction::ActiveProxy
        );
        assert_eq!(
            resolve_dns_proxy_action(&cfg, Some("2ip.ru")),
            RuleAction::Direct
        );
        assert_eq!(
            resolve_dns_proxy_action(&cfg, Some("yandex.ru")),
            RuleAction::Direct
        );
        assert_eq!(
            resolve_dns_proxy_action(&cfg, None),
            RuleAction::Direct
        );

        let mut cfg2 = AppConfig::default();
        cfg2.default_action = RuleAction::ActiveProxy;
        cfg2.rules.insert(
            0,
            RoutingRule::new("Local test", "", "*.local.test", "", RuleAction::Direct),
        );
        assert_eq!(
            resolve_dns_proxy_action(&cfg2, Some("app.local.test")),
            RuleAction::Direct
        );
        assert_eq!(
            resolve_dns_proxy_action(&cfg2, Some("example.com")),
            RuleAction::ActiveProxy
        );
        assert_eq!(
            resolve_dns_proxy_action(&cfg2, None),
            RuleAction::ActiveProxy
        );
    }
}
