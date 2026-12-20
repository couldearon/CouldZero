use crate::config::{AppConfig, RoutingRule, RuleAction};
use std::collections::HashMap;
use std::hash::{Hash, Hasher};
use std::net::Ipv4Addr;
use uuid::Uuid;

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

#[derive(Debug, Clone)]
enum CompiledTarget {
    Cidr { net: u32, mask: u32 },
    ExactIp(Ipv4Addr),
    IpWildcard(String),
    DomainSuffix(String),
    DomainSuffixOrWildcard { suffix: String, wildcard: String },
}

#[derive(Debug, Clone)]
struct CompiledRule {
    rule_name: String,
    action: RuleAction,
    app_names: Vec<String>,
    app_paths: Vec<String>,
    targets: Vec<CompiledTarget>,
    domain_targets: Vec<CompiledTarget>,
    ports: Vec<(u16, u16)>,
}

/// Pre-compiled, zero-allocation routing ruleset for hot-path TCP/UDP/DNS evaluation.
#[derive(Debug, Clone)]
pub struct CompiledRules {
    fingerprint: u64,
    rules: Vec<CompiledRule>,
    pub default_action: RuleAction,
    pub block_quic: bool,
    pub dns_server: String,
    pub has_app_rules: bool,
    pub has_domain_rules: bool,
}

impl CompiledRules {
    pub fn fingerprint_config(cfg: &AppConfig) -> u64 {
        let mut h = std::collections::hash_map::DefaultHasher::new();
        cfg.active_proxy_id.hash(&mut h);
        for p in &cfg.proxies {
            p.id.hash(&mut h);
            (p.protocol as u8).hash(&mut h);
            p.host.hash(&mut h);
            p.port.hash(&mut h);
            p.username.hash(&mut h);
            p.password.hash(&mut h);
        }
        for f in &cfg.folders {
            f.id.hash(&mut h);
            f.name.hash(&mut h);
            f.enabled.hash(&mut h);
        }
        for r in &cfg.rules {
            r.id.hash(&mut h);
            r.name.hash(&mut h);
            r.enabled.hash(&mut h);
            r.folder_id.hash(&mut h);
            r.applications.hash(&mut h);
            r.targets.hash(&mut h);
            r.ports.hash(&mut h);
            hash_action(&r.action, &mut h);
        }
        hash_action(&cfg.default_action, &mut h);
        cfg.dns_server.hash(&mut h);
        cfg.block_quic.hash(&mut h);
        h.finish()
    }

    pub fn compile(cfg: &AppConfig) -> Self {
        Self::compile_with_fingerprint(cfg, Self::fingerprint_config(cfg))
    }

    pub fn compile_with_fingerprint(cfg: &AppConfig, fingerprint: u64) -> Self {
        let folder_map: HashMap<Uuid, (&str, bool)> = cfg
            .folders
            .iter()
            .map(|f| (f.id, (f.name.as_str(), f.enabled)))
            .collect();

        let mut rules = Vec::with_capacity(cfg.rules.len());
        let mut has_app_rules = false;
        let mut has_domain_rules = false;

        for rule in &cfg.rules {
            if !rule.enabled {
                continue;
            }
            let rule_name = if let Some(fid) = rule.folder_id {
                match folder_map.get(&fid) {
                    Some(&(fname, true)) => format!("{fname} / {}", rule.name),
                    _ => continue,
                }
            } else {
                rule.name.clone()
            };

            let mut app_names = Vec::new();
            let mut app_paths = Vec::new();
            for raw_pat in split_items(&rule.applications) {
                let pat = raw_pat.to_ascii_lowercase();
                if pat.contains('\\') || pat.contains('/') {
                    app_paths.push(pat);
                } else {
                    app_names.push(pat);
                }
            }
            if !app_names.is_empty() || !app_paths.is_empty() {
                has_app_rules = true;
            }

            let mut targets = Vec::new();
            let mut domain_targets = Vec::new();
            for raw_pat in split_items(&rule.targets) {
                let pat = raw_pat.to_ascii_lowercase();
                if let Some((ip_part, prefix_part)) = pat.split_once('/') {
                    if let (Ok(net_ip), Ok(prefix)) =
                        (ip_part.parse::<Ipv4Addr>(), prefix_part.parse::<u32>())
                    {
                        if prefix <= 32 {
                            let mask = if prefix == 0 { 0 } else { !0u32 << (32 - prefix) };
                            targets.push(CompiledTarget::Cidr {
                                net: u32::from(net_ip) & mask,
                                mask,
                            });
                        }
                    }
                    continue;
                }
                if let Ok(exact_ip) = pat.parse::<Ipv4Addr>() {
                    targets.push(CompiledTarget::ExactIp(exact_ip));
                    continue;
                }
                if (pat.contains('*') || pat.contains('?'))
                    && !pat.bytes().any(|b| b.is_ascii_alphabetic())
                {
                    targets.push(CompiledTarget::IpWildcard(pat.clone()));
                }
                let dom_target = if let Some(suffix) = pat.strip_prefix("*.") {
                    if suffix.contains('*') || suffix.contains('?') {
                        CompiledTarget::DomainSuffixOrWildcard {
                            suffix: suffix.to_string(),
                            wildcard: pat,
                        }
                    } else {
                        CompiledTarget::DomainSuffix(suffix.to_string())
                    }
                } else if pat.contains('*') || pat.contains('?') {
                    CompiledTarget::DomainSuffixOrWildcard {
                        suffix: pat.clone(),
                        wildcard: pat,
                    }
                } else {
                    CompiledTarget::DomainSuffix(pat)
                };
                has_domain_rules = true;
                domain_targets.push(dom_target.clone());
                targets.push(dom_target);
            }

            let mut ports = Vec::new();
            for raw_pat in split_items(&rule.ports) {
                if let Some((a, b)) = raw_pat.split_once('-') {
                    if let (Ok(start), Ok(end)) = (a.trim().parse::<u16>(), b.trim().parse::<u16>())
                    {
                        if start <= end {
                            ports.push((start, end));
                        }
                    }
                } else if let Ok(p) = raw_pat.parse::<u16>() {
                    ports.push((p, p));
                }
            }

            rules.push(CompiledRule {
                rule_name,
                action: rule.action.clone(),
                app_names,
                app_paths,
                targets,
                domain_targets,
                ports,
            });
        }

        Self {
            fingerprint,
            rules,
            default_action: cfg.default_action.clone(),
            block_quic: cfg.block_quic,
            dns_server: cfg.dns_server.clone(),
            has_app_rules,
            has_domain_rules,
        }
    }

    #[inline]
    pub fn fingerprint(&self) -> u64 {
        self.fingerprint
    }

    pub fn evaluate(&self, ctx: &ConnectionContext) -> RuleDecision {
        self.evaluate_inner(ctx, false).expect("full evaluation always selects a route")
    }

    pub(crate) fn direct_without_hostname(&self, ctx: &ConnectionContext) -> bool {
        debug_assert!(ctx.domain.is_none());
        self.evaluate_inner(ctx, true)
            .is_some_and(|d| d.action == RuleAction::Direct)
    }

    fn evaluate_inner(&self, ctx: &ConnectionContext, wait_for_domain: bool) -> Option<RuleDecision> {
        let mut name_buf = [0u8; 256];
        let mut path_buf = [0u8; 512];
        let mut dom_buf = [0u8; 256];

        let name_lower = to_ascii_lower_stack(&ctx.process_name, &mut name_buf);
        let path_lower = if self.has_app_rules && !ctx.process_path.is_empty() {
            Some(to_ascii_lower_stack(&ctx.process_path, &mut path_buf))
        } else {
            None
        };
        let dom_lower = ctx
            .domain
            .as_deref()
            .map(|d| to_ascii_lower_stack(d, &mut dom_buf));

        let ip_u32 = u32::from(ctx.dst_ip);
        let mut ip_str_buf = [0u8; 16];
        let mut ip_str_len: Option<usize> = None;

        for rule in &self.rules {
            if !rule.ports.is_empty()
                && !rule
                    .ports
                    .iter()
                    .any(|&(s, e)| ctx.dst_port >= s && ctx.dst_port <= e)
            {
                continue;
            }

            if !rule.app_names.is_empty() || !rule.app_paths.is_empty() {
                let name_hit = rule
                    .app_names
                    .iter()
                    .any(|pat| wildcard_match(pat, name_lower.as_ref()));
                let path_hit = !name_hit
                    && !rule.app_paths.is_empty()
                    && path_lower
                        .as_ref()
                        .is_some_and(|pl| rule.app_paths.iter().any(|pat| wildcard_match(pat, pl.as_ref())));
                if !name_hit && !path_hit {
                    continue;
                }
            }

            if !rule.targets.is_empty() {
                let mut target_hit = false;
                for t in &rule.targets {
                    let matched = match t {
                        CompiledTarget::Cidr { net, mask } => (ip_u32 & *mask) == *net,
                        CompiledTarget::ExactIp(ip) => ctx.dst_ip == *ip,
                        CompiledTarget::IpWildcard(pat) => {
                            let len = *ip_str_len.get_or_insert_with(|| {
                                format_ipv4_stack(ctx.dst_ip, &mut ip_str_buf)
                            });
                            let s = std::str::from_utf8(&ip_str_buf[..len]).unwrap_or("");
                            wildcard_match(pat, s)
                        }
                        CompiledTarget::DomainSuffix(suffix) => dom_lower
                            .as_ref()
                            .is_some_and(|dom| domain_matches_suffix(dom.as_ref(), suffix)),
                        CompiledTarget::DomainSuffixOrWildcard { suffix, wildcard } => {
                            dom_lower.as_ref().is_some_and(|dom| {
                                domain_matches_suffix(dom.as_ref(), suffix)
                                    || wildcard_match(wildcard, dom.as_ref())
                            })
                        }
                    };
                    if matched {
                        target_hit = true;
                        break;
                    }
                }
                if !target_hit {
                    if wait_for_domain && !rule.domain_targets.is_empty() {
                        return None;
                    }
                    continue;
                }
            }

            return Some(RuleDecision {
                rule_name: rule.rule_name.clone(),
                action: rule.action.clone(),
            });
        }

        Some(RuleDecision {
            rule_name: "Default".to_string(),
            action: self.default_action.clone(),
        })
    }

    pub fn resolve_dns_action(&self, qname: Option<&str>) -> RuleAction {
        if let Some(domain) = qname {
            let mut dom_buf = [0u8; 256];
            let dom_lower = to_ascii_lower_stack(domain, &mut dom_buf);
            let dom = dom_lower.as_ref();
            for rule in &self.rules {
                if rule.domain_targets.is_empty() {
                    continue;
                }
                let hit = rule.domain_targets.iter().any(|t| match t {
                    CompiledTarget::DomainSuffix(suffix) => domain_matches_suffix(dom, suffix),
                    CompiledTarget::DomainSuffixOrWildcard { suffix, wildcard } => {
                        domain_matches_suffix(dom, suffix) || wildcard_match(wildcard, dom)
                    }
                    _ => false,
                });
                if hit {
                    return rule.action.clone();
                }
            }
        }
        self.default_action.clone()
    }
}

fn hash_action(action: &RuleAction, h: &mut impl Hasher) {
    match action {
        RuleAction::Direct => 0u8.hash(h),
        RuleAction::Block => 1u8.hash(h),
        RuleAction::ActiveProxy => 2u8.hash(h),
        RuleAction::Proxy(id) => {
            3u8.hash(h);
            id.hash(h);
        }
    }
}

enum LowerStr<'a> {
    Borrowed(&'a str),
    Owned(String),
}

impl AsRef<str> for LowerStr<'_> {
    #[inline]
    fn as_ref(&self) -> &str {
        match self {
            LowerStr::Borrowed(s) => s,
            LowerStr::Owned(s) => s.as_str(),
        }
    }
}

fn to_ascii_lower_stack<'a>(input: &'a str, buf: &'a mut [u8]) -> LowerStr<'a> {
    if !input.bytes().any(|b| b.is_ascii_uppercase()) {
        return LowerStr::Borrowed(input);
    }
    if input.is_ascii() && input.len() <= buf.len() {
        let len = input.len();
        buf[..len].copy_from_slice(input.as_bytes());
        buf[..len].make_ascii_lowercase();
        // Safety: input was verified ASCII and lowercasing ASCII preserves valid UTF-8
        if let Ok(s) = std::str::from_utf8(&buf[..len]) {
            return LowerStr::Borrowed(s);
        }
    }
    LowerStr::Owned(input.to_ascii_lowercase())
}

fn format_ipv4_stack(ip: Ipv4Addr, buf: &mut [u8; 16]) -> usize {
    use std::io::Write;
    let mut cursor = std::io::Cursor::new(&mut buf[..]);
    let _ = write!(cursor, "{ip}");
    cursor.position() as usize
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
        let expected_yt_count = crate::presets::find_preset("youtube").unwrap().items.len();
        assert_eq!(
            cfg.rules.iter().filter(|r| r.folder_id == Some(yt_folder_id)).count(),
            expected_yt_count
        );

        for dom in [
            "www.youtube.com",
            "rr1---sn-abc.googlevideo.com",
            "jnn-pa.googleapis.com",
            "yt3.googleusercontent.com",
        ] {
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

    #[test]
    fn preset_chatgpt_matches_app_and_login_domains() {
        let mut cfg = AppConfig::default();
        cfg.default_action = RuleAction::Direct;
        cfg.set_preset_enabled("chatgpt", true);

        let app_ctx = ConnectionContext {
            process_name: "ChatGPT.exe".to_string(),
            process_path: String::new(),
            dst_ip: Ipv4Addr::new(104, 18, 41, 241),
            dst_port: 443,
            domain: None,
        };
        assert_eq!(evaluate_rules(&cfg, &app_ctx).action, RuleAction::ActiveProxy);

        for dom in [
            "chatgpt.com",
            "auth.openai.com",
            "challenges.cloudflare.com",
            "cdn.auth0.com",
            "openai-api.arkoselabs.com",
        ] {
            let web_ctx = ConnectionContext {
                process_name: "firefox.exe".to_string(),
                process_path: String::new(),
                dst_ip: Ipv4Addr::new(8, 47, 69, 0),
                dst_port: 443,
                domain: Some(dom.to_string()),
            };
            assert_eq!(
                evaluate_rules(&cfg, &web_ctx).action,
                RuleAction::ActiveProxy,
                "Expected ActiveProxy for {dom}"
            );
        }
    }

    #[test]
    fn all_best_presets_cover_apps_login_and_challenges() {
        let make_ctx = |proc_name: &str, ip: Ipv4Addr, dom: Option<&str>| ConnectionContext {
            process_name: proc_name.to_string(),
            process_path: String::new(),
            dst_ip: ip,
            dst_port: 443,
            domain: dom.map(str::to_string),
        };
        let dummy_ip = Ipv4Addr::new(1, 2, 3, 4);

        // Claude / Claude Code
        {
            let mut cfg = AppConfig::default();
            cfg.set_preset_enabled("claude", true);
            for proc_name in ["Claude.exe", "claude.exe"] {
                assert_eq!(
                    evaluate_rules(&cfg, &make_ctx(proc_name, dummy_ip, None)).action,
                    RuleAction::ActiveProxy
                );
            }
            for dom in [
                "claude.ai",
                "api.anthropic.com",
                "platform.claude.com",
                "code.claude.com",
                "bridge.claudeusercontent.com",
                "challenges.cloudflare.com",
            ] {
                assert_eq!(
                    evaluate_rules(&cfg, &make_ctx("firefox.exe", dummy_ip, Some(dom))).action,
                    RuleAction::ActiveProxy,
                    "claude preset missed {dom}"
                );
            }
            assert_eq!(
                evaluate_rules(
                    &cfg,
                    &make_ctx("node.exe", Ipv4Addr::new(160, 79, 104, 10), None)
                )
                .action,
                RuleAction::ActiveProxy
            );
        }

        // Discord
        {
            let mut cfg = AppConfig::default();
            cfg.set_preset_enabled("discord", true);
            assert_eq!(
                evaluate_rules(&cfg, &make_ctx("Discord.exe", dummy_ip, None)).action,
                RuleAction::ActiveProxy
            );
            for dom in [
                "gateway.discord.gg",
                "cdn.discordapp.com",
                "challenges.cloudflare.com",
                "js.hcaptcha.com",
                "foo.discordsays.com",
            ] {
                assert_eq!(
                    evaluate_rules(&cfg, &make_ctx("firefox.exe", dummy_ip, Some(dom))).action,
                    RuleAction::ActiveProxy,
                    "discord preset missed {dom}"
                );
            }
        }

        // Instagram
        {
            let mut cfg = AppConfig::default();
            cfg.set_preset_enabled("instagram", true);
            for dom in [
                "instagram.com",
                "accountscenter.meta.com",
                "www.facebook.com",
                "l.fbsbx.com",
                "ig.me",
            ] {
                assert_eq!(
                    evaluate_rules(&cfg, &make_ctx("firefox.exe", dummy_ip, Some(dom))).action,
                    RuleAction::ActiveProxy,
                    "instagram preset missed {dom}"
                );
            }
        }

        // X (Twitter)
        {
            let mut cfg = AppConfig::default();
            cfg.set_preset_enabled("x_twitter", true);
            for dom in [
                "x.com",
                "api.x.com",
                "abs.twimg.com",
                "client-api.arkoselabs.com",
                "challenges.cloudflare.com",
            ] {
                assert_eq!(
                    evaluate_rules(&cfg, &make_ctx("firefox.exe", dummy_ip, Some(dom))).action,
                    RuleAction::ActiveProxy,
                    "x_twitter preset missed {dom}"
                );
            }
        }

        // Spotify (and verify non-Spotify akamaized.net stays Direct)
        {
            let mut cfg = AppConfig::default();
            cfg.set_preset_enabled("spotify", true);
            assert_eq!(
                evaluate_rules(&cfg, &make_ctx("Spotify.exe", dummy_ip, None)).action,
                RuleAction::ActiveProxy
            );
            for dom in [
                "accounts.spotify.com",
                "audio-ak-spotify-com.akamaized.net",
                "image-cdn.spotifycdn.com",
                "spoti.fi",
            ] {
                assert_eq!(
                    evaluate_rules(&cfg, &make_ctx("firefox.exe", dummy_ip, Some(dom))).action,
                    RuleAction::ActiveProxy,
                    "spotify preset missed {dom}"
                );
            }
            assert_eq!(
                evaluate_rules(
                    &cfg,
                    &make_ctx("firefox.exe", dummy_ip, Some("foo.akamaized.net"))
                )
                .action,
                RuleAction::Direct
            );
        }

        // Telegram
        {
            let mut cfg = AppConfig::default();
            cfg.set_preset_enabled("telegram", true);
            for proc_name in ["Telegram.exe", "AyuGram.exe"] {
                assert_eq!(
                    evaluate_rules(&cfg, &make_ctx(proc_name, dummy_ip, None)).action,
                    RuleAction::ActiveProxy
                );
            }
            for dom in ["web.telegram.org", "t.me", "telesco.pe"] {
                assert_eq!(
                    evaluate_rules(&cfg, &make_ctx("firefox.exe", dummy_ip, Some(dom))).action,
                    RuleAction::ActiveProxy,
                    "telegram preset missed {dom}"
                );
            }
            assert_eq!(
                evaluate_rules(
                    &cfg,
                    &make_ctx("Telegram.exe", Ipv4Addr::new(149, 154, 167, 50), None)
                )
                .action,
                RuleAction::ActiveProxy
            );
        }

        // GitHub
        {
            let mut cfg = AppConfig::default();
            cfg.set_preset_enabled("github", true);
            for dom in [
                "github.com",
                "objects.githubusercontent.com",
                "user.github.io",
                "ghcr.io",
                "octocaptcha.com",
                "github-api.arkoselabs.com",
            ] {
                assert_eq!(
                    evaluate_rules(&cfg, &make_ctx("firefox.exe", dummy_ip, Some(dom))).action,
                    RuleAction::ActiveProxy,
                    "github preset missed {dom}"
                );
            }
        }

        // DNS routing check across presets
        {
            let mut cfg = AppConfig::default();
            cfg.set_preset_enabled("claude", true);
            cfg.set_preset_enabled("youtube", true);
            cfg.set_preset_enabled("spotify", true);

            for dom in [
                "api.anthropic.com",
                "claude.ai",
                "platform.claude.com",
                "jnn-pa.googleapis.com",
                "audio-ak-spotify-com.akamaized.net",
            ] {
                assert_eq!(
                    resolve_dns_proxy_action(&cfg, Some(dom)),
                    RuleAction::ActiveProxy,
                    "DNS proxy routing missed {dom}"
                );
            }
            assert_eq!(
                resolve_dns_proxy_action(&cfg, Some("foo.akamaized.net")),
                RuleAction::Direct
            );

            let compiled = CompiledRules::compile(&cfg);
            assert!(compiled.has_app_rules);
            assert!(compiled.has_domain_rules);
            for dom in [
                "api.anthropic.com",
                "rr2---sn-abc.googlevideo.com",
                "yt4.googleusercontent.com",
                "audio-ak-spotify-com.akamaized.net",
            ] {
                assert_eq!(
                    compiled.resolve_dns_action(Some(dom)),
                    RuleAction::ActiveProxy
                );
                assert_eq!(
                    compiled.evaluate(&make_ctx("chrome.exe", dummy_ip, Some(dom))).action,
                    RuleAction::ActiveProxy
                );
            }
            assert_eq!(
                compiled.evaluate(&make_ctx("chrome.exe", Ipv4Addr::new(192, 168, 0, 5), Some("claude.ai"))).action,
                RuleAction::Direct
            );
        }
    }
}
