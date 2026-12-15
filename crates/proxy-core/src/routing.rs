use app_core::{ExitMode, ExitProfile, ProxyConfig};
use regex::Regex;
use std::net::IpAddr;
use std::sync::OnceLock;

pub const ROUTING_TEMPLATE: &str = include_str!("../../../assets/routing-template.js");
pub const VERGE_MANAGED_MARKER: &str = "// [LA-CONSOLE-MANAGED:LA-VPS-ONLY]";
pub const VERGE_DEFAULT_SCRIPT: &str = "// Define main function (script entry)\n\nfunction main(config, profileName) {\n  return config;\n}\n";
pub const FLCLASH_SCRIPT_ID: i64 = 376_000_000_000_000_001;
pub const FLCLASH_SCRIPT_LABEL: &str = "LA-VPS-ONLY";

fn replace_js_const(content: &str, name: &str, raw_js_value: &str) -> String {
    let pattern = format!(r"(?m)^(const\s+{}\s*=\s*)[^;]*;", regex::escape(name));
    let re = Regex::new(&pattern).expect("valid js const regex");
    re.replace(content, |caps: &regex::Captures<'_>| {
        format!("{}{};", &caps[1], raw_js_value)
    })
    .into_owned()
}

fn js_string(s: &str) -> String {
    serde_json::to_string(s)
        .unwrap_or_else(|_| "\"\"".into())
        .replace('\u{2028}', "\\u2028")
        .replace('\u{2029}', "\\u2029")
}

pub fn is_verge_script_managed(content: &str) -> bool {
    if content.is_empty() {
        return false;
    }
    if content.contains(VERGE_MANAGED_MARKER) {
        return true;
    }
    content.contains("LA-EXIT") && content.contains("LA-VPS-ONLY")
}

/// Strip `//` and `/* ... */` JS comments while respecting single, double, and template strings.
fn strip_js_comments(src: &str) -> String {
    let mut out = String::with_capacity(src.len());
    let mut chars = src.chars().peekable();
    let mut quote: Option<char> = None;
    let mut escaped = false;
    while let Some(c) = chars.next() {
        if let Some(q) = quote {
            out.push(c);
            if escaped {
                escaped = false;
            } else if c == '\\' {
                escaped = true;
            } else if c == q {
                quote = None;
            }
            continue;
        }
        match c {
            '\'' | '"' | '`' => {
                quote = Some(c);
                out.push(c);
            }
            '/' if chars.peek() == Some(&'/') => {
                chars.next();
                for nc in chars.by_ref() {
                    if nc == '\n' {
                        out.push('\n');
                        break;
                    }
                }
            }
            '/' if chars.peek() == Some(&'*') => {
                chars.next();
                while let Some(nc) = chars.next() {
                    if nc == '*' && chars.peek() == Some(&'/') {
                        chars.next();
                        break;
                    }
                }
            }
            _ => out.push(c),
        }
    }
    out
}

pub fn is_verge_script_default(content: &str) -> bool {
    static FN_MAIN: OnceLock<Regex> = OnceLock::new();
    static ARROW_MAIN: OnceLock<Regex> = OnceLock::new();

    if content.trim().is_empty() {
        return true;
    }
    let stripped = strip_js_comments(content);
    let compact: String = stripped.chars().filter(|c| !c.is_whitespace()).collect();
    if compact.is_empty() {
        return true;
    }
    let fn_ok = FN_MAIN
        .get_or_init(|| {
            Regex::new(r"^functionmain\([A-Za-z0-9_$,]*\)\{return[A-Za-z0-9_$]+;?\}$").expect("re")
        })
        .is_match(&compact);
    if fn_ok {
        return true;
    }
    ARROW_MAIN
        .get_or_init(|| {
            Regex::new(
                r"^(?:const|let|var)main=\(?[A-Za-z0-9_$,]*\)?=>\{?return[A-Za-z0-9_$]+;?\}?;?$",
            )
            .expect("re")
        })
        .is_match(&compact)
}

/// Render the Fail-Closed Mihomo/Clash routing JS script from `ExitProfile` + `ProxyConfig`.
/// Optionally chains a pre-existing user Clash Verge Rev global script inside an isolated block.
pub fn render_routing_script(
    exit: &ExitProfile,
    socks_pass: Option<&str>,
    proxy_cfg: &ProxyConfig,
    prev_global_script: Option<&str>,
) -> String {
    let mut txt = ROUTING_TEMPLATE.replace("\r\n", "\n");
    let host = exit.normalized_host();

    let (exit_host, exit_port, exit_user, exit_pass, vps_server, vps_port) = match exit.mode {
        ExitMode::Ssh => (
            "127.0.0.1".to_string(),
            1080u16,
            String::new(),
            String::new(),
            host,
            exit.port,
        ),
        ExitMode::Socks5 => (
            host,
            exit.port,
            exit.user.clone(),
            socks_pass.unwrap_or_default().to_string(),
            String::new(),
            22u16,
        ),
    };

    txt = replace_js_const(&txt, "EXIT_MODE", &js_string(exit.mode.as_str()));
    txt = replace_js_const(&txt, "EXIT_HOST", &js_string(&exit_host));
    txt = replace_js_const(&txt, "EXIT_PORT", &exit_port.to_string());
    txt = replace_js_const(&txt, "EXIT_USER", &js_string(&exit_user));
    txt = replace_js_const(&txt, "EXIT_PASS", &js_string(&exit_pass));
    txt = replace_js_const(&txt, "VPS_SERVER", &js_string(&vps_server));
    txt = replace_js_const(&txt, "VPS_PORT", &vps_port.to_string());
    txt = replace_js_const(&txt, "LOCAL_PORT", &exit.local_port.to_string());
    txt = replace_js_const(
        &txt,
        "PIN_GOOGLE",
        if proxy_cfg.pin_google {
            "true"
        } else {
            "false"
        },
    );
    txt = replace_js_const(
        &txt,
        "PIN_CLAUDE",
        if proxy_cfg.pin_claude {
            "true"
        } else {
            "false"
        },
    );
    txt = replace_js_const(
        &txt,
        "PIN_CHATGPT",
        if proxy_cfg.pin_chatgpt {
            "true"
        } else {
            "false"
        },
    );
    txt = replace_js_const(
        &txt,
        "PIN_SHARED_SAAS",
        if proxy_cfg.pin_shared_saas {
            "true"
        } else {
            "false"
        },
    );
    txt = replace_js_const(
        &txt,
        "BYPASS_TELEMETRY",
        if proxy_cfg.bypass_telemetry {
            "true"
        } else {
            "false"
        },
    );

    if let Some(prev) = prev_global_script
        && !prev.trim().is_empty()
        && !is_verge_script_default(prev)
        && !is_verge_script_managed(prev)
    {
        let body = prev.trim_end_matches(['\r', '\n']);
        let wrapper = format!(
            "\n\n// --- Chained previous Clash Verge Rev global script (original backed up) ---\n\
             function __laRunPrevGlobalScript(__laCfg, __laProfileName) {{\n\
               var main = undefined;\n\
               {{\n\
             {body}\n\
                 ;\n\
                 if (typeof main === \"function\") {{\n\
                   return main(__laCfg, __laProfileName);\n\
                 }}\n\
               }}\n\
               return __laCfg;\n\
             }}\n"
        );
        txt = format!("{}{wrapper}", txt.trim_end_matches(['\r', '\n']));
    } else if !txt.ends_with('\n') {
        txt.push('\n');
    }

    txt
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum RouteState {
    On,
    Off,
    Legacy,
    Unknown,
}

impl RouteState {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::On => "on",
            Self::Off => "off",
            Self::Legacy => "legacy",
            Self::Unknown => "unknown",
        }
    }
}

fn hosts_match(a: &str, b: &str) -> bool {
    let a = a.trim().trim_start_matches('[').trim_end_matches(']');
    let b = b.trim().trim_start_matches('[').trim_end_matches(']');
    if let (Ok(ia), Ok(ib)) = (a.parse::<IpAddr>(), b.parse::<IpAddr>()) {
        return ia == ib;
    }
    a.eq_ignore_ascii_case(b)
}

/// Detect Fail-Closed route state from live Mihomo/Clash YAML (ignores comments and requires actual rules).
pub fn detect_route_state_from_yaml(live_yaml: &str) -> RouteState {
    if let Ok(doc) = serde_yaml::from_str::<serde_yaml::Value>(live_yaml) {
        let group_ok = doc
            .get("proxy-groups")
            .and_then(|v| v.as_sequence())
            .is_some_and(|groups| {
                groups.iter().any(|g| {
                    let is_name = g
                        .get("name")
                        .and_then(|v| v.as_str())
                        .is_some_and(|n| n == "LA-VPS-ONLY");
                    let only_la_exit = g
                        .get("proxies")
                        .and_then(|v| v.as_sequence())
                        .is_some_and(|ps| ps.len() == 1 && ps[0].as_str() == Some("LA-EXIT"));
                    is_name && only_la_exit
                })
            });
        let has_rule = doc
            .get("rules")
            .and_then(|v| v.as_sequence())
            .is_some_and(|rules| {
                rules.iter().any(|r| {
                    r.as_str()
                        .is_some_and(|s| s.ends_with(",LA-VPS-ONLY") || s.contains(",LA-VPS-ONLY,"))
                })
            });
        if group_ok && has_rule {
            return RouteState::On;
        }
        let legacy = doc
            .get("rules")
            .and_then(|v| v.as_sequence())
            .is_some_and(|rules| {
                rules
                    .iter()
                    .any(|r| r.as_str().is_some_and(|s| s.contains("IP-ASN,15169")))
            });
        if legacy {
            return RouteState::Legacy;
        }
        return RouteState::Off;
    }

    // Fallback for non-standard YAML (e.g. duplicate keys): scan non-comment lines.
    let mut has_group = false;
    let mut has_rule = false;
    let mut has_legacy = false;
    for raw in live_yaml.lines() {
        let line = strip_yaml_inline_comment(raw.trim_start_matches('\u{FEFF}')).trim();
        if line.is_empty() {
            continue;
        }
        if line.contains("LA-VPS-ONLY") {
            if line.contains(",LA-VPS-ONLY") {
                has_rule = true;
            }
            if line.contains("name:") {
                has_group = true;
            }
        }
        if line.contains("IP-ASN,15169") {
            has_legacy = true;
        }
    }
    if has_group && has_rule {
        RouteState::On
    } else if has_legacy {
        RouteState::Legacy
    } else {
        RouteState::Off
    }
}

/// Verify that the live generated Clash config's `LA-EXIT` proxy node, `LA-VPS-ONLY` Fail-Closed group,
/// and pinned AI routing rules match `exit` and `proxy_cfg`.
pub fn live_config_matches_exit_and_pins(
    live_yaml: &str,
    exit: &ExitProfile,
    proxy_cfg: &ProxyConfig,
) -> bool {
    if !live_config_matches_target(live_yaml, exit) {
        return false;
    }
    if detect_route_state_from_yaml(live_yaml) != RouteState::On {
        return false;
    }
    // Check that enabled pins actually produced LA-VPS-ONLY rules in the live YAML.
    let check_marker = |marker: &str| {
        live_yaml.lines().any(|raw| {
            let line = strip_yaml_inline_comment(raw.trim_start_matches('\u{FEFF}')).trim();
            line.contains(marker) && line.contains(",LA-VPS-ONLY")
        })
    };
    if proxy_cfg.pin_google && !check_marker("antigravity.google") {
        return false;
    }
    if proxy_cfg.pin_claude && !check_marker("claude.ai") {
        return false;
    }
    if proxy_cfg.pin_chatgpt && !check_marker("chatgpt.com") {
        return false;
    }
    true
}

/// Verify that the live generated Clash config's `LA-EXIT` proxy node matches the target host & port
/// and that `LA-VPS-ONLY` is strictly single-member `["LA-EXIT"]` with `type: socks5` and `udp != true`.
pub fn live_config_matches_target(live_yaml: &str, exit: &ExitProfile) -> bool {
    let want_host = match exit.mode {
        ExitMode::Ssh => "127.0.0.1".to_string(),
        ExitMode::Socks5 => exit.normalized_host(),
    };
    let want_port = match exit.mode {
        ExitMode::Ssh => exit.local_port,
        ExitMode::Socks5 => exit.port,
    };
    if want_host.is_empty() || want_port == 0 {
        return false;
    }

    // Prefer structured YAML inspection when valid YAML.
    if let Ok(doc) = serde_yaml::from_str::<serde_yaml::Value>(live_yaml) {
        let Some(proxies) = doc.get("proxies").and_then(|v| v.as_sequence()) else {
            return false;
        };
        let exit_ok = proxies.iter().any(|p| {
            let name = p.get("name").and_then(|v| v.as_str()).unwrap_or("");
            if !name.eq_ignore_ascii_case("LA-EXIT") {
                return false;
            }
            let ptype = p.get("type").and_then(|v| v.as_str()).unwrap_or("socks5");
            if !ptype.eq_ignore_ascii_case("socks5") {
                return false;
            }
            if p.get("udp").and_then(|v| v.as_bool()) == Some(true) {
                return false;
            }
            let server = p.get("server").and_then(|v| v.as_str()).unwrap_or("");
            let port = p
                .get("port")
                .and_then(|v| v.as_u64())
                .or_else(|| {
                    p.get("port")
                        .and_then(|v| v.as_str())
                        .and_then(|s| s.parse::<u64>().ok())
                })
                .unwrap_or(0);
            hosts_match(server, &want_host) && port == u64::from(want_port)
        });
        if !exit_ok {
            return false;
        }
        let group_ok = doc
            .get("proxy-groups")
            .and_then(|v| v.as_sequence())
            .is_some_and(|groups| {
                groups.iter().any(|g| {
                    let is_name = g.get("name").and_then(|v| v.as_str()) == Some("LA-VPS-ONLY");
                    let is_select = g
                        .get("type")
                        .and_then(|v| v.as_str())
                        .is_none_or(|t| t.eq_ignore_ascii_case("select"));
                    let only_la_exit = g
                        .get("proxies")
                        .and_then(|v| v.as_sequence())
                        .is_some_and(|ps| ps.len() == 1 && ps[0].as_str() == Some("LA-EXIT"));
                    is_name && is_select && only_la_exit
                })
            });
        return group_ok;
    }

    // Fallback line/block-scoped check for partial/non-standard YAML (100% UTF-8 safe; skips comments & stays in `proxies:`).
    let name_re = Regex::new(r#"(?i)\bname\s*:\s*['"]?LA-EXIT['"]?(?:[\s,}\r\n#]|$)"#).expect("re");
    let server_re = Regex::new(r#"(?i)\bserver\s*:\s*['"]?([^'",}\r\n#\s]+)['"]?"#).expect("re");
    let port_re = Regex::new(&format!(
        r#"(?i)\bport\s*:\s*['"]?{}['"]?(?:[\s,}}\r\n#]|$)"#,
        want_port
    ))
    .expect("re");
    let udp_true_re = Regex::new(r#"(?i)\budp\s*:\s*true(?:[\s,}\r\n#]|$)"#).expect("re");

    let has_group = live_yaml.lines().any(|raw| {
        let s = strip_yaml_inline_comment(raw.trim_start_matches('\u{FEFF}')).trim();
        s.contains("LA-VPS-ONLY") && s.contains("LA-EXIT")
    });
    if !has_group {
        return false;
    }

    let lines: Vec<&str> = live_yaml.lines().collect();
    let mut in_proxies = false;
    for (idx, raw_line) in lines.iter().enumerate() {
        let clean_line = strip_yaml_inline_comment(raw_line.trim_start_matches('\u{FEFF}'));
        if clean_line.trim().is_empty() {
            continue;
        }
        if !clean_line.starts_with([' ', '\t', '-']) && clean_line.contains(':') {
            in_proxies = clean_line.trim() == "proxies:";
            continue;
        }
        if !in_proxies {
            continue;
        }
        let Some(m) = name_re.find(clean_line) else {
            continue;
        };
        // Case A: inline YAML flow mapping `{ name: LA-EXIT, server: ..., port: ... }`
        if let Some(open) = clean_line[..m.start()].rfind('{') {
            let rest = &clean_line[open..];
            let end_rel = rest.find('}').map(|p| p + 1).unwrap_or(rest.len());
            let obj = &rest[..end_rel];
            let host_ok = server_re
                .captures(obj)
                .and_then(|c| c.get(1))
                .is_some_and(|s| hosts_match(s.as_str(), &want_host));
            if host_ok && port_re.is_match(obj) && !udp_true_re.is_match(obj) {
                return true;
            }
            continue;
        }
        // Case B: multi-line YAML block list entry under `proxies:`
        let mut start = idx;
        while start > 0 {
            let trimmed = lines[start].trim_start();
            if trimmed.starts_with("- ") || trimmed == "-" {
                break;
            }
            if !lines[start].starts_with([' ', '\t']) && lines[start].contains(':') {
                break;
            }
            start -= 1;
        }
        let item_indent = lines[start]
            .bytes()
            .take_while(|b| *b == b' ' || *b == b'\t')
            .count();
        let mut end = idx + 1;
        while end < lines.len() {
            let l = strip_yaml_inline_comment(lines[end]);
            let trimmed = l.trim();
            if trimmed.is_empty() {
                end += 1;
                continue;
            }
            let indent = l.bytes().take_while(|b| *b == b' ' || *b == b'\t').count();
            if indent < item_indent {
                break;
            }
            if indent == item_indent
                && (trimmed.starts_with("- ") || trimmed == "-" || trimmed.contains(':'))
            {
                break;
            }
            end += 1;
        }
        let block = lines[start..end]
            .iter()
            .map(|l| strip_yaml_inline_comment(l))
            .collect::<Vec<_>>()
            .join("\n");
        let host_ok = server_re
            .captures(&block)
            .and_then(|c| c.get(1))
            .is_some_and(|s| hosts_match(s.as_str(), &want_host));
        if host_ok && port_re.is_match(&block) && !udp_true_re.is_match(&block) {
            return true;
        }
    }
    false
}

fn strip_yaml_inline_comment(s: &str) -> &str {
    let mut in_single = false;
    let mut in_double = false;
    for (idx, ch) in s.char_indices() {
        match ch {
            '\'' if !in_double => in_single = !in_single,
            '"' if !in_single => in_double = !in_double,
            '#' if !in_single
                && !in_double
                && (idx == 0 || s[..idx].ends_with(char::is_whitespace)) =>
            {
                return s[..idx].trim_end();
            }
            _ => {}
        }
    }
    s.trim_end()
}

/// Count unmanaged rules placed before the first `LA-VPS-ONLY` rule in Clash Verge Rev's live YAML.
pub fn count_verge_pre_rules(live_yaml: &str, exit: &ExitProfile) -> Option<usize> {
    let mut in_rules = false;
    let mut unmanaged = 0usize;
    let direct_host = exit.normalized_host();

    let udp_re = Regex::new(r"^AND,\(\(NETWORK,UDP\),.*\),REJECT$").expect("re");
    let ssh_re =
        Regex::new(r"^AND,\(\(PROCESS-NAME,ssh\.exe\),\(DST-PORT,\d+\)\),DIRECT$").expect("re");

    for raw_line in live_yaml.lines() {
        let s = raw_line.trim_start_matches('\u{FEFF}');
        if s.trim().is_empty() || s.trim_start().starts_with('#') {
            continue;
        }
        if !in_rules {
            if !s.starts_with([' ', '\t']) && strip_yaml_inline_comment(s).trim() == "rules:" {
                in_rules = true;
            }
            continue;
        }
        if !s.starts_with(' ') && !s.starts_with('\t') && !s.starts_with('-') && s.contains(':') {
            break;
        }
        if let Some(rest) = s.trim_start().strip_prefix("- ") {
            let rule = strip_yaml_inline_comment(rest)
                .trim()
                .trim_matches('\'')
                .trim_matches('"');
            if rule.ends_with(",LA-VPS-ONLY") || rule.contains(",LA-VPS-ONLY,") {
                return Some(unmanaged);
            }
            if udp_re.is_match(rule)
                || ssh_re.is_match(rule)
                || rule.eq_ignore_ascii_case("DOMAIN,play.googleapis.com,DIRECT")
            {
                continue;
            }
            if !direct_host.is_empty()
                && (rule
                    .eq_ignore_ascii_case(&format!("IP-CIDR,{direct_host}/32,DIRECT,no-resolve"))
                    || rule.eq_ignore_ascii_case(&format!(
                        "IP-CIDR6,{direct_host}/128,DIRECT,no-resolve"
                    ))
                    || rule.eq_ignore_ascii_case(&format!("DOMAIN,{direct_host},DIRECT")))
            {
                continue;
            }
            unmanaged += 1;
        }
    }
    None
}
