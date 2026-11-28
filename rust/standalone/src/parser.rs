use base64::{engine::general_purpose, Engine as _};
use url::Url;

use crate::config::{s5_scheme, SPEEDTEST_DOMAINS};

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RelayType {
    S5,
    Http,
    Https,
    Direct,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RelayConf {
    pub kind: RelayType,
    pub host: String,
    pub port: u16,
    pub username: String,
    pub password: String,
}

pub fn pct_decode(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let Ok(hex_str) = std::str::from_utf8(&bytes[i + 1..i + 3]) {
                if let Ok(val) = u8::from_str_radix(hex_str, 16) {
                    out.push(val);
                    i += 3;
                    continue;
                }
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

pub fn parse_pry_address(server_str: &str) -> Option<RelayConf> {
    let trimmed = server_str.trim();
    if trimmed.is_empty() {
        return None;
    }

    let s5 = s5_scheme();
    let s_prefix = ["s", "ocks://"].concat();
    let s5_prefix = format!("{s5}://");

    if trimmed.starts_with(&s_prefix) || trimmed.starts_with(&s5_prefix) {
        let normalized = if trimmed.starts_with(&s5_prefix) {
            trimmed.to_string()
        } else {
            format!("{s5_prefix}{}", &trimmed[s_prefix.len()..])
        };
        let parsed = Url::parse(&normalized).ok()?;
        let host = parsed.host_str()?.to_string();
        let port = parsed.port().unwrap_or(1080);
        return Some(RelayConf {
            kind: RelayType::S5,
            host,
            port,
            username: pct_decode(parsed.username()),
            password: pct_decode(parsed.password().unwrap_or("")),
        });
    }

    if trimmed.starts_with("http://") || trimmed.starts_with("https://") {
        let parsed = Url::parse(trimmed).ok()?;
        let host = parsed.host_str()?.to_string();
        let is_https = trimmed.starts_with("https://");
        let port = parsed.port().unwrap_or(if is_https { 443 } else { 80 });
        return Some(RelayConf {
            kind: if is_https {
                RelayType::Https
            } else {
                RelayType::Http
            },
            host,
            port,
            username: pct_decode(parsed.username()),
            password: pct_decode(parsed.password().unwrap_or("")),
        });
    }

    if trimmed.starts_with('[') {
        if let Some(close_bracket) = trimmed.find(']') {
            if close_bracket > 0 {
                let host = trimmed[1..close_bracket].to_string();
                let rest = &trimmed[close_bracket + 1..];
                if let Some(port_str) = rest.strip_prefix(':') {
                    if let Ok(port) = port_str.parse::<u16>() {
                        if port > 0 {
                            return Some(RelayConf {
                                kind: RelayType::Direct,
                                host,
                                port,
                                username: String::new(),
                                password: String::new(),
                            });
                        }
                    }
                }
                return Some(RelayConf {
                    kind: RelayType::Direct,
                    host,
                    port: 443,
                    username: String::new(),
                    password: String::new(),
                });
            }
        }
    }

    if let Some(last_colon) = trimmed.rfind(':') {
        if last_colon > 0 {
            let host = trimmed[..last_colon].to_string();
            let port_str = &trimmed[last_colon + 1..];
            if let Ok(port) = port_str.parse::<u16>() {
                if port > 0 {
                    return Some(RelayConf {
                        kind: RelayType::Direct,
                        host,
                        port,
                        username: String::new(),
                        password: String::new(),
                    });
                }
            }
        }
    }

    Some(RelayConf {
        kind: RelayType::Direct,
        host: trimmed.to_string(),
        port: 443,
        username: String::new(),
        password: String::new(),
    })
}

pub fn valid_host(v: &str) -> Result<String, &'static str> {
    let host = v.trim().to_ascii_lowercase();
    let host = host.strip_suffix('.').unwrap_or(&host).to_string();
    if !host.contains('.') || host.len() > 253 || host.contains(':') {
        return Err("Invalid host");
    }
    for label in host.split('.') {
        let b = label.as_bytes();
        if b.is_empty() || b.len() > 63 {
            return Err("Invalid host");
        }
        let first = b[0];
        let last = b[b.len() - 1];
        if !first.is_ascii_alphanumeric() || !last.is_ascii_alphanumeric() {
            return Err("Invalid host");
        }
        if !b.iter().all(|&c| c.is_ascii_alphanumeric() || c == b'-') {
            return Err("Invalid host");
        }
    }
    Ok(host)
}

pub fn norm_hex(v: &str) -> String {
    let trimmed = v.trim().to_ascii_lowercase();
    let b = trimmed.as_bytes();
    if b.len() == 36
        && b[8] == b'-'
        && b[13] == b'-'
        && b[18] == b'-'
        && b[23] == b'-'
        && b.iter()
            .enumerate()
            .all(|(i, &c)| matches!(i, 8 | 13 | 18 | 23) || c.is_ascii_hexdigit())
    {
        return trimmed.replace('-', "");
    }
    trimmed
}

pub fn format_identifier(bytes: &[u8]) -> Option<String> {
    if bytes.len() < 16 {
        return None;
    }
    let b = &bytes[..16];
    Some(format!(
        "{:02x}{:02x}{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
        b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7],
        b[8], b[9], b[10], b[11], b[12], b[13], b[14], b[15]
    ))
}

pub fn is_speedtest_site(hostname: &str) -> bool {
    if hostname.is_empty() {
        return false;
    }
    let lower = hostname.to_ascii_lowercase();
    for &domain in SPEEDTEST_DOMAINS {
        if lower == domain || lower.ends_with(&format!(".{domain}")) {
            return true;
        }
    }
    false
}

pub fn base64_to_bytes_early_data(b64_str: &str) -> Result<Option<Vec<u8>>, String> {
    if b64_str.is_empty() {
        return Ok(None);
    }
    let normalized = b64_str.replace('-', "+").replace('_', "/");
    let pad = (4 - (normalized.len() % 4)) % 4;
    let padded = format!("{normalized}{}", "=".repeat(pad));
    general_purpose::STANDARD
        .decode(padded.as_bytes())
        .map(Some)
        .map_err(|e| format!("Invalid early data base64: {e}"))
}

pub fn b64_url_encode(data: &[u8]) -> String {
    general_purpose::URL_SAFE_NO_PAD.encode(data)
}

pub fn b64_url_decode(s: &str) -> Result<Vec<u8>, String> {
    general_purpose::URL_SAFE_NO_PAD
        .decode(s.as_bytes())
        .or_else(|_| {
            let norm = s.replace('-', "+").replace('_', "/");
            let pad = (4 - (norm.len() % 4)) % 4;
            let padded = format!("{norm}{}", "=".repeat(pad));
            general_purpose::STANDARD.decode(padded.as_bytes())
        })
        .map_err(|e| format!("Invalid base64url: {e}"))
}

pub fn b64_std_encode(data: &[u8]) -> String {
    general_purpose::STANDARD.encode(data)
}

pub fn html_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            _ => out.push(ch),
        }
    }
    out
}

pub fn now_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}
