use url::Url;

use crate::config::constants::s5_scheme;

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

fn pct_decode(s: &str) -> String {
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
            kind: if is_https { RelayType::Https } else { RelayType::Http },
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
    if trimmed.bytes().all(|c| c.is_ascii_hexdigit() || c == b'-') {
        let stripped = trimmed.replace('-', "");
        let sb = stripped.as_bytes();
        let valid_32 = sb.len() == 32;
        let valid_34 = sb.len() == 34
            && (stripped.starts_with("dd")
                || stripped.starts_with("ee")
                || stripped.starts_with("ef"));
        if valid_32 || valid_34 {
            return stripped;
        }
    }
    trimmed
}

pub fn norm_uuid(v: &str) -> String {
    let trimmed = v.trim();
    if trimmed.bytes().all(|c| c.is_ascii_hexdigit() || c == b'-') {
        let stripped = trimmed.replace('-', "").to_ascii_lowercase();
        if stripped.len() == 32 {
            return format!(
                "{}-{}-{}-{}-{}",
                &stripped[0..8],
                &stripped[8..12],
                &stripped[12..16],
                &stripped[16..20],
                &stripped[20..32]
            );
        }
    }
    trimmed.to_string()
}
