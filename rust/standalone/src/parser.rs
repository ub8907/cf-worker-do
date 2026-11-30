use base64::{engine::general_purpose, Engine as _};

use crate::config::SPEEDTEST_DOMAINS;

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

pub fn normalize_domain(raw: &str) -> Result<String, &'static str> {
    let mut s = raw.trim().to_ascii_lowercase();
    if s.is_empty() {
        return Err("Empty domain");
    }
    for scheme in ["https://", "http://", "wss://", "ws://"] {
        if let Some(rest) = s.strip_prefix(scheme) {
            s = rest.to_string();
            break;
        }
    }
    if let Some((before_path, _)) = s.split_once('/') {
        s = before_path.to_string();
    }
    if let Some((before_query, _)) = s.split_once('?') {
        s = before_query.to_string();
    }
    let stripped = s
        .strip_suffix(":443")
        .or_else(|| s.strip_suffix(":80"))
        .unwrap_or(&s);
    valid_host(stripped)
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
