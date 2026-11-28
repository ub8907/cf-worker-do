use base64::{engine::general_purpose, Engine as _};

use crate::config::constants::SPEEDTEST_DOMAINS;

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

pub fn rand_bytes(n: usize) -> Result<Vec<u8>, String> {
    let mut buf = vec![0u8; n];
    getrandom::getrandom(&mut buf).map_err(|e| format!("RNG error: {e}"))?;
    Ok(buf)
}

pub fn now_ms() -> u64 {
    #[cfg(target_arch = "wasm32")]
    {
        js_sys::Date::now() as u64
    }
    #[cfg(not(target_arch = "wasm32"))]
    {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_millis() as u64)
            .unwrap_or(0)
    }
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
