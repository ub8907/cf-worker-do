use url::Url;
use worker::{Headers, Method, Request, Response, Result, Storage};

use crate::config::env::AppConfig;
use crate::pages::bridge::create_bridge_response;
use crate::pages::dashboard::get_home_page;
use crate::services::relay::save_relay_ip_to_storage;
use crate::telegram::crypto::mk_cfg;
use crate::telegram::gateway::gate;
use crate::telegram::token::mk_seed;

pub fn gate_page(req: &Request, url: &Url, config: &AppConfig) -> Option<Result<Response>> {
    if req.method() != Method::Get {
        return None;
    }
    let cfg = mk_cfg(Some(&config.secret), &config.main_id).ok()?;
    let host = gate(url, &cfg.skey)?;
    let seed = mk_seed(&cfg.seed).ok()?;
    Some(create_bridge_response(&host, &seed))
}

pub fn home_route(req: &Request, url: &Url, config: &AppConfig) -> Result<Response> {
    if let Some(bridge_res) = gate_page(req, url, config) {
        return bridge_res;
    }
    get_home_page(req, config)
}

fn pct_decode_path_segment(s: &str) -> String {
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

pub async fn relay_route(
    storage: Option<&mut Storage>,
    pathname: &str,
) -> Result<Option<(Response, Option<String>)>> {
    if pathname.len() < 9 {
        return Ok(None);
    }
    let raw = pct_decode_path_segment(&pathname[9..]);
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok(None);
    }

    let updated = if let Some(st) = storage {
        save_relay_ip_to_storage(st, trimmed).await
    } else {
        Some(trimmed.to_string())
    };

    let display = updated.as_deref().unwrap_or("");
    let body = format!("set relayIP to: {display}\n\n");
    let headers = Headers::new();
    headers.set("Content-Type", "text/plain; charset=utf-8")?;
    headers.set(
        "Cache-Control",
        "no-store, no-cache, must-revalidate, max-age=0",
    )?;
    let resp = Response::ok(body)?.with_headers(headers);
    Ok(Some((resp, updated)))
}
