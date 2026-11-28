use std::cell::RefCell;
use std::rc::Rc;

use url::Url;
use worker::{Method, Request, Response, Result};

use crate::config::constants::pry_ip_key;
use crate::config::env::AppConfig;
use crate::telegram::crypto::mk_cfg;
use crate::telegram::gateway::LeaseMap;
use crate::telegram::lane::{handle_lane_upgrade, parse_lane_offer};
use crate::tunnel::vls::handle_vls_request;

fn not_found() -> Result<Response> {
    Ok(Response::empty()?.with_status(404))
}

fn origin_string(url: &Url) -> String {
    let scheme = url.scheme();
    let host = url.host_str().unwrap_or("");
    match url.port() {
        Some(p) => format!("{scheme}://{host}:{p}"),
        None => format!("{scheme}://{host}"),
    }
}

pub fn lane_route(
    req: &Request,
    url: &Url,
    config: &AppConfig,
    leases: Rc<RefCell<LeaseMap>>,
) -> Result<Response> {
    let Ok(cfg) = mk_cfg(Some(&config.secret), &config.main_id) else {
        return Ok(Response::empty()?.with_status(500));
    };

    let upgrade_ws = req
        .headers()
        .get("Upgrade")
        .ok()
        .flatten()
        .map(|v| v.eq_ignore_ascii_case("websocket"))
        .unwrap_or(false);

    if req.method() != Method::Get || !upgrade_ws {
        return not_found();
    }

    if let Some(origin) = req.headers().get("Origin").ok().flatten() {
        if origin != origin_string(url) {
            return not_found();
        }
    }

    let Some(offer) = parse_lane_offer(req) else {
        return not_found();
    };

    handle_lane_upgrade(&cfg, offer, leases)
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

pub fn tunnel_ws_route(req: &Request, url: &Url, config: &AppConfig) -> Result<Response> {
    let pathname = url.path();
    let key = pry_ip_key();
    let prefix = format!("/{key}=");

    let ws_path_relay = if pathname.starts_with(&prefix) && pathname.len() > 9 {
        let decoded = pct_decode(&pathname[9..]);
        let trimmed = decoded.trim().to_string();
        if trimmed.is_empty() {
            None
        } else {
            Some(trimmed)
        }
    } else {
        None
    };

    let custom_relay = ws_path_relay
        .or_else(|| {
            url.query_pairs()
                .find(|(k, _)| k.as_ref() == key)
                .map(|(_, v)| v.into_owned())
                .filter(|s| !s.trim().is_empty())
        })
        .or_else(|| {
            req.headers()
                .get(&key)
                .ok()
                .flatten()
                .filter(|s| !s.trim().is_empty())
        });

    handle_vls_request(req, config, custom_relay)
}
