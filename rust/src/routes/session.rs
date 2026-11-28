use std::cell::RefCell;
use std::rc::Rc;

use worker::{Headers, Method, Request, Response, Result};

use crate::config::env::AppConfig;
use crate::telegram::crypto::mk_cfg;
use crate::telegram::frame::enc_frame;
use crate::telegram::gateway::LeaseMap;
use crate::telegram::token::{check_seed, mint_sess, sig_check, token_from, Lease};
use crate::telegram::wire::validate_handshake;

fn empty_status(status: u16) -> Result<Response> {
    Ok(Response::empty()?.with_status(status))
}

fn is_octet(req: &Request) -> bool {
    req.headers()
        .get("Content-Type")
        .ok()
        .flatten()
        .map(|ct| {
            ct.split(';')
                .next()
                .map(|s| s.trim().eq_ignore_ascii_case("application/octet-stream"))
                .unwrap_or(false)
        })
        .unwrap_or(false)
}

pub async fn session_route(
    mut req: Request,
    config: &AppConfig,
    leases: &Rc<RefCell<LeaseMap>>,
) -> Result<Response> {
    let Ok(cfg) = mk_cfg(Some(&config.secret), &config.main_id) else {
        return empty_status(500);
    };

    let method = req.method();
    let auth_hdr = req.headers().get("Authorization").ok().flatten();
    let auth = token_from(auth_hdr.as_deref());

    if method == Method::Delete {
        let Some(token) = auth else {
            return empty_status(404);
        };
        if !sig_check(&token, &cfg.seed, "session") {
            return empty_status(404);
        }
        let mut map = leases.borrow_mut();
        if let Some(lease) = map.get_mut(&token) {
            lease.deleted = true;
        } else if let Ok(mut lease) = Lease::from_token(&token) {
            lease.deleted = true;
            map.insert(token, lease);
        }
        return empty_status(204);
    }

    if method != Method::Post || !is_octet(&req) {
        return empty_status(404);
    }
    let Some(seed_token) = auth else {
        return empty_status(404);
    };
    if !check_seed(&seed_token, &cfg.seed) {
        return empty_status(404);
    }

    let Ok(body) = req.bytes().await else {
        return empty_status(404);
    };
    if validate_handshake(&body).is_err() {
        return empty_status(404);
    }

    let Ok(token) = mint_sess(&cfg.seed) else {
        return empty_status(500);
    };
    let Ok(welcome) = enc_frame(0x11, 0, &[]) else {
        return empty_status(500);
    };

    let headers = Headers::new();
    headers.set("Content-Type", "application/octet-stream")?;
    headers.set("Cache-Control", "no-store")?;
    headers.set("X-Session-Token", &token)?;
    headers.set("X-Carrier-Mode", "websocket-lanes")?;

    Ok(Response::from_bytes(welcome)?.with_headers(headers))
}
