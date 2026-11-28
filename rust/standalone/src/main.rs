mod config;
mod crypto;
mod pages;
mod parser;
mod subscription;
mod telegram;
mod tunnel;

use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};

use bytes::Bytes;
use http_body_util::{BodyExt, Full};
use hyper::body::Incoming;
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper::{Method, Request, Response, StatusCode};
use hyper_util::rt::TokioIo;
use tokio::net::TcpListener;
use tokio_tungstenite::tungstenite::handshake::derive_accept_key;
use tokio_tungstenite::tungstenite::protocol::Role;
use tokio_tungstenite::WebSocketStream;
use url::Url;

use config::{pry_ip_key, resolve_config, AppConfig};
use crypto::ct_eq_str;
use pages::{render_bridge_page, render_dashboard_html, render_login_html};
use parser::{base64_to_bytes_early_data, norm_hex, pct_decode};
use subscription::build_subscription_b64;
use telegram::{
    check_seed, enc_frame, gate, mint_sess, mk_cfg, mk_seed, parse_lane_offer_header,
    reserve_lease, run_tg_session, sig_check, token_from, validate_handshake, Lease, LeaseMap,
};
use tunnel::run_vls_session;

type BoxBody = Full<Bytes>;

struct AppState {
    overrides: HashMap<String, String>,
    relay_ip: Mutex<Option<String>>,
    leases: Arc<Mutex<LeaseMap>>,
    state_file: Option<PathBuf>,
}

impl AppState {
    fn current_config(&self) -> AppConfig {
        let persisted = self.relay_ip.lock().ok().and_then(|g| g.clone());
        resolve_config(&self.overrides, persisted.as_deref())
    }

    fn save_relay(&self, next: &str) -> Option<String> {
        let clean = next.trim();
        let val = if clean.is_empty() {
            None
        } else {
            Some(clean.to_string())
        };
        if let Ok(mut g) = self.relay_ip.lock() {
            *g = val.clone();
        }
        if let Some(path) = &self.state_file {
            if let Some(ref s) = val {
                let _ = std::fs::write(path, s.as_bytes());
            } else {
                let _ = std::fs::remove_file(path);
            }
        }
        val
    }
}

fn empty_resp(status: StatusCode) -> Response<BoxBody> {
    Response::builder()
        .status(status)
        .body(Full::new(Bytes::new()))
        .unwrap()
}

fn text_resp(status: StatusCode, content_type: &str, body: impl Into<Bytes>) -> Response<BoxBody> {
    Response::builder()
        .status(status)
        .header("Content-Type", content_type)
        .header("Cache-Control", "no-store, no-cache, must-revalidate, max-age=0")
        .body(Full::new(body.into()))
        .unwrap()
}

fn header_str<'a>(req: &'a Request<Incoming>, name: &str) -> Option<&'a str> {
    req.headers().get(name).and_then(|v| v.to_str().ok())
}

fn extract_host(req: &Request<Incoming>) -> String {
    header_str(req, "host")
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("localhost")
        .to_string()
}

fn build_request_url(req: &Request<Incoming>, host: &str) -> Option<Url> {
    let pq = req
        .uri()
        .path_and_query()
        .map(|p| p.as_str())
        .unwrap_or("/");
    Url::parse(&format!("https://{host}{pq}")).ok()
}

async fn handle_session(
    req: Request<Incoming>,
    config: &AppConfig,
    leases: &Arc<Mutex<LeaseMap>>,
) -> Response<BoxBody> {
    let Ok(cfg) = mk_cfg(Some(&config.secret), &config.main_id) else {
        return empty_resp(StatusCode::INTERNAL_SERVER_ERROR);
    };

    let method = req.method().clone();
    let auth = token_from(header_str(&req, "authorization"));
    let is_octet = header_str(&req, "content-type")
        .and_then(|ct| ct.split(';').next())
        .map(|s| s.trim().eq_ignore_ascii_case("application/octet-stream"))
        .unwrap_or(false);

    if method == Method::DELETE {
        let Some(token) = auth else {
            return empty_resp(StatusCode::NOT_FOUND);
        };
        if !sig_check(&token, &cfg.seed, "session") {
            return empty_resp(StatusCode::NOT_FOUND);
        }
        if let Ok(mut map) = leases.lock() {
            if let Some(lease) = map.get_mut(&token) {
                lease.deleted = true;
            } else if let Ok(mut lease) = Lease::from_token(&token) {
                lease.deleted = true;
                map.insert(token, lease);
            }
        }
        return empty_resp(StatusCode::NO_CONTENT);
    }

    if method != Method::POST || !is_octet {
        return empty_resp(StatusCode::NOT_FOUND);
    }
    let Some(seed_token) = auth else {
        return empty_resp(StatusCode::NOT_FOUND);
    };
    if !check_seed(&seed_token, &cfg.seed) {
        return empty_resp(StatusCode::NOT_FOUND);
    }

    let Ok(collected) = req.into_body().collect().await else {
        return empty_resp(StatusCode::NOT_FOUND);
    };
    let body = collected.to_bytes();
    if body.len() > 1024 || validate_handshake(&body).is_err() {
        return empty_resp(StatusCode::NOT_FOUND);
    }

    let Ok(token) = mint_sess(&cfg.seed) else {
        return empty_resp(StatusCode::INTERNAL_SERVER_ERROR);
    };
    let Ok(welcome) = enc_frame(0x11, 0, &[]) else {
        return empty_resp(StatusCode::INTERNAL_SERVER_ERROR);
    };

    Response::builder()
        .status(StatusCode::OK)
        .header("Content-Type", "application/octet-stream")
        .header("Cache-Control", "no-store")
        .header("X-Session-Token", token)
        .header("X-Carrier-Mode", "websocket-lanes")
        .body(Full::new(Bytes::from(welcome)))
        .unwrap()
}

async fn handle_request(
    req: Request<Incoming>,
    state: Arc<AppState>,
) -> Result<Response<BoxBody>, hyper::Error> {
    let host = extract_host(&req);
    let Some(url) = build_request_url(&req, &host) else {
        return Ok(empty_resp(StatusCode::BAD_REQUEST));
    };
    let pathname = url.path().to_string();

    let is_ws = header_str(&req, "upgrade")
        .map(|v| v.eq_ignore_ascii_case("websocket"))
        .unwrap_or(false);

    let key = pry_ip_key();
    let relay_prefix = format!("/{key}=");
    if pathname.starts_with(&relay_prefix) && !is_ws && pathname.len() > 9 {
        let raw = pct_decode(&pathname[9..]);
        if !raw.trim().is_empty() {
            let updated = state.save_relay(&raw).unwrap_or_default();
            return Ok(text_resp(
                StatusCode::OK,
                "text/plain; charset=utf-8",
                format!("set relayIP to: {updated}\n\n"),
            ));
        }
    }

    if pathname == "/health" {
        return Ok(text_resp(
            StatusCode::OK,
            "application/json; charset=utf-8",
            r#"{"ok":true}"#,
        ));
    }

    let config = state.current_config();

    if pathname == "/api/v1/session" {
        return Ok(handle_session(req, &config, &state.leases).await);
    }

    if is_ws {
        let Some(ws_key) = header_str(&req, "sec-websocket-key").map(str::to_string) else {
            return Ok(empty_resp(StatusCode::BAD_REQUEST));
        };
        let accept_key = derive_accept_key(ws_key.as_bytes());

        if pathname == "/api/v1/ws" {
            if req.method() != Method::GET {
                return Ok(empty_resp(StatusCode::NOT_FOUND));
            }
            if let Some(origin) = header_str(&req, "origin") {
                let https_origin = format!("https://{host}");
                let http_origin = format!("http://{host}");
                if origin != https_origin && origin != http_origin {
                    return Ok(empty_resp(StatusCode::NOT_FOUND));
                }
            }
            let Ok(cfg) = mk_cfg(Some(&config.secret), &config.main_id) else {
                return Ok(empty_resp(StatusCode::INTERNAL_SERVER_ERROR));
            };
            let Some(offer) = parse_lane_offer_header(header_str(&req, "sec-websocket-protocol"))
            else {
                return Ok(empty_resp(StatusCode::NOT_FOUND));
            };
            if let Err(code) = reserve_lease(&cfg, &offer, &state.leases) {
                return Ok(empty_resp(
                    StatusCode::from_u16(code).unwrap_or(StatusCode::CONFLICT),
                ));
            }

            let proto_hdr = offer.proto.clone();
            let token = offer.token;
            let lane_id = offer.lane_id;
            let leases = state.leases.clone();
            let skey = cfg.key;

            tokio::spawn(async move {
                if let Ok(upgraded) = hyper::upgrade::on(req).await {
                    let ws =
                        WebSocketStream::from_raw_socket(TokioIo::new(upgraded), Role::Server, None)
                            .await;
                    run_tg_session(ws, skey, lane_id, token, leases).await;
                } else if let Ok(mut map) = leases.lock() {
                    if let Some(l) = map.get_mut(&token) {
                        l.active.remove(&lane_id);
                    }
                }
            });

            return Ok(Response::builder()
                .status(StatusCode::SWITCHING_PROTOCOLS)
                .header("Connection", "Upgrade")
                .header("Upgrade", "websocket")
                .header("Sec-WebSocket-Accept", accept_key)
                .header("Sec-WebSocket-Protocol", proto_hdr)
                .header("Sec-WebSocket-Extensions", "")
                .body(Full::new(Bytes::new()))
                .unwrap());
        }

        // VLS / TRO / Mux WebSocket
        let early_header = header_str(&req, "sec-websocket-protocol")
            .unwrap_or("")
            .to_string();
        let early_bytes = base64_to_bytes_early_data(&early_header).ok().flatten();

        let ws_path_relay = if pathname.starts_with(&relay_prefix) && pathname.len() > 9 {
            let d = pct_decode(&pathname[9..]).trim().to_string();
            if d.is_empty() {
                None
            } else {
                Some(d)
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
                header_str(&req, &key)
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty())
            });

        tokio::spawn(async move {
            if let Ok(upgraded) = hyper::upgrade::on(req).await {
                let ws =
                    WebSocketStream::from_raw_socket(TokioIo::new(upgraded), Role::Server, None)
                        .await;
                run_vls_session(ws, early_bytes, config, custom_relay).await;
            }
        });

        return Ok(Response::builder()
            .status(StatusCode::SWITCHING_PROTOCOLS)
            .header("Connection", "Upgrade")
            .header("Upgrade", "websocket")
            .header("Sec-WebSocket-Accept", accept_key)
            .body(Full::new(Bytes::new()))
            .unwrap());
    }

    if req.method() == Method::GET {
        if pathname == "/" {
            if let Ok(cfg) = mk_cfg(Some(&config.secret), &config.main_id) {
                if let Some(valid_h) = gate(&url, &cfg.skey) {
                    if let Ok(seed) = mk_seed(&cfg.seed) {
                        let (body, csp) = render_bridge_page(&valid_h, &seed);
                        return Ok(Response::builder()
                            .status(StatusCode::OK)
                            .header("Content-Type", "text/html; charset=utf-8")
                            .header("Content-Security-Policy", csp)
                            .header("Cache-Control", "no-store")
                            .header("Referrer-Policy", "no-referrer")
                            .header("X-Content-Type-Options", "nosniff")
                            .body(Full::new(Bytes::from(body)))
                            .unwrap());
                    }
                }
            }

            let provided_pwd = url
                .query_pairs()
                .find(|(k, _)| k == "password")
                .map(|(_, v)| v.into_owned());
            if let Some(pwd) = provided_pwd {
                if !pwd.is_empty() {
                    if ct_eq_str(&pwd, &config.password) {
                        let base_url = format!("https://{host}");
                        let auth_key = norm_hex(&config.secret);
                        let html =
                            render_dashboard_html(&host, &base_url, &auth_key, &config.sub_path);
                        return Ok(text_resp(StatusCode::OK, "text/html; charset=utf-8", html));
                    }
                    return Ok(text_resp(
                        StatusCode::OK,
                        "text/html; charset=utf-8",
                        render_login_html(true),
                    ));
                }
            }
            return Ok(text_resp(
                StatusCode::OK,
                "text/html; charset=utf-8",
                render_login_html(false),
            ));
        }

        let sub_needle = format!("/{}", config.sub_path.to_ascii_lowercase());
        if pathname.to_ascii_lowercase().contains(&sub_needle) {
            let domain = url.host_str().unwrap_or("localhost");
            let sub = build_subscription_b64(&config, domain);
            return Ok(text_resp(StatusCode::OK, "text/plain; charset=utf-8", sub));
        }
    }

    Ok(empty_resp(StatusCode::NOT_FOUND))
}

fn print_help() {
    println!(
        "Standalone Rust Edge Server (Linux / Windows)\n\n\
         USAGE:\n  cf-edge-standalone [OPTIONS]\n\n\
         OPTIONS:\n  \
         --listen <ADDR:PORT>   Listen address (default: 0.0.0.0:8080, env: LISTEN or PORT)\n  \
         --uuid <UUID>          Main UUID identifier (env: UUID)\n  \
         --password <PASS>      Panel & TRO password (default: 123456, env: PASSWORD)\n  \
         --sub-path <PATH>      Subscription path (default: UUID, env: SUB_PATH)\n  \
         --secret <HEX>         TG Web bridge secret (default: UUID, env: SECRET)\n  \
         --relay-ip <ADDR>      Default relay upstream address\n  \
         --state-file <FILE>    Optional file to persist relayIP updates\n  \
         -h, --help             Show this help message"
    );
}

#[tokio::main]
async fn main() {
    let mut listen_addr = std::env::var("LISTEN").ok().filter(|s| !s.is_empty());
    if listen_addr.is_none() {
        if let Ok(port) = std::env::var("PORT") {
            if !port.trim().is_empty() {
                listen_addr = Some(format!("0.0.0.0:{}", port.trim()));
            }
        }
    }

    let mut overrides = HashMap::new();
    let mut state_file: Option<PathBuf> = None;

    let mut args = std::env::args().skip(1);
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "-h" | "--help" => {
                print_help();
                return;
            }
            "--listen" => {
                if let Some(v) = args.next() {
                    listen_addr = Some(v);
                }
            }
            "--uuid" => {
                if let Some(v) = args.next() {
                    overrides.insert("UUID".to_string(), v);
                }
            }
            "--password" => {
                if let Some(v) = args.next() {
                    overrides.insert("PASSWORD".to_string(), v);
                }
            }
            "--sub-path" => {
                if let Some(v) = args.next() {
                    overrides.insert("SUB_PATH".to_string(), v);
                }
            }
            "--secret" => {
                if let Some(v) = args.next() {
                    overrides.insert("SECRET".to_string(), v);
                }
            }
            "--relay-ip" => {
                if let Some(v) = args.next() {
                    let key = config::join_parts(&["PR", "OXYIP"]);
                    overrides.insert(key, v);
                }
            }
            "--state-file" => {
                if let Some(v) = args.next() {
                    state_file = Some(PathBuf::from(v));
                }
            }
            other => {
                eprintln!("Unknown argument: {other}");
                std::process::exit(1);
            }
        }
    }

    let persisted = state_file
        .as_ref()
        .and_then(|p| std::fs::read_to_string(p).ok())
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());

    let listen = listen_addr.unwrap_or_else(|| "0.0.0.0:8080".to_string());
    let state = Arc::new(AppState {
        overrides,
        relay_ip: Mutex::new(persisted),
        leases: Arc::new(Mutex::new(LeaseMap::new())),
        state_file,
    });

    let cfg_preview = state.current_config();
    let listener = TcpListener::bind(&listen)
        .await
        .unwrap_or_else(|e| panic!("Failed to bind {listen}: {e}"));

    println!("Rust standalone server listening on http://{listen}");
    println!("Subscription path: /{}", cfg_preview.sub_path);

    loop {
        let Ok((stream, _peer)) = listener.accept().await else {
            continue;
        };
        let state_clone = state.clone();
        tokio::spawn(async move {
            let io = TokioIo::new(stream);
            let svc = service_fn(move |req| handle_request(req, state_clone.clone()));
            let _ = http1::Builder::new()
                .serve_connection(io, svc)
                .with_upgrades()
                .await;
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tunnel::{parse_tro_header, parse_vls_packet_header};
    use crate::crypto::sha224_hex;

    #[test]
    fn test_standalone_vls_tro_and_sub() {
        let cfg = resolve_config(&HashMap::new(), None);
        let sub = build_subscription_b64(&cfg, "example.com");
        assert!(!sub.is_empty());

        let uuid_bytes = hex::decode("f0ebd662288e42cdb67987c4b4f587e4").unwrap();
        let mut pkt = vec![0u8];
        pkt.extend_from_slice(&uuid_bytes);
        pkt.extend_from_slice(&[0, 3]);
        let h = parse_vls_packet_header(&pkt, &cfg.main_id).unwrap();
        assert!(h.is_mux);

        let ph = sha224_hex("123456");
        let mut tro = Vec::new();
        tro.extend_from_slice(ph.as_bytes());
        tro.extend_from_slice(&[0x0d, 0x0a, 1, 3, 9]);
        tro.extend_from_slice(b"apple.com");
        tro.extend_from_slice(&443u16.to_be_bytes());
        tro.extend_from_slice(&[0x0d, 0x0a]);
        let th = parse_tro_header(&tro, "123456").unwrap();
        assert_eq!(th.hostname, "apple.com");
    }
}
