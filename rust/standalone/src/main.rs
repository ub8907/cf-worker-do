mod config;
mod crypto;
mod pages;
mod parser;
mod subscription;
mod telegram;
mod tunnel;

use std::collections::HashMap;
use std::fs::{self, OpenOptions};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::{Arc, Mutex};
use std::time::Duration;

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

use config::{resolve_config, AppConfig};
use crypto::ct_eq_str;
use pages::{render_bridge_page, render_dashboard_html, render_login_html};
use parser::{base64_to_bytes_early_data, norm_hex};
use subscription::build_subscription_b64;
use telegram::{
    check_seed, enc_frame, gate, mint_sess, mk_cfg, mk_seed, parse_lane_offer_header,
    reserve_lease, run_tg_session, sig_check, token_from, validate_handshake, Lease, LeaseMap,
};
use tunnel::run_vls_session;

type BoxBody = Full<Bytes>;

struct AppState {
    overrides: HashMap<String, String>,
    leases: Arc<Mutex<LeaseMap>>,
}

impl AppState {
    fn current_config(&self) -> AppConfig {
        resolve_config(&self.overrides)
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
                .body(Full::new(Bytes::new()))
                .unwrap());
        }

        // VLS / TRO / Mux WebSocket
        let early_header = header_str(&req, "sec-websocket-protocol")
            .unwrap_or("")
            .to_string();
        let early_bytes = base64_to_bytes_early_data(&early_header).ok().flatten();

        tokio::spawn(async move {
            if let Ok(upgraded) = hyper::upgrade::on(req).await {
                let ws =
                    WebSocketStream::from_raw_socket(TokioIo::new(upgraded), Role::Server, None)
                        .await;
                run_vls_session(ws, early_bytes, config).await;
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

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CliCommand {
    Run,
    Start,
    Stop,
    Restart,
    Status,
    Help,
}

#[derive(Debug, Clone)]
struct CliOptions {
    command: CliCommand,
    listen: Option<String>,
    uuid: Option<String>,
    password: Option<String>,
    sub_path: Option<String>,
    secret: Option<String>,
    pid_file: PathBuf,
    log_file: PathBuf,
    daemon_child: bool,
}

fn default_pid_file() -> PathBuf {
    std::env::var("PID_FILE")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("cf-edge-standalone.pid"))
}

fn default_log_file() -> PathBuf {
    std::env::var("LOG_FILE")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("cf-edge-standalone.log"))
}

fn next_flag_val<'a, I>(args: &mut I, flag: &str) -> Result<String, String>
where
    I: Iterator<Item = String>,
{
    args.next()
        .ok_or_else(|| format!("Missing value for {flag}"))
}

fn parse_cli_args<I>(args: I) -> Result<CliOptions, String>
where
    I: IntoIterator<Item = String>,
{
    let mut iter = args.into_iter().peekable();
    let command = match iter.peek().map(String::as_str) {
        Some("start") => {
            iter.next();
            CliCommand::Start
        }
        Some("stop") => {
            iter.next();
            CliCommand::Stop
        }
        Some("restart") => {
            iter.next();
            CliCommand::Restart
        }
        Some("status") => {
            iter.next();
            CliCommand::Status
        }
        Some("run") => {
            iter.next();
            CliCommand::Run
        }
        Some("help") => {
            iter.next();
            CliCommand::Help
        }
        _ => CliCommand::Run,
    };

    let mut opts = CliOptions {
        command,
        listen: None,
        uuid: None,
        password: None,
        sub_path: None,
        secret: None,
        pid_file: default_pid_file(),
        log_file: default_log_file(),
        daemon_child: false,
    };

    while let Some(arg) = iter.next() {
        match arg.as_str() {
            "-h" | "--help" => {
                opts.command = CliCommand::Help;
                return Ok(opts);
            }
            "--listen" => opts.listen = Some(next_flag_val(&mut iter, "--listen")?),
            "--uuid" => opts.uuid = Some(next_flag_val(&mut iter, "--uuid")?),
            "--password" => opts.password = Some(next_flag_val(&mut iter, "--password")?),
            "--sub-path" => opts.sub_path = Some(next_flag_val(&mut iter, "--sub-path")?),
            "--secret" => opts.secret = Some(next_flag_val(&mut iter, "--secret")?),
            "--pid-file" => opts.pid_file = PathBuf::from(next_flag_val(&mut iter, "--pid-file")?),
            "--log-file" => opts.log_file = PathBuf::from(next_flag_val(&mut iter, "--log-file")?),
            "--daemon-child" => opts.daemon_child = true,
            other => return Err(format!("Unknown argument: {other}")),
        }
    }

    Ok(opts)
}

fn print_help() {
    println!(
        "Standalone Rust Edge Server (Linux / Windows)\n\n\
         USAGE:\n  cf-edge-standalone [COMMAND] [OPTIONS]\n\n\
         COMMANDS:\n  \
         run                    Run in foreground (default when no command is given)\n  \
         start                  Start detached in background (survives SSH/window close)\n  \
         stop                   Stop background service\n  \
         restart                Restart background service\n  \
         status                 Show background service status\n\n\
         OPTIONS:\n  \
         --listen <ADDR:PORT>   Listen address (default: 0.0.0.0:8080, env: LISTEN or PORT)\n  \
         --uuid <UUID>          Main UUID identifier (env: UUID)\n  \
         --password <PASS>      Panel & TRO password (default: 123456, env: PASSWORD)\n  \
         --sub-path <PATH>      Subscription path (default: UUID, env: SUB_PATH)\n  \
         --secret <HEX>         TG Web bridge secret (default: UUID, env: SECRET)\n  \
         --pid-file <FILE>      PID file path (default: ./cf-edge-standalone.pid, env: PID_FILE)\n  \
         --log-file <FILE>      Log file path for start (default: ./cf-edge-standalone.log, env: LOG_FILE)\n  \
         -h, --help             Show this help message"
    );
}

fn read_pid_file(path: &Path) -> Option<u32> {
    let raw = fs::read_to_string(path).ok()?;
    let pid = raw.trim().parse::<u32>().ok()?;
    if pid > 0 { Some(pid) } else { None }
}

fn ensure_parent_dir(path: &Path) -> Result<(), String> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)
                .map_err(|e| format!("Failed to create directory {}: {e}", parent.display()))?;
        }
    }
    Ok(())
}

fn remove_pid_if_matches(path: &Path, expected_pid: u32) {
    if read_pid_file(path) == Some(expected_pid) {
        let _ = fs::remove_file(path);
    }
}

#[cfg(unix)]
fn is_pid_alive(pid: u32) -> bool {
    let Ok(status) = Command::new("kill")
        .args(["-0", &pid.to_string()])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
    else {
        return false;
    };
    if !status.success() {
        return false;
    }
    #[cfg(target_os = "linux")]
    {
        if let Ok(stat) = fs::read_to_string(format!("/proc/{pid}/stat")) {
            if let Some(rparen) = stat.rfind(')') {
                if let Some(state_ch) = stat[rparen + 1..].trim_start().chars().next() {
                    if state_ch == 'Z' {
                        return false;
                    }
                }
            }
        }
    }
    true
}

#[cfg(windows)]
fn is_pid_alive(pid: u32) -> bool {
    let Ok(output) = Command::new("tasklist")
        .args(["/FI", &format!("PID eq {pid}"), "/FO", "CSV", "/NH"])
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .output()
    else {
        return false;
    };
    if !output.status.success() {
        return false;
    }
    let needle = format!(",\"{pid}\",");
    String::from_utf8_lossy(&output.stdout).contains(&needle)
}

#[cfg(unix)]
fn stop_pid(pid: u32) -> Result<(), String> {
    let _ = Command::new("kill")
        .args(["-TERM", &pid.to_string()])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status();

    for _ in 0..50 {
        if !is_pid_alive(pid) {
            return Ok(());
        }
        std::thread::sleep(Duration::from_millis(100));
    }

    let _ = Command::new("kill")
        .args(["-KILL", &pid.to_string()])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status();

    for _ in 0..20 {
        if !is_pid_alive(pid) {
            return Ok(());
        }
        std::thread::sleep(Duration::from_millis(100));
    }

    Err(format!("Process {pid} did not terminate cleanly"))
}

#[cfg(windows)]
fn stop_pid(pid: u32) -> Result<(), String> {
    let status = Command::new("taskkill")
        .args(["/PID", &pid.to_string(), "/T", "/F"])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .map_err(|e| format!("Failed to invoke taskkill: {e}"))?;

    for _ in 0..30 {
        if !is_pid_alive(pid) {
            return Ok(());
        }
        std::thread::sleep(Duration::from_millis(100));
    }

    if status.success() {
        Ok(())
    } else {
        Err(format!("Failed to terminate process {pid}"))
    }
}

fn tail_lines(path: &Path, max_lines: usize) -> String {
    let Ok(content) = fs::read_to_string(path) else {
        return String::new();
    };
    let lines: Vec<&str> = content.lines().collect();
    let start = lines.len().saturating_sub(max_lines);
    lines[start..].join("\n")
}

fn build_overrides(opts: &CliOptions) -> (String, HashMap<String, String>) {
    let mut listen_addr = opts
        .listen
        .clone()
        .or_else(|| std::env::var("LISTEN").ok().filter(|s| !s.is_empty()));
    if listen_addr.is_none() {
        if let Ok(port) = std::env::var("PORT") {
            if !port.trim().is_empty() {
                listen_addr = Some(format!("0.0.0.0:{}", port.trim()));
            }
        }
    }

    let mut overrides = HashMap::new();
    if let Some(v) = &opts.uuid {
        overrides.insert("UUID".to_string(), v.clone());
    }
    if let Some(v) = &opts.password {
        overrides.insert("PASSWORD".to_string(), v.clone());
    }
    if let Some(v) = &opts.sub_path {
        overrides.insert("SUB_PATH".to_string(), v.clone());
    }
    if let Some(v) = &opts.secret {
        overrides.insert("SECRET".to_string(), v.clone());
    }

    (
        listen_addr.unwrap_or_else(|| "0.0.0.0:8080".to_string()),
        overrides,
    )
}

fn spawn_detached_child(opts: &CliOptions) -> Result<std::process::Child, String> {
    let exe = std::env::current_exe()
        .map_err(|e| format!("Failed to locate current executable: {e}"))?;

    ensure_parent_dir(&opts.log_file)?;
    ensure_parent_dir(&opts.pid_file)?;

    let log_stdout = OpenOptions::new()
        .create(true)
        .append(true)
        .open(&opts.log_file)
        .map_err(|e| format!("Failed to open log file {}: {e}", opts.log_file.display()))?;
    let log_stderr = log_stdout
        .try_clone()
        .map_err(|e| format!("Failed to clone log file handle: {e}"))?;

    let mut cmd = Command::new(exe);
    cmd.arg("run").arg("--daemon-child");
    if let Some(v) = &opts.listen {
        cmd.arg("--listen").arg(v);
    }
    if let Some(v) = &opts.uuid {
        cmd.arg("--uuid").arg(v);
    }
    if let Some(v) = &opts.password {
        cmd.arg("--password").arg(v);
    }
    if let Some(v) = &opts.sub_path {
        cmd.arg("--sub-path").arg(v);
    }
    if let Some(v) = &opts.secret {
        cmd.arg("--secret").arg(v);
    }
    cmd.arg("--pid-file").arg(&opts.pid_file);
    cmd.arg("--log-file").arg(&opts.log_file);

    cmd.stdin(Stdio::null())
        .stdout(Stdio::from(log_stdout))
        .stderr(Stdio::from(log_stderr));

    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        cmd.process_group(0);
    }

    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        const DETACHED_PROCESS: u32 = 0x0000_0008;
        const CREATE_NEW_PROCESS_GROUP: u32 = 0x0000_0200;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        cmd.creation_flags(DETACHED_PROCESS | CREATE_NEW_PROCESS_GROUP | CREATE_NO_WINDOW);
    }

    cmd.spawn()
        .map_err(|e| format!("Failed to spawn background process: {e}"))
}

fn cmd_start(opts: &CliOptions) -> Result<(), String> {
    if let Some(existing_pid) = read_pid_file(&opts.pid_file) {
        if is_pid_alive(existing_pid) {
            println!(
                "Service is already running (PID: {existing_pid}, PID file: {})",
                opts.pid_file.display()
            );
            return Ok(());
        }
        let _ = fs::remove_file(&opts.pid_file);
    }

    let mut child = spawn_detached_child(opts)?;
    let pid = child.id();
    fs::write(&opts.pid_file, format!("{pid}\n"))
        .map_err(|e| format!("Failed to write PID file {}: {e}", opts.pid_file.display()))?;

    std::thread::sleep(Duration::from_millis(350));
    match child.try_wait() {
        Ok(Some(status)) => {
            remove_pid_if_matches(&opts.pid_file, pid);
            let recent_log = tail_lines(&opts.log_file, 15);
            if recent_log.is_empty() {
                return Err(format!("Background process exited immediately ({status})"));
            }
            return Err(format!(
                "Background process exited immediately ({status}):\n{recent_log}"
            ));
        }
        Ok(None) => {}
        Err(e) => {
            return Err(format!("Failed checking background process status: {e}"));
        }
    }

    let (listen, _) = build_overrides(opts);
    println!("Started in background (PID: {pid})");
    println!("Listening on: http://{listen}");
    println!("PID file: {}", opts.pid_file.display());
    println!("Log file: {}", opts.log_file.display());
    Ok(())
}

fn cmd_stop(pid_file: &Path) -> Result<bool, String> {
    let Some(pid) = read_pid_file(pid_file) else {
        println!(
            "Service is not running (no valid PID file at {})",
            pid_file.display()
        );
        return Ok(false);
    };

    if !is_pid_alive(pid) {
        let _ = fs::remove_file(pid_file);
        println!("Removed stale PID file (process {pid} is not running)");
        return Ok(false);
    }

    stop_pid(pid)?;
    remove_pid_if_matches(pid_file, pid);
    println!("Stopped service (PID: {pid})");
    Ok(true)
}

fn cmd_status(pid_file: &Path) -> bool {
    match read_pid_file(pid_file) {
        Some(pid) if is_pid_alive(pid) => {
            println!("Service is running (PID: {pid}, PID file: {})", pid_file.display());
            true
        }
        Some(pid) => {
            println!("Service is stopped (stale PID {pid} in {})", pid_file.display());
            false
        }
        None => {
            println!("Service is stopped (no PID file at {})", pid_file.display());
            false
        }
    }
}

fn run_server(opts: CliOptions) {
    let _ = rustls::crypto::ring::default_provider().install_default();
    let (listen, overrides) = build_overrides(&opts);

    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .unwrap_or_else(|e| {
            eprintln!("Failed to initialize async runtime: {e}");
            std::process::exit(1);
        });

    rt.block_on(async move {
        if opts.daemon_child {
            let my_pid = std::process::id();
            let _ = ensure_parent_dir(&opts.pid_file);
            let _ = fs::write(&opts.pid_file, format!("{my_pid}\n"));

            #[cfg(unix)]
            {
                if let Ok(mut hup) =
                    tokio::signal::unix::signal(tokio::signal::unix::SignalKind::hangup())
                {
                    tokio::spawn(async move {
                        while hup.recv().await.is_some() {}
                    });
                }
            }
        }

        let state = Arc::new(AppState {
            overrides,
            leases: Arc::new(Mutex::new(LeaseMap::new())),
        });

        let cfg_preview = state.current_config();
        let listener = match TcpListener::bind(&listen).await {
            Ok(l) => l,
            Err(e) => {
                eprintln!("Failed to bind {listen}: {e}");
                if opts.daemon_child {
                    remove_pid_if_matches(&opts.pid_file, std::process::id());
                }
                std::process::exit(1);
            }
        };

        println!("Rust standalone server listening on http://{listen}");
        println!("Subscription path: /{}", cfg_preview.sub_path);

        let shutdown_signal = async move {
            #[cfg(unix)]
            {
                let mut term =
                    tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
                        .ok();
                tokio::select! {
                    _ = tokio::signal::ctrl_c() => {}
                    _ = async {
                        if let Some(ref mut s) = term {
                            s.recv().await;
                        } else {
                            std::future::pending::<()>().await;
                        }
                    } => {}
                }
            }
            #[cfg(not(unix))]
            {
                let _ = tokio::signal::ctrl_c().await;
            }
        };
        tokio::pin!(shutdown_signal);

        loop {
            tokio::select! {
                _ = &mut shutdown_signal => {
                    println!("Shutdown signal received, exiting cleanly");
                    break;
                }
                accepted = listener.accept() => {
                    let Ok((stream, _peer)) = accepted else {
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
        }

        if opts.daemon_child {
            remove_pid_if_matches(&opts.pid_file, std::process::id());
        }
    });
}

fn main() {
    let opts = match parse_cli_args(std::env::args().skip(1)) {
        Ok(o) => o,
        Err(e) => {
            eprintln!("{e}");
            std::process::exit(1);
        }
    };

    match opts.command {
        CliCommand::Help => print_help(),
        CliCommand::Run => run_server(opts),
        CliCommand::Start => {
            if let Err(e) = cmd_start(&opts) {
                eprintln!("{e}");
                std::process::exit(1);
            }
        }
        CliCommand::Stop => {
            if let Err(e) = cmd_stop(&opts.pid_file) {
                eprintln!("{e}");
                std::process::exit(1);
            }
        }
        CliCommand::Restart => {
            if let Err(e) = cmd_stop(&opts.pid_file) {
                eprintln!("{e}");
                std::process::exit(1);
            }
            if let Err(e) = cmd_start(&opts) {
                eprintln!("{e}");
                std::process::exit(1);
            }
        }
        CliCommand::Status => {
            if !cmd_status(&opts.pid_file) {
                std::process::exit(1);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::{sha224_hex, CtrStream};
    use crate::telegram::{cipher_from_head, mk_cap};
    use crate::tunnel::{parse_tro_header, parse_vls_packet_header};
    use futures_util::{SinkExt, StreamExt};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpStream;
    use tokio_tungstenite::tungstenite::handshake::client::generate_key;
    use tokio_tungstenite::tungstenite::Message;

    #[test]
    fn test_standalone_vls_tro_and_sub() {
        let cfg = resolve_config(&HashMap::new());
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

    async fn spawn_test_server() -> std::net::SocketAddr {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let state = Arc::new(AppState {
            overrides: HashMap::new(),
            leases: Arc::new(Mutex::new(LeaseMap::new())),
        });
        tokio::spawn(async move {
            loop {
                let Ok((stream, _)) = listener.accept().await else {
                    break;
                };
                let st = state.clone();
                tokio::spawn(async move {
                    let io = TokioIo::new(stream);
                    let svc = service_fn(move |req| handle_request(req, st.clone()));
                    let _ = http1::Builder::new()
                        .serve_connection(io, svc)
                        .with_upgrades()
                        .await;
                });
            }
        });
        addr
    }

    async fn raw_http(
        addr: std::net::SocketAddr,
        req: &str,
        body: &[u8],
    ) -> (u16, String, Vec<u8>) {
        let mut s = TcpStream::connect(addr).await.unwrap();
        s.write_all(req.as_bytes()).await.unwrap();
        if !body.is_empty() {
            s.write_all(body).await.unwrap();
        }
        let mut resp = Vec::new();
        s.read_to_end(&mut resp).await.unwrap();
        let split = resp.windows(4).position(|w| w == b"\r\n\r\n").unwrap();
        let head = String::from_utf8_lossy(&resp[..split]).to_string();
        let status: u16 = head
            .lines()
            .next()
            .unwrap()
            .split_whitespace()
            .nth(1)
            .unwrap()
            .parse()
            .unwrap();
        (status, head, resp[split + 4..].to_vec())
    }

    #[tokio::test]
    async fn test_tg_web_handshake_local() {
        let addr = spawn_test_server().await;
        let cfg = resolve_config(&HashMap::new());
        let tg_cfg = mk_cfg(Some(&cfg.secret), &cfg.main_id).unwrap();
        let host = "example.com";
        let cap = mk_cap(&tg_cfg.skey, host).unwrap();

        let bridge_req = format!(
            "GET /?bridge={cap} HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n"
        );
        let (st, _hdrs, body) = raw_http(addr, &bridge_req, &[]).await;
        assert_eq!(st, 200);
        let html = String::from_utf8(body).unwrap();
        let marker = "seed=\"";
        let start = html.find(marker).expect("seed missing in bridge page") + marker.len();
        let end = html[start..].find('"').unwrap() + start;
        let seed = &html[start..end];
        assert_eq!(seed.len(), 43);

        let hello = [0x10u8, 0, 0, 0, 0, 0, 0, 1, 1];
        let sess_req = format!(
            "POST /api/v1/session HTTP/1.1\r\nHost: {host}\r\nAuthorization: Bearer {seed}\r\nContent-Type: application/octet-stream\r\nContent-Length: 9\r\nConnection: close\r\n\r\n"
        );
        let (st, hdrs, body) = raw_http(addr, &sess_req, &hello).await;
        assert_eq!(st, 200);
        assert_eq!(body, vec![0x11, 0, 0, 0, 0, 0, 0, 0]);
        let token = hdrs
            .lines()
            .find_map(|l| {
                let (k, v) = l.split_once(':')?;
                if k.trim().eq_ignore_ascii_case("x-session-token") {
                    Some(v.trim().to_string())
                } else {
                    None
                }
            })
            .expect("X-Session-Token missing");

        let ws_proto = format!("{}.{}.0", config::tg_proto_prefix(), token);
        let tcp = TcpStream::connect(addr).await.unwrap();
        let req = hyper::Request::builder()
            .method("GET")
            .uri(format!("ws://{addr}/api/v1/ws"))
            .header("Host", host)
            .header("Origin", format!("https://{host}"))
            .header("Connection", "Upgrade")
            .header("Upgrade", "websocket")
            .header("Sec-WebSocket-Version", "13")
            .header("Sec-WebSocket-Key", generate_key())
            .header("Sec-WebSocket-Protocol", &ws_proto)
            .body(())
            .unwrap();
        let (mut ws, resp) = tokio_tungstenite::client_async(req, tcp)
            .await
            .expect("TG Web WS upgrade failed");
        assert_eq!(resp.status(), StatusCode::SWITCHING_PROTOCOLS);
        let _ = ws.close(None).await;
    }

    #[tokio::test]
    #[ignore]
    async fn test_tg_web_live_telegram_dc() {
        let addr = spawn_test_server().await;
        let cfg = resolve_config(&HashMap::new());
        let tg_cfg = mk_cfg(Some(&cfg.secret), &cfg.main_id).unwrap();
        let host = "example.com";
        let cap = mk_cap(&tg_cfg.skey, host).unwrap();

        let bridge_req = format!(
            "GET /?bridge={cap} HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n"
        );
        let (st, _, body) = raw_http(addr, &bridge_req, &[]).await;
        assert_eq!(st, 200);
        let html = String::from_utf8(body).unwrap();
        let marker = "seed=\"";
        let start = html.find(marker).unwrap() + marker.len();
        let end = html[start..].find('"').unwrap() + start;
        let seed = &html[start..end];

        let hello = [0x10u8, 0, 0, 0, 0, 0, 0, 1, 1];
        let sess_req = format!(
            "POST /api/v1/session HTTP/1.1\r\nHost: {host}\r\nAuthorization: Bearer {seed}\r\nContent-Type: application/octet-stream\r\nContent-Length: 9\r\nConnection: close\r\n\r\n"
        );
        let (st, hdrs, _) = raw_http(addr, &sess_req, &hello).await;
        assert_eq!(st, 200);
        let token = hdrs
            .lines()
            .find_map(|l| {
                let (k, v) = l.split_once(':')?;
                if k.trim().eq_ignore_ascii_case("x-session-token") {
                    Some(v.trim().to_string())
                } else {
                    None
                }
            })
            .unwrap();

        let ws_proto = format!("{}.{}.0", config::tg_proto_prefix(), token);
        let tcp = TcpStream::connect(addr).await.unwrap();
        let req = hyper::Request::builder()
            .method("GET")
            .uri(format!("ws://{addr}/api/v1/ws"))
            .header("Host", host)
            .header("Origin", format!("https://{host}"))
            .header("Connection", "Upgrade")
            .header("Upgrade", "websocket")
            .header("Sec-WebSocket-Version", "13")
            .header("Sec-WebSocket-Key", generate_key())
            .header("Sec-WebSocket-Protocol", &ws_proto)
            .body(())
            .unwrap();
        let (mut ws, _) = tokio_tungstenite::client_async(req, tcp).await.unwrap();

        // Build 64-byte MTProto obfuscated header (0xef abridged mode, DC2)
        let mut head = [0u8; 64];
        loop {
            let r = crypto::rand_bytes(64);
            head.copy_from_slice(&r);
            if head[0] != 0xef && !head[4..8].iter().all(|&b| b == 0) {
                break;
            }
        }
        head[56..60].fill(0xef);
        head[60..62].copy_from_slice(&2i16.to_le_bytes());

        let mut c_enc: CtrStream = cipher_from_head(&head, &tg_cfg.key, false).unwrap();
        let mut c_dec: CtrStream = cipher_from_head(&head, &tg_cfg.key, true).unwrap();
        let mut wire_head = head;
        c_enc.crypt_in_place(&mut wire_head);
        wire_head[..56].copy_from_slice(&head[..56]);

        // Unencrypted MTProto req_pq_multi (len=40 bytes = 10 words, abridged prefix 0x0a)
        let mut mtproto = Vec::new();
        mtproto.push(0x0a); // 10 * 4 = 40 bytes payload
        mtproto.extend_from_slice(&[0u8; 8]); // auth_key_id = 0
        mtproto.extend_from_slice(&1u64.to_le_bytes()); // msg_id
        mtproto.extend_from_slice(&20u32.to_le_bytes()); // msg_len = 20
        mtproto.extend_from_slice(&0xbe7e_8ef1u32.to_le_bytes()); // req_pq_multi#be7e8ef1
        mtproto.extend_from_slice(&[0x11u8; 16]); // nonce
        let wire_pkt = c_enc.crypt_vec(&mtproto);

        let open_frame = enc_frame(1, 1, &[]).unwrap();
        let mut head_and_pkt = Vec::with_capacity(wire_head.len() + wire_pkt.len());
        head_and_pkt.extend_from_slice(&wire_head);
        head_and_pkt.extend_from_slice(&wire_pkt);
        let data_frame = enc_frame(2, 1, &head_and_pkt).unwrap();

        ws.send(Message::Binary(open_frame.into())).await.unwrap();
        ws.send(Message::Binary(data_frame.into())).await.unwrap();

        let mut got_res_pq = false;
        let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(12);
        while tokio::time::Instant::now() < deadline {
            match tokio::time::timeout_at(deadline, ws.next()).await {
                Ok(Some(Ok(Message::Binary(b)))) => {
                    let kind = b[0];
                    let sid = ((b[1] as u32) << 16) | ((b[2] as u32) << 8) | (b[3] as u32);
                    let len = u32::from_be_bytes([b[4], b[5], b[6], b[7]]) as usize;
                    eprintln!("RECV frame kind={kind} sid={sid} len={len}");
                    if kind == 2 {
                        let plain = c_dec.crypt_vec(&b[8..8 + len]);
                        eprintln!("DECRYPTED {} bytes: {:02x?}", plain.len(), &plain[..plain.len().min(32)]);
                        // Expect resPQ constructor 0x05162463 inside MTProto response
                        if plain.windows(4).any(|w| w == 0x0516_2463u32.to_le_bytes()) {
                            got_res_pq = true;
                            break;
                        }
                    } else if kind == 3 {
                        panic!("Upstream closed stream (frame kind=3)");
                    }
                }
                Ok(other) => {
                    panic!("Unexpected WS event: {other:?}");
                }
                Err(_) => panic!("Timed out waiting for Telegram DC2 resPQ"),
            }
        }
        assert!(got_res_pq, "Did not receive valid MTProto resPQ from Telegram");
    }

    #[test]
    fn test_cli_parse_subcommands_and_flags() {
        let default_opts = parse_cli_args(Vec::<String>::new()).unwrap();
        assert_eq!(default_opts.command, CliCommand::Run);

        let start_opts = parse_cli_args(
            [
                "start",
                "--listen",
                "127.0.0.1:9090",
                "--password",
                "abc",
                "--pid-file",
                "/tmp/a.pid",
                "--log-file",
                "/tmp/a.log",
            ]
            .into_iter()
            .map(String::from),
        )
        .unwrap();
        assert_eq!(start_opts.command, CliCommand::Start);
        assert_eq!(start_opts.listen.as_deref(), Some("127.0.0.1:9090"));
        assert_eq!(start_opts.password.as_deref(), Some("abc"));
        assert_eq!(start_opts.pid_file, PathBuf::from("/tmp/a.pid"));
        assert_eq!(start_opts.log_file, PathBuf::from("/tmp/a.log"));

        let stop_opts =
            parse_cli_args(["stop", "--pid-file", "/tmp/a.pid"].into_iter().map(String::from))
                .unwrap();
        assert_eq!(stop_opts.command, CliCommand::Stop);
        assert_eq!(stop_opts.pid_file, PathBuf::from("/tmp/a.pid"));

        let status_opts =
            parse_cli_args(["status"].into_iter().map(String::from)).unwrap();
        assert_eq!(status_opts.command, CliCommand::Status);

        let restart_opts =
            parse_cli_args(["restart", "--listen", "0.0.0.0:8888"].into_iter().map(String::from))
                .unwrap();
        assert_eq!(restart_opts.command, CliCommand::Restart);

        assert!(parse_cli_args(["--listen"].into_iter().map(String::from)).is_err());
        assert!(parse_cli_args(["--unknown"].into_iter().map(String::from)).is_err());
    }

    #[test]
    fn test_pid_file_helpers() {
        let dir = std::env::temp_dir();
        let pid_path = dir.join(format!("cf_edge_test_{}.pid", std::process::id()));
        fs::write(&pid_path, format!("{}\n", std::process::id())).unwrap();
        assert_eq!(read_pid_file(&pid_path), Some(std::process::id()));
        assert!(is_pid_alive(std::process::id()));

        remove_pid_if_matches(&pid_path, std::process::id() + 999);
        assert!(pid_path.exists());

        remove_pid_if_matches(&pid_path, std::process::id());
        assert!(!pid_path.exists());
    }
}
