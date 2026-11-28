use std::collections::{HashMap, VecDeque};
use std::net::Ipv6Addr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use futures_util::{SinkExt, StreamExt};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::mpsc;
use tokio_tungstenite::tungstenite::Message;

use crate::config::{join_parts, AppConfig, DN_PACK};
use crate::crypto::{ct_eq_str, sha224_hex};
use crate::parser::{
    b64_std_encode, format_identifier, is_speedtest_site, parse_pry_address, RelayConf, RelayType,
};

pub const MUX_STATUS_NEW: u8 = 0x01;
pub const MUX_STATUS_KEEP: u8 = 0x02;
pub const MUX_STATUS_END: u8 = 0x03;
pub const MUX_STATUS_KEEPALIVE: u8 = 0x04;
pub const MUX_OPT_DATA: u8 = 0x01;
pub const MUX_OPT_ERROR: u8 = 0x02;
pub const MUX_NET_TCP: u8 = 0x01;
pub const MUX_NET_UDP: u8 = 0x02;

const MAX_MUX_FRAME_DATA: usize = if DN_PACK < 65535 { DN_PACK } else { 65535 };

pub enum WsOut {
    Binary(Vec<u8>),
    Close,
}

pub struct TroHeader {
    pub port: u16,
    pub hostname: String,
    pub raw_index: usize,
}

pub fn parse_tro_header(buf: &[u8], password_plain: &str) -> Result<TroHeader, &'static str> {
    if buf.len() < 58 || buf[56] != 0x0d || buf[57] != 0x0a {
        return Err("invalid tro header");
    }
    let expected = sha224_hex(password_plain);
    let provided = std::str::from_utf8(&buf[..56]).map_err(|_| "invalid password")?;
    if !ct_eq_str(provided, &expected) {
        return Err("invalid password");
    }
    let s5 = &buf[58..];
    if s5.len() < 6 || s5[0] != 1 {
        return Err("invalid S5 command");
    }
    let atype = s5[1];
    let mut addr_idx = 2usize;
    let address = match atype {
        1 => {
            if s5.len() < addr_idx + 4 {
                return Err("invalid IPv4");
            }
            let s = format!(
                "{}.{}.{}.{}",
                s5[addr_idx],
                s5[addr_idx + 1],
                s5[addr_idx + 2],
                s5[addr_idx + 3]
            );
            addr_idx += 4;
            s
        }
        3 => {
            if s5.len() < addr_idx + 1 {
                return Err("invalid domain");
            }
            let len = s5[addr_idx] as usize;
            addr_idx += 1;
            if s5.len() < addr_idx + len {
                return Err("invalid domain length");
            }
            let s = String::from_utf8_lossy(&s5[addr_idx..addr_idx + len]).into_owned();
            addr_idx += len;
            s
        }
        4 => {
            if s5.len() < addr_idx + 16 {
                return Err("invalid IPv6");
            }
            let mut octets = [0u8; 16];
            octets.copy_from_slice(&s5[addr_idx..addr_idx + 16]);
            addr_idx += 16;
            Ipv6Addr::from(octets).to_string()
        }
        _ => return Err("invalid atype"),
    };
    if address.is_empty() || s5.len() < addr_idx + 4 {
        return Err("invalid S5 tail");
    }
    let port = u16::from_be_bytes([s5[addr_idx], s5[addr_idx + 1]]);
    Ok(TroHeader {
        port,
        hostname: address,
        raw_index: 58 + addr_idx + 4,
    })
}

pub struct VlsHeader {
    pub version: u8,
    pub is_mux: bool,
    pub is_udp: bool,
    pub port: u16,
    pub hostname: String,
    pub raw_index: usize,
}

pub fn parse_vls_packet_header(chunk: &[u8], token: &str) -> Result<VlsHeader, String> {
    if chunk.len() < 19 {
        return Err("Invalid data".to_string());
    }
    let version = chunk[0];
    let id_str = format_identifier(&chunk[1..17]).ok_or("Invalid token")?;
    if id_str != token {
        return Err("Invalid token".to_string());
    }
    let opt_len = chunk[17] as usize;
    if chunk.len() < 19 + opt_len {
        return Err("Invalid data".to_string());
    }
    let cmd = chunk[18 + opt_len];
    let is_udp = match cmd {
        3 => {
            return Ok(VlsHeader {
                version,
                is_mux: true,
                is_udp: false,
                port: 0,
                hostname: String::new(),
                raw_index: 19 + opt_len,
            });
        }
        1 => false,
        2 => true,
        _ => return Err("Invalid command".to_string()),
    };
    let port_idx = 19 + opt_len;
    if chunk.len() < port_idx + 4 {
        return Err("Invalid data".to_string());
    }
    let port = u16::from_be_bytes([chunk[port_idx], chunk[port_idx + 1]]);
    let addr_idx = port_idx + 2;
    let addr_type = chunk[addr_idx];
    let mut val_idx = addr_idx + 1;
    let (addr_len, hostname) = match addr_type {
        1 => {
            if chunk.len() < val_idx + 4 {
                return Err("Invalid data".to_string());
            }
            (
                4,
                format!(
                    "{}.{}.{}.{}",
                    chunk[val_idx],
                    chunk[val_idx + 1],
                    chunk[val_idx + 2],
                    chunk[val_idx + 3]
                ),
            )
        }
        2 => {
            if chunk.len() < val_idx + 1 {
                return Err("Invalid data".to_string());
            }
            let len = chunk[val_idx] as usize;
            val_idx += 1;
            if chunk.len() < val_idx + len {
                return Err("Invalid data".to_string());
            }
            (
                len,
                String::from_utf8_lossy(&chunk[val_idx..val_idx + len]).into_owned(),
            )
        }
        3 => {
            if chunk.len() < val_idx + 16 {
                return Err("Invalid data".to_string());
            }
            let mut octets = [0u8; 16];
            octets.copy_from_slice(&chunk[val_idx..val_idx + 16]);
            (16, Ipv6Addr::from(octets).to_string())
        }
        _ => return Err(format!("Invalid address type: {addr_type}")),
    };
    if hostname.is_empty() {
        return Err("Empty address".to_string());
    }
    Ok(VlsHeader {
        version,
        is_mux: cmd == 1 && hostname.eq_ignore_ascii_case("v1.mux.cool"),
        is_udp,
        port,
        hostname,
        raw_index: val_idx + addr_len,
    })
}

fn resolve_relay_config(relay_ip: &str, custom_relay_ip: Option<&str>) -> (RelayConf, bool) {
    let mut use_relay = false;
    let conf = if let Some(c) = custom_relay_ip.map(str::trim).filter(|s| !s.is_empty()) {
        if let Some(p) = parse_pry_address(c) {
            if matches!(p.kind, RelayType::S5 | RelayType::Http | RelayType::Https) {
                use_relay = true;
            }
            p
        } else {
            parse_pry_address(relay_ip).unwrap_or_else(|| RelayConf {
                kind: RelayType::Direct,
                host: relay_ip.to_string(),
                port: 443,
                username: String::new(),
                password: String::new(),
            })
        }
    } else {
        let p = parse_pry_address(relay_ip).unwrap_or_else(|| RelayConf {
            kind: RelayType::Direct,
            host: relay_ip.to_string(),
            port: 443,
            username: String::new(),
            password: String::new(),
        });
        if matches!(p.kind, RelayType::S5 | RelayType::Http | RelayType::Https) {
            use_relay = true;
        }
        p
    };
    (conf, use_relay)
}

async fn connect_tcp_host(host: &str, port: u16) -> Result<TcpStream, String> {
    let addr = if host.contains(':') && !host.starts_with('[') {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    };
    TcpStream::connect(&addr)
        .await
        .map_err(|e| format!("TCP connect {addr} failed: {e}"))
}

async fn connect_s5(
    relay_conf: &RelayConf,
    target_host: &str,
    target_port: u16,
    initial_data: &[u8],
) -> Result<TcpStream, String> {
    let mut sock = connect_tcp_host(&relay_conf.host, relay_conf.port).await?;
    let has_auth = !relay_conf.username.is_empty() && !relay_conf.password.is_empty();
    let methods: &[u8] = if has_auth {
        &[0x05, 0x02, 0x00, 0x02]
    } else {
        &[0x05, 0x01, 0x00]
    };
    sock.write_all(methods).await.map_err(|e| e.to_string())?;
    let mut method_resp = [0u8; 2];
    sock.read_exact(&mut method_resp)
        .await
        .map_err(|e| e.to_string())?;

    if method_resp[1] == 0x02 {
        if !has_auth {
            return Err("S5 requires auth".to_string());
        }
        let u = relay_conf.username.as_bytes();
        let p = relay_conf.password.as_bytes();
        if u.len() > 255 || p.len() > 255 {
            return Err("S5 creds too long".to_string());
        }
        let mut pkt = Vec::with_capacity(3 + u.len() + p.len());
        pkt.push(0x01);
        pkt.push(u.len() as u8);
        pkt.extend_from_slice(u);
        pkt.push(p.len() as u8);
        pkt.extend_from_slice(p);
        sock.write_all(&pkt).await.map_err(|e| e.to_string())?;
        let mut resp = [0u8; 2];
        sock.read_exact(&mut resp).await.map_err(|e| e.to_string())?;
        if resp[1] != 0x00 {
            return Err("S5 auth failed".to_string());
        }
    } else if method_resp[1] != 0x00 {
        return Err("S5 unsupported method".to_string());
    }

    let hb = target_host.as_bytes();
    if hb.len() > 255 {
        return Err("Target host too long".to_string());
    }
    let mut req = Vec::with_capacity(7 + hb.len());
    req.extend_from_slice(&[0x05, 0x01, 0x00, 0x03, hb.len() as u8]);
    req.extend_from_slice(hb);
    req.extend_from_slice(&target_port.to_be_bytes());
    sock.write_all(&req).await.map_err(|e| e.to_string())?;

    let mut head = [0u8; 4];
    sock.read_exact(&mut head).await.map_err(|e| e.to_string())?;
    if head[1] != 0x00 {
        return Err("S5 connect refused".to_string());
    }
    let remain = match head[3] {
        0x01 => 6,
        0x03 => {
            let mut l = [0u8; 1];
            sock.read_exact(&mut l).await.map_err(|e| e.to_string())?;
            (l[0] as usize) + 2
        }
        0x04 => 18,
        _ => return Err("Invalid S5 bind addr".to_string()),
    };
    let mut skip = vec![0u8; remain];
    sock.read_exact(&mut skip).await.map_err(|e| e.to_string())?;
    if !initial_data.is_empty() {
        sock.write_all(initial_data)
            .await
            .map_err(|e| e.to_string())?;
    }
    Ok(sock)
}

async fn connect_http(
    relay_conf: &RelayConf,
    target_host: &str,
    target_port: u16,
    initial_data: &[u8],
) -> Result<TcpStream, String> {
    let mut sock = connect_tcp_host(&relay_conf.host, relay_conf.port).await?;
    let mut req = format!(
        "CONNECT {target_host}:{target_port} HTTP/1.1\r\nHost: {target_host}:{target_port}\r\n"
    );
    if !relay_conf.username.is_empty() && !relay_conf.password.is_empty() {
        let auth = b64_std_encode(
            format!("{}:{}", relay_conf.username, relay_conf.password).as_bytes(),
        );
        let auth_hdr = join_parts(&["Pr", "oxy-Authorization"]);
        req.push_str(&format!("{auth_hdr}: Basic {auth}\r\n"));
    }
    req.push_str("User-Agent: Mozilla/5.0\r\nConnection: keep-alive\r\n\r\n");
    sock.write_all(req.as_bytes())
        .await
        .map_err(|e| e.to_string())?;

    let mut resp_buf = Vec::with_capacity(512);
    let mut tmp = [0u8; 512];
    let mut header_end = None;
    while header_end.is_none() && resp_buf.len() < 8192 {
        let n = sock.read(&mut tmp).await.map_err(|e| e.to_string())?;
        if n == 0 {
            return Err("HTTP CONNECT closed".to_string());
        }
        resp_buf.extend_from_slice(&tmp[..n]);
        if let Some(pos) = resp_buf.windows(4).position(|w| w == b"\r\n\r\n") {
            header_end = Some(pos + 4);
        }
    }
    let end = header_end.ok_or("Invalid HTTP response")?;
    let text = String::from_utf8_lossy(&resp_buf[..end]);
    let line = text.lines().next().unwrap_or("");
    let code: u16 = line
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse().ok())
        .ok_or("Invalid HTTP status")?;
    if !(200..300).contains(&code) {
        return Err(format!("HTTP CONNECT error: {line}"));
    }
    if !initial_data.is_empty() {
        sock.write_all(initial_data)
            .await
            .map_err(|e| e.to_string())?;
    }
    Ok(sock)
}

async fn dial_via_relay(
    relay_conf: &RelayConf,
    host: &str,
    port: u16,
    initial_data: &[u8],
) -> Result<TcpStream, String> {
    match relay_conf.kind {
        RelayType::S5 => connect_s5(relay_conf, host, port, initial_data).await,
        RelayType::Http | RelayType::Https => connect_http(relay_conf, host, port, initial_data).await,
        RelayType::Direct => {
            let mut s = connect_tcp_host(&relay_conf.host, relay_conf.port).await?;
            if !initial_data.is_empty() {
                s.write_all(initial_data).await.map_err(|e| e.to_string())?;
            }
            Ok(s)
        }
    }
}

#[derive(Clone)]
struct TcpHandle {
    tx: Arc<Mutex<Option<mpsc::UnboundedSender<Vec<u8>>>>>,
}

impl TcpHandle {
    fn new() -> Self {
        Self {
            tx: Arc::new(Mutex::new(None)),
        }
    }
    fn is_active(&self) -> bool {
        self.tx.lock().map(|g| g.is_some()).unwrap_or(false)
    }
    fn send(&self, data: Vec<u8>) {
        if let Ok(g) = self.tx.lock() {
            if let Some(tx) = g.as_ref() {
                let _ = tx.send(data);
            }
        }
    }
    fn set_sender(&self, sender: Option<mpsc::UnboundedSender<Vec<u8>>>) {
        if let Ok(mut g) = self.tx.lock() {
            *g = sender;
        }
    }
    fn close(&self) {
        self.set_sender(None);
    }
}

#[derive(Clone)]
struct FallbackCtx {
    relay_conf: RelayConf,
    host: String,
    port: u16,
    initial_data: Vec<u8>,
}

fn start_tcp_pump(
    sock: TcpStream,
    handle: TcpHandle,
    ws_tx: mpsc::UnboundedSender<WsOut>,
    mut resp_header: Option<Vec<u8>>,
    fallback: Option<FallbackCtx>,
) {
    let (mut rd, mut wr) = sock.into_split();
    let (wr_tx, mut wr_rx) = mpsc::unbounded_channel::<Vec<u8>>();
    handle.set_sender(Some(wr_tx));

    tokio::spawn(async move {
        while let Some(chunk) = wr_rx.recv().await {
            if !chunk.is_empty() && wr.write_all(&chunk).await.is_err() {
                break;
            }
        }
        let _ = wr.shutdown().await;
    });

    tokio::spawn(async move {
        let mut buf = vec![0u8; 32768];
        let mut has_data = false;
        let mut ws_ok = true;

        loop {
            match rd.read(&mut buf).await {
                Ok(0) => break,
                Ok(n) => {
                    has_data = true;
                    let payload = if let Some(hdr) = resp_header.take() {
                        let mut out = Vec::with_capacity(hdr.len() + n);
                        out.extend_from_slice(&hdr);
                        out.extend_from_slice(&buf[..n]);
                        out
                    } else {
                        buf[..n].to_vec()
                    };
                    if ws_tx.send(WsOut::Binary(payload)).is_err() {
                        ws_ok = false;
                        break;
                    }
                }
                Err(_) => break,
            }
        }

        if ws_ok && !has_data {
            if let Some(ctx) = fallback {
                if let Ok(relay_sock) = dial_via_relay(
                    &ctx.relay_conf,
                    &ctx.host,
                    ctx.port,
                    &ctx.initial_data,
                )
                .await
                {
                    start_tcp_pump(relay_sock, handle, ws_tx, resp_header, None);
                    return;
                }
            }
        }

        handle.close();
        let _ = ws_tx.send(WsOut::Close);
    });
}

#[allow(clippy::too_many_arguments)]
async fn forward_data_tcp(
    host: String,
    port: u16,
    raw_data: Vec<u8>,
    ws_tx: mpsc::UnboundedSender<WsOut>,
    resp_header: Option<Vec<u8>>,
    handle: TcpHandle,
    relay_ip: &str,
    custom_relay_ip: Option<&str>,
) -> Result<(), String> {
    let (relay_conf, use_relay) = resolve_relay_config(relay_ip, custom_relay_ip);
    if use_relay {
        let sock = dial_via_relay(&relay_conf, &host, port, &raw_data).await?;
        start_tcp_pump(sock, handle, ws_tx, resp_header, None);
        return Ok(());
    }

    match connect_tcp_host(&host, port).await {
        Ok(mut sock) => {
            if !raw_data.is_empty() && sock.write_all(&raw_data).await.is_err() {
                let relay_sock = dial_via_relay(&relay_conf, &host, port, &raw_data).await?;
                start_tcp_pump(relay_sock, handle, ws_tx, resp_header, None);
                return Ok(());
            }
            let ctx = FallbackCtx {
                relay_conf,
                host,
                port,
                initial_data: raw_data,
            };
            start_tcp_pump(sock, handle, ws_tx, resp_header, Some(ctx));
            Ok(())
        }
        Err(_) => {
            let sock = dial_via_relay(&relay_conf, &host, port, &raw_data).await?;
            start_tcp_pump(sock, handle, ws_tx, resp_header, None);
            Ok(())
        }
    }
}

async fn forward_data_udp(
    udp_chunk: Vec<u8>,
    ws_tx: mpsc::UnboundedSender<WsOut>,
    mut resp_header: Option<Vec<u8>>,
) -> Result<(), String> {
    let Ok(mut sock) = TcpStream::connect("8.8.4.4:53").await else {
        return Ok(());
    };
    if !udp_chunk.is_empty() && sock.write_all(&udp_chunk).await.is_err() {
        return Ok(());
    }
    let mut buf = [0u8; 4096];
    while let Ok(n) = sock.read(&mut buf).await {
        if n == 0 {
            break;
        }
        let out = if let Some(hdr) = resp_header.take() {
            let mut v = Vec::with_capacity(hdr.len() + n);
            v.extend_from_slice(&hdr);
            v.extend_from_slice(&buf[..n]);
            v
        } else {
            buf[..n].to_vec()
        };
        if ws_tx.send(WsOut::Binary(out)).is_err() {
            break;
        }
    }
    Ok(())
}

// ---------- Xray cmd=3 (v1.mux.cool) Demultiplexer ----------

fn encode_mux_frame(
    session_id: u16,
    status: u8,
    option: u8,
    payload: Option<&[u8]>,
    prefix: Option<&[u8]>,
) -> Vec<u8> {
    let p_opt = if (option & MUX_OPT_DATA) != 0 {
        payload
    } else {
        None
    };
    let prefix_len = prefix.map(|p| p.len()).unwrap_or(0);
    let extra = p_opt.map(|p| 2 + p.len()).unwrap_or(0);
    let mut out = Vec::with_capacity(prefix_len + 6 + extra);
    if let Some(pref) = prefix {
        out.extend_from_slice(pref);
    }
    out.extend_from_slice(&4u16.to_be_bytes());
    out.extend_from_slice(&session_id.to_be_bytes());
    out.push(status);
    out.push(option);
    if let Some(p) = p_opt {
        out.extend_from_slice(&(p.len() as u16).to_be_bytes());
        out.extend_from_slice(p);
    }
    out
}

fn parse_mux_target(meta: &[u8]) -> Result<(u8, u16, String), String> {
    if meta.len() < 8 {
        return Err("Mux target too short".to_string());
    }
    let network = meta[4];
    if network != MUX_NET_TCP && network != MUX_NET_UDP {
        return Err("Unsupported mux network".to_string());
    }
    let port = u16::from_be_bytes([meta[5], meta[6]]);
    let atype = meta[7];
    let hostname = match atype {
        1 => {
            if meta.len() < 12 {
                return Err("Invalid mux IPv4".to_string());
            }
            format!("{}.{}.{}.{}", meta[8], meta[9], meta[10], meta[11])
        }
        2 => {
            if meta.len() < 9 {
                return Err("Invalid mux domain".to_string());
            }
            let dlen = meta[8] as usize;
            if meta.len() < 9 + dlen {
                return Err("Invalid mux domain len".to_string());
            }
            String::from_utf8_lossy(&meta[9..9 + dlen]).into_owned()
        }
        3 => {
            if meta.len() < 24 {
                return Err("Invalid mux IPv6".to_string());
            }
            let mut octets = [0u8; 16];
            octets.copy_from_slice(&meta[8..24]);
            Ipv6Addr::from(octets).to_string()
        }
        _ => return Err("Invalid mux address type".to_string()),
    };
    if hostname.is_empty() {
        return Err("Empty mux host".to_string());
    }
    Ok((network, port, hostname))
}

struct SubSession {
    network: u8,
    ready: bool,
    pending_writes: VecDeque<Vec<u8>>,
    tx: Option<mpsc::UnboundedSender<Vec<u8>>>,
    closed: Arc<AtomicBool>,
    end_sent: bool,
}

struct MuxInner {
    ws_tx: mpsc::UnboundedSender<WsOut>,
    pending_header: Option<Vec<u8>>,
    rx_buffer: Vec<u8>,
    destroyed: bool,
    relay_ip: String,
    custom_relay_ip: Option<String>,
    sessions: HashMap<u16, SubSession>,
}

impl MuxInner {
    fn send_raw(&mut self, sid: u16, status: u8, option: u8, payload: Option<&[u8]>) -> bool {
        if self.destroyed {
            return false;
        }
        let pref = self.pending_header.take();
        let frame = encode_mux_frame(sid, status, option, payload, pref.as_deref());
        self.ws_tx.send(WsOut::Binary(frame)).is_ok()
    }

    fn send_chunks(&mut self, sid: u16, data: &[u8]) {
        for part in data.chunks(MAX_MUX_FRAME_DATA) {
            if !self.send_raw(sid, MUX_STATUS_KEEP, MUX_OPT_DATA, Some(part)) {
                return;
            }
        }
    }

    fn terminate(&mut self, sid: u16, send_end: bool, with_error: bool) {
        let send = if let Some(s) = self.sessions.remove(&sid) {
            s.closed.store(true, Ordering::Relaxed);
            drop(s.tx);
            send_end && !s.end_sent && !self.destroyed
        } else {
            false
        };
        if send {
            self.send_raw(sid, MUX_STATUS_END, if with_error { MUX_OPT_ERROR } else { 0 }, None);
        }
    }

    fn attach_tcp(
        inner: &Arc<Mutex<Self>>,
        sid: u16,
        sock: TcpStream,
        hostname: String,
        port: u16,
        initial_data: Vec<u8>,
        used_relay: bool,
        closed_flag: Arc<AtomicBool>,
    ) {
        let (mut rd, mut wr) = sock.into_split();
        let (tx, mut rx) = mpsc::unbounded_channel::<Vec<u8>>();
        {
            let Ok(mut g) = inner.lock() else {
                return;
            };
            if g.destroyed || closed_flag.load(Ordering::Relaxed) {
                return;
            }
            if let Some(sess) = g.sessions.get_mut(&sid) {
                sess.ready = true;
                while let Some(item) = sess.pending_writes.pop_front() {
                    let _ = tx.send(item);
                }
                sess.tx = Some(tx);
            } else {
                return;
            }
        }

        let wr_flag = closed_flag.clone();
        tokio::spawn(async move {
            while let Some(chunk) = rx.recv().await {
                if wr_flag.load(Ordering::Relaxed) {
                    break;
                }
                if !chunk.is_empty() && wr.write_all(&chunk).await.is_err() {
                    break;
                }
            }
            let _ = wr.shutdown().await;
        });

        let rd_inner = inner.clone();
        tokio::spawn(async move {
            let mut buf = vec![0u8; MAX_MUX_FRAME_DATA];
            let mut has_data = false;
            loop {
                if closed_flag.load(Ordering::Relaxed) {
                    return;
                }
                match rd.read(&mut buf).await {
                    Ok(0) => break,
                    Ok(n) => {
                        has_data = true;
                        let Ok(mut g) = rd_inner.lock() else {
                            return;
                        };
                        if g.destroyed {
                            return;
                        }
                        g.send_chunks(sid, &buf[..n]);
                    }
                    Err(_) => {
                        if !has_data && !used_relay && !closed_flag.load(Ordering::Relaxed) {
                            let relay_conf = {
                                let Ok(g) = rd_inner.lock() else {
                                    return;
                                };
                                resolve_relay_config(&g.relay_ip, g.custom_relay_ip.as_deref()).0
                            };
                            if let Ok(rs) =
                                dial_via_relay(&relay_conf, &hostname, port, &initial_data).await
                            {
                                Self::attach_tcp(
                                    &rd_inner,
                                    sid,
                                    rs,
                                    hostname,
                                    port,
                                    initial_data,
                                    true,
                                    closed_flag,
                                );
                                return;
                            }
                        }
                        if let Ok(mut g) = rd_inner.lock() {
                            g.terminate(sid, true, true);
                        }
                        return;
                    }
                }
            }

            if !has_data && !used_relay && !closed_flag.load(Ordering::Relaxed) {
                let relay_conf = {
                    let Ok(g) = rd_inner.lock() else {
                        return;
                    };
                    resolve_relay_config(&g.relay_ip, g.custom_relay_ip.as_deref()).0
                };
                if let Ok(rs) = dial_via_relay(&relay_conf, &hostname, port, &initial_data).await {
                    Self::attach_tcp(
                        &rd_inner,
                        sid,
                        rs,
                        hostname,
                        port,
                        initial_data,
                        true,
                        closed_flag,
                    );
                    return;
                }
            }

            if let Ok(mut g) = rd_inner.lock() {
                g.terminate(sid, true, false);
            }
        });
    }
}

#[derive(Clone)]
struct MuxHandler {
    inner: Arc<Mutex<MuxInner>>,
}

impl MuxHandler {
    fn new(
        ws_tx: mpsc::UnboundedSender<WsOut>,
        resp_header: Option<Vec<u8>>,
        relay_ip: String,
        custom_relay_ip: Option<String>,
    ) -> Self {
        Self {
            inner: Arc::new(Mutex::new(MuxInner {
                ws_tx,
                pending_header: resp_header,
                rx_buffer: Vec::new(),
                destroyed: false,
                relay_ip,
                custom_relay_ip,
                sessions: HashMap::new(),
            })),
        }
    }

    fn push(&self, chunk: &[u8]) -> Result<(), String> {
        if chunk.is_empty() {
            return Ok(());
        }
        let mut buf = {
            let mut g = self.inner.lock().map_err(|_| "Lock")?;
            if g.destroyed {
                return Ok(());
            }
            let mut prev = std::mem::take(&mut g.rx_buffer);
            if prev.is_empty() {
                chunk.to_vec()
            } else {
                prev.extend_from_slice(chunk);
                prev
            }
        };

        let mut offset = 0usize;
        while offset + 2 <= buf.len() {
            let meta_len = u16::from_be_bytes([buf[offset], buf[offset + 1]]) as usize;
            if meta_len < 4 {
                return Err("Invalid mux meta len".to_string());
            }
            if offset + 2 + meta_len > buf.len() {
                break;
            }
            let meta = buf[offset + 2..offset + 2 + meta_len].to_vec();
            let sid = u16::from_be_bytes([meta[0], meta[1]]);
            let status = meta[2];
            let option = meta[3];
            let mut next_offset = offset + 2 + meta_len;
            let mut payload = None;
            if (option & MUX_OPT_DATA) != 0 {
                if next_offset + 2 > buf.len() {
                    break;
                }
                let dlen = u16::from_be_bytes([buf[next_offset], buf[next_offset + 1]]) as usize;
                if next_offset + 2 + dlen > buf.len() {
                    break;
                }
                payload = Some(buf[next_offset + 2..next_offset + 2 + dlen].to_vec());
                next_offset += 2 + dlen;
            }
            offset = next_offset;

            match status {
                MUX_STATUS_NEW => {
                    self.handle_new(sid, option, &meta, payload);
                }
                MUX_STATUS_KEEP => {
                    if let (Some(data), Ok(mut g)) = (payload.filter(|p| !p.is_empty()), self.inner.lock()) {
                        if let Some(sess) = g.sessions.get_mut(&sid) {
                            if !sess.closed.load(Ordering::Relaxed) {
                                if sess.network == MUX_NET_TCP && !sess.ready {
                                    sess.pending_writes.push_back(data);
                                } else if let Some(tx) = sess.tx.as_ref() {
                                    if tx.send(data).is_err() {
                                        g.terminate(sid, true, true);
                                    }
                                }
                            }
                        }
                    }
                }
                MUX_STATUS_END => {
                    if let Ok(mut g) = self.inner.lock() {
                        if let Some(mut sess) = g.sessions.remove(&sid) {
                            sess.end_sent = true;
                            if sess.network == MUX_NET_TCP {
                                if let Some(data) = payload.filter(|p| !p.is_empty()) {
                                    if !sess.ready {
                                        sess.pending_writes.push_back(data);
                                    } else if let Some(tx) = sess.tx.as_ref() {
                                        let _ = tx.send(data);
                                    }
                                }
                            }
                            sess.closed.store(true, Ordering::Relaxed);
                            drop(sess.tx);
                        }
                    }
                }
                MUX_STATUS_KEEPALIVE => {}
                _ => return Err("Unknown mux status".to_string()),
            }
        }

        if let Ok(mut g) = self.inner.lock() {
            if !g.destroyed && offset < buf.len() {
                g.rx_buffer = buf.split_off(offset);
            } else {
                g.rx_buffer.clear();
            }
        }
        Ok(())
    }

    fn handle_new(&self, sid: u16, option: u8, meta: &[u8], payload: Option<Vec<u8>>) {
        if let Ok(mut g) = self.inner.lock() {
            if g.sessions.contains_key(&sid) {
                g.terminate(sid, false, false);
            }
        }
        let Ok((network, port, hostname)) = parse_mux_target(meta) else {
            if let Ok(mut g) = self.inner.lock() {
                g.send_raw(sid, MUX_STATUS_END, MUX_OPT_ERROR, None);
            }
            return;
        };
        if is_speedtest_site(&hostname) || (network == MUX_NET_UDP && port != 53) {
            if let Ok(mut g) = self.inner.lock() {
                g.send_raw(sid, MUX_STATUS_END, MUX_OPT_ERROR, None);
            }
            return;
        }

        let initial_data = if (option & MUX_OPT_DATA) != 0 {
            payload.unwrap_or_default()
        } else {
            Vec::new()
        };
        let closed_flag = Arc::new(AtomicBool::new(false));

        if network == MUX_NET_TCP {
            let (relay_conf, use_relay) = {
                let Ok(mut g) = self.inner.lock() else {
                    return;
                };
                g.sessions.insert(
                    sid,
                    SubSession {
                        network,
                        ready: false,
                        pending_writes: VecDeque::new(),
                        tx: None,
                        closed: closed_flag.clone(),
                        end_sent: false,
                    },
                );
                resolve_relay_config(&g.relay_ip, g.custom_relay_ip.as_deref())
            };

            let inner_arc = self.inner.clone();
            tokio::spawn(async move {
                let mut used_relay = use_relay;
                let sock_res = if use_relay {
                    dial_via_relay(&relay_conf, &hostname, port, &initial_data).await
                } else {
                    match connect_tcp_host(&hostname, port).await {
                        Ok(mut s) => {
                            if !initial_data.is_empty() && s.write_all(&initial_data).await.is_err() {
                                used_relay = true;
                                dial_via_relay(&relay_conf, &hostname, port, &initial_data).await
                            } else {
                                Ok(s)
                            }
                        }
                        Err(_) => {
                            used_relay = true;
                            dial_via_relay(&relay_conf, &hostname, port, &initial_data).await
                        }
                    }
                };
                match sock_res {
                    Ok(sock) => {
                        MuxInner::attach_tcp(
                            &inner_arc,
                            sid,
                            sock,
                            hostname,
                            port,
                            initial_data,
                            used_relay,
                            closed_flag,
                        );
                    }
                    Err(_) => {
                        if let Ok(mut g) = inner_arc.lock() {
                            g.terminate(sid, true, true);
                        }
                    }
                }
            });
            return;
        }

        // UDP DNS:53 sequential worker
        let (tx, mut rx) = mpsc::unbounded_channel::<Vec<u8>>();
        if !initial_data.is_empty() {
            let _ = tx.send(initial_data);
        }
        if let Ok(mut g) = self.inner.lock() {
            g.sessions.insert(
                sid,
                SubSession {
                    network,
                    ready: true,
                    pending_writes: VecDeque::new(),
                    tx: Some(tx),
                    closed: closed_flag.clone(),
                    end_sent: false,
                },
            );
        }

        let inner_dns = self.inner.clone();
        tokio::spawn(async move {
            while let Some(pkt) = rx.recv().await {
                if closed_flag.load(Ordering::Relaxed) {
                    break;
                }
                let Ok(mut sock) = TcpStream::connect("8.8.4.4:53").await else {
                    if let Ok(mut g) = inner_dns.lock() {
                        g.terminate(sid, true, true);
                    }
                    break;
                };
                let mut query = Vec::with_capacity(2 + pkt.len());
                query.extend_from_slice(&(pkt.len() as u16).to_be_bytes());
                query.extend_from_slice(&pkt);
                if sock.write_all(&query).await.is_err() {
                    if let Ok(mut g) = inner_dns.lock() {
                        g.terminate(sid, true, true);
                    }
                    break;
                }
                let mut reply = Vec::new();
                let mut tmp = [0u8; 2048];
                let mut expected: Option<usize> = None;
                while let Ok(n) = sock.read(&mut tmp).await {
                    if n == 0 {
                        break;
                    }
                    reply.extend_from_slice(&tmp[..n]);
                    if expected.is_none() && reply.len() >= 2 {
                        expected = Some(u16::from_be_bytes([reply[0], reply[1]]) as usize);
                    }
                    if let Some(len) = expected {
                        if reply.len() >= 2 + len {
                            if let Ok(mut g) = inner_dns.lock() {
                                if !g.destroyed && !closed_flag.load(Ordering::Relaxed) {
                                    g.send_chunks(sid, &reply[2..2 + len]);
                                }
                            }
                            break;
                        }
                    }
                }
            }
        });
    }

    fn close(&self) {
        if let Ok(mut g) = self.inner.lock() {
            if g.destroyed {
                return;
            }
            g.destroyed = true;
            g.rx_buffer.clear();
            let ids: Vec<u16> = g.sessions.keys().copied().collect();
            for id in ids {
                g.terminate(id, false, false);
            }
            let _ = g.ws_tx.send(WsOut::Close);
        }
    }
}

pub async fn run_vls_session<S>(
    ws_stream: S,
    early_bytes: Option<Vec<u8>>,
    config: AppConfig,
    custom_relay_ip: Option<String>,
) where
    S: futures_util::Stream<Item = Result<Message, tokio_tungstenite::tungstenite::Error>>
        + futures_util::Sink<Message, Error = tokio_tungstenite::tungstenite::Error>
        + Unpin
        + Send
        + 'static,
{
    let (mut sink, mut stream) = ws_stream.split();
    let (ws_tx, mut ws_rx) = mpsc::unbounded_channel::<WsOut>();

    tokio::spawn(async move {
        while let Some(msg) = ws_rx.recv().await {
            match msg {
                WsOut::Binary(b) => {
                    if sink.send(Message::Binary(b.into())).await.is_err() {
                        break;
                    }
                }
                WsOut::Close => {
                    let _ = sink.close().await;
                    break;
                }
            }
        }
    });

    let remote_handle = TcpHandle::new();
    let mut mux_handler: Option<MuxHandler> = None;
    let mut is_dns_query = false;

    async fn process_chunk(
        chunk: Vec<u8>,
        ws_tx: &mpsc::UnboundedSender<WsOut>,
        remote_handle: &TcpHandle,
        cfg: &AppConfig,
        custom_relay_ip: Option<&str>,
        mux_handler: &mut Option<MuxHandler>,
        is_dns_query: &mut bool,
    ) -> Result<(), String> {
        if let Some(mux) = mux_handler.as_ref() {
            return mux.push(&chunk);
        }
        if *is_dns_query {
            return forward_data_udp(chunk, ws_tx.clone(), None).await;
        }
        if remote_handle.is_active() {
            remote_handle.send(chunk);
            return Ok(());
        }

        if !cfg.disable_tro {
            if let Ok(tro) = parse_tro_header(&chunk, &cfg.password) {
                if is_speedtest_site(&tro.hostname) {
                    return Err("Speedtest blocked".to_string());
                }
                let raw_data = chunk[tro.raw_index..].to_vec();
                return forward_data_tcp(
                    tro.hostname,
                    tro.port,
                    raw_data,
                    ws_tx.clone(),
                    None,
                    remote_handle.clone(),
                    &cfg.relay_ip,
                    custom_relay_ip,
                )
                .await;
            }
        }

        let parsed = parse_vls_packet_header(&chunk, &cfg.main_id)?;
        let resp_header = vec![parsed.version, 0];
        let raw_data = chunk[parsed.raw_index..].to_vec();

        if parsed.is_mux {
            let handler = MuxHandler::new(
                ws_tx.clone(),
                Some(resp_header),
                cfg.relay_ip.clone(),
                custom_relay_ip.map(str::to_string),
            );
            let res = handler.push(&raw_data);
            *mux_handler = Some(handler);
            return res;
        }

        if is_speedtest_site(&parsed.hostname) {
            return Err("Speedtest blocked".to_string());
        }

        if parsed.is_udp {
            if parsed.port == 53 {
                *is_dns_query = true;
                return forward_data_udp(raw_data, ws_tx.clone(), Some(resp_header)).await;
            }
            return Err("UDP not supported".to_string());
        }

        forward_data_tcp(
            parsed.hostname,
            parsed.port,
            raw_data,
            ws_tx.clone(),
            Some(resp_header),
            remote_handle.clone(),
            &cfg.relay_ip,
            custom_relay_ip,
        )
        .await
    }

    if let Some(bytes) = early_bytes.filter(|b| !b.is_empty()) {
        if process_chunk(
            bytes,
            &ws_tx,
            &remote_handle,
            &config,
            custom_relay_ip.as_deref(),
            &mut mux_handler,
            &mut is_dns_query,
        )
        .await
        .is_err()
        {
            if let Some(m) = mux_handler.take() {
                m.close();
            }
            remote_handle.close();
            let _ = ws_tx.send(WsOut::Close);
            return;
        }
    }

    while let Some(msg_res) = stream.next().await {
        match msg_res {
            Ok(Message::Binary(b)) => {
                if process_chunk(
                    b.to_vec(),
                    &ws_tx,
                    &remote_handle,
                    &config,
                    custom_relay_ip.as_deref(),
                    &mut mux_handler,
                    &mut is_dns_query,
                )
                .await
                .is_err()
                {
                    break;
                }
            }
            Ok(Message::Ping(_)) | Ok(Message::Pong(_)) => {}
            _ => break,
        }
    }

    if let Some(m) = mux_handler.take() {
        m.close();
    }
    remote_handle.close();
    let _ = ws_tx.send(WsOut::Close);
}
