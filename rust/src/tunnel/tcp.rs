use std::cell::RefCell;
use std::rc::Rc;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::mpsc;
use worker::{Socket, WebSocket};

use crate::core::parser::{parse_pry_address, RelayConf, RelayType};

use super::http_tunnel::connect_to_http;
use super::socks5::connect_to_s5;

#[derive(Clone)]
pub struct TcpHandle {
    tx: Rc<RefCell<Option<mpsc::UnboundedSender<Vec<u8>>>>>,
}

impl Default for TcpHandle {
    fn default() -> Self {
        Self::new()
    }
}

impl TcpHandle {
    pub fn new() -> Self {
        Self {
            tx: Rc::new(RefCell::new(None)),
        }
    }

    pub fn is_active(&self) -> bool {
        self.tx.borrow().is_some()
    }

    pub fn send(&self, data: Vec<u8>) -> bool {
        if let Some(sender) = self.tx.borrow().as_ref() {
            return sender.send(data).is_ok();
        }
        false
    }

    pub fn set_sender(&self, sender: Option<mpsc::UnboundedSender<Vec<u8>>>) {
        *self.tx.borrow_mut() = sender;
    }

    pub fn close(&self) {
        *self.tx.borrow_mut() = None;
    }
}

#[derive(Clone)]
pub struct TcpFallbackCtx {
    pub relay_conf: RelayConf,
    pub host: String,
    pub port: u16,
    pub initial_data: Vec<u8>,
}

pub fn resolve_relay_config(relay_ip: &str, custom_relay_ip: Option<&str>) -> (RelayConf, bool) {
    let mut use_relay = false;
    let relay_conf = if let Some(custom) = custom_relay_ip.map(str::trim).filter(|s| !s.is_empty()) {
        if let Some(parsed) = parse_pry_address(custom) {
            if matches!(
                parsed.kind,
                RelayType::S5 | RelayType::Http | RelayType::Https
            ) {
                use_relay = true;
            }
            parsed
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
        let parsed = parse_pry_address(relay_ip).unwrap_or_else(|| RelayConf {
            kind: RelayType::Direct,
            host: relay_ip.to_string(),
            port: 443,
            username: String::new(),
            password: String::new(),
        });
        if matches!(
            parsed.kind,
            RelayType::S5 | RelayType::Http | RelayType::Https
        ) {
            use_relay = true;
        }
        parsed
    };

    (relay_conf, use_relay)
}

pub async fn connect_direct(
    address: &str,
    port: u16,
    initial_data: &[u8],
) -> Result<Socket, String> {
    let mut socket = Socket::builder()
        .connect(address, port)
        .map_err(|e| format!("TCP connect failed: {e}"))?;
    if !initial_data.is_empty() {
        if let Err(e) = socket.write_all(initial_data).await {
            let _ = socket.close().await;
            return Err(format!("Initial TCP write failed: {e}"));
        }
    }
    Ok(socket)
}

pub async fn dial_via_relay(
    relay_conf: &RelayConf,
    target_host: &str,
    target_port: u16,
    initial_data: &[u8],
) -> Result<Socket, String> {
    match relay_conf.kind {
        RelayType::S5 => connect_to_s5(relay_conf, target_host, target_port, initial_data).await,
        RelayType::Http | RelayType::Https => {
            connect_to_http(relay_conf, target_host, target_port, initial_data).await
        }
        RelayType::Direct => {
            connect_direct(&relay_conf.host, relay_conf.port, initial_data).await
        }
    }
}

fn start_socket_pump(
    socket: Socket,
    handle: TcpHandle,
    ws: WebSocket,
    mut resp_header: Option<Vec<u8>>,
    fallback_ctx: Option<TcpFallbackCtx>,
) {
    let (mut rd, mut wr) = tokio::io::split(socket);
    let (wr_tx, mut wr_rx) = mpsc::unbounded_channel::<Vec<u8>>();
    handle.set_sender(Some(wr_tx));

    wasm_bindgen_futures::spawn_local(async move {
        while let Some(chunk) = wr_rx.recv().await {
            if !chunk.is_empty() && wr.write_all(&chunk).await.is_err() {
                break;
            }
        }
        let _ = wr.shutdown().await;
    });

    wasm_bindgen_futures::spawn_local(async move {
        let mut buf = vec![0u8; 32768];
        let mut has_data = false;
        let mut ws_ok = true;

        loop {
            match rd.read(&mut buf).await {
                Ok(0) => break,
                Ok(n) => {
                    has_data = true;
                    let send_res = if let Some(hdr) = resp_header.take() {
                        let mut out = Vec::with_capacity(hdr.len() + n);
                        out.extend_from_slice(&hdr);
                        out.extend_from_slice(&buf[..n]);
                        ws.send_with_bytes(&out)
                    } else {
                        ws.send_with_bytes(&buf[..n])
                    };
                    if send_res.is_err() {
                        ws_ok = false;
                        break;
                    }
                }
                Err(_) => break,
            }
        }

        if ws_ok && !has_data {
            if let Some(ctx) = fallback_ctx {
                if let Ok(relay_sock) = dial_via_relay(
                    &ctx.relay_conf,
                    &ctx.host,
                    ctx.port,
                    &ctx.initial_data,
                )
                .await
                {
                    start_socket_pump(relay_sock, handle, ws, resp_header, None);
                    return;
                }
            }
        }

        handle.close();
        let _ = ws.close(Some(1000), Some(""));
    });
}

#[allow(clippy::too_many_arguments)]
pub async fn forward_data_tcp(
    host: String,
    port: u16,
    raw_data: Vec<u8>,
    ws: WebSocket,
    resp_header: Option<Vec<u8>>,
    handle: TcpHandle,
    relay_ip: String,
    custom_relay_ip: Option<String>,
) -> Result<(), String> {
    let (relay_conf, use_relay) = resolve_relay_config(&relay_ip, custom_relay_ip.as_deref());

    if use_relay {
        let sock = dial_via_relay(&relay_conf, &host, port, &raw_data).await?;
        start_socket_pump(sock, handle, ws, resp_header, None);
        return Ok(());
    }

    match connect_direct(&host, port, &raw_data).await {
        Ok(initial_sock) => {
            let ctx = TcpFallbackCtx {
                relay_conf,
                host,
                port,
                initial_data: raw_data,
            };
            start_socket_pump(initial_sock, handle, ws, resp_header, Some(ctx));
            Ok(())
        }
        Err(_) => {
            let sock = dial_via_relay(&relay_conf, &host, port, &raw_data).await?;
            start_socket_pump(sock, handle, ws, resp_header, None);
            Ok(())
        }
    }
}
