use std::net::Ipv6Addr;

use futures_util::StreamExt;
use worker::{Request, Response, WebSocketPair, WebsocketEvent};

use crate::config::env::AppConfig;
use crate::core::utils::{
    base64_to_bytes_early_data, format_identifier, is_speedtest_site,
};

use super::mux::MuxHandler;
use super::tcp::{forward_data_tcp, TcpHandle};
use super::tro::parse_tro_header;
use super::udp::forward_data_udp;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VlsHeader {
    pub version: u8,
    pub is_mux: bool,
    pub is_udp: bool,
    pub port: u16,
    pub address_type: u8,
    pub hostname: String,
    pub raw_index: usize,
}

pub fn parse_vls_packet_header(chunk: &[u8], token: &str) -> Result<VlsHeader, String> {
    if chunk.len() < 19 {
        return Err("Invalid data".to_string());
    }
    let version = chunk[0];
    let Some(id_str) = format_identifier(&chunk[1..17]) else {
        return Err("Invalid token".to_string());
    };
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
                address_type: 0,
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
    let address_type = chunk[addr_idx];
    let mut addr_val_idx = addr_idx + 1;
    let addr_len: usize;
    let hostname: String;

    match address_type {
        1 => {
            addr_len = 4;
            if chunk.len() < addr_val_idx + addr_len {
                return Err("Invalid data".to_string());
            }
            hostname = format!(
                "{}.{}.{}.{}",
                chunk[addr_val_idx],
                chunk[addr_val_idx + 1],
                chunk[addr_val_idx + 2],
                chunk[addr_val_idx + 3]
            );
        }
        2 => {
            if chunk.len() < addr_val_idx + 1 {
                return Err("Invalid data".to_string());
            }
            addr_len = chunk[addr_val_idx] as usize;
            addr_val_idx += 1;
            if chunk.len() < addr_val_idx + addr_len {
                return Err("Invalid data".to_string());
            }
            hostname = String::from_utf8_lossy(&chunk[addr_val_idx..addr_val_idx + addr_len])
                .into_owned();
        }
        3 => {
            addr_len = 16;
            if chunk.len() < addr_val_idx + addr_len {
                return Err("Invalid data".to_string());
            }
            let mut octets = [0u8; 16];
            octets.copy_from_slice(&chunk[addr_val_idx..addr_val_idx + addr_len]);
            hostname = Ipv6Addr::from(octets).to_string();
        }
        _ => return Err(format!("Invalid address type: {address_type}")),
    }

    if hostname.is_empty() {
        return Err(format!("Invalid address: {address_type}"));
    }

    let is_mux = cmd == 1 && hostname.eq_ignore_ascii_case("v1.mux.cool");
    Ok(VlsHeader {
        version,
        is_mux,
        is_udp,
        port,
        address_type,
        hostname,
        raw_index: addr_val_idx + addr_len,
    })
}

#[allow(clippy::too_many_arguments)]
async fn process_vls_chunk(
    chunk: Vec<u8>,
    server: &worker::WebSocket,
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
        return forward_data_udp(chunk, server.clone(), None).await;
    }
    if remote_handle.is_active() {
        let _ = remote_handle.send(chunk);
        return Ok(());
    }

    if !cfg.disable_tro {
        if let Ok(tro) = parse_tro_header(&chunk, &cfg.password) {
            if is_speedtest_site(&tro.hostname) {
                return Err("Speedtest site is blocked".to_string());
            }
            let raw_data = chunk[tro.raw_index..].to_vec();
            return forward_data_tcp(
                tro.hostname,
                tro.port,
                raw_data,
                server.clone(),
                None,
                remote_handle.clone(),
                cfg.relay_ip.clone(),
                custom_relay_ip.map(str::to_string),
            )
            .await;
        }
    }

    let parsed = parse_vls_packet_header(&chunk, &cfg.main_id)?;
    let resp_header = vec![parsed.version, 0];
    let raw_data = chunk[parsed.raw_index..].to_vec();

    if parsed.is_mux {
        let handler = MuxHandler::new(
            server.clone(),
            Some(resp_header),
            cfg.relay_ip.clone(),
            custom_relay_ip.map(str::to_string),
        );
        let res = handler.push(&raw_data);
        *mux_handler = Some(handler);
        return res;
    }

    if is_speedtest_site(&parsed.hostname) {
        return Err("Speedtest site is blocked".to_string());
    }

    if parsed.is_udp {
        if parsed.port == 53 {
            *is_dns_query = true;
            return forward_data_udp(raw_data, server.clone(), Some(resp_header)).await;
        }
        return Err("UDP is not supported".to_string());
    }

    forward_data_tcp(
        parsed.hostname,
        parsed.port,
        raw_data,
        server.clone(),
        Some(resp_header),
        remote_handle.clone(),
        cfg.relay_ip.clone(),
        custom_relay_ip.map(str::to_string),
    )
    .await
}

pub fn handle_vls_request(
    req: &Request,
    config: &AppConfig,
    custom_relay_ip: Option<String>,
) -> worker::Result<Response> {
    let early_header = req
        .headers()
        .get("sec-websocket-protocol")
        .ok()
        .flatten()
        .unwrap_or_default();

    let pair = WebSocketPair::new()?;
    let server = pair.server;
    let client = pair.client;
    let cfg = config.clone();

    wasm_bindgen_futures::spawn_local(async move {
        let Ok(mut events) = server.events() else {
            let _ = server.close(Some(1011), Some(""));
            return;
        };
        if server.accept().is_err() {
            drop(events);
            let _ = server.close(Some(1011), Some(""));
            return;
        }

        let remote_handle = TcpHandle::new();
        let mut mux_handler: Option<MuxHandler> = None;
        let mut is_dns_query = false;

        if let Ok(Some(early_bytes)) = base64_to_bytes_early_data(&early_header) {
            if !early_bytes.is_empty()
                && process_vls_chunk(
                    early_bytes,
                    &server,
                    &remote_handle,
                    &cfg,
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
                let _ = server.close(Some(1008), Some(""));
                return;
            }
        }

        while let Some(ev) = events.next().await {
            match ev {
                Ok(WebsocketEvent::Message(msg)) => {
                    if let Some(bytes) = msg.bytes() {
                        if process_vls_chunk(
                            bytes,
                            &server,
                            &remote_handle,
                            &cfg,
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
                }
                Ok(WebsocketEvent::Close(_)) | Err(_) => break,
            }
        }

        drop(events);
        if let Some(m) = mux_handler.take() {
            m.close();
        }
        remote_handle.close();
        let _ = server.close(Some(1000), Some(""));
    });

    Response::from_websocket(client)
}
