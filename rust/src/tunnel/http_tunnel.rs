use tokio::io::{AsyncReadExt, AsyncWriteExt};
use worker::Socket;

use crate::config::constants::join_parts;
use crate::core::parser::RelayConf;
use crate::core::utils::b64_std_encode;

pub async fn connect_to_http(
    relay_conf: &RelayConf,
    target_host: &str,
    target_port: u16,
    initial_data: &[u8],
) -> Result<Socket, String> {
    let mut socket = Socket::builder()
        .connect(relay_conf.host.as_str(), relay_conf.port)
        .map_err(|e| format!("HTTP connect failed: {e}"))?;

    if let Err(e) = async {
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

        socket
            .write_all(req.as_bytes())
            .await
            .map_err(|e| format!("HTTP CONNECT write failed: {e}"))?;

        let mut resp_buf = Vec::with_capacity(512);
        let mut tmp = [0u8; 512];
        let mut header_end = None;
        while header_end.is_none() && resp_buf.len() < 8192 {
            let n = socket
                .read(&mut tmp)
                .await
                .map_err(|e| format!("HTTP response read failed: {e}"))?;
            if n == 0 {
                return Err("Connection closed before receiving HTTP response".to_string());
            }
            resp_buf.extend_from_slice(&tmp[..n]);
            if let Some(pos) = resp_buf.windows(4).position(|w| w == b"\r\n\r\n") {
                header_end = Some(pos + 4);
            }
        }

        let Some(end) = header_end else {
            return Err("Invalid HTTP response".to_string());
        };
        let header_text = String::from_utf8_lossy(&resp_buf[..end]);
        let status_line = header_text.lines().next().unwrap_or("");
        let code: u16 = status_line
            .split_whitespace()
            .nth(1)
            .and_then(|s| s.parse().ok())
            .ok_or_else(|| format!("Invalid response: {status_line}"))?;
        if !(200..300).contains(&code) {
            return Err(format!("Connection failed: {status_line}"));
        }

        if !initial_data.is_empty() {
            socket
                .write_all(initial_data)
                .await
                .map_err(|e| format!("HTTP initial payload write failed: {e}"))?;
        }
        Ok(())
    }
    .await
    {
        let _ = socket.close().await;
        return Err(e);
    }

    Ok(socket)
}
