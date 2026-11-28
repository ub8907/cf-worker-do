use tokio::io::{AsyncReadExt, AsyncWriteExt};
use worker::{Socket, WebSocket};

pub async fn forward_data_udp(
    udp_chunk: Vec<u8>,
    ws: WebSocket,
    mut resp_header: Option<Vec<u8>>,
) -> Result<(), String> {
    let mut socket = match Socket::builder().connect("8.8.4.4", 53) {
        Ok(s) => s,
        Err(_) => return Ok(()),
    };

    if !udp_chunk.is_empty() && socket.write_all(&udp_chunk).await.is_err() {
        let _ = socket.close().await;
        return Ok(());
    }

    let mut buf = vec![0u8; 4096];
    while let Ok(n) = socket.read(&mut buf).await {
        if n == 0 {
            break;
        }
        let send_res = if let Some(hdr) = resp_header.take() {
            let mut out = Vec::with_capacity(hdr.len() + n);
            out.extend_from_slice(&hdr);
            out.extend_from_slice(&buf[..n]);
            ws.send_with_bytes(&out)
        } else {
            ws.send_with_bytes(&buf[..n])
        };
        if send_res.is_err() {
            break;
        }
    }

    let _ = socket.close().await;
    Ok(())
}
