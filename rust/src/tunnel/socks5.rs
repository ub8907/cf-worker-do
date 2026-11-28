use tokio::io::{AsyncReadExt, AsyncWriteExt};
use worker::Socket;

use crate::core::parser::RelayConf;

pub async fn connect_to_s5(
    relay_conf: &RelayConf,
    target_host: &str,
    target_port: u16,
    initial_data: &[u8],
) -> Result<Socket, String> {
    let mut socket = Socket::builder()
        .connect(relay_conf.host.as_str(), relay_conf.port)
        .map_err(|e| format!("S5 connect failed: {e}"))?;

    let has_auth = !relay_conf.username.is_empty() && !relay_conf.password.is_empty();
    let methods: &[u8] = if has_auth {
        &[0x05, 0x02, 0x00, 0x02]
    } else {
        &[0x05, 0x01, 0x00]
    };

    if let Err(e) = async {
        socket
            .write_all(methods)
            .await
            .map_err(|e| format!("S5 greeting write failed: {e}"))?;
        let mut method_resp = [0u8; 2];
        socket
            .read_exact(&mut method_resp)
            .await
            .map_err(|e| format!("S5 method selection failed: {e}"))?;

        if method_resp[1] == 0x02 {
            if !has_auth {
                return Err("S5 requires authentication".to_string());
            }
            let u = relay_conf.username.as_bytes();
            let p = relay_conf.password.as_bytes();
            if u.len() > 255 || p.len() > 255 {
                return Err("S5 credentials too long".to_string());
            }
            let mut auth_pkt = Vec::with_capacity(3 + u.len() + p.len());
            auth_pkt.push(0x01);
            auth_pkt.push(u.len() as u8);
            auth_pkt.extend_from_slice(u);
            auth_pkt.push(p.len() as u8);
            auth_pkt.extend_from_slice(p);
            socket
                .write_all(&auth_pkt)
                .await
                .map_err(|e| format!("S5 auth write failed: {e}"))?;
            let mut auth_resp = [0u8; 2];
            socket
                .read_exact(&mut auth_resp)
                .await
                .map_err(|e| format!("S5 auth read failed: {e}"))?;
            if auth_resp[1] != 0x00 {
                return Err("S5 authentication failed".to_string());
            }
        } else if method_resp[1] != 0x00 {
            return Err(format!("S5 unsupported auth method: {}", method_resp[1]));
        }

        let host_bytes = target_host.as_bytes();
        if host_bytes.len() > 255 {
            return Err("Target host too long for S5".to_string());
        }
        let mut connect_pkt = Vec::with_capacity(7 + host_bytes.len());
        connect_pkt.extend_from_slice(&[0x05, 0x01, 0x00, 0x03, host_bytes.len() as u8]);
        connect_pkt.extend_from_slice(host_bytes);
        connect_pkt.extend_from_slice(&target_port.to_be_bytes());
        socket
            .write_all(&connect_pkt)
            .await
            .map_err(|e| format!("S5 connect write failed: {e}"))?;

        let mut head = [0u8; 4];
        socket
            .read_exact(&mut head)
            .await
            .map_err(|e| format!("S5 connect reply failed: {e}"))?;
        if head[1] != 0x00 {
            return Err("S5 connection failed".to_string());
        }
        let remain = match head[3] {
            0x01 => 4 + 2,
            0x03 => {
                let mut l = [0u8; 1];
                socket
                    .read_exact(&mut l)
                    .await
                    .map_err(|e| format!("S5 reply domain len failed: {e}"))?;
                (l[0] as usize) + 2
            }
            0x04 => 16 + 2,
            _ => return Err("Invalid S5 bind addr type".to_string()),
        };
        let mut skip = vec![0u8; remain];
        socket
            .read_exact(&mut skip)
            .await
            .map_err(|e| format!("S5 reply addr read failed: {e}"))?;

        if !initial_data.is_empty() {
            socket
                .write_all(initial_data)
                .await
                .map_err(|e| format!("S5 initial payload write failed: {e}"))?;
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
