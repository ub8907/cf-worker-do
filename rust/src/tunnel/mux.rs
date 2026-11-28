use std::cell::{Cell, RefCell};
use std::collections::{HashMap, VecDeque};
use std::net::Ipv6Addr;
use std::rc::Rc;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::mpsc;
use worker::{Socket, WebSocket};

use crate::config::constants::CFG;
use crate::core::utils::is_speedtest_site;

use super::tcp::{connect_direct, dial_via_relay, resolve_relay_config};

pub const MUX_STATUS_NEW: u8 = 0x01;
pub const MUX_STATUS_KEEP: u8 = 0x02;
pub const MUX_STATUS_END: u8 = 0x03;
pub const MUX_STATUS_KEEPALIVE: u8 = 0x04;

pub const MUX_OPT_DATA: u8 = 0x01;
pub const MUX_OPT_ERROR: u8 = 0x02;

pub const MUX_NET_TCP: u8 = 0x01;
pub const MUX_NET_UDP: u8 = 0x02;

const MAX_MUX_FRAME_DATA: usize = if CFG.dn_pack < 65535 {
    CFG.dn_pack
} else {
    65535
};
const DNS_UPSTREAM_HOST: &str = "8.8.4.4";
const DNS_UPSTREAM_PORT: u16 = 53;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MuxTarget {
    pub network: u8,
    pub port: u16,
    pub addr_type: u8,
    pub hostname: String,
}

#[derive(Debug, PartialEq, Eq)]
pub struct DecodedMuxFrame<'a> {
    pub session_id: u16,
    pub status: u8,
    pub option: u8,
    pub meta: &'a [u8],
    pub payload: Option<&'a [u8]>,
}

pub fn parse_mux_target(meta: &[u8]) -> Result<MuxTarget, String> {
    if meta.len() < 8 {
        return Err("Mux target metadata too short".to_string());
    }
    let network = meta[4];
    if network != MUX_NET_TCP && network != MUX_NET_UDP {
        return Err(format!("Unsupported mux network: {network}"));
    }
    let port = u16::from_be_bytes([meta[5], meta[6]]);
    let addr_type = meta[7];
    let mut offset = 8usize;
    let hostname: String;

    match addr_type {
        1 => {
            if meta.len() < offset + 4 {
                return Err("Invalid mux IPv4 length".to_string());
            }
            hostname = format!(
                "{}.{}.{}.{}",
                meta[offset],
                meta[offset + 1],
                meta[offset + 2],
                meta[offset + 3]
            );
        }
        2 => {
            if meta.len() < offset + 1 {
                return Err("Invalid mux domain header".to_string());
            }
            let domain_len = meta[offset] as usize;
            offset += 1;
            if meta.len() < offset + domain_len {
                return Err("Invalid mux domain length".to_string());
            }
            hostname = String::from_utf8_lossy(&meta[offset..offset + domain_len]).into_owned();
        }
        3 => {
            if meta.len() < offset + 16 {
                return Err("Invalid mux IPv6 length".to_string());
            }
            let mut octets = [0u8; 16];
            octets.copy_from_slice(&meta[offset..offset + 16]);
            hostname = Ipv6Addr::from(octets).to_string();
        }
        _ => return Err(format!("Invalid mux address type: {addr_type}")),
    }

    if hostname.is_empty() {
        return Err("Empty mux destination hostname".to_string());
    }

    Ok(MuxTarget {
        network,
        port,
        addr_type,
        hostname,
    })
}

pub fn encode_mux_frame(
    session_id: u16,
    status: u8,
    option: u8,
    payload: Option<&[u8]>,
    prefix: Option<&[u8]>,
) -> Vec<u8> {
    let payload_slice = if (option & MUX_OPT_DATA) != 0 {
        payload
    } else {
        None
    };
    let has_payload = payload_slice.is_some();
    let data_len = payload_slice.map(|p| p.len()).unwrap_or(0);
    let prefix_len = prefix.map(|p| p.len()).unwrap_or(0);

    let mut out = Vec::with_capacity(prefix_len + 6 + if has_payload { 2 + data_len } else { 0 });
    if let Some(pref) = prefix {
        out.extend_from_slice(pref);
    }
    out.extend_from_slice(&4u16.to_be_bytes());
    out.extend_from_slice(&session_id.to_be_bytes());
    out.push(status);
    out.push(option);

    if let Some(p) = payload_slice {
        out.extend_from_slice(&(data_len as u16).to_be_bytes());
        out.extend_from_slice(p);
    }

    out
}

pub fn try_decode_mux_frame(buf: &[u8]) -> Result<Option<(DecodedMuxFrame<'_>, usize)>, String> {
    if buf.len() < 2 {
        return Ok(None);
    }
    let meta_len = u16::from_be_bytes([buf[0], buf[1]]) as usize;
    if meta_len < 4 {
        return Err(format!("Invalid mux metadata length: {meta_len}"));
    }
    if buf.len() < 2 + meta_len {
        return Ok(None);
    }

    let meta = &buf[2..2 + meta_len];
    let session_id = u16::from_be_bytes([meta[0], meta[1]]);
    let status = meta[2];
    let option = meta[3];
    let mut next_offset = 2 + meta_len;
    let mut payload = None;

    if (option & MUX_OPT_DATA) != 0 {
        if buf.len() < next_offset + 2 {
            return Ok(None);
        }
        let data_len = u16::from_be_bytes([buf[next_offset], buf[next_offset + 1]]) as usize;
        if buf.len() < next_offset + 2 + data_len {
            return Ok(None);
        }
        payload = Some(&buf[next_offset + 2..next_offset + 2 + data_len]);
        next_offset += 2 + data_len;
    }

    Ok(Some((
        DecodedMuxFrame {
            session_id,
            status,
            option,
            meta,
            payload,
        },
        next_offset,
    )))
}

struct SubSession {
    network: u8,
    ready: bool,
    pending_writes: VecDeque<Vec<u8>>,
    tx: Option<mpsc::UnboundedSender<Vec<u8>>>,
    closed: Rc<Cell<bool>>,
    end_sent: bool,
}

struct MuxInner {
    ws: WebSocket,
    pending_header: Option<Vec<u8>>,
    rx_buffer: Vec<u8>,
    destroyed: bool,
    relay_ip: String,
    custom_relay_ip: Option<String>,
    sessions: HashMap<u16, SubSession>,
}

impl MuxInner {
    fn send_raw_frame(
        &mut self,
        session_id: u16,
        status: u8,
        option: u8,
        payload: Option<&[u8]>,
    ) -> bool {
        if self.destroyed {
            return false;
        }
        let prefix = self.pending_header.take();
        let frame = encode_mux_frame(session_id, status, option, payload, prefix.as_deref());
        self.ws.send_with_bytes(&frame).is_ok()
    }

    fn send_data_chunks(&mut self, session_id: u16, chunk: &[u8]) {
        if chunk.is_empty() {
            return;
        }
        for part in chunk.chunks(MAX_MUX_FRAME_DATA) {
            if !self.send_raw_frame(session_id, MUX_STATUS_KEEP, MUX_OPT_DATA, Some(part)) {
                return;
            }
        }
    }

    fn terminate_session(&mut self, session_id: u16, send_end: bool, with_error: bool) {
        let should_send_end = if let Some(sess) = self.sessions.remove(&session_id) {
            sess.closed.set(true);
            drop(sess.tx);
            send_end && !sess.end_sent && !self.destroyed
        } else {
            false
        };
        if should_send_end {
            let opt = if with_error { MUX_OPT_ERROR } else { 0 };
            self.send_raw_frame(session_id, MUX_STATUS_END, opt, None);
        }
    }

    fn attach_tcp_socket(
        inner_rc: &Rc<RefCell<Self>>,
        session_id: u16,
        socket: Socket,
        hostname: String,
        port: u16,
        initial_data: Vec<u8>,
        used_relay: bool,
        closed_flag: Rc<Cell<bool>>,
    ) {
        let (mut rd, mut wr) = tokio::io::split(socket);
        let (tx, mut rx) = mpsc::unbounded_channel::<Vec<u8>>();

        {
            let mut this = inner_rc.borrow_mut();
            if this.destroyed || closed_flag.get() {
                drop(rx);
                return;
            }
            if let Some(sess) = this.sessions.get_mut(&session_id) {
                sess.ready = true;
                while let Some(item) = sess.pending_writes.pop_front() {
                    let _ = tx.send(item);
                }
                sess.tx = Some(tx);
            } else {
                return;
            }
        }

        let wr_closed = closed_flag.clone();
        wasm_bindgen_futures::spawn_local(async move {
            while let Some(chunk) = rx.recv().await {
                if wr_closed.get() {
                    break;
                }
                if !chunk.is_empty() && wr.write_all(&chunk).await.is_err() {
                    break;
                }
            }
            let _ = wr.shutdown().await;
        });

        let rd_inner = inner_rc.clone();
        wasm_bindgen_futures::spawn_local(async move {
            let mut buf = vec![0u8; MAX_MUX_FRAME_DATA];
            let mut has_data = false;

            loop {
                if closed_flag.get() {
                    return;
                }
                match rd.read(&mut buf).await {
                    Ok(0) => break,
                    Ok(n) => {
                        if closed_flag.get() {
                            return;
                        }
                        has_data = true;
                        let mut this = rd_inner.borrow_mut();
                        if this.destroyed {
                            return;
                        }
                        this.send_data_chunks(session_id, &buf[..n]);
                    }
                    Err(_) => {
                        if !has_data && !used_relay && !closed_flag.get() {
                            let (relay_conf, _) = {
                                let this = rd_inner.borrow();
                                if this.destroyed {
                                    return;
                                }
                                resolve_relay_config(
                                    &this.relay_ip,
                                    this.custom_relay_ip.as_deref(),
                                )
                            };
                            if let Ok(relay_sock) =
                                dial_via_relay(&relay_conf, &hostname, port, &initial_data).await
                            {
                                Self::attach_tcp_socket(
                                    &rd_inner,
                                    session_id,
                                    relay_sock,
                                    hostname,
                                    port,
                                    initial_data,
                                    true,
                                    closed_flag,
                                );
                                return;
                            }
                        }
                        rd_inner.borrow_mut().terminate_session(session_id, true, true);
                        return;
                    }
                }
            }

            if !has_data && !used_relay && !closed_flag.get() {
                let (relay_conf, _) = {
                    let this = rd_inner.borrow();
                    if this.destroyed {
                        return;
                    }
                    resolve_relay_config(&this.relay_ip, this.custom_relay_ip.as_deref())
                };
                if let Ok(relay_sock) =
                    dial_via_relay(&relay_conf, &hostname, port, &initial_data).await
                {
                    Self::attach_tcp_socket(
                        &rd_inner,
                        session_id,
                        relay_sock,
                        hostname,
                        port,
                        initial_data,
                        true,
                        closed_flag,
                    );
                    return;
                }
            }

            rd_inner.borrow_mut().terminate_session(session_id, true, false);
        });
    }

    fn start_tcp_session(
        inner_rc: &Rc<RefCell<Self>>,
        session_id: u16,
        hostname: String,
        port: u16,
        initial_data: Vec<u8>,
        closed_flag: Rc<Cell<bool>>,
    ) {
        let (relay_conf, use_relay) = {
            let this = inner_rc.borrow();
            resolve_relay_config(&this.relay_ip, this.custom_relay_ip.as_deref())
        };

        let inner_task = inner_rc.clone();
        wasm_bindgen_futures::spawn_local(async move {
            let mut used_relay = use_relay;
            let sock_res = if use_relay {
                dial_via_relay(&relay_conf, &hostname, port, &initial_data).await
            } else {
                match connect_direct(&hostname, port, &initial_data).await {
                    Ok(s) => Ok(s),
                    Err(_) => {
                        if closed_flag.get() {
                            return;
                        }
                        used_relay = true;
                        dial_via_relay(&relay_conf, &hostname, port, &initial_data).await
                    }
                }
            };

            match sock_res {
                Ok(sock) => {
                    if inner_task.borrow().destroyed || closed_flag.get() {
                        let mut s = sock;
                        let _ = s.close().await;
                        return;
                    }
                    Self::attach_tcp_socket(
                        &inner_task,
                        session_id,
                        sock,
                        hostname,
                        port,
                        initial_data,
                        used_relay,
                        closed_flag,
                    );
                }
                Err(_) => {
                    inner_task
                        .borrow_mut()
                        .terminate_session(session_id, true, true);
                }
            }
        });
    }

    async fn forward_dns_packet(
        inner_rc: &Rc<RefCell<Self>>,
        session_id: u16,
        dns_payload: &[u8],
        closed_flag: &Rc<Cell<bool>>,
    ) -> Result<(), String> {
        if dns_payload.is_empty() {
            return Ok(());
        }
        let mut tcp_query = Vec::with_capacity(2 + dns_payload.len());
        tcp_query.extend_from_slice(&(dns_payload.len() as u16).to_be_bytes());
        tcp_query.extend_from_slice(dns_payload);

        let mut socket = Socket::builder()
            .connect(DNS_UPSTREAM_HOST, DNS_UPSTREAM_PORT)
            .map_err(|e| format!("DNS connect failed: {e}"))?;

        if let Err(e) = socket.write_all(&tcp_query).await {
            let _ = socket.close().await;
            return Err(format!("DNS write failed: {e}"));
        }

        let mut reply_buf = Vec::new();
        let mut tmp = [0u8; 2048];
        let mut expected_len: Option<usize> = None;

        while !closed_flag.get() && !inner_rc.borrow().destroyed {
            let n = match socket.read(&mut tmp).await {
                Ok(0) => break,
                Ok(n) => n,
                Err(e) => {
                    let _ = socket.close().await;
                    return Err(format!("DNS read failed: {e}"));
                }
            };
            reply_buf.extend_from_slice(&tmp[..n]);
            if expected_len.is_none() && reply_buf.len() >= 2 {
                expected_len = Some(u16::from_be_bytes([reply_buf[0], reply_buf[1]]) as usize);
            }
            if let Some(len) = expected_len {
                if reply_buf.len() >= 2 + len {
                    let mut this = inner_rc.borrow_mut();
                    if !this.destroyed && !closed_flag.get() {
                        this.send_data_chunks(session_id, &reply_buf[2..2 + len]);
                    }
                    break;
                }
            }
        }

        let _ = socket.close().await;
        Ok(())
    }

    fn handle_new(
        inner_rc: &Rc<RefCell<Self>>,
        session_id: u16,
        option: u8,
        meta: &[u8],
        payload: Option<&[u8]>,
    ) {
        {
            let mut this = inner_rc.borrow_mut();
            if this.sessions.contains_key(&session_id) {
                this.terminate_session(session_id, false, false);
            }
        }

        let target = match parse_mux_target(meta) {
            Ok(t) => t,
            Err(_) => {
                inner_rc
                    .borrow_mut()
                    .send_raw_frame(session_id, MUX_STATUS_END, MUX_OPT_ERROR, None);
                return;
            }
        };

        if is_speedtest_site(&target.hostname)
            || (target.network == MUX_NET_UDP && target.port != DNS_UPSTREAM_PORT)
        {
            inner_rc
                .borrow_mut()
                .send_raw_frame(session_id, MUX_STATUS_END, MUX_OPT_ERROR, None);
            return;
        }

        let closed_flag = Rc::new(Cell::new(false));
        let initial_data = if (option & MUX_OPT_DATA) != 0 {
            payload.map(|p| p.to_vec()).unwrap_or_default()
        } else {
            Vec::new()
        };

        if target.network == MUX_NET_TCP {
            inner_rc.borrow_mut().sessions.insert(
                session_id,
                SubSession {
                    network: MUX_NET_TCP,
                    ready: false,
                    pending_writes: VecDeque::new(),
                    tx: None,
                    closed: closed_flag.clone(),
                    end_sent: false,
                },
            );
            Self::start_tcp_session(
                inner_rc,
                session_id,
                target.hostname,
                target.port,
                initial_data,
                closed_flag,
            );
            return;
        }

        // UDP DNS session: sequential mpsc worker
        let (tx, mut rx) = mpsc::unbounded_channel::<Vec<u8>>();
        if !initial_data.is_empty() {
            let _ = tx.send(initial_data);
        }
        inner_rc.borrow_mut().sessions.insert(
            session_id,
            SubSession {
                network: MUX_NET_UDP,
                ready: true,
                pending_writes: VecDeque::new(),
                tx: Some(tx),
                closed: closed_flag.clone(),
                end_sent: false,
            },
        );

        let dns_inner = inner_rc.clone();
        wasm_bindgen_futures::spawn_local(async move {
            while let Some(pkt) = rx.recv().await {
                if closed_flag.get() || dns_inner.borrow().destroyed {
                    break;
                }
                if Self::forward_dns_packet(&dns_inner, session_id, &pkt, &closed_flag)
                    .await
                    .is_err()
                {
                    dns_inner
                        .borrow_mut()
                        .terminate_session(session_id, true, true);
                    break;
                }
            }
        });
    }

    fn handle_keep(&mut self, session_id: u16, option: u8, payload: Option<&[u8]>) {
        if (option & MUX_OPT_DATA) == 0 {
            return;
        }
        let Some(data) = payload.filter(|p| !p.is_empty()) else {
            return;
        };
        let Some(sess) = self.sessions.get_mut(&session_id) else {
            return;
        };
        if sess.closed.get() {
            return;
        }
        if sess.network == MUX_NET_TCP && !sess.ready {
            sess.pending_writes.push_back(data.to_vec());
        } else if let Some(tx) = sess.tx.as_ref() {
            if tx.send(data.to_vec()).is_err() {
                self.terminate_session(session_id, true, true);
            }
        }
    }

    fn handle_end(&mut self, session_id: u16, option: u8, payload: Option<&[u8]>) {
        let Some(mut sess) = self.sessions.remove(&session_id) else {
            return;
        };
        sess.end_sent = true;
        if sess.network == MUX_NET_TCP && (option & MUX_OPT_DATA) != 0 {
            if let Some(data) = payload.filter(|p| !p.is_empty()) {
                if !sess.ready {
                    sess.pending_writes.push_back(data.to_vec());
                } else if let Some(tx) = sess.tx.as_ref() {
                    let _ = tx.send(data.to_vec());
                }
            }
        }
        // Closing/dropping `sess.tx` allows any pending queued TCP writes to drain before shutdown
        sess.closed.set(true);
        drop(sess.tx);
    }

    fn dispatch(
        inner_rc: &Rc<RefCell<Self>>,
        session_id: u16,
        status: u8,
        option: u8,
        meta: &[u8],
        payload: Option<&[u8]>,
    ) -> Result<(), String> {
        match status {
            MUX_STATUS_NEW => {
                Self::handle_new(inner_rc, session_id, option, meta, payload);
                Ok(())
            }
            MUX_STATUS_KEEP => {
                inner_rc
                    .borrow_mut()
                    .handle_keep(session_id, option, payload);
                Ok(())
            }
            MUX_STATUS_END => {
                inner_rc
                    .borrow_mut()
                    .handle_end(session_id, option, payload);
                Ok(())
            }
            MUX_STATUS_KEEPALIVE => Ok(()),
            _ => Err(format!("Unknown mux status: {status}")),
        }
    }
}

#[derive(Clone)]
pub struct MuxHandler {
    inner: Rc<RefCell<MuxInner>>,
}

impl MuxHandler {
    pub fn new(
        ws: WebSocket,
        resp_header: Option<Vec<u8>>,
        relay_ip: String,
        custom_relay_ip: Option<String>,
    ) -> Self {
        Self {
            inner: Rc::new(RefCell::new(MuxInner {
                ws,
                pending_header: resp_header,
                rx_buffer: Vec::new(),
                destroyed: false,
                relay_ip,
                custom_relay_ip,
                sessions: HashMap::new(),
            })),
        }
    }

    pub fn push(&self, chunk: &[u8]) -> Result<(), String> {
        if chunk.is_empty() {
            return Ok(());
        }
        let mut buf = {
            let mut this = self.inner.borrow_mut();
            if this.destroyed {
                return Ok(());
            }
            let mut combined = std::mem::take(&mut this.rx_buffer);
            if combined.is_empty() {
                chunk.to_vec()
            } else {
                combined.extend_from_slice(chunk);
                combined
            }
        };

        let mut offset = 0usize;
        while offset < buf.len() {
            let parsed = try_decode_mux_frame(&buf[offset..])?;
            let Some((frame, consumed)) = parsed else {
                break;
            };
            let session_id = frame.session_id;
            let status = frame.status;
            let option = frame.option;
            let meta = frame.meta.to_vec();
            let payload = frame.payload.map(|p| p.to_vec());
            offset += consumed;

            MuxInner::dispatch(
                &self.inner,
                session_id,
                status,
                option,
                &meta,
                payload.as_deref(),
            )?;
        }

        let mut this = self.inner.borrow_mut();
        if !this.destroyed && offset < buf.len() {
            this.rx_buffer = buf.split_off(offset);
        } else {
            this.rx_buffer.clear();
        }
        Ok(())
    }

    pub fn close(&self) {
        let mut this = self.inner.borrow_mut();
        if this.destroyed {
            return;
        }
        this.destroyed = true;
        this.rx_buffer.clear();
        let ids: Vec<u16> = this.sessions.keys().copied().collect();
        for id in ids {
            this.terminate_session(id, false, false);
        }
        this.sessions.clear();
        let _ = this.ws.close(Some(1000), Some(""));
    }
}
