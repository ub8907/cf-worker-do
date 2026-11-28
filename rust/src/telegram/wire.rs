use std::collections::VecDeque;
use std::pin::pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

use futures_util::future::{select, Either};
use futures_util::StreamExt;
use tokio::sync::{mpsc, oneshot};
use url::Url;
use worker::{Delay, WebSocket, WebsocketEvent};

use crate::config::constants::{join_parts, BAD_HEADS, CFG, TG_LIMITS};
use crate::core::utils::rand_bytes;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HeadInfo {
    pub mode: u8,
    pub target: u8,
    pub media: bool,
}

#[inline]
pub fn read_i16_le(b: &[u8], offset: usize) -> i16 {
    i16::from_le_bytes([b[offset], b[offset + 1]])
}

pub fn parse_head(head: &[u8]) -> Result<HeadInfo, &'static str> {
    if head.len() < 64 {
        return Err("Header too short");
    }
    let tag = u32::from_le_bytes([head[56], head[57], head[58], head[59]]);
    let mode = match tag {
        0xefef_efef => 0xef,
        0xeeee_eeee => 0xee,
        0xdddd_dddd => 0xdd,
        _ => return Err("Invalid transport mode tag"),
    };
    let dc = read_i16_le(head, 60);
    let abs_dc = dc.unsigned_abs();
    if abs_dc == 0 || abs_dc > 5 {
        return Err("Invalid DC target");
    }
    let target = (abs_dc - 1) as u8;
    Ok(HeadInfo {
        mode,
        target,
        media: dc < 0,
    })
}

pub fn make_head(mode: u8, target: u8, media: bool) -> Result<[u8; 64], String> {
    let mut head = [0u8; 64];
    loop {
        let rnd = rand_bytes(64)?;
        head.copy_from_slice(&rnd);
        let first4: [u8; 4] = [head[0], head[1], head[2], head[3]];
        let all_zero_4_8 = head[4..8].iter().all(|&v| v == 0);
        if head[0] != 0xef && !BAD_HEADS.contains(&first4) && !all_zero_4_8 {
            break;
        }
    }
    head[56..60].fill(mode);
    let dc_val: i16 = ((target as i16) + 1) * if media { -1 } else { 1 };
    head[60..62].copy_from_slice(&dc_val.to_le_bytes());
    Ok(head)
}

pub fn validate_handshake(body: &[u8]) -> Result<(), &'static str> {
    if body.len() != 9
        || body[0] != 0x10
        || body[1] != 0
        || body[2] != 0
        || body[3] != 0
        || u32::from_be_bytes([body[4], body[5], body[6], body[7]]) != 1
        || body[8] != 1
    {
        return Err("Invalid handshake");
    }
    Ok(())
}

pub fn up_hosts(dc: u8, media: bool) -> [String; 2] {
    let tg_domain = join_parts(&["web.tel", "egr", "am.org"]);
    let first = format!("kws{dc}{}.{tg_domain}", if media { "-1" } else { "" });
    let second = format!("kws{dc}{}.{tg_domain}", if media { "" } else { "-1" });
    [first, second]
}

pub struct UpstreamWriter {
    ws: WebSocket,
    closed: Arc<AtomicBool>,
}

impl Clone for UpstreamWriter {
    fn clone(&self) -> Self {
        Self {
            ws: self.ws.clone(),
            closed: self.closed.clone(),
        }
    }
}

impl UpstreamWriter {
    pub fn write(&self, data: &[u8]) -> Result<(), String> {
        if self.closed.load(Ordering::Relaxed) {
            return Err("Wire closed".to_string());
        }
        self.ws
            .send_with_bytes(data)
            .map_err(|e| format!("Upstream WS send failed: {e}"))
    }

    pub fn is_closed(&self) -> bool {
        self.closed.load(Ordering::Relaxed)
    }

    pub fn close(&self) {
        if !self.closed.swap(true, Ordering::Relaxed) {
            let _ = self.ws.close(Some(1000), Some(""));
        }
    }
}

pub struct UpstreamReader {
    rx: mpsc::UnboundedReceiver<Option<Vec<u8>>>,
    stash: VecDeque<Vec<u8>>,
    closed: Arc<AtomicBool>,
    eof: bool,
}

impl UpstreamReader {
    async fn next_chunk(&mut self) -> Option<Vec<u8>> {
        if let Some(front) = self.stash.pop_front() {
            return Some(front);
        }
        if self.eof || self.closed.load(Ordering::Relaxed) {
            return None;
        }
        match self.rx.recv().await {
            Some(Some(data)) => Some(data),
            _ => {
                self.eof = true;
                None
            }
        }
    }

    pub async fn read_pack(&mut self) -> Option<Vec<u8>> {
        let first = self.next_chunk().await?;
        if self.closed.load(Ordering::Relaxed) {
            return None;
        }
        if first.len() >= CFG.dn_pack {
            return Some(first);
        }

        while let Ok(item) = self.rx.try_recv() {
            match item {
                Some(b) => self.stash.push_back(b),
                None => {
                    self.eof = true;
                    break;
                }
            }
        }

        let mut queued_bytes: usize = self.stash.iter().map(|v| v.len()).sum();
        if !self.eof
            && !self.closed.load(Ordering::Relaxed)
            && queued_bytes < CFG.dn_pack - first.len()
        {
            let need = CFG.dn_pack - first.len();
            let timeout = Delay::from(Duration::from_millis(CFG.dn_ms));
            let mut timer = pin!(timeout);
            while queued_bytes < need && !self.eof {
                let recv_fut = pin!(self.rx.recv());
                match select(recv_fut, &mut timer).await {
                    Either::Left((Some(Some(b)), _)) => {
                        queued_bytes += b.len();
                        self.stash.push_back(b);
                    }
                    Either::Left((_, _)) => {
                        self.eof = true;
                        break;
                    }
                    Either::Right((_, _)) => break,
                }
            }
        }

        if self.closed.load(Ordering::Relaxed) {
            return None;
        }

        let mut out = first;
        while let Some(front) = self.stash.front() {
            if out.len() + front.len() > CFG.dn_pack {
                break;
            }
            if let Some(chunk) = self.stash.pop_front() {
                out.extend_from_slice(&chunk);
            }
        }
        Some(out)
    }
}

pub struct UpstreamWire {
    writer: UpstreamWriter,
    reader: UpstreamReader,
}

impl UpstreamWire {
    pub fn split(self) -> (UpstreamWriter, UpstreamReader) {
        (self.writer, self.reader)
    }
}

pub async fn connect_up(target: u8, media: bool) -> Result<UpstreamWire, String> {
    let hosts = up_hosts(target + 1, media);
    for host in hosts {
        let url_str = format!("wss://{host}/apiws");
        let Ok(url) = Url::parse(&url_str) else {
            continue;
        };

        let connect_fut = pin!(WebSocket::connect_with_protocols(url, Some(vec!["binary"])));
        let timeout_fut = pin!(Delay::from(Duration::from_millis(TG_LIMITS.upstream_timeout_ms)));
        let ws = match select(connect_fut, timeout_fut).await {
            Either::Left((Ok(ws), _)) => ws,
            _ => continue,
        };

        let (tx, rx) = mpsc::unbounded_channel();
        let (ready_tx, ready_rx) = oneshot::channel::<Result<(), String>>();
        let closed = Arc::new(AtomicBool::new(false));
        let closed_clone = closed.clone();
        let ws_pump = ws.clone();

        wasm_bindgen_futures::spawn_local(async move {
            let events_res = ws_pump.events();
            let accept_res = ws_pump.accept();
            let mut events = match (events_res, accept_res) {
                (Ok(ev), Ok(())) => {
                    let _ = ready_tx.send(Ok(()));
                    ev
                }
                (Err(e), _) | (_, Err(e)) => {
                    closed_clone.store(true, Ordering::Relaxed);
                    let _ = ready_tx.send(Err(format!("WS setup failed: {e}")));
                    return;
                }
            };

            while let Some(ev_res) = events.next().await {
                if closed_clone.load(Ordering::Relaxed) {
                    break;
                }
                match ev_res {
                    Ok(WebsocketEvent::Message(msg)) => {
                        if let Some(bytes) = msg.bytes() {
                            if !bytes.is_empty() && tx.send(Some(bytes)).is_err() {
                                break;
                            }
                        }
                    }
                    Ok(WebsocketEvent::Close(_)) | Err(_) => break,
                }
            }

            closed_clone.store(true, Ordering::Relaxed);
            let _ = tx.send(None);
            let _ = ws_pump.close(Some(1000), Some(""));
        });

        match ready_rx.await {
            Ok(Ok(())) => {
                return Ok(UpstreamWire {
                    writer: UpstreamWriter {
                        ws,
                        closed: closed.clone(),
                    },
                    reader: UpstreamReader {
                        rx,
                        stash: VecDeque::new(),
                        closed,
                        eof: false,
                    },
                });
            }
            _ => {
                closed.store(true, Ordering::Relaxed);
                let _ = ws.close(Some(1000), Some(""));
            }
        }
    }

    Err("All upstream TG endpoints failed".to_string())
}
