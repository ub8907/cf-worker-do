use std::cell::RefCell;
use std::collections::HashMap;
use std::rc::Rc;

use futures_util::StreamExt;
use tokio::sync::{oneshot, Notify};
use worker::{WebSocket, WebsocketEvent};

use crate::config::constants::TG_LIMITS;

use super::frame::{check_frame, enc_frame, split_frames};
use super::gateway::LeaseMap;
use super::stream::{spawn_encrypted_stream, EmitFn, OnCloseFn, StreamHandle};

struct StreamState {
    in_win: u32,
    out_win: u32,
    wake: Rc<Notify>,
    closed: bool,
    pending_items: usize,
    handle: StreamHandle,
}

struct SessionInner {
    skey: Vec<u8>,
    sid: u32,
    mux: bool,
    ws: WebSocket,
    closed: bool,
    single_opened: bool,
    streams: HashMap<u32, StreamState>,
    leases: Rc<RefCell<LeaseMap>>,
    token: String,
    on_close_called: bool,
}

impl SessionInner {
    fn send_frame(&self, kind: u8, stream_id: u32, data: &[u8]) -> Result<(), String> {
        if self.closed {
            return Err("Session closed".to_string());
        }
        if matches!(kind, 2 | 4) {
            let Some(st) = self.streams.get(&stream_id) else {
                return Ok(());
            };
            if st.closed {
                return Ok(());
            }
        }
        let frame = enc_frame(kind, stream_id, data).map_err(str::to_string)?;
        self.ws
            .send_with_bytes(&frame)
            .map_err(|e| format!("Session WS send failed: {e}"))
    }

    fn mark_lease_closed(&mut self) {
        if self.on_close_called {
            return;
        }
        self.on_close_called = true;
        if let Some(lease) = self.leases.borrow_mut().get_mut(&self.token) {
            lease.active.remove(&self.sid);
        }
    }

    fn stop_stream(&mut self, stream_id: u32) {
        if let Some(mut st) = self.streams.remove(&stream_id) {
            if !st.closed {
                st.closed = true;
                st.pending_items = 0;
                st.wake.notify_waiters();
                st.handle.close();
            }
        }
    }

    fn close(&mut self, code: u16, reason: &str) {
        if self.closed {
            return;
        }
        self.closed = true;
        let ids: Vec<u32> = self.streams.keys().copied().collect();
        for id in ids {
            self.stop_stream(id);
        }
        self.streams.clear();
        let _ = self.ws.close(Some(code), Some(reason));
        self.mark_lease_closed();
    }

    fn end_stream(&mut self, stream_id: u32, notify: bool) -> Result<(), &'static str> {
        if self.closed {
            return Ok(());
        }
        let has_active = self
            .streams
            .get(&stream_id)
            .map(|s| !s.closed)
            .unwrap_or(false);
        if !has_active {
            if !self.mux {
                return Err("No active stream");
            }
            return Ok(());
        }
        self.stop_stream(stream_id);
        if self.mux {
            if notify && self.send_frame(3, stream_id, &[]).is_err() {
                self.close(1000, "");
            }
        } else {
            if notify {
                let _ = self.send_frame(3, stream_id, &[]);
            }
            self.close(1000, "");
        }
        Ok(())
    }

    fn open_stream(inner_rc: &Rc<RefCell<Self>>, stream_id: u32) -> Result<(), &'static str> {
        let skey = {
            let mut this = inner_rc.borrow_mut();
            if this.closed {
                return Ok(());
            }
            if this.streams.contains_key(&stream_id) {
                return Err("Stream already open");
            }
            if this.streams.len() >= TG_LIMITS.max_active_lanes {
                if this.mux {
                    if this.send_frame(3, stream_id, &[]).is_err() {
                        this.close(1000, "");
                    }
                    return Ok(());
                }
                return Err("Too many active streams");
            }
            if !this.mux {
                this.single_opened = true;
            }
            this.skey.clone()
        };

        let emit_rc = inner_rc.clone();
        let emit: EmitFn = Rc::new(move |bytes: Vec<u8>| {
            let inner = emit_rc.clone();
            Box::pin(async move {
                struct YieldOnce(bool);
                impl std::future::Future for YieldOnce {
                    type Output = ();
                    fn poll(
                        mut self: std::pin::Pin<&mut Self>,
                        cx: &mut std::task::Context<'_>,
                    ) -> std::task::Poll<()> {
                        if self.0 {
                            std::task::Poll::Ready(())
                        } else {
                            self.0 = true;
                            cx.waker().wake_by_ref();
                            std::task::Poll::Pending
                        }
                    }
                }

                let mut offset = 0usize;
                while offset < bytes.len() {
                    let wake_opt = {
                        let mut st_ref = inner.borrow_mut();
                        if st_ref.closed {
                            return Err("Session closed".to_string());
                        }
                        let Some(st) = st_ref.streams.get_mut(&stream_id) else {
                            return Err("Stream closed".to_string());
                        };
                        if st.closed {
                            return Err("Stream closed".to_string());
                        }
                        if st.out_win == 0 {
                            Some(st.wake.clone())
                        } else {
                            let n = (TG_LIMITS.dn_chunk_size)
                                .min(bytes.len() - offset)
                                .min(st.out_win as usize);
                            st.out_win -= n as u32;
                            let slice = bytes[offset..offset + n].to_vec();
                            st_ref.send_frame(2, stream_id, &slice)?;
                            offset += n;
                            None
                        }
                    };
                    if let Some(wake) = wake_opt {
                        wake.notified().await;
                    } else if offset < bytes.len() {
                        YieldOnce(false).await;
                    }
                }
                Ok(())
            })
        });

        let close_rc = inner_rc.clone();
        let on_close: OnCloseFn = Rc::new(move || {
            let mut this = close_rc.borrow_mut();
            if !this.closed {
                let _ = this.end_stream(stream_id, true);
            }
        });

        let handle = spawn_encrypted_stream(skey, emit, on_close);
        let mut this = inner_rc.borrow_mut();
        if this.closed {
            handle.close();
            return Ok(());
        }
        this.streams.insert(
            stream_id,
            StreamState {
                in_win: TG_LIMITS.initial_window,
                out_win: TG_LIMITS.initial_window,
                wake: Rc::new(Notify::new()),
                closed: false,
                pending_items: 0,
                handle,
            },
        );
        Ok(())
    }

    fn write_stream(
        inner_rc: &Rc<RefCell<Self>>,
        stream_id: u32,
        data: &[u8],
    ) -> Result<(), &'static str> {
        let (handle, ack_rx) = {
            let mut this = inner_rc.borrow_mut();
            if this.closed {
                return Ok(());
            }
            let Some(st) = this.streams.get_mut(&stream_id) else {
                return Ok(());
            };
            if st.closed {
                return Ok(());
            }
            let n = data.len() as u32;
            if n > st.in_win {
                return Err("Receive window exceeded");
            }
            if st.pending_items >= TG_LIMITS.max_pending_items {
                return Err("Too many pending writes");
            }
            st.in_win -= n;
            st.pending_items += 1;
            let (ack_tx, ack_rx) = oneshot::channel();
            if !st.handle.push(data.to_vec(), ack_tx) {
                st.pending_items -= 1;
                return Ok(());
            }
            (st.handle.clone(), ack_rx)
        };

        let n = data.len() as u32;
        let inner_ack = inner_rc.clone();
        wasm_bindgen_futures::spawn_local(async move {
            let res = ack_rx.await;
            let mut this = inner_ack.borrow_mut();
            if this.closed {
                return;
            }
            let Some(st) = this.streams.get_mut(&stream_id) else {
                return;
            };
            if st.closed {
                return;
            }
            st.pending_items = st.pending_items.saturating_sub(1);
            match res {
                Ok(true) => {
                    st.in_win = st.in_win.saturating_add(n);
                    let delta = n.to_be_bytes();
                    if this.send_frame(4, stream_id, &delta).is_err() {
                        this.close(1000, "");
                    }
                }
                _ => {
                    drop(handle);
                    st.handle.close();
                }
            }
        });
        Ok(())
    }

    fn grant_window(&mut self, stream_id: u32, delta: u32) {
        if self.closed {
            return;
        }
        if let Some(st) = self.streams.get_mut(&stream_id) {
            if !st.closed {
                st.out_win = st.out_win.saturating_add(delta);
                st.wake.notify_waiters();
            }
        }
    }

    fn on_binary_message(inner_rc: &Rc<RefCell<Self>>, b: &[u8]) -> Result<(), &'static str> {
        {
            let mut this = inner_rc.borrow_mut();
            if this.closed {
                return Ok(());
            }
            let lease_deleted = this
                .leases
                .borrow()
                .get(&this.token)
                .map(|l| l.deleted)
                .unwrap_or(false);
            if lease_deleted {
                this.close(1000, "");
                return Ok(());
            }
            if b.is_empty() || b.len() > TG_LIMITS.msg_max_bytes {
                return Err("Invalid message size");
            }
        }

        let frames = split_frames(b)?;
        for frame in frames {
            let delta = check_frame(&frame)?;
            let fsid = frame.sid;
            {
                let this = inner_rc.borrow();
                if this.closed {
                    return Ok(());
                }
                if this.mux {
                    if fsid == 0 || fsid > 0x00ff_ffff {
                        return Err("Invalid stream ID");
                    }
                } else if fsid != this.sid {
                    return Err("Mismatched stream ID");
                }
                if !this.mux && !this.single_opened && frame.kind != 1 {
                    return Err("Stream not initialized");
                }
            }

            if frame.kind == 1 {
                Self::open_stream(inner_rc, fsid)?;
                continue;
            }

            let is_active = {
                let this = inner_rc.borrow();
                this.streams.get(&fsid).map(|s| !s.closed).unwrap_or(false)
            };
            if !is_active {
                continue;
            }

            match frame.kind {
                2 => Self::write_stream(inner_rc, fsid, frame.payload)?,
                4 => inner_rc.borrow_mut().grant_window(fsid, delta),
                3 => inner_rc.borrow_mut().end_stream(fsid, false)?,
                _ => return Err("Unknown frame type"),
            }
        }
        Ok(())
    }
}

pub fn spawn_tg_session(
    ws: WebSocket,
    skey: Vec<u8>,
    sid: u32,
    token: String,
    leases: Rc<RefCell<LeaseMap>>,
) -> worker::Result<()> {
    let inner = Rc::new(RefCell::new(SessionInner {
        skey,
        sid,
        mux: sid == 0,
        ws: ws.clone(),
        closed: false,
        single_opened: false,
        streams: HashMap::new(),
        leases,
        token,
        on_close_called: false,
    }));

    let mut events = match ws.events() {
        Ok(ev) => ev,
        Err(e) => {
            inner.borrow_mut().close(1011, "events failed");
            return Err(e);
        }
    };
    if let Err(e) = ws.accept() {
        drop(events);
        inner.borrow_mut().close(1011, "accept failed");
        return Err(e);
    }

    wasm_bindgen_futures::spawn_local(async move {

        while let Some(ev) = events.next().await {
            match ev {
                Ok(WebsocketEvent::Message(msg)) => {
                    let Some(bytes) = msg.bytes() else {
                        inner.borrow_mut().close(1008, "Text frame not allowed");
                        break;
                    };
                    if SessionInner::on_binary_message(&inner, &bytes).is_err() {
                        inner.borrow_mut().close(1008, "Invalid frame");
                        break;
                    }
                }
                Ok(WebsocketEvent::Close(_)) | Err(_) => {
                    inner.borrow_mut().close(1000, "");
                    break;
                }
            }
        }
        drop(events);
        inner.borrow_mut().close(1000, "");
    });

    Ok(())
}
