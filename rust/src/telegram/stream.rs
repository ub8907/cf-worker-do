use std::future::Future;
use std::pin::Pin;
use std::rc::Rc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

use tokio::sync::{mpsc, oneshot};

use crate::config::constants::CFG;

use super::crypto::{cipher_from_head, head_wire, CtrStream};
use super::frame::PktBuffer;
use super::wire::{connect_up, make_head, parse_head, UpstreamWriter};

pub type EmitFn = Rc<dyn Fn(Vec<u8>) -> Pin<Box<dyn Future<Output = Result<(), String>>>>>;
pub type OnCloseFn = Rc<dyn Fn()>;

pub enum StreamCmd {
    Data {
        bytes: Vec<u8>,
        ack: oneshot::Sender<bool>,
    },
    Close,
}

#[derive(Clone)]
pub struct StreamHandle {
    tx: mpsc::UnboundedSender<StreamCmd>,
    closed: Arc<AtomicBool>,
}

impl StreamHandle {
    pub fn push(&self, bytes: Vec<u8>, ack: oneshot::Sender<bool>) -> bool {
        if self.closed.load(Ordering::Relaxed) {
            return false;
        }
        self.tx.send(StreamCmd::Data { bytes, ack }).is_ok()
    }

    pub fn close(&self) {
        if !self.closed.swap(true, Ordering::Relaxed) {
            let _ = self.tx.send(StreamCmd::Close);
        }
    }
}

pub fn spawn_encrypted_stream(
    skey: Vec<u8>,
    emit: EmitFn,
    on_close: OnCloseFn,
) -> StreamHandle {
    let (tx, mut rx) = mpsc::unbounded_channel::<StreamCmd>();
    let closed = Arc::new(AtomicBool::new(false));
    let closed_task = closed.clone();

    wasm_bindgen_futures::spawn_local(async move {
        let mut hdr = Vec::with_capacity(64);
        let mut c_in: Option<CtrStream> = None;
        let mut k_out: Option<CtrStream> = None;
        let mut writer: Option<UpstreamWriter> = None;
        let mut pkt: Option<PktBuffer> = None;
        let mut init = false;
        let mut pending_cmd: Option<StreamCmd> = None;

        while !closed_task.load(Ordering::Relaxed) {
            let first = match pending_cmd.take() {
                Some(c) => c,
                None => match rx.recv().await {
                    Some(c) => c,
                    None => break,
                },
            };

            let (mut batch, mut acks) = match first {
                StreamCmd::Close => break,
                StreamCmd::Data { bytes, ack } => (bytes, vec![ack]),
            };

            let mut got_close = false;
            while batch.len() < CFG.up_pack {
                match rx.try_recv() {
                    Ok(StreamCmd::Data { bytes, ack }) => {
                        if !bytes.is_empty() && batch.len() + bytes.len() > CFG.up_pack {
                            pending_cmd = Some(StreamCmd::Data { bytes, ack });
                            break;
                        }
                        if !bytes.is_empty() {
                            batch.extend_from_slice(&bytes);
                        }
                        acks.push(ack);
                    }
                    Ok(StreamCmd::Close) => {
                        got_close = true;
                        break;
                    }
                    Err(_) => break,
                }
            }

            if got_close || closed_task.load(Ordering::Relaxed) {
                break;
            }

            let ok = if !batch.is_empty() {
                process_feed(
                    &batch,
                    &skey,
                    &closed_task,
                    &mut hdr,
                    &mut c_in,
                    &mut k_out,
                    &mut writer,
                    &mut pkt,
                    &mut init,
                    &emit,
                    &on_close,
                )
                .await
            } else {
                true
            };

            for a in acks {
                let _ = a.send(ok);
            }
            if !ok {
                break;
            }
        }

        closed_task.store(true, Ordering::Relaxed);
        if let Some(w) = &writer {
            w.close();
        }
        on_close();
    });

    StreamHandle { tx, closed }
}

#[allow(clippy::too_many_arguments)]
async fn process_feed(
    incoming: &[u8],
    skey: &[u8],
    closed_task: &Arc<AtomicBool>,
    hdr: &mut Vec<u8>,
    c_in: &mut Option<CtrStream>,
    k_out: &mut Option<CtrStream>,
    writer: &mut Option<UpstreamWriter>,
    pkt: &mut Option<PktBuffer>,
    init: &mut bool,
    emit: &EmitFn,
    on_close: &OnCloseFn,
) -> bool {
    if closed_task.load(Ordering::Relaxed) {
        return false;
    }

    let mut data_slice = incoming;
    if !*init {
        let need = 64usize.saturating_sub(hdr.len());
        if data_slice.len() < need {
            hdr.extend_from_slice(data_slice);
            return true;
        }
        hdr.extend_from_slice(&data_slice[..need]);
        data_slice = &data_slice[need..];

        let Ok(mut cr) = cipher_from_head(hdr, skey, false) else {
            return false;
        };
        let plain = cr.crypt_vec(hdr);
        let Ok(info) = parse_head(&plain) else {
            return false;
        };
        let Ok(head) = make_head(info.mode, info.target, info.media) else {
            return false;
        };
        let Ok(mut c_out_ctr) = cipher_from_head(hdr, skey, true) else {
            return false;
        };
        let Ok((head_wire_bytes, k_out_ctr)) = head_wire(&head) else {
            return false;
        };
        let Ok(mut k_in_ctr) = cipher_from_head(&head, &[], true) else {
            return false;
        };

        let Ok(upstream) = connect_up(info.target, info.media).await else {
            return false;
        };
        let (up_writer, mut up_reader) = upstream.split();

        if closed_task.load(Ordering::Relaxed) {
            up_writer.close();
            return false;
        }
        if up_writer.write(&head_wire_bytes).is_err() {
            up_writer.close();
            return false;
        }

        let closed_pump = closed_task.clone();
        let writer_pump = up_writer.clone();
        let emit_pump = emit.clone();
        let close_pump = on_close.clone();

        wasm_bindgen_futures::spawn_local(async move {
            while !closed_pump.load(Ordering::Relaxed) {
                let Some(mut pack) = up_reader.read_pack().await else {
                    break;
                };
                if closed_pump.load(Ordering::Relaxed) {
                    break;
                }
                k_in_ctr.crypt_in_place(&mut pack);
                c_out_ctr.crypt_in_place(&mut pack);
                if emit_pump(pack).await.is_err() {
                    break;
                }
            }
            closed_pump.store(true, Ordering::Relaxed);
            writer_pump.close();
            close_pump();
        });

        hdr.clear();
        *c_in = Some(cr);
        *k_out = Some(k_out_ctr);
        *writer = Some(up_writer);
        *pkt = Some(PktBuffer::new(info.mode));
        *init = true;
    }

    if data_slice.is_empty() {
        return true;
    }

    let (Some(cr), Some(ko), Some(w), Some(pb)) = (
        c_in.as_mut(),
        k_out.as_mut(),
        writer.as_ref(),
        pkt.as_mut(),
    ) else {
        return false;
    };

    if w.is_closed() {
        return false;
    }

    let plain = cr.crypt_vec(data_slice);
    let Ok(pkts) = pb.push(&plain) else {
        return false;
    };

    let mut idx = 0;
    while idx < pkts.len() {
        let mut end = idx + 1;
        let mut total_len = pkts[idx].len();
        while end < pkts.len() && total_len + pkts[end].len() <= CFG.up_pack {
            total_len += pkts[end].len();
            end += 1;
        }

        let mut merged = Vec::with_capacity(total_len);
        for p in &pkts[idx..end] {
            merged.extend_from_slice(p);
        }
        ko.crypt_in_place(&mut merged);

        let mut off = 0;
        for p in &pkts[idx..end] {
            if closed_task.load(Ordering::Relaxed) || w.is_closed() {
                return false;
            }
            if w.write(&merged[off..off + p.len()]).is_err() {
                return false;
            }
            off += p.len();
        }
        idx = end;
    }

    true
}
