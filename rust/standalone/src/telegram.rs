use std::collections::{HashMap, HashSet, VecDeque};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use futures_util::{SinkExt, StreamExt};
use tokio::sync::{mpsc, oneshot, Notify};
use tokio::time::timeout;
use tokio_tungstenite::tungstenite::handshake::client::generate_key;
use tokio_tungstenite::tungstenite::Message;
use url::Url;

use crate::config::{join_parts, tg_proto_prefix, BAD_HEADS, DN_MS, DN_PACK, TG_LIMITS, UP_PACK};
use crate::crypto::{ct_eq_bytes, ct_eq_str, hmac_sha256, rand_bytes, sha256_bytes, CtrStream};
use crate::parser::{b64_url_decode, b64_url_encode, norm_hex, now_ms, valid_host};

pub type LeaseMap = HashMap<String, Lease>;

#[derive(Clone, Debug)]
pub struct TgCfg {
    pub skey: String,
    pub key: Vec<u8>,
    pub seed: String,
}

#[derive(Clone, Debug)]
pub struct Lease {
    pub expires: u64,
    pub active: HashSet<u32>,
    pub used: HashSet<u32>,
    pub deleted: bool,
}

impl Lease {
    pub fn from_token(token: &str) -> Result<Self, &'static str> {
        let raw = b64_url_decode(token).map_err(|_| "Invalid token")?;
        if raw.len() < 4 {
            return Err("Short token");
        }
        let exp = u32::from_be_bytes([raw[0], raw[1], raw[2], raw[3]]) as u64;
        Ok(Self {
            expires: exp * 1000,
            active: HashSet::new(),
            used: HashSet::new(),
            deleted: false,
        })
    }
}

pub fn key_from(v: &str, keep_tag: bool) -> Result<Vec<u8>, &'static str> {
    let trimmed = v.trim().to_ascii_lowercase();
    let bytes = trimmed.as_bytes();
    let valid_32 = bytes.len() == 32 && bytes.iter().all(|b| b.is_ascii_hexdigit());
    let valid_34 = bytes.len() == 34
        && (trimmed.starts_with("dd") || trimmed.starts_with("ee") || trimmed.starts_with("ef"))
        && bytes[2..].iter().all(|b| b.is_ascii_hexdigit());

    if !valid_32 && !valid_34 {
        return Err("Invalid secret key format");
    }

    let slice = if keep_tag && valid_34 && trimmed.starts_with("dd") {
        &trimmed[..]
    } else {
        &trimmed[trimmed.len() - 32..]
    };

    hex::decode(slice).map_err(|_| "Invalid hex key")
}

pub fn derive_seed(raw_key: &str) -> Result<String, &'static str> {
    let normalized = raw_key.trim().to_ascii_lowercase();
    let master_label = join_parts(&["tg-webpr", "oxy-master-v1"]);
    let boot_label = join_parts(&["tg-webpr", "oxy-boot-v1"]);

    let master = hmac_sha256(master_label.as_bytes(), normalized.as_bytes())?;
    let seed = hmac_sha256(boot_label.as_bytes(), &master)?;
    Ok(hex::encode(seed))
}

pub fn mk_cfg(secret: Option<&str>, fallback_main_id: &str) -> Result<TgCfg, &'static str> {
    let raw = secret
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(fallback_main_id);
    let skey = norm_hex(raw);
    if skey.is_empty() {
        return Err("Missing SECRET");
    }
    let key = key_from(&skey, false)?;
    let seed = derive_seed(&skey)?;
    Ok(TgCfg { skey, key, seed })
}

pub fn mk_cap(skey: &str, host: &str) -> Result<String, &'static str> {
    let key_bytes = key_from(skey, true)?;
    let prefix = join_parts(&["tdesktop-web-pr", "oxy-bridge-v1\n"]);
    let normalized_host = valid_host(host)?;
    let msg = format!("{prefix}{normalized_host}");
    let sig = hmac_sha256(&key_bytes, msg.as_bytes())?;
    Ok(b64_url_encode(&sig))
}

pub fn gate_verbose(url: &Url, skey: &str) -> Result<String, String> {
    if url.path() != "/" {
        return Err(format!("path is '{}' (expected '/')", url.path()));
    }
    let query = url.query().ok_or_else(|| "missing query string".to_string())?;
    let cand = query
        .strip_prefix("bridge=")
        .ok_or_else(|| "query does not start with bridge=".to_string())?;
    if cand.len() != 43 {
        return Err(format!(
            "bridge token len={} (expected 43, raw query len={})",
            cand.len(),
            query.len()
        ));
    }
    if !cand
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
    {
        return Err("bridge token contains non-base64url characters".to_string());
    }
    let raw_host = url
        .host_str()
        .ok_or_else(|| "missing host in request URL".to_string())?;
    let host = valid_host(raw_host).map_err(|_| {
        format!("host '{raw_host}' rejected (must be domain without port; check reverse gateway Host header)")
    })?;
    let want = mk_cap(skey, &host).map_err(|e| format!("mk_cap failed: {e}"))?;
    if ct_eq_str(cand, &want) {
        Ok(host)
    } else {
        Err(format!(
            "bridge HMAC mismatch for host='{host}' (verify gateway Host header matches client domain and server SECRET/UUID matches link secret)"
        ))
    }
}

fn hmac_tag(seed: &str, kind: &str, body: &[u8]) -> Result<[u8; 16], &'static str> {
    let mut msg = Vec::with_capacity(kind.len() + 1 + body.len());
    msg.extend_from_slice(kind.as_bytes());
    msg.push(b'\n');
    msg.extend_from_slice(body);
    let mac = hmac_sha256(seed.as_bytes(), &msg)?;
    let mut tag = [0u8; 16];
    tag.copy_from_slice(&mac[..16]);
    Ok(tag)
}

pub fn mint_token(seed: &str, kind: &str, exp_at_ms: u64, nonce: &[u8; 12]) -> Result<String, String> {
    let mut body = [0u8; 16];
    let exp = exp_at_ms.div_ceil(1000) as u32;
    body[..4].copy_from_slice(&exp.to_be_bytes());
    body[4..16].copy_from_slice(nonce);

    let tag = hmac_tag(seed, kind, &body).map_err(str::to_string)?;
    let mut token = [0u8; 32];
    token[..16].copy_from_slice(&body);
    token[16..32].copy_from_slice(&tag);
    Ok(b64_url_encode(&token))
}

pub fn mk_seed(seed: &str) -> Result<String, String> {
    let rnd = rand_bytes(12);
    let mut nonce = [0u8; 12];
    nonce.copy_from_slice(&rnd);
    mint_token(seed, "bootstrap", now_ms() + TG_LIMITS.bootstrap_ttl_ms, &nonce)
}

pub fn mint_sess(seed: &str) -> Result<String, String> {
    let rnd = rand_bytes(12);
    let mut nonce = [0u8; 12];
    nonce.copy_from_slice(&rnd);
    mint_token(seed, "session", now_ms() + TG_LIMITS.session_ttl_ms, &nonce)
}

pub fn sig_check(v: &str, seed: &str, kind: &str) -> bool {
    if v.len() != 43
        || !v
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
    {
        return false;
    }
    let Ok(token) = b64_url_decode(v) else {
        return false;
    };
    if token.len() != 32 || b64_url_encode(&token) != v {
        return false;
    }
    let body = &token[..16];
    let sig = &token[16..];
    let exp = u32::from_be_bytes([body[0], body[1], body[2], body[3]]) as u64;
    if exp <= now_ms() / 1000 {
        return false;
    }
    let Ok(want) = hmac_tag(seed, kind, body) else {
        return false;
    };
    ct_eq_bytes(sig, &want)
}

pub fn check_seed(v: &str, seed: &str) -> bool {
    ct_eq_str(v, seed) || sig_check(v, seed, "bootstrap")
}

pub fn token_from(auth_header: Option<&str>) -> Option<String> {
    let h = auth_header?;
    let rest = h.strip_prefix("Bearer ")?;
    if rest.is_empty() || rest.bytes().any(|b| b.is_ascii_whitespace()) {
        return None;
    }
    Some(rest.to_string())
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LaneOffer {
    pub proto: String,
    pub token: String,
    pub lane_id: u32,
}

fn is_valid_lane_id_str(id: &str) -> bool {
    if id == "0" {
        return true;
    }
    let b = id.as_bytes();
    !b.is_empty()
        && b.len() <= 8
        && (b'1'..=b'9').contains(&b[0])
        && b[1..].iter().all(|c| c.is_ascii_digit())
}

pub fn parse_lane_offer_header(header_val: Option<&str>) -> Option<LaneOffer> {
    let offers: Vec<String> = header_val
        .unwrap_or("")
        .split(',')
        .map(|v| v.trim().to_string())
        .filter(|v| !v.is_empty())
        .collect();
    if offers.len() != 1 {
        return None;
    }
    let proto = offers[0].clone();
    let parts: Vec<&str> = proto.split('.').collect();
    if parts.len() != 3 {
        return None;
    }
    let (kind, token, id) = (parts[0], parts[1], parts[2]);
    if kind != tg_proto_prefix() || !is_valid_lane_id_str(id) {
        return None;
    }
    let lane_id: u32 = id.parse().ok()?;
    if lane_id > 0x00ff_ffff {
        return None;
    }
    let token_owned = token.to_string();
    Some(LaneOffer {
        proto,
        token: token_owned,
        lane_id,
    })
}

pub fn enc_frame(kind: u8, sid: u32, data: &[u8]) -> Result<Vec<u8>, &'static str> {
    if !matches!(kind, 1 | 2 | 3 | 4 | 17) || sid > 0x00ff_ffff || data.len() > TG_LIMITS.frame_max_payload {
        return Err("Invalid frame");
    }
    let mut out = Vec::with_capacity(8 + data.len());
    out.push(kind);
    out.push(((sid >> 16) & 0xff) as u8);
    out.push(((sid >> 8) & 0xff) as u8);
    out.push((sid & 0xff) as u8);
    out.extend_from_slice(&(data.len() as u32).to_be_bytes());
    out.extend_from_slice(data);
    Ok(out)
}

struct Frame<'a> {
    kind: u8,
    sid: u32,
    payload: &'a [u8],
}

fn split_frames(buf: &[u8]) -> Result<Vec<Frame<'_>>, &'static str> {
    let mut out = Vec::new();
    let mut offset = 0;
    while offset < buf.len() {
        if buf.len() - offset < 8 {
            return Err("Incomplete frame");
        }
        let kind = buf[offset];
        if !matches!(kind, 1 | 2 | 3 | 4 | 17) {
            return Err("Invalid frame type");
        }
        let sid = ((buf[offset + 1] as u32) << 16)
            | ((buf[offset + 2] as u32) << 8)
            | (buf[offset + 3] as u32);
        let n = u32::from_be_bytes([
            buf[offset + 4],
            buf[offset + 5],
            buf[offset + 6],
            buf[offset + 7],
        ]) as usize;
        if n > TG_LIMITS.frame_max_payload || buf.len() - offset < 8 + n {
            return Err("Invalid frame length");
        }
        if out.len() >= TG_LIMITS.max_split_frames {
            return Err("Too many frames");
        }
        out.push(Frame {
            kind,
            sid,
            payload: &buf[offset + 8..offset + 8 + n],
        });
        offset += 8 + n;
    }
    Ok(out)
}

fn check_frame(frame: &Frame<'_>) -> Result<u32, &'static str> {
    match frame.kind {
        1 | 3 => {
            if !frame.payload.is_empty() {
                return Err("Unexpected payload");
            }
            Ok(0)
        }
        2 => {
            if frame.payload.is_empty() {
                return Err("Empty data");
            }
            Ok(0)
        }
        4 => {
            if frame.payload.len() != 4 {
                return Err("Invalid delta");
            }
            let n = u32::from_be_bytes([
                frame.payload[0],
                frame.payload[1],
                frame.payload[2],
                frame.payload[3],
            ]);
            if n == 0 {
                return Err("Zero delta");
            }
            Ok(n)
        }
        _ => Err("Unsupported frame"),
    }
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

pub(crate) fn cipher_from_head(head: &[u8], skey: &[u8], reverse: bool) -> Result<CtrStream, &'static str> {
    if head.len() < 56 {
        return Err("Short header");
    }
    let mut mat = [0u8; 48];
    mat.copy_from_slice(&head[8..56]);
    if reverse {
        mat.reverse();
    }
    let key = if !skey.is_empty() {
        let mut material = Vec::with_capacity(32 + skey.len());
        material.extend_from_slice(&mat[..32]);
        material.extend_from_slice(skey);
        sha256_bytes(&material)
    } else {
        let mut k = [0u8; 32];
        k.copy_from_slice(&mat[..32]);
        k
    };
    CtrStream::new(&key, &mat[32..48])
}

fn parse_head(head: &[u8]) -> Result<(u8, u8, bool), &'static str> {
    if head.len() < 64 {
        return Err("Short header");
    }
    let tag = u32::from_le_bytes([head[56], head[57], head[58], head[59]]);
    let mode = match tag {
        0xefef_efef => 0xef,
        0xeeee_eeee => 0xee,
        0xdddd_dddd => 0xdd,
        _ => return Err("Invalid mode"),
    };
    let dc = i16::from_le_bytes([head[60], head[61]]);
    let abs_dc = dc.unsigned_abs();
    if abs_dc == 0 || abs_dc > 5 {
        return Err("Invalid DC");
    }
    Ok((mode, (abs_dc - 1) as u8, dc < 0))
}

fn make_head(mode: u8, target: u8, media: bool) -> [u8; 64] {
    let mut head = [0u8; 64];
    loop {
        let rnd = rand_bytes(64);
        head.copy_from_slice(&rnd);
        let first4 = [head[0], head[1], head[2], head[3]];
        let zero4 = head[4..8].iter().all(|&v| v == 0);
        if head[0] != 0xef && !BAD_HEADS.contains(&first4) && !zero4 {
            break;
        }
    }
    head[56..60].fill(mode);
    let dc_val: i16 = ((target as i16) + 1) * if media { -1 } else { 1 };
    head[60..62].copy_from_slice(&dc_val.to_le_bytes());
    head
}

fn head_wire(head: &[u8; 64]) -> Result<([u8; 64], CtrStream), &'static str> {
    let mut ctr = cipher_from_head(head, &[], false)?;
    let mut wire = *head;
    ctr.crypt_in_place(&mut wire);
    wire[..56].copy_from_slice(&head[..56]);
    Ok((wire, ctr))
}

struct PktBuffer {
    mode: u8,
    tail: Vec<u8>,
}

impl PktBuffer {
    fn new(mode: u8) -> Self {
        Self {
            mode,
            tail: Vec::new(),
        }
    }

    fn push(&mut self, incoming: &[u8]) -> Result<Vec<Vec<u8>>, &'static str> {
        if !incoming.is_empty() {
            self.tail.extend_from_slice(incoming);
        }
        let mut pkts = Vec::new();
        let mut o = 0usize;
        loop {
            let avail = self.tail.len().saturating_sub(o);
            let (h_len, p_len): (usize, usize);
            if self.mode == 0xef {
                if avail < 1 {
                    break;
                }
                let first = self.tail[o] & 0x7f;
                let words = if first == 0x7f {
                    if avail < 4 {
                        break;
                    }
                    h_len = 4;
                    (self.tail[o + 1] as usize)
                        | ((self.tail[o + 2] as usize) << 8)
                        | ((self.tail[o + 3] as usize) << 16)
                } else {
                    h_len = 1;
                    first as usize
                };
                p_len = words * 4;
            } else {
                if avail < 4 {
                    break;
                }
                let raw_len = u32::from_le_bytes([
                    self.tail[o],
                    self.tail[o + 1],
                    self.tail[o + 2],
                    self.tail[o + 3],
                ]) & 0x7fff_ffff;
                h_len = 4;
                p_len = raw_len as usize;
            }
            if p_len == 0 || p_len > TG_LIMITS.max_packet_size {
                return Err("Invalid packet length");
            }
            let total = h_len + p_len;
            if avail < total {
                break;
            }
            pkts.push(self.tail[o..o + total].to_vec());
            o += total;
        }
        if o > 0 {
            if o == self.tail.len() {
                self.tail.clear();
            } else {
                self.tail.drain(..o);
            }
        }
        if self.tail.len() > TG_LIMITS.max_packet_size + 4 {
            return Err("Packet overflow");
        }
        Ok(pkts)
    }
}

static INIT_TLS_PROVIDER: std::sync::Once = std::sync::Once::new();

fn ensure_tls_provider() {
    INIT_TLS_PROVIDER.call_once(|| {
        let _ = rustls::crypto::ring::default_provider().install_default();
    });
}

async fn connect_upstream_tg(
    target: u8,
    media: bool,
) -> Result<(mpsc::UnboundedSender<Option<Vec<u8>>>, mpsc::UnboundedReceiver<Option<Vec<u8>>>), String>
{
    ensure_tls_provider();
    let tg_domain = join_parts(&["web.tel", "egr", "am.org"]);
    let dc = target + 1;
    let hosts = [
        format!("kws{dc}{}.{tg_domain}", if media { "-1" } else { "" }),
        format!("kws{dc}{}.{tg_domain}", if media { "" } else { "-1" }),
    ];

    let mut last_err = String::from("no endpoints attempted");
    for host in hosts {
        let uri = format!("wss://{host}/apiws");
        crate::log_info!("TG", "Dialing upstream DC{dc} (media={media}): {uri}");
        let req = match hyper::Request::builder()
            .method("GET")
            .uri(&uri)
            .header("Host", &host)
            .header("Connection", "Upgrade")
            .header("Upgrade", "websocket")
            .header("Sec-WebSocket-Version", "13")
            .header("Sec-WebSocket-Key", generate_key())
            .header("Sec-WebSocket-Protocol", "binary")
            .body(())
        {
            Ok(r) => r,
            Err(e) => {
                last_err = format!("request build error for {host}: {e}");
                crate::log_warn!("TG", "{last_err}");
                continue;
            }
        };

        let (ws_stream, resp) = match timeout(
            Duration::from_millis(TG_LIMITS.upstream_timeout_ms),
            tokio_tungstenite::connect_async_with_config(req, None, true),
        )
        .await
        {
            Ok(Ok(ok)) => ok,
            Ok(Err(e)) => {
                last_err = format!("{uri} connect error: {e}");
                crate::log_warn!("TG", "{last_err}");
                continue;
            }
            Err(_) => {
                last_err = format!(
                    "{uri} timed out after {}ms",
                    TG_LIMITS.upstream_timeout_ms
                );
                crate::log_warn!("TG", "{last_err}");
                continue;
            }
        };

        crate::log_info!(
            "TG",
            "Upstream {uri} connected (HTTP {})",
            resp.status()
        );

        let (mut sink, mut stream) = ws_stream.split();
        let (up_tx, mut up_rx) = mpsc::unbounded_channel::<Option<Vec<u8>>>();
        let (dn_tx, dn_rx) = mpsc::unbounded_channel::<Option<Vec<u8>>>();

        let host_up = host.clone();
        tokio::spawn(async move {
            while let Some(item) = up_rx.recv().await {
                let Some(bytes) = item else {
                    let _ = sink.close().await;
                    break;
                };
                if let Err(e) = sink.feed(Message::Binary(bytes.into())).await {
                    crate::log_warn!("TG", "Upstream {host_up} write error: {e}");
                    break;
                }
                let mut fed = 1usize;
                let mut should_close = false;
                while fed < 32 {
                    match up_rx.try_recv() {
                        Ok(Some(more)) => {
                            if let Err(e) = sink.feed(Message::Binary(more.into())).await {
                                crate::log_warn!("TG", "Upstream {host_up} write error: {e}");
                                should_close = true;
                                break;
                            }
                            fed += 1;
                        }
                        Ok(None) => {
                            let _ = sink.flush().await;
                            let _ = sink.close().await;
                            return;
                        }
                        Err(_) => break,
                    }
                }
                if should_close {
                    break;
                }
                if let Err(e) = sink.flush().await {
                    crate::log_warn!("TG", "Upstream {host_up} flush error: {e}");
                    break;
                }
            }
        });

        let host_dn = host.clone();
        tokio::spawn(async move {
            while let Some(msg_res) = stream.next().await {
                match msg_res {
                    Ok(Message::Binary(b)) => {
                        if !b.is_empty() && dn_tx.send(Some(b.to_vec())).is_err() {
                            break;
                        }
                    }
                    Ok(Message::Close(frame)) => {
                        crate::log_info!("TG", "Upstream {host_dn} closed connection: {frame:?}");
                        break;
                    }
                    Ok(_) => {}
                    Err(e) => {
                        crate::log_warn!("TG", "Upstream {host_dn} read error: {e}");
                        break;
                    }
                }
            }
            crate::log_debug!("TG", "Upstream {host_dn} downlink loop exited");
            let _ = dn_tx.send(None);
        });

        return Ok((up_tx, dn_rx));
    }

    Err(format!("All upstream TG endpoints failed ({last_err})"))
}

pub enum WsOutMsg {
    Binary(Vec<u8>),
    Close,
}

enum StreamCmd {
    Data {
        data: Vec<u8>,
        ack: oneshot::Sender<bool>,
    },
    Close,
}

#[derive(Clone)]
struct StreamHandle {
    tx: mpsc::UnboundedSender<StreamCmd>,
}

impl StreamHandle {
    fn close(&self) {
        let _ = self.tx.send(StreamCmd::Close);
    }
}

fn spawn_encrypted_stream(
    skey: Vec<u8>,
    stream_id: u32,
    inner: Arc<Mutex<SessionInner>>,
) -> StreamHandle {
    let (tx, mut rx) = mpsc::unbounded_channel::<StreamCmd>();

    tokio::spawn(async move {
        let mut head = Vec::with_capacity(64);
        let mut pending = VecDeque::<(Vec<u8>, oneshot::Sender<bool>)>::new();

        while head.len() < 64 {
            match rx.recv().await {
                Some(StreamCmd::Data { mut data, ack }) => {
                    let take = (64 - head.len()).min(data.len());
                    head.extend_from_slice(&data[..take]);
                    if take < data.len() {
                        pending.push_back((data.split_off(take), ack));
                    } else {
                        let _ = ack.send(true);
                    }
                }
                _ => {
                    crate::log_warn!(
                        "TG",
                        "stream={stream_id} closed before 64-byte MTProto head (got {} bytes)",
                        head.len()
                    );
                    while let Some((_, ack)) = pending.pop_front() {
                        let _ = ack.send(false);
                    }
                    if let Ok(mut g) = inner.lock() {
                        let _ = g.end_stream(stream_id, true);
                    }
                    return;
                }
            }
        }

        let init_ciphers = || -> Result<(CtrStream, CtrStream, [u8; 64], CtrStream, CtrStream, u8, u8, bool), &'static str> {
            let mut in_dec = cipher_from_head(&head, &skey, false)?;
            let in_enc = cipher_from_head(&head, &skey, true)?;
            let dec_head = in_dec.crypt_vec(&head);
            let (mode, target, media) = parse_head(&dec_head)?;
            let up_head = make_head(mode, target, media);
            let (up_wire, up_enc) = head_wire(&up_head)?;
            let up_dec = cipher_from_head(&up_head, &[], true)?;
            Ok((in_dec, in_enc, up_wire, up_enc, up_dec, mode, target, media))
        };

        let (mut in_dec, mut in_enc, up_wire, mut up_enc, mut up_dec, mode, target, media) =
            match init_ciphers() {
                Ok(v) => v,
                Err(e) => {
                    crate::log_err!(
                        "TG",
                        "stream={stream_id} MTProto head decrypt/parse failed: {e} (check if client SECRET matches server SECRET/UUID)"
                    );
                    while let Some((_, ack)) = pending.pop_front() {
                        let _ = ack.send(false);
                    }
                    if let Ok(mut g) = inner.lock() {
                        let _ = g.end_stream(stream_id, true);
                    }
                    return;
                }
            };

        crate::log_info!(
            "TG",
            "stream={stream_id} head OK -> target=DC{} media={} mode=0x{:02x}",
            target + 1,
            media,
            mode
        );

        let (up_tx, mut dn_rx) = match connect_upstream_tg(target, media).await {
            Ok(v) => v,
            Err(e) => {
                crate::log_err!(
                    "TG",
                    "stream={stream_id} upstream DC{} failed: {e}",
                    target + 1
                );
                while let Some((_, ack)) = pending.pop_front() {
                    let _ = ack.send(false);
                }
                if let Ok(mut g) = inner.lock() {
                    let _ = g.end_stream(stream_id, true);
                }
                return;
            }
        };

        if up_tx.send(Some(up_wire.to_vec())).is_err() {
            crate::log_warn!("TG", "stream={stream_id} failed queuing initial head to upstream");
            while let Some((_, ack)) = pending.pop_front() {
                let _ = ack.send(false);
            }
            if let Ok(mut g) = inner.lock() {
                let _ = g.end_stream(stream_id, true);
            }
            return;
        }

        let mut pkt_buf = PktBuffer::new(mode);
        let inner_dn = inner.clone();
        let up_tx_dn = up_tx.clone();

        tokio::spawn(async move {
            let mut stash = VecDeque::<Vec<u8>>::new();
            let mut eof = false;
            let mut closed_externally = false;

            'dn_loop: loop {
                let first = if let Some(f) = stash.pop_front() {
                    f
                } else if eof {
                    break;
                } else {
                    match dn_rx.recv().await {
                        Some(Some(b)) => b,
                        _ => break,
                    }
                };

                if first.len() < DN_PACK && !eof {
                    while let Ok(item) = dn_rx.try_recv() {
                        match item {
                            Some(b) => stash.push_back(b),
                            None => {
                                eof = true;
                                break;
                            }
                        }
                    }
                    let mut queued: usize = stash.iter().map(|v| v.len()).sum();
                    if first.len() < 4096 && !eof && queued < DN_PACK - first.len() {
                        let need = DN_PACK - first.len();
                        let deadline = tokio::time::Instant::now() + Duration::from_millis(DN_MS);
                        while queued < need && !eof {
                            match tokio::time::timeout_at(deadline, dn_rx.recv()).await {
                                Ok(Some(Some(b))) => {
                                    queued += b.len();
                                    stash.push_back(b);
                                }
                                Ok(_) => {
                                    eof = true;
                                    break;
                                }
                                Err(_) => break,
                            }
                        }
                    }
                }

                let mut out = first;
                while let Some(front) = stash.front() {
                    if out.len() + front.len() > DN_PACK {
                        break;
                    }
                    if let Some(chunk) = stash.pop_front() {
                        out.extend_from_slice(&chunk);
                    }
                }

                up_dec.crypt_in_place(&mut out);
                in_enc.crypt_in_place(&mut out);

                let mut offset = 0usize;
                while offset < out.len() {
                    let wait_notify = {
                        let Ok(mut st_guard) = inner_dn.lock() else {
                            closed_externally = true;
                            break 'dn_loop;
                        };
                        if st_guard.closed {
                            closed_externally = true;
                            break 'dn_loop;
                        }
                        let Some(st) = st_guard.streams.get_mut(&stream_id) else {
                            closed_externally = true;
                            break 'dn_loop;
                        };
                        if st.closed {
                            closed_externally = true;
                            break 'dn_loop;
                        }
                        if st.out_win == 0 {
                            Some(st.wake.clone())
                        } else {
                            let n = TG_LIMITS
                                .dn_chunk_size
                                .min(out.len() - offset)
                                .min(st.out_win as usize);
                            st.out_win -= n as u32;
                            let _ = st_guard.send_frame(2, stream_id, &out[offset..offset + n]);
                            offset += n;
                            None
                        }
                    };
                    if let Some(wake) = wait_notify {
                        wake.notified().await;
                    } else if offset < out.len() {
                        tokio::task::yield_now().await;
                    }
                }
            }

            let _ = up_tx_dn.send(None);
            if !closed_externally {
                if let Ok(mut g) = inner_dn.lock() {
                    let _ = g.end_stream(stream_id, true);
                }
            }
        });

        let mut process_batch = |mut batch: Vec<u8>, acks: Vec<oneshot::Sender<bool>>| -> bool {
            in_dec.crypt_in_place(&mut batch);
            let pkts = match pkt_buf.push(&batch) {
                Ok(p) => p,
                Err(e) => {
                    crate::log_err!("TG", "stream={stream_id} packet buffer error: {e}");
                    for ack in acks {
                        let _ = ack.send(false);
                    }
                    return false;
                }
            };
            if !pkts.is_empty() {
                let total_len: usize = pkts.iter().map(|p| p.len()).sum();
                let mut combined = Vec::with_capacity(total_len);
                for pkt in pkts {
                    combined.extend_from_slice(&pkt);
                }
                up_enc.crypt_in_place(&mut combined);
                if up_tx.send(Some(combined)).is_err() {
                    for ack in acks {
                        let _ = ack.send(false);
                    }
                    return false;
                }
            }
            for ack in acks {
                let _ = ack.send(true);
            }
            true
        };

        while !pending.is_empty() {
            let Some((mut batch, first_ack)) = pending.pop_front() else {
                break;
            };
            let mut acks = vec![first_ack];
            while batch.len() < UP_PACK {
                let Some(front) = pending.front() else {
                    break;
                };
                if !front.0.is_empty() && batch.len() + front.0.len() > UP_PACK {
                    break;
                }
                if let Some((more, ack)) = pending.pop_front() {
                    if !more.is_empty() {
                        batch.extend_from_slice(&more);
                    }
                    acks.push(ack);
                }
            }
            if !process_batch(batch, acks) {
                let _ = up_tx.send(None);
                return;
            }
        }

        let mut pending_cmd: Option<StreamCmd> = None;
        loop {
            let first = match pending_cmd.take() {
                Some(c) => c,
                None => match rx.recv().await {
                    Some(c) => c,
                    None => break,
                },
            };
            let (mut batch, mut acks) = match first {
                StreamCmd::Data { data, ack } => (data, vec![ack]),
                StreamCmd::Close => break,
            };
            let mut got_close = false;
            while batch.len() < UP_PACK {
                match rx.try_recv() {
                    Ok(StreamCmd::Data { data, ack }) => {
                        if !data.is_empty() && batch.len() + data.len() > UP_PACK {
                            pending_cmd = Some(StreamCmd::Data { data, ack });
                            break;
                        }
                        if !data.is_empty() {
                            batch.extend_from_slice(&data);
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
            if got_close {
                for ack in acks {
                    let _ = ack.send(false);
                }
                break;
            }
            if !process_batch(batch, acks) {
                break;
            }
        }
        let _ = up_tx.send(None);
    });

    StreamHandle { tx }
}

struct StreamState {
    in_win: u32,
    out_win: u32,
    wake: Arc<Notify>,
    closed: bool,
    pending_items: usize,
    handle: StreamHandle,
}

struct SessionInner {
    skey: Vec<u8>,
    sid: u32,
    mux: bool,
    ws_tx: mpsc::UnboundedSender<WsOutMsg>,
    closed: bool,
    single_opened: bool,
    streams: HashMap<u32, StreamState>,
    leases: Arc<Mutex<LeaseMap>>,
    token: String,
    on_close_called: bool,
}

impl SessionInner {
    fn send_frame(&self, kind: u8, stream_id: u32, data: &[u8]) -> Result<(), String> {
        if self.closed {
            return Err("Closed".to_string());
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
        self.ws_tx
            .send(WsOutMsg::Binary(frame))
            .map_err(|_| "Send failed".to_string())
    }

    fn mark_lease_closed(&mut self) {
        if self.on_close_called {
            return;
        }
        self.on_close_called = true;
        if let Ok(mut map) = self.leases.lock() {
            if let Some(lease) = map.get_mut(&self.token) {
                lease.active.remove(&self.sid);
            }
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

    fn close(&mut self) {
        if self.closed {
            return;
        }
        self.closed = true;
        let ids: Vec<u32> = self.streams.keys().copied().collect();
        for id in ids {
            self.stop_stream(id);
        }
        self.streams.clear();
        let _ = self.ws_tx.send(WsOutMsg::Close);
        self.mark_lease_closed();
    }

    fn end_stream(&mut self, stream_id: u32, notify: bool) -> Result<(), &'static str> {
        if self.closed {
            return Ok(());
        }
        let has_active = self.streams.get(&stream_id).map(|s| !s.closed).unwrap_or(false);
        if !has_active {
            if !self.mux {
                return Err("No active stream");
            }
            return Ok(());
        }
        self.stop_stream(stream_id);
        if self.mux {
            if notify && self.send_frame(3, stream_id, &[]).is_err() {
                self.close();
            }
        } else {
            if notify {
                let _ = self.send_frame(3, stream_id, &[]);
            }
            self.close();
        }
        Ok(())
    }

    fn open_stream(inner_arc: &Arc<Mutex<Self>>, stream_id: u32) -> Result<(), &'static str> {
        let skey = {
            let mut this = inner_arc.lock().map_err(|_| "Lock")?;
            if this.closed {
                return Ok(());
            }
            if this.streams.contains_key(&stream_id) {
                return Err("Already open");
            }
            if this.streams.len() >= TG_LIMITS.max_active_lanes {
                if this.mux {
                    if this.send_frame(3, stream_id, &[]).is_err() {
                        this.close();
                    }
                    return Ok(());
                }
                return Err("Too many streams");
            }
            if !this.mux {
                this.single_opened = true;
            }
            this.skey.clone()
        };

        let handle = spawn_encrypted_stream(skey, stream_id, inner_arc.clone());
        let mut this = inner_arc.lock().map_err(|_| "Lock")?;
        if this.closed {
            handle.close();
            return Ok(());
        }
        this.streams.insert(
            stream_id,
            StreamState {
                in_win: TG_LIMITS.initial_window,
                out_win: TG_LIMITS.initial_window,
                wake: Arc::new(Notify::new()),
                closed: false,
                pending_items: 0,
                handle,
            },
        );
        Ok(())
    }

    fn write_stream(
        inner_arc: &Arc<Mutex<Self>>,
        stream_id: u32,
        data: &[u8],
    ) -> Result<(), &'static str> {
        let (handle, ack_rx) = {
            let mut this = inner_arc.lock().map_err(|_| "Lock")?;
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
            if st
                .handle
                .tx
                .send(StreamCmd::Data {
                    data: data.to_vec(),
                    ack: ack_tx,
                })
                .is_err()
            {
                st.pending_items -= 1;
                return Ok(());
            }
            (st.handle.clone(), ack_rx)
        };

        let n = data.len() as u32;
        let inner_ack = inner_arc.clone();
        tokio::spawn(async move {
            let res = ack_rx.await;
            let Ok(mut this) = inner_ack.lock() else {
                return;
            };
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
                    if this.send_frame(4, stream_id, &n.to_be_bytes()).is_err() {
                        this.close();
                    }
                }
                _ => {
                    handle.close();
                }
            }
        });
        Ok(())
    }

    fn on_binary_message(inner_arc: &Arc<Mutex<Self>>, b: &[u8]) -> Result<(), &'static str> {
        {
            let mut this = inner_arc.lock().map_err(|_| "Lock")?;
            if this.closed {
                return Ok(());
            }
            let deleted = this
                .leases
                .lock()
                .ok()
                .and_then(|m| m.get(&this.token).map(|l| l.deleted))
                .unwrap_or(false);
            if deleted {
                this.close();
                return Ok(());
            }
            if b.is_empty() || b.len() > TG_LIMITS.msg_max_bytes {
                return Err("Invalid message size");
            }
        }

        for frame in split_frames(b)? {
            let delta = check_frame(&frame)?;
            let fsid = frame.sid;
            {
                let this = inner_arc.lock().map_err(|_| "Lock")?;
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
                Self::open_stream(inner_arc, fsid)?;
                continue;
            }

            let is_active = {
                let this = inner_arc.lock().map_err(|_| "Lock")?;
                this.streams.get(&fsid).map(|s| !s.closed).unwrap_or(false)
            };
            if !is_active {
                continue;
            }

            match frame.kind {
                2 => Self::write_stream(inner_arc, fsid, frame.payload)?,
                4 => {
                    let mut this = inner_arc.lock().map_err(|_| "Lock")?;
                    if let Some(st) = this.streams.get_mut(&fsid) {
                        if !st.closed {
                            st.out_win = st.out_win.saturating_add(delta);
                            st.wake.notify_waiters();
                        }
                    }
                }
                3 => {
                    inner_arc
                        .lock()
                        .map_err(|_| "Lock")?
                        .end_stream(fsid, false)?;
                }
                _ => return Err("Unknown frame type"),
            }
        }
        Ok(())
    }
}

pub fn reserve_lease(
    cfg: &TgCfg,
    offer: &LaneOffer,
    leases: &Arc<Mutex<LeaseMap>>,
) -> Result<(), u16> {
    if !sig_check(&offer.token, &cfg.seed, "session") {
        return Err(404);
    }
    let now = now_ms();
    let mut map = leases.lock().map_err(|_| 500u16)?;
    map.retain(|_, lease| !(lease.expires <= now && lease.active.is_empty()));

    if !map.contains_key(&offer.token) {
        if map.len() >= TG_LIMITS.max_leases {
            return Err(503);
        }
        let lease = Lease::from_token(&offer.token).map_err(|_| 404u16)?;
        map.insert(offer.token.clone(), lease);
    }

    let lease = map.get_mut(&offer.token).unwrap();
    if offer.lane_id == 0 {
        if lease.deleted || lease.active.contains(&0) {
            return Err(409);
        }
        lease.active.insert(0);
    } else {
        if lease.deleted
            || lease.used.contains(&offer.lane_id)
            || lease.active.len() >= TG_LIMITS.max_active_lanes
            || lease.used.len() >= TG_LIMITS.max_used_lanes
        {
            return Err(409);
        }
        lease.used.insert(offer.lane_id);
        lease.active.insert(offer.lane_id);
    }
    Ok(())
}

pub async fn run_tg_session<S>(
    ws_stream: S,
    skey: Vec<u8>,
    sid: u32,
    token: String,
    leases: Arc<Mutex<LeaseMap>>,
) where
    S: futures_util::Stream<Item = Result<Message, tokio_tungstenite::tungstenite::Error>>
        + futures_util::Sink<Message, Error = tokio_tungstenite::tungstenite::Error>
        + Unpin
        + Send
        + 'static,
{
    let tok_prefix: String = token.chars().take(8).collect();
    crate::log_info!(
        "TG",
        "WS lane started (lane={sid}, mux={}, token={tok_prefix}...)",
        sid == 0
    );

    let (mut sink, mut stream) = ws_stream.split();
    let (ws_tx, mut ws_rx) = mpsc::unbounded_channel::<WsOutMsg>();

    let tok_send = tok_prefix.clone();
    tokio::spawn(async move {
        while let Some(msg) = ws_rx.recv().await {
            let WsOutMsg::Binary(b) = msg else {
                let _ = sink.close().await;
                break;
            };
            let mut batch_bytes = b.len();
            if let Err(e) = sink.feed(Message::Binary(b.into())).await {
                crate::log_warn!("TG", "WS lane={sid} token={tok_send}... send error: {e}");
                break;
            }
            let mut fed = 1usize;
            let mut err_break = false;
            while fed < 32 && batch_bytes < 512 * 1024 {
                match ws_rx.try_recv() {
                    Ok(WsOutMsg::Binary(more)) => {
                        batch_bytes += more.len();
                        if let Err(e) = sink.feed(Message::Binary(more.into())).await {
                            crate::log_warn!("TG", "WS lane={sid} token={tok_send}... send error: {e}");
                            err_break = true;
                            break;
                        }
                        fed += 1;
                    }
                    Ok(WsOutMsg::Close) => {
                        let _ = sink.flush().await;
                        let _ = sink.close().await;
                        return;
                    }
                    Err(_) => break,
                }
            }
            if err_break {
                break;
            }
            if let Err(e) = sink.flush().await {
                crate::log_warn!("TG", "WS lane={sid} token={tok_send}... flush error: {e}");
                break;
            }
        }
    });

    let inner = Arc::new(Mutex::new(SessionInner {
        skey,
        sid,
        mux: sid == 0,
        ws_tx,
        closed: false,
        single_opened: false,
        streams: HashMap::new(),
        leases,
        token,
        on_close_called: false,
    }));

    while let Some(msg_res) = stream.next().await {
        match msg_res {
            Ok(Message::Binary(b)) => {
                crate::log_debug!("TG", "WS lane={sid} recv binary {} bytes", b.len());
                if let Err(e) = SessionInner::on_binary_message(&inner, &b) {
                    crate::log_warn!(
                        "TG",
                        "WS lane={sid} token={tok_prefix}... frame rejected: {e}"
                    );
                    break;
                }
            }
            Ok(Message::Ping(_)) | Ok(Message::Pong(_)) => {}
            Ok(Message::Close(f)) => {
                crate::log_info!(
                    "TG",
                    "WS lane={sid} token={tok_prefix}... client closed: {f:?}"
                );
                break;
            }
            Ok(other) => {
                crate::log_warn!(
                    "TG",
                    "WS lane={sid} token={tok_prefix}... unexpected WS msg: {other:?}"
                );
                break;
            }
            Err(e) => {
                crate::log_warn!(
                    "TG",
                    "WS lane={sid} token={tok_prefix}... client read error: {e}"
                );
                break;
            }
        }
    }

    if let Ok(mut g) = inner.lock() {
        g.close();
    };
    crate::log_info!("TG", "WS lane ended (lane={sid}, token={tok_prefix}...)");
}
