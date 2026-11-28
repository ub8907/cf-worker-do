use std::collections::HashSet;

use crate::config::constants::TG_LIMITS;
use crate::core::crypto::{ct_eq_bytes, ct_eq_str, hmac_sha256};
use crate::core::utils::{b64_url_decode, b64_url_encode, now_ms, rand_bytes};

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

pub fn hmac_tag(seed: &str, kind: &str, body: &[u8]) -> Result<[u8; 16], &'static str> {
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
    let rnd = rand_bytes(12)?;
    let mut nonce = [0u8; 12];
    nonce.copy_from_slice(&rnd);
    mint_token(seed, "bootstrap", now_ms() + TG_LIMITS.bootstrap_ttl_ms, &nonce)
}

pub fn mint_sess(seed: &str) -> Result<String, String> {
    let rnd = rand_bytes(12)?;
    let mut nonce = [0u8; 12];
    nonce.copy_from_slice(&rnd);
    mint_token(seed, "session", now_ms() + TG_LIMITS.session_ttl_ms, &nonce)
}

fn is_token_shape(v: &str) -> bool {
    v.len() == 43
        && v.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
}

pub fn sig_check(v: &str, seed: &str, kind: &str) -> bool {
    if !is_token_shape(v) {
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

pub fn offered_protos(header_val: Option<&str>) -> Vec<String> {
    header_val
        .unwrap_or("")
        .split(',')
        .map(|v| v.trim().to_string())
        .filter(|v| !v.is_empty())
        .collect()
}
