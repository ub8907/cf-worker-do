use aes::Aes256;
use cipher::{KeyIvInit, StreamCipher};
use ctr::Ctr128BE;

use crate::config::constants::join_parts;
use crate::core::crypto::{hmac_sha256, sha256_bytes};
use crate::core::parser::norm_hex;

type Aes256Ctr = Ctr128BE<Aes256>;

#[derive(Clone, Debug)]
pub struct TgCfg {
    pub skey: String,
    pub key: Vec<u8>,
    pub seed: String,
}

pub struct CtrStream {
    cipher: Aes256Ctr,
}

impl CtrStream {
    pub fn new(key: &[u8], iv: &[u8]) -> Result<Self, &'static str> {
        if key.len() != 32 || iv.len() != 16 {
            return Err("Invalid AES-256-CTR key or IV length");
        }
        let cipher = Aes256Ctr::new_from_slices(key, iv)
            .map_err(|_| "Failed to initialize AES-256-CTR")?;
        Ok(Self { cipher })
    }

    #[inline]
    pub fn crypt_in_place(&mut self, buf: &mut [u8]) {
        if !buf.is_empty() {
            self.cipher.apply_keystream(buf);
        }
    }

    #[inline]
    pub fn crypt_vec(&mut self, input: &[u8]) -> Vec<u8> {
        let mut out = input.to_vec();
        self.crypt_in_place(&mut out);
        out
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

pub fn cipher_from_head(head: &[u8], skey: &[u8], reverse: bool) -> Result<CtrStream, &'static str> {
    if head.len() < 56 {
        return Err("Header too short for cipher derivation");
    }
    let mut mat = [0u8; 48];
    mat.copy_from_slice(&head[8..56]);
    if reverse {
        mat.reverse();
    }
    let key: [u8; 32] = if !skey.is_empty() {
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

pub fn head_wire(head: &[u8; 64]) -> Result<([u8; 64], CtrStream), &'static str> {
    let mut ctr = cipher_from_head(head, &[], false)?;
    let mut wire = *head;
    ctr.crypt_in_place(&mut wire);
    wire[..56].copy_from_slice(&head[..56]);
    Ok((wire, ctr))
}
