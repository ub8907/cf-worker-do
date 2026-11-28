use aes::Aes256;
use cipher::{KeyIvInit, StreamCipher};
use ctr::Ctr128BE;
use hmac::{Hmac, Mac};
use rand::RngCore;
use sha2::{Digest, Sha224, Sha256};
use subtle::ConstantTimeEq;

type HmacSha256 = Hmac<Sha256>;
type Aes256Ctr = Ctr128BE<Aes256>;

pub fn sha224_hex(input: &str) -> String {
    let mut hasher = Sha224::new();
    hasher.update(input.as_bytes());
    hex::encode(hasher.finalize())
}

pub fn sha256_bytes(data: &[u8]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(data);
    let out = hasher.finalize();
    let mut arr = [0u8; 32];
    arr.copy_from_slice(&out);
    arr
}

pub fn hmac_sha256(key: &[u8], data: &[u8]) -> Result<[u8; 32], &'static str> {
    let mut mac = HmacSha256::new_from_slice(key).map_err(|_| "HMAC key error")?;
    mac.update(data);
    let out = mac.finalize().into_bytes();
    let mut arr = [0u8; 32];
    arr.copy_from_slice(&out);
    Ok(arr)
}

#[inline]
pub fn ct_eq_bytes(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    a.ct_eq(b).into()
}

#[inline]
pub fn ct_eq_str(a: &str, b: &str) -> bool {
    ct_eq_bytes(a.as_bytes(), b.as_bytes())
}

pub fn rand_bytes(n: usize) -> Vec<u8> {
    let mut buf = vec![0u8; n];
    rand::rngs::OsRng.fill_bytes(&mut buf);
    buf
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
