use hmac::{Hmac, Mac};
use sha2::{Digest, Sha224, Sha256};
use subtle::ConstantTimeEq;

type HmacSha256 = Hmac<Sha256>;

pub fn sha224_hex(text: &str) -> String {
    let mut hasher = Sha224::new();
    hasher.update(text.as_bytes());
    hex::encode(hasher.finalize())
}

pub fn sha256_bytes(data: &[u8]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(data);
    hasher.finalize().into()
}

pub fn hmac_sha256(key: &[u8], msg: &[u8]) -> Result<[u8; 32], &'static str> {
    let mut mac = HmacSha256::new_from_slice(key).map_err(|_| "HMAC key init failed")?;
    mac.update(msg);
    Ok(mac.finalize().into_bytes().into())
}

#[inline]
pub fn ct_eq_bytes(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    bool::from(a.ct_eq(b))
}

#[inline]
pub fn ct_eq_str(a: &str, b: &str) -> bool {
    ct_eq_bytes(a.as_bytes(), b.as_bytes())
}
