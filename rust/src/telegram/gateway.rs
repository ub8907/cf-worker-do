use std::collections::HashMap;

use url::Url;

use crate::config::constants::join_parts;
use crate::core::crypto::{ct_eq_str, hmac_sha256};
use crate::core::parser::valid_host;
use crate::core::utils::b64_url_encode;

use super::crypto::key_from;
use super::token::Lease;

pub type LeaseMap = HashMap<String, Lease>;

pub fn mk_cap(skey: &str, host: &str) -> Result<String, &'static str> {
    let key_bytes = key_from(skey, true)?;
    let bridge_label = format!("bridge:{}", skey.trim().to_ascii_lowercase());
    let derived_key = hmac_sha256(&key_bytes, bridge_label.as_bytes())?;
    let prefix = join_parts(&["tdesktop-web-pr", "oxy-bridge-v1\n"]);
    let normalized_host = valid_host(host)?;
    let msg = format!("{prefix}{normalized_host}");
    let sig = hmac_sha256(&derived_key, msg.as_bytes())?;
    Ok(b64_url_encode(&sig))
}

pub fn gate(url: &Url, skey: &str) -> Option<String> {
    if url.path() != "/" {
        return None;
    }
    let query = url.query()?;
    // Original check: url.search === `?bridge=${cand}` where search length === 51 -> query length === 50
    if query.len() != 50 {
        return None;
    }
    let cand = query.strip_prefix("bridge=")?;
    if cand.len() != 43
        || !cand
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
    {
        return None;
    }
    let host = valid_host(url.host_str()?).ok()?;
    let want = mk_cap(skey, &host).ok()?;
    if ct_eq_str(cand, &want) {
        Some(host)
    } else {
        None
    }
}
