use std::net::Ipv6Addr;

use crate::core::crypto::{ct_eq_str, sha224_hex};

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TroHeader {
    pub address_type: u8,
    pub port: u16,
    pub hostname: String,
    pub raw_index: usize,
}

pub fn parse_tro_header(buf: &[u8], password_plain: &str) -> Result<TroHeader, &'static str> {
    if buf.len() < 58 {
        return Err("invalid data");
    }
    if buf[56] != 0x0d || buf[57] != 0x0a {
        return Err("invalid header format");
    }
    let expected = sha224_hex(password_plain);
    let Ok(provided) = std::str::from_utf8(&buf[..56]) else {
        return Err("invalid password");
    };
    if !ct_eq_str(provided, &expected) {
        return Err("invalid password");
    }

    let s5 = &buf[58..];
    if s5.len() < 6 {
        return Err("invalid S5 request data");
    }
    let cmd = s5[0];
    if cmd != 1 {
        return Err("unsupported command, only TCP is allowed");
    }

    let atype = s5[1];
    let mut addr_idx = 2usize;
    let address: String;

    match atype {
        1 => {
            if s5.len() < addr_idx + 4 {
                return Err("invalid S5 IPv4");
            }
            address = format!(
                "{}.{}.{}.{}",
                s5[addr_idx],
                s5[addr_idx + 1],
                s5[addr_idx + 2],
                s5[addr_idx + 3]
            );
            addr_idx += 4;
        }
        3 => {
            if s5.len() < addr_idx + 1 {
                return Err("invalid S5 domain");
            }
            let len = s5[addr_idx] as usize;
            addr_idx += 1;
            if s5.len() < addr_idx + len {
                return Err("invalid S5 domain length");
            }
            address = String::from_utf8_lossy(&s5[addr_idx..addr_idx + len]).into_owned();
            addr_idx += len;
        }
        4 => {
            if s5.len() < addr_idx + 16 {
                return Err("invalid S5 IPv6");
            }
            let mut octets = [0u8; 16];
            octets.copy_from_slice(&s5[addr_idx..addr_idx + 16]);
            address = Ipv6Addr::from(octets).to_string();
            addr_idx += 16;
        }
        _ => return Err("invalid addressType"),
    }

    if address.is_empty() || s5.len() < addr_idx + 4 {
        return Err("invalid S5 port/tail");
    }
    let port = u16::from_be_bytes([s5[addr_idx], s5[addr_idx + 1]]);
    let raw_index = 58 + addr_idx + 4;

    Ok(TroHeader {
        address_type: atype,
        port,
        hostname: address,
        raw_index,
    })
}
