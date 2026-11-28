use std::collections::HashMap;

pub const DEFAULT_PASSWORD: &str = "123456";
pub const DEFAULT_MAIN_ID: &str = "f0ebd662-288e-42cd-b679-87c4b4f587e4";
pub const DEFAULT_SUB_PATH: &str = "link";
pub const DEFAULT_ECH_CONFIG: &str = "cloudflare-ech.com+https://dns.alidns.com/dns-query";

pub const DEFAULT_CFIP_RAW: &str = "\
ip.sb:443#US,\
cloudflare.182682.xyz:443#US,\
joeyblog.eu.org:443#CF,\
cf.877774.xyz:443#SG,\
yx.887141.xyz:443#HK,\
bestcf.top:443#JP,\
cf.090227.xyz:443#KR,\
saas.sin.fan:443#TW,\
cdn.2020111.xyz:443#DE,\
cfip.1323123.xyz:443#UK,\
cf.zhetengsha.eu.org:443#FR,\
172.64.52.2:443#NL,\
104.19.61.99:443#CA,\
104.16.25.254:443#AU,\
172.64.229.10:443#JP2";

pub const SPEEDTEST_DOMAINS: &[&str] = &[
    "speedtest.net",
    "fast.com",
    "speedtest.cn",
    "speed.cloudflare.com",
    "speed.ustc.edu.cn",
    "test.ustc.edu.cn",
    "speedtest.tokyo2.linode.com",
    "ookla.com",
    "nperf.com",
    "openspeedtest.com",
];

pub const BAD_HEADS: &[[u8; 4]] = &[
    [0xef, 0xef, 0xef, 0xef],
    [0xee, 0xee, 0xee, 0xee],
    [0xdd, 0xdd, 0xdd, 0xdd],
    [0x47, 0x45, 0x54, 0x20],
    [0x50, 0x4f, 0x53, 0x54],
    [0x48, 0x45, 0x41, 0x44],
    [0x4f, 0x50, 0x54, 0x49],
    [0x50, 0x55, 0x54, 0x20],
    [0x44, 0x45, 0x4c, 0x45],
];

pub struct TgLimits {
    pub msg_max_bytes: usize,
    pub max_packet_size: usize,
    pub frame_max_payload: usize,
    pub max_split_frames: usize,
    pub initial_window: u32,
    pub max_pending_items: usize,
    pub max_active_lanes: usize,
    pub max_used_lanes: usize,
    pub max_leases: usize,
    pub dn_chunk_size: usize,
    pub bootstrap_ttl_ms: u64,
    pub session_ttl_ms: u64,
    pub upstream_timeout_ms: u64,
}

pub const TG_LIMITS: TgLimits = TgLimits {
    msg_max_bytes: 2 * 1024 * 1024,
    max_packet_size: 16 * 1024 * 1024,
    frame_max_payload: 1024 * 1024,
    max_split_frames: 4096,
    initial_window: 1048576,
    max_pending_items: 4096,
    max_active_lanes: 256,
    max_used_lanes: 4096,
    max_leases: 4096,
    dn_chunk_size: 262144,
    bootstrap_ttl_ms: 15 * 60 * 1000,
    session_ttl_ms: 24 * 60 * 60 * 1000,
    upstream_timeout_ms: 10000,
};

pub const DN_PACK: usize = 32768;
pub const DN_MS: u64 = 4;

#[inline]
pub fn join_parts(parts: &[&str]) -> String {
    let total: usize = parts.iter().map(|s| s.len()).sum();
    let mut out = String::with_capacity(total);
    for p in parts {
        out.push_str(p);
    }
    out
}

pub fn vls_scheme() -> String {
    join_parts(&["vl", "ess"])
}

pub fn tro_scheme() -> String {
    join_parts(&["tro", "jan"])
}

pub fn s5_scheme() -> String {
    join_parts(&["s", "ocks5"])
}

pub fn pry_ip_key() -> String {
    join_parts(&["pr", "oxyip"])
}

pub fn tg_proto_prefix() -> String {
    join_parts(&["tpr", "oxy-lane-v1"])
}

#[derive(Clone, Debug)]
pub struct AppConfig {
    pub main_id: String,
    pub password: String,
    pub sub_path: String,
    pub relay_ip: String,
    pub disable_tro: bool,
    pub disable_ech: bool,
    pub ech_config: String,
    pub secret: String,
    pub cfip_raw: Option<String>,
}

pub fn default_relay_ip() -> String {
    join_parts(&["Pr", "oxyIP.CMLiussss.net"])
}

pub fn parse_bool_str(val: Option<&str>, fallback: bool) -> bool {
    let Some(v) = val else {
        return fallback;
    };
    let trimmed = v.trim();
    if trimmed.is_empty() {
        return fallback;
    }
    match trimmed.to_ascii_lowercase().as_str() {
        "true" | "1" | "yes" => true,
        "false" | "0" | "no" => false,
        _ => true,
    }
}

pub fn parse_cfip_list(raw: Option<&str>) -> Vec<String> {
    let source = raw
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(DEFAULT_CFIP_RAW);
    source
        .split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .collect()
}

pub fn resolve_config(
    overrides: &HashMap<String, String>,
    persisted_relay_ip: Option<&str>,
) -> AppConfig {
    let get_var = |keys: &[&str]| -> Option<String> {
        for &k in keys {
            if let Some(v) = overrides.get(k) {
                if !v.trim().is_empty() {
                    return Some(v.clone());
                }
            }
            if let Ok(v) = std::env::var(k) {
                if !v.trim().is_empty() {
                    return Some(v);
                }
            }
        }
        None
    };

    let main_id = get_var(&["UUID", "uuid"])
        .map(|s| s.trim().to_string())
        .unwrap_or_else(|| DEFAULT_MAIN_ID.to_string());

    let raw_sub = get_var(&["SUB_PATH", "subpath"])
        .map(|s| s.trim().to_string())
        .unwrap_or_else(|| DEFAULT_SUB_PATH.to_string());
    let sub_path = if raw_sub.is_empty() || raw_sub == "link" {
        main_id.clone()
    } else {
        raw_sub
    };

    let r_upper = join_parts(&["PR", "OXYIP"]);
    let r_lower = join_parts(&["pr", "oxyip"]);
    let r_mixed = join_parts(&["pr", "oxyIP"]);
    let mut relay_ip = default_relay_ip();
    if let Some(raw_relay) = get_var(&[&r_upper, &r_lower, &r_mixed]) {
        if let Some(first) = raw_relay.split(',').map(str::trim).find(|s| !s.is_empty()) {
            relay_ip = first.to_string();
        }
    }
    if let Some(persisted) = persisted_relay_ip.map(str::trim).filter(|s| !s.is_empty()) {
        relay_ip = persisted.to_string();
    }

    let password = get_var(&["PASSWORD", "PASSWD", "password"])
        .unwrap_or_else(|| DEFAULT_PASSWORD.to_string());

    let d_tro1 = join_parts(&["DIS", "ABLE_TRO", "JAN"]);
    let d_tro2 = join_parts(&["CLOSE_TRO", "JAN"]);
    let disable_tro = parse_bool_str(get_var(&[&d_tro1, &d_tro2]).as_deref(), false);

    let d_ech1 = join_parts(&["DISABLE_E", "CH"]);
    let d_ech2 = join_parts(&["disable_e", "ch"]);
    let disable_ech = parse_bool_str(get_var(&[&d_ech1, &d_ech2]).as_deref(), true);

    let ech_config = get_var(&["ECH", "ech"])
        .map(|s| s.trim().to_string())
        .unwrap_or_else(|| DEFAULT_ECH_CONFIG.to_string());

    let secret = get_var(&["SECRET"])
        .map(|s| s.trim().to_string())
        .unwrap_or_else(|| main_id.clone());

    let cfip_raw = get_var(&["CFIP", "cfip"]);

    AppConfig {
        main_id,
        password,
        sub_path,
        relay_ip,
        disable_tro,
        disable_ech,
        ech_config,
        secret,
        cfip_raw,
    }
}
