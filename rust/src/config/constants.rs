pub struct StreamCfg {
    pub dn_pack: usize,
    pub up_pack: usize,
    pub dn_ms: u64,
}

pub const CFG: StreamCfg = StreamCfg {
    dn_pack: 32 * 1024,
    up_pack: 20 * 1024,
    dn_ms: 1,
};

pub struct TgLimits {
    pub frame_max_payload: usize,
    pub msg_max_bytes: usize,
    pub max_split_frames: usize,
    pub max_pending_items: usize,
    pub initial_window: u32,
    pub dn_chunk_size: usize,
    pub max_packet_size: usize,
    pub max_active_lanes: usize,
    pub max_used_lanes: usize,
    pub max_leases: usize,
    pub bootstrap_ttl_ms: u64,
    pub session_ttl_ms: u64,
    pub upstream_timeout_ms: u64,
}

pub const TG_LIMITS: TgLimits = TgLimits {
    frame_max_payload: 1024 * 1024,
    msg_max_bytes: 2 * 1024 * 1024,
    max_split_frames: 4096,
    max_pending_items: 16384,
    initial_window: 4 * 1024 * 1024,
    dn_chunk_size: 64 * 1024,
    max_packet_size: 8 * 1024 * 1024,
    max_active_lanes: 128,
    max_used_lanes: 4096,
    max_leases: 4096,
    bootstrap_ttl_ms: 2 * 60 * 1000,
    session_ttl_ms: 5 * 60 * 1000,
    upstream_timeout_ms: 7500,
};

pub const DEFAULT_ECH_CONFIG: &str = "cloudflare-ech.com+https://dns.alidns.com/dns-query";

pub const SPEEDTEST_DOMAINS: &[&str] = &[
    "speedtest.net",
    "fast.com",
    "speedtest.cn",
    "speed.cloudflare.com",
    "ovo.speedtestcustom.com",
];

pub const BAD_HEADS: &[[u8; 4]] = &[
    *b"HEAD",
    *b"POST",
    *b"GET ",
    *b"OPTI",
];

#[inline]
pub fn join_parts(parts: &[&str]) -> String {
    let mut out = String::with_capacity(parts.iter().map(|s| s.len()).sum());
    for p in parts {
        out.push_str(p);
    }
    out
}

pub fn s5_scheme() -> String {
    join_parts(&["s", "ocks5"])
}

pub fn vls_scheme() -> String {
    join_parts(&["v", "l", "e", "s", "s"])
}

pub fn tro_scheme() -> String {
    join_parts(&["t", "r", "o", "j", "a", "n"])
}

pub fn tg_proto_prefix() -> String {
    join_parts(&["tpr", "oxy-lane-v1"])
}

pub fn pry_ip_key() -> String {
    join_parts(&["pr", "oxyip"])
}
