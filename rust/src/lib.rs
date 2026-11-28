pub mod config;
pub mod core;
pub mod durable;
pub mod pages;
pub mod routes;
pub mod services;
pub mod telegram;
pub mod tunnel;

use worker::{event, Context, Env, Request, Response, Result};

pub use durable::worker_do::WorkerDO;

use durable::worker_do::{handle_app_request, RuntimeState};
use routes::health::health_route;

thread_local! {
    static FALLBACK_RUNTIME: RuntimeState = RuntimeState::new();
}

#[event(fetch)]
pub async fn main(req: Request, env: Env, _ctx: Context) -> Result<Response> {
    let url = req.url()?;
    if url.path() == "/health" {
        return health_route();
    }

    if let Ok(ns) = env.durable_object("EDGE_DO") {
        let do_name = env
            .var("DO_NAME")
            .ok()
            .map(|v| v.to_string().trim().to_string())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| "main".to_string());
        let id = ns.id_from_name(&do_name)?;
        let stub = id.get_stub()?;
        return stub.fetch_with_request(req).await;
    }

    let fallback = FALLBACK_RUNTIME.with(Clone::clone);
    handle_app_request(req, &env, None, &fallback).await
}

#[cfg(test)]
mod tests {
    use crate::config::cfip::parse_cfip_list;
    use crate::config::constants::{tg_proto_prefix, tro_scheme, vls_scheme};
    use crate::config::env::{resolve_env, EnvLookup, DEFAULT_MAIN_ID};
    use crate::core::crypto::{ct_eq_str, sha224_hex};
    use crate::core::parser::{norm_hex, parse_pry_address, valid_host, RelayType};
    use crate::core::utils::{base64_to_bytes_early_data, format_identifier, is_speedtest_site};
    use crate::services::subscription::build_subscription_links;
    use crate::telegram::crypto::{cipher_from_head, head_wire, key_from, mk_cfg, CtrStream};
    use std::collections::HashMap;

    use crate::telegram::frame::{check_frame, enc_frame, split_frames, PktBuffer};
    use crate::telegram::gateway::{gate, mk_cap};
    use crate::telegram::lane::parse_lane_offer_header;
    use crate::telegram::token::{check_seed, mint_token, sig_check};
    use crate::telegram::wire::{make_head, parse_head, validate_handshake};
    use crate::tunnel::mux::{
        encode_mux_frame, parse_mux_target, try_decode_mux_frame, MUX_NET_TCP, MUX_NET_UDP,
        MUX_OPT_DATA, MUX_STATUS_KEEP, MUX_STATUS_KEEPALIVE, MUX_STATUS_NEW,
    };
    use crate::tunnel::tro::parse_tro_header;
    use crate::tunnel::vls::parse_vls_packet_header;

    struct MapEnv(HashMap<&'static str, &'static str>);
    impl EnvLookup for MapEnv {
        fn get_var(&self, name: &str) -> Option<String> {
            self.0.get(name).map(|s| (*s).to_string())
        }
    }

    #[test]
    fn test_ctr_stream_unaligned_chunks() {
        let key = [0x42u8; 32];
        let iv = [0x13u8; 16];
        let mut oneshot = CtrStream::new(&key, &iv).unwrap();
        let mut streamed = CtrStream::new(&key, &iv).unwrap();

        let plain: Vec<u8> = (0u8..=255).cycle().take(500).collect();
        let expected = oneshot.crypt_vec(&plain);

        let mut actual = Vec::new();
        let chunk_sizes = [1usize, 3, 7, 16, 17, 33, 64, 127, 232];
        let mut pos = 0;
        for &sz in &chunk_sizes {
            let end = (pos + sz).min(plain.len());
            actual.extend_from_slice(&streamed.crypt_vec(&plain[pos..end]));
            pos = end;
        }
        assert_eq!(pos, plain.len());
        assert_eq!(actual, expected);
    }

    #[test]
    fn test_head_wire_and_cipher_roundtrip() {
        let head = make_head(0xef, 2, true).unwrap();
        let parsed = parse_head(&head).unwrap();
        assert_eq!(parsed.mode, 0xef);
        assert_eq!(parsed.target, 2);
        assert!(parsed.media);

        let (wire, mut tx) = head_wire(&head).unwrap();
        assert_eq!(&wire[..56], &head[..56]);
        let mut server_rx = cipher_from_head(&wire, &[], false).unwrap();
        let recovered = server_rx.crypt_vec(&wire);
        assert_eq!(&recovered[56..64], &head[56..64]);

        let msg = b"hello mtproto wire";
        let enc = tx.crypt_vec(msg);
        let dec = server_rx.crypt_vec(&enc);
        assert_eq!(dec, msg);
    }

    #[test]
    fn test_pkt_buffer_0xef_and_0xee() {
        // 0xef short (1 word = 4 bytes) + long (150 words = 600 bytes)
        let short_pkt = b"abc1";
        let mut s_short = vec![1u8];
        s_short.extend_from_slice(short_pkt);

        let long_pkt = vec![0x7au8; 600];
        let words: u32 = 150;
        let mut s_long = vec![
            0x7f,
            (words & 0xff) as u8,
            ((words >> 8) & 0xff) as u8,
            ((words >> 16) & 0xff) as u8,
        ];
        s_long.extend_from_slice(&long_pkt);

        let mut stream = Vec::new();
        stream.extend_from_slice(&s_short);
        stream.extend_from_slice(&s_long);

        let mut pb = PktBuffer::new(0xef);
        assert!(pb.push(&stream[..3]).unwrap().is_empty());
        let pkts = pb.push(&stream[3..]).unwrap();
        assert_eq!(pkts.len(), 2);
        assert_eq!(pkts[0], s_short);
        assert_eq!(pkts[1], s_long);

        // 0xee quick + normal padded packet (4-byte LE length prefix)
        let normal = b"0xee_payload";
        let mut ee1 = Vec::new();
        ee1.extend_from_slice(&(normal.len() as u32 | 0x8000_0000).to_le_bytes());
        ee1.extend_from_slice(normal);

        let mut ee2 = Vec::new();
        ee2.extend_from_slice(&(normal.len() as u32).to_le_bytes());
        ee2.extend_from_slice(normal);

        let mut s_ee = Vec::new();
        s_ee.extend_from_slice(&ee1);
        s_ee.extend_from_slice(&ee2);

        let mut pb_ee = PktBuffer::new(0xee);
        let pkts_ee = pb_ee.push(&s_ee).unwrap();
        assert_eq!(pkts_ee.len(), 2);
        assert_eq!(pkts_ee[0], ee1);
        assert_eq!(pkts_ee[1], ee2);
    }

    #[test]
    fn test_frame_codec_and_split() {
        let f1 = enc_frame(1, 7, &[]).unwrap();
        let f2 = enc_frame(2, 7, b"ping").unwrap();
        let f3 = enc_frame(4, 7, &1024u32.to_be_bytes()).unwrap();
        let mut combined = Vec::new();
        combined.extend_from_slice(&f1);
        combined.extend_from_slice(&f2);
        combined.extend_from_slice(&f3);

        let frames = split_frames(&combined).unwrap();
        assert_eq!(frames.len(), 3);
        assert_eq!(check_frame(&frames[0]).unwrap(), 0);
        assert_eq!(frames[1].payload, b"ping");
        assert_eq!(check_frame(&frames[2]).unwrap(), 1024);
    }

    #[test]
    fn test_token_and_gateway_cap() {
        let cfg = mk_cfg(None, DEFAULT_MAIN_ID).unwrap();
        assert_eq!(cfg.skey, norm_hex(DEFAULT_MAIN_ID));

        let host = "edge.example.com";
        let cap = mk_cap(&cfg.skey, host).unwrap();
        let u = url::Url::parse(&format!("https://{host}/?bridge={cap}")).unwrap();
        assert_eq!(gate(&u, &cfg.skey).as_deref(), Some(host));

        let bad_u = url::Url::parse(&format!("https://other.example.com/?bridge={cap}")).unwrap();
        assert_eq!(gate(&bad_u, &cfg.skey), None);

        let nonce = [7u8; 12];
        let future_ms = crate::core::utils::now_ms() + 120_000;
        let sess_tok = mint_token(&cfg.seed, "session", future_ms, &nonce).unwrap();
        assert!(sig_check(&sess_tok, &cfg.seed, "session"));
        assert!(!sig_check(&sess_tok, &cfg.seed, "bootstrap"));

        let boot_tok = mint_token(&cfg.seed, "bootstrap", future_ms, &nonce).unwrap();
        assert!(check_seed(&boot_tok, &cfg.seed));
        assert!(check_seed(&cfg.seed, &cfg.seed));
        assert!(key_from(&cfg.skey, false).is_ok());

        let mut hs = [0u8; 9];
        hs[0] = 0x10;
        hs[7] = 1;
        hs[8] = 1;
        assert!(validate_handshake(&hs).is_ok());
    }

    #[test]
    fn test_lane_offer_parsing() {
        let p = tg_proto_prefix();
        let ok = parse_lane_offer_header(Some(&format!("{p}.abc_DEF-123.0"))).unwrap();
        assert_eq!(ok.token, "abc_DEF-123");
        assert_eq!(ok.lane_id, 0);

        let ok2 = parse_lane_offer_header(Some(&format!("{p}.tok.42"))).unwrap();
        assert_eq!(ok2.lane_id, 42);

        assert!(parse_lane_offer_header(Some(&format!("{p}.tok.01"))).is_none());
        assert!(parse_lane_offer_header(Some("a, b")).is_none());
    }

    #[test]
    fn test_vls_and_tro_header_parsing() {
        let uuid = "f0ebd662-288e-42cd-b679-87c4b4f587e4";
        let uuid_bytes = hex::decode("f0ebd662288e42cdb67987c4b4f587e4").unwrap();
        assert_eq!(format_identifier(&uuid_bytes).as_deref(), Some(uuid));

        // cmd = 1 TCP domain
        let mut pkt = vec![0u8];
        pkt.extend_from_slice(&uuid_bytes);
        pkt.push(0); // optLen
        pkt.push(1); // cmd = TCP
        pkt.extend_from_slice(&443u16.to_be_bytes());
        pkt.push(2); // domain
        let domain = b"example.com";
        pkt.push(domain.len() as u8);
        pkt.extend_from_slice(domain);
        pkt.extend_from_slice(b"GET /");

        let parsed = parse_vls_packet_header(&pkt, uuid).unwrap();
        assert!(!parsed.is_mux);
        assert!(!parsed.is_udp);
        assert_eq!(parsed.port, 443);
        assert_eq!(parsed.hostname, "example.com");
        assert_eq!(&pkt[parsed.raw_index..], b"GET /");

        // cmd = 3 Mux (19-byte header)
        let mut mux_pkt = vec![0u8];
        mux_pkt.extend_from_slice(&uuid_bytes);
        mux_pkt.push(0);
        mux_pkt.push(3);
        mux_pkt.extend_from_slice(b"muxdata");
        let parsed_mux = parse_vls_packet_header(&mux_pkt, uuid).unwrap();
        assert!(parsed_mux.is_mux);
        assert_eq!(parsed_mux.raw_index, 19);

        // TRO header
        let pass_hash = sha224_hex("123456");
        let mut tro_pkt = Vec::new();
        tro_pkt.extend_from_slice(pass_hash.as_bytes());
        tro_pkt.extend_from_slice(&[0x0d, 0x0a, 1, 3, 9]);
        tro_pkt.extend_from_slice(b"apple.com");
        tro_pkt.extend_from_slice(&443u16.to_be_bytes());
        tro_pkt.extend_from_slice(&[0x0d, 0x0a]);
        tro_pkt.extend_from_slice(b"hello");
        let parsed_tro = parse_tro_header(&tro_pkt, "123456").unwrap();
        assert_eq!(parsed_tro.hostname, "apple.com");
        assert_eq!(parsed_tro.port, 443);
        assert_eq!(&tro_pkt[parsed_tro.raw_index..], b"hello");
    }

    #[test]
    fn test_mux_codec_and_target_with_xudp_global_id() {
        // Encode frame with VLS 2-byte prefix + Keep payload
        let encoded = encode_mux_frame(7, MUX_STATUS_KEEP, MUX_OPT_DATA, Some(b"hello"), Some(&[0, 0]));
        assert_eq!(&encoded[..2], &[0, 0]);
        let (frame, consumed) = try_decode_mux_frame(&encoded[2..]).unwrap().unwrap();
        assert_eq!(consumed, encoded.len() - 2);
        assert_eq!(frame.session_id, 7);
        assert_eq!(frame.status, MUX_STATUS_KEEP);
        assert_eq!(frame.payload, Some(b"hello".as_slice()));

        // Partial buffer returns None cleanly
        assert!(try_decode_mux_frame(&encoded[2..encoded.len() - 1])
            .unwrap()
            .is_none());

        // New metadata with domain + trailing 8-byte GlobalID
        let mut meta = vec![0x00, 0x09, MUX_STATUS_NEW, 0x00, MUX_NET_TCP];
        meta.extend_from_slice(&443u16.to_be_bytes());
        meta.push(2);
        let d = b"test.org";
        meta.push(d.len() as u8);
        meta.extend_from_slice(d);
        meta.extend_from_slice(&[0xaa; 8]); // trailing GlobalID

        let target = parse_mux_target(&meta).unwrap();
        assert_eq!(target.network, MUX_NET_TCP);
        assert_eq!(target.port, 443);
        assert_eq!(target.hostname, "test.org");

        // UDP target on port 53
        let udp_meta = [0x00, 0x01, MUX_STATUS_NEW, MUX_OPT_DATA, MUX_NET_UDP, 0x00, 0x35, 1, 8, 8, 4, 4];
        let udp_target = parse_mux_target(&udp_meta).unwrap();
        assert_eq!(udp_target.network, MUX_NET_UDP);
        assert_eq!(udp_target.port, 53);
        assert_eq!(udp_target.hostname, "8.8.4.4");

        // KeepAlive frame with padding
        let ka = encode_mux_frame(0, MUX_STATUS_KEEPALIVE, MUX_OPT_DATA, Some(&[1, 2, 3, 4]), None);
        let (ka_frame, _) = try_decode_mux_frame(&ka).unwrap().unwrap();
        assert_eq!(ka_frame.status, MUX_STATUS_KEEPALIVE);
    }

    #[test]
    fn test_env_parser_and_subscriptions() {
        let mut vars = HashMap::new();
        vars.insert("UUID", DEFAULT_MAIN_ID);
        vars.insert("PASSWORD", "secret123");
        let env = MapEnv(vars);
        let cfg = resolve_env(&env, None);
        assert_eq!(cfg.main_id, DEFAULT_MAIN_ID);
        assert_eq!(cfg.sub_path, DEFAULT_MAIN_ID);
        assert!(!cfg.disable_tro);
        assert!(cfg.disable_ech);

        let cfips = parse_cfip_list(Some("1.1.1.1:443#US"));
        let links = build_subscription_links(&cfg, "example.workers.dev", &cfips);
        assert!(links.contains(&format!("{}://", vls_scheme())));
        assert!(links.contains(&format!("{}://", tro_scheme())));

        let s5_addr = ["s", "ocks5://user:p%40ss@1.2.3.4:1080"].concat();
        let parsed = parse_pry_address(&s5_addr).unwrap();
        assert_eq!(parsed.kind, RelayType::S5);
        assert_eq!(parsed.username, "user");
        assert_eq!(parsed.password, "p@ss");
        assert_eq!(parsed.port, 1080);

        assert!(valid_host("Edge.Example.COM.").is_ok());
        assert!(valid_host("bad..host").is_err());
        assert!(is_speedtest_site("www.speedtest.net"));
        assert!(!is_speedtest_site("example.com"));
        assert!(ct_eq_str("abc", "abc"));
        assert!(!ct_eq_str("abc", "abd"));
        assert!(base64_to_bytes_early_data("AQID").unwrap().unwrap() == [1, 2, 3]);
    }
}
