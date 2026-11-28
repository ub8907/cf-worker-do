use std::cell::RefCell;
use std::rc::Rc;

use worker::{Headers, Request, Response, Result, WebSocketPair};

use crate::config::constants::{tg_proto_prefix, TG_LIMITS};
use crate::core::utils::now_ms;

use super::crypto::TgCfg;
use super::gateway::LeaseMap;
use super::session::spawn_tg_session;
use super::token::{offered_protos, sig_check, Lease};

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
    let offers = offered_protos(header_val);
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

pub fn parse_lane_offer(req: &Request) -> Option<LaneOffer> {
    let header_val = req.headers().get("Sec-WebSocket-Protocol").ok().flatten();
    parse_lane_offer_header(header_val.as_deref())
}

pub fn handle_lane_upgrade(
    cfg: &TgCfg,
    offer: LaneOffer,
    leases: Rc<RefCell<LeaseMap>>,
) -> Result<Response> {
    if !sig_check(&offer.token, &cfg.seed, "session") {
        return Response::empty().map(|r| r.with_status(404));
    }

    let now = now_ms();
    {
        let mut map = leases.borrow_mut();
        map.retain(|_, lease| !(lease.expires <= now && lease.active.is_empty()));

        if !map.contains_key(&offer.token) {
            if map.len() >= TG_LIMITS.max_leases {
                return Response::empty().map(|r| r.with_status(503));
            }
            let Ok(lease) = Lease::from_token(&offer.token) else {
                return Response::empty().map(|r| r.with_status(404));
            };
            map.insert(offer.token.clone(), lease);
        }

        let lease = map.get_mut(&offer.token).unwrap();
        if offer.lane_id == 0 {
            if lease.deleted || lease.active.contains(&0) {
                return Response::empty().map(|r| r.with_status(409));
            }
            lease.active.insert(0);
        } else {
            if lease.deleted
                || lease.used.contains(&offer.lane_id)
                || lease.active.len() >= TG_LIMITS.max_active_lanes
                || lease.used.len() >= TG_LIMITS.max_used_lanes
            {
                return Response::empty().map(|r| r.with_status(409));
            }
            lease.used.insert(offer.lane_id);
            lease.active.insert(offer.lane_id);
        }
    }

    let pair = WebSocketPair::new()?;
    if spawn_tg_session(
        pair.server,
        cfg.key.clone(),
        offer.lane_id,
        offer.token.clone(),
        leases.clone(),
    )
    .is_err()
    {
        if let Some(lease) = leases.borrow_mut().get_mut(&offer.token) {
            lease.active.remove(&offer.lane_id);
        }
        return Response::empty().map(|r| r.with_status(409));
    }

    let headers = Headers::new();
    headers.set("Sec-WebSocket-Protocol", &offer.proto)?;
    headers.set("Sec-WebSocket-Extensions", "")?;

    Ok(Response::from_websocket(pair.client)?.with_headers(headers))
}
