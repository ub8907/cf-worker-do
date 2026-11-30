use super::constants::{join_parts, DEFAULT_ECH_CONFIG};
use crate::core::parser::norm_uuid;

pub const DEFAULT_PASSWORD: &str = "123456";
pub const DEFAULT_MAIN_ID: &str = "f0ebd662-288e-42cd-b679-87c4b4f587e4";
pub const DEFAULT_SUB_PATH: &str = "link";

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

pub trait EnvLookup {
    fn get_var(&self, name: &str) -> Option<String>;
}

pub fn resolve_env(env: &dyn EnvLookup, persisted_relay_ip: Option<&str>) -> AppConfig {
    let main_id = env
        .get_var("UUID")
        .or_else(|| env.get_var("uuid"))
        .map(|s| norm_uuid(&s))
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| DEFAULT_MAIN_ID.to_string());

    let raw_sub = env
        .get_var("SUB_PATH")
        .or_else(|| env.get_var("subpath"))
        .map(|s| s.trim().to_string())
        .unwrap_or_else(|| DEFAULT_SUB_PATH.to_string());

    let sub_path = if raw_sub.is_empty() || raw_sub == "link" {
        main_id.clone()
    } else {
        raw_sub
    };

    let relay_env_key_upper = join_parts(&["PR", "OXYIP"]);
    let relay_env_key_lower = join_parts(&["pr", "oxyip"]);
    let relay_env_key_mixed = join_parts(&["pr", "oxyIP"]);

    let mut relay_ip = default_relay_ip();
    if let Some(raw_relay) = env
        .get_var(&relay_env_key_upper)
        .or_else(|| env.get_var(&relay_env_key_lower))
        .or_else(|| env.get_var(&relay_env_key_mixed))
    {
        if let Some(first) = raw_relay
            .split(',')
            .map(str::trim)
            .find(|s| !s.is_empty())
        {
            relay_ip = first.to_string();
        }
    }
    if let Some(persisted) = persisted_relay_ip.map(str::trim).filter(|s| !s.is_empty()) {
        relay_ip = persisted.to_string();
    }

    let password = env
        .get_var("PASSWORD")
        .or_else(|| env.get_var("PASSWD"))
        .or_else(|| env.get_var("password"))
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| DEFAULT_PASSWORD.to_string());

    let disable_tro_key = join_parts(&["DIS", "ABLE_TRO", "JAN"]);
    let close_tro_key = join_parts(&["CLOSE_TRO", "JAN"]);
    let disable_tro_raw = env
        .get_var(&disable_tro_key)
        .or_else(|| env.get_var(&close_tro_key));
    let disable_tro = parse_bool_str(disable_tro_raw.as_deref(), false);

    let disable_ech_upper = join_parts(&["DISABLE_E", "CH"]);
    let disable_ech_lower = join_parts(&["disable_e", "ch"]);
    let disable_ech_raw = env
        .get_var(&disable_ech_upper)
        .or_else(|| env.get_var(&disable_ech_lower));
    let disable_ech = parse_bool_str(disable_ech_raw.as_deref(), true);

    let ech_config = env
        .get_var("ECH")
        .or_else(|| env.get_var("ech"))
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| DEFAULT_ECH_CONFIG.to_string());

    let secret = env
        .get_var("SECRET")
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| main_id.clone());

    AppConfig {
        main_id,
        password,
        sub_path,
        relay_ip,
        disable_tro,
        disable_ech,
        ech_config,
        secret,
    }
}
