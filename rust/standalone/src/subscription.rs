use crate::config::{parse_cfip_list, tro_scheme, vls_scheme, AppConfig};
use crate::parser::b64_std_encode;

fn parse_cdn_item(cdn_item: &str) -> (String, u16, String) {
    let mut raw = cdn_item;
    let mut node_name = String::new();
    if let Some((left, right)) = cdn_item.split_once('#') {
        raw = left;
        node_name = right.to_string();
    }
    let mut host = raw.to_string();
    let mut port = 443u16;
    if raw.starts_with('[') {
        if let Some(ipv6_end) = raw.find("]:") {
            host = raw[..=ipv6_end].to_string();
            if let Ok(p) = raw[ipv6_end + 2..].trim().parse::<u16>() {
                if p > 0 {
                    port = p;
                }
            }
        }
    } else if let Some((h, p_str)) = raw.split_once(':') {
        host = h.to_string();
        if let Ok(p) = p_str.trim().parse::<u16>() {
            if p > 0 {
                port = p;
            }
        }
    }
    (host, port, node_name)
}

pub fn build_subscription_b64(config: &AppConfig, domain: &str) -> String {
    let cfip_list = parse_cfip_list(config.cfip_raw.as_deref());
    let ech_param = if config.disable_ech {
        String::new()
    } else {
        format!("&ech={}", config.ech_config)
    };
    let vls = vls_scheme();
    let tro = tro_scheme();
    let mut links = Vec::with_capacity(cfip_list.len() * 2);

    for item in &cfip_list {
        let (host, port, node_name) = parse_cdn_item(item);
        if host.is_empty() {
            continue;
        }
        let name = if node_name.is_empty() {
            format!("Workers-{vls}")
        } else {
            format!("{node_name}-{vls}")
        };
        links.push(format!(
            "{vls}://{}@{host}:{port}?encryption=none&security=tls&sni={domain}&fp=firefox&allowInsecure=0&type=ws&host={domain}&path=%2F%3Fed%3D2560{ech_param}#{name}",
            config.main_id
        ));
    }

    if !config.disable_tro {
        for item in &cfip_list {
            let (host, port, node_name) = parse_cdn_item(item);
            if host.is_empty() {
                continue;
            }
            let name = if node_name.is_empty() {
                format!("Workers-{tro}")
            } else {
                format!("{node_name}-{tro}")
            };
            links.push(format!(
                "{tro}://{}@{host}:{port}?security=tls&sni={domain}&fp=firefox&allowInsecure=0&type=ws&host={domain}&path=%2F%3Fed%3D2560{ech_param}#{name}",
                config.main_id
            ));
        }
    }

    b64_std_encode(links.join("\n").as_bytes())
}
