use crate::config::constants::{tro_scheme, vls_scheme};

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CdnItem {
    pub host: String,
    pub port: u16,
    pub node_name: String,
}

pub fn parse_cdn_item(cdn_item: &str) -> CdnItem {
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
            if let Ok(p) = raw[ipv6_end + 2..].parse::<u16>() {
                if p > 0 {
                    port = p;
                }
            }
        }
    } else if let Some((h, p_str)) = raw.split_once(':') {
        host = h.to_string();
        if let Ok(p) = p_str.parse::<u16>() {
            if p > 0 {
                port = p;
            }
        }
    }

    CdnItem {
        host,
        port,
        node_name,
    }
}

pub fn generate_vls_links(
    main_id: &str,
    domain: &str,
    ech_param: &str,
    cfip_list: &[String],
) -> Vec<String> {
    let scheme = vls_scheme();
    cfip_list
        .iter()
        .map(|cdn_item| {
            let item = parse_cdn_item(cdn_item);
            let name = if item.node_name.is_empty() {
                format!("Workers-{scheme}")
            } else {
                format!("{}-{scheme}", item.node_name)
            };
            format!(
                "{scheme}://{main_id}@{}:{}?encryption=none&security=tls&sni={domain}&fp=firefox&allowInsecure=0&type=ws&host={domain}&path=%2F%3Fed%3D2560{ech_param}#{name}",
                item.host, item.port
            )
        })
        .collect()
}

pub fn generate_tro_links(
    main_id: &str,
    domain: &str,
    ech_param: &str,
    cfip_list: &[String],
) -> Vec<String> {
    let scheme = tro_scheme();
    cfip_list
        .iter()
        .map(|cdn_item| {
            let item = parse_cdn_item(cdn_item);
            let name = if item.node_name.is_empty() {
                format!("Workers-{scheme}")
            } else {
                format!("{}-{scheme}", item.node_name)
            };
            format!(
                "{scheme}://{main_id}@{}:{}?security=tls&sni={domain}&fp=firefox&allowInsecure=0&type=ws&host={domain}&path=%2F%3Fed%3D2560{ech_param}#{name}",
                item.host, item.port
            )
        })
        .collect()
}
