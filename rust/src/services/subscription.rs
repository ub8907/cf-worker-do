use worker::{Headers, Response, Result};

use crate::config::cfip::parse_cfip_list;
use crate::config::env::AppConfig;
use crate::core::utils::b64_std_encode;

use super::node_generator::{generate_tro_links, generate_vls_links};

pub fn build_subscription_links(
    config: &AppConfig,
    domain: &str,
    cfip_list: &[String],
) -> String {
    let ech_param = if config.disable_ech {
        String::new()
    } else {
        format!("&ech={}", config.ech_config)
    };

    let mut all_links = generate_vls_links(&config.main_id, domain, &ech_param, cfip_list);
    if !config.disable_tro {
        all_links.extend(generate_tro_links(
            &config.main_id,
            domain,
            &ech_param,
            cfip_list,
        ));
    }

    all_links.join("\n")
}

pub fn create_subscription_response(
    custom_cfip: Option<&str>,
    config: &AppConfig,
    domain: &str,
) -> Result<Response> {
    let cfip_list = parse_cfip_list(custom_cfip);
    let links_text = build_subscription_links(config, domain, &cfip_list);
    let encoded = b64_std_encode(links_text.as_bytes());

    let headers = Headers::new();
    headers.set("Content-Type", "text/plain; charset=utf-8")?;
    headers.set(
        "Cache-Control",
        "no-store, no-cache, must-revalidate, max-age=0",
    )?;

    Ok(Response::ok(encoded)?.with_headers(headers))
}
