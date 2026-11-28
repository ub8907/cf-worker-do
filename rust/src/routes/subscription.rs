use url::Url;
use worker::{Response, Result};

use crate::config::env::{AppConfig, EnvLookup};
use crate::services::subscription::create_subscription_response;

pub fn subscription_route(
    env: &dyn EnvLookup,
    url: &Url,
    config: &AppConfig,
) -> Result<Response> {
    let custom_cfip = env.get_var("CFIP").or_else(|| env.get_var("cfip"));
    let domain = url.host_str().unwrap_or("localhost");
    create_subscription_response(custom_cfip.as_deref(), config, domain)
}
