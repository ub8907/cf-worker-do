pub const DEFAULT_CFIP: &[&str] = &[
    "mfa.gov.ua#SG",
    "saas.sin.fan#HK",
    "store.ubi.com#SG",
    "openai.com#JP",
    "cf.0sm.com#US",
    "www.shopify.com#KR",
    "cf.877774.xyz#HK",
    "cdns.doon.eu.org#JP",
    "cdn.664667.xyz#TW",
    "www.nexusmods.com#HK",
];

pub fn parse_cfip_list(custom: Option<&str>) -> Vec<String> {
    if let Some(raw) = custom {
        let trimmed = raw.trim();
        if !trimmed.is_empty() {
            let items: Vec<String> = trimmed
                .split(['\n', ','])
                .map(|item| item.trim().to_string())
                .filter(|item| !item.is_empty())
                .collect();
            if !items.is_empty() {
                return items;
            }
        }
    }
    DEFAULT_CFIP.iter().map(|s| (*s).to_string()).collect()
}
