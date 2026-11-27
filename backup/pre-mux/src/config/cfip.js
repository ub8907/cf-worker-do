// Format: domain:port#remark, ip:port#remark, [ipv6]:port#remark, domain#remark
export const DEFAULT_CFIP = [
  'mfa.gov.ua#SG',
  'saas.sin.fan#HK',
  'store.ubi.com#SG',
  'openai.com#JP',
  'cf.0sm.com#US',
  'www.shopify.com#KR',
  'cf.877774.xyz#HK',
  'cdns.doon.eu.org#JP',
  'cdn.664667.xyz#TW',
  'www.nexusmods.com#HK',
];

export function getCfipList(env) {
  const custom = env?.CFIP || env?.cfip;
  if (typeof custom === 'string' && custom.trim()) {
    return custom
      .split(/[\n,]/)
      .map((item) => item.trim())
      .filter(Boolean);
  }
  return DEFAULT_CFIP;
}
