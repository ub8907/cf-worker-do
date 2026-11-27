import { getCfipList } from '../config/cfip.js';
import { encodeBase64Utf8 } from '../core/utils.js';
import { generateTroLinks, generateVlsLinks } from './nodeGenerator.js';

export function buildSubscriptionLinks({ mainID, domain, disabletro, disableech, echConfig, cfipList }) {
  const echParam = disableech ? '' : `&ech=${echConfig}`;
  const vlsLinks = generateVlsLinks({ mainID, domain, echParam, cfipList });
  let allLinks = [...vlsLinks];

  if (!disabletro) {
    const troLinks = generateTroLinks({ mainID, domain, echParam, cfipList });
    allLinks = [...vlsLinks, ...troLinks];
  }

  return allLinks.join('\n');
}

export function createSubscriptionResponse(env, config, url) {
  const cfipList = getCfipList(env);
  const linksText = buildSubscriptionLinks({
    mainID: config.mainID,
    domain: url.hostname,
    disabletro: config.disabletro,
    disableech: config.disableech,
    echConfig: config.echConfig,
    cfipList,
  });

  const base64Content = encodeBase64Utf8(linksText);
  return new Response(base64Content, {
    headers: {
      'Content-Type': 'text/plain; charset=utf-8',
      'Cache-Control': 'no-store, no-cache, must-revalidate, max-age=0',
    },
  });
}
