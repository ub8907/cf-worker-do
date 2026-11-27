import { createSubscriptionResponse } from '../services/subscription.js';

export function subscriptionRoute(env, url, config) {
  return createSubscriptionResponse(env, config, url);
}
