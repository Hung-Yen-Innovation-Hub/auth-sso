import { createIdTokenProvider } from './idToken.js';
import { proxyToAuth } from './proxy.js';

let provider = null;
let providerKey = '';

// One provider per isolate, so the cached ID token is shared between requests.
function providerFor(env) {
  const key = `${env.ORIGIN}\n${env.EDGE_SA_KEY}`;
  if (!provider || providerKey !== key) {
    provider = createIdTokenProvider({ keyJson: env.EDGE_SA_KEY, audience: env.ORIGIN });
    providerKey = key;
  }
  return provider;
}

export default {
  fetch(request, env) {
    if (!env.ORIGIN || !env.EDGE_SA_KEY || !env.PUBLIC_HOST) {
      return new Response('Auth is not configured.', {
        status: 503,
        headers: { 'Cache-Control': 'no-store', 'Content-Type': 'text/plain; charset=utf-8' },
      });
    }
    return proxyToAuth(request, { origin: env.ORIGIN, publicHost: env.PUBLIC_HOST, provider: providerFor(env) });
  },
};
