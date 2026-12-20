import { proxyToAuth } from './proxy.js';

export default {
  fetch(request, env) {
    // AUTH is the federated credential binding (wrangler.jsonc). Without it, or without the origin, the
    // Worker has no way to reach the private service.
    if (!env.ORIGIN || !env.AUTH || !env.PUBLIC_HOST) {
      return new Response('Auth is not configured.', {
        status: 503,
        headers: { 'Cache-Control': 'no-store', 'Content-Type': 'text/plain; charset=utf-8' },
      });
    }
    return proxyToAuth(request, {
      origin: env.ORIGIN,
      publicHost: env.PUBLIC_HOST,
      fetcher: (url, init) => env.AUTH.fetch(url, init),
    });
  },
};
