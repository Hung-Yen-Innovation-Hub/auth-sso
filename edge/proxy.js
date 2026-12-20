// Forwards every request to the private auth-sso Cloud Run service through a Cloudflare federated
// credential binding. The binding proves the Worker's identity to Cloud Run: it adds a Google ID
// token in X-Serverless-Authorization and drops any such header the Worker sets. Authorization is
// not touched: auth-sso reads the OAuth client secret from it at /oauth2/token (client_secret_basic),
// and Cloud Run removes X-Serverless-Authorization before the request reaches the service.
const TIMEOUT_MS = 30_000;

// Never taken from the browser. The Worker sets the forwarding headers itself, because auth-sso builds
// the issuer and redirect URLs from X-Forwarded-* (server.forward-headers-strategy: framework).
const DROPPED_REQUEST_HEADERS = new Set([
  'host',
  'connection',
  'content-length',
  'forwarded',
  'x-serverless-authorization',
]);
const isDropped = (name) => DROPPED_REQUEST_HEADERS.has(name) || name.startsWith('x-forwarded-') || name.startsWith('cf-');

// The actuator and the dev tools are not for the internet. The Worker answers without calling the origin.
const BLOCKED_PREFIXES = ['/actuator', '/dev'];

const text = (status, message) =>
  new Response(message, {
    status,
    headers: { 'Content-Type': 'text/plain; charset=utf-8', 'Cache-Control': 'no-store' },
  });

// Decode first, so /%61ctuator and /actuator%2fhealth do not get past the check.
function isBlocked(pathname) {
  let decoded;
  try {
    decoded = decodeURIComponent(pathname);
  } catch {
    return null;
  }
  const normalized = decoded.replace(/\/{2,}/g, '/').toLowerCase();
  return BLOCKED_PREFIXES.some((prefix) => normalized === prefix || normalized.startsWith(`${prefix}/`));
}

// fetcher is the binding's fetch (env.AUTH.fetch). It only reaches the one service of target_url.
export async function proxyToAuth(request, { origin, publicHost, fetcher }) {
  const incoming = new URL(request.url);

  const blocked = isBlocked(incoming.pathname);
  if (blocked === null) return text(400, 'Bad request');
  if (blocked) return text(404, 'Not found');

  const target = new URL(incoming.pathname + incoming.search, origin).toString();

  const headers = new Headers();
  for (const [name, value] of request.headers) {
    if (!isDropped(name.toLowerCase())) headers.set(name, value);
  }
  headers.set('X-Forwarded-Host', publicHost);
  headers.set('X-Forwarded-Proto', 'https');
  const clientIp = request.headers.get('CF-Connecting-IP');
  if (clientIp) headers.set('X-Forwarded-For', clientIp);

  const body = request.method === 'GET' || request.method === 'HEAD' ? undefined : await request.arrayBuffer();

  try {
    const response = await fetcher(target, {
      method: request.method,
      headers,
      body,
      // Redirects (login, consent, OAuth) go to the browser unchanged.
      redirect: 'manual',
      signal: AbortSignal.timeout(TIMEOUT_MS),
    });
    return new Response(response.body, { status: response.status, statusText: response.statusText, headers: response.headers });
  } catch (error) {
    if (error?.name === 'TimeoutError') return text(504, 'Gateway timeout');
    return text(502, 'Bad gateway');
  }
}
