// Copied from randomizer-web/edge/idToken.js. Keep the two in step until a shared package exists.
// Gets a Google ID token for the service account in the key JSON. Cloud Run accepts it as a
// Bearer token when the account holds roles/run.invoker. Workers have no workload identity, so
// the account key is the only way to sign.
const TOKEN_URL = 'https://oauth2.googleapis.com/token';
const GRANT_TYPE = 'urn:ietf:params:oauth:grant-type:jwt-bearer';
const ASSERTION_LIFETIME_S = 3600;
const REFRESH_MARGIN_S = 600;
const TOKEN_TIMEOUT_MS = 10_000;
const FAILED = 'id_token_exchange_failed';

const toBase64Url = (bytes) => {
  let binary = '';
  for (const byte of bytes) binary += String.fromCharCode(byte);
  return btoa(binary).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
};
const encodeJson = (value) => toBase64Url(new TextEncoder().encode(JSON.stringify(value)));

function pemToDer(pem) {
  const base64 = pem.replace(/-----[^-]+-----/g, '').replace(/\s+/g, '');
  return Uint8Array.from(atob(base64), (character) => character.charCodeAt(0));
}

function readExpiry(jwt) {
  const payload = jwt.split('.')[1].replace(/-/g, '+').replace(/_/g, '/');
  return JSON.parse(atob(payload.padEnd(Math.ceil(payload.length / 4) * 4, '='))).exp;
}

export function createIdTokenProvider({ keyJson, audience, fetchImpl, now = Date.now }) {
  const send = fetchImpl ?? ((...args) => fetch(...args));
  let signer = null;
  let cached = null;
  let inflight = null;

  async function loadSigner() {
    const { client_email: email, private_key: pem } = JSON.parse(keyJson);
    const key = await crypto.subtle.importKey(
      'pkcs8',
      pemToDer(pem),
      { name: 'RSASSA-PKCS1-v1_5', hash: 'SHA-256' },
      false,
      ['sign'],
    );
    return { email, key };
  }

  async function exchange() {
    signer ??= await loadSigner();
    const issuedAt = Math.floor(now() / 1000);
    const claims = {
      iss: signer.email,
      sub: signer.email,
      aud: TOKEN_URL,
      target_audience: audience,
      iat: issuedAt,
      exp: issuedAt + ASSERTION_LIFETIME_S,
    };
    const unsigned = `${encodeJson({ alg: 'RS256', typ: 'JWT' })}.${encodeJson(claims)}`;
    const signature = await crypto.subtle.sign('RSASSA-PKCS1-v1_5', signer.key, new TextEncoder().encode(unsigned));
    const response = await send(TOKEN_URL, {
      method: 'POST',
      signal: AbortSignal.timeout(TOKEN_TIMEOUT_MS),
      headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
      body: new URLSearchParams({ grant_type: GRANT_TYPE, assertion: `${unsigned}.${toBase64Url(new Uint8Array(signature))}` }),
    });
    if (!response.ok) throw new Error(FAILED);
    const { id_token: token } = await response.json();
    if (typeof token !== 'string') throw new Error(FAILED);
    return { token, expiresAt: readExpiry(token) };
  }

  return {
    getToken() {
      if (cached && cached.expiresAt - now() / 1000 > REFRESH_MARGIN_S) return Promise.resolve(cached.token);
      inflight ??= exchange()
        .then((result) => {
          cached = result;
          return result.token;
        })
        .catch(() => {
          // Never pass on the original error: it can hold parts of the key or the answer.
          throw new Error(FAILED);
        })
        .finally(() => {
          inflight = null;
        });
      return inflight;
    },
    invalidate() {
      cached = null;
    },
  };
}
