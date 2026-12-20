import assert from 'node:assert/strict';
import { test } from 'node:test';
import { proxyToAuth } from '../proxy.js';

const ORIGIN = 'https://randomizer-prod-auth-abc-as.a.run.app';
const options = (fetchImpl, extra = {}) => ({
  origin: ORIGIN,
  publicHost: 'auth.randomizer.game',
  provider: { getToken: async () => 'google-id-token' },
  fetchImpl,
  ...extra,
});
const recorder = (response = new Response('ok')) => {
  const calls = [];
  const fetchImpl = async (url, init) => {
    calls.push({ url, init });
    return response;
  };
  return { calls, fetchImpl };
};

test('sends the Google ID token in X-Serverless-Authorization and leaves Authorization alone', async () => {
  const { calls, fetchImpl } = recorder();
  const request = new Request('https://auth.randomizer.game/oauth2/token', {
    method: 'POST',
    headers: { Authorization: 'Basic Y2xpZW50OnNlY3JldA==', 'Content-Type': 'application/x-www-form-urlencoded' },
    body: 'grant_type=authorization_code&code=abc',
  });
  await proxyToAuth(request, options(fetchImpl));
  assert.equal(calls.length, 1);
  assert.equal(calls[0].url, `${ORIGIN}/oauth2/token`);
  assert.equal(calls[0].init.method, 'POST');
  assert.equal(calls[0].init.headers.get('Authorization'), 'Basic Y2xpZW50OnNlY3JldA==');
  assert.equal(calls[0].init.headers.get('X-Serverless-Authorization'), 'Bearer google-id-token');
  assert.equal(new TextDecoder().decode(calls[0].init.body), 'grant_type=authorization_code&code=abc');
});

test('replaces a client-sent X-Serverless-Authorization with its own', async () => {
  const { calls, fetchImpl } = recorder();
  const request = new Request('https://auth.randomizer.game/login', { headers: { 'X-Serverless-Authorization': 'Bearer forged' } });
  await proxyToAuth(request, options(fetchImpl));
  assert.equal(calls[0].init.headers.get('X-Serverless-Authorization'), 'Bearer google-id-token');
});

test('sets the forwarding headers itself and drops the ones the client sent', async () => {
  const { calls, fetchImpl } = recorder();
  const request = new Request('https://auth.randomizer.game/login', {
    headers: {
      'X-Forwarded-Host': 'evil.example',
      'X-Forwarded-Proto': 'http',
      'X-Forwarded-For': '6.6.6.6',
      'X-Forwarded-Port': '80',
      Forwarded: 'host=evil.example',
      Host: 'evil.example',
      'CF-Ray': 'abc',
      'CF-Connecting-IP': '203.0.113.7',
      Cookie: 'AUTHSSO_SESSION=1',
    },
  });
  await proxyToAuth(request, options(fetchImpl));
  const sent = calls[0].init.headers;
  assert.equal(sent.get('X-Forwarded-Host'), 'auth.randomizer.game');
  assert.equal(sent.get('X-Forwarded-Proto'), 'https');
  assert.equal(sent.get('X-Forwarded-For'), '203.0.113.7');
  assert.equal(sent.get('X-Forwarded-Port'), null);
  assert.equal(sent.get('Forwarded'), null);
  assert.equal(sent.get('Host'), null);
  assert.equal(sent.get('CF-Ray'), null);
  assert.equal(sent.get('CF-Connecting-IP'), null);
  assert.equal(sent.get('Cookie'), 'AUTHSSO_SESSION=1');
});

test('does not send a spoofed client IP when Cloudflare gives none', async () => {
  const { calls, fetchImpl } = recorder();
  const request = new Request('https://auth.randomizer.game/login', { headers: { 'X-Forwarded-For': '6.6.6.6' } });
  await proxyToAuth(request, options(fetchImpl));
  assert.equal(calls[0].init.headers.get('X-Forwarded-For'), null);
});

test('passes redirects, Location and every Set-Cookie through without following them', async () => {
  const upstream = new Headers({ Location: 'https://auth.randomizer.game/login/oauth2/code/google?x=1' });
  upstream.append('Set-Cookie', 'AUTHSSO_SESSION=abc; Path=/; Secure; HttpOnly');
  upstream.append('Set-Cookie', 'other=1; Path=/');
  const { calls, fetchImpl } = recorder(new Response(null, { status: 302, headers: upstream }));
  const response = await proxyToAuth(new Request('https://auth.randomizer.game/oauth2/authorize?client_id=x'), options(fetchImpl));
  assert.equal(calls[0].init.redirect, 'manual');
  assert.equal(calls[0].url, `${ORIGIN}/oauth2/authorize?client_id=x`);
  assert.equal(response.status, 302);
  assert.equal(response.headers.get('Location'), 'https://auth.randomizer.game/login/oauth2/code/google?x=1');
  assert.deepEqual(response.headers.getSetCookie(), ['AUTHSSO_SESSION=abc; Path=/; Secure; HttpOnly', 'other=1; Path=/']);
});

test('passes the origin status through, including its own 401 and 403', async () => {
  for (const status of [401, 403, 404, 500]) {
    const { fetchImpl } = recorder(new Response('page', { status, headers: { 'Content-Type': 'text/html' } }));
    const response = await proxyToAuth(new Request('https://auth.randomizer.game/admin/users'), options(fetchImpl));
    assert.equal(response.status, status);
    assert.equal(await response.text(), 'page');
  }
});

for (const path of ['/actuator', '/actuator/health', '/actuator/health/liveness', '/dev/tester', '/dev', '/%61ctuator/health', '/Actuator/Health', '/actuator%2Fhealth', '//dev/tester', '/dev%2ftester']) {
  test(`answers 404 for ${path} without calling the origin`, async () => {
    const { calls, fetchImpl } = recorder();
    const response = await proxyToAuth(new Request(`https://auth.randomizer.game${path}`), options(fetchImpl));
    assert.equal(response.status, 404);
    assert.equal(calls.length, 0);
  });
}

test('does not block paths that only start with the same letters', async () => {
  for (const path of ['/device', '/developers', '/actuators-are-fun', '/.well-known/openid-configuration', '/oauth2/jwks']) {
    const { calls, fetchImpl } = recorder();
    const response = await proxyToAuth(new Request(`https://auth.randomizer.game${path}`), options(fetchImpl));
    assert.equal(response.status, 200, path);
    assert.equal(calls.length, 1, path);
  }
});

test('answers 400 for a path that cannot be decoded, without calling the origin', async () => {
  const { calls, fetchImpl } = recorder();
  const response = await proxyToAuth(new Request('https://auth.randomizer.game/%E0%A4%A'), options(fetchImpl));
  assert.equal(response.status, 400);
  assert.equal(calls.length, 0);
});

test('answers 502 when the token cannot be made, and never shows why', async () => {
  const { calls, fetchImpl } = recorder();
  const provider = {
    getToken: async () => {
      throw new Error('id_token_exchange_failed');
    },
  };
  const response = await proxyToAuth(new Request('https://auth.randomizer.game/login'), options(fetchImpl, { provider }));
  assert.equal(response.status, 502);
  assert.equal(await response.text(), 'Bad gateway');
  assert.equal(calls.length, 0);
});

test('answers 504 on a timeout and 502 on any other failure', async () => {
  const timeout = async () => {
    throw Object.assign(new Error('x'), { name: 'TimeoutError' });
  };
  const broken = async () => {
    throw new TypeError('network');
  };
  assert.equal((await proxyToAuth(new Request('https://auth.randomizer.game/login'), options(timeout))).status, 504);
  assert.equal((await proxyToAuth(new Request('https://auth.randomizer.game/login'), options(broken))).status, 502);
});
