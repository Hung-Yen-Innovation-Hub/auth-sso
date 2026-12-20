import assert from 'node:assert/strict';
import { test } from 'node:test';
import worker from '../worker.js';

const AUTH = { fetch: async () => new Response('ok') };
const request = () => new Request('https://auth.randomizer.game/login');

test('answers 503 until the origin, the binding and the public host are set', async () => {
  for (const env of [{}, { ORIGIN: 'https://x', PUBLIC_HOST: 'auth.randomizer.game' }, { AUTH, PUBLIC_HOST: 'auth.randomizer.game' }, { ORIGIN: 'https://x', AUTH }]) {
    const response = await worker.fetch(request(), env);
    assert.equal(response.status, 503);
    assert.equal(response.headers.get('Cache-Control'), 'no-store');
  }
});

test('still hides /actuator and /dev when it is configured, without touching the network', async () => {
  const env = { ORIGIN: 'https://x', AUTH, PUBLIC_HOST: 'auth.randomizer.game' };
  for (const path of ['/actuator/health', '/dev/tester']) {
    const response = await worker.fetch(new Request(`https://auth.randomizer.game${path}`), env);
    assert.equal(response.status, 404);
  }
});

test('sends the request through the AUTH binding to the origin', async () => {
  const calls = [];
  const env = {
    ORIGIN: 'https://x.a.run.app',
    PUBLIC_HOST: 'auth.randomizer.game',
    AUTH: { fetch: async (url, init) => (calls.push({ url, init }), new Response('page', { status: 200 })) },
  };
  const response = await worker.fetch(new Request('https://auth.randomizer.game/login?x=1', { headers: { 'X-Serverless-Authorization': 'Bearer forged' } }), env);
  assert.equal(response.status, 200);
  assert.equal(calls.length, 1);
  assert.equal(calls[0].url, 'https://x.a.run.app/login?x=1');
  assert.equal(calls[0].init.headers.get('X-Serverless-Authorization'), null);
});
