import assert from 'node:assert/strict';
import { test } from 'node:test';
import worker from '../worker.js';

const request = () => new Request('https://auth.randomizer.game/login');

test('answers 503 until the origin, the key and the public host are set', async () => {
  for (const env of [{}, { ORIGIN: 'https://x', PUBLIC_HOST: 'auth.randomizer.game' }, { EDGE_SA_KEY: '{}', PUBLIC_HOST: 'auth.randomizer.game' }, { ORIGIN: 'https://x', EDGE_SA_KEY: '{}' }]) {
    const response = await worker.fetch(request(), env);
    assert.equal(response.status, 503);
    assert.equal(response.headers.get('Cache-Control'), 'no-store');
  }
});

test('still hides /actuator and /dev when it is configured, without touching the network', async () => {
  const env = { ORIGIN: 'https://x', EDGE_SA_KEY: '{}', PUBLIC_HOST: 'auth.randomizer.game' };
  for (const path of ['/actuator/health', '/dev/tester']) {
    const response = await worker.fetch(new Request(`https://auth.randomizer.game${path}`), env);
    assert.equal(response.status, 404);
  }
});
