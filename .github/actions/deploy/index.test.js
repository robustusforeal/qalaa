'use strict';

const assert = require('node:assert/strict');
const test = require('node:test');
const { inputs, panelUrl, run } = require('./index.js');

const app = '11111111-1111-4111-8111-111111111111';
const deployment = '22222222-2222-4222-8222-222222222222';
const digest = `sha256:${'a'.repeat(64)}`;
const config = { url: 'https://panel.example', token: 'qlk_test', app, digest, timeout: 10 };

test('panel origin rejects insecure remote and credential-bearing URLs', () => {
  assert.equal(panelUrl('https://panel.example/'), 'https://panel.example');
  assert.equal(panelUrl('http://localhost:3000/'), 'http://localhost:3000');
  for (const value of ['http://panel.example/', 'https://user:pass@panel.example/',
    'https://panel.example/path', 'https://panel.example/?token=secret']) {
    assert.throws(() => panelUrl(value));
  }
});

test('inputs reject malformed identifiers and bounds without showing token', () => {
  const env = { INPUT_URL: 'https://panel.example/', INPUT_TOKEN: 'qlk_test',
    INPUT_APP: app, INPUT_DIGEST: digest, INPUT_TIMEOUT: '600' };
  const output = process.stdout.write;
  process.stdout.write = () => true;
  try {
    assert.equal(inputs(env).timeout, 600);
    assert.throws(() => inputs({ ...env, INPUT_DIGEST: 'latest' }), /digest/);
    assert.throws(() => inputs({ ...env, INPUT_TIMEOUT: '0' }), /timeout/);
  } finally {
    process.stdout.write = output;
  }
});

test('deploy sends token only in header and waits until success', async () => {
  const calls = [];
  const responses = [
    { deployment: { id: deployment, replayed: false } },
    { deployment: { status: 'pending' } },
    { deployment: { status: 'succeeded' } },
  ];
  const request = async (url, options) => {
    calls.push({ url, options });
    return new Response(JSON.stringify(responses.shift()), { status: calls.length === 1 ? 202 : 200 });
  };
  let clock = 0;
  const result = await run(config, request, async ms => { clock += ms; }, () => clock);
  assert.deepEqual(result, { deployment, url: `https://panel.example/apps/${app}` });
  assert.equal(calls.length, 3);
  assert.equal(calls[0].options.method, 'POST');
  assert.deepEqual(JSON.parse(calls[0].options.body), { digest });
  assert.match(calls[0].options.headers['Idempotency-Key'], /^qalaa-/);
  assert.equal(calls[0].options.headers.Authorization, 'Bearer qlk_test');
  assert.ok(calls.every(call => !call.url.includes('qlk_')));
  assert.ok(calls.every(call => call.options.redirect === 'manual'));
});

test('failed deployment fails the job and a redirect is never followed', async () => {
  const failed = [
    { deployment: { id: deployment } },
    { deployment: { status: 'failed', error_code: 'internal' } },
  ];
  const request = async () => new Response(JSON.stringify(failed.shift()), { status: 200 });
  await assert.rejects(run(config, request), /failed; see the Qalaa panel/);
  await assert.rejects(run(config, async () => new Response(null, { status: 302 })), /HTTP 302/);
  await assert.rejects(
    run(config, async () => new Response('qlk_private-data')),
    error => error.message === 'Qalaa returned invalid JSON',
  );
});

test('a perpetually running deployment stops at the deadline', async () => {
  let clock = 0;
  let calls = 0;
  const request = async () => {
    calls++;
    return new Response(JSON.stringify(calls === 1
      ? { deployment: { id: deployment } }
      : { deployment: { status: 'running' } }));
  };
  await assert.rejects(
    run({ ...config, timeout: 3 }, request, async ms => { clock += ms; }, () => clock),
    /timed out/,
  );
  assert.equal(clock, 3000);
});

test('rides out two failed status requests in a row, not three, and never a 4xx', async () => {
  const id = '11111111-2222-3333-4444-555555555555';
  const config = { url: 'https://panel.example', token: 'qlk_x', app: id, digest: `sha256:${'a'.repeat(64)}`, timeout: 600 };
  const answer = (body, status = 200) => ({ ok: status < 300, status, json: async () => body });
  const script = (...polls) => {
    let calls = 0;
    return async (_url, options) => {
      if (options.method === 'POST') return answer({ deployment: { id } });
      const next = polls[Math.min(calls++, polls.length - 1)];
      if (next === 'down') throw new TypeError('fetch failed');
      if (typeof next === 'number') return answer({}, next);
      return answer({ deployment: { status: next } });
    };
  };
  const go = (...polls) => run(config, script(...polls), async () => {});
  await go(502, 'down', 'running', 502, 502, 'succeeded');
  await assert.rejects(go(502, 'down', 503, 'succeeded'), /HTTP 503/);
  await assert.rejects(go(401, 'succeeded'), /HTTP 401/);
});
