'use strict';

const { setTimeout: delay } = require('node:timers/promises');
const fs = require('node:fs');

const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const DIGEST = /^sha256:[0-9a-f]{64}$/i;

function panelUrl(raw) {
  const url = new URL(raw);
  const local = ['localhost', '127.0.0.1', '[::1]'].includes(url.hostname);
  if ((url.protocol !== 'https:' && !(local && url.protocol === 'http:')) ||
      url.username || url.password || url.search || url.hash || url.pathname !== '/') {
    throw new Error('url must be an HTTPS panel origin (HTTP only for localhost)');
  }
  return url.origin;
}

function inputs(env) {
  const token = env.INPUT_TOKEN || '';
  // Mask before any validation or request can report an error.
  if (token) process.stdout.write(`::add-mask::${token.replace(/[\r\n]/g, '')}\n`);
  const url = panelUrl(env.INPUT_URL || '');
  const app = env.INPUT_APP || '';
  const digest = env.INPUT_DIGEST || '';
  const timeout = Number(env.INPUT_TIMEOUT || '600');
  if (!token.startsWith('qlk_') || /[\r\n]/.test(token)) throw new Error('token is missing or invalid');
  if (!UUID.test(app)) throw new Error('app must be a UUID');
  if (!DIGEST.test(digest)) throw new Error('digest must be sha256:<64 hex characters>');
  if (!Number.isInteger(timeout) || timeout < 1 || timeout > 3600) {
    throw new Error('timeout must be 1 to 3600 seconds');
  }
  return { url, token, app, digest, timeout };
}

async function run(config, request = fetch, sleep = delay, now = Date.now) {
  const { url, token, app, digest, timeout } = config;
  const path = `${url}/api/v1/apps/${app}`;
  const deadline = now() + timeout * 1000;
  const headers = { Authorization: `Bearer ${token}`, 'Content-Type': 'application/json' };
  const key = `qalaa-${process.env.GITHUB_RUN_ID || 'manual'}-${process.env.GITHUB_RUN_ATTEMPT || '1'}`;
  const call = async (endpoint, options = {}) => {
    const remaining = deadline - now();
    if (remaining <= 0) throw new Error('deployment timed out');
    const response = await request(endpoint, {
      ...options, headers: { ...headers, ...options.headers }, redirect: 'manual',
      signal: AbortSignal.timeout(Math.min(15000, remaining)),
    });
    // No response body or URL in errors: the server could echo secrets.
    if (!response.ok) {
      throw Object.assign(new Error(`Qalaa API returned HTTP ${response.status}`), { status: response.status });
    }
    try {
      return await response.json();
    } catch {
      // A malformed API response must not be included in the workflow log.
      throw new Error('Qalaa returned invalid JSON');
    }
  };
  const created = await call(`${path}/deploy`, {
    method: 'POST', headers: { 'Idempotency-Key': key },
    body: JSON.stringify({ digest }),
  });
  const id = created?.deployment?.id;
  if (typeof id !== 'string' || !UUID.test(id)) throw new Error('Qalaa returned an invalid deployment ID');
  // The deployment goes on whatever one status request does: a dropped connection or a 5xx is
  // retried, the third in a row fails the step (as the CLI does).
  let failures = 0;
  while (true) {
    let result;
    try {
      result = await call(`${path}/deployments/${id}`);
      failures = 0;
    } catch (error) {
      const transient = error.status >= 500 || error.name === 'TimeoutError' || error.name === 'TypeError';
      if (!transient || ++failures > 2 || deadline <= now()) throw error;
      await sleep(Math.min(2000, deadline - now()));
      continue;
    }
    const status = result?.deployment?.status;
    if (status === 'succeeded') return { deployment: id, url: `${url}/apps/${app}` };
    if (status === 'failed') throw new Error(`deployment ${id} failed; see the Qalaa panel`);
    if (status !== 'pending' && status !== 'running') throw new Error('Qalaa returned an unknown deployment status');
    const remaining = deadline - now();
    if (remaining <= 0) throw new Error('deployment timed out');
    await sleep(Math.min(2000, remaining));
  }
}

function command(name, value) {
  process.stdout.write(`::${name}::${String(value).replace(/%/g, '%25').replace(/\r/g, '%0D').replace(/\n/g, '%0A')}\n`);
}

async function main() {
  try {
    const result = await run(inputs(process.env));
    if (process.env.GITHUB_OUTPUT) {
      fs.appendFileSync(process.env.GITHUB_OUTPUT, `deployment=${result.deployment}\nurl=${result.url}\n`);
    }
    process.stdout.write(`Deployment succeeded: ${result.url}\n`);
  } catch (error) {
    command('error', error instanceof Error ? error.message : 'deployment failed');
    process.exitCode = 1;
  }
}

if (require.main === module) main();
module.exports = { panelUrl, inputs, run };
