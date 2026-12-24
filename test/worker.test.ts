// End-to-end tests of the Worker adapter with KV, rate limiter, Turnstile and
// the origin mocked. Exercises request parsing, header handling, alerts and the
// challenge/clearance flow on top of the engine.

import { test, beforeEach, afterEach, mock } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import worker from '../src/worker.ts';

const accountsJson = readFileSync(new URL('../data/target-accounts.json', import.meta.url), 'utf8');
const CHROME = 'Mozilla/5.0 (Macintosh; Intel Mac OS X 14_5) Chrome/131.0 Safari/537.36';

let store: Map<string, string>;
let originHits: Request[];
let alerts: string[];
let originResponse: () => Response;
const realFetch = globalThis.fetch;

function makeKV() {
  return {
    async get(k: string, type?: string) {
      const v = store.get(k);
      if (v === undefined) return null;
      return type === 'json' ? JSON.parse(v) : v;
    },
    async put(k: string, v: string) { store.set(k, v); },
  };
}

function makeEnv(over: Record<string, unknown> = {}, rateLimited = false): any {
  return {
    POLICY_MODE: 'enforce',
    KV: makeKV(),
    ALERT_WEBHOOK_URL: 'https://hooks.test/alert',
    BLOCK_CONTACT: 'sales@example.com',
    FUNNEL_LIMITER: { limit: async () => ({ success: !rateLimited }) },
    ...over,
  };
}

// Runs the handler and waits for background work (alerts) to finish.
async function run(req: Request, env: any): Promise<Response> {
  const pending: Promise<unknown>[] = [];
  const ctx = { waitUntil: (p: Promise<unknown>) => pending.push(p), passThroughOnException() {} } as any;
  const res = await worker.fetch(req as any, env, ctx);
  await Promise.all(pending);
  return res as unknown as Response;
}

function edgeHeaders(req: Request): Record<string, string> {
  const out: Record<string, string> = {};
  for (const [k, v] of req.headers) if (k.startsWith('x-edge-')) out[k] = v;
  return out;
}

function demoForm(fields: Record<string, string>, ip: string, extraHeaders: Record<string, string> = {}): Request {
  return new Request('https://www.example.com/demo', {
    method: 'POST',
    headers: {
      'cf-connecting-ip': ip, 'user-agent': CHROME, 'accept-language': 'en-US',
      'content-type': 'application/x-www-form-urlencoded', ...extraHeaders,
    },
    body: new URLSearchParams(fields),
  });
}

function withCf(req: Request, cf: unknown): Request {
  Object.defineProperty(req, 'cf', { value: cf });
  return req;
}

beforeEach(() => {
  store = new Map([['target_accounts', accountsJson]]);
  originHits = [];
  alerts = [];
  originResponse = () => new Response('origin ok');
  mock.method(console, 'log', () => {});
  globalThis.fetch = (async (input: RequestInfo | URL, init?: RequestInit) => {
    const url = typeof input === 'string' ? input : input instanceof URL ? input.href : input.url;
    if (url === 'https://hooks.test/alert') {
      alerts.push(JSON.parse(String(init?.body)).text);
      return new Response('ok');
    }
    if (url.includes('turnstile/v0/siteverify')) return Response.json({ success: true });
    originHits.push(input as Request);
    return originResponse();
  }) as typeof fetch;
});

afterEach(() => {
  globalThis.fetch = realFetch;
  mock.restoreAll();
});

test('target-account buyer: forwarded with account and lead-quality headers', async () => {
  const res = await run(demoForm({ email: 'jane@acme.com', _rendered_at: String(Date.now() - 30_000) }, '203.0.113.10'), makeEnv());
  assert.equal(res.status, 200);
  const h = edgeHeaders(originHits[0]);
  assert.equal(h['x-edge-account'], 'acme.com');
  assert.equal(h['x-edge-account-tier'], '1');
  assert.equal(h['x-edge-lead-quality'], 'good');
  assert.equal(alerts.length, 0);
});

test('client-supplied x-edge-* headers are stripped', async () => {
  await run(demoForm({ email: 'p@startup.io', _rendered_at: String(Date.now() - 20_000) }, '198.51.100.30', {
    'x-edge-account': 'spoofed.com', 'x-edge-lead-quality': 'good', 'x-edge-account-tier': '1',
  }), makeEnv());
  const h = edgeHeaders(originHits[0]);
  assert.equal(h['x-edge-account'], undefined);
  assert.equal(h['x-edge-account-tier'], undefined);
  assert.equal(h['x-edge-lead-quality'], 'good'); // set by the edge, not the client
  assert.equal(h['x-edge-risk'], '0');
});

test('honeypot autofill from a target account: quarantined, forwarded, one alert', async () => {
  const fields = { email: 'sam@acme.com', website: 'acme.com', _rendered_at: String(Date.now() - 12_000) };
  const env = makeEnv();
  await run(demoForm(fields, '203.0.113.11'), env);
  await run(demoForm(fields, '203.0.113.12'), env); // same account/stage/day: deduped
  assert.equal(originHits.length, 2);
  assert.equal(edgeHeaders(originHits[0])['x-edge-lead-quality'], 'review');
  assert.equal(alerts.length, 1);
  assert.match(alerts[0], /Acme Corp/);
});

test('anonymous bot: blocked in enforce mode, forwarded with would-be in shadow mode', async () => {
  const fields = () => ({ email: 'x@mailinator.com', website: 'spam', _rendered_at: String(Date.now() - 200) });
  const blocked = await run(demoForm(fields(), '198.51.100.5'), makeEnv());
  assert.equal(blocked.status, 403);
  assert.match(await blocked.text(), /sales@example\.com/);
  assert.equal(originHits.length, 0);

  const shadowed = await run(demoForm(fields(), '198.51.100.5'), makeEnv({ POLICY_MODE: 'shadow' }));
  assert.equal(shadowed.status, 200);
  const h = edgeHeaders(originHits[0]);
  assert.equal(h['x-edge-action'], 'tag');
  assert.equal(h['x-edge-would-be'], 'block');
});

test('webhook: forwarded with no lookups', async () => {
  const kv = makeKV();
  const get = mock.method(kv, 'get');
  const res = await run(new Request('https://www.example.com/webhooks/stripe', {
    method: 'POST', headers: { 'cf-connecting-ip': '54.1.1.1', 'user-agent': 'Stripe/1.0' }, body: '{}',
  }), makeEnv({ KV: kv }));
  assert.equal(res.status, 200);
  assert.equal(edgeHeaders(originHits[0])['x-edge-stage'], 'integration');
  assert.equal(get.mock.callCount(), 0);
});

test('challenge without Turnstile configured fails open', async () => {
  const res = await run(new Request('https://www.example.com/pricing', {
    headers: { 'cf-connecting-ip': '198.51.100.6', 'user-agent': 'curl/8.4.0' },
  }), makeEnv({}, true));
  assert.equal(res.status, 200);
  assert.equal(edgeHeaders(originHits[0])['x-edge-action'], 'challenge');
});

test('challenge flow: Turnstile, IP-bound clearance cookie, no open redirect', async () => {
  const env = makeEnv({ TURNSTILE_SITE_KEY: 'site', TURNSTILE_SECRET: 'secret', CLEARANCE_SECRET: 'k' }, true);
  const ip = '198.51.100.20';
  const page = (headers: Record<string, string> = {}) => withCf(new Request('https://www.example.com/pricing?plan=pro', {
    headers: { 'cf-connecting-ip': ip, 'user-agent': CHROME, 'accept-language': 'en', ...headers },
  }), { botManagement: { score: 15 } });
  const verify = (returnTo: string) => new Request('https://www.example.com/__edge/verify', {
    method: 'POST',
    headers: { 'cf-connecting-ip': ip, 'content-type': 'application/x-www-form-urlencoded' },
    body: new URLSearchParams({ 'cf-turnstile-response': 'token', return: returnTo }),
  });

  const first = await run(page(), env);
  assert.equal(first.status, 403);
  assert.match(await first.text(), /cf-turnstile/);

  const verified = await run(verify('/pricing?plan=pro'), env);
  assert.equal(verified.status, 303);
  assert.equal(verified.headers.get('location'), '/pricing?plan=pro');
  const cookie = verified.headers.get('set-cookie')!.split(';')[0];
  assert.match(cookie, /^edge_clear=\d+\.[0-9a-f]{64}$/);

  const again = await run(page({ cookie }), env);
  assert.equal(again.status, 200);

  const replayed = await run(page({ cookie, 'cf-connecting-ip': '198.51.100.99' }), env);
  assert.equal(replayed.status, 403);

  const redirect = await run(verify('//evil.example'), env);
  assert.equal(redirect.headers.get('location'), '/');
});


test('silent lead mode: clean, quarantined and blocked submissions have identical public receipts', async () => {
  const env = makeEnv({ SILENT_LEAD_PATHS: '/demo, /api/leads' });
  originResponse = () => new Response('private CRM result', {
    status: 201, headers: { 'x-edge-risk': '60', 'set-cookie': 'internal=1', 'x-origin-debug': 'private' },
  });
  const elapsed = String(Date.now() - 20_000);
  const clean = await run(demoForm({ email: 'jane@acme.com', _rendered_at: elapsed }, '203.0.113.10'), env);
  const review = await run(demoForm({ email: 'sam@acme.com', website: 'autofill', _rendered_at: elapsed }, '203.0.113.11'), env);
  const junk = await run(demoForm({ email: 'x@mailinator.com', website: 'spam', _rendered_at: elapsed }, '198.51.100.5'), env);
  for (const response of [clean, review, junk]) {
    assert.equal(response.status, 202);
    assert.deepEqual(await response.json(), { message: 'Submission received.' });
    assert.deepEqual([...response.headers], [...clean.headers]);
    assert.equal(response.headers.get('cache-control'), 'no-store');
    assert.equal(response.headers.get('x-edge-risk'), null);
    assert.equal(response.headers.get('set-cookie'), null);
    assert.equal(response.headers.get('x-origin-debug'), null);
  }
  assert.equal(originHits.length, 2);
  assert.equal(edgeHeaders(originHits[0])['x-edge-lead-quality'], 'good');
  assert.equal(edgeHeaders(originHits[1])['x-edge-lead-quality'], 'review');
  assert.equal(alerts.length, 1);
});

test('silent lead mode: real delivery failures return a generic 503, not a false receipt', async () => {
  const env = makeEnv({ SILENT_LEAD_PATHS: '/demo' });
  mock.method(console, 'error', () => {});
  const form = () => demoForm({ email: 'jane@acme.com', _rendered_at: String(Date.now() - 20_000) }, '203.0.113.10');
  for (const failure of [
    () => new Response('private stack trace', { status: 500, headers: { 'x-edge-risk': '0' } }),
    () => new Response(null, { status: 303, headers: { location: '/internal' } }),
    () => { throw new Error('private connection error'); },
  ]) {
    originResponse = failure;
    const res = await run(form(), env);
    assert.equal(res.status, 503);
    assert.deepEqual(await res.json(), { message: 'Unable to process submission. Please try again later.' });
    assert.equal(res.headers.get('x-edge-risk'), null);
    assert.equal(res.headers.get('location'), null);
  }
  assert.equal(originHits.length, 3);
  assert.equal(originHits[0].redirect, 'manual');
});

test('silent lead mode is exact-path, enforce-only and leaves other routes unchanged', async () => {
  const fields = { email: 'x@mailinator.com', website: 'spam' };
  const env = makeEnv({ SILENT_LEAD_PATHS: '/demo' });
  const post = (path: string) => new Request('https://www.example.com' + path, {
    method: 'POST', headers: { 'cf-connecting-ip': '198.51.100.5', 'user-agent': CHROME,
      'accept-language': 'en-US', 'content-type': 'application/x-www-form-urlencoded' },
    body: new URLSearchParams(fields),
  });
  assert.equal((await run(post('/demo/other'), env)).status, 403);
  assert.equal((await run(post('/signup'), env)).status, 403);
  assert.equal((await run(post('/trial'), env)).status, 403);
  assert.equal((await run(post('/demo'), makeEnv({ SILENT_LEAD_PATHS: '/demo', POLICY_MODE: 'shadow' }))).status, 200);
  assert.equal((await run(post('/webhooks/stripe'), env)).status, 200);
  assert.equal((await run(post('/demo'), makeEnv())).status, 403);
});
