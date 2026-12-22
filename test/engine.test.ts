import { test } from 'node:test';
import assert from 'node:assert/strict';
import { decide, resolveStage, type AccountMatch, type RequestSignals, type Policy } from '../src/engine.ts';
import { defaultPolicy } from '../src/policy.ts';

const enforce: Policy = { ...defaultPolicy, mode: 'enforce' };
const shadow: Policy = { ...defaultPolicy, mode: 'shadow' };

const acme: AccountMatch = { name: 'Acme Corp', domain: 'acme.com', tier: 1, via: 'ip_range' };
const acmeByEmail: AccountMatch = { ...acme, via: 'email_domain' };

const CHROME = 'Mozilla/5.0 (Macintosh; Intel Mac OS X 14_5) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0 Safari/537.36';

function human(over: Partial<RequestSignals>): RequestSignals {
  return {
    method: 'GET', path: '/', userAgent: CHROME, acceptLanguage: 'en-US,en;q=0.9',
    asn: 7922, rateLimited: false, account: null, ...over,
  };
}

test('tier-1 buyer on their office network books a demo: allowed, good lead', () => {
  const d = decide(human({
    method: 'POST', path: '/demo', account: acme,
    form: { email: 'jane@acme.com', honeypotFilled: false, msToSubmit: 30_000 },
  }), enforce);
  assert.equal(d.stage, 'conversion');
  assert.equal(d.action, 'allow');
  assert.equal(d.leadQuality, 'good');
  assert.equal(d.account?.domain, 'acme.com');
  assert.equal(d.alert, null);
});

test('post-campaign burst from a target account NAT is not challenged; same traffic anonymous is', () => {
  const burst = { path: '/pricing', rateLimited: true, botScore: 20 };
  const fromAcme = decide(human({ ...burst, account: acme }), enforce);
  const anonymous = decide(human(burst), enforce);
  assert.equal(fromAcme.action, 'tag');
  assert.equal(anonymous.action, 'challenge');
});

test('anonymous datacenter bot filling the honeypot fast: blocked as junk', () => {
  const d = decide(human({
    method: 'POST', path: '/signup', acceptLanguage: undefined, asn: 16509,
    form: { email: 'x@example.net', honeypotFilled: true, msToSubmit: 400 },
  }), enforce);
  assert.equal(d.action, 'block');
  assert.equal(d.leadQuality, 'junk');
  assert.equal(d.risk, 100);
});

test('honeypot filled from a target account network (password-manager autofill): quarantined + alert, never dropped', () => {
  const d = decide(human({
    method: 'POST', path: '/demo', account: acme,
    form: { email: 'sam@acme.com', honeypotFilled: true, msToSubmit: 12_000 },
  }), enforce);
  assert.equal(d.action, 'quarantine');
  assert.equal(d.leadQuality, 'review');
  assert.match(d.alert ?? '', /Acme Corp/);
});

test('curl scraping pricing from AWS: challenged', () => {
  const d = decide(human({ path: '/pricing', userAgent: 'curl/8.4.0', acceptLanguage: undefined, asn: 16509 }), enforce);
  assert.equal(d.stage, 'high_intent');
  assert.equal(d.risk, 70);
  assert.equal(d.action, 'challenge');
});

test('verified search crawler on content: allowed', () => {
  const d = decide(human({ path: '/blog/post', userAgent: 'Googlebot/2.1', verifiedBot: true, asn: 15169 }), enforce);
  assert.equal(d.action, 'allow');
});

test('webhook from a server with a bot-like UA: allowed untouched', () => {
  const d = decide(human({
    method: 'POST', path: '/webhooks/stripe', userAgent: 'Stripe/1.0', acceptLanguage: undefined, asn: 16509, botScore: 1,
  }), enforce);
  assert.equal(d.stage, 'integration');
  assert.equal(d.action, 'allow');
});

test('disposable email from a normal browser: quarantined for review, not blocked', () => {
  const d = decide(human({
    method: 'POST', path: '/signup', form: { email: 'a@mailinator.com', honeypotFilled: false, msToSubmit: 20_000 },
  }), enforce);
  assert.equal(d.action, 'quarantine');
  assert.equal(d.leadQuality, 'review');
  assert.equal(d.alert, null);
});

test('VPN user: quarantined, but passing Turnstile clears them', () => {
  const base = human({
    method: 'POST', path: '/trial', asn: 14061, rateLimited: true,
    form: { email: 'dev@startup.io', honeypotFilled: false, msToSubmit: 15_000 },
  });
  assert.equal(decide(base, enforce).action, 'quarantine');
  assert.equal(decide({ ...base, humanVerified: true }, enforce).action, 'allow');
});

test('shadow mode: never blocks, but records what enforce would do', () => {
  const d = decide(human({
    method: 'POST', path: '/signup', acceptLanguage: undefined, asn: 16509,
    form: { email: 'x@example.net', honeypotFilled: true, msToSubmit: 400 },
  }), shadow);
  assert.equal(d.action, 'tag');
  assert.equal(d.wouldBe, 'block');
});

test('typing a target account email does not buy a bot leniency, but does alert', () => {
  const d = decide(human({
    method: 'POST', path: '/demo', acceptLanguage: undefined, asn: 16509, emailAccount: acmeByEmail,
    form: { email: 'bob@acme.com', honeypotFilled: true, msToSubmit: 300 },
  }), enforce);
  assert.equal(d.action, 'block');
  assert.ok(d.alert, 'expected an alert so a human can check');
});

test('free-mail address is noted but adds no risk', () => {
  const d = decide(human({
    method: 'POST', path: '/contact', form: { email: 'pat@gmail.com', honeypotFilled: false, msToSubmit: 9_000 },
  }), enforce);
  assert.equal(d.risk, 0);
  assert.ok(d.reasons.some((r) => r.includes('free-mail')));
});

test('stage resolution: longest prefix wins and methods split GET vs POST', () => {
  const r = defaultPolicy.routes;
  assert.equal(resolveStage('/demo', 'GET', r), 'high_intent');
  assert.equal(resolveStage('/demo', 'POST', r), 'conversion');
  assert.equal(resolveStage('/webhooks/hubspot', 'POST', r), 'integration');
  assert.equal(resolveStage('/pricing/enterprise', 'GET', r), 'high_intent');
  assert.equal(resolveStage('/blog/x', 'GET', r), 'content');
});
