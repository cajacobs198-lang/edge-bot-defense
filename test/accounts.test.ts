import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { AccountIndex, parseCidr, parseIp, type TargetAccount } from '../src/accounts.ts';

const accounts: TargetAccount[] = JSON.parse(
  readFileSync(new URL('../data/target-accounts.json', import.meta.url), 'utf8'),
);
const index = new AccountIndex(accounts);

test('IPv4 range match', () => {
  assert.equal(index.byNetwork('203.0.113.77')?.domain, 'acme.com');
  assert.equal(index.byNetwork('203.0.113.77')?.via, 'ip_range');
  assert.equal(index.byNetwork('203.0.114.1'), null);
});

test('IPv6 range match', () => {
  assert.equal(index.byNetwork('2001:db8:ace:1::5')?.domain, 'acme.com');
  assert.equal(index.byNetwork('2001:db8:acf::1'), null);
});

test('ASN match', () => {
  const m = index.byNetwork('198.51.100.9', 64500);
  assert.equal(m?.domain, 'globex.com');
  assert.equal(m?.via, 'asn');
  assert.equal(m?.tier, 2);
});

test('email domain match covers subdomains and extra domains, not lookalikes', () => {
  assert.equal(index.byEmail('Jane@Sales.ACME.com')?.domain, 'acme.com');
  assert.equal(index.byEmail('x@acme.co.uk')?.domain, 'acme.com');
  assert.equal(index.byEmail('x@notacme.com'), null);
  assert.equal(index.byEmail('not-an-email'), null);
});

test('reverse-IP domain match', () => {
  const m = index.byDomain('initech.com', 'reverse_ip');
  assert.equal(m?.tier, 3);
  assert.equal(m?.via, 'reverse_ip');
});

test('IP and CIDR parsing rejects junk', () => {
  assert.equal(parseIp('999.1.1.1'), null);
  assert.equal(parseIp('1.2.3'), null);
  assert.equal(parseIp('2001:db8::g'), null);
  assert.equal(parseIp('1::2::3'), null);
  assert.deepEqual(parseIp('::1'), { v6: true, value: 1n });
  assert.equal(parseCidr('10.0.0.0/33'), null);
  assert.ok(parseCidr('0.0.0.0/0'));
});
