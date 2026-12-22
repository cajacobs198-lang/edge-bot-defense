// Target-account matching: IP ranges, ASNs, reverse-IP domains and email domains.
// The list comes from your CRM (see README: syncing target accounts).

import type { AccountMatch, Tier } from './engine.ts';

export interface TargetAccount {
  name: string;
  domain: string; // primary web domain, e.g. "acme.com"
  tier: Tier;
  ipRanges?: string[]; // CIDRs the company owns or egresses from (v4 or v6)
  asns?: number[]; // ASNs the company owns (large enterprises often have one)
  extraDomains?: string[]; // subsidiaries, regional domains
}

interface ParsedRange { v6: boolean; base: bigint; mask: bigint }

function parseIPv4(ip: string): bigint | null {
  const parts = ip.split('.');
  if (parts.length !== 4) return null;
  let n = 0n;
  for (const p of parts) {
    if (!/^\d{1,3}$/.test(p)) return null;
    const v = Number(p);
    if (v > 255) return null;
    n = (n << 8n) | BigInt(v);
  }
  return n;
}

function parseIPv6(ip: string): bigint | null {
  if (ip.includes('.')) {
    // IPv4-mapped tail, e.g. ::ffff:1.2.3.4
    const lastColon = ip.lastIndexOf(':');
    const v4 = parseIPv4(ip.slice(lastColon + 1));
    if (v4 === null) return null;
    const hi = (v4 >> 16n).toString(16);
    const lo = (v4 & 0xffffn).toString(16);
    ip = `${ip.slice(0, lastColon + 1)}${hi}:${lo}`;
  }
  const halves = ip.split('::');
  if (halves.length > 2) return null;
  const head = halves[0] ? halves[0].split(':') : [];
  const tail = halves.length === 2 && halves[1] ? halves[1].split(':') : [];
  const missing = 8 - head.length - tail.length;
  if (halves.length === 1 ? missing !== 0 : missing < 1) return null;
  const groups = [...head, ...Array(halves.length === 2 ? missing : 0).fill('0'), ...tail];
  let n = 0n;
  for (const g of groups) {
    if (!/^[0-9a-f]{1,4}$/i.test(g)) return null;
    n = (n << 16n) | BigInt(parseInt(g, 16));
  }
  return n;
}

export function parseIp(ip: string): { v6: boolean; value: bigint } | null {
  const v4 = parseIPv4(ip);
  if (v4 !== null) return { v6: false, value: v4 };
  const v6 = parseIPv6(ip);
  return v6 !== null ? { v6: true, value: v6 } : null;
}

export function parseCidr(cidr: string): ParsedRange | null {
  const [addr, bitsStr] = cidr.split('/');
  const ip = parseIp(addr);
  if (!ip) return null;
  const width = ip.v6 ? 128 : 32;
  const bits = bitsStr === undefined ? width : Number(bitsStr);
  if (!Number.isInteger(bits) || bits < 0 || bits > width) return null;
  const all = (1n << BigInt(width)) - 1n;
  const mask = bits === 0 ? 0n : (all << BigInt(width - bits)) & all;
  return { v6: ip.v6, base: ip.value & mask, mask };
}

function domainMatches(candidate: string, domain: string): boolean {
  const c = candidate.toLowerCase();
  const d = domain.toLowerCase();
  return c === d || c.endsWith(`.${d}`);
}

export class AccountIndex {
  private ranges: { range: ParsedRange; account: TargetAccount }[] = [];
  private byAsn = new Map<number, TargetAccount>();
  private accounts: TargetAccount[];

  constructor(accounts: TargetAccount[]) {
    this.accounts = accounts;
    for (const a of accounts) {
      for (const c of a.ipRanges ?? []) {
        const range = parseCidr(c);
        if (range) this.ranges.push({ range, account: a });
      }
      for (const asn of a.asns ?? []) this.byAsn.set(asn, a);
    }
    // Most specific range wins.
    this.ranges.sort((x, y) => (y.range.mask > x.range.mask ? 1 : -1));
  }

  private match(a: TargetAccount, via: AccountMatch['via']): AccountMatch {
    return { name: a.name, domain: a.domain, tier: a.tier, via };
  }

  byNetwork(ip: string, asn?: number): AccountMatch | null {
    const parsed = parseIp(ip);
    if (parsed) {
      for (const { range, account } of this.ranges) {
        if (range.v6 === parsed.v6 && (parsed.value & range.mask) === range.base) {
          return this.match(account, 'ip_range');
        }
      }
    }
    if (asn !== undefined) {
      const a = this.byAsn.get(asn);
      if (a) return this.match(a, 'asn');
    }
    return null;
  }

  byDomain(domain: string | null | undefined, via: 'reverse_ip' | 'email_domain'): AccountMatch | null {
    if (!domain) return null;
    for (const a of this.accounts) {
      if ([a.domain, ...(a.extraDomains ?? [])].some((d) => domainMatches(domain, d))) {
        return this.match(a, via);
      }
    }
    return null;
  }

  byEmail(email: string | undefined): AccountMatch | null {
    if (!email) return null;
    const at = email.lastIndexOf('@');
    return at > 0 ? this.byDomain(email.slice(at + 1).trim(), 'email_domain') : null;
  }
}
