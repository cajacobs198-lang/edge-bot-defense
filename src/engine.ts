// Funnel-aware bot decision engine.
//
// Pure logic: no platform APIs, no I/O. The edge adapter (src/worker.ts) gathers
// signals and applies the decision; this file decides. That keeps it testable
// and portable to Fastly, Vercel middleware, Akamai EdgeWorkers, etc.

export type Stage = 'integration' | 'conversion' | 'high_intent' | 'content';
export type Action = 'allow' | 'tag' | 'quarantine' | 'challenge' | 'block';
export type Tier = 1 | 2 | 3;
export type LeadQuality = 'good' | 'review' | 'junk';

// Ordered by friction for the visitor. 'quarantine' adds no visitor friction:
// the request still reaches the origin, flagged so the CRM routes it to review.
export const SEVERITY: Record<Action, number> = {
  allow: 0,
  tag: 1,
  quarantine: 2,
  challenge: 3,
  block: 4,
};

export interface AccountMatch {
  name: string;
  domain: string;
  tier: Tier;
  via: 'ip_range' | 'asn' | 'reverse_ip' | 'email_domain';
}

export interface FormSignals {
  email?: string;
  honeypotFilled: boolean;
  msToSubmit?: number; // time between form render and submit
}

export interface RequestSignals {
  method: string;
  path: string;
  userAgent: string;
  acceptLanguage?: string;
  asn?: number;
  botScore?: number; // 1–99, lower = more likely automated (Cloudflare Bot Management)
  verifiedBot?: boolean; // known good crawler (search engines, uptime monitors)
  rateLimited: boolean;
  humanVerified?: boolean; // true = passed Turnstile/clearance, false = failed, undefined = not tried
  account: AccountMatch | null; // matched from the network (IP range, ASN, reverse-IP)
  emailAccount?: AccountMatch | null; // matched from a submitted email domain (spoofable)
  form?: FormSignals;
}

export interface RouteRule {
  prefix: string;
  stage: Stage;
  methods?: string[];
}

export type StageThresholds = Partial<Record<Exclude<Action, 'allow'>, number>>;
type ScoredStage = Exclude<Stage, 'integration'>;

export interface Policy {
  mode: 'shadow' | 'enforce';
  routes: RouteRule[];
  datacenterAsns: number[];
  disposableEmailDomains: string[];
  freeEmailDomains: string[];
  minMsToSubmit: number;
  // Lowest risk score at which each action applies, per stage.
  thresholds: Record<ScoredStage, StageThresholds>;
  // Risk subtracted for a network-level target account match.
  tierDiscount: Record<Tier, number>;
  // Harshest action a target account can get, per stage.
  accountCap: Record<ScoredStage, Action>;
}

export interface Decision {
  stage: Stage;
  action: Action; // what the edge does now
  wouldBe: Action; // what enforce mode would do (differs only in shadow mode)
  risk: number; // 0–100
  leadQuality: LeadQuality | null; // conversion requests only
  account: AccountMatch | null;
  reasons: string[];
  alert: string | null; // set when a target account hits friction
}

const AUTOMATION_UA =
  /(curl|wget|python-requests|python-urllib|httpx|aiohttp|go-http-client|okhttp|java\/|libwww|scrapy|headlesschrome|phantomjs|puppeteer|playwright|selenium)/i;

export function resolveStage(path: string, method: string, routes: RouteRule[]): Stage {
  let best: RouteRule | null = null;
  for (const r of routes) {
    if (!path.startsWith(r.prefix)) continue;
    if (r.methods && !r.methods.includes(method.toUpperCase())) continue;
    if (!best || r.prefix.length > best.prefix.length) best = r;
  }
  return best ? best.stage : 'content';
}

function emailDomain(email: string | undefined): string | null {
  if (!email) return null;
  const at = email.lastIndexOf('@');
  return at > 0 ? email.slice(at + 1).trim().toLowerCase() : null;
}

function pickAction(risk: number, t: StageThresholds): Action {
  let chosen: Action = 'allow';
  for (const [action, min] of Object.entries(t) as [Action, number][]) {
    if (risk >= min && SEVERITY[action] > SEVERITY[chosen]) chosen = action;
  }
  return chosen;
}

function harsher(a: Action, b: Action): Action {
  return SEVERITY[a] >= SEVERITY[b] ? a : b;
}

function gentler(a: Action, b: Action): Action {
  return SEVERITY[a] <= SEVERITY[b] ? a : b;
}

export function decide(s: RequestSignals, policy: Policy): Decision {
  const stage = resolveStage(s.path, s.method, policy.routes);
  const reasons: string[] = [];
  const account = s.account ?? s.emailAccount ?? null;

  // Webhooks and API callbacks come from servers and look like bots by design.
  // Bot-scoring them breaks the GTM stack, so they pass; the origin verifies signatures.
  if (stage === 'integration') {
    return {
      stage, action: 'allow', wouldBe: 'allow', risk: 0, leadQuality: null, account: null,
      reasons: ['integration endpoint: bot checks skipped, origin must verify signatures'],
      alert: null,
    };
  }

  if (s.verifiedBot && stage !== 'conversion') {
    return {
      stage, action: 'allow', wouldBe: 'allow', risk: 0, leadQuality: null, account,
      reasons: ['verified crawler'], alert: null,
    };
  }

  let risk = 0;
  let hardSignal = false;
  const add = (points: number, why: string) => {
    risk += points;
    reasons.push(`${points > 0 ? '+' : ''}${points} ${why}`);
  };

  if (s.botScore !== undefined) {
    if (s.botScore <= 5) { add(60, `bot score ${s.botScore}`); hardSignal = true; }
    else if (s.botScore < 30) add(35, `bot score ${s.botScore}`);
  }
  if (!s.userAgent) { add(40, 'empty user agent'); hardSignal = true; }
  else if (AUTOMATION_UA.test(s.userAgent)) { add(40, 'automation user agent'); hardSignal = true; }
  if (!s.acceptLanguage) add(10, 'no accept-language header');

  const networkMatched = s.account && s.account.via !== 'reverse_ip';
  if (s.asn !== undefined && policy.datacenterAsns.includes(s.asn) && !networkMatched) {
    add(20, `datacenter network (AS${s.asn})`);
  }
  if (s.rateLimited) add(30, 'rate limit exceeded');

  if (s.form) {
    if (s.form.honeypotFilled) { add(60, 'honeypot field filled'); hardSignal = true; }
    if (s.form.msToSubmit !== undefined && s.form.msToSubmit < policy.minMsToSubmit) {
      add(30, `form submitted in ${s.form.msToSubmit}ms`);
    }
    const domain = emailDomain(s.form.email);
    if (domain && policy.disposableEmailDomains.includes(domain)) add(50, `disposable email (${domain})`);
    else if (domain && policy.freeEmailDomains.includes(domain)) {
      reasons.push(`note: free-mail address (${domain}), not a bot signal; left to CRM scoring`);
    }
  }

  if (s.humanVerified === true) add(-40, 'passed human verification');
  else if (s.humanVerified === false) add(20, 'failed human verification');

  // Only network matches earn trust: an email domain is typed by the visitor.
  if (s.account) add(-policy.tierDiscount[s.account.tier], `target account ${s.account.name} (tier ${s.account.tier}, via ${s.account.via})`);

  risk = Math.max(0, Math.min(100, risk));

  let wouldBe = pickAction(risk, policy.thresholds[stage]);

  // A definite bot signal on a form never sails through silently, even with a
  // trust discount. Target accounts land in review; anonymous traffic is scored.
  if (stage === 'conversion' && hardSignal) wouldBe = harsher(wouldBe, 'quarantine');

  // Target accounts on their own network are capped: a false positive here costs
  // pipeline. Email-only matches are not capped (a bot can type any domain) but
  // still raise an alert below so a human can rescue a real buyer.
  if (s.account) {
    const capped = gentler(wouldBe, policy.accountCap[stage]);
    if (capped !== wouldBe) reasons.push(`capped ${wouldBe} -> ${capped} for target account`);
    wouldBe = capped;
  }

  const action: Action =
    policy.mode === 'shadow' ? (wouldBe === 'allow' ? 'allow' : 'tag') : wouldBe;

  let leadQuality: LeadQuality | null = null;
  if (stage === 'conversion') {
    leadQuality = SEVERITY[wouldBe] >= SEVERITY.block ? 'junk'
      : SEVERITY[wouldBe] >= SEVERITY.quarantine ? 'review' : 'good';
  }

  let alert: string | null = null;
  if (account && SEVERITY[wouldBe] >= SEVERITY.quarantine) {
    alert = `Target account ${account.name} (tier ${account.tier}) got "${wouldBe}" on ${s.method} ${s.path}` +
      ` [risk ${risk}]${policy.mode === 'shadow' ? ' (shadow mode, not enforced)' : ''}`;
  }

  return { stage, action, wouldBe, risk, leadQuality, account, reasons, alert };
}
