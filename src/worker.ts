// Cloudflare Worker adapter: gathers signals, asks the engine, applies the decision.
// Runs in front of your marketing site / app as a route (see wrangler.toml).

import { decide, resolveStage, type Decision, type RequestSignals, type Stage } from './engine.ts';
import { AccountIndex, type TargetAccount } from './accounts.ts';
import { defaultPolicy } from './policy.ts';

export interface Env {
  POLICY_MODE?: string; // "shadow" | "enforce"
  SILENT_LEAD_PATHS?: string; // comma-separated exact POST paths; opt-in
  KV: KVNamespace; // target_accounts list, reverse-IP cache, alert dedupe
  FUNNEL_LIMITER?: RateLimit; // Workers rate limiting binding
  TURNSTILE_SITE_KEY?: string;
  TURNSTILE_SECRET?: string;
  CLEARANCE_SECRET?: string; // HMAC key for the challenge-clearance cookie
  REVERSE_IP_URL?: string; // e.g. https://api.provider.example/v1/ip/ (IP is appended)
  REVERSE_IP_KEY?: string;
  ALERT_WEBHOOK_URL?: string; // Slack-compatible incoming webhook
  BLOCK_CONTACT?: string; // shown to blocked visitors, e.g. "sales@yourco.com"
}

const FORM_FIELDS = {
  email: 'email',
  honeypot: 'website', // hidden input real users never fill
  renderedAt: '_rendered_at', // epoch ms, set by page JS on render
  turnstile: 'cf-turnstile-response',
};
const CLEARANCE_COOKIE = 'edge_clear';
const CLEARANCE_TTL_S = 60 * 60 * 12;
const VERIFY_PATH = '/__edge/verify';

// ---------- target accounts (cached per isolate) ----------

let indexCache: { index: AccountIndex; loadedAt: number } | null = null;

async function accountIndex(env: Env): Promise<AccountIndex> {
  if (indexCache && Date.now() - indexCache.loadedAt < 60_000) return indexCache.index;
  const list = (await env.KV.get<TargetAccount[]>('target_accounts', 'json')) ?? [];
  indexCache = { index: new AccountIndex(list), loadedAt: Date.now() };
  return indexCache.index;
}

async function reverseIpDomain(ip: string, env: Env): Promise<string | null> {
  if (!env.REVERSE_IP_URL) return null;
  const key = `rip:${ip}`;
  const cached = await env.KV.get(key);
  if (cached !== null) return cached || null;
  let domain = '';
  try {
    const res = await fetch(env.REVERSE_IP_URL + encodeURIComponent(ip), {
      headers: env.REVERSE_IP_KEY ? { authorization: `Bearer ${env.REVERSE_IP_KEY}` } : {},
      signal: AbortSignal.timeout(300), // never let enrichment slow the page
    });
    if (res.ok) {
      // Adapt to your provider's response shape.
      const body = (await res.json()) as { domain?: string; company?: { domain?: string } };
      domain = body.domain ?? body.company?.domain ?? '';
    }
  } catch {
    return null; // timeout or provider error: don't cache, don't block
  }
  await env.KV.put(key, domain, { expirationTtl: 60 * 60 * 24 * 7 }); // cache misses too
  return domain || null;
}

// ---------- human verification ----------

async function hmac(secret: string, data: string): Promise<string> {
  const key = await crypto.subtle.importKey(
    'raw', new TextEncoder().encode(secret), { name: 'HMAC', hash: 'SHA-256' }, false, ['sign'],
  );
  const sig = await crypto.subtle.sign('HMAC', key, new TextEncoder().encode(data));
  return [...new Uint8Array(sig)].map((b) => b.toString(16).padStart(2, '0')).join('');
}

async function hasClearance(req: Request, ip: string, env: Env): Promise<boolean> {
  if (!env.CLEARANCE_SECRET) return false;
  const cookie = req.headers.get('cookie') ?? '';
  const m = cookie.match(new RegExp(`(?:^|;\\s*)${CLEARANCE_COOKIE}=(\\d+)\\.([0-9a-f]{64})`));
  if (!m) return false;
  const exp = Number(m[1]);
  if (exp < Date.now() / 1000) return false;
  return (await hmac(env.CLEARANCE_SECRET, `${ip}|${exp}`)) === m[2];
}

async function verifyTurnstile(token: string, ip: string, env: Env): Promise<boolean> {
  if (!env.TURNSTILE_SECRET) return false;
  const body = new FormData();
  body.append('secret', env.TURNSTILE_SECRET);
  body.append('response', token);
  body.append('remoteip', ip);
  const res = await fetch('https://challenges.cloudflare.com/turnstile/v0/siteverify', { method: 'POST', body });
  const out = (await res.json()) as { success?: boolean };
  return out.success === true;
}

function safeReturnPath(p: string | null): string {
  return p && p.startsWith('/') && !p.startsWith('//') ? p : '/';
}

function challengePage(returnTo: string, env: Env): Response {
  const html = `<!doctype html><html><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1"><title>Quick check</title>
<script src="https://challenges.cloudflare.com/turnstile/v0/api.js" async defer></script>
<style>body{font:16px system-ui,sans-serif;display:grid;place-items:center;min-height:90vh;margin:0}
main{max-width:28rem;text-align:center}</style></head><body><main>
<h1>One quick check</h1><p>We're seeing unusual traffic from your network. Confirm you're human to continue.</p>
<form method="POST" action="${VERIFY_PATH}">
<input type="hidden" name="return" value="${returnTo.replace(/"/g, '&quot;')}">
<div class="cf-turnstile" data-sitekey="${env.TURNSTILE_SITE_KEY ?? ''}" data-callback="onPass"></div>
</form><script>function onPass(){document.forms[0].submit()}</script>
</main></body></html>`;
  return new Response(html, { status: 403, headers: { 'content-type': 'text/html; charset=utf-8', 'cache-control': 'no-store' } });
}

async function handleVerify(req: Request, ip: string, env: Env): Promise<Response> {
  const form = await req.formData();
  const returnTo = safeReturnPath(form.get('return') as string | null);
  const token = form.get('cf-turnstile-response') as string | null;
  if (!token || !env.CLEARANCE_SECRET || !(await verifyTurnstile(token, ip, env))) {
    return challengePage(returnTo, env);
  }
  const exp = Math.floor(Date.now() / 1000) + CLEARANCE_TTL_S;
  const sig = await hmac(env.CLEARANCE_SECRET, `${ip}|${exp}`);
  return new Response(null, {
    status: 303,
    headers: {
      location: returnTo,
      'set-cookie': `${CLEARANCE_COOKIE}=${exp}.${sig}; Path=/; Max-Age=${CLEARANCE_TTL_S}; HttpOnly; Secure; SameSite=Lax`,
    },
  });
}

// ---------- form parsing ----------

interface ParsedForm { email?: string; honeypot?: string; renderedAt?: number; turnstile?: string }

async function parseForm(req: Request): Promise<ParsedForm | null> {
  const type = req.headers.get('content-type') ?? '';
  try {
    let get: (k: string) => unknown;
    if (type.includes('application/json')) {
      const json = (await req.clone().json()) as Record<string, unknown>;
      get = (k) => json[k];
    } else if (type.includes('form')) {
      const fd = await req.clone().formData();
      get = (k) => fd.get(k);
    } else {
      return null;
    }
    const str = (v: unknown) => (typeof v === 'string' ? v : undefined);
    const ts = Number(get(FORM_FIELDS.renderedAt));
    return {
      email: str(get(FORM_FIELDS.email)),
      honeypot: str(get(FORM_FIELDS.honeypot)),
      renderedAt: Number.isFinite(ts) && ts > 0 ? ts : undefined,
      turnstile: str(get(FORM_FIELDS.turnstile)),
    };
  } catch {
    return null;
  }
}

// ---------- applying the decision ----------

function forward(req: Request, d: Decision, manualRedirect = false): Promise<Response> {
  const headers = new Headers(req.headers);
  // Never trust these from the client: strip, then set our own.
  for (const k of [...headers.keys()]) if (k.startsWith('x-edge-')) headers.delete(k);
  headers.set('x-edge-stage', d.stage);
  headers.set('x-edge-risk', String(d.risk));
  headers.set('x-edge-action', d.action);
  headers.set('x-edge-would-be', d.wouldBe);
  if (d.leadQuality) headers.set('x-edge-lead-quality', d.leadQuality);
  if (d.account) {
    headers.set('x-edge-account', d.account.domain);
    headers.set('x-edge-account-tier', String(d.account.tier));
    headers.set('x-edge-account-via', d.account.via);
  }
  headers.set('x-edge-reasons', d.reasons.join('; ').slice(0, 1000));
  return fetch(new Request(req, { headers, ...(manualRedirect ? { redirect: 'manual' as const } : {}) }));
}

// Opt in only for lead intake endpoints whose clients expect a JSON receipt.
// Never apply to all conversion routes: signups and trials may need real results.
function silentLeadEnabled(req: Request, stage: Stage, env: Env): boolean {
  return env.POLICY_MODE === 'enforce' && stage === 'conversion' && req.method === 'POST' &&
    (env.SILENT_LEAD_PATHS ?? '').split(',').map((p) => p.trim()).includes(new URL(req.url).pathname);
}

function leadReceipt(status: 202 | 503): Response {
  return Response.json(
    { message: status === 202 ? 'Submission received.' : 'Unable to process submission. Please try again later.' },
    { status, headers: { 'cache-control': 'no-store' } },
  );
}

async function silentLeadResponse(req: Request, d: Decision, ctx: ExecutionContext): Promise<Response> {
  // Preserve the engine's block policy: high-confidence junk never hits the origin.
  if (d.action === 'block') return leadReceipt(202);
  // A quarantine still reaches the CRM, where the origin must route it to review.
  // Do not claim receipt of a legitimate submission before the origin accepts it.
  try {
    const origin = await forward(req, d, true);
    // Never expose origin bodies, headers, redirects or security classification.
    if (origin.body) ctx.waitUntil(origin.body.cancel().catch(() => {}));
    if (origin.ok) return leadReceipt(202);
    console.error(JSON.stringify({ edge_lead_delivery_failed: true, status: origin.status }));
  } catch {
    console.error(JSON.stringify({ edge_lead_delivery_failed: true, reason: 'origin_fetch_failed' }));
  }
  return leadReceipt(503);
}

async function sendAlert(d: Decision, env: Env): Promise<void> {
  if (!d.alert || !env.ALERT_WEBHOOK_URL || !d.account) return;
  const day = new Date().toISOString().slice(0, 10);
  const dedupeKey = `alert:${d.account.domain}:${d.stage}:${d.wouldBe}:${day}`;
  if (await env.KV.get(dedupeKey)) return;
  await env.KV.put(dedupeKey, '1', { expirationTtl: 60 * 60 * 24 });
  await fetch(env.ALERT_WEBHOOK_URL, {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify({ text: `${d.alert}\nReasons: ${d.reasons.join('; ')}` }),
  });
}

export default {
  async fetch(req: Request, env: Env, ctx: ExecutionContext): Promise<Response> {
    const url = new URL(req.url);
    const ip = req.headers.get('cf-connecting-ip') ?? '';
    const cf = (req.cf ?? {}) as IncomingRequestCfProperties;

    if (url.pathname === VERIFY_PATH && req.method === 'POST') return handleVerify(req, ip, env);

    const policy = {
      ...defaultPolicy,
      mode: env.POLICY_MODE === 'enforce' ? ('enforce' as const) : ('shadow' as const),
    };
    const stage: Stage = resolveStage(url.pathname, req.method, policy.routes);

    // Integration traffic skips all lookups.
    if (stage === 'integration') {
      return forward(req, decide({ method: req.method, path: url.pathname, userAgent: '', rateLimited: false, account: null }, policy));
    }

    const index = await accountIndex(env);
    const asn = typeof cf.asn === 'number' ? cf.asn : undefined;
    let account = index.byNetwork(ip, asn);
    // Reverse-IP costs money and latency: only where it changes outcomes.
    if (!account && (stage === 'conversion' || stage === 'high_intent')) {
      account = index.byDomain(await reverseIpDomain(ip, env), 'reverse_ip');
    }

    let rateLimited = false;
    if (env.FUNNEL_LIMITER && stage !== 'content') {
      const { success } = await env.FUNNEL_LIMITER.limit({ key: `${ip}:${stage}` });
      rateLimited = !success;
    }

    const bm = (cf as { botManagement?: { score?: number; verifiedBot?: boolean } }).botManagement;
    const signals: RequestSignals = {
      method: req.method,
      path: url.pathname,
      userAgent: req.headers.get('user-agent') ?? '',
      acceptLanguage: req.headers.get('accept-language') ?? undefined,
      asn,
      botScore: bm?.score, // present only with Bot Management (Enterprise)
      verifiedBot: bm?.verifiedBot,
      rateLimited,
      account,
    };

    if (stage === 'conversion') {
      const form = await parseForm(req);
      if (form) {
        signals.form = {
          email: form.email,
          honeypotFilled: Boolean(form.honeypot && form.honeypot.trim()),
          msToSubmit: form.renderedAt ? Date.now() - form.renderedAt : undefined,
        };
        signals.emailAccount = index.byEmail(form.email);
        if (form.turnstile) signals.humanVerified = await verifyTurnstile(form.turnstile, ip, env);
      }
    } else if (await hasClearance(req, ip, env)) {
      signals.humanVerified = true;
    }

    const d = decide(signals, policy);
    console.log(JSON.stringify({ edge_decision: d, ip, asn, ua: signals.userAgent }));
    ctx.waitUntil(sendAlert(d, env));

    if (silentLeadEnabled(req, stage, env)) return silentLeadResponse(req, d, ctx);

    switch (d.action) {
      case 'challenge':
        return env.TURNSTILE_SITE_KEY && env.CLEARANCE_SECRET
          ? challengePage(url.pathname + url.search, env)
          : forward(req, d); // challenge not configured: fail open
      case 'block':
        return new Response(
          `Your request looked automated and was blocked.${env.BLOCK_CONTACT ? ` If you're a person, reach us at ${env.BLOCK_CONTACT}.` : ''}`,
          { status: 403, headers: { 'content-type': 'text/plain; charset=utf-8', 'cache-control': 'no-store' } },
        );
      default: // allow, tag, quarantine: all reach the origin, with headers
        return forward(req, d);
    }
  },
} satisfies ExportedHandler<Env>;
