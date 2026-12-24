# Edge bot defense that knows your funnel

[![CI](https://github.com/cajacobs198-lang/edge-bot-defense/actions/workflows/ci.yml/badge.svg)](https://github.com/cajacobs198-lang/edge-bot-defense/actions/workflows/ci.yml)

A Cloudflare Worker that sits in front of a B2B marketing site. It keeps bots out
of the CRM, trials and pricing pages without blocking the buyers the go-to-market
team is trying to reach.

**Reject junk without revealing the security decision.** Optional silent lead
intake gives legitimate, quarantined and blocked form submissions the same
`202 Accepted` response. The CRM receives legitimate and reviewable leads;
high-confidence junk never reaches it. Risk scores and detection reasons remain
internal.

## Key capabilities

- Funnel-aware policies for conversion, pricing, content and integration routes.
- Target-account protection and Slack alerts for suspicious activity involving buyers.
- Silent lead intake with uniform public receipts and internal-only diagnostics.
- Quarantine routing, Turnstile verification and shadow-mode calibration.

## The problem

Bot traffic costs a B2B company in three ways: fake signups burn trial credits,
junk form fills pollute the CRM and lead scoring, and scrapers copy pricing.
Standard bot defense fixes that and creates new problems for go-to-market:

- **It breaks the stack.** Webhooks from HubSpot, Stripe or Clay come from
  datacenter IPs with non-browser user agents, so a bot filter blocks them and
  lead routing breaks without anyone noticing.
- **It blocks the best prospects.** A successful outbound campaign sends a burst
  of visitors from one enterprise's shared office IP, which looks exactly like a
  bot.
- **It fails without a trace.** A dropped demo request from a target account never
  shows up anywhere. The pipeline just quietly shrinks.

## The approach

Most bot tools treat every URL and every visitor the same. This one asks two more
questions:

1. **Where in the funnel is this request?** A webhook, a demo-form submission, a
   pricing-page view and a blog read each get different rules.
2. **Is this one of our target accounts?** Traffic from a target account's own
   network gets more trust, can never be dropped, and raises an alert when it hits
   friction.

The other key decision: on lead forms, a suspicious submission is **quarantined,
not blocked**. It still reaches the CRM, flagged for review. A false positive then
costs a few minutes of someone's time instead of a lost deal.

Each decision explains itself. Here is what the origin receives when a target
account's password manager autofills the hidden honeypot field on a demo form:

```
x-edge-stage:         conversion
x-edge-action:        quarantine
x-edge-lead-quality:  review
x-edge-risk:          30
x-edge-account:       acme.com
x-edge-account-tier:  1
x-edge-reasons:       +60 honeypot field filled; -30 target account Acme Corp (tier 1, via ip_range)
```

An anonymous datacenter bot doing the same thing scores 100 and is blocked (403
by default, or a generic receipt on a silent lead endpoint). The Acme submission
reaches the CRM marked for review, and a Slack alert goes out so someone can
follow up fast.

## How it decides

```
request ──► stage (routes in src/policy.ts)
              │
              ├─ integration (webhooks) ──► allow; bot checks skipped
              │
              └─ conversion / high_intent / content
                    │
                    ├─ signals: bot score, user agent, datacenter ASN, rate limit,
                    │           honeypot, time-to-submit, disposable email, Turnstile
                    ├─ target-account match: IP range / ASN / reverse-IP / email domain
                    │
                    └─► risk 0–100 ─► action by stage thresholds ─► target-account cap
```

| Action | What happens | Visitor sees |
|---|---|---|
| `allow` | forwarded | nothing |
| `tag` | forwarded with risk headers | nothing |
| `quarantine` | forwarded, `x-edge-lead-quality: review`; the CRM routes it to review, not straight into sequences | nothing |
| `challenge` | Turnstile page, then a 12-hour clearance cookie tied to their IP | one click |
| `block` | not forwarded | block message, or generic receipt on a configured silent lead endpoint |

**GTM rules built into the engine** (`src/engine.ts`):

- **Webhooks always pass.** HubSpot, Stripe, Clay and Segment send from servers and
  look like bots. Bot-scoring them silently breaks your pipelines, so the origin
  verifies their signatures instead.
- **Form posts get quarantined, not blocked.** Unless the bot signals are
  overwhelming, a suspicious form post still lands, flagged for review. A false
  positive then costs a few minutes of review, not a lost lead.
- **Target accounts on their own network are capped.** They're never blocked, and
  their form posts are never dropped. A burst from a corporate NAT right after a
  campaign gets tagged, not challenged.
- **A typed email domain earns no trust.** A bot can type `@acme.com`. An email
  match only triggers an alert so someone can rescue a real buyer.
- **Honeypot from a target account means review.** Password managers sometimes
  autofill hidden fields. From a target account's network that goes to review with
  an alert, never a block.
- **Every friction event on a target account sends a Slack alert,** deduplicated
  per account, stage and day. This is the feedback loop that keeps it from quietly
  costing you pipeline.

## Silent lead intake: conceal the outcome of bot screening

On explicitly configured lead-form POST endpoints, enforce mode can return the
same public receipt for a clean submission, a quarantined submission and a
high-confidence bot block. Explicit rejection responses give automated callers
feedback about the screening decision. A uniform receipt removes that direct
feedback without sacrificing internal visibility.

| Classification | Public response | Internal disposition |
|---|---|---|
| Legitimate / tagged | 202 Accepted | Forwarded for normal processing |
| Suspicious | 202 Accepted | Forwarded with review flag |
| High-confidence junk | 202 Accepted | Blocked before reaching the origin |

For successful origin delivery or an intentional block, the edge returns:

```http
HTTP/1.1 202 Accepted
Content-Type: application/json
Cache-Control: no-store

{"message":"Submission received."}
```

- **Allow / tag:** the origin receives the request with normal routing headers.
- **Quarantine:** the origin receives the request with `x-edge-lead-quality: review`.
  The CRM must retain it for review and suppress automatic sequences.
- **Block:** the edge records its decision but does not forward the junk or
  retain the form payload. The public receipt does not disclose the block.

The edge generates the receipt itself rather than relaying origin bodies,
headers, cookies or redirects. For forwarded requests it waits for a 2xx origin
response; non-2xx responses and fetch errors produce a generic 503 and internal
delivery-failure log. This avoids pretending a real submission was received
during an outage. The origin must return 2xx only after it has accepted the
submission; redirects and synchronous form-validation responses are not
supported by this receipt contract.

Enable only after the form UI can consume the JSON receipt and the origin
implements the routing and acceptance contract. In `wrangler.toml`:

```toml
[vars]
POLICY_MODE = "enforce"
SILENT_LEAD_PATHS = "/demo,/contact,/api/leads"
```

Merge these settings into the existing `[vars]` section rather than adding a second one.

Paths are exact matches (query strings do not affect the match), must already
be classified as conversion POSTs, and take effect only in enforce mode.
Leave this setting unset to retain existing behavior. Do not use it for
authentication, account creation, trials, payments, or workflows requiring a
specific synchronous result. Shadow mode and other routes are unchanged.

This is response normalization, not a guarantee of indistinguishability:
origin latency, outages, follow-up messages and other downstream effects can
still reveal differences. It does not implement a durable asynchronous queue.

## Headers your origin and CRM receive

Any `x-edge-*` header sent by the client is stripped first, so these can't be
spoofed:

```
x-edge-stage          conversion | high_intent | content | integration
x-edge-risk           0–100
x-edge-action         what the edge did
x-edge-would-be       what enforce mode would do (differs in shadow mode)
x-edge-lead-quality   good | review | junk          (conversion only)
x-edge-account        acme.com                      (when matched)
x-edge-account-tier   1 | 2 | 3
x-edge-account-via    ip_range | asn | reverse_ip | email_domain
x-edge-reasons        "+60 honeypot field filled; -30 target account Acme Corp ..."
```

Have your form handler copy these onto the lead record (hidden fields or a
webhook to the CRM). That unlocks:

- **Routing:** `lead-quality=review` goes to a review queue instead of auto-enrolling
  in sequences, and `junk` is never created.
- **Speed-to-lead:** `account-tier=1` alerts the account owner immediately.
- **Reporting:** compare conversion rates by `risk` band to see what the filter
  costs and saves.

## Setup

```bash
npm install
npm test
```

1. **Routes:** edit `routes` in `src/policy.ts` to match your form endpoints,
   pricing pages and webhook paths. Anything you leave out is treated as `content`.
2. **Forms:** add three fields to each lead form:
   - a hidden honeypot input named `website`, styled off-screen
   - `_rendered_at`, set to `Date.now()` by page JS
   - a Turnstile widget, if you use one
   Field names are in `FORM_FIELDS` in `src/worker.ts`.
3. **Target accounts:** export your target account list from the CRM as
   `data/target-accounts.json` (see the sample), then `npm run sync-accounts`.
   Run the export nightly, for example a scheduled job that pulls Salesforce or
   HubSpot accounts where `target_tier` is set. IP ranges and ASNs are the strongest
   signal. Big enterprises often own theirs (look them up in a WHOIS or ASN
   database), and your reverse-IP provider's history shows the rest.
4. **Cloudflare:** create a KV namespace, put its ID in `wrangler.toml`, set your
   route, then add secrets:
   ```bash
   npx wrangler secret put TURNSTILE_SITE_KEY
   npx wrangler secret put TURNSTILE_SECRET
   npx wrangler secret put CLEARANCE_SECRET
   npx wrangler secret put ALERT_WEBHOOK_URL
   ```
   Reverse-IP (`REVERSE_IP_URL`, `REVERSE_IP_KEY`) is optional. Calls run only on
   conversion and high-intent pages, are cached for 7 days and time out after 300ms.
   Adjust the response parsing in `reverseIpDomain()` to fit your provider.
5. `npm run deploy`

## Rollout

1. **Shadow mode (2–4 weeks).** The default. Nothing is blocked, every decision is
   logged with `would-be`, and target-account alerts still fire. Check:
   - Which target accounts would have been challenged or quarantined, and why?
   - What share of the eventual `junk` would actually have converted? Join on email
     in the CRM.
   - Are any webhook or integration paths missing from `routes`?
2. **Tune.** Adjust `thresholds`, `tierDiscount` and the signal weights in
   `decide()`. Every weight shows up in `x-edge-reasons`, so you can trace why any
   request scored the way it did.
3. **Enforce in steps.** Set `POLICY_MODE = "enforce"`. Start with `content` and
   `high_intent` only (raise the `conversion` thresholds to 101 at first), then
   enable conversion.
4. **Enable silent lead intake selectively.** Confirm the form UI accepts the JSON
   receipt, the origin returns 2xx only after acceptance, and the CRM routes review
   leads away from automation. Configure `SILENT_LEAD_PATHS` only for those endpoints.
5. **Keep watching the alerts.** A rising number of target-account friction alerts
   after a campaign means something needs tuning.

## Limits

- **Bot score** (`cf.botManagement.score`) comes only with Cloudflare Enterprise
  Bot Management. Without it, the engine falls back to its other signals, which
  catch basic and mid-level bots but not a well-built headless browser on a
  residential proxy. Turnstile is the backstop.
- **`_rendered_at` is set by the client,** so a determined bot can fake it. Sign it
  server-side if that matters to you.
- **Blocking happens per request.** The engine has no memory of an IP's history
  beyond the rate limiter. Add a Durable Object if you need reputation over time.
- **It hasn't run against live traffic.** The tests and the CI dry-run build cover
  the logic and the config, but thresholds and signal weights are starting points.
  Shadow mode is how you calibrate them for your own site.

## Testing

```bash
npm test          # engine scenarios, account matching, Worker end to end
npm run typecheck # tsc against the Workers runtime types
npm run build     # wrangler dry-run: bundles and validates wrangler.toml
```

The Worker tests run the real handler with KV, the rate limiter, Turnstile and the
origin mocked. They cover header stripping, alert deduplication, shadow versus
enforce mode, the challenge flow (including cookie replay from another IP and
an open-redirect attempt), and silent lead receipt parity, delivery failures,
and route isolation. CI runs all three commands on every push.

## Files

```
src/engine.ts       decision logic (pure, portable to other edge platforms)
src/accounts.ts     target-account matching: CIDR v4/v6, ASN, domains
src/policy.ts       routes, thresholds, ASN and email-domain lists
src/worker.ts       Cloudflare adapter: signals, challenge, headers, alerts, silent receipts
test/               engine, account and Worker tests
data/               sample target-account list
```

## License

MIT
