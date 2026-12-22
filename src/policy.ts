// Default policy. Edit routes to match your site's funnel; tune thresholds
// using shadow-mode logs before switching to enforce.

import type { Policy } from './engine.ts';

export const defaultPolicy: Policy = {
  mode: 'shadow',

  routes: [
    // Integrations: webhooks and callbacks from your GTM stack. Never bot-scored.
    { prefix: '/webhooks/', stage: 'integration' },
    { prefix: '/api/hooks/', stage: 'integration' },

    // Conversion points: form posts that create leads, trials or accounts.
    { prefix: '/demo', stage: 'conversion', methods: ['POST'] },
    { prefix: '/signup', stage: 'conversion', methods: ['POST'] },
    { prefix: '/trial', stage: 'conversion', methods: ['POST'] },
    { prefix: '/contact', stage: 'conversion', methods: ['POST'] },
    { prefix: '/api/leads', stage: 'conversion', methods: ['POST'] },

    // High-intent pages: what buyers read and competitors scrape.
    { prefix: '/pricing', stage: 'high_intent' },
    { prefix: '/demo', stage: 'high_intent', methods: ['GET'] },
    { prefix: '/signup', stage: 'high_intent', methods: ['GET'] },
    { prefix: '/compare', stage: 'high_intent' },
    { prefix: '/customers', stage: 'high_intent' },

    // Everything else defaults to 'content'.
  ],

  // Common cloud/hosting ASNs. Real buyers rarely browse from these, but VPNs,
  // corporate proxies and AI agents do, so this is a nudge, not a verdict.
  datacenterAsns: [
    16509, 14618, // AWS
    15169, 396982, // Google / Google Cloud
    8075, // Microsoft / Azure
    14061, // DigitalOcean
    16276, // OVH
    24940, // Hetzner
    63949, // Linode / Akamai
    20473, // Vultr
  ],

  // Starter lists. Replace with a maintained list (e.g. the open-source
  // disposable-email-domains project) synced into KV.
  disposableEmailDomains: [
    'mailinator.com', 'guerrillamail.com', '10minutemail.com', 'tempmail.com',
    'temp-mail.org', 'yopmail.com', 'trashmail.com', 'sharklasers.com',
  ],
  freeEmailDomains: [
    'gmail.com', 'yahoo.com', 'outlook.com', 'hotmail.com', 'icloud.com',
    'aol.com', 'proton.me', 'protonmail.com', 'gmx.com',
  ],

  minMsToSubmit: 2500,

  thresholds: {
    // Forms: prefer quarantine (accept, flag for review) over blocking.
    conversion: { tag: 25, quarantine: 50, block: 85 },
    high_intent: { tag: 25, challenge: 60, block: 90 },
    content: { tag: 30, challenge: 70, block: 90 },
  },

  tierDiscount: { 1: 30, 2: 20, 3: 10 },

  accountCap: {
    conversion: 'quarantine', // a target account's form post is never dropped
    high_intent: 'challenge',
    content: 'challenge',
  },
};
