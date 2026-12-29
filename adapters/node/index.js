'use strict';

const crypto = require('node:crypto');

/**
 * Thin zero-dependency Node.js adapters for AI GuardKit.
 *
 * Supports:
 * - Behind `guardkit-proxy` (recommended): reads authoritative `X-Guard-*` headers
 *   (optionally verified via constant-time `originToken` matching `proxy.origin_token`).
 * - Standalone fallback (`trustProxy: false`): mirrors `guardkit-core` header scoring.
 *
 * Exports:
 * - parseGuardHeaders(headers, method, opts)
 * - inspectLocal(headers, method, opts)
 * - expressMiddleware(opts)   -> Express / Connect middleware (attaches `req.guardkit`)
 * - fastifyHook(opts)         -> Fastify `onRequest` hook (attaches `request.guardkit`)
 */

const UA_PATTERNS = [
  'headless',
  'phantomjs',
  'curl/',
  'python-requests',
  'go-http',
  'libwww',
  'bot',
  'httpie',
  'wget/',
  'sqlmap',
  'nikto',
  'nuclei',
  'ffuf',
  'feroxbuster',
  'gobuster',
  'dirsearch',
  'wpscan',
  'zgrab',
  'httpx',
];

function ciGet(headers, name) {
  if (!headers) return undefined;
  const target = name.toLowerCase();
  if (Object.prototype.hasOwnProperty.call(headers, target)) {
    return headers[target];
  }
  for (const [k, v] of Object.entries(headers)) {
    if (k.toLowerCase() === target) return v;
  }
  return undefined;
}

function verifyOriginToken(headers, expected) {
  const got = ciGet(headers, 'x-guard-origin-token');
  if (typeof got !== 'string' || !expected) return false;
  const a = Buffer.from(got, 'utf8');
  const b = Buffer.from(String(expected), 'utf8');
  if (a.length !== b.length) return false;
  return crypto.timingSafeEqual(a, b);
}

function isVerifiedAgentHeader(agent) {
  if (typeof agent !== 'string') return false;
  return (
    (agent.startsWith('verified:') && agent.length > 'verified:'.length) ||
    (agent.startsWith('web-bot-auth:') && agent.length > 'web-bot-auth:'.length)
  );
}

function inspectLocal(headers, method = 'GET', { originVerified = false } = {}) {
  let score = 0;
  const ua = String(ciGet(headers, 'user-agent') || '').toLowerCase();
  if (UA_PATTERNS.some((p) => ua.includes(p))) score += 25;
  if (ciGet(headers, 'accept-language') === undefined) score += 15;
  const hasSec = Object.keys(headers || {}).some((k) => k.toLowerCase().startsWith('sec-fetch-'));
  if (!hasSec && String(method).toUpperCase() === 'GET') score += 20;
  score = Math.min(score, 100);

  let action = 'allow';
  if (score >= 90) action = 'block';
  else if (score >= 75) action = 'trap';
  else if (score >= 60) action = 'challenge';
  else if (score >= 40) action = 'tarpit';
  else if (score >= 20) action = 'warn';

  return {
    score,
    action,
    ja4: null,
    ja4h: null,
    h2fp: null,
    tlsBrowser: null,
    agent: null,
    payment: null,
    paymentStatus: null,
    proto: null,
    unknowns: ['tls_unterminated', 'js_unobserved', 'timing_insufficient'],
    shadow: false,
    originVerified,
    isVerifiedAgent: false,
    source: 'local',
  };
}

function parseGuardHeaders(
  headers,
  method = 'GET',
  { trustProxy = true, originToken = null } = {}
) {
  let originVerified = false;
  let canTrust = trustProxy;
  if (originToken !== null && originToken !== undefined) {
    originVerified = verifyOriginToken(headers, originToken);
    if (!originVerified) canTrust = false;
  }

  if (canTrust) {
    const rawAction = ciGet(headers, 'x-guard-action');
    const rawScore = ciGet(headers, 'x-guard-score');
    if (rawAction !== undefined && rawScore !== undefined) {
      const parsed = Number.parseInt(String(rawScore), 10);
      const score = Number.isFinite(parsed) ? Math.max(0, Math.min(100, parsed)) : 0;
      const tlsRaw = ciGet(headers, 'x-guard-tls-browser');
      const agent = ciGet(headers, 'x-guard-agent') || null;
      const unkRaw = String(ciGet(headers, 'x-guard-unknowns') || '');
      const unknowns = unkRaw
        .split(',')
        .map((s) => s.trim())
        .filter(Boolean);
      const shadow = String(ciGet(headers, 'x-guard-shadow') || '').trim().toLowerCase() === 'true';
      return {
        score,
        action: String(rawAction).trim().toLowerCase(),
        ja4: ciGet(headers, 'x-guard-ja4') || null,
        ja4h: ciGet(headers, 'x-guard-ja4h') || null,
        h2fp: ciGet(headers, 'x-guard-h2fp') || null,
        tlsBrowser: tlsRaw === undefined ? null : String(tlsRaw).toLowerCase() === 'true',
        agent,
        payment: ciGet(headers, 'x-guard-payment') || null,
        paymentStatus: ciGet(headers, 'x-guard-payment-status') || null,
        proto: ciGet(headers, 'x-guard-proto') || null,
        unknowns,
        shadow,
        originVerified,
        isVerifiedAgent: isVerifiedAgentHeader(agent),
        source: 'proxy',
      };
    }
  }
  return inspectLocal(headers, method, { originVerified });
}

function expressMiddleware({
  trustProxy = true,
  originToken = null,
  blockActions = ['block'],
  honorShadow = true,
} = {}) {
  const blocked = new Set(blockActions);
  return function guardkitExpress(req, res, next) {
    const ctx = parseGuardHeaders(req.headers, req.method, { trustProxy, originToken });
    req.guardkit = ctx;
    const tokenFailed = originToken !== null && originToken !== undefined && !ctx.originVerified;
    if (
      tokenFailed ||
      (blocked.has(ctx.action) && !(honorShadow && ctx.source === 'proxy' && ctx.shadow))
    ) {
      res.statusCode = 403;
      res.setHeader('Content-Type', 'text/plain; charset=utf-8');
      res.setHeader('Cache-Control', 'no-store');
      res.end('Forbidden');
      return;
    }
    next();
  };
}

function fastifyHook({
  trustProxy = true,
  originToken = null,
  blockActions = ['block'],
  honorShadow = true,
} = {}) {
  const blocked = new Set(blockActions);
  return async function guardkitFastifyOnRequest(request, reply) {
    const ctx = parseGuardHeaders(request.headers, request.method, { trustProxy, originToken });
    request.guardkit = ctx;
    const tokenFailed = originToken !== null && originToken !== undefined && !ctx.originVerified;
    if (
      tokenFailed ||
      (blocked.has(ctx.action) && !(honorShadow && ctx.source === 'proxy' && ctx.shadow))
    ) {
      reply.code(403).type('text/plain; charset=utf-8').header('Cache-Control', 'no-store').send('Forbidden');
      return reply;
    }
  };
}

module.exports = {
  parseGuardHeaders,
  inspectLocal,
  expressMiddleware,
  fastifyHook,
};
