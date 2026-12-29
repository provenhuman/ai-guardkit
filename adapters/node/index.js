'use strict';

/**
 * Thin zero-dependency Node.js adapters for GuardKit (Gap G4).
 *
 * Supports:
 * - Behind `guardkit-proxy` (recommended): reads authoritative `X-Guard-*` headers.
 * - Standalone fallback (`trustProxy: false`): mirrors `guardkit-core` header scoring.
 *
 * Exports:
 * - parseGuardHeaders(headers, method, opts)
 * - inspectLocal(headers, method)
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

function inspectLocal(headers, method = 'GET') {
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
    tlsBrowser: null,
    agent: null,
    proto: null,
    unknowns: ['tls_unterminated', 'js_unobserved', 'timing_insufficient'],
    shadow: false,
    isVerifiedAgent: false,
    source: 'local',
  };
}

function parseGuardHeaders(headers, method = 'GET', { trustProxy = true } = {}) {
  if (trustProxy) {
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
        tlsBrowser: tlsRaw === undefined ? null : String(tlsRaw).toLowerCase() === 'true',
        agent,
        proto: ciGet(headers, 'x-guard-proto') || null,
        unknowns,
        shadow,
        isVerifiedAgent: Boolean(agent && String(agent).startsWith('verified:')),
        source: 'proxy',
      };
    }
  }
  return inspectLocal(headers, method);
}

function expressMiddleware({ trustProxy = true, blockActions = ['block'], honorShadow = true } = {}) {
  const blocked = new Set(blockActions);
  return function guardkitExpress(req, res, next) {
    const ctx = parseGuardHeaders(req.headers, req.method, { trustProxy });
    req.guardkit = ctx;
    if (blocked.has(ctx.action) && !(honorShadow && ctx.source === 'proxy' && ctx.shadow)) {
      res.statusCode = 403;
      res.setHeader('Content-Type', 'text/plain; charset=utf-8');
      res.setHeader('Cache-Control', 'no-store');
      res.end('Forbidden');
      return;
    }
    next();
  };
}

function fastifyHook({ trustProxy = true, blockActions = ['block'], honorShadow = true } = {}) {
  const blocked = new Set(blockActions);
  return async function guardkitFastifyOnRequest(request, reply) {
    const ctx = parseGuardHeaders(request.headers, request.method, { trustProxy });
    request.guardkit = ctx;
    if (blocked.has(ctx.action) && !(honorShadow && ctx.source === 'proxy' && ctx.shadow)) {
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
