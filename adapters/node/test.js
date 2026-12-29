'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const { parseGuardHeaders, expressMiddleware, fastifyHook } = require('./index');

test('parses authoritative guardkit-proxy headers', () => {
  const ctx = parseGuardHeaders({
    'x-guard-score': '0',
    'x-guard-action': 'allow',
    'x-guard-ja4': 't13d1516h2_8daaf6152771_e5627efa2ab1',
    'x-guard-tls-browser': 'true',
    'x-guard-agent': 'verified:m-01',
    'x-guard-proto': 'h2',
  });
  assert.equal(ctx.source, 'proxy');
  assert.equal(ctx.score, 0);
  assert.equal(ctx.tlsBrowser, true);
  assert.equal(ctx.isVerifiedAgent, true);
  assert.equal(ctx.proto, 'h2');
});

test('falls back to local scoring when trustProxy=false', () => {
  const ctx = parseGuardHeaders({ 'user-agent': 'curl/8.4.0' }, 'GET', { trustProxy: false });
  assert.equal(ctx.source, 'local');
  assert.equal(ctx.score, 60);
  assert.equal(ctx.action, 'challenge');
});

test('expressMiddleware attaches req.guardkit and enforces block', () => {
  const mw = expressMiddleware();
  let nextCalled = false;
  const reqOk = { method: 'GET', headers: { 'x-guard-score': '15', 'x-guard-action': 'allow' } };
  const resOk = { setHeader() {}, end() {} };
  mw(reqOk, resOk, () => {
    nextCalled = true;
  });
  assert.equal(nextCalled, true);
  assert.equal(reqOk.guardkit.score, 15);

  let endedBody = null;
  const reqBad = { method: 'GET', headers: { 'x-guard-score': '95', 'x-guard-action': 'block' } };
  const resBad = {
    statusCode: 200,
    setHeader() {},
    end(b) {
      endedBody = b;
    },
  };
  mw(reqBad, resBad, () => {
    assert.fail('next should not be called on block');
  });
  assert.equal(resBad.statusCode, 403);
  assert.equal(endedBody, 'Forbidden');
});

test('fastifyHook attaches request.guardkit and enforces block', async () => {
  const hook = fastifyHook();
  let sentCode = null;
  const reply = {
    code(c) {
      sentCode = c;
      return this;
    },
    type() {
      return this;
    },
    header() {
      return this;
    },
    send() {
      return this;
    },
  };
  const req = { method: 'GET', headers: { 'x-guard-score': '90', 'x-guard-action': 'block' } };
  await hook(req, reply);
  assert.equal(req.guardkit.action, 'block');
  assert.equal(sentCode, 403);
});

test('shadow mode parity and trust boundary across Express and Fastify', async () => {
  const spoof = parseGuardHeaders(
    { 'user-agent': 'curl/8.4.0', 'x-guard-action': 'block', 'x-guard-score': '95', 'x-guard-shadow': 'true' },
    'GET',
    { trustProxy: false }
  );
  assert.equal(spoof.source, 'local');
  assert.equal(spoof.shadow, false);

  const ordinary = { 'x-guard-score': '10', 'x-guard-action': 'allow' };
  const shadowBlock = { 'x-guard-score': '95', 'x-guard-action': 'block', 'x-guard-shadow': 'true' };
  const enforceBlock = { 'x-guard-score': '95', 'x-guard-action': 'block', 'x-guard-shadow': 'false' };

  const expressStatus = (headers, honorShadow = true) => {
    const res = { statusCode: 0, setHeader() {}, end() {} };
    expressMiddleware({ honorShadow })({ headers, method: 'GET' }, res, () => {
      res.statusCode = 200;
    });
    return res.statusCode;
  };
  assert.deepEqual(
    [
      expressStatus(ordinary),
      expressStatus(shadowBlock),
      expressStatus(enforceBlock),
      expressStatus(shadowBlock, false),
    ],
    [200, 200, 403, 403]
  );

  const fastifyStatus = async (headers, honorShadow = true) => {
    const reply = {
      statusCode: 200,
      code(c) { this.statusCode = c; return this; },
      type() { return this; },
      header() { return this; },
      send() { return this; },
    };
    await fastifyHook({ honorShadow })({ headers, method: 'GET' }, reply);
    return reply.statusCode;
  };
  assert.deepEqual(
    await Promise.all([
      fastifyStatus(ordinary),
      fastifyStatus(shadowBlock),
      fastifyStatus(enforceBlock),
      fastifyStatus(shadowBlock, false),
    ]),
    [200, 200, 403, 403]
  );
});

test('originToken fail-closed and extended ja4h/h2fp/web-bot-auth headers', () => {
  const hdrs = {
    'x-guard-origin-token': 'secret-tok',
    'x-guard-score': '0',
    'x-guard-action': 'allow',
    'x-guard-ja4h': 'ge11nn05enus_abc',
    'x-guard-h2fp': 'h2_123456789abc',
    'x-guard-agent': 'web-bot-auth:crawler-a',
    'x-guard-payment': 'paid:0xabc',
    'x-guard-payment-status': 'settled',
  };
  const ctx = parseGuardHeaders(hdrs, 'GET', { originToken: 'secret-tok' });
  assert.equal(ctx.originVerified, true);
  assert.equal(ctx.source, 'proxy');
  assert.equal(ctx.isVerifiedAgent, true);
  assert.equal(ctx.ja4h, 'ge11nn05enus_abc');
  assert.equal(ctx.h2fp, 'h2_123456789abc');
  assert.equal(ctx.paymentStatus, 'settled');

  const forged = parseGuardHeaders(
    { ...hdrs, 'x-guard-origin-token': 'bad-tok' },
    'GET',
    { originToken: 'secret-tok' }
  );
  assert.equal(forged.originVerified, false);
  assert.equal(forged.source, 'local');
  assert.equal(forged.isVerifiedAgent, false);

  const resBad = { statusCode: 200, setHeader() {}, end() {} };
  expressMiddleware({ originToken: 'secret-tok' })(
    { headers: { 'x-guard-action': 'allow', 'x-guard-score': '0' }, method: 'GET' },
    resBad,
    () => {
      assert.fail('next must not be called on missing origin token');
    }
  );
  assert.equal(resBad.statusCode, 403);
});
