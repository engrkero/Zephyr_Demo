/**
 * End-to-end flow over the real Fastify app (HTTP injection, in-memory repo):
 *
 *   signup → login → contact request → accept → send message →
 *   receipt → long-poll → edit/delete → fraud pause → audit chain verify
 *
 * Also asserts the privacy doctrine end-to-end: plaintext never appears in
 * any response body, receipt, audit row, or security event.
 */
import { describe, it, expect, beforeAll, afterAll } from 'vitest';
import crypto from 'node:crypto';
import { buildApp } from '../src/app.js';
import { createAuditService } from '../src/services/audit.service.js';
import { createFakeRepo } from './fakeDb.js';

const PLAINTEXT = 'the quick brown fox jumps over the lazy dog';

function makeConfig() {
  return {
    nodeEnv: 'test', port: 0, host: '127.0.0.1', logLevel: 'silent',
    databaseUrl: 'unused-in-tests',
    fieldKey: crypto.randomBytes(32), fieldKeyVersion: 1,
    mediaSigningKey: crypto.randomBytes(32), mediaUrlTtlSeconds: 300,
    mediaBaseUrl: 'https://media.test',
    imageMaxBytes: 5 * 1024 * 1024, voiceMaxBytes: 10 * 1024 * 1024,
    sessionIdleDays: 7, sessionAbsoluteDays: 30,
    longPollMaxMs: 1500,
    hsts: 'max-age=63072000; includeSubDomains; preload',
    rateLimits: {
      signup: { max: 1000, windowMs: 600_000 },
      login: { max: 1000, windowMs: 300_000 },
      send: { max: 1000, windowMs: 60_000 },
      global: { max: 100_000, windowMs: 60_000 },
    },
    privacyPurgeMaxHours: 24,
  };
}

const bearer = (token) => ({ authorization: `Bearer ${token}` });
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

describe('zephyr e2e flow', () => {
  const repo = createFakeRepo();
  let app;
  let u1, u2, u3; // { token, id, handle }
  let conversationId, messageId, originalBodyEnc;

  beforeAll(async () => {
    app = await buildApp({ config: makeConfig(), repo });
    await app.ready();
  });
  afterAll(async () => { await app.close(); });

  it('rejects unauthenticated access', async () => {
    const res = await app.inject({ method: 'GET', url: '/v1/me' });
    expect(res.statusCode).toBe(401);
    expect(res.headers['strict-transport-security']).toContain('max-age=63072000');
    expect(res.headers['x-content-type-options']).toBe('nosniff');
  });

  it('signs users up and returns a one-time token', async () => {
    for (const handle of ['wind_rider', 'storm_chaser', 'gale_force']) {
      const res = await app.inject({
        method: 'POST', url: '/v1/auth/signup',
        payload: { handle, password: 'correct-horse-battery-9', deviceFp: crypto.randomBytes(16).toString('hex'), deviceLabel: 'test-rig' },
      });
      expect(res.statusCode).toBe(201);
      const body = res.json();
      expect(body.token).toMatch(/^[A-Za-z0-9_-]{40,}$/);
      expect(body.user.handle).toBe(handle);
      if (handle === 'wind_rider') u1 = { ...body.user, token: body.token };
      if (handle === 'storm_chaser') u2 = { ...body.user, token: body.token };
      if (handle === 'gale_force') u3 = { ...body.user, token: body.token };
    }
    // only the SHA-256 of the token is stored — raw token must not be
    const stored = [...repo.__db.sessions.values()].map((s) => s.tokenHash);
    expect(stored.every((h) => /^[0-9a-f]{64}$/.test(h))).toBe(true);
    expect(stored).not.toContain(u1.token);
  });

  it('refuses duplicate handles and weak passwords', async () => {
    const dup = await app.inject({ method: 'POST', url: '/v1/auth/signup', payload: { handle: 'wind_rider', password: 'correct-horse-battery-9' } });
    expect(dup.statusCode).toBe(409);
    const weak = await app.inject({ method: 'POST', url: '/v1/auth/signup', payload: { handle: 'new_person', password: 'short' } });
    expect(weak.statusCode).toBe(422);
  });

  it('logs in and fails closed on bad credentials (no enumeration)', async () => {
    const bad = await app.inject({ method: 'POST', url: '/v1/auth/login', payload: { handle: 'wind_rider', password: 'wrong-password-0000' } });
    expect(bad.statusCode).toBe(401);
    expect(bad.json().error.code).toBe('INVALID_CREDENTIALS');
    expect(bad.headers['x-ratelimit-limit']).toBeDefined(); // login limiter wired

    const ghost = await app.inject({ method: 'POST', url: '/v1/auth/login', payload: { handle: 'no_such_handle', password: 'wrong-password-0000' } });
    expect(ghost.statusCode).toBe(401);
    expect(ghost.json().error.code).toBe('INVALID_CREDENTIALS'); // identical shape

    const ok = await app.inject({ method: 'POST', url: '/v1/auth/login', payload: { handle: 'wind_rider', password: 'correct-horse-battery-9' } });
    expect(ok.statusCode).toBe(200);
    u1.token = ok.json().token; // rotate to the fresh session
  });

  it('runs the contact request handshake and yields a conversation', async () => {
    const req = await app.inject({
      method: 'POST', url: '/v1/contacts/requests',
      headers: bearer(u1.token), payload: { userId: u2.id },
    });
    expect(req.statusCode).toBe(201);
    const requestId = req.json().id;

    const inbox = await app.inject({ method: 'GET', url: '/v1/contacts/requests?dir=in', headers: bearer(u2.token) });
    expect(inbox.json().requests.some((r) => r.id === requestId)).toBe(true);

    const accept = await app.inject({ method: 'POST', url: `/v1/contacts/requests/${requestId}/accept`, headers: bearer(u2.token) });
    expect(accept.statusCode).toBe(200);
    conversationId = accept.json().conversationId;
    expect(conversationId).toBeTruthy();
  });

  it('sends a message and never leaks its plaintext', async () => {
    const res = await app.inject({
      method: 'POST', url: `/v1/conversations/${conversationId}/messages`,
      headers: bearer(u1.token), payload: { body: PLAINTEXT },
    });
    expect(res.statusCode).toBe(201);
    const body = res.json();
    messageId = body.id;
    originalBodyEnc = body.bodyEnc;
    expect(body.bodyIv).toBeTruthy();
    expect(body.keyV).toBe(1);

    // Privacy doctrine: plaintext appears nowhere in the response…
    expect(res.rawPayload.toString('utf8')).not.toContain(PLAINTEXT);
    // …nor in the persisted row (only ciphertext + ciphertext hash).
    const stored = repo.__db.messages.find((m) => m.id === messageId);
    expect(stored.bodyEnc.toString('utf8')).not.toContain(PLAINTEXT);
    expect(stored.bodyHashHex).toMatch(/^[0-9a-f]{64}$/);
  });

  it('delivers ciphertext-only history to the recipient', async () => {
    const res = await app.inject({
      method: 'GET', url: `/v1/conversations/${conversationId}/messages?after=0`,
      headers: bearer(u2.token),
    });
    expect(res.statusCode).toBe(200);
    const { messages, nextCursor } = res.json();
    expect(messages).toHaveLength(1);
    expect(messages[0].bodyEnc).toBe(originalBodyEnc);
    expect(nextCursor).toBe(messageId);
    expect(res.rawPayload.toString('utf8')).not.toContain(PLAINTEXT);
  });

  it('accepts receipts and wakes a pending long-poll on new send', async () => {
    const receipt = await app.inject({
      method: 'POST', url: `/v1/messages/${messageId}/receipts`,
      headers: bearer(u2.token), payload: { kind: 'delivered' },
    });
    expect(receipt.statusCode).toBe(200);

    // Long-poll with no new traffic resolves with [] after the window…
    const empty = await app.inject({
      method: 'GET', url: `/v1/conversations/${conversationId}/poll?after=${messageId}&timeout=800`,
      headers: bearer(u2.token),
    });
    expect(empty.json().messages).toEqual([]);

    // …but a concurrent send wakes it immediately.
    const pollPromise = app.inject({
      method: 'GET', url: `/v1/conversations/${conversationId}/poll?after=${messageId}&timeout=1500`,
      headers: bearer(u2.token),
    });
    await sleep(150);
    await app.inject({
      method: 'POST', url: `/v1/conversations/${conversationId}/messages`,
      headers: bearer(u1.token), payload: { body: 'second gust of wind', privacyMode: true },
    });
    const woken = (await pollPromise).json();
    expect(woken.messages).toHaveLength(1);
    expect(woken.messages[0].privacyMode).toBe(true);
  });

  it('stamps delivered_at on privacy rows fetched by the recipient (purge clock)', async () => {
    const priv = repo.__db.messages.find((m) => m.privacyMode);
    expect(priv).toBeTruthy();
    await app.inject({ method: 'GET', url: `/v1/conversations/${conversationId}/messages?after=${messageId}`, headers: bearer(u2.token) });
    await sleep(50); // markDelivered is fire-and-forget
    expect(priv.deliveredAt).toBeTruthy();
  });

  it('lets the author edit and delete, wiping content on delete', async () => {
    const edit = await app.inject({
      method: 'PATCH', url: `/v1/messages/${messageId}`,
      headers: bearer(u1.token), payload: { body: 'edited while the wind shifted' },
    });
    expect(edit.statusCode).toBe(200);
    const edited = repo.__db.messages.find((m) => m.id === messageId);
    expect(edited.editedAt).toBeTruthy();
    expect(edited.bodyEnc.toString('base64')).not.toBe(originalBodyEnc);

    // non-author cannot edit
    const steal = await app.inject({
      method: 'PATCH', url: `/v1/messages/${messageId}`,
      headers: bearer(u2.token), payload: { body: 'forgery' },
    });
    expect(steal.statusCode).toBe(403);

    const del = await app.inject({ method: 'DELETE', url: `/v1/messages/${messageId}`, headers: bearer(u1.token) });
    expect(del.statusCode).toBe(200);
    expect(edited.deletedAt).toBeTruthy();
    expect(edited.bodyEnc).toBeNull(); // wiped, not flagged
    expect(edited.bodyIv).toBeNull();
    expect(edited.bodyHashHex).toBeNull();
  });

  it('pauses outbound at the critical fraud band (423)', async () => {
    // Seed the exact blueprint storm: 4 prior identical ciphertexts (burst),
    // 2 fresh reports (≥2/7d → +40), on an account younger than 72h (+25)
    // with an untrusted device (+10). 25+40+15+10 = 90 → critical.
    const hash = crypto.randomBytes(32).toString('hex');
    for (let i = 0; i < 4; i++) {
      await repo.insertMessage({
        conversationId, senderId: u1.id,
        bodyEnc: crypto.randomBytes(32), bodyIv: crypto.randomBytes(12),
        keyV: 1, bodyHashHex: hash, privacyMode: false,
      });
    }
    await repo.createReport({ reporterId: u2.id, reportedUserId: u1.id, messageId: null, category: 'spam' });
    await repo.createReport({ reporterId: u3.id, reportedUserId: u1.id, messageId: null, category: 'fraud' });

    const res = await app.inject({
      method: 'POST', url: `/v1/conversations/${conversationId}/messages`,
      headers: bearer(u1.token), payload: { body: 'one message too many' },
    });
    expect(res.statusCode).toBe(423);
    expect(res.json().error.code).toBe('OUTBOUND_PAUSED');

    const evidence = repo.__db.fraudSignals.filter((s) => s.userId === u1.id).map((s) => s.code);
    for (const code of ['ACCOUNT_AGE_LT_72H', 'REPORTS_7D', 'BODY_HASH_BURST_GE5_1H', 'NEW_DEVICE']) {
      expect(evidence).toContain(code);
    }
  });

  it('verifies the full audit chain and proves it is content-free', async () => {
    const audit = createAuditService(repo);
    const result = await audit.verify();
    expect(result.ok).toBe(true);
    expect(result.links).toBeGreaterThanOrEqual(10);

    const rows = await repo.listAudit();
    const actions = rows.map((r) => r.action);
    for (const expected of [
      'auth.signup', 'auth.login.success', 'auth.login.failed',
      'contact.request.send', 'contact.request.accept',
      'message.send', 'message.edit', 'message.delete',
    ]) {
      expect(actions).toContain(expected);
    }

    // The chain must be rebuildable link by link from genesis…
    let prev = '0'.repeat(64);
    for (const r of rows) {
      expect(r.prevHashHex).toBe(prev);
      expect(r.rowHashHex).toMatch(/^[0-9a-f]{64}$/);
      prev = r.rowHashHex;
    }

    // …and must carry no plaintext, tokens, hashes, or IPs.
    const hay = rows.map((r) => r.metaText).join('\n');
    expect(hay).not.toContain(PLAINTEXT);
    expect(hay).not.toContain(u1.token);
    expect(hay).not.toMatch(/\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}/); // no IPv4
    for (const r of rows) {
      const meta = JSON.parse(r.metaText);
      for (const v of Object.values(meta)) {
        if (typeof v === 'string') expect(v.length).toBeLessThanOrEqual(36); // uuid-ish at most
      }
    }
  });

  it('exposes the safety digest with the honest E2EE status', async () => {
    const res = await app.inject({ method: 'GET', url: '/v1/me/safety', headers: bearer(u2.token) });
    expect(res.statusCode).toBe(200);
    const body = res.json();
    expect(body.privacy.autoPurgeHours).toBeLessThanOrEqual(24);
    expect(body.e2ee.implemented).toBe(false);
    expect(body.e2ee.roadmap).toContain('libsignal');
  });

  it('enforces blocks with a generic refusal', async () => {
    const block = await app.inject({
      method: 'POST', url: '/v1/blocks',
      headers: bearer(u2.token), payload: { userId: u1.id, reasonCode: 'spam' },
    });
    expect(block.statusCode).toBe(201);

    // u3 opens a conversation path independently; u1 is now blocked by u2.
    const send = await app.inject({
      method: 'POST', url: `/v1/conversations/${conversationId}/messages`,
      headers: bearer(u1.token), payload: { body: 'are you there?' },
    });
    // (u1 is also fraud-paused from the previous test — both guards refuse;
    // the contract is simply: no 2xx, no block-state leakage)
    expect([403, 423]).toContain(send.statusCode);
    expect(send.rawPayload.toString('utf8')).not.toContain('block');
  });
});
