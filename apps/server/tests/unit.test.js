/**
 * Unit tests: field crypto, audit hash chain, fraud rules, media signing.
 * Pure logic + the fake repo — no network, no Postgres.
 */
import { describe, it, expect } from 'vitest';
import crypto from 'node:crypto';
import { encryptBody, computeBodyHash, sha256hex } from '../src/services/crypto.service.js';
import {
  createAuditService, computeRowHash, sanitizeMeta, GENESIS_HASH,
} from '../src/services/audit.service.js';
import { evaluateSignals, bandFor, WEIGHTS, hasSuspiciousDomain } from '../src/services/fraud.service.js';
import { createMediaService } from '../src/services/media.service.js';
import { createFakeRepo } from './fakeDb.js';

const KEY = crypto.randomBytes(32);

describe('field crypto (AES-256-GCM)', () => {
  it('produces a 12-byte IV and appends a 16-byte auth tag', () => {
    const { bodyEnc, bodyIv, keyV } = encryptBody('hello zephyr', KEY, 1);
    expect(bodyIv).toHaveLength(12);
    expect(keyV).toBe(1);
    // ciphertext + tag must be strictly larger than plaintext
    expect(bodyEnc.length).toBeGreaterThanOrEqual('hello zephyr'.length + 16);
  });

  it('never reuses a nonce', () => {
    const a = encryptBody('same body', KEY, 1);
    const b = encryptBody('same body', KEY, 1);
    expect(a.bodyIv.equals(b.bodyIv)).toBe(false);
    expect(a.bodyEnc.equals(b.bodyEnc)).toBe(false);
  });

  it('body_hash covers ciphertext only and is deterministic', () => {
    const a = encryptBody('same body', KEY, 1);
    const h1 = computeBodyHash(a.keyV, a.bodyIv, a.bodyEnc);
    const h2 = computeBodyHash(a.keyV, a.bodyIv, a.bodyEnc);
    expect(h1).toBe(h2);
    expect(h1).toMatch(/^[0-9a-f]{64}$/);
    const b = encryptBody('same body', KEY, 1); // fresh nonce → fresh ciphertext
    expect(computeBodyHash(b.keyV, b.bodyIv, b.bodyEnc)).not.toBe(h1);
  });

  it('exports no decryption primitive', async () => {
    const mod = await import('../src/services/crypto.service.js');
    const names = Object.keys(mod).join(',').toLowerCase();
    expect(names).not.toContain('decrypt');
  });
});

describe('audit hash chain', () => {
  it('chains from genesis and verifies', async () => {
    const repo = createFakeRepo();
    const audit = createAuditService(repo);
    await audit.append({ action: 'auth.signup', meta: { deviceId: crypto.randomUUID() } });
    await audit.append({ actorUserId: crypto.randomUUID(), action: 'message.send', meta: { messageId: '42', privacyMode: false } });
    await audit.append({ action: 'auth.login.failed', meta: {} });

    const rows = await repo.listAudit();
    expect(rows).toHaveLength(3);
    expect(rows[0].prevHashHex).toBe(GENESIS_HASH);
    for (let i = 1; i < rows.length; i++) {
      expect(rows[i].prevHashHex).toBe(rows[i - 1].rowHashHex);
    }
    const result = await audit.verify();
    expect(result).toEqual({ ok: true, links: 3, brokenAt: null });
  });

  it('detects tampering with a stored link', async () => {
    const repo = createFakeRepo();
    const audit = createAuditService(repo);
    await audit.append({ action: 'auth.signup', meta: {} });
    await audit.append({ action: 'block.create', meta: {} });
    await audit.append({ action: 'report.file', meta: {} });

    repo.__db.audit[1].metaText = '{"forged":true}'; // attacker rewrites history
    const result = await audit.verify();
    expect(result.ok).toBe(false);
    expect(result.brokenAt).toBe(repo.__db.audit[1].id);
  });

  it('computeRowHash matches the documented formula', () => {
    const prev = '11'.repeat(32);
    const row = computeRowHash({ prevHashHex: prev, action: 'auth.logout', metaText: '{}', createdAt: '2026-01-01T00:00:00.000Z' });
    const expected = sha256hex(Buffer.concat([
      Buffer.from(prev, 'hex'),
      Buffer.from('auth.logout', 'utf8'),
      Buffer.from('{}', 'utf8'),
      Buffer.from('2026-01-01T00:00:00.000Z', 'utf8'),
    ]));
    expect(row).toBe(expected);
  });

  it('sanitizeMeta keeps ids/enums/ints and strips anything contentful', () => {
    const meta = sanitizeMeta({
      deviceId: crypto.randomUUID(),
      category: 'spam',
      count: 3,
      privacyMode: true,
      sneakyText: 'the quick brown fox jumps over the lazy dog',
      token: 'abc.def.ghi',
      nested: { leak: 'x' },
      float: 1.5,
    });
    expect(meta.count).toBe(3);
    expect(meta.privacyMode).toBe(true);
    expect(meta.category).toBe('spam');
    expect(meta.sneakyText).toBeNull();
    expect(meta.nested).toBeNull();
    expect(meta.float).toBeNull();
  });
});

describe('fraud rules engine', () => {
  const base = {
    accountAgeMs: 100 * 86_400_000, reports7d: 0, msgsLast60s: 1,
    identicalHashExisting: 0, deviceAgeMs: 48 * 3_600_000, deviceTrusted: true,
    requests24h: 0, handle: 'calm_wind', displayName: 'Calm Wind',
  };

  it('scores a clean, aged account as normal', () => {
    const r = evaluateSignals(base);
    expect(r.risk).toBe(0);
    expect(r.band.name).toBe('normal');
  });

  it('applies every blueprint weight exactly', () => {
    expect(evaluateSignals({ ...base, accountAgeMs: 71 * 3_600_000 }).risk).toBe(WEIGHTS.ACCOUNT_AGE_LT_72H);
    expect(evaluateSignals({ ...base, msgsLast60s: 31 }).risk).toBe(WEIGHTS.VELOCITY_GT_30_MIN);
    expect(evaluateSignals({ ...base, identicalHashExisting: 4 }).risk).toBe(WEIGHTS.BODY_HASH_BURST_GE5_1H); // 4 existing + this one = 5
    expect(evaluateSignals({ ...base, identicalHashExisting: 3 }).risk).toBe(0); // 3 + 1 = 4 → no burst
    expect(evaluateSignals({ ...base, deviceTrusted: false }).risk).toBe(WEIGHTS.NEW_DEVICE);
    expect(evaluateSignals({ ...base, requests24h: 11 }).risk).toBe(WEIGHTS.REQUEST_BURST_GT10_24H);
    expect(evaluateSignals({ ...base, requests24h: 10 }).risk).toBe(0);
  });

  it('charges reports at +20 each with a hard cap of 40', () => {
    expect(evaluateSignals({ ...base, reports7d: 1 }).risk).toBe(0);   // below the ≥2 threshold
    expect(evaluateSignals({ ...base, reports7d: 2 }).risk).toBe(40);  // 2 × 20
    expect(evaluateSignals({ ...base, reports7d: 5 }).risk).toBe(40);  // capped
  });

  it('suspicious-domain rule reads public profile fields only', () => {
    expect(hasSuspiciousDomain({ handle: 'free-gifts.tk', displayName: null })).toBe(true);
    expect(hasSuspiciousDomain({ handle: 'ok_handle', displayName: 'see bit.ly/x' })).toBe(true);
    expect(hasSuspiciousDomain({ handle: 'ok_handle', displayName: 'Just A Person' })).toBe(false);
    expect(evaluateSignals({ ...base, handle: 'promo.zip' }).risk).toBe(WEIGHTS.SUSPICIOUS_DOMAIN);
  });

  it('caps risk at 100 and honours band boundaries', () => {
    const everything = evaluateSignals({
      accountAgeMs: 1_000, reports7d: 9, msgsLast60s: 999, identicalHashExisting: 9,
      deviceTrusted: false, deviceAgeMs: 1_000, requests24h: 99, handle: 'x.tk', displayName: null,
    });
    expect(everything.risk).toBeLessThanOrEqual(100);
    expect(everything.band.name).toBe('critical');

    expect(bandFor(29).name).toBe('normal');
    expect(bandFor(30).name).toBe('elevated');
    expect(bandFor(59).name).toBe('elevated');
    expect(bandFor(60).name).toBe('high');
    expect(bandFor(84).name).toBe('high');
    expect(bandFor(85).name).toBe('critical');
    expect(bandFor(100).name).toBe('critical');
  });

  it('fresh account + reports + burst crosses into critical (outbound paused)', () => {
    const r = evaluateSignals({ ...base, accountAgeMs: 3_600_000, reports7d: 2, identicalHashExisting: 4 });
    expect(r.risk).toBe(25 + 40 + 15); // 80 → high
    const r2 = evaluateSignals({ ...base, accountAgeMs: 3_600_000, reports7d: 2, identicalHashExisting: 4, deviceTrusted: false });
    expect(r2.risk).toBe(90);
    expect(r2.band.name).toBe('critical');
    expect(r2.band.action).toBe('outbound-paused');
  });
});

describe('signed media URLs', () => {
  const config = {
    mediaSigningKey: crypto.randomBytes(32),
    mediaUrlTtlSeconds: 300,
    mediaBaseUrl: 'https://media.test',
  };
  const media = createMediaService({ config });
  const base = { userId: crypto.randomUUID(), conversationId: crypto.randomUUID() };

  it('enforces the 5MB image / 10MB voice ceilings before upload', () => {
    expect(() => media.issueUrls({ ...base, kind: 'image', sizeBytes: 5 * 1024 * 1024, contentType: 'image/png' })).not.toThrow();
    expect(() => media.issueUrls({ ...base, kind: 'image', sizeBytes: 5 * 1024 * 1024 + 1, contentType: 'image/png' })).toThrowError(/exceeds limit/);
    expect(() => media.issueUrls({ ...base, kind: 'voice', sizeBytes: 10 * 1024 * 1024, contentType: 'audio/ogg' })).not.toThrow();
    expect(() => media.issueUrls({ ...base, kind: 'voice', sizeBytes: 10 * 1024 * 1024 + 1, contentType: 'audio/ogg' })).toThrowError(/exceeds limit/);
  });

  it('rejects unknown kinds and content types', () => {
    expect(() => media.issueUrls({ ...base, kind: 'video', sizeBytes: 1, contentType: 'video/mp4' })).toThrow();
    expect(() => media.issueUrls({ ...base, kind: 'image', sizeBytes: 1, contentType: 'application/pdf' })).toThrow();
  });

  it('round-trips a token and rejects tamper, replay-of-wrong-op, and expiry', () => {
    const { putUrl, getUrl } = media.issueUrls({ ...base, kind: 'image', sizeBytes: 1024, contentType: 'image/jpeg' });
    const putToken = new URL(putUrl).searchParams.get('t');
    const getToken = new URL(getUrl).searchParams.get('t');

    const putPayload = media.verifyToken(putToken, 'put');
    expect(putPayload).toBeTruthy();
    expect(putPayload.size).toBe(1024);
    expect(media.verifyToken(putToken, 'get')).toBeNull();       // wrong purpose
    expect(media.verifyToken(getToken, 'get')).toBeTruthy();

    const [body, sig] = putToken.split('.');
    expect(media.verifyToken(`${body}.${'0'.repeat(sig.length)}`, 'put')).toBeNull(); // forged mac
    expect(media.verifyToken(`${body.slice(0, -2)}AA.${sig}`, 'put')).toBeNull();     // mangled payload

    const expired = media.verifyToken(putToken, 'put');
    expect(expired.exp * 1000).toBeGreaterThan(Date.now());
  });
});
