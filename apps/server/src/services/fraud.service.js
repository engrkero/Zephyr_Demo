/**
 * Fraud engine — deterministic rules only. No ML, no content inspection.
 *
 * Weights (blueprint):
 *   account age < 72h                    +25
 *   reports against user ≥2 in 7d        +20 each, capped at +40
 *   send velocity > 30 msgs/min          +20
 *   suspicious domain in PUBLIC profile  +15   (never scans message bodies)
 *   identical body_hash burst ≥5 in 1h   +15   (hash is over CIPHERTEXT)
 *   new / untrusted device               +10
 *   contact-request burst > 10 in 24h    +10
 *
 *   risk = min(100, sum of fired weights)
 *   bands: 0–29 normal · 30–59 elevated · 60–84 high · 85–100 critical
 *   critical ⇒ outbound messaging paused (HTTP 423 at the send route).
 */
import { httpError } from './auth.service.js';

export const WEIGHTS = Object.freeze({
  ACCOUNT_AGE_LT_72H: 25,
  REPORTS_7D: 20,            // each, capped
  REPORTS_7D_CAP: 40,
  VELOCITY_GT_30_MIN: 20,
  SUSPICIOUS_DOMAIN: 15,
  BODY_HASH_BURST_GE5_1H: 15,
  NEW_DEVICE: 10,
  REQUEST_BURST_GT10_24H: 10,
});

export const BANDS = [
  { name: 'normal', min: 0, max: 29, action: 'none' },
  { name: 'elevated', min: 30, max: 59, action: 'signal-logged' },
  { name: 'high', min: 60, max: 84, action: 'signal-logged + receipts delayed' },
  { name: 'critical', min: 85, max: 100, action: 'outbound-paused' },
];

export function bandFor(risk) {
  return BANDS.find((b) => risk >= b.min && risk <= b.max) ?? BANDS[BANDS.length - 1];
}

// Public-profile heuristics ONLY. A body scan would violate the privacy
// doctrine — these strings are matched against handle/display_name, which the
// user chose to make public, never against body_enc or plaintext.
const SUSPICIOUS_PATTERNS = [
  'bit.ly', 'tinyurl.com', 't.co/', 'goo.gl', 'wa.me/', 't.me/',
  '.zip', '.mov', '.tk', '.ml', '.ga', '.cf', '.gq',
];

export function hasSuspiciousDomain({ handle, displayName }) {
  const hay = `${handle ?? ''} ${displayName ?? ''}`.toLowerCase();
  return SUSPICIOUS_PATTERNS.some((p) => hay.includes(p));
}

/**
 * Pure scoring over pre-fetched facts. Exported for unit tests.
 * facts: { accountAgeMs, reports7d, msgsLast60s, identicalHashExisting,
 *          deviceAgeMs, deviceTrusted, requests24h, handle, displayName }
 */
export function evaluateSignals(facts) {
  const signals = [];
  const add = (code, weight, refId = null) => signals.push({ code, weight, refId });

  if (facts.accountAgeMs < 72 * 3_600_000) add('ACCOUNT_AGE_LT_72H', WEIGHTS.ACCOUNT_AGE_LT_72H);

  if (facts.reports7d >= 2) {
    add('REPORTS_7D', Math.min(facts.reports7d * WEIGHTS.REPORTS_7D, WEIGHTS.REPORTS_7D_CAP));
  }
  if (facts.msgsLast60s > 30) add('VELOCITY_GT_30_MIN', WEIGHTS.VELOCITY_GT_30_MIN);

  if (hasSuspiciousDomain(facts)) add('SUSPICIOUS_DOMAIN', WEIGHTS.SUSPICIOUS_DOMAIN);

  // burst counts the outgoing message too: existing + 1 >= 5
  if (facts.identicalHashExisting + 1 >= 5) add('BODY_HASH_BURST_GE5_1H', WEIGHTS.BODY_HASH_BURST_GE5_1H);

  if (!facts.deviceTrusted || facts.deviceAgeMs < 24 * 3_600_000) add('NEW_DEVICE', WEIGHTS.NEW_DEVICE);

  if (facts.requests24h > 10) add('REQUEST_BURST_GT10_24H', WEIGHTS.REQUEST_BURST_GT10_24H);

  const risk = Math.min(100, signals.reduce((sum, s) => sum + s.weight, 0));
  return { risk, band: bandFor(risk), signals };
}

export function createFraudService({ repo }) {
  return {
    /** Score the sender right before an outbound message. */
    async evaluateOutbound({ userId, deviceId, deviceTrusted, deviceFirstSeenAt, bodyHashHex, handle, displayName }) {
      const now = Date.now();
      const user = await repo.getUserById(userId);
      const [reports7d, msgsLast60s, identicalHashExisting, requests24h] = await Promise.all([
        repo.countAgainstSince(userId, new Date(now - 7 * 86_400_000).toISOString()),
        repo.countBySenderSince(userId, new Date(now - 60_000).toISOString()),
        repo.countBySenderAndHashSince(userId, bodyHashHex, new Date(now - 3_600_000).toISOString()),
        repo.countRequestsBySince(userId, new Date(now - 86_400_000).toISOString()),
      ]);

      const result = evaluateSignals({
        accountAgeMs: now - new Date(user.createdAt).getTime(),
        reports7d,
        msgsLast60s,
        identicalHashExisting,
        deviceAgeMs: now - new Date(deviceFirstSeenAt).getTime(),
        deviceTrusted,
        requests24h,
        handle,
        displayName,
      });

      if (result.signals.length > 0) {
        await repo.insertFraudSignals(userId, result.signals);
      }
      return result;
    },

    /** Throw 423 when the band is critical — outbound is paused, full stop. */
    assertSendable(result) {
      if (result.band.name === 'critical') {
        throw httpError(423, 'OUTBOUND_PAUSED', 'outbound messaging is temporarily paused for this account');
      }
    },
  };
}
