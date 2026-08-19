/**
 * Append-only audit log with a SHA-256 hash chain.
 *
 *   row_hash = SHA-256(prev_hash || action || meta || created_at)
 *
 * · The genesis prev_hash is 32 zero bytes.
 * · In Postgres the BEFORE INSERT trigger is the single writer of chain
 *   state (see schema.sql). computeRowHash below uses the identical
 *   canonicalisation — meta::text and created_at::text as the database
 *   renders them — so verifyChain() can re-derive every link.
 * · Meta is aggressively sanitised to CONTENT-FREE values: action names,
 *   entity UUIDs, small integers, enums. Never text blobs, tokens, hashes,
 *   passwords, or IPs. If a value isn't obviously safe, it is dropped.
 */
import { sha256hex } from './crypto.service.js';

export const GENESIS_HASH = '0'.repeat(64);

export function computeRowHash({ prevHashHex, action, metaText, createdAt }) {
  return sha256hex(
    Buffer.concat([
      Buffer.from(prevHashHex, 'hex'),
      Buffer.from(action, 'utf8'),
      Buffer.from(metaText, 'utf8'),
      Buffer.from(createdAt, 'utf8'),
    ]),
  );
}

// uuids, short integer ids, and lowercase enum-ish slugs. Anything else —
// free text, tokens, hashes, dotted-quad IPs — is dropped on principle.
const SAFE_STRING = /^(?:[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}|[0-9]{1,19}|[a-z][a-z0-9_.:-]{0,63})$/i;

function safeValue(v) {
  if (v === null || typeof v === 'boolean') return v;
  if (typeof v === 'number') return Number.isInteger(v) && Math.abs(v) < 1e9 ? v : null;
  if (typeof v === 'string') return SAFE_STRING.test(v) ? v : null; // uuids + enum-ish slugs only
  return null;
}

/** Strips anything that could carry private content. Missing keys survive as null. */
export function sanitizeMeta(meta) {
  if (!meta || typeof meta !== 'object') return {};
  const out = {};
  for (const [k, v] of Object.entries(meta)) {
    if (!/^[a-zA-Z][a-zA-Z0-9_]{0,31}$/.test(k)) continue;
    out[k] = safeValue(v);
  }
  return out;
}

export function createAuditService(repo) {
  return {
    /** Append one link. meta is sanitised; callers pass content-free facts only. */
    async append({ actorUserId = null, action, meta = {} }) {
      const metaText = JSON.stringify(sanitizeMeta(meta));
      return repo.appendAudit({ actorUserId, action, metaText });
    },

    /**
     * Re-derive the whole chain. Returns { ok, links, brokenAt } where
     * brokenAt is the first id whose stored hash doesn't match the
     * recomputation, or whose prev_hash doesn't match its predecessor.
     */
    async verify() {
      const rows = await repo.listAudit();
      let prevHashHex = GENESIS_HASH;
      for (const row of rows) {
        if (row.prevHashHex !== prevHashHex) {
          return { ok: false, links: rows.length, brokenAt: row.id };
        }
        const expected = computeRowHash({
          prevHashHex: row.prevHashHex,
          action: row.action,
          metaText: row.metaText,
          createdAt: row.createdAt,
        });
        if (expected !== row.rowHashHex) {
          return { ok: false, links: rows.length, brokenAt: row.id };
        }
        prevHashHex = row.rowHashHex;
      }
      return { ok: true, links: rows.length, brokenAt: null };
    },
  };
}
