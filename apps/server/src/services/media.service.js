/**
 * Signed media URLs — images ≤5MB, voice ≤10MB.
 *
 * Stateless HMAC-SHA256 tokens (v1.<base64url(json)>.<hex mac>) with a short
 * TTL. The storage backend itself (S3/R2 presign) is an adapter concern; this
 * service issues and verifies the authorisation token, which is the part the
 * privacy doctrine actually constrains:
 *   · bound to the requesting user + conversation membership (checked at issue)
 *   · size ceiling enforced BEFORE any byte is accepted
 *   · content type restricted per kind
 *   · ≤5 minute TTL, single purpose (put vs get)
 */
import crypto from 'node:crypto';
import { httpError } from './auth.service.js';

const KIND_RULES = {
  image: { maxBytes: 5 * 1024 * 1024, contentTypes: ['image/jpeg', 'image/png', 'image/webp'] },
  voice: { maxBytes: 10 * 1024 * 1024, contentTypes: ['audio/ogg', 'audio/webm', 'audio/mp4', 'audio/mpeg'] },
};

function mac(key, payload) {
  return crypto.createHmac('sha256', key).update(payload).digest('hex');
}

export function createMediaService({ config }) {
  const sign = (payload) => {
    const body = Buffer.from(JSON.stringify(payload), 'utf8').toString('base64url');
    return `${body}.${mac(config.mediaSigningKey, body)}`;
  };

  return {
    /** Issue paired PUT/GET tokens after enforcing kind + size ceilings. */
    issueUrls({ userId, conversationId, kind, sizeBytes, contentType }) {
      const rules = KIND_RULES[kind];
      if (!rules) throw httpError(422, 'MEDIA_KIND', 'kind must be image or voice');
      if (!Number.isInteger(sizeBytes) || sizeBytes <= 0) {
        throw httpError(422, 'MEDIA_SIZE', 'sizeBytes must be a positive integer');
      }
      if (sizeBytes > rules.maxBytes) {
        throw httpError(413, 'MEDIA_TOO_LARGE',
          `${kind} exceeds limit of ${rules.maxBytes} bytes`);
      }
      if (!rules.contentTypes.includes(contentType)) {
        throw httpError(415, 'MEDIA_TYPE', `contentType must be one of ${rules.contentTypes.join(', ')}`);
      }

      const now = Math.floor(Date.now() / 1000);
      const exp = now + config.mediaUrlTtlSeconds;
      const objectKey = `${conversationId}/${crypto.randomUUID()}.${kind}`;

      const putToken = sign({ v: 1, op: 'put', sub: userId, conv: conversationId, key: objectKey, kind, size: sizeBytes, ct: contentType, exp });
      const getToken = sign({ v: 1, op: 'get', sub: userId, conv: conversationId, key: objectKey, exp });

      return {
        objectKey,
        putUrl: `${config.mediaBaseUrl}/objects/${encodeURIComponent(objectKey)}?t=${putToken}`,
        getUrl: `${config.mediaBaseUrl}/objects/${encodeURIComponent(objectKey)}?t=${getToken}`,
        expiresAt: new Date(exp * 1000).toISOString(),
        maxBytes: rules.maxBytes,
      };
    },

    /** Verify a presented token. Returns the payload or null (never throws details). */
    verifyToken(token, expectedOp) {
      if (typeof token !== 'string') return null;
      const [body, sig] = token.split('.');
      if (!body || !sig) return null;
      const want = Buffer.from(mac(config.mediaSigningKey, body), 'hex');
      const got = Buffer.from(sig.toLowerCase(), 'hex');
      if (want.length === 0 || want.length !== got.length) return null;
      if (!crypto.timingSafeEqual(want, got)) return null;
      let payload;
      try {
        payload = JSON.parse(Buffer.from(body, 'base64url').toString('utf8'));
      } catch {
        return null;
      }
      if (payload.v !== 1 || payload.op !== expectedOp) return null;
      if (payload.exp * 1000 <= Date.now()) return null;
      return payload;
    },
  };
}
