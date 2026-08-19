/**
 * Field encryption for message bodies: AES-256-GCM.
 *
 * ┌────────────────────────────────────────────────────────────────────────┐
 * │ HONEST SECURITY NOTE — E2EE IS NOT IMPLEMENTED YET                     │
 * │ body_enc is encrypted AT REST under the server-held FIELD_KEY. The     │
 * │ server still never decrypts bodies (there is deliberately no decrypt   │
 * │ function in this file), but a recipient client cannot decrypt either   │
 * │ until the roadmap lands: libsignal double-ratchet, per-conversation    │
 * │ keys held only on devices, FIELD_KEY demoted to metadata protection.   │
 * │ Do not add a server-side decryption path "just for moderation" — that  │
 * │ is the exact capability this product promises not to have.             │
 * └────────────────────────────────────────────────────────────────────────┘
 */
import crypto from 'node:crypto';

const ALGO = 'aes-256-gcm';
const IV_BYTES = 12;   // NIST-recommended for GCM
const TAG_BYTES = 16;  // full-strength auth tag, appended to ciphertext

export function sha256hex(input) {
  return crypto.createHash('sha256').update(input).digest('hex');
}

/**
 * Encrypt a message body. Returns opaque wire fields:
 *   bodyEnc = ciphertext || authTag   (Buffer)
 *   bodyIv  = 12-byte nonce           (Buffer, random per message)
 *   keyV    = FIELD_KEY version       (rotation without re-encryption of DB)
 */
export function encryptBody(plaintext, key, keyVersion = 1) {
  const iv = crypto.randomBytes(IV_BYTES);
  const cipher = crypto.createCipheriv(ALGO, key, iv);
  const enc = Buffer.concat([cipher.update(plaintext, 'utf8'), cipher.final()]);
  const tag = cipher.getAuthTag();
  return { bodyEnc: Buffer.concat([enc, tag]), bodyIv: iv, keyV: keyVersion };
}

/**
 * Duplicate-burst signal for the fraud engine.
 * Computed over CIPHERTEXT ONLY (key_v || iv || body_enc). Equal hashes imply
 * equal plaintexts under the same key — enough to detect copy-paste spam
 * bursts, and zero knowledge of what the message says.
 */
export function computeBodyHash(keyV, bodyIv, bodyEnc) {
  const version = Buffer.from([keyV & 0xff]);
  return sha256hex(Buffer.concat([version, bodyIv, bodyEnc]));
}

/** Constant-time comparison for token/MAC verification. */
export function timingSafeEqualHex(a, b) {
  const ba = Buffer.from(String(a), 'hex');
  const bb = Buffer.from(String(b), 'hex');
  if (ba.length !== bb.length || ba.length === 0) return false;
  return crypto.timingSafeEqual(ba, bb);
}

export const randomToken = (bytes = 32) => crypto.randomBytes(bytes).toString('base64url');
