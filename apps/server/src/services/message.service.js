/**
 * Message orchestration: send / edit / delete / receipts / long-poll.
 *
 * Privacy invariants enforced here:
 *   · The plaintext body exists ONLY as a transient function argument on its
 *     way into encryptBody(). It is never stored, logged, audited, hashed,
 *     or pattern-matched. After this frame returns, no reference remains.
 *   · Block checks fail with a generic 403 so a probe can't learn whether it
 *     was blocked or merely unwanted.
 *   · Privacy Mode rows get delivered_at stamped when a recipient actually
 *     fetches them — that timestamp drives the ≤24h purge sweep.
 */
import { encryptBody, computeBodyHash } from './crypto.service.js';
import { httpError } from './auth.service.js';

export function createMessageService({ repo, config, audit }) {
  // ---- in-process long-poll hub (single instance MVP; swap for Redis
  // ---- pub/sub or pg LISTEN/NOTIFY behind the same two calls to scale out)
  const waiters = new Map(); // userId -> Set<( ) => void>

  function notifyUser(userId) {
    const set = waiters.get(userId);
    if (!set) return;
    for (const resolve of set) resolve();
    set.clear();
  }
  async function notifyMembers(conversationId) {
    const memberIds = await repo.getMemberIds(conversationId);
    memberIds.forEach(notifyUser);
  }
  function waitForWake(userId, ms) {
    return new Promise((resolve) => {
      const timer = setTimeout(done, ms);
      let set = waiters.get(userId);
      if (!set) { set = new Set(); waiters.set(userId, set); }
      function done() { clearTimeout(timer); set.delete(done); resolve(); }
      set.add(done);
    });
  }

  async function assertMembership(conversationId, userId) {
    const conv = await repo.getConversationById(conversationId);
    if (!conv) throw httpError(404, 'CONVERSATION_NOT_FOUND', 'conversation not found');
    const isMember = await repo.isMember(conversationId, userId);
    if (!isMember) throw httpError(404, 'CONVERSATION_NOT_FOUND', 'conversation not found');
    return conv;
  }

  /** Encrypt + persist an outbound body. Plaintext dies in this scope. */
  function sealBody(plaintext, privacyMode) {
    if (typeof plaintext !== 'string' || plaintext.length === 0 || plaintext.length > 4000) {
      throw httpError(422, 'BODY_INVALID', 'body must be 1–4000 characters');
    }
    const { bodyEnc, bodyIv, keyV } = encryptBody(plaintext, config.fieldKey, config.fieldKeyVersion);
    return {
      bodyEnc, bodyIv, keyV,
      bodyHashHex: computeBodyHash(keyV, bodyIv, bodyEnc), // ciphertext-only hash
      privacyMode: privacyMode === true,
    };
  }

  return {
    async send({ userId, deviceId, conversationId, body, privacyMode }) {
      const conv = await assertMembership(conversationId, userId);

      const memberIds = await repo.getMemberIds(conversationId);
      for (const other of memberIds) {
        if (other !== userId && (await repo.isBlockedBetween(userId, other))) {
          // Generic refusal — never reveal block state to the sender.
          throw httpError(403, 'NOT_ACCEPTING', 'recipient is not accepting messages');
        }
      }

      const sealed = sealBody(body, privacyMode);

      // Fraud gate: needs device context + public profile fields only.
      const device = await repo.getDevice(deviceId);
      const user = await repo.getUserById(userId);
      const evaluation = await this.fraud.evaluateOutbound({
        userId,
        deviceId,
        deviceTrusted: device?.trusted ?? false,
        deviceFirstSeenAt: device?.firstSeenAt ?? new Date().toISOString(),
        bodyHashHex: sealed.bodyHashHex,
        handle: user.handle,
        displayName: user.displayName,
      });
      this.fraud.assertSendable(evaluation); // throws 423 on the critical band

      const row = await repo.insertMessage({
        conversationId, senderId: userId,
        bodyEnc: sealed.bodyEnc, bodyIv: sealed.bodyIv, keyV: sealed.keyV,
        bodyHashHex: sealed.bodyHashHex, privacyMode: sealed.privacyMode,
      });

      await audit.append({
        actorUserId: userId,
        action: 'message.send',
        meta: { conversationId, messageId: String(row.id), privacyMode: sealed.privacyMode, riskBand: evaluation.band.name },
      });
      if (evaluation.band.name !== 'normal') {
        await repo.insertSecurityEvent({
          userId, sessionId: null, eventType: 'risk.band.observed',
          metaText: JSON.stringify({ risk: evaluation.risk, band: evaluation.band.name }),
        });
      }

      notifyMembers(conversationId); // wake long-pollers (fire-and-forget ok)
      return row;
    },

    async edit({ userId, messageId, body }) {
      const msg = await repo.getMessageById(messageId);
      if (!msg || msg.deletedAt) throw httpError(404, 'MESSAGE_NOT_FOUND', 'message not found');
      if (msg.senderId !== userId) throw httpError(403, 'NOT_AUTHOR', 'only the author can edit');
      const sealed = sealBody(body, msg.privacyMode);
      await repo.updateMessageBody(messageId, sealed);
      await audit.append({ actorUserId: userId, action: 'message.edit', meta: { messageId: String(messageId) } });
      notifyMembers(msg.conversationId);
      return { id: messageId, edited: true };
    },

    async remove({ userId, messageId }) {
      const msg = await repo.getMessageById(messageId);
      if (!msg || msg.deletedAt) throw httpError(404, 'MESSAGE_NOT_FOUND', 'message not found');
      if (msg.senderId !== userId) throw httpError(403, 'NOT_AUTHOR', 'only the author can delete');
      await repo.tombstoneMessage(messageId); // body wiped, tombstone remains
      await audit.append({ actorUserId: userId, action: 'message.delete', meta: { messageId: String(messageId) } });
      notifyMembers(msg.conversationId);
      return { id: messageId, deleted: true };
    },

    async receipt({ userId, messageId, kind }) {
      if (kind !== 'delivered' && kind !== 'read') {
        throw httpError(422, 'RECEIPT_KIND', "kind must be 'delivered' or 'read'");
      }
      const msg = await repo.getMessageById(messageId);
      if (!msg) throw httpError(404, 'MESSAGE_NOT_FOUND', 'message not found');
      const isMember = await repo.isMember(msg.conversationId, userId);
      if (!isMember || msg.senderId === userId) {
        throw httpError(403, 'RECEIPT_FORBIDDEN', 'cannot receipt this message');
      }
      await repo.upsertReceipt(messageId, userId, kind);
      if (kind === 'delivered') await repo.markDelivered(messageId); // starts the privacy clock
      notifyUser(msg.senderId);
      return { id: messageId, kind, ok: true };
    },

    async list({ userId, conversationId, afterId = 0, limit = 50 }) {
      await assertMembership(conversationId, userId);
      const rows = await repo.listMessages(conversationId, { afterId, limit });
      // Stamp first-delivery for privacy rows fetched by a recipient so the
      // ≤24h purge sweep has a clock. Fire-and-forget by design.
      rows
        .filter((r) => r.senderId !== userId && r.privacyMode && !r.deleted)
        .forEach((r) => repo.markDelivered(r.id).catch(() => {}));
      return rows;
    },

    /** Long-poll: resolves with new rows, or [] when the window elapses. */
    async poll({ userId, conversationId, afterId = 0, timeoutMs }) {
      await assertMembership(conversationId, userId);
      const deadline = Date.now() + Math.min(Math.max(timeoutMs, 1000), config.longPollMaxMs);
      for (;;) {
        const rows = await repo.listMessages(conversationId, { afterId, limit: 100 });
        if (rows.length > 0) return rows;
        const remaining = deadline - Date.now();
        if (remaining <= 0) return [];
        await waitForWake(userId, Math.min(remaining, 1000)); // also re-check periodically
      }
    },

    // Injected by app.js after construction (breaks the service cycle).
    fraud: null,
  };
}
