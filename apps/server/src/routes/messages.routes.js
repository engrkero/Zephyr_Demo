/**
 * Conversations, messages (send/get/edit/delete/receipts + long-poll) and
 * signed media URLs. Bodies cross this layer as plaintext exactly once —
 * straight into encryptBody() — and only ciphertext is persisted or echoed.
 */
import { httpError } from '../services/auth.service.js';
import { sha256hex } from '../services/crypto.service.js';

const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

export async function registerMessageRoutes(app, { ctx }) {
  const { repo, audit, messages, media } = ctx;

  const uuid = (v, name) => {
    if (!UUID_RE.test(String(v ?? ''))) throw httpError(422, 'BAD_ID', `${name} must be a uuid`);
    return String(v);
  };
  const intOr = (v, fallback) => (Number.isFinite(Number(v)) ? Math.max(0, Math.floor(Number(v))) : fallback);

  // -------------------------------------------------------- conversations
  app.get('/conversations', async (request) => {
    const { userId } = await ctx.requireAuth(request);
    return { conversations: await repo.listConversationsForUser(userId) };
  });

  app.post('/conversations', async (request, reply) => {
    const { userId } = await ctx.requireAuth(request);
    const target = uuid(request.body?.userId, 'userId');
    if (target === userId) throw httpError(422, 'SELF', 'cannot open a conversation with yourself');
    const isContact = (await repo.listContacts(userId)).some((c) => c.userId === target);
    if (!isContact) throw httpError(403, 'NOT_CONTACTS', 'accept a contact request first');
    const { conversation, created } = await repo.ensureDirectConversation(userId, target);
    if (created) {
      await audit.append({ actorUserId: userId, action: 'conversation.create', meta: { conversationId: conversation.id } });
    }
    reply.status(created ? 201 : 200).send({ id: conversation.id, kind: 'direct' });
  });

  app.get('/conversations/:id', async (request) => {
    const { userId } = await ctx.requireAuth(request);
    const id = uuid(request.params.id, 'id');
    if (!(await repo.isMember(id, userId))) throw httpError(404, 'CONVERSATION_NOT_FOUND', 'conversation not found');
    const conv = await repo.getConversationById(id);
    return { id: conv.id, kind: conv.kind, lastMessageAt: conv.lastMessageAt };
  });

  // ------------------------------------------------------------ messages
  const sendRateLimit = {
    // Blueprint: 60 sends/min, bucketed per authenticated principal. The key
    // is SHA-256(authorization header) — per-user without ever logging it.
    max: ctx.config.rateLimits.send.max,
    timeWindow: ctx.config.rateLimits.send.windowMs,
    keyGenerator: (req) => (req.headers.authorization ? sha256hex(req.headers.authorization) : req.id),
  };

  app.post('/conversations/:id/messages', { config: { rateLimit: sendRateLimit } }, async (request, reply) => {
    const { userId, deviceId } = await ctx.requireAuth(request);
    const conversationId = uuid(request.params.id, 'id');
    const { body, privacyMode } = request.body ?? {};
    const row = await messages.send({ userId, deviceId, conversationId, body, privacyMode });
    reply.status(201).send({
      id: row.id,
      conversationId: row.conversationId,
      bodyEnc: row.bodyEnc,   // opaque ciphertext — the only form that leaves the server
      bodyIv: row.bodyIv,
      keyV: row.keyV,
      privacyMode: row.privacyMode,
      createdAt: row.createdAt,
    });
  });

  app.get('/conversations/:id/messages', async (request) => {
    const { userId } = await ctx.requireAuth(request);
    const conversationId = uuid(request.params.id, 'id');
    const after = intOr(request.query?.after, 0);
    const limit = Math.min(intOr(request.query?.limit, 50), 100);
    const rows = await messages.list({ userId, conversationId, afterId: after, limit });
    return { messages: rows, nextCursor: rows.length ? rows[rows.length - 1].id : after };
  });

  // Long-poll: hangs up to LONG_POLL_MAX_MS (25s default) until new rows exist.
  app.get('/conversations/:id/poll', async (request) => {
    const { userId } = await ctx.requireAuth(request);
    const conversationId = uuid(request.params.id, 'id');
    const after = intOr(request.query?.after, 0);
    const timeoutMs = intOr(request.query?.timeout, ctx.config.longPollMaxMs);
    const rows = await messages.poll({ userId, conversationId, afterId: after, timeoutMs });
    return { messages: rows, nextCursor: rows.length ? rows[rows.length - 1].id : after };
  });

  app.patch('/messages/:id', async (request) => {
    const { userId } = await ctx.requireAuth(request);
    const messageId = intOr(request.params.id, -1);
    const { body } = request.body ?? {};
    return messages.edit({ userId, messageId, body });
  });

  app.delete('/messages/:id', async (request) => {
    const { userId } = await ctx.requireAuth(request);
    const messageId = intOr(request.params.id, -1);
    return messages.remove({ userId, messageId });
  });

  app.post('/messages/:id/receipts', async (request) => {
    const { userId } = await ctx.requireAuth(request);
    const messageId = intOr(request.params.id, -1);
    const { kind } = request.body ?? {};
    return messages.receipt({ userId, messageId, kind });
  });

  // ---------------------------------------------------------------- media
  // Signed, short-lived URLs. Size ceilings are enforced BEFORE upload:
  // image ≤5MB, voice ≤10MB.
  app.post('/media/urls', async (request, reply) => {
    const { userId } = await ctx.requireAuth(request);
    const { conversationId, kind, sizeBytes, contentType } = request.body ?? {};
    const convId = uuid(conversationId, 'conversationId');
    if (!(await repo.isMember(convId, userId))) {
      throw httpError(404, 'CONVERSATION_NOT_FOUND', 'conversation not found');
    }
    const urls = media.issueUrls({ userId, conversationId: convId, kind, sizeBytes, contentType });
    await audit.append({
      actorUserId: userId,
      action: 'media.urls.issue',
      meta: { conversationId: convId, kind, sizeBytes }, // size + kind only, never filenames
    });
    reply.status(201).send(urls);
  });

  // Verification endpoint a storage adapter calls before honouring a token.
  app.get('/media/verify', async (request) => {
    const op = request.query?.op === 'put' ? 'put' : 'get';
    const payload = media.verifyToken(String(request.query?.t ?? ''), op);
    if (!payload) throw httpError(403, 'MEDIA_TOKEN_INVALID', 'invalid or expired media token');
    return { ok: true, key: payload.key, op: payload.op, exp: payload.exp };
  });
}
