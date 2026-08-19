/**
 * Contacts + requests, blocks, and abuse reports.
 * Privacy posture: reports carry an enumerated category ONLY — no free-text
 * note field exists, so a report can never smuggle private message content
 * into a moderation queue.
 */
import { httpError } from '../services/auth.service.js';

const REPORT_CATEGORIES = ['spam', 'fraud', 'harassment', 'impersonation', 'malware', 'other'];
const BLOCK_REASONS = ['spam', 'harassment', 'impersonation', 'other'];
const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

export async function registerSocialRoutes(app, { ctx }) {
  const { repo, audit } = ctx;

  const uuid = (v, name) => {
    if (!UUID_RE.test(String(v ?? ''))) throw httpError(422, 'BAD_ID', `${name} must be a uuid`);
    return String(v);
  };

  // ------------------------------------------------------------ contacts
  app.get('/contacts', async (request) => {
    const { userId } = await ctx.requireAuth(request);
    return { contacts: await repo.listContacts(userId) };
  });

  app.delete('/contacts/:userId', async (request) => {
    const { userId } = await ctx.requireAuth(request);
    const target = uuid(request.params.userId, 'userId');
    await repo.removeContact(userId, target);
    await audit.append({ actorUserId: userId, action: 'contact.remove', meta: { contactUserId: target } });
    return { ok: true };
  });

  // ---------------------------------------------------- contact requests
  app.post('/contacts/requests', async (request, reply) => {
    const { userId } = await ctx.requireAuth(request);
    const target = uuid(request.body?.userId, 'userId');
    if (target === userId) throw httpError(422, 'SELF', 'cannot request yourself');
    const targetUser = await repo.getUserById(target);
    if (!targetUser || targetUser.status !== 'active') throw httpError(404, 'USER_NOT_FOUND', 'user not found');
    if (await repo.isBlockedBetween(userId, target)) {
      throw httpError(403, 'NOT_ACCEPTING', 'user is not accepting requests'); // never reveal block state
    }
    const result = await repo.createRequest(userId, target);
    await audit.append({ actorUserId: userId, action: 'contact.request.send', meta: { toUserId: target, requestId: result.id } });
    reply.status(result.duplicate ? 200 : 201).send({ id: result.id, status: 'pending' });
  });

  app.get('/contacts/requests', async (request) => {
    const { userId } = await ctx.requireAuth(request);
    const dir = request.query?.dir === 'out' ? 'out' : 'in';
    return { direction: dir, requests: await repo.listRequests(userId, dir) };
  });

  app.post('/contacts/requests/:id/accept', async (request) => {
    const { userId } = await ctx.requireAuth(request);
    const id = uuid(request.params.id, 'id');
    const req = await repo.getRequestById(id);
    if (!req || req.toUserId !== userId || req.status !== 'pending') {
      throw httpError(404, 'REQUEST_NOT_FOUND', 'request not found');
    }
    await repo.resolveRequest(id, 'accepted');
    await repo.addContact(req.fromUserId, req.toUserId);
    await repo.addContact(req.toUserId, req.fromUserId);
    const { conversation } = await repo.ensureDirectConversation(req.fromUserId, req.toUserId);
    await audit.append({ actorUserId: userId, action: 'contact.request.accept', meta: { requestId: id } });
    return { ok: true, conversationId: conversation.id };
  });

  app.post('/contacts/requests/:id/decline', async (request) => {
    const { userId } = await ctx.requireAuth(request);
    const id = uuid(request.params.id, 'id');
    const req = await repo.getRequestById(id);
    if (!req || req.toUserId !== userId || req.status !== 'pending') {
      throw httpError(404, 'REQUEST_NOT_FOUND', 'request not found');
    }
    await repo.resolveRequest(id, 'declined');
    await audit.append({ actorUserId: userId, action: 'contact.request.decline', meta: { requestId: id } });
    return { ok: true };
  });

  // -------------------------------------------------------------- blocks
  app.get('/blocks', async (request) => {
    const { userId } = await ctx.requireAuth(request);
    return { blocks: await repo.listBlocks(userId) };
  });

  app.post('/blocks', async (request, reply) => {
    const { userId } = await ctx.requireAuth(request);
    const target = uuid(request.body?.userId, 'userId');
    if (target === userId) throw httpError(422, 'SELF', 'cannot block yourself');
    const reason = BLOCK_REASONS.includes(request.body?.reasonCode) ? request.body.reasonCode : null;
    await repo.blockUser(userId, target, reason);
    await audit.append({ actorUserId: userId, action: 'block.create', meta: { blockedUserId: target } });
    reply.status(201).send({ ok: true });
  });

  app.delete('/blocks/:userId', async (request) => {
    const { userId } = await ctx.requireAuth(request);
    const target = uuid(request.params.userId, 'userId');
    await repo.unblockUser(userId, target);
    await audit.append({ actorUserId: userId, action: 'block.remove', meta: { blockedUserId: target } });
    return { ok: true };
  });

  // ------------------------------------------------------------- reports
  app.post('/reports', {
    // Abuse of the abuse channel is itself a vector: cap filings per user.
    config: { rateLimit: { max: 10, timeWindow: 5 * 60_000 } },
  }, async (request, reply) => {
    const { userId } = await ctx.requireAuth(request);
    const { messageId, category } = request.body ?? {};
    let reportedUserId = request.body?.userId ? uuid(request.body.userId, 'userId') : null;

    if (!REPORT_CATEGORIES.includes(category)) {
      throw httpError(422, 'CATEGORY_INVALID', `category must be one of ${REPORT_CATEGORIES.join(', ')}`);
    }
    if (messageId !== undefined && messageId !== null) {
      const msg = await repo.getMessageById(messageId);
      if (!msg) throw httpError(404, 'MESSAGE_NOT_FOUND', 'message not found');
      reportedUserId = msg.senderId; // report travels with the message's author
    }
    if (!reportedUserId) throw httpError(422, 'TARGET_REQUIRED', 'userId or messageId required');
    if (reportedUserId === userId) throw httpError(422, 'SELF', 'cannot report yourself');

    const report = await repo.createReport({ reporterId: userId, reportedUserId, messageId: messageId ?? null, category });
    await audit.append({
      actorUserId: userId,
      action: 'report.file',
      meta: { reportId: report.id, reportedUserId, category }, // category enum only — no content, ever
    });
    await repo.insertSecurityEvent({
      userId: reportedUserId, eventType: 'report.received',
      metaText: JSON.stringify({ category }),
    });
    reply.status(201).send({ id: report.id });
  });
}
