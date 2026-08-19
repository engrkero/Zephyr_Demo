/**
 * In-memory implementation of the repository interface (see src/db/pg.js).
 *
 * Exists so the vitest suite can drive the real app over HTTP injection
 * without a Postgres instance. Semantics mirror the SQL adapter, including
 * the audit hash chain — computed with the SAME computeRowHash the verifier
 * uses, with the genesis hash of 32 zero bytes.
 */
import crypto from 'node:crypto';
import { computeRowHash, GENESIS_HASH } from '../src/services/audit.service.js';

const nowIso = () => new Date().toISOString();
const uid = () => crypto.randomUUID();

export function createFakeRepo() {
  const db = {
    users: new Map(), sessions: new Map(), devices: new Map(),
    contacts: [], requests: [], blocks: [],
    conversations: new Map(), members: [],
    messages: [], receipts: [],
    reports: [], audit: [], securityEvents: [], fraudSignals: [],
    settings: new Map(), themes: new Map(),
    messageSeq: 0, auditSeq: 0, miscSeq: 0,
  };

  const pub = (u) => u && { id: u.id, handle: u.handle, displayName: u.displayName, status: u.status, createdAt: u.createdAt };

  return {
    __db: db, // tests seed/inspect state directly

    // ------------------------------------------------------------- users
    async createUser({ handle, displayName, passwordHash }) {
      const u = { id: uid(), handle, displayName: displayName ?? null, passwordHash, status: 'active', createdAt: nowIso() };
      db.users.set(u.id, u);
      return pub(u);
    },
    async getUserByHandle(handle) {
      const u = [...db.users.values()].find((x) => x.handle === handle);
      return u ? { ...pub(u), passwordHash: u.passwordHash } : null;
    },
    async getUserById(id) { return pub(db.users.get(id) ?? null); },
    async updateUserProfile(userId, { displayName }) {
      const u = db.users.get(userId);
      if (u) u.displayName = displayName ?? null;
    },

    // ----------------------------------------------------------- sessions
    async createSession({ userId, deviceId, tokenHash, expiresAt }) {
      const s = { id: uid(), userId, deviceId, tokenHash, createdAt: nowIso(), lastSeenAt: nowIso(), expiresAt, revokedAt: null };
      db.sessions.set(s.id, s);
      return { id: s.id, userId, createdAt: s.createdAt, expiresAt };
    },
    async getSessionByTokenHash(tokenHash) {
      const s = [...db.sessions.values()].find((x) => x.tokenHash === tokenHash);
      return s ? { ...s } : null;
    },
    async touchSession(sessionId) {
      const s = db.sessions.get(sessionId);
      if (s) s.lastSeenAt = nowIso();
    },
    async revokeSession(sessionId) {
      const s = db.sessions.get(sessionId);
      if (s && !s.revokedAt) s.revokedAt = nowIso();
    },
    async revokeAllSessionsForUser(userId, exceptSessionId = null) {
      for (const s of db.sessions.values()) {
        if (s.userId === userId && s.id !== exceptSessionId && !s.revokedAt) s.revokedAt = nowIso();
      }
    },
    async revokeSessionsForDevice(userId, deviceId) {
      for (const s of db.sessions.values()) {
        if (s.userId === userId && s.deviceId === deviceId && !s.revokedAt) s.revokedAt = nowIso();
      }
    },
    async listSessionsForUser(userId) {
      return [...db.sessions.values()]
        .filter((s) => s.userId === userId && !s.revokedAt)
        .map((s) => ({ id: s.id, deviceLabel: db.devices.get(s.deviceId)?.label ?? null, createdAt: s.createdAt, lastSeenAt: s.lastSeenAt, expiresAt: s.expiresAt, revoked: !!s.revokedAt }));
    },

    // ------------------------------------------------------------ devices
    async findOrCreateDevice({ userId, fpHash, label }) {
      const existing = [...db.devices.values()].find((d) => d.userId === userId && d.fpHash === fpHash);
      if (existing) {
        existing.revokedAt = null;
        existing.lastSeenAt = nowIso();
        return { device: { ...existing }, isNew: false };
      }
      const d = { id: uid(), userId, fpHash, label, trusted: false, firstSeenAt: nowIso(), lastSeenAt: nowIso(), revokedAt: null };
      db.devices.set(d.id, d);
      return { device: { ...d }, isNew: true };
    },
    async getDevice(deviceId) {
      const d = db.devices.get(deviceId);
      return d ? { id: d.id, userId: d.userId, label: d.label, trusted: d.trusted, firstSeenAt: d.firstSeenAt, revoked: !!d.revokedAt } : null;
    },
    async listDevicesForUser(userId) {
      return [...db.devices.values()].filter((d) => d.userId === userId && !d.revokedAt)
        .map((d) => ({ id: d.id, label: d.label, trusted: d.trusted, firstSeenAt: d.firstSeenAt, lastSeenAt: d.lastSeenAt, revoked: false }));
    },
    async revokeDevice(userId, deviceId) {
      const d = db.devices.get(deviceId);
      if (d && d.userId === userId) d.revokedAt = nowIso();
    },

    // ---------------------------------------------------- contacts/requests
    async listContacts(userId) {
      return db.contacts.filter((c) => c.ownerId === userId).map((c) => {
        const u = db.users.get(c.contactUserId);
        return { userId: c.contactUserId, handle: u?.handle, displayName: u?.displayName ?? null, alias: c.alias, createdAt: c.createdAt };
      });
    },
    async addContact(ownerId, contactUserId, alias = null) {
      if (!db.contacts.some((c) => c.ownerId === ownerId && c.contactUserId === contactUserId)) {
        db.contacts.push({ ownerId, contactUserId, alias, createdAt: nowIso() });
      }
    },
    async removeContact(ownerId, contactUserId) {
      db.contacts = db.contacts.filter((c) => !(c.ownerId === ownerId && c.contactUserId === contactUserId));
    },
    async createRequest(fromId, toId) {
      const pending = db.requests.find((r) => r.fromUserId === fromId && r.toUserId === toId && r.status === 'pending');
      if (pending) return { id: pending.id, duplicate: true };
      const r = { id: uid(), fromUserId: fromId, toUserId: toId, status: 'pending', createdAt: nowIso() };
      db.requests.push(r);
      return { id: r.id, status: 'pending', createdAt: r.createdAt, duplicate: false };
    },
    async listRequests(userId, direction) {
      return db.requests
        .filter((r) => (direction === 'out' ? r.fromUserId === userId : r.toUserId === userId))
        .map((r) => {
          const otherId = direction === 'out' ? r.toUserId : r.fromUserId;
          const u = db.users.get(otherId);
          return { id: r.id, status: r.status, userId: otherId, handle: u?.handle, createdAt: r.createdAt };
        });
    },
    async getRequestById(id) {
      const r = db.requests.find((x) => x.id === id);
      return r ? { id: r.id, fromUserId: r.fromUserId, toUserId: r.toUserId, status: r.status } : null;
    },
    async resolveRequest(id, status) {
      const r = db.requests.find((x) => x.id === id);
      if (r && r.status === 'pending') { r.status = status; r.resolvedAt = nowIso(); }
    },
    async countRequestsBySince(fromId, sinceIso) {
      return db.requests.filter((r) => r.fromUserId === fromId && r.createdAt >= sinceIso).length;
    },

    // -------------------------------------------------------------- blocks
    async blockUser(blockerId, blockedId, reasonCode) {
      if (!db.blocks.some((b) => b.blockerId === blockerId && b.blockedId === blockedId)) {
        db.blocks.push({ blockerId, blockedId, reasonCode, createdAt: nowIso() });
      }
    },
    async unblockUser(blockerId, blockedId) {
      db.blocks = db.blocks.filter((b) => !(b.blockerId === blockerId && b.blockedId === blockedId));
    },
    async listBlocks(userId) {
      return db.blocks.filter((b) => b.blockerId === userId).map((b) => {
        const u = db.users.get(b.blockedId);
        return { userId: b.blockedId, handle: u?.handle, reasonCode: b.reasonCode, createdAt: b.createdAt };
      });
    },
    async isBlockedBetween(a, b) {
      return db.blocks.some((x) => (x.blockerId === a && x.blockedId === b) || (x.blockerId === b && x.blockedId === a));
    },

    // ------------------------------------------------------- conversations
    async ensureDirectConversation(userA, userB) {
      for (const c of db.conversations.values()) {
        if (c.kind !== 'direct') continue;
        const ms = db.members.filter((m) => m.conversationId === c.id && !m.leftAt).map((m) => m.userId);
        if (ms.includes(userA) && ms.includes(userB)) return { conversation: { ...c }, created: false };
      }
      const conv = { id: uid(), kind: 'direct', createdAt: nowIso(), lastMessageAt: null };
      db.conversations.set(conv.id, conv);
      db.members.push({ conversationId: conv.id, userId: userA, joinedAt: nowIso(), leftAt: null });
      db.members.push({ conversationId: conv.id, userId: userB, joinedAt: nowIso(), leftAt: null });
      return { conversation: { ...conv }, created: true };
    },
    async getConversationById(id) {
      const c = db.conversations.get(id);
      return c ? { ...c } : null;
    },
    async getMemberIds(conversationId) {
      return db.members.filter((m) => m.conversationId === conversationId && !m.leftAt).map((m) => m.userId);
    },
    async isMember(conversationId, userId) {
      return db.members.some((m) => m.conversationId === conversationId && m.userId === userId && !m.leftAt);
    },
    async listConversationsForUser(userId) {
      const ids = new Set(db.members.filter((m) => m.userId === userId && !m.leftAt).map((m) => m.conversationId));
      return [...db.conversations.values()].filter((c) => ids.has(c.id));
    },

    // ------------------------------------------------------------ messages
    async insertMessage({ conversationId, senderId, bodyEnc, bodyIv, keyV, bodyHashHex, privacyMode }) {
      const m = {
        id: ++db.messageSeq, conversationId, senderId,
        bodyEnc: Buffer.from(bodyEnc), bodyIv: Buffer.from(bodyIv), keyV,
        bodyHashHex, privacyMode: !!privacyMode,
        deliveredAt: null, editedAt: null, deletedAt: null, createdAt: nowIso(),
      };
      db.messages.push(m);
      const c = db.conversations.get(conversationId);
      if (c) c.lastMessageAt = m.createdAt;
      return {
        id: m.id, conversationId, senderId,
        bodyEnc: m.bodyEnc.toString('base64'), bodyIv: m.bodyIv.toString('base64'),
        keyV, privacyMode: m.privacyMode, createdAt: m.createdAt,
      };
    },
    async listMessages(conversationId, { afterId = 0, limit = 50 }) {
      return db.messages
        .filter((m) => m.conversationId === conversationId && m.id > afterId)
        .sort((a, b) => a.id - b.id)
        .slice(0, Math.min(limit, 100))
        .map((m) => ({
          id: m.id, senderId: m.senderId,
          bodyEnc: m.bodyEnc ? m.bodyEnc.toString('base64') : null,
          bodyIv: m.bodyIv ? m.bodyIv.toString('base64') : null,
          keyV: m.keyV, privacyMode: m.privacyMode,
          editedAt: m.editedAt, deleted: !!m.deletedAt, createdAt: m.createdAt,
        }));
    },
    async getMessageById(id) {
      const m = db.messages.find((x) => x.id === id);
      return m ? { id: m.id, conversationId: m.conversationId, senderId: m.senderId, privacyMode: m.privacyMode, deletedAt: m.deletedAt, createdAt: m.createdAt } : null;
    },
    async updateMessageBody(id, { bodyEnc, bodyIv, keyV, bodyHashHex }) {
      const m = db.messages.find((x) => x.id === id);
      if (m && !m.deletedAt) {
        m.bodyEnc = Buffer.from(bodyEnc); m.bodyIv = Buffer.from(bodyIv);
        m.keyV = keyV; m.bodyHashHex = bodyHashHex; m.editedAt = nowIso();
      }
    },
    async tombstoneMessage(id) {
      const m = db.messages.find((x) => x.id === id);
      if (m) { m.bodyEnc = null; m.bodyIv = null; m.bodyHashHex = null; m.deletedAt = nowIso(); }
    },
    async markDelivered(messageId) {
      const m = db.messages.find((x) => x.id === messageId);
      if (m && !m.deliveredAt) m.deliveredAt = nowIso();
    },
    async upsertReceipt(messageId, userId, kind) {
      let r = db.receipts.find((x) => x.messageId === messageId && x.userId === userId);
      if (!r) { r = { messageId, userId, deliveredAt: null, readAt: null }; db.receipts.push(r); }
      if (kind === 'read') { r.deliveredAt ??= nowIso(); r.readAt = nowIso(); } else r.deliveredAt ??= nowIso();
    },
    async countBySenderSince(senderId, sinceIso) {
      return db.messages.filter((m) => m.senderId === senderId && m.createdAt >= sinceIso).length;
    },
    async countBySenderAndHashSince(senderId, bodyHashHex, sinceIso) {
      return db.messages.filter((m) => m.senderId === senderId && m.bodyHashHex === bodyHashHex && m.createdAt >= sinceIso).length;
    },

    // ------------------------------------------------------------- reports
    async createReport({ reporterId, reportedUserId, messageId, category }) {
      const r = { id: uid(), reporterId, reportedUserId, messageId, category, createdAt: nowIso() };
      db.reports.push(r);
      return { id: r.id, createdAt: r.createdAt };
    },
    async countAgainstSince(reportedUserId, sinceIso) {
      return db.reports.filter((r) => r.reportedUserId === reportedUserId && r.createdAt >= sinceIso).length;
    },
    async countFiledBySince(reporterId, sinceIso) {
      return db.reports.filter((r) => r.reporterId === reporterId && r.createdAt >= sinceIso).length;
    },

    // --------------------------------------------------------------- audit
    // Mirrors the Postgres trigger: chain state is computed here, the caller
    // never supplies hashes.
    async appendAudit({ actorUserId, action, metaText }) {
      const last = db.audit[db.audit.length - 1];
      const prevHashHex = last ? last.rowHashHex : GENESIS_HASH;
      const createdAt = nowIso();
      const rowHashHex = computeRowHash({ prevHashHex, action, metaText, createdAt });
      const row = { id: ++db.auditSeq, actorUserId, action, metaText, createdAt, prevHashHex, rowHashHex };
      db.audit.push(row);
      return { ...row };
    },
    async listAudit() { return db.audit.map((r) => ({ ...r })); },

    // ---------------------------------------------------- security events
    async insertSecurityEvent({ userId, sessionId, eventType, metaText }) {
      db.securityEvents.push({ id: ++db.miscSeq, userId, sessionId, eventType, metaText, createdAt: nowIso() });
    },
    async listSecurityEvents(userId, limit = 50) {
      return db.securityEvents.filter((e) => e.userId === userId).slice(-limit).reverse();
    },

    // ------------------------------------------------------------ settings
    async getSettings(userId) { return db.settings.get(userId) ?? null; },
    async upsertSettings(userId, s) { db.settings.set(userId, { ...s }); },
    async getTheme(userId) { return db.themes.get(userId) ?? null; },
    async upsertTheme(userId, t) { db.themes.set(userId, { ...t }); },

    // --------------------------------------------------------------- fraud
    async insertFraudSignals(userId, signals) {
      for (const s of signals) db.fraudSignals.push({ userId, ...s, observedAt: nowIso() });
    },
  };
}
