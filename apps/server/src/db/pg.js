/**
 * PostgreSQL (Neon) adapter implementing the repository interface.
 *
 * Every data access in the app goes through this seam — services never touch
 * SQL. Tests swap in tests/fakeDb.js, which implements the identical surface.
 *
 * Row shapes are normalised to camelCase here so the rest of the codebase is
 * SQL-agnostic.
 */
import pg from 'pg';

export function createPgPool(config) {
  return new pg.Pool({
    connectionString: config.databaseUrl,
    ssl: { rejectUnauthorized: true }, // Neon requires TLS
    max: 10,
    idleTimeoutMillis: 30_000,
    application_name: 'zephyr-server',
  });
}

export function createPgRepo(pool) {
  const q = (text, params = []) => pool.query(text, params).then((r) => r.rows);
  const one = async (text, params = []) => (await q(text, params))[0] ?? null;

  return {
    // ------------------------------------------------------------- users
    async createUser({ handle, displayName, passwordHash }) {
      return one(
        `INSERT INTO users (handle, display_name, password_hash)
         VALUES ($1, $2, $3)
         RETURNING id, handle, display_name AS "displayName", status, created_at AS "createdAt"`,
        [handle, displayName ?? null, passwordHash],
      );
    },
    getUserByHandle: (handle) => one(
      `SELECT id, handle, display_name AS "displayName", password_hash AS "passwordHash",
              status, created_at AS "createdAt"
         FROM users WHERE handle = $1`,
      [handle],
    ),
    getUserById: (id) => one(
      `SELECT id, handle, display_name AS "displayName", status, created_at AS "createdAt"
         FROM users WHERE id = $1`,
      [id],
    ),

    updateUserProfile: (userId, { displayName }) => q(
      `UPDATE users SET display_name = $2 WHERE id = $1`,
      [userId, displayName ?? null],
    ),

    // ----------------------------------------------------------- sessions
    async createSession({ userId, deviceId, tokenHash, expiresAt }) {
      return one(
        `INSERT INTO sessions (user_id, device_id, token_hash, expires_at)
         VALUES ($1, $2, $3, $4)
         RETURNING id, user_id AS "userId", created_at AS "createdAt", expires_at AS "expiresAt"`,
        [userId, deviceId, tokenHash, expiresAt],
      );
    },
    getSessionByTokenHash: (tokenHash) => one(
      `SELECT s.id, s.user_id AS "userId", s.device_id AS "deviceId",
              s.created_at AS "createdAt", s.last_seen_at AS "lastSeenAt",
              s.expires_at AS "expiresAt", s.revoked_at AS "revokedAt"
         FROM sessions s WHERE s.token_hash = $1`,
      [tokenHash],
    ),
    touchSession: (sessionId) => q(
      `UPDATE sessions SET last_seen_at = now() WHERE id = $1`, [sessionId],
    ),
    revokeSession: (sessionId) => q(
      `UPDATE sessions SET revoked_at = now() WHERE id = $1 AND revoked_at IS NULL`, [sessionId],
    ),
    revokeAllSessionsForUser: (userId, exceptSessionId = null) => q(
      `UPDATE sessions SET revoked_at = now()
        WHERE user_id = $1 AND revoked_at IS NULL AND ($2::uuid IS NULL OR id <> $2)`,
      [userId, exceptSessionId],
    ),
    listSessionsForUser: (userId) => q(
      `SELECT s.id, d.label AS "deviceLabel", s.created_at AS "createdAt",
              s.last_seen_at AS "lastSeenAt", s.expires_at AS "expiresAt",
              (s.revoked_at IS NOT NULL) AS revoked
         FROM sessions s LEFT JOIN devices d ON d.id = s.device_id
        WHERE s.user_id = $1 AND s.revoked_at IS NULL
        ORDER BY s.created_at DESC`,
      [userId],
    ),

    // ------------------------------------------------------------ devices
    async findOrCreateDevice({ userId, fpHash, label }) {
      const existing = await one(
        `SELECT id, user_id AS "userId", label, trusted, first_seen_at AS "firstSeenAt", revoked_at AS "revokedAt"
           FROM devices WHERE user_id = $1 AND fp_hash = $2`,
        [userId, fpHash],
      );
      if (existing) {
        if (existing.revokedAt) {
          await q(`UPDATE devices SET revoked_at = NULL, last_seen_at = now() WHERE id = $1`, [existing.id]);
          existing.revokedAt = null;
        }
        await q(`UPDATE devices SET last_seen_at = now() WHERE id = $1`, [existing.id]);
        return { device: existing, isNew: false };
      }
      const device = await one(
        `INSERT INTO devices (user_id, fp_hash, label)
         VALUES ($1, $2, $3)
         RETURNING id, user_id AS "userId", label, trusted, first_seen_at AS "firstSeenAt"`,
        [userId, fpHash, label],
      );
      return { device, isNew: true };
    },
    getDevice: (deviceId) => one(
      `SELECT id, user_id AS "userId", label, trusted, first_seen_at AS "firstSeenAt",
              (revoked_at IS NOT NULL) AS revoked
         FROM devices WHERE id = $1`,
      [deviceId],
    ),
    listDevicesForUser: (userId) => q(
      `SELECT id, label, trusted, first_seen_at AS "firstSeenAt", last_seen_at AS "lastSeenAt",
              (revoked_at IS NOT NULL) AS revoked
         FROM devices WHERE user_id = $1 AND revoked_at IS NULL ORDER BY last_seen_at DESC`,
      [userId],
    ),
    revokeDevice: (userId, deviceId) => q(
      `UPDATE devices SET revoked_at = now() WHERE id = $1 AND user_id = $2`,
      [deviceId, userId],
    ),

    // ---------------------------------------------------- contacts/requests
    listContacts: (userId) => q(
      `SELECT u.id AS "userId", u.handle, u.display_name AS "displayName",
              c.alias, c.created_at AS "createdAt"
         FROM contacts c JOIN users u ON u.id = c.contact_user_id
        WHERE c.owner_id = $1 ORDER BY c.created_at DESC`,
      [userId],
    ),
    addContact: (ownerId, contactUserId, alias = null) => q(
      `INSERT INTO contacts (owner_id, contact_user_id, alias) VALUES ($1, $2, $3)
       ON CONFLICT (owner_id, contact_user_id) DO NOTHING`,
      [ownerId, contactUserId, alias],
    ),
    removeContact: (ownerId, contactUserId) => q(
      `DELETE FROM contacts WHERE owner_id = $1 AND contact_user_id = $2`,
      [ownerId, contactUserId],
    ),
    createRequest: async (fromId, toId) => {
      const pending = await one(
        `SELECT id FROM contact_requests
          WHERE from_user_id = $1 AND to_user_id = $2 AND status = 'pending'`,
        [fromId, toId],
      );
      if (pending) return { id: pending.id, duplicate: true };
      const row = await one(
        `INSERT INTO contact_requests (from_user_id, to_user_id)
         VALUES ($1, $2) RETURNING id, status, created_at AS "createdAt"`,
        [fromId, toId],
      );
      return { ...row, duplicate: false };
    },
    listRequests: (userId, direction) => q(
      direction === 'out'
        ? `SELECT r.id, r.status, u.id AS "userId", u.handle, r.created_at AS "createdAt"
             FROM contact_requests r JOIN users u ON u.id = r.to_user_id
            WHERE r.from_user_id = $1 ORDER BY r.created_at DESC LIMIT 100`
        : `SELECT r.id, r.status, u.id AS "userId", u.handle, r.created_at AS "createdAt"
             FROM contact_requests r JOIN users u ON u.id = r.from_user_id
            WHERE r.to_user_id = $1 ORDER BY r.created_at DESC LIMIT 100`,
      [userId],
    ),
    getRequestById: (id) => one(
      `SELECT id, from_user_id AS "fromUserId", to_user_id AS "toUserId", status
         FROM contact_requests WHERE id = $1`,
      [id],
    ),
    resolveRequest: (id, status) => q(
      `UPDATE contact_requests SET status = $2, resolved_at = now()
        WHERE id = $1 AND status = 'pending'`,
      [id, status],
    ),
    countRequestsBySince: (fromId, sinceIso) => one(
      `SELECT count(*)::int AS n FROM contact_requests
        WHERE from_user_id = $1 AND created_at >= $2::timestamptz`,
      [fromId, sinceIso],
    ).then((r) => r?.n ?? 0),

    // -------------------------------------------------------------- blocks
    blockUser: (blockerId, blockedId, reasonCode) => q(
      `INSERT INTO blocks (blocker_id, blocked_user_id, reason_code) VALUES ($1, $2, $3)
       ON CONFLICT (blocker_id, blocked_user_id) DO NOTHING`,
      [blockerId, blockedId, reasonCode],
    ),
    unblockUser: (blockerId, blockedId) => q(
      `DELETE FROM blocks WHERE blocker_id = $1 AND blocked_user_id = $2`,
      [blockerId, blockedId],
    ),
    listBlocks: (userId) => q(
      `SELECT u.id AS "userId", u.handle, b.reason_code AS "reasonCode", b.created_at AS "createdAt"
         FROM blocks b JOIN users u ON u.id = b.blocked_user_id
        WHERE b.blocker_id = $1 ORDER BY b.created_at DESC`,
      [userId],
    ),
    isBlockedBetween: (a, b) => one(
      `SELECT 1 AS x FROM blocks WHERE (blocker_id = $1 AND blocked_user_id = $2)
         OR (blocker_id = $2 AND blocked_user_id = $1) LIMIT 1`,
      [a, b],
    ).then((r) => !!r),

    // ------------------------------------------------------- conversations
    async ensureDirectConversation(userA, userB) {
      const existing = await one(
        `SELECT c.id, c.created_at AS "createdAt"
           FROM conversations c
           JOIN conversation_members m1 ON m1.conversation_id = c.id AND m1.user_id = $1
           JOIN conversation_members m2 ON m2.conversation_id = c.id AND m2.user_id = $2
          WHERE c.kind = 'direct' AND m1.left_at IS NULL AND m2.left_at IS NULL
          LIMIT 1`,
        [userA, userB],
      );
      if (existing) return { conversation: existing, created: false };
      const conv = await one(
        `INSERT INTO conversations (kind, created_by) VALUES ('direct', $1)
         RETURNING id, created_at AS "createdAt"`,
        [userA],
      );
      await q(
        `INSERT INTO conversation_members (conversation_id, user_id) VALUES ($1, $2), ($1, $3)`,
        [conv.id, userA, userB],
      );
      return { conversation: conv, created: true };
    },
    getConversationById: (id) => one(
      `SELECT id, kind, created_at AS "createdAt", last_message_at AS "lastMessageAt"
         FROM conversations WHERE id = $1`,
      [id],
    ),
    getMemberIds: (conversationId) => q(
      `SELECT user_id AS "userId" FROM conversation_members
        WHERE conversation_id = $1 AND left_at IS NULL`,
      [conversationId],
    ).then((rows) => rows.map((r) => r.userId)),
    isMember: (conversationId, userId) => one(
      `SELECT 1 AS x FROM conversation_members
        WHERE conversation_id = $1 AND user_id = $2 AND left_at IS NULL LIMIT 1`,
      [conversationId, userId],
    ).then((r) => !!r),
    listConversationsForUser: (userId) => q(
      `SELECT c.id, c.kind, c.last_message_at AS "lastMessageAt", c.created_at AS "createdAt"
         FROM conversations c JOIN conversation_members m ON m.conversation_id = c.id
        WHERE m.user_id = $1 AND m.left_at IS NULL
        ORDER BY COALESCE(c.last_message_at, c.created_at) DESC LIMIT 200`,
      [userId],
    ),

    // ------------------------------------------------------------ messages
    async insertMessage({ conversationId, senderId, bodyEnc, bodyIv, keyV, bodyHash, privacyMode }) {
      const row = await one(
        `INSERT INTO messages
           (conversation_id, sender_id, body_enc, body_iv, key_v, body_hash, privacy_mode)
         VALUES ($1, $2, $3, $4, $5, decode($6, 'hex'), $7)
         RETURNING id, conversation_id AS "conversationId", sender_id AS "senderId",
                   encode(body_enc, 'base64') AS "bodyEnc",
                   encode(body_iv, 'base64') AS "bodyIv",
                   key_v AS "keyV", privacy_mode AS "privacyMode",
                   created_at AS "createdAt"`,
        [conversationId, senderId, bodyEnc, bodyIv, keyV, bodyHash, privacyMode],
      );
      await q(`UPDATE conversations SET last_message_at = now() WHERE id = $1`, [conversationId]);
      return row;
    },
    listMessages: (conversationId, { afterId = 0, limit = 50 }) => q(
      `SELECT id, sender_id AS "senderId",
              encode(body_enc, 'base64') AS "bodyEnc",
              encode(body_iv, 'base64') AS "bodyIv",
              key_v AS "keyV", privacy_mode AS "privacyMode",
              edited_at AS "editedAt", (deleted_at IS NOT NULL) AS deleted,
              created_at AS "createdAt"
         FROM messages
        WHERE conversation_id = $1 AND id > $2
        ORDER BY id ASC LIMIT $3`,
      [conversationId, afterId, Math.min(limit, 100)],
    ),
    getMessageById: (id) => one(
      `SELECT id, conversation_id AS "conversationId", sender_id AS "senderId",
              privacy_mode AS "privacyMode", deleted_at AS "deletedAt", created_at AS "createdAt"
         FROM messages WHERE id = $1`,
      [id],
    ),
    updateMessageBody: (id, { bodyEnc, bodyIv, keyV, bodyHash }) => q(
      `UPDATE messages SET body_enc = $2, body_iv = $3, key_v = $4,
              body_hash = decode($5, 'hex'), edited_at = now()
        WHERE id = $1 AND deleted_at IS NULL`,
      [id, bodyEnc, bodyIv, keyV, bodyHash],
    ),
    tombstoneMessage: (id) => q(
      // Content is wiped, not just flagged: tombstones leak nothing.
      `UPDATE messages SET body_enc = NULL, body_iv = NULL, body_hash = NULL, deleted_at = now()
        WHERE id = $1`,
      [id],
    ),
    markDelivered: (messageId) => q(
      `UPDATE messages SET delivered_at = now() WHERE id = $1 AND delivered_at IS NULL`,
      [messageId],
    ),
    upsertReceipt: (messageId, userId, kind) => q(
      kind === 'read'
        ? `INSERT INTO message_receipts (message_id, user_id, delivered_at, read_at)
           VALUES ($1, $2, now(), now())
           ON CONFLICT (message_id, user_id) DO UPDATE SET read_at = now()`
        : `INSERT INTO message_receipts (message_id, user_id, delivered_at)
           VALUES ($1, $2, now())
           ON CONFLICT (message_id, user_id) DO NOTHING`,
      [messageId, userId],
    ),
    countBySenderSince: (senderId, sinceIso) => one(
      `SELECT count(*)::int AS n FROM messages
        WHERE sender_id = $1 AND created_at >= $2::timestamptz`,
      [senderId, sinceIso],
    ).then((r) => r?.n ?? 0),
    countBySenderAndHashSince: (senderId, bodyHashHex, sinceIso) => one(
      `SELECT count(*)::int AS n FROM messages
        WHERE sender_id = $1 AND body_hash = decode($2, 'hex')
          AND created_at >= $3::timestamptz`,
      [senderId, bodyHashHex, sinceIso],
    ).then((r) => r?.n ?? 0),

    // ------------------------------------------------------------- reports
    createReport: ({ reporterId, reportedUserId, messageId, category }) => one(
      `INSERT INTO reports (reporter_id, reported_user_id, message_id, category)
       VALUES ($1, $2, $3, $4) RETURNING id, created_at AS "createdAt"`,
      [reporterId, reportedUserId, messageId ?? null, category],
    ),
    countAgainstSince: (reportedUserId, sinceIso) => one(
      `SELECT count(*)::int AS n FROM reports
        WHERE reported_user_id = $1 AND created_at >= $2::timestamptz`,
      [reportedUserId, sinceIso],
    ).then((r) => r?.n ?? 0),
    countFiledBySince: (reporterId, sinceIso) => one(
      `SELECT count(*)::int AS n FROM reports
        WHERE reporter_id = $1 AND created_at >= $2::timestamptz`,
      [reporterId, sinceIso],
    ).then((r) => r?.n ?? 0),

    // --------------------------------------------------------------- audit
    // The chain trigger computes prev_hash/row_hash — the app never supplies
    // hashes, so there is exactly one writer of chain state.
    appendAudit: ({ actorUserId, action, metaText }) => one(
      `INSERT INTO audit_logs (actor_user_id, action, meta)
       VALUES ($1, $2, $3::jsonb)
       RETURNING id, actor_user_id AS "actorUserId", action,
                 meta::text AS "metaText", created_at::text AS "createdAt",
                 encode(prev_hash, 'hex') AS "prevHashHex",
                 encode(row_hash, 'hex') AS "rowHashHex"`,
      [actorUserId, action, metaText],
    ),
    listAudit: () => q(
      `SELECT id, actor_user_id AS "actorUserId", action,
              meta::text AS "metaText", created_at::text AS "createdAt",
              encode(prev_hash, 'hex') AS "prevHashHex",
              encode(row_hash, 'hex') AS "rowHashHex"
         FROM audit_logs ORDER BY id ASC LIMIT 5000`,
    ),

    // ---------------------------------------------------- security events
    insertSecurityEvent: ({ userId, sessionId, eventType, metaText }) => q(
      `INSERT INTO security_events (user_id, session_id, event_type, meta)
       VALUES ($1, $2, $3, $4::jsonb)`,
      [userId, sessionId ?? null, eventType, metaText],
    ),
    listSecurityEvents: (userId, limit = 50) => q(
      `SELECT id, event_type AS "eventType", meta::text AS "metaText",
              created_at AS "createdAt"
         FROM security_events WHERE user_id = $1
        ORDER BY created_at DESC LIMIT $2`,
      [userId, limit],
    ),

    // ------------------------------------------------------------ settings
    getSettings: (userId) => one(
      `SELECT privacy_mode_default AS "privacyModeDefault",
              read_receipts_enabled AS "readReceiptsEnabled",
              discoverable_by_handle AS "discoverableByHandle",
              auto_purge_hours AS "autoPurgeHours"
         FROM user_settings WHERE user_id = $1`,
      [userId],
    ),
    upsertSettings: (userId, s) => q(
      `INSERT INTO user_settings AS t (user_id, privacy_mode_default, read_receipts_enabled,
              discoverable_by_handle, auto_purge_hours)
       VALUES ($1, $2, $3, $4, $5)
       ON CONFLICT (user_id) DO UPDATE SET
         privacy_mode_default = EXCLUDED.privacy_mode_default,
         read_receipts_enabled = EXCLUDED.read_receipts_enabled,
         discoverable_by_handle = EXCLUDED.discoverable_by_handle,
         auto_purge_hours = EXCLUDED.auto_purge_hours,
         updated_at = now()`,
      [userId, s.privacyModeDefault, s.readReceiptsEnabled, s.discoverableByHandle, s.autoPurgeHours],
    ),
    getTheme: (userId) => one(
      `SELECT theme, accent, density FROM theme_settings WHERE user_id = $1`, [userId],
    ),
    upsertTheme: (userId, t) => q(
      `INSERT INTO theme_settings (user_id, theme, accent, density) VALUES ($1, $2, $3, $4)
       ON CONFLICT (user_id) DO UPDATE SET theme = EXCLUDED.theme,
         accent = EXCLUDED.accent, density = EXCLUDED.density, updated_at = now()`,
      [userId, t.theme, t.accent, t.density],
    ),

    // --------------------------------------------------------------- fraud
    insertFraudSignals: (userId, signals) => Promise.all(signals.map((s) => q(
      `INSERT INTO fraud_signals (user_id, signal_code, weight, ref_id)
       VALUES ($1, $2, $3, $4)`,
      [userId, s.code, s.weight, s.refId ?? null],
    ))),
  };
}
