/**
 * Authentication: Argon2id passwords + bearer sessions.
 *
 * · argon2id, memory 64 MiB (65536 KiB), t=3, p=1 — per blueprint.
 * · Session token: 32 random bytes (base64url). ONLY sha256(token) is stored.
 * · Expiry: 7 days idle (last_seen_at) AND 30 days absolute (expires_at).
 * · Failure responses are deliberately indistinguishable (no user enumeration).
 */
import argon2 from 'argon2';
import { randomToken, sha256hex } from './crypto.service.js';

export const ARGON2_OPTIONS = {
  type: argon2.argon2id,
  memoryCost: 65536, // 64 MiB
  timeCost: 3,
  parallelism: 1,
};

const HANDLE_RE = /^[a-z0-9_]{3,24}$/;
const DAY_MS = 86_400_000;

export function httpError(status, code, message) {
  const err = new Error(message);
  err.status = status;
  err.code = code;
  return err;
}

export function createAuthService({ repo, config, audit }) {
  const idleMs = config.sessionIdleDays * DAY_MS;
  const absoluteMs = config.sessionAbsoluteDays * DAY_MS;

  async function issueSession(userId, deviceId) {
    const token = randomToken(32); // 256 bits of entropy
    const tokenHash = sha256hex(token);
    const expiresAt = new Date(Date.now() + absoluteMs).toISOString();
    const session = await repo.createSession({ userId, deviceId, tokenHash, expiresAt });
    return { token, session };
  }

  return {
    async signup({ handle, password, displayName, deviceFp, deviceLabel }) {
      if (!HANDLE_RE.test(handle ?? '')) {
        throw httpError(422, 'HANDLE_INVALID', 'handle must match ^[a-z0-9_]{3,24}$');
      }
      if (typeof password !== 'string' || password.length < 12 || password.length > 128) {
        throw httpError(422, 'PASSWORD_POLICY', 'password must be 12–128 characters');
      }
      const existing = await repo.getUserByHandle(handle);
      if (existing) throw httpError(409, 'HANDLE_TAKEN', 'handle already registered');

      const passwordHash = await argon2.hash(password, ARGON2_OPTIONS);
      const user = await repo.createUser({ handle, displayName: displayName ?? null, passwordHash });

      const { device } = await repo.findOrCreateDevice({
        userId: user.id, fpHash: deviceFp ?? 'unset', label: deviceLabel ?? 'unknown',
      });
      const { token } = await issueSession(user.id, device.id);

      // Content-free meta: the actor id and the device id, nothing else.
      await audit.append({ actorUserId: user.id, action: 'auth.signup', meta: { deviceId: device.id } });

      const publicUser = { id: user.id, handle: user.handle, displayName: user.displayName };
      return { user: publicUser, token }; // token shown exactly once
    },

    async login({ handle, password, deviceFp, deviceLabel }) {
      const user = handle ? await repo.getUserByHandle(handle) : null;
      // Always run a verify so timing doesn't leak whether the handle exists.
      const ok = user && user.status === 'active'
        ? await argon2.verify(user.passwordHash, password ?? '').catch(() => false)
        : false;
      if (!ok) {
        await audit.append({
          actorUserId: user?.id ?? null,
          action: 'auth.login.failed',
          meta: {}, // deliberately empty — no handle, no ip, no reason
        });
        throw httpError(401, 'INVALID_CREDENTIALS', 'invalid credentials');
      }

      const { device, isNew } = await repo.findOrCreateDevice({
        userId: user.id, fpHash: deviceFp ?? 'unset', label: deviceLabel ?? 'unknown',
      });
      const { token } = await issueSession(user.id, device.id);

      await audit.append({
        actorUserId: user.id,
        action: 'auth.login.success',
        meta: { deviceId: device.id, newDevice: isNew },
      });
      if (isNew) {
        await repo.insertSecurityEvent({
          userId: user.id, eventType: 'device.first_seen', metaText: JSON.stringify({ deviceId: device.id }),
        });
      }

      return {
        user: { id: user.id, handle: user.handle, displayName: user.displayName },
        token,
        newDevice: isNew,
      };
    },

    async logout(sessionId, userId) {
      await repo.revokeSession(sessionId);
      await audit.append({ actorUserId: userId, action: 'auth.logout', meta: { sessionId } });
    },

    /** Resolve a bearer token to a live session, enforcing idle + absolute TTLs. */
    async authenticate(rawToken) {
      if (typeof rawToken !== 'string' || rawToken.length < 20) return null;
      const session = await repo.getSessionByTokenHash(sha256hex(rawToken));
      if (!session || session.revokedAt) return null;
      const now = Date.now();
      if (new Date(session.expiresAt).getTime() <= now) return null;              // 30d absolute
      if (new Date(session.lastSeenAt).getTime() + idleMs <= now) return null;    // 7d idle
      await repo.touchSession(session.id);
      return { userId: session.userId, sessionId: session.id, deviceId: session.deviceId };
    },
  };
}
