/**
 * /v1/me — profile, safety digest, security events, devices, settings, theme.
 * Everything here is scoped to the authenticated principal; no cross-user reads.
 */
const THEMES = ['zephyr-dark', 'zephyr-light', 'high-contrast', 'system'];
const ACCENTS = ['gale', 'storm', 'ember'];
const DENSITIES = ['compact', 'comfortable'];

export async function registerMeRoutes(app, { ctx }) {
  const { repo, audit } = ctx;

  // ------------------------------------------------------------- profile
  app.get('/', async (request) => {
    const { userId } = await ctx.requireAuth(request);
    const user = await repo.getUserById(userId);
    return { id: user.id, handle: user.handle, displayName: user.displayName, createdAt: user.createdAt };
  });

  app.patch('/', async (request) => {
    const { userId } = await ctx.requireAuth(request);
    const { displayName } = request.body ?? {};
    if (displayName !== undefined && (typeof displayName !== 'string' || displayName.length > 64)) {
      return { error: { code: 'DISPLAY_NAME_INVALID', message: 'displayName must be ≤64 chars' } };
    }
    // display_name is a public profile field; content-free audit only.
    await repo.updateUserProfile(userId, { displayName });
    await audit.append({ actorUserId: userId, action: 'user.profile.update', meta: { field: 'display_name' } });
    const user = await repo.getUserById(userId);
    return { id: user.id, handle: user.handle, displayName: user.displayName };
  });

  // -------------------------------------------------------- safety digest
  app.get('/safety', async (request) => {
    const { userId } = await ctx.requireAuth(request);
    const [blocks, settings, events, reportsAgainst, reportsFiled] = await Promise.all([
      repo.listBlocks(userId),
      repo.getSettings(userId),
      repo.listSecurityEvents(userId, 10),
      repo.countAgainstSince(userId, new Date(Date.now() - 7 * 86_400_000).toISOString()),
      repo.countFiledBySince(userId, new Date(Date.now() - 7 * 86_400_000).toISOString()),
    ]);
    const recommendations = [];
    if (!(settings?.privacyModeDefault)) recommendations.push('enable privacy-mode-by-default for sensitive chats');
    if (blocks.length === 0 && reportsAgainst > 0) recommendations.push('review who can contact you — consider stricter discovery');
    if ((settings?.autoPurgeHours ?? 24) >= 24) recommendations.push('shorten auto-purge below 24h for faster scrubbing');
    return {
      privacy: {
        privacyModeDefault: settings?.privacyModeDefault ?? false,
        readReceiptsEnabled: settings?.readReceiptsEnabled ?? true,
        discoverableByHandle: settings?.discoverableByHandle ?? true,
        autoPurgeHours: settings?.autoPurgeHours ?? 24,
      },
      blocks: blocks.length,
      reports: { againstMe7d: reportsAgainst, filedByMe7d: reportsFiled },
      recentSecurityEvents: events.map((e) => ({ eventType: e.eventType, createdAt: e.createdAt })),
      recommendations,
      e2ee: { implemented: false, roadmap: 'libsignal double-ratchet — bodies are at-rest encrypted only' },
    };
  });

  // ------------------------------------------------------ security events
  app.get('/security/events', async (request) => {
    const { userId } = await ctx.requireAuth(request);
    const rows = await repo.listSecurityEvents(userId, 50);
    return { events: rows.map((e) => ({ id: e.id, eventType: e.eventType, meta: JSON.parse(e.metaText || '{}'), createdAt: e.createdAt })) };
  });

  // ------------------------------------------------------------- devices
  app.get('/devices', async (request) => {
    const { userId } = await ctx.requireAuth(request);
    return { devices: await repo.listDevicesForUser(userId) };
  });

  app.delete('/devices/:id', async (request, reply) => {
    const { userId } = await ctx.requireAuth(request);
    await repo.revokeDevice(userId, request.params.id);
    await repo.revokeSessionsForDevice(userId, request.params.id);
    await audit.append({ actorUserId: userId, action: 'device.revoke', meta: { deviceId: request.params.id } });
    reply.status(200).send({ ok: true });
  });

  app.post('/devices/revoke-all', async (request) => {
    const { userId, sessionId } = await ctx.requireAuth(request);
    await repo.revokeAllSessionsForUser(userId, sessionId); // keeps THIS session
    await audit.append({ actorUserId: userId, action: 'device.revoke_all', meta: {} });
    return { ok: true };
  });

  // ------------------------------------------------------------ settings
  app.get('/settings', async (request) => {
    const { userId } = await ctx.requireAuth(request);
    const s = await repo.getSettings(userId);
    return s ?? { privacyModeDefault: false, readReceiptsEnabled: true, discoverableByHandle: true, autoPurgeHours: 24 };
  });

  app.patch('/settings', async (request) => {
    const { userId } = await ctx.requireAuth(request);
    const current = (await repo.getSettings(userId)) ?? {
      privacyModeDefault: false, readReceiptsEnabled: true, discoverableByHandle: true, autoPurgeHours: 24,
    };
    const b = request.body ?? {};
    const next = {
      privacyModeDefault: typeof b.privacyModeDefault === 'boolean' ? b.privacyModeDefault : current.privacyModeDefault,
      readReceiptsEnabled: typeof b.readReceiptsEnabled === 'boolean' ? b.readReceiptsEnabled : current.readReceiptsEnabled,
      discoverableByHandle: typeof b.discoverableByHandle === 'boolean' ? b.discoverableByHandle : current.discoverableByHandle,
      autoPurgeHours: Number.isInteger(b.autoPurgeHours) && b.autoPurgeHours >= 1 && b.autoPurgeHours <= 24
        ? b.autoPurgeHours : current.autoPurgeHours,
    };
    await repo.upsertSettings(userId, next);
    await audit.append({ actorUserId: userId, action: 'settings.update', meta: {} });
    return next;
  });

  app.get('/settings/theme', async (request) => {
    const { userId } = await ctx.requireAuth(request);
    return (await repo.getTheme(userId)) ?? { theme: 'zephyr-dark', accent: 'gale', density: 'comfortable' };
  });

  app.patch('/settings/theme', async (request) => {
    const { userId } = await ctx.requireAuth(request);
    const current = (await repo.getTheme(userId)) ?? { theme: 'zephyr-dark', accent: 'gale', density: 'comfortable' };
    const b = request.body ?? {};
    const next = {
      theme: THEMES.includes(b.theme) ? b.theme : current.theme,
      accent: ACCENTS.includes(b.accent) ? b.accent : current.accent,
      density: DENSITIES.includes(b.density) ? b.density : current.density,
    };
    await repo.upsertTheme(userId, next);
    await audit.append({ actorUserId: userId, action: 'theme.update', meta: { theme: next.theme } });
    return next;
  });
}
