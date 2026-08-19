/**
 * /v1/auth — signup · login · logout
 * Rate limits (blueprint): signup 5/10min, login 5/5min — keyed by client IP.
 */
export async function registerAuthRoutes(app, { ctx }) {
  const { auth, audit } = ctx;

  app.post('/auth/signup', {
    config: { rateLimit: { max: ctx.config.rateLimits.signup.max, timeWindow: ctx.config.rateLimits.signup.windowMs } },
  }, async (request, reply) => {
    const { handle, password, displayName, deviceFp, deviceLabel } = request.body ?? {};
    const result = await auth.signup({ handle, password, displayName, deviceFp, deviceLabel });
    reply.status(201).send({
      user: result.user,
      token: result.token, // returned ONCE — only its SHA-256 is retained
    });
  });

  app.post('/auth/login', {
    config: { rateLimit: { max: ctx.config.rateLimits.login.max, timeWindow: ctx.config.rateLimits.login.windowMs } },
  }, async (request) => {
    const { handle, password, deviceFp, deviceLabel } = request.body ?? {};
    const result = await auth.login({ handle, password, deviceFp, deviceLabel });
    return { user: result.user, token: result.token, newDevice: result.newDevice };
  });

  app.post('/auth/logout', async (request) => {
    const session = await ctx.requireAuth(request);
    await auth.logout(session.sessionId, session.userId);
    return { ok: true };
  });
}
