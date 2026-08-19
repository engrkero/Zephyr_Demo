/**
 * Fastify application factory. Pure composition — no business logic lives
 * here, which is what lets tests boot the identical app on a fake repo.
 *
 * Security plumbing in this file:
 *   · HSTS + hardening headers on every response
 *   · logger serializers that DROP remoteAddress (raw IPs never logged) and
 *     redact authorization material
 *   · @fastify/rate-limit global default + blueprint-mandated route overrides
 *   · error handler that never leaks internals
 */
import Fastify from 'fastify';
import rateLimit from '@fastify/rate-limit';
import { createAuditService } from './services/audit.service.js';
import { createAuthService, httpError } from './services/auth.service.js';
import { createFraudService } from './services/fraud.service.js';
import { createMediaService } from './services/media.service.js';
import { createMessageService } from './services/message.service.js';
import { registerAuthRoutes } from './routes/auth.routes.js';
import { registerMeRoutes } from './routes/me.routes.js';
import { registerSocialRoutes } from './routes/social.routes.js';
import { registerMessageRoutes } from './routes/messages.routes.js';

export async function buildApp({ config, repo }) {
  const app = Fastify({
    logger: {
      level: config.logLevel,
      redact: [
        'req.headers.authorization',
        'req.headers.cookie',
        'req.headers["x-session-token"]',
        '*.password', '*.passwordHash', '*.token', '*.tokenHash', '*.bodyHashHex',
      ],
      serializers: {
        // The default serializer ships remoteAddress — ours doesn't. Raw IPs
        // are never logged, full stop.
        req: (req) => ({ id: req.id, method: req.method, url: req.url }),
        res: (res) => ({ statusCode: res.statusCode }),
        err: (err) => ({ type: err?.name, message: err?.message, code: err?.code, status: err?.status }),
      },
    },
    disableRequestLogging: false,
    bodyLimit: 32 * 1024, // JSON bodies are small; media never flows through JSON
  });

  // ---- hardening headers (every response, incl. errors)
  app.addHook('onSend', async (_req, reply) => {
    reply.header('Strict-Transport-Security', config.hsts);
    reply.header('X-Content-Type-Options', 'nosniff');
    reply.header('X-Frame-Options', 'DENY');
    reply.header('Referrer-Policy', 'no-referrer');
    reply.header('Permissions-Policy', 'camera=(), microphone=(), geolocation=()');
    reply.header('Cross-Origin-Resource-Policy', 'same-origin');
    reply.header('X-Permitted-Cross-Domain-Policies', 'none');
  });

  // ---- rate limiting (global default; route-level overrides in routes)
  await app.register(rateLimit, {
    global: true,
    max: config.rateLimits.global.max,
    timeWindow: config.rateLimits.global.windowMs,
    addHeadersOnExceeding: { 'x-ratelimit-limit': true, 'x-ratelimit-remaining': true, 'x-ratelimit-reset': true },
    addHeaders: { 'x-ratelimit-limit': true, 'x-ratelimit-remaining': true, 'x-ratelimit-reset': true, 'retry-after': true },
    errorResponseBuilder: () => ({
      error: { code: 'RATE_LIMITED', message: 'too many requests — slow down' },
    }),
  });

  // ---- services
  const audit = createAuditService(repo);
  const auth = createAuthService({ repo, config, audit });
  const fraud = createFraudService({ repo });
  const media = createMediaService({ config });
  const messages = createMessageService({ repo, config, audit });
  messages.fraud = fraud; // break the cycle explicitly

  const ctx = { config, repo, audit, auth, fraud, media, messages };

  // ---- auth gate shared by protected routes
  ctx.requireAuth = async (request) => {
    const header = request.headers.authorization ?? '';
    const [scheme, token] = header.split(' ');
    if (scheme !== 'Bearer' || !token) throw httpError(401, 'UNAUTHENTICATED', 'bearer token required');
    const session = await auth.authenticate(token);
    if (!session) throw httpError(401, 'UNAUTHENTICATED', 'session expired or revoked');
    request.user = session; // { userId, sessionId, deviceId }
    return session;
  };

  // ---- error handling: stable contract, zero internal leakage
  app.setErrorHandler((err, request, reply) => {
    const status = err.statusCode === 429 ? 429 : (err.status ?? 500);
    if (status >= 500) request.log.error({ err }, 'unhandled error');
    if (status === 429) {
      reply.status(429).send({ error: { code: 'RATE_LIMITED', message: 'too many requests — slow down' } });
      return;
    }
    reply.status(status).send({
      error: { code: err.code ?? 'INTERNAL', message: status >= 500 ? 'internal error' : err.message },
    });
  });
  app.setNotFoundHandler((_req, reply) => {
    reply.status(404).send({ error: { code: 'NOT_FOUND', message: 'route not found' } });
  });

  // ---- routes
  app.get('/healthz', async () => ({ ok: true, service: 'zephyr-server' }));
  await app.register(registerAuthRoutes, { prefix: '/v1', ctx });
  await app.register(registerMeRoutes, { prefix: '/v1/me', ctx });
  await app.register(registerSocialRoutes, { prefix: '/v1', ctx });
  await app.register(registerMessageRoutes, { prefix: '/v1', ctx });

  return app;
}
