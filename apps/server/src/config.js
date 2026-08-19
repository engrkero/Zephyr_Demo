/**
 * Centralised configuration. Fail loudly at boot on anything security-critical.
 */

function required(env, key) {
  const v = env[key];
  if (!v || String(v).trim() === '') {
    throw new Error(`Missing required env var: ${key}`);
  }
  return String(v).trim();
}

function hexKey(env, key, bytes) {
  const v = required(env, key);
  if (!/^[0-9a-fA-F]+$/.test(v) || v.length !== bytes * 2) {
    throw new Error(`${key} must be exactly ${bytes * 2} hex chars (${bytes} bytes)`);
  }
  return Buffer.from(v, 'hex');
}

function int(env, key, fallback) {
  const v = env[key];
  if (v === undefined || v === '') return fallback;
  const n = Number.parseInt(v, 10);
  if (!Number.isFinite(n)) throw new Error(`${key} must be an integer`);
  return n;
}

export function loadConfig(env) {
  const nodeEnv = env.NODE_ENV || 'development';
  return {
    nodeEnv,
    port: int(env, 'PORT', 8080),
    host: env.HOST || '0.0.0.0',
    logLevel: env.LOG_LEVEL || (nodeEnv === 'production' ? 'info' : 'debug'),

    databaseUrl: required(env, 'DATABASE_URL'),

    // AES-256 field key for at-rest message encryption (32 bytes).
    // HONEST NOTE: this is server-held encryption, NOT E2EE. Roadmap: libsignal
    // double-ratchet — then FIELD_KEY protects only local DB metadata.
    fieldKey: hexKey(env, 'FIELD_KEY', 32),
    fieldKeyVersion: int(env, 'FIELD_KEY_VERSION', 1),

    // HMAC key for short-lived signed media URLs (32 bytes).
    mediaSigningKey: hexKey(env, 'MEDIA_SIGNING_KEY', 32),
    mediaUrlTtlSeconds: int(env, 'MEDIA_URL_TTL_SECONDS', 300),
    mediaBaseUrl: env.MEDIA_BASE_URL || 'https://media.example.internal',
    imageMaxBytes: 5 * 1024 * 1024,   // ≤5MB
    voiceMaxBytes: 10 * 1024 * 1024,  // ≤10MB

    // Session policy: 7d idle / 30d absolute.
    sessionIdleDays: int(env, 'SESSION_IDLE_DAYS', 7),
    sessionAbsoluteDays: int(env, 'SESSION_ABSOLUTE_DAYS', 30),

    // Long-poll ceiling so a client can't pin a connection forever.
    longPollMaxMs: int(env, 'LONG_POLL_MAX_MS', 25_000),

    // HSTS (2 years, subdomains, preload-ready).
    hsts: 'max-age=63072000; includeSubDomains; preload',

    rateLimits: {
      // Blueprint: signup 5/10min, login 5/5min, send 60/min.
      signup: { max: int(env, 'RL_SIGNUP_MAX', 5), windowMs: int(env, 'RL_SIGNUP_WINDOW_MS', 10 * 60_000) },
      login: { max: int(env, 'RL_LOGIN_MAX', 5), windowMs: int(env, 'RL_LOGIN_WINDOW_MS', 5 * 60_000) },
      send: { max: int(env, 'RL_SEND_MAX', 60), windowMs: int(env, 'RL_SEND_WINDOW_MS', 60_000) },
      global: { max: int(env, 'RL_GLOBAL_MAX', 300), windowMs: 60_000 },
    },

    // Privacy Mode: delivered privacy messages purged ≤24h (see schema sweep).
    privacyPurgeMaxHours: 24,
  };
}
