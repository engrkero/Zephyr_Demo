/**
 * ZEPHYR server · entrypoint (Node 20, Fastify 4, PostgreSQL/Neon)
 *
 * Boot order: config → db pool + repo → services → app → listen.
 * Privacy: the logger redacts auth headers and body fields; raw IPs, tokens,
 * hashes and message content never reach stdout (see app.js serializers).
 */
import 'dotenv/config';
import { loadConfig } from './config.js';
import { createPgPool, createPgRepo } from './db/pg.js';
import { buildApp } from './app.js';

async function main() {
  const config = loadConfig(process.env);
  const pool = createPgPool(config);
  const repo = createPgRepo(pool);

  const app = await buildApp({ config, repo });

  // Fail fast, not half-open.
  await app.ready();

  const shutdown = async (signal) => {
    app.log.info({ signal }, 'draining');
    const timer = setTimeout(() => process.exit(1), 10_000).unref();
    try {
      await app.close();            // stops accepting, drains in-flight
      await pool.end();
      clearTimeout(timer);
      process.exit(0);
    } catch {
      process.exit(1);
    }
  };
  process.once('SIGTERM', () => shutdown('SIGTERM'));
  process.once('SIGINT', () => shutdown('SIGINT'));

  await app.listen({ port: config.port, host: config.host });
}

main().catch((err) => {
  // Structured, content-free: the stack is safe, the payload may not be.
  console.error({ msg: 'fatal boot failure', name: err?.name }, err?.stack);
  process.exit(1);
});
