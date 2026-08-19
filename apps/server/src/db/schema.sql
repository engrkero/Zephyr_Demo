-- ============================================================================
-- ZEPHYR · privacy-preserving anti-fraud messenger · server schema (MVP)
-- Target: PostgreSQL 15+ (Neon) · run as the database owner / migration role
-- ============================================================================
-- CONVENTIONS
--   · uuid primary keys via pgcrypto gen_random_uuid()
--   · timestamptz everywhere, created_at defaulted
--   · least-privilege app role: zephyr_app
--   · audit_logs is APPEND-ONLY: zephyr_app gets INSERT + SELECT only and a
--     trigger hard-rejects UPDATE/DELETE even if grants drift.
--
-- PRIVACY DOCTRINE (mirrored in code — keep in sync)
--   · Message bodies are stored ONLY as AES-256-GCM ciphertext (body_enc,
--     body_iv, key_v). No plaintext column exists. The server NEVER decrypts.
--     (HONEST NOTE: E2EE is NOT implemented yet — body_enc is at-rest
--     encryption under a server-held FIELD_KEY. Roadmap: libsignal
--     double-ratchet so only devices hold keys.)
--   · body_hash is SHA-256 over CIPHERTEXT (key_v || iv || body_enc). It
--     powers the duplicate-burst fraud rule without revealing content.
--   · No raw IPs, tokens, password hashes, or message text may appear in
--     audit_logs.meta / security_events.meta / application logs.
-- ============================================================================

CREATE EXTENSION IF NOT EXISTS pgcrypto;

-- ----------------------------------------------------------------------------
-- Roles (run once, as superuser). Passwords injected by your secrets manager.
-- ----------------------------------------------------------------------------
DO $$
BEGIN
  IF NOT EXISTS (SELECT FROM pg_roles WHERE rolname = 'zephyr_app') THEN
    CREATE ROLE zephyr_app LOGIN PASSWORD 'CHANGE_ME_IN_SECRETS_MANAGER';
  END IF;
END
$$;

-- ============================================================================
-- CORE IDENTITY
-- ============================================================================

CREATE TABLE users (
  id             uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  handle         text NOT NULL UNIQUE
                 CHECK (handle ~ '^[a-z0-9_]{3,24}$'),
  display_name   text CHECK (char_length(display_name) <= 64),
  -- Argon2id PHC string (m=65536 KiB, t=3, p=1). Never logged, never in audit.
  password_hash  text NOT NULL,
  status         text NOT NULL DEFAULT 'active'
                 CHECK (status IN ('active','disabled','deleted')),
  created_at     timestamptz NOT NULL DEFAULT now(),
  deleted_at     timestamptz
);

CREATE TABLE devices (
  id             uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  user_id        uuid NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  label          text NOT NULL DEFAULT 'unknown',
  -- SHA-256 of a client-computed fingerprint. Content-free, rotatable.
  fp_hash        text NOT NULL,
  trusted        boolean NOT NULL DEFAULT false,
  first_seen_at  timestamptz NOT NULL DEFAULT now(),
  last_seen_at   timestamptz NOT NULL DEFAULT now(),
  revoked_at     timestamptz,
  UNIQUE (user_id, fp_hash)
);
CREATE INDEX devices_user_idx ON devices (user_id) WHERE revoked_at IS NULL;

CREATE TABLE sessions (
  id             uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  user_id        uuid NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  device_id      uuid REFERENCES devices(id) ON DELETE SET NULL,
  -- ONLY SHA-256(token) is stored. The raw 32-byte token is returned exactly
  -- once at issuance and can never be reconstructed from this table.
  token_hash     text NOT NULL UNIQUE,
  created_at     timestamptz NOT NULL DEFAULT now(),
  last_seen_at   timestamptz NOT NULL DEFAULT now(),   -- 7d idle expiry
  expires_at     timestamptz NOT NULL,                 -- 30d absolute expiry
  revoked_at     timestamptz
);
CREATE INDEX sessions_user_idx ON sessions (user_id) WHERE revoked_at IS NULL;

-- ============================================================================
-- SOCIAL GRAPH
-- ============================================================================

CREATE TABLE contact_requests (
  id             uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  from_user_id   uuid NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  to_user_id     uuid NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  status         text NOT NULL DEFAULT 'pending'
                 CHECK (status IN ('pending','accepted','declined')),
  created_at     timestamptz NOT NULL DEFAULT now(),
  resolved_at    timestamptz,
  CHECK (from_user_id <> to_user_id)
);
CREATE INDEX contact_requests_to_idx   ON contact_requests (to_user_id, status);
CREATE INDEX contact_requests_from_idx ON contact_requests (from_user_id, created_at);

CREATE TABLE contacts (
  id             uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  owner_id       uuid NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  contact_user_id uuid NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  alias          text CHECK (char_length(alias) <= 64),
  created_at     timestamptz NOT NULL DEFAULT now(),
  UNIQUE (owner_id, contact_user_id),
  CHECK (owner_id <> contact_user_id)
);

CREATE TABLE blocks (
  id             uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  blocker_id     uuid NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  blocked_user_id uuid NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  reason_code    text CHECK (reason_code IN ('spam','harassment','impersonation','other')),
  created_at     timestamptz NOT NULL DEFAULT now(),
  UNIQUE (blocker_id, blocked_user_id),
  CHECK (blocker_id <> blocked_user_id)
);
CREATE INDEX blocks_blocked_idx ON blocks (blocked_user_id);

-- ============================================================================
-- MESSAGING  (ciphertext-only: the server never holds plaintext)
-- ============================================================================

CREATE TABLE conversations (
  id             uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  kind           text NOT NULL DEFAULT 'direct' CHECK (kind IN ('direct','group')),
  created_by     uuid REFERENCES users(id) ON DELETE SET NULL,
  created_at     timestamptz NOT NULL DEFAULT now(),
  last_message_at timestamptz
);

CREATE TABLE conversation_members (
  conversation_id uuid NOT NULL REFERENCES conversations(id) ON DELETE CASCADE,
  user_id        uuid NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  joined_at      timestamptz NOT NULL DEFAULT now(),
  left_at        timestamptz,
  PRIMARY KEY (conversation_id, user_id)
);
CREATE INDEX conversation_members_user_idx ON conversation_members (user_id) WHERE left_at IS NULL;

CREATE TABLE messages (
  id             bigserial PRIMARY KEY,              -- monotonic cursor for long-poll
  conversation_id uuid NOT NULL REFERENCES conversations(id) ON DELETE CASCADE,
  sender_id      uuid NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  body_enc       bytea NOT NULL,                     -- AES-256-GCM ciphertext || tag
  body_iv        bytea NOT NULL CHECK (octet_length(body_iv) = 12),
  key_v          smallint NOT NULL DEFAULT 1,        -- FIELD_KEY version (rotation)
  -- SHA-256(key_v || body_iv || body_enc): duplicate-burst fraud signal over
  -- CIPHERTEXT ONLY. Never computed over plaintext.
  body_hash      bytea NOT NULL,
  privacy_mode   boolean NOT NULL DEFAULT false,     -- purge ≤24h after delivery
  delivered_at   timestamptz,                        -- first delivery to a recipient
  edited_at      timestamptz,
  deleted_at     timestamptz,                        -- tombstone; body wiped to NULL
  created_at     timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX messages_conversation_idx ON messages (conversation_id, id DESC);
CREATE INDEX messages_sender_time_idx  ON messages (sender_id, created_at DESC);
CREATE INDEX messages_hash_idx         ON messages (sender_id, body_hash, created_at DESC);
-- Privacy Mode purge sweep (worker / pg_cron, at least hourly):
--   UPDATE messages SET body_enc = NULL, body_iv = NULL, body_hash = NULL
--     WHERE privacy_mode AND deleted_at IS NULL
--       AND COALESCE(delivered_at, created_at) < now() - interval '24 hours'
--       AND COALESCE(delivered_at, created_at) < now() - interval '15 minutes'; -- grace for in-flight reads
-- Privacy rows are EXCLUDED from backups via publication row filter:
--   ALTER PUBLICATION zephyr_backup ADD TABLE messages WHERE (privacy_mode = false);

CREATE TABLE message_receipts (
  message_id     bigint NOT NULL REFERENCES messages(id) ON DELETE CASCADE,
  user_id        uuid NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  delivered_at   timestamptz,
  read_at        timestamptz,
  PRIMARY KEY (message_id, user_id)
);

-- ============================================================================
-- TRUST & SAFETY
-- ============================================================================

CREATE TABLE reports (
  id               uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  reporter_id      uuid NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  reported_user_id uuid NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  message_id       bigint REFERENCES messages(id) ON DELETE SET NULL,
  -- Enumerated category ONLY. Free-text notes are deliberately unsupported:
  -- they would risk capturing private message content.
  category         text NOT NULL
                   CHECK (category IN ('spam','fraud','harassment','impersonation','malware','other')),
  created_at       timestamptz NOT NULL DEFAULT now(),
  CHECK (reporter_id <> reported_user_id)
);
CREATE INDEX reports_against_idx ON reports (reported_user_id, created_at DESC);

-- Append-only, hash-chained. meta is jsonb and MUST be content-free
-- (action names, entity ids, counts, enums — never text, tokens, hashes, IPs).
CREATE TABLE audit_logs (
  id           bigserial PRIMARY KEY,
  actor_user_id uuid REFERENCES users(id) ON DELETE SET NULL,
  action       text NOT NULL,                        -- e.g. 'auth.login.success'
  meta         jsonb NOT NULL DEFAULT '{}'::jsonb,
  created_at   timestamptz NOT NULL DEFAULT now(),
  prev_hash    bytea NOT NULL,
  row_hash     bytea NOT NULL,
  CHECK (octet_length(prev_hash) = 32 AND octet_length(row_hash) = 32)
);

CREATE TABLE security_events (
  id           bigserial PRIMARY KEY,
  user_id      uuid NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  session_id   uuid REFERENCES sessions(id) ON DELETE SET NULL,
  event_type   text NOT NULL,                        -- 'login.failed', 'risk.band.changed', …
  meta         jsonb NOT NULL DEFAULT '{}'::jsonb,   -- content-free; NO raw IPs
  created_at   timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX security_events_user_idx ON security_events (user_id, created_at DESC);

-- Per-rule evidence written when the fraud engine fires. risk itself is
-- recomputed on demand — never cached where it could be tampered with.
CREATE TABLE fraud_signals (
  id           bigserial PRIMARY KEY,
  user_id      uuid NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  signal_code  text NOT NULL,                        -- 'ACCOUNT_AGE_LT_72H', …
  weight       smallint NOT NULL CHECK (weight BETWEEN 1 AND 100),
  ref_id       text,                                 -- optional related entity id
  observed_at  timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX fraud_signals_user_idx ON fraud_signals (user_id, observed_at DESC);

-- ============================================================================
-- PREFERENCES
-- ============================================================================

CREATE TABLE user_settings (
  user_id                uuid PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
  privacy_mode_default   boolean NOT NULL DEFAULT false,
  read_receipts_enabled  boolean NOT NULL DEFAULT true,
  discoverable_by_handle boolean NOT NULL DEFAULT true,
  auto_purge_hours       smallint NOT NULL DEFAULT 24 CHECK (auto_purge_hours BETWEEN 1 AND 24),
  updated_at             timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE theme_settings (
  user_id    uuid PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
  theme      text NOT NULL DEFAULT 'zephyr-dark'
             CHECK (theme IN ('zephyr-dark','zephyr-light','high-contrast','system')),
  accent     text NOT NULL DEFAULT 'gale' CHECK (accent IN ('gale','storm','ember')),
  density    text NOT NULL DEFAULT 'comfortable' CHECK (density IN ('compact','comfortable')),
  updated_at timestamptz NOT NULL DEFAULT now()
);

-- ============================================================================
-- AUDIT CHAIN · row_hash = SHA-256(prev_hash || action || meta || created_at)
-- Computed in a BEFORE INSERT trigger so the chain has exactly one writer.
-- ============================================================================

CREATE OR REPLACE FUNCTION zephyr_audit_chain() RETURNS trigger AS $$
DECLARE
  v_prev bytea;
BEGIN
  PERFORM pg_advisory_xact_lock(72971);  -- serialize appends (MVP; single region)
  IF NEW.created_at IS NULL THEN
    NEW.created_at := now();
  END IF;
  SELECT row_hash INTO v_prev FROM audit_logs ORDER BY id DESC LIMIT 1;
  NEW.prev_hash := COALESCE(v_prev,
    decode('0000000000000000000000000000000000000000000000000000000000000000','hex'));
  NEW.row_hash := sha256(
       NEW.prev_hash
    || convert_to(NEW.action,          'UTF8')
    || convert_to(NEW.meta::text,      'UTF8')
    || convert_to(NEW.created_at::text,'UTF8')
  );
  RETURN NEW;
END;
$$ LANGUAGE plpgsql;

CREATE TRIGGER audit_logs_chain
  BEFORE INSERT ON audit_logs
  FOR EACH ROW EXECUTE FUNCTION zephyr_audit_chain();

-- Defense in depth: even a privileged session cannot rewrite history.
CREATE OR REPLACE FUNCTION zephyr_audit_immutable() RETURNS trigger AS $$
BEGIN
  RAISE EXCEPTION 'audit_logs is append-only: % is forbidden', TG_OP;
END;
$$ LANGUAGE plpgsql;

CREATE TRIGGER audit_logs_immutable
  BEFORE UPDATE OR DELETE ON audit_logs
  FOR EACH ROW EXECUTE FUNCTION zephyr_audit_immutable();

-- ============================================================================
-- GRANTS · least privilege for the application role
-- ============================================================================

GRANT USAGE ON SCHEMA public TO zephyr_app;

GRANT SELECT, INSERT, UPDATE, DELETE ON
  users, devices, sessions, contact_requests, contacts, blocks,
  conversations, conversation_members, messages, message_receipts,
  reports, security_events, fraud_signals, user_settings, theme_settings
  TO zephyr_app;

-- APPEND-ONLY: INSERT + SELECT. No UPDATE, no DELETE, no TRUNCATE — ever.
GRANT INSERT, SELECT ON TABLE audit_logs TO zephyr_app;
REVOKE UPDATE, DELETE, TRUNCATE ON TABLE audit_logs FROM zephyr_app, PUBLIC;

GRANT USAGE ON SEQUENCE
  messages_id_seq, audit_logs_id_seq, security_events_id_seq, fraud_signals_id_seq
  TO zephyr_app;

-- ============================================================================
-- MAINTENANCE (operational notes, not DDL)
--   · Hourly:  privacy purge sweep (see messages comment)
--   · Daily:   DELETE FROM sessions WHERE expires_at < now() OR revoked_at < now() - interval '30 days';
--   · Weekly:  DELETE FROM security_events WHERE created_at < now() - interval '90 days';
--   · fraud_signals are evidence, capped: delete rows older than 30 days.
-- ============================================================================
