export type Method = "GET" | "POST" | "PATCH" | "DELETE";

export interface Route {
  method: Method;
  path: string;
  desc: string;
  auth?: boolean;
  rate?: string;
  example?: { req?: string; res: string };
}

export interface RouteGroup {
  id: string;
  title: string;
  note: string;
  routes: Route[];
}

export const routeGroups: RouteGroup[] = [
  {
    id: "auth",
    title: "Auth",
    note: "Argon2id (m=64MiB, t=3) · token = 32 random bytes, only SHA-256(token) stored · 7d idle / 30d absolute",
    routes: [
      {
        method: "POST", path: "/v1/auth/signup", auth: false, rate: "5 / 10 min",
        desc: "Create account + first device + session. Token returned exactly once.",
        example: {
          req: `{ "handle": "wind_rider", "password": "•••• 12–128 chars ••••",\n  "deviceFp": "sha256-of-client-fingerprint", "deviceLabel": "pixel-9" }`,
          res: `201 { "user": { "id": "0f7c…", "handle": "wind_rider" },\n      "token": "Zk3v…(shown once)" }`,
        },
      },
      {
        method: "POST", path: "/v1/auth/login", auth: false, rate: "5 / 5 min",
        desc: "Issue a session. Failures are indistinguishable — no handle enumeration.",
        example: {
          req: `{ "handle": "wind_rider", "password": "••••••••••••" }`,
          res: `200 { "user": {…}, "token": "…", "newDevice": false }\n401 { "error": { "code": "INVALID_CREDENTIALS" } }`,
        },
      },
      { method: "POST", path: "/v1/auth/logout", auth: true, desc: "Revoke the current session; append-only audit row." },
    ],
  },
  {
    id: "me",
    title: "Me · Safety · Devices · Settings",
    note: "Everything scoped to the authenticated principal — no cross-user reads anywhere in this group.",
    routes: [
      { method: "GET", path: "/v1/me", auth: true, desc: "Public profile: id, handle, displayName." },
      { method: "PATCH", path: "/v1/me", auth: true, desc: "Update display name (public field). Audited, content-free." },
      {
        method: "GET", path: "/v1/me/safety", auth: true,
        desc: "Safety digest: privacy defaults, block/report counts, recent security events, recommendations, honest E2EE status.",
        example: { res: `200 { "privacy": { "autoPurgeHours": 24, … }, "blocks": 2,\n      "e2ee": { "implemented": false, "roadmap": "libsignal" } }` },
      },
      { method: "GET", path: "/v1/me/security/events", auth: true, desc: "Own security events: logins, new devices, risk-band changes. Meta is content-free; no raw IPs." },
      { method: "GET", path: "/v1/me/devices", auth: true, desc: "Devices with fingerprint hashes (never raw fingerprints)." },
      { method: "DELETE", path: "/v1/me/devices/:id", auth: true, desc: "Revoke a device and every session bound to it." },
      { method: "POST", path: "/v1/me/devices/revoke-all", auth: true, desc: "Kill all sessions except the calling one." },
      { method: "GET", path: "/v1/me/settings", auth: true, desc: "Privacy-mode default, receipts, discoverability, auto-purge ≤24h." },
      { method: "PATCH", path: "/v1/me/settings", auth: true, desc: "Partial update with validation; audited." },
      { method: "GET", path: "/v1/me/settings/theme", auth: true, desc: "zephyr-dark · zephyr-light · high-contrast · system." },
      { method: "PATCH", path: "/v1/me/settings/theme", auth: true, desc: "Theme, accent (gale/storm/ember), density." },
    ],
  },
  {
    id: "social",
    title: "Contacts · Blocks · Reports",
    note: "Blocks fail closed with a generic 403 — probing can never learn it was blocked. Reports carry an enum category only.",
    routes: [
      { method: "GET", path: "/v1/contacts", auth: true, desc: "Accepted contacts with local aliases." },
      { method: "DELETE", path: "/v1/contacts/:userId", auth: true, desc: "Remove a contact (does not delete history)." },
      { method: "POST", path: "/v1/contacts/requests", auth: true, rate: "burst-capped", desc: "Send a request. Refused across blocks without revealing block state." },
      { method: "GET", path: "/v1/contacts/requests?dir=in|out", auth: true, desc: "Inbox / outbox of pending and resolved requests." },
      { method: "POST", path: "/v1/contacts/requests/:id/accept", auth: true, desc: "Mutual contact + direct conversation provisioned atomically." },
      { method: "POST", path: "/v1/contacts/requests/:id/decline", auth: true, desc: "Decline; the sender sees only the status flip." },
      { method: "GET", path: "/v1/blocks", auth: true, desc: "Who you have blocked." },
      { method: "POST", path: "/v1/blocks", auth: true, desc: "Block with optional reason enum. Immediate effect on sends/requests." },
      { method: "DELETE", path: "/v1/blocks/:userId", auth: true, desc: "Unblock." },
      {
        method: "POST", path: "/v1/reports", auth: true, rate: "10 / 5 min",
        desc: "File abuse report by user or message ref. Category enum only — no free-text field exists, so reports cannot carry message content.",
        example: {
          req: `{ "messageId": 4127, "category": "spam" }`,
          res: `201 { "id": "9b1e…" }`,
        },
      },
    ],
  },
  {
    id: "messages",
    title: "Conversations · Messages · Media",
    note: "Bodies are plaintext exactly once — inside encryptBody(). Only body_enc / body_iv / key_v are stored or echoed.",
    routes: [
      { method: "GET", path: "/v1/conversations", auth: true, desc: "Conversations ordered by last activity." },
      { method: "POST", path: "/v1/conversations", auth: true, desc: "Open a direct conversation with an accepted contact." },
      { method: "GET", path: "/v1/conversations/:id", auth: true, desc: "Conversation metadata (membership-checked, 404 otherwise)." },
      { method: "GET", path: "/v1/conversations/:id/messages", auth: true, desc: "Ciphertext-only history with monotonic cursor." },
      { method: "GET", path: "/v1/conversations/:id/poll", auth: true, desc: "Long-poll up to 25s for new rows; wakes instantly on send/receipt." },
      {
        method: "POST", path: "/v1/conversations/:id/messages", auth: true, rate: "60 / min",
        desc: "Send: membership → block check → fraud gate (critical ⇒ 423) → AES-256-GCM seal → insert → audit.",
        example: {
          req: `{ "body": "plaintext dies in this frame", "privacyMode": true }`,
          res: `201 { "id": 4127, "bodyEnc": "base64 ciphertext‖tag",\n      "bodyIv": "…", "keyV": 1, "privacyMode": true }`,
        },
      },
      { method: "PATCH", path: "/v1/messages/:id", auth: true, desc: "Author-only edit; body re-sealed with a fresh IV." },
      { method: "DELETE", path: "/v1/messages/:id", auth: true, desc: "Tombstone: ciphertext wiped to NULL, flag remains." },
      { method: "POST", path: "/v1/messages/:id/receipts", auth: true, desc: "delivered | read. First delivery starts the Privacy-Mode purge clock." },
      {
        method: "POST", path: "/v1/media/urls", auth: true,
        desc: "HMAC-signed PUT/GET pair, ≤5min TTL. Ceilings enforced pre-upload: image ≤5MB, voice ≤10MB.",
        example: { res: `201 { "putUrl": "…?t=v1.…", "getUrl": "…",\n      "expiresAt": "…", "maxBytes": 5242880 }` },
      },
      { method: "GET", path: "/v1/media/verify", auth: false, desc: "Storage-adapter callback: validates token purpose, scope and expiry." },
    ],
  },
];

/* ------------------------------------------------------------------ schema */

export interface Column { name: string; type: string; note?: string; flag?: "ciphertext" | "purged" | "hash" | "append" }
export interface Table {
  name: string;
  purpose: string;
  badge?: "APPEND-ONLY" | "CIPHERTEXT-ONLY" | "SUPPORTING";
  columns: Column[];
}

export const tables: Table[] = [
  {
    name: "users", purpose: "Identity. Argon2id PHC hash lives here and nowhere else.",
    columns: [
      { name: "id", type: "uuid pk" }, { name: "handle", type: "text unique", note: "^[a-z0-9_]{3,24}$" },
      { name: "display_name", type: "text" }, { name: "password_hash", type: "text", note: "argon2id m=64MiB t=3 — never logged" },
      { name: "status", type: "enum", note: "active · disabled · deleted" }, { name: "created_at", type: "timestamptz", note: "drives the <72h fraud weight" },
    ],
  },
  {
    name: "devices", purpose: "Client devices by fingerprint hash — the +10 new-device signal reads first_seen_at.",
    columns: [
      { name: "id", type: "uuid pk" }, { name: "user_id", type: "fk users" },
      { name: "fp_hash", type: "text", note: "SHA-256 of client fingerprint, rotatable", flag: "hash" },
      { name: "trusted", type: "boolean" }, { name: "first_seen_at", type: "timestamptz" }, { name: "revoked_at", type: "timestamptz" },
    ],
  },
  {
    name: "sessions", purpose: "Bearer sessions. Only SHA-256(token) is stored — the table cannot recreate a token.",
    columns: [
      { name: "id", type: "uuid pk" }, { name: "token_hash", type: "text unique", note: "SHA-256 of 32-byte random token", flag: "hash" },
      { name: "last_seen_at", type: "timestamptz", note: "7-day idle expiry" },
      { name: "expires_at", type: "timestamptz", note: "30-day absolute expiry" }, { name: "revoked_at", type: "timestamptz" },
    ],
  },
  {
    name: "contacts", purpose: "Accepted, mutual edges with local aliases.",
    columns: [
      { name: "owner_id", type: "fk users" }, { name: "contact_user_id", type: "fk users" },
      { name: "alias", type: "text" }, { name: "created_at", type: "timestamptz" },
    ],
  },
  {
    name: "contact_requests", purpose: "Pending/accepted/declined requests. The >10/24h burst weighs +10.",
    badge: "SUPPORTING",
    columns: [
      { name: "from_user_id", type: "fk users" }, { name: "to_user_id", type: "fk users" },
      { name: "status", type: "enum" }, { name: "created_at", type: "timestamptz" },
    ],
  },
  {
    name: "blocks", purpose: "Hard edges. Sends across a block get a generic 403 — block state is never disclosed.",
    columns: [
      { name: "blocker_id", type: "fk users" }, { name: "blocked_user_id", type: "fk users" },
      { name: "reason_code", type: "enum" }, { name: "created_at", type: "timestamptz" },
    ],
  },
  {
    name: "conversations", purpose: "Direct (group-ready) containers with last-activity ordering.",
    columns: [
      { name: "id", type: "uuid pk" }, { name: "kind", type: "enum", note: "direct · group" },
      { name: "created_by", type: "fk users" }, { name: "last_message_at", type: "timestamptz" },
    ],
  },
  {
    name: "conversation_members", purpose: "Membership + join/leave. Every read/write is membership-checked.",
    badge: "SUPPORTING",
    columns: [
      { name: "conversation_id", type: "fk conversations" }, { name: "user_id", type: "fk users" },
      { name: "joined_at", type: "timestamptz" }, { name: "left_at", type: "timestamptz" },
    ],
  },
  {
    name: "messages", purpose: "Ciphertext-only store. No plaintext column exists by design.",
    badge: "CIPHERTEXT-ONLY",
    columns: [
      { name: "id", type: "bigserial", note: "monotonic long-poll cursor" },
      { name: "body_enc", type: "bytea", note: "AES-256-GCM ciphertext ‖ 16B tag", flag: "ciphertext" },
      { name: "body_iv", type: "bytea(12)", note: "random nonce, never reused", flag: "ciphertext" },
      { name: "key_v", type: "smallint", note: "FIELD_KEY version — rotation without rewrite", flag: "ciphertext" },
      { name: "body_hash", type: "bytea", note: "SHA-256 over CIPHERTEXT — dup-burst signal", flag: "hash" },
      { name: "privacy_mode", type: "boolean", note: "purged ≤24h after delivery, excluded from backups", flag: "purged" },
      { name: "delivered_at", type: "timestamptz", note: "starts the purge clock", flag: "purged" },
      { name: "deleted_at", type: "timestamptz", note: "tombstone — body wiped to NULL" },
    ],
  },
  {
    name: "message_receipts", purpose: "delivered/read per recipient; wakes the sender's long-poll.",
    badge: "SUPPORTING",
    columns: [
      { name: "message_id", type: "fk messages" }, { name: "user_id", type: "fk users" },
      { name: "delivered_at", type: "timestamptz" }, { name: "read_at", type: "timestamptz" },
    ],
  },
  {
    name: "reports", purpose: "Abuse reports. Enum category only — deliberately no free-text note field.",
    columns: [
      { name: "reporter_id", type: "fk users" }, { name: "reported_user_id", type: "fk users" },
      { name: "message_id", type: "fk messages?", note: "optional anchor" },
      { name: "category", type: "enum", note: "spam · fraud · harassment · impersonation · malware · other" },
    ],
  },
  {
    name: "audit_logs", purpose: "Hash-chained, append-only. zephyr_app holds INSERT+SELECT only; a trigger hard-rejects UPDATE/DELETE.",
    badge: "APPEND-ONLY",
    columns: [
      { name: "id", type: "bigserial" }, { name: "actor_user_id", type: "uuid?" },
      { name: "action", type: "text", note: "auth.login.success · message.send · …" },
      { name: "meta", type: "jsonb", note: "content-free: ids, enums, counts — never text/IPs/tokens" },
      { name: "prev_hash", type: "bytea(32)", note: "previous link", flag: "append" },
      { name: "row_hash", type: "bytea(32)", note: "SHA-256(prev‖action‖meta‖created_at)", flag: "append" },
    ],
  },
  {
    name: "security_events", purpose: "User-visible security trail: logins, new devices, risk-band changes. 90-day TTL.",
    columns: [
      { name: "user_id", type: "fk users" }, { name: "event_type", type: "text" },
      { name: "meta", type: "jsonb", note: "content-free; no raw IPs" }, { name: "created_at", type: "timestamptz" },
    ],
  },
  {
    name: "user_settings", purpose: "Privacy posture: privacy-mode default, receipts, discoverability, auto-purge ≤24h.",
    columns: [
      { name: "user_id", type: "uuid pk" }, { name: "privacy_mode_default", type: "boolean" },
      { name: "read_receipts_enabled", type: "boolean" }, { name: "discoverable_by_handle", type: "boolean" },
      { name: "auto_purge_hours", type: "smallint", note: "1–24" },
    ],
  },
  {
    name: "theme_settings", purpose: "Appearance: theme, accent, density.",
    columns: [
      { name: "user_id", type: "uuid pk" }, { name: "theme", type: "enum", note: "zephyr-dark · zephyr-light · high-contrast · system" },
      { name: "accent", type: "enum", note: "gale · storm · ember" }, { name: "density", type: "enum" },
    ],
  },
  {
    name: "fraud_signals", purpose: "Per-rule evidence written when the engine fires. Risk itself is recomputed, never cached.",
    columns: [
      { name: "user_id", type: "fk users" }, { name: "signal_code", type: "text", note: "ACCOUNT_AGE_LT_72H · REPORTS_7D · …" },
      { name: "weight", type: "smallint" }, { name: "observed_at", type: "timestamptz" },
    ],
  },
];

/* ------------------------------------------------------------- fraud rules */

export interface FraudRule {
  code: string;
  label: string;
  weight: number;
  cap?: string;
  detail: string;
  inputKey: string;
  kind: "number" | "toggle";
  max?: number;
  unit?: string;
  thresholdLabel: string;
}

export const fraudRules: FraudRule[] = [
  { code: "ACCOUNT_AGE_LT_72H", label: "Account age < 72h", weight: 25, detail: "Brand-new identities carry the highest prior risk.", inputKey: "accountAgeH", kind: "number", max: 200, unit: "h", thresholdLabel: "fires below 72h" },
  { code: "REPORTS_7D", label: "Reports ≥2 in 7 days", weight: 20, cap: "cap +40", detail: "+20 per report once the ≥2 threshold is crossed, capped at +40.", inputKey: "reports7d", kind: "number", max: 8, unit: "reports", thresholdLabel: "≥2 → +20 each, cap 40" },
  { code: "VELOCITY_GT_30_MIN", label: "Velocity > 30 msgs/min", weight: 20, detail: "Sustained send rate no human types.", inputKey: "msgsPerMin", kind: "number", max: 80, unit: "msg/min", thresholdLabel: "fires above 30/min" },
  { code: "SUSPICIOUS_DOMAIN", label: "Suspicious domain", weight: 15, detail: "Matched against PUBLIC profile fields (handle, display name) — never message bodies.", inputKey: "suspiciousDomain", kind: "toggle", thresholdLabel: "public profile fields only" },
  { code: "BODY_HASH_BURST_GE5_1H", label: "Identical body_hash burst ≥5/1h", weight: 15, detail: "SHA-256 over ciphertext — detects copy-paste floods without reading a word.", inputKey: "identicalBurst", kind: "number", max: 12, unit: "copies", thresholdLabel: "≥5 identical in 1h" },
  { code: "NEW_DEVICE", label: "New / untrusted device", weight: 10, detail: "Device first seen <24h ago, or not yet trusted.", inputKey: "newDevice", kind: "toggle", thresholdLabel: "<24h old or untrusted" },
  { code: "REQUEST_BURST_GT10_24H", label: "Request burst > 10/24h", weight: 10, detail: "Contact-request spraying is the classic fraud funnel opener.", inputKey: "requests24h", kind: "number", max: 30, unit: "req/24h", thresholdLabel: "fires above 10" },
];

export const bands = [
  { name: "normal", range: "0–29", action: "no friction", color: "var(--color-gale)" },
  { name: "elevated", range: "30–59", action: "signals logged", color: "var(--color-flare)" },
  { name: "high", range: "60–84", action: "signals + receipts delayed", color: "#f2913d" },
  { name: "critical", range: "85–100", action: "outbound paused · HTTP 423", color: "var(--color-ember)" },
];

/* --------------------------------------------------------------- security */

export const hardConstraints = [
  "Never decrypt or pattern-match private message content — no decrypt primitive exists in the codebase.",
  "Never log plaintext, tokens, hashes, or raw IPs — logger serializers drop remoteAddress entirely.",
  "Privacy Mode messages purged ≤24h after delivery and excluded from backups via publication row filter.",
  "audit_logs is append-only: INSERT+SELECT grants only, plus a trigger that rejects UPDATE/DELETE.",
  "E2EE not yet implemented — bodies are at-rest encrypted under FIELD_KEY; roadmap is libsignal double-ratchet.",
];

export const fileTree = [
  "apps/server",
  "├─ src/db/schema.sql        13 tables · hash-chain trigger · append-only grants",
  "├─ src/index.js             boot · graceful shutdown",
  "├─ src/app.js               Fastify factory · HSTS · redacted logs · rate limits",
  "├─ src/config.js            env validation · key material checks",
  "├─ src/db/pg.js             Neon repo adapter (the only SQL in the codebase)",
  "├─ src/services/crypto      AES-256-GCM seal · ciphertext-only body_hash",
  "├─ src/services/audit       chain append + full verifier + meta sanitiser",
  "├─ src/services/auth        argon2id · 32B tokens · 7d/30d TTL",
  "├─ src/services/fraud       7 weighted rules · risk = min(100, Σ)",
  "├─ src/services/media       HMAC-signed URLs · 5MB / 10MB ceilings",
  "├─ src/services/message     send/edit/delete/receipts · long-poll hub",
  "├─ src/routes/              auth · me · social · messages (+media)",
  "├─ .env.example             every knob documented",
  "└─ tests/                   vitest: unit + full e2e flow on a fake repo",
];

export const auditActions = [
  "auth.signup", "auth.login.success", "auth.login.failed", "auth.logout",
  "contact.request.send", "contact.request.accept", "contact.request.decline",
  "block.create", "block.remove", "report.file", "message.send", "message.edit",
  "message.delete", "device.revoke", "device.revoke_all", "settings.update",
  "theme.update", "media.urls.issue", "conversation.create", "user.profile.update",
];
