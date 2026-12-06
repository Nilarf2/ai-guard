-- Cloudflare D1 / SQLite schema for AI-Guard (`muse-guard`)
-- Apply on a fresh Cloudflare D1 database via:
--   npx wrangler d1 execute ai-guard-logs --remote --file=./schema.sql

CREATE TABLE IF NOT EXISTS audit_logs (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  ts TEXT NOT NULL,
  path TEXT NOT NULL,
  method TEXT NOT NULL,
  model TEXT NOT NULL,
  decision TEXT NOT NULL,
  category TEXT NOT NULL,
  score REAL NOT NULL DEFAULT 0,
  scores_json TEXT NOT NULL DEFAULT '',
  provider TEXT NOT NULL DEFAULT '',
  prompt_text TEXT NOT NULL DEFAULT '',
  prompt_len INTEGER NOT NULL DEFAULT 0,
  image_count INTEGER NOT NULL DEFAULT 0,
  images_json TEXT NOT NULL DEFAULT '',
  fields_json TEXT NOT NULL DEFAULT '',
  client_ip TEXT NOT NULL DEFAULT '',
  token_hint TEXT NOT NULL DEFAULT '',
  user_agent TEXT NOT NULL DEFAULT '',
  upstream_status INTEGER,
  latency_ms INTEGER NOT NULL DEFAULT 0,
  error_msg TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS idx_audit_logs_ts ON audit_logs (ts DESC);
CREATE INDEX IF NOT EXISTS idx_audit_logs_decision_ts ON audit_logs (decision, ts DESC);
CREATE INDEX IF NOT EXISTS idx_audit_logs_model_ts ON audit_logs (model, ts DESC);

CREATE TABLE IF NOT EXISTS audit_images (
  sha256 TEXT NOT NULL,
  part INTEGER NOT NULL,
  mime_type TEXT NOT NULL,
  data_b64 TEXT NOT NULL,
  created_at TEXT NOT NULL,
  PRIMARY KEY (sha256, part)
);
CREATE INDEX IF NOT EXISTS idx_audit_images_created ON audit_images (created_at);

CREATE TABLE IF NOT EXISTS suppressed_media (
  sha256 TEXT PRIMARY KEY,
  reason TEXT NOT NULL DEFAULT '',
  created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS prompt_allowlist (
  prompt_hash TEXT PRIMARY KEY,
  profile TEXT NOT NULL DEFAULT '*',
  sample_text TEXT NOT NULL DEFAULT '',
  note TEXT NOT NULL DEFAULT '',
  added_by TEXT NOT NULL DEFAULT '',
  created_at TEXT NOT NULL,
  expires_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS feishu_events (
  event_id TEXT PRIMARY KEY,
  created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS gateway_settings (
  key TEXT PRIMARY KEY,
  value TEXT NOT NULL,
  updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS blocked_entities (
  entity_key TEXT PRIMARY KEY,
  entity_type TEXT NOT NULL,
  entity_value TEXT NOT NULL,
  reason TEXT NOT NULL DEFAULT '',
  added_by TEXT NOT NULL DEFAULT '',
  created_at TEXT NOT NULL,
  expires_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS async_task_digests (
  task_key TEXT PRIMARY KEY,
  shas_json TEXT NOT NULL DEFAULT '[]',
  prompt_hash TEXT NOT NULL DEFAULT '',
  created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_async_task_digests_created ON async_task_digests (created_at);
