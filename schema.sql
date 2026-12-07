CREATE TABLE IF NOT EXISTS api_keys (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  name TEXT NOT NULL,
  key_hash TEXT NOT NULL UNIQUE,
  active INTEGER NOT NULL DEFAULT 1,
  created_at INTEGER NOT NULL DEFAULT (CAST(strftime('%s','now') AS INTEGER))
);

CREATE TABLE IF NOT EXISTS request_logs (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  created_at INTEGER NOT NULL DEFAULT (CAST(strftime('%s','now') AS INTEGER)),
  client TEXT,
  task TEXT,
  provider TEXT,
  model TEXT,
  status INTEGER,
  stream INTEGER NOT NULL DEFAULT 0,
  latency_ms INTEGER,
  fallback_chain TEXT,
  error TEXT
);

CREATE INDEX IF NOT EXISTS idx_logs_created ON request_logs (created_at);

CREATE INDEX IF NOT EXISTS idx_logs_provider ON request_logs (provider, created_at);

CREATE INDEX IF NOT EXISTS idx_logs_client ON request_logs (client, created_at);

CREATE TABLE IF NOT EXISTS provider_state (
  provider TEXT PRIMARY KEY,
  cooldown_until INTEGER NOT NULL DEFAULT 0,
  last_status INTEGER,
  fail_count INTEGER NOT NULL DEFAULT 0,
  updated_at INTEGER NOT NULL DEFAULT (CAST(strftime('%s','now') AS INTEGER))
);

INSERT OR IGNORE INTO provider_state (provider) VALUES ('google'), ('groq'), ('openrouter'), ('nvidia'), ('workers_ai');
