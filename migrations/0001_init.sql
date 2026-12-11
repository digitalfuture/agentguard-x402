-- AgentGuard D1 Schema: Manifest Hash Pinning, Endpoint Reputation, Request Metrics

CREATE TABLE IF NOT EXISTS manifest_snapshots (
  server_id TEXT PRIMARY KEY,
  manifest_hash TEXT NOT NULL,
  tool_count INTEGER NOT NULL DEFAULT 0,
  tool_names_json TEXT NOT NULL DEFAULT '[]',
  last_risk_score INTEGER NOT NULL DEFAULT 0,
  first_seen_at TEXT NOT NULL,
  last_seen_at TEXT NOT NULL,
  change_count INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS endpoint_reputation (
  endpoint_key TEXT PRIMARY KEY,
  target_url TEXT NOT NULL,
  total_checks INTEGER NOT NULL DEFAULT 0,
  healthy_checks INTEGER NOT NULL DEFAULT 0,
  anomaly_count INTEGER NOT NULL DEFAULT 0,
  avg_latency_ms INTEGER NOT NULL DEFAULT 0,
  last_status_code INTEGER,
  last_price_usd REAL,
  last_risk_score INTEGER NOT NULL DEFAULT 0,
  first_checked_at TEXT NOT NULL,
  last_checked_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS request_metrics (
  day TEXT NOT NULL,
  route TEXT NOT NULL,
  paid_calls INTEGER NOT NULL DEFAULT 0,
  free_calls INTEGER NOT NULL DEFAULT 0,
  challenges_402 INTEGER NOT NULL DEFAULT 0,
  errors INTEGER NOT NULL DEFAULT 0,
  revenue_micro_usdc INTEGER NOT NULL DEFAULT 0,
  PRIMARY KEY (day, route)
);
