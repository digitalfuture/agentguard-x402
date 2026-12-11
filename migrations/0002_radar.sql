-- AgentPulse Radar Index: live catalog of x402 services audited for availability, price, and safety

CREATE TABLE IF NOT EXISTS radar_endpoints (
  endpoint_url TEXT PRIMARY KEY,
  provider_name TEXT NOT NULL,
  description TEXT NOT NULL DEFAULT '',
  tags_json TEXT NOT NULL DEFAULT '[]',
  method TEXT NOT NULL DEFAULT 'GET',
  network TEXT NOT NULL DEFAULT 'eip155:8453',
  price_usd REAL,
  verdict TEXT NOT NULL DEFAULT 'caution',
  risk_score INTEGER NOT NULL DEFAULT 0,
  http_status INTEGER,
  latency_ms INTEGER NOT NULL DEFAULT 0,
  is_x402 INTEGER NOT NULL DEFAULT 0,
  source TEXT NOT NULL DEFAULT 'circle',
  last_audited_at TEXT NOT NULL
);
