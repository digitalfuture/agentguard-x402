import type { D1DatabaseLike } from "../types.js";

export interface ManifestSnapshot {
  serverId: string;
  manifestHash: string;
  toolCount: number;
  toolNames: string[];
  lastRiskScore: number;
  firstSeenAt: string;
  lastSeenAt: string;
  changeCount: number;
}

export interface EndpointReputationRecord {
  endpointKey: string;
  targetUrl: string;
  totalChecks: number;
  healthyChecks: number;
  anomalyCount: number;
  avgLatencyMs: number;
  lastStatusCode: number | null;
  lastPriceUsd: number | null;
  lastRiskScore: number;
  firstCheckedAt: string;
  lastCheckedAt: string;
}

export interface RadarEndpointRecord {
  endpointUrl: string;
  providerName: string;
  description: string;
  tags: string[];
  method: string;
  network: string;
  priceUsd: number | null;
  verdict: string;
  riskScore: number;
  httpStatus: number | null;
  latencyMs: number;
  isX402: boolean;
  source: string;
  lastAuditedAt: string;
}

export interface ApiKeyRecord {
  keyHash: string;
  keyPrefix: string;
  balanceMicroUsdc: number;
  totalDepositedMicroUsdc: number;
  totalSpentMicroUsdc: number;
  callsCount: number;
  createdAt: string;
  lastUsedAt: string | null;
}

export interface UsdcClaimRecord {
  txHash: string;
  keyHash: string;
  payerAddress: string;
  amountMicroUsdc: number;
  claimedAt: string;
}

export interface GuardStore {
  getManifestSnapshot(serverId: string): Promise<ManifestSnapshot | null>;
  saveManifestSnapshot(snapshot: ManifestSnapshot): Promise<void>;
  getEndpointReputation(endpointKey: string): Promise<EndpointReputationRecord | null>;
  saveEndpointReputation(record: EndpointReputationRecord): Promise<void>;
  saveRadarEndpoint(record: RadarEndpointRecord): Promise<void>;
  listRadarEndpoints(limit?: number): Promise<RadarEndpointRecord[]>;
  getApiKey(keyHash: string): Promise<ApiKeyRecord | null>;
  getUsdcClaim(txHash: string): Promise<UsdcClaimRecord | null>;
  creditApiKeyFromClaim(
    claim: UsdcClaimRecord,
    keyPrefix: string
  ): Promise<{ credited: boolean; key: ApiKeyRecord | null }>;
  debitApiKey(
    keyHash: string,
    amountMicroUsdc: number
  ): Promise<{ ok: boolean; balanceMicroUsdc: number }>;
  recordMetric(
    route: string,
    kind: "paid" | "free" | "challenge_402" | "error",
    revenueMicroUsdc?: number
  ): Promise<void>;
  getMetricsSummary(): Promise<Array<Record<string, unknown>>>;
}

export class MemoryGuardStore implements GuardStore {
  private manifests = new Map<string, ManifestSnapshot>();
  private endpoints = new Map<string, EndpointReputationRecord>();
  private radar = new Map<string, RadarEndpointRecord>();
  private apiKeys = new Map<string, ApiKeyRecord>();
  private usdcClaims = new Map<string, UsdcClaimRecord>();
  private metrics = new Map<
    string,
    {
      day: string;
      route: string;
      paid_calls: number;
      free_calls: number;
      challenges_402: number;
      errors: number;
      revenue_micro_usdc: number;
    }
  >();

  async getManifestSnapshot(serverId: string): Promise<ManifestSnapshot | null> {
    return this.manifests.get(serverId) ?? null;
  }

  async saveManifestSnapshot(snapshot: ManifestSnapshot): Promise<void> {
    this.manifests.set(snapshot.serverId, snapshot);
  }

  async getEndpointReputation(endpointKey: string): Promise<EndpointReputationRecord | null> {
    return this.endpoints.get(endpointKey) ?? null;
  }

  async saveEndpointReputation(record: EndpointReputationRecord): Promise<void> {
    this.endpoints.set(record.endpointKey, record);
  }

  async saveRadarEndpoint(record: RadarEndpointRecord): Promise<void> {
    this.radar.set(record.endpointUrl, record);
  }

  async listRadarEndpoints(limit = 50): Promise<RadarEndpointRecord[]> {
    return Array.from(this.radar.values())
      .sort((a, b) => a.riskScore - b.riskScore || a.latencyMs - b.latencyMs)
      .slice(0, limit);
  }

  async getApiKey(keyHash: string): Promise<ApiKeyRecord | null> {
    return this.apiKeys.get(keyHash) ?? null;
  }

  async getUsdcClaim(txHash: string): Promise<UsdcClaimRecord | null> {
    return this.usdcClaims.get(txHash.toLowerCase()) ?? null;
  }

  async creditApiKeyFromClaim(
    claim: UsdcClaimRecord,
    keyPrefix: string
  ): Promise<{ credited: boolean; key: ApiKeyRecord | null }> {
    const normalizedTx = claim.txHash.toLowerCase();
    if (this.usdcClaims.has(normalizedTx)) {
      return { credited: false, key: this.apiKeys.get(claim.keyHash) ?? null };
    }
    this.usdcClaims.set(normalizedTx, { ...claim, txHash: normalizedTx });
    const existing = this.apiKeys.get(claim.keyHash);
    const updated: ApiKeyRecord = existing
      ? {
          ...existing,
          balanceMicroUsdc: existing.balanceMicroUsdc + claim.amountMicroUsdc,
          totalDepositedMicroUsdc: existing.totalDepositedMicroUsdc + claim.amountMicroUsdc,
        }
      : {
          keyHash: claim.keyHash,
          keyPrefix,
          balanceMicroUsdc: claim.amountMicroUsdc,
          totalDepositedMicroUsdc: claim.amountMicroUsdc,
          totalSpentMicroUsdc: 0,
          callsCount: 0,
          createdAt: claim.claimedAt,
          lastUsedAt: null,
        };
    this.apiKeys.set(claim.keyHash, updated);
    return { credited: true, key: updated };
  }

  async debitApiKey(
    keyHash: string,
    amountMicroUsdc: number
  ): Promise<{ ok: boolean; balanceMicroUsdc: number }> {
    const existing = this.apiKeys.get(keyHash);
    if (!existing || existing.balanceMicroUsdc < amountMicroUsdc) {
      return { ok: false, balanceMicroUsdc: existing?.balanceMicroUsdc ?? 0 };
    }
    existing.balanceMicroUsdc -= amountMicroUsdc;
    existing.totalSpentMicroUsdc += amountMicroUsdc;
    existing.callsCount += 1;
    existing.lastUsedAt = new Date().toISOString();
    return { ok: true, balanceMicroUsdc: existing.balanceMicroUsdc };
  }

  async recordMetric(
    route: string,
    kind: "paid" | "free" | "challenge_402" | "error",
    revenueMicroUsdc = 0
  ): Promise<void> {
    const day = new Date().toISOString().slice(0, 10);
    const key = `${day}|${route}`;
    const existing = this.metrics.get(key) ?? {
      day,
      route,
      paid_calls: 0,
      free_calls: 0,
      challenges_402: 0,
      errors: 0,
      revenue_micro_usdc: 0,
    };
    if (kind === "paid") existing.paid_calls += 1;
    if (kind === "free") existing.free_calls += 1;
    if (kind === "challenge_402") existing.challenges_402 += 1;
    if (kind === "error") existing.errors += 1;
    existing.revenue_micro_usdc += revenueMicroUsdc;
    this.metrics.set(key, existing);
  }

  async getMetricsSummary(): Promise<Array<Record<string, unknown>>> {
    return Array.from(this.metrics.values());
  }
}

export class D1GuardStore implements GuardStore {
  constructor(private readonly db: D1DatabaseLike) {}

  async getManifestSnapshot(serverId: string): Promise<ManifestSnapshot | null> {
    const row = await this.db
      .prepare(
        "SELECT server_id, manifest_hash, tool_count, tool_names_json, last_risk_score, first_seen_at, last_seen_at, change_count FROM manifest_snapshots WHERE server_id = ?"
      )
      .bind(serverId)
      .first<Record<string, unknown>>();
    if (!row) return null;
    return {
      serverId: String(row.server_id),
      manifestHash: String(row.manifest_hash),
      toolCount: Number(row.tool_count),
      toolNames: JSON.parse(String(row.tool_names_json || "[]")),
      lastRiskScore: Number(row.last_risk_score),
      firstSeenAt: String(row.first_seen_at),
      lastSeenAt: String(row.last_seen_at),
      changeCount: Number(row.change_count),
    };
  }

  async saveManifestSnapshot(s: ManifestSnapshot): Promise<void> {
    await this.db
      .prepare(
        `INSERT INTO manifest_snapshots (server_id, manifest_hash, tool_count, tool_names_json, last_risk_score, first_seen_at, last_seen_at, change_count)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?)
         ON CONFLICT(server_id) DO UPDATE SET
           manifest_hash = excluded.manifest_hash,
           tool_count = excluded.tool_count,
           tool_names_json = excluded.tool_names_json,
           last_risk_score = excluded.last_risk_score,
           last_seen_at = excluded.last_seen_at,
           change_count = excluded.change_count`
      )
      .bind(
        s.serverId,
        s.manifestHash,
        s.toolCount,
        JSON.stringify(s.toolNames),
        s.lastRiskScore,
        s.firstSeenAt,
        s.lastSeenAt,
        s.changeCount
      )
      .run();
  }

  async getEndpointReputation(endpointKey: string): Promise<EndpointReputationRecord | null> {
    const row = await this.db
      .prepare(
        "SELECT endpoint_key, target_url, total_checks, healthy_checks, anomaly_count, avg_latency_ms, last_status_code, last_price_usd, last_risk_score, first_checked_at, last_checked_at FROM endpoint_reputation WHERE endpoint_key = ?"
      )
      .bind(endpointKey)
      .first<Record<string, unknown>>();
    if (!row) return null;
    return {
      endpointKey: String(row.endpoint_key),
      targetUrl: String(row.target_url),
      totalChecks: Number(row.total_checks),
      healthyChecks: Number(row.healthy_checks),
      anomalyCount: Number(row.anomaly_count),
      avgLatencyMs: Number(row.avg_latency_ms),
      lastStatusCode: row.last_status_code === null ? null : Number(row.last_status_code),
      lastPriceUsd: row.last_price_usd === null ? null : Number(row.last_price_usd),
      lastRiskScore: Number(row.last_risk_score),
      firstCheckedAt: String(row.first_checked_at),
      lastCheckedAt: String(row.last_checked_at),
    };
  }

  async saveEndpointReputation(r: EndpointReputationRecord): Promise<void> {
    await this.db
      .prepare(
        `INSERT INTO endpoint_reputation (endpoint_key, target_url, total_checks, healthy_checks, anomaly_count, avg_latency_ms, last_status_code, last_price_usd, last_risk_score, first_checked_at, last_checked_at)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
         ON CONFLICT(endpoint_key) DO UPDATE SET
           total_checks = excluded.total_checks,
           healthy_checks = excluded.healthy_checks,
           anomaly_count = excluded.anomaly_count,
           avg_latency_ms = excluded.avg_latency_ms,
           last_status_code = excluded.last_status_code,
           last_price_usd = excluded.last_price_usd,
           last_risk_score = excluded.last_risk_score,
           last_checked_at = excluded.last_checked_at`
      )
      .bind(
        r.endpointKey,
        r.targetUrl,
        r.totalChecks,
        r.healthyChecks,
        r.anomalyCount,
        r.avgLatencyMs,
        r.lastStatusCode,
        r.lastPriceUsd,
        r.lastRiskScore,
        r.firstCheckedAt,
        r.lastCheckedAt
      )
      .run();
  }

  async saveRadarEndpoint(r: RadarEndpointRecord): Promise<void> {
    await this.db
      .prepare(
        `INSERT INTO radar_endpoints (endpoint_url, provider_name, description, tags_json, method, network, price_usd, verdict, risk_score, http_status, latency_ms, is_x402, source, last_audited_at)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
         ON CONFLICT(endpoint_url) DO UPDATE SET
           provider_name = excluded.provider_name,
           description = excluded.description,
           tags_json = excluded.tags_json,
           method = excluded.method,
           network = excluded.network,
           price_usd = excluded.price_usd,
           verdict = excluded.verdict,
           risk_score = excluded.risk_score,
           http_status = excluded.http_status,
           latency_ms = excluded.latency_ms,
           is_x402 = excluded.is_x402,
           source = excluded.source,
           last_audited_at = excluded.last_audited_at`
      )
      .bind(
        r.endpointUrl,
        r.providerName,
        r.description,
        JSON.stringify(r.tags),
        r.method,
        r.network,
        r.priceUsd,
        r.verdict,
        r.riskScore,
        r.httpStatus,
        r.latencyMs,
        r.isX402 ? 1 : 0,
        r.source,
        r.lastAuditedAt
      )
      .run();
  }

  async listRadarEndpoints(limit = 50): Promise<RadarEndpointRecord[]> {
    const res = await this.db
      .prepare(
        "SELECT endpoint_url, provider_name, description, tags_json, method, network, price_usd, verdict, risk_score, http_status, latency_ms, is_x402, source, last_audited_at FROM radar_endpoints ORDER BY is_x402 DESC, risk_score ASC, latency_ms ASC LIMIT ?"
      )
      .bind(limit)
      .all<Record<string, unknown>>();
    return res.results.map((row) => ({
      endpointUrl: String(row.endpoint_url),
      providerName: String(row.provider_name),
      description: String(row.description || ""),
      tags: JSON.parse(String(row.tags_json || "[]")),
      method: String(row.method || "GET"),
      network: String(row.network || "eip155:8453"),
      priceUsd: row.price_usd === null ? null : Number(row.price_usd),
      verdict: String(row.verdict || "caution"),
      riskScore: Number(row.risk_score ?? 0),
      httpStatus: row.http_status === null ? null : Number(row.http_status),
      latencyMs: Number(row.latency_ms ?? 0),
      isX402: Number(row.is_x402) === 1,
      source: String(row.source || "circle"),
      lastAuditedAt: String(row.last_audited_at || ""),
    }));
  }

  async getApiKey(keyHash: string): Promise<ApiKeyRecord | null> {
    const row = await this.db
      .prepare(
        "SELECT key_hash, key_prefix, balance_micro_usdc, total_deposited_micro_usdc, total_spent_micro_usdc, calls_count, created_at, last_used_at FROM api_keys WHERE key_hash = ?"
      )
      .bind(keyHash)
      .first<Record<string, unknown>>();
    if (!row) return null;
    return {
      keyHash: String(row.key_hash),
      keyPrefix: String(row.key_prefix),
      balanceMicroUsdc: Number(row.balance_micro_usdc ?? 0),
      totalDepositedMicroUsdc: Number(row.total_deposited_micro_usdc ?? 0),
      totalSpentMicroUsdc: Number(row.total_spent_micro_usdc ?? 0),
      callsCount: Number(row.calls_count ?? 0),
      createdAt: String(row.created_at),
      lastUsedAt: row.last_used_at ? String(row.last_used_at) : null,
    };
  }

  async getUsdcClaim(txHash: string): Promise<UsdcClaimRecord | null> {
    const row = await this.db
      .prepare(
        "SELECT tx_hash, key_hash, payer_address, amount_micro_usdc, claimed_at FROM usdc_claims WHERE tx_hash = ?"
      )
      .bind(txHash.toLowerCase())
      .first<Record<string, unknown>>();
    if (!row) return null;
    return {
      txHash: String(row.tx_hash),
      keyHash: String(row.key_hash),
      payerAddress: String(row.payer_address),
      amountMicroUsdc: Number(row.amount_micro_usdc ?? 0),
      claimedAt: String(row.claimed_at),
    };
  }

  async creditApiKeyFromClaim(
    claim: UsdcClaimRecord,
    keyPrefix: string
  ): Promise<{ credited: boolean; key: ApiKeyRecord | null }> {
    const normalizedTx = claim.txHash.toLowerCase();
    const ins = await this.db
      .prepare(
        `INSERT OR IGNORE INTO usdc_claims (tx_hash, key_hash, payer_address, amount_micro_usdc, claimed_at)
         VALUES (?, ?, ?, ?, ?)`
      )
      .bind(
        normalizedTx,
        claim.keyHash,
        claim.payerAddress,
        claim.amountMicroUsdc,
        claim.claimedAt
      )
      .run();
    if (!ins.success || (ins.meta && Number(ins.meta.changes ?? 0) === 0)) {
      return { credited: false, key: await this.getApiKey(claim.keyHash) };
    }
    await this.db
      .prepare(
        `INSERT INTO api_keys (key_hash, key_prefix, balance_micro_usdc, total_deposited_micro_usdc, total_spent_micro_usdc, calls_count, created_at, last_used_at)
         VALUES (?, ?, ?, ?, 0, 0, ?, NULL)
         ON CONFLICT(key_hash) DO UPDATE SET
           balance_micro_usdc = api_keys.balance_micro_usdc + excluded.balance_micro_usdc,
           total_deposited_micro_usdc = api_keys.total_deposited_micro_usdc + excluded.total_deposited_micro_usdc`
      )
      .bind(
        claim.keyHash,
        keyPrefix,
        claim.amountMicroUsdc,
        claim.amountMicroUsdc,
        claim.claimedAt
      )
      .run();
    return { credited: true, key: await this.getApiKey(claim.keyHash) };
  }

  async debitApiKey(
    keyHash: string,
    amountMicroUsdc: number
  ): Promise<{ ok: boolean; balanceMicroUsdc: number }> {
    const now = new Date().toISOString();
    const res = await this.db
      .prepare(
        `UPDATE api_keys
         SET balance_micro_usdc = balance_micro_usdc - ?,
             total_spent_micro_usdc = total_spent_micro_usdc + ?,
             calls_count = calls_count + 1,
             last_used_at = ?
         WHERE key_hash = ? AND balance_micro_usdc >= ?`
      )
      .bind(amountMicroUsdc, amountMicroUsdc, now, keyHash, amountMicroUsdc)
      .run();
    const current = await this.getApiKey(keyHash);
    const ok = Boolean(res.success && (!res.meta || Number(res.meta.changes ?? 0) > 0));
    return { ok, balanceMicroUsdc: current?.balanceMicroUsdc ?? 0 };
  }

  async recordMetric(
    route: string,
    kind: "paid" | "free" | "challenge_402" | "error",
    revenueMicroUsdc = 0
  ): Promise<void> {
    const day = new Date().toISOString().slice(0, 10);
    const paid = kind === "paid" ? 1 : 0;
    const free = kind === "free" ? 1 : 0;
    const c402 = kind === "challenge_402" ? 1 : 0;
    const err = kind === "error" ? 1 : 0;
    await this.db
      .prepare(
        `INSERT INTO request_metrics (day, route, paid_calls, free_calls, challenges_402, errors, revenue_micro_usdc)
         VALUES (?, ?, ?, ?, ?, ?, ?)
         ON CONFLICT(day, route) DO UPDATE SET
           paid_calls = request_metrics.paid_calls + excluded.paid_calls,
           free_calls = request_metrics.free_calls + excluded.free_calls,
           challenges_402 = request_metrics.challenges_402 + excluded.challenges_402,
           errors = request_metrics.errors + excluded.errors,
           revenue_micro_usdc = request_metrics.revenue_micro_usdc + excluded.revenue_micro_usdc`
      )
      .bind(day, route, paid, free, c402, err, revenueMicroUsdc)
      .run();
  }

  async getMetricsSummary(): Promise<Array<Record<string, unknown>>> {
    const res = await this.db
      .prepare(
        "SELECT day, route, paid_calls, free_calls, challenges_402, errors, revenue_micro_usdc FROM request_metrics ORDER BY day DESC, route ASC LIMIT 60"
      )
      .all<Record<string, unknown>>();
    return res.results;
  }
}

const fallbackStore = new MemoryGuardStore();

export function getStore(db?: D1DatabaseLike): GuardStore {
  return db ? new D1GuardStore(db) : fallbackStore;
}
