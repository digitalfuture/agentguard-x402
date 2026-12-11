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

export interface GuardStore {
  getManifestSnapshot(serverId: string): Promise<ManifestSnapshot | null>;
  saveManifestSnapshot(snapshot: ManifestSnapshot): Promise<void>;
  getEndpointReputation(endpointKey: string): Promise<EndpointReputationRecord | null>;
  saveEndpointReputation(record: EndpointReputationRecord): Promise<void>;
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
