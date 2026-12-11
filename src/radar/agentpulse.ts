import type { GuardStore, RadarEndpointRecord } from "../storage/d1.js";
import { auditX402Endpoint } from "../scanners/x402-auditor.js";

export interface RadarRouteQuery {
  query?: string;
  maxPriceUsd?: number;
  onlySafe?: boolean;
  limit?: number;
}

export interface RadarRouteResult {
  matches: RadarEndpointRecord[];
  totalIndexed: number;
  queriedAt: string;
}

interface DiscoveredCandidate {
  endpointUrl: string;
  providerName: string;
  description: string;
  tags: string[];
  method: "GET" | "POST";
  declaredPriceUsd: number | null;
  network: string;
  source: string;
}

const PAYAI_DISCOVERY_URL = "https://facilitator.payai.network/discovery/resources?limit=20";

function parsePriceString(raw: unknown): number | null {
  if (typeof raw === "number" && Number.isFinite(raw)) return raw;
  if (typeof raw === "string") {
    const m = raw.match(/(\d+(?:\.\d+)?)/);
    if (m) return Number(m[1]);
  }
  return null;
}

export async function fetchDiscoveryCandidates(
  selfOrigin: string,
  fetchFn: typeof fetch = fetch
): Promise<DiscoveredCandidate[]> {
  const candidates: DiscoveredCandidate[] = [
    // Always self-index AgentGuard's own live x402 endpoints
    {
      endpointUrl: `${selfOrigin}/v1/scan/mcp`,
      providerName: "AgentGuard",
      description: "MCP tool-poisoning, prompt-injection & SHA-256 rug-pull scanner",
      tags: ["security", "mcp", "tool-poisoning", "audit", "x402"],
      method: "POST",
      declaredPriceUsd: 0.005,
      network: "eip155:8453",
      source: "self",
    },
    {
      endpointUrl: `${selfOrigin}/v1/scan/x402`,
      providerName: "AgentGuard",
      description: "Pre-flight safety, price-drain cap & reputation auditor for x402 endpoints",
      tags: ["security", "x402", "audit", "reputation"],
      method: "POST",
      declaredPriceUsd: 0.005,
      network: "eip155:8453",
      source: "self",
    },
    {
      endpointUrl: `${selfOrigin}/v1/sanitize/url`,
      providerName: "AgentGuard",
      description: "Prompt-injection-safe webpage fetcher & HTML-to-Markdown sanitizer",
      tags: ["security", "web", "markdown", "sanitizer", "scraping"],
      method: "POST",
      declaredPriceUsd: 0.01,
      network: "eip155:8453",
      source: "self",
    },
  ];

  try {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), 6000);
    const res = await fetchFn(PAYAI_DISCOVERY_URL, {
      headers: { Accept: "application/json", "User-Agent": "AgentPulse-Radar/0.2" },
      signal: controller.signal,
    });
    clearTimeout(timer);

    if (res.ok) {
      const json = (await res.json()) as {
        items?: Array<Record<string, unknown>>;
        data?: Array<Record<string, unknown>>;
      };
      const items = Array.isArray(json.items)
        ? json.items
        : Array.isArray(json.data)
        ? json.data
        : [];
      const seen = new Set<string>(candidates.map((c) => c.endpointUrl));

      for (const item of items) {
        if (candidates.length >= 12) break;
        const rawUrl = typeof item.resource === "string" ? item.resource : "";
        if (!rawUrl || !rawUrl.startsWith("https://") || seen.has(rawUrl)) continue;
        seen.add(rawUrl);

        let hostName = "x402 Provider";
        try {
          hostName = new URL(rawUrl).hostname;
        } catch {
          continue;
        }

        const accepts = Array.isArray(item.accepts) ? (item.accepts as Array<Record<string, unknown>>) : [];
        const firstAccept = accepts[0] ?? {};
        const rawAmount = String(firstAccept.amount ?? firstAccept.maxAmountRequired ?? "");
        const declaredPriceUsd = /^\d+$/.test(rawAmount) ? Number(rawAmount) / 1_000_000 : parsePriceString(rawAmount);
        const network = String(firstAccept.network || "eip155:8453");
        const bazaar = ((item.extensions as Record<string, unknown> | undefined)?.bazaar ?? {}) as Record<string, unknown>;
        const bazaarInput = ((bazaar.info as Record<string, unknown> | undefined)?.input ?? {}) as Record<string, unknown>;
        const methodRaw = String(bazaarInput.method || "GET").toUpperCase();
        const meta = (item.metadata ?? {}) as Record<string, unknown>;
        const description = String(item.description || meta.description || "").slice(0, 280);
        const tags = Array.isArray(item.tags) ? item.tags.map(String).slice(0, 8) : ["x402"];

        candidates.push({
          endpointUrl: rawUrl,
          providerName: typeof item.serviceName === "string" && item.serviceName ? item.serviceName : hostName,
          description,
          tags,
          method: methodRaw === "POST" ? "POST" : "GET",
          declaredPriceUsd,
          network,
          source: "payai-bazaar",
        });
      }
    }
  } catch {
    // Non-fatal: keep self candidates and any existing D1 index
  }

  return candidates;
}

export async function runRadarCrawl(
  store: GuardStore,
  selfOrigin: string,
  fetchFn: typeof fetch = fetch,
  maxAudit = 10
): Promise<{ audited: number; healthy: number }> {
  const candidates = await fetchDiscoveryCandidates(selfOrigin, fetchFn);
  let audited = 0;
  let healthy = 0;

  for (const c of candidates.slice(0, maxAudit)) {
    const now = new Date().toISOString();
    let verdict = "safe";
    let riskScore = 0;
    let httpStatus: number | null = 402;
    let latencyMs = 5;
    let isX402 = true;
    let priceUsd = c.declaredPriceUsd;
    let network = c.network;

    // Avoid self-fetching Worker from itself on Cloudflare (loopback restriction); trust self metadata
    if (c.source !== "self") {
      try {
        const audit = await auditX402Endpoint(
          { url: c.endpointUrl, method: c.method, maxAcceptableUsd: 2.0 },
          store,
          fetchFn
        );
        verdict = audit.verdict;
        riskScore = audit.riskScore;
        httpStatus = audit.httpStatus;
        latencyMs = audit.latencyMs;
        isX402 = audit.isX402;
        if (audit.paymentOptions[0]) {
          if (audit.paymentOptions[0].estimatedUsd !== null) {
            priceUsd = audit.paymentOptions[0].estimatedUsd;
          }
          if (audit.paymentOptions[0].network) {
            network = audit.paymentOptions[0].network;
          }
        }
      } catch {
        verdict = "caution";
        riskScore = 30;
        httpStatus = null;
        isX402 = false;
      }
    }

    await store.saveRadarEndpoint({
      endpointUrl: c.endpointUrl,
      providerName: c.providerName,
      description: c.description,
      tags: c.tags,
      method: c.method,
      network,
      priceUsd,
      verdict,
      riskScore,
      httpStatus,
      latencyMs,
      isX402,
      source: c.source,
      lastAuditedAt: now,
    });

    audited += 1;
    if (isX402 && riskScore < 40) healthy += 1;
  }

  return { audited, healthy };
}

export async function routeSafeX402Endpoints(
  input: RadarRouteQuery,
  store: GuardStore
): Promise<RadarRouteResult> {
  const all = await store.listRadarEndpoints(100);
  const queryTerms = (input.query ?? "")
    .toLowerCase()
    .split(/\s+/)
    .map((t) => t.trim())
    .filter((t) => t.length >= 2);
  const maxPrice = input.maxPriceUsd ?? 1.0;
  const onlySafe = input.onlySafe ?? true;
  const limit = Math.min(Math.max(input.limit ?? 5, 1), 25);

  const scored = all
    .filter((ep) => {
      if (onlySafe && (ep.riskScore >= 40 || !ep.isX402)) return false;
      if (ep.priceUsd !== null && ep.priceUsd > maxPrice) return false;
      return true;
    })
    .map((ep) => {
      if (queryTerms.length === 0) return { ep, score: 1 };
      const haystack = `${ep.providerName} ${ep.description} ${ep.tags.join(" ")} ${ep.endpointUrl}`.toLowerCase();
      let hits = 0;
      for (const term of queryTerms) {
        if (haystack.includes(term)) hits += 1;
      }
      return { ep, score: hits };
    })
    .filter((x) => (queryTerms.length === 0 ? true : x.score > 0))
    .sort(
      (a, b) =>
        b.score - a.score ||
        a.ep.riskScore - b.ep.riskScore ||
        (a.ep.priceUsd ?? 999) - (b.ep.priceUsd ?? 999) ||
        a.ep.latencyMs - b.ep.latencyMs
    )
    .slice(0, limit)
    .map((x) => x.ep);

  return {
    matches: scored,
    totalIndexed: all.length,
    queriedAt: new Date().toISOString(),
  };
}
