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

const CIRCLE_DISCOVERY_URL = "https://api.circle.com/v2/x402/discovery/resources?limit=25";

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
    const res = await fetchFn(CIRCLE_DISCOVERY_URL, {
      headers: { Accept: "application/json", "User-Agent": "AgentPulse-Radar/0.2" },
      signal: controller.signal,
    });
    clearTimeout(timer);

    if (res.ok) {
      const json = (await res.json()) as { data?: Array<Record<string, unknown>> };
      const items = Array.isArray(json.data) ? json.data : [];
      for (const item of items.slice(0, 12)) {
        const provider = (item.provider ?? {}) as Record<string, unknown>;
        const domain = String(provider.domain ?? "").trim();
        const path = String(item.path ?? "").trim();
        const rawUrl =
          typeof item.url === "string"
            ? item.url
            : domain && path
            ? `https://${domain.replace(/^https?:\/\//, "").replace(/\/+$/, "")}${path.startsWith("/") ? path : "/" + path}`
            : "";

        if (!rawUrl || !rawUrl.startsWith("https://")) continue;

        const pricing = (item.pricing ?? {}) as Record<string, unknown>;
        const networks = Array.isArray(pricing.networks) ? pricing.networks.map(String) : [];
        const methodRaw = String(item.method ?? "GET").toUpperCase();

        candidates.push({
          endpointUrl: rawUrl,
          providerName: String(provider.name || domain || "x402 Provider"),
          description: String(item.description || "").slice(0, 280),
          tags: Array.isArray(provider.tags) ? provider.tags.map(String).slice(0, 8) : ["x402"],
          method: methodRaw === "POST" ? "POST" : "GET",
          declaredPriceUsd: parsePriceString(pricing.price),
          network: networks[0] || "eip155:8453",
          source: "circle-bazaar",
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
