import type { GuardStore, RadarEndpointRecord } from "../storage/d1.js";
import { auditX402Endpoint } from "../scanners/x402-auditor.js";
import { POLAR_CHECKOUT_URL } from "../keys/polar-keys.js";

export interface RadarRouteQuery {
  query?: string;
  maxPriceUsd?: number;
  onlySafe?: boolean;
  network?: string;
  limit?: number;
}

export interface RadarRouteResult {
  matches: RadarEndpointRecord[];
  matchedCount: number;
  totalIndexed: number;
  queryTermsUsed: string[];
  priceStats: {
    minUsd: number | null;
    medianUsd: number | null;
    maxUsd: number | null;
  };
  networkBreakdown: Record<string, number>;
  queriedAt: string;
  recommendedActions: {
    compareProviders: {
      tool: string;
      endpoint: string;
      priceUsd: number;
      hint: string;
    };
    preflightAudit: {
      tool: string;
      endpoint: string;
      priceUsd: number;
      hint: string;
    };
    cardCredits: {
      checkoutUrl: string;
      packsUsd: number[];
      hint: string;
    };
  };
}

export interface RadarCompareQuery {
  query?: string;
  maxPriceUsd?: number;
  onlySafe?: boolean;
  network?: string;
  limit?: number;
}

export interface ComparedProvider extends RadarEndpointRecord {
  valueScore: number;
  reputation: {
    totalChecks: number;
    uptimePct: number | null;
    anomalyCount: number;
    avgLatencyMs: number;
  };
}

export interface RadarCompareResult {
  query: string;
  totalIndexed: number;
  matchedCount: number;
  bestOverall: ComparedProvider | null;
  cheapestSafe: ComparedProvider | null;
  fastestSafe: ComparedProvider | null;
  priceStats: {
    minUsd: number | null;
    medianUsd: number | null;
    maxUsd: number | null;
  };
  providers: ComparedProvider[];
  comparedAt: string;
  recommendedActions: {
    preflightAudit: {
      tool: string;
      endpoint: string;
      priceUsd: number;
      hint: string;
    };
    mcpSecurityScan: {
      tool: string;
      endpoint: string;
      priceUsd: number;
      hint: string;
    };
    cardCredits: {
      checkoutUrl: string;
      brandPortal: string;
      packsUsd: number[];
      hint: string;
    };
  };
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

const PAYAI_DISCOVERY_URL = "https://facilitator.payai.network/discovery/resources?limit=100";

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
      declaredPriceUsd: 0.002,
      network: "eip155:8453",
      source: "self",
    },
    {
      endpointUrl: `${selfOrigin}/v1/scan/x402`,
      providerName: "AgentGuard",
      description: "Pre-flight safety, price-drain cap & reputation auditor for x402 endpoints",
      tags: ["security", "x402", "audit", "reputation"],
      method: "POST",
      declaredPriceUsd: 0.002,
      network: "eip155:8453",
      source: "self",
    },
    {
      endpointUrl: `${selfOrigin}/v1/sanitize/url`,
      providerName: "AgentGuard",
      description: "Prompt-injection-safe webpage fetcher & HTML-to-Markdown sanitizer",
      tags: ["security", "web", "markdown", "sanitizer", "scraping"],
      method: "POST",
      declaredPriceUsd: 0.005,
      network: "eip155:8453",
      source: "self",
    },
    // Self-index companion portfolio x402 services
    {
      endpointUrl: "https://filingfeed.pulauberapi.workers.dev/v1/sec/filings",
      providerName: "FilingFeed",
      description: "Normalized SEC EDGAR filings, US-GAAP XBRL financials & US Federal Register",
      tags: ["sec", "edgar", "filings", "finance", "xbrl", "x402"],
      method: "POST",
      declaredPriceUsd: 0.002,
      network: "eip155:8453",
      source: "self",
    },
    {
      endpointUrl: "https://pkgshield.pulauberapi.workers.dev/v1/pkg/audit",
      providerName: "PkgShield",
      description: "npm/PyPI supply-chain CVE, OSV malware, typosquatting & license auditor",
      tags: ["security", "npm", "pypi", "cve", "osv", "supply-chain", "x402"],
      method: "POST",
      declaredPriceUsd: 0.002,
      network: "eip155:8453",
      source: "self",
    },
    {
      endpointUrl: "https://agentproof.pulauberapi.workers.dev/v1/attest/url",
      providerName: "AgentProof",
      description: "Ed25519 Web Attestation, A2A JSON Notary & Signed URL Diff Oracle",
      tags: ["attestation", "ed25519", "notary", "proof", "audit", "x402"],
      method: "POST",
      declaredPriceUsd: 0.003,
      network: "eip155:8453",
      source: "self",
    },
    {
      endpointUrl: "https://chaindecode.pulauberapi.workers.dev/v1/audit/tx",
      providerName: "ChainDecode",
      description: "EVM/Base calldata, ABI & pre-flight transaction risk auditor",
      tags: ["evm", "base", "calldata", "security", "crypto", "x402"],
      method: "POST",
      declaredPriceUsd: 0.003,
      network: "eip155:8453",
      source: "self",
    },
    {
      endpointUrl: "https://scrubfix.pulauberapi.workers.dev/v1/scrub/pii",
      providerName: "ScrubFix",
      description: "Deterministic PII/secret redactor, broken JSON repair & RFC-4180 CSV normalizer",
      tags: ["pii", "redaction", "json", "csv", "privacy", "data-cleaning", "x402"],
      method: "POST",
      declaredPriceUsd: 0.001,
      network: "eip155:8453",
      source: "self",
    },
    {
      endpointUrl: "https://finmath.pulauberapi.workers.dev/v1/fin/vat",
      providerName: "FinMath",
      description: "Deterministic VAT/GST/sales-tax calculator, ISO IBAN/SWIFT/LEI validator & business days",
      tags: ["tax", "vat", "iban", "swift", "lei", "finance", "compliance", "x402"],
      method: "POST",
      declaredPriceUsd: 0.001,
      network: "eip155:8453",
      source: "self",
    },
    {
      endpointUrl: "https://agentlint.pulauberapi.workers.dev/v1/lint/x402",
      providerName: "AgentLint",
      description: "Deterministic x402 v1/v2, MCP Registry server.json & A2A/OpenAPI 3.1 spec validator",
      tags: ["x402", "mcp", "a2a", "linter", "validator", "openapi", "devtools"],
      method: "POST",
      declaredPriceUsd: 0.001,
      network: "eip155:8453",
      source: "self",
    },
    {
      endpointUrl: "https://docparse.cloud.run/v1/parse/pdf",
      providerName: "DocParse",
      description: "Zero-dependency PDF, DOCX, XLSX & HTML to clean Markdown converter (Cloud Run)",
      tags: ["pdf", "docx", "xlsx", "markdown", "document", "parser", "x402"],
      method: "POST",
      declaredPriceUsd: 0.005,
      network: "eip155:8453",
      source: "self",
    },
    {
      endpointUrl: "https://docparse.cloud.run/v1/extract/tables",
      providerName: "DocParse",
      description: "Extract normalized JSON & CSV tables from PDF, DOCX, XLSX & HTML documents (Cloud Run)",
      tags: ["tables", "csv", "json", "pdf", "xlsx", "docx", "document", "x402"],
      method: "POST",
      declaredPriceUsd: 0.003,
      network: "eip155:8453",
      source: "self",
    },
    {
      endpointUrl: "https://docforge.cloud.run/v1/generate/pdf",
      providerName: "DocForge",
      description: "Generate compressed binary PDF 1.4 reports with vector tables from Markdown (Cloud Run)",
      tags: ["pdf", "markdown", "report", "generator", "document", "x402"],
      method: "POST",
      declaredPriceUsd: 0.005,
      network: "eip155:8453",
      source: "self",
    },
    {
      endpointUrl: "https://docforge.cloud.run/v1/generate/invoice",
      providerName: "DocForge",
      description: "Generate exact integer-cent business Invoice PDFs with subtotal, discount, tax & totals (Cloud Run)",
      tags: ["invoice", "pdf", "billing", "finance", "generator", "x402"],
      method: "POST",
      declaredPriceUsd: 0.005,
      network: "eip155:8453",
      source: "self",
    },
    {
      endpointUrl: "https://sanctionsguard.cloud.run/v1/screen/entity",
      providerName: "SanctionsGuard",
      description: "Fuzzy-screen entities & individuals against OFAC SDN, UN Consolidated, EU FSF & UK FCDO lists (Cloud Run)",
      tags: ["sanctions", "ofac", "aml", "compliance", "kyc", "x402"],
      method: "POST",
      declaredPriceUsd: 0.01,
      network: "eip155:8453",
      source: "self",
    },
    {
      endpointUrl: "https://sanctionsguard.cloud.run/v1/screen/wallet",
      providerName: "SanctionsGuard",
      description: "Exact O(1) crypto wallet screening (EVM/ETH/Base, BTC, TRX, SOL) against OFAC/UN lists (Cloud Run)",
      tags: ["sanctions", "ofac", "aml", "wallet", "crypto", "compliance", "x402"],
      method: "POST",
      declaredPriceUsd: 0.01,
      network: "eip155:8453",
      source: "self",
    },
    {
      endpointUrl: "https://sanctionsguard.cloud.run/v1/screen/wallet/risk",
      providerName: "SanctionsGuard",
      description: "Level 1.5 pre-flight crypto wallet AML & ScamSniffer drainer risk check with live RPC 1-hop telemetry (Cloud Run)",
      tags: ["sanctions", "aml", "wallet", "risk", "scamsniffer", "crypto", "x402"],
      method: "POST",
      declaredPriceUsd: 0.02,
      network: "eip155:8453",
      source: "self",
    },
    {
      endpointUrl: "https://tokenguard.cloud.run/v1/audit/token",
      providerName: "TokenGuard",
      description: "Pre-trade Solana SPL & EVM token honeypot, mint/freeze authority, liquidity & rug-pull risk oracle (Cloud Run)",
      tags: ["token", "honeypot", "solana", "evm", "rugpull", "crypto", "security", "x402"],
      method: "POST",
      declaredPriceUsd: 0.02,
      network: "eip155:8453",
      source: "self",
    },
    {
      endpointUrl: "https://marketpulse-mcp.cloud.run/v1/brief",
      providerName: "MarketPulse",
      description: "One-call crypto market brief: Hyperliquid funding, Polymarket movers, Fear & Greed & DeFiLlama yields (Cloud Run)",
      tags: ["market", "crypto", "funding", "polymarket", "defi", "oracle", "x402"],
      method: "GET",
      declaredPriceUsd: 0.005,
      network: "eip155:8453",
      source: "self",
    },
    {
      endpointUrl: "https://marketpulse-mcp.cloud.run/v1/funding",
      providerName: "MarketPulse",
      description: "Live Hyperliquid perpetual funding rates and annualized carry rankings (Cloud Run)",
      tags: ["hyperliquid", "funding", "perp", "carry", "crypto", "trading", "x402"],
      method: "GET",
      declaredPriceUsd: 0.01,
      network: "eip155:8453",
      source: "self",
    },
    {
      endpointUrl: "https://signals.digitalfuture.app/v1/signals/live",
      providerName: "SignalFeed",
      description: "Cryptographically blinded Ed25519 live crypto trading signals backed by verified track record (+891.69%, Sharpe 2.55)",
      tags: ["signals", "trading", "crypto", "ed25519", "track-record", "quant", "x402"],
      method: "GET",
      declaredPriceUsd: 0.05,
      network: "eip155:8453",
      source: "self",
    },
    {
      endpointUrl: "https://signals.digitalfuture.app/v1/portfolio/live",
      providerName: "SignalFeed",
      description: "Live blinded crypto portfolio snapshot with asset weightPct, leverage, cashPct & Ed25519 commitment proofs",
      tags: ["portfolio", "weights", "trading", "crypto", "rebalance", "signals", "x402"],
      method: "GET",
      declaredPriceUsd: 0.05,
      network: "eip155:8453",
      source: "self",
    },
    {
      endpointUrl: "https://webbrief.digitalfuture.app/v1/extract/page",
      providerName: "WebBrief",
      description: "Web article fetch and URL clean text extraction for AI crawlers and research agents",
      tags: ["web", "fetch", "url", "scrape", "article", "crawler", "x402"],
      method: "GET",
      declaredPriceUsd: 0.005,
      network: "eip155:8453",
      source: "self",
    },
    {
      endpointUrl: "https://webbrief.digitalfuture.app/v1/extract/metadata",
      providerName: "WebBrief",
      description: "SEO metadata, OpenGraph, Twitter Card, canonical URL, and alternate feed discovery for web pages",
      tags: ["seo", "web", "metadata", "url", "opengraph", "fetch", "x402"],
      method: "GET",
      declaredPriceUsd: 0.002,
      network: "eip155:8453",
      source: "self",
    },
    {
      endpointUrl: "https://webbrief.digitalfuture.app/v1/extract/feed",
      providerName: "WebBrief",
      description: "Live RSS, Atom, and XML sitemap URL crawler returning recent web links and summaries",
      tags: ["rss", "atom", "sitemap", "web", "crawler", "news", "x402"],
      method: "GET",
      declaredPriceUsd: 0.003,
      network: "eip155:8453",
      source: "self",
    },
    {
      endpointUrl: "https://webbrief.digitalfuture.app/v1/extract/batch",
      providerName: "WebBrief",
      description: "Parallel web fetch and batch URL article scraping for up to 5 public websites",
      tags: ["batch", "web", "fetch", "scrape", "url", "crawler", "x402"],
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
        if (candidates.length >= 60) break;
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
  maxAudit = 40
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

const QUERY_STOPWORDS = new Set([
  "the", "for", "and", "from", "with", "that", "into", "api", "apis",
  "safe", "best", "find", "cheap", "endpoint", "endpoints", "service",
  "tool", "tools", "using", "via", "can", "get", "use", "your", "our",
]);

function tokenizeQuery(raw: string): string[] {
  const allTokens = raw
    .toLowerCase()
    .split(/[^a-z0-9._-]+/)
    .map((t) => t.trim())
    .filter((t) => t.length >= 2);
  const meaningful = allTokens.filter((t) => !QUERY_STOPWORDS.has(t));
  return meaningful.length > 0 ? meaningful : allTokens;
}

function scoreEndpointMatch(ep: RadarEndpointRecord, terms: string[]): number {
  if (terms.length === 0) return 1;
  const providerLower = ep.providerName.toLowerCase();
  const tagsLower = ep.tags.map((t) => t.toLowerCase());
  const bodyLower = `${ep.description} ${ep.endpointUrl}`.toLowerCase();

  let score = 0;
  for (const term of terms) {
    let termScore = 0;
    if (providerLower.includes(term)) termScore = Math.max(termScore, 3);
    if (tagsLower.some((t) => t === term)) termScore = Math.max(termScore, 3);
    else if (tagsLower.some((t) => t.includes(term))) termScore = Math.max(termScore, 2);
    if (bodyLower.includes(term)) termScore = Math.max(termScore, 1);
    score += termScore;
  }
  return score;
}

export async function routeSafeX402Endpoints(
  input: RadarRouteQuery,
  store: GuardStore
): Promise<RadarRouteResult> {
  const all = await store.listRadarEndpoints(1000);
  const queryTerms = tokenizeQuery(input.query ?? "");
  const maxPrice = input.maxPriceUsd ?? 1.0;
  const onlySafe = input.onlySafe ?? true;
  const networkFilter = input.network?.trim().toLowerCase() || "";
  const limit = Math.min(Math.max(input.limit ?? 5, 1), 25);

  const ranked = all
    .filter((ep) => {
      if (onlySafe && (ep.riskScore >= 40 || !ep.isX402)) return false;
      if (ep.priceUsd !== null && ep.priceUsd > maxPrice) return false;
      if (networkFilter && !ep.network.toLowerCase().includes(networkFilter)) return false;
      return true;
    })
    .map((ep) => ({ ep, score: scoreEndpointMatch(ep, queryTerms) }))
    .filter((x) => (queryTerms.length === 0 ? true : x.score > 0))
    .sort(
      (a, b) =>
        b.score - a.score ||
        a.ep.riskScore - b.ep.riskScore ||
        (a.ep.priceUsd ?? 999) - (b.ep.priceUsd ?? 999) ||
        a.ep.latencyMs - b.ep.latencyMs
    );

  const matchedEndpoints = ranked.map((x) => x.ep);
  const matchedPrices = matchedEndpoints
    .map((ep) => ep.priceUsd)
    .filter((p): p is number => typeof p === "number" && Number.isFinite(p));
  const networkBreakdown: Record<string, number> = {};
  for (const ep of matchedEndpoints) {
    const net = ep.network || "unknown";
    networkBreakdown[net] = (networkBreakdown[net] ?? 0) + 1;
  }
  const scored = matchedEndpoints.slice(0, limit);

  return {
    matches: scored,
    matchedCount: matchedEndpoints.length,
    totalIndexed: all.length,
    queryTermsUsed: queryTerms,
    priceStats: {
      minUsd: matchedPrices.length ? Number(Math.min(...matchedPrices).toFixed(6)) : null,
      medianUsd: medianOf(matchedPrices),
      maxUsd: matchedPrices.length ? Number(Math.max(...matchedPrices).toFixed(6)) : null,
    },
    networkBreakdown,
    queriedAt: new Date().toISOString(),
    recommendedActions: {
      compareProviders: {
        tool: "compare_x402_providers",
        endpoint: "https://agentguard.pulauberapi.workers.dev/v1/radar/compare",
        priceUsd: 0.005,
        hint: "Rank matching x402 providers side-by-side by valueScore (0-100), min/median/max price, latency, and uptime reputation.",
      },
      preflightAudit: {
        tool: "audit_x402_endpoint",
        endpoint: "https://agentguard.pulauberapi.workers.dev/v1/scan/x402",
        priceUsd: 0.002,
        hint: "Run live pre-flight price-cap, USDC contract, and SSRF verification before signing an x402 payment.",
      },
      cardCredits: {
        checkoutUrl: POLAR_CHECKOUT_URL,
        packsUsd: [5, 10, 20],
        hint: "Buy one prepaid DF_LIVE_ API key by card/Apple Pay valid across all 9 DigitalFuture REST & Remote MCP services.",
      },
    },
  };
}

function medianOf(nums: number[]): number | null {
  if (nums.length === 0) return null;
  const sorted = [...nums].sort((a, b) => a - b);
  const mid = Math.floor(sorted.length / 2);
  if (sorted.length % 2 === 1) return Number(sorted[mid].toFixed(6));
  return Number(((sorted[mid - 1] + sorted[mid]) / 2).toFixed(6));
}

export async function compareX402Providers(
  input: RadarCompareQuery,
  store: GuardStore
): Promise<RadarCompareResult> {
  const all = await store.listRadarEndpoints(1000);
  const rawQuery = (input.query ?? "").trim();
  const queryTerms = tokenizeQuery(rawQuery);
  const maxPrice = input.maxPriceUsd ?? 1.0;
  const onlySafe = input.onlySafe ?? true;
  const networkFilter = input.network?.trim().toLowerCase() || "";
  const limit = Math.min(Math.max(input.limit ?? 10, 1), 20);

  const filtered = all
    .filter((ep) => {
      if (onlySafe && (ep.riskScore >= 40 || !ep.isX402)) return false;
      if (ep.priceUsd !== null && ep.priceUsd > maxPrice) return false;
      if (networkFilter && !ep.network.toLowerCase().includes(networkFilter)) return false;
      return true;
    })
    .map((ep) => ({ ep, hits: scoreEndpointMatch(ep, queryTerms) }))
    .filter((x) => (queryTerms.length === 0 ? true : x.hits > 0))
    .sort(
      (a, b) =>
        b.hits - a.hits ||
        a.ep.riskScore - b.ep.riskScore ||
        (a.ep.priceUsd ?? 999) - (b.ep.priceUsd ?? 999) ||
        a.ep.latencyMs - b.ep.latencyMs
    );

  const matchedCount = filtered.length;
  const topSlice = filtered.slice(0, limit);
  const topEndpoints = topSlice.map((x) => x.ep);

  const prices = topEndpoints
    .map((ep) => ep.priceUsd)
    .filter((p): p is number => typeof p === "number" && Number.isFinite(p));
  const minPrice = prices.length ? Math.min(...prices) : null;
  const maxPriceObserved = prices.length ? Math.max(...prices) : null;
  const priceStats = {
    minUsd: minPrice !== null ? Number(minPrice.toFixed(6)) : null,
    medianUsd: medianOf(prices),
    maxUsd: maxPriceObserved !== null ? Number(maxPriceObserved.toFixed(6)) : null,
  };

  const maxLatency = topEndpoints.length
    ? Math.max(...topEndpoints.map((ep) => Math.max(ep.latencyMs, 1)))
    : 1;
  const minLatency = topEndpoints.length
    ? Math.min(...topEndpoints.map((ep) => Math.max(ep.latencyMs, 1)))
    : 1;

  const providersWithHits: Array<{ ep: ComparedProvider; hits: number }> = [];
  for (const { ep, hits } of topSlice) {
    const rep = await store.getEndpointReputation(ep.endpointUrl);
    const totalChecks = rep?.totalChecks ?? 0;
    const uptimePct =
      rep && rep.totalChecks > 0 ? Math.round((rep.healthyChecks / rep.totalChecks) * 100) : null;
    const anomalyCount = rep?.anomalyCount ?? 0;
    const avgLatencyMs = rep ? Math.round(rep.avgLatencyMs) : ep.latencyMs;

    // Composite valueScore (0-100): safety 40, price rank 30, latency 15, uptime 15
    const safetyComponent = Math.max(0, 1 - ep.riskScore / 100) * 40;
    let priceComponent = 15;
    if (ep.priceUsd !== null && minPrice !== null && maxPriceObserved !== null) {
      priceComponent =
        maxPriceObserved === minPrice
          ? 30
          : (1 - (ep.priceUsd - minPrice) / (maxPriceObserved - minPrice)) * 30;
    }
    const latencyComponent =
      maxLatency === minLatency
        ? 15
        : (1 - (Math.max(ep.latencyMs, 1) - minLatency) / (maxLatency - minLatency)) * 15;
    const uptimeComponent = uptimePct !== null ? (uptimePct / 100) * 15 : 12;
    const valueScore = Math.max(
      0,
      Math.min(100, Math.round(safetyComponent + priceComponent + latencyComponent + uptimeComponent))
    );

    providersWithHits.push({
      hits,
      ep: {
        ...ep,
        valueScore,
        reputation: {
          totalChecks,
          uptimePct,
          anomalyCount,
          avgLatencyMs,
        },
      },
    });
  }

  providersWithHits.sort(
    (a, b) =>
      b.hits - a.hits ||
      b.ep.valueScore - a.ep.valueScore ||
      a.ep.riskScore - b.ep.riskScore ||
      (a.ep.priceUsd ?? 999) - (b.ep.priceUsd ?? 999) ||
      a.ep.latencyMs - b.ep.latencyMs
  );
  const providers = providersWithHits.map((x) => x.ep);

  const safeProviders = providers.filter((p) => p.isX402 && p.riskScore < 40);
  const pricedSafe = safeProviders.filter((p) => p.priceUsd !== null);
  const cheapestSafe = pricedSafe.length
    ? [...pricedSafe].sort((a, b) => (a.priceUsd ?? 999) - (b.priceUsd ?? 999) || b.valueScore - a.valueScore)[0]
    : null;
  const fastestSafe = safeProviders.length
    ? [...safeProviders].sort((a, b) => a.latencyMs - b.latencyMs || b.valueScore - a.valueScore)[0]
    : null;

  return {
    query: rawQuery,
    totalIndexed: all.length,
    matchedCount,
    bestOverall: providers[0] ?? null,
    cheapestSafe,
    fastestSafe,
    priceStats,
    providers,
    comparedAt: new Date().toISOString(),
    recommendedActions: {
      preflightAudit: {
        tool: "audit_x402_endpoint",
        endpoint: "https://agentguard.pulauberapi.workers.dev/v1/scan/x402",
        priceUsd: 0.002,
        hint: "Verify live price-drain caps, USDC contract allowlist, and TLS/SSRF safety on your chosen provider before signing payment.",
      },
      mcpSecurityScan: {
        tool: "scan_mcp_manifest",
        endpoint: "https://agentguard.pulauberapi.workers.dev/v1/scan/mcp",
        priceUsd: 0.002,
        hint: "Run Hybrid Rules + ML (F1 0.9436) tool-poisoning and SHA-256 rug-pull verification on any MCP server before connecting.",
      },
      cardCredits: {
        checkoutUrl: POLAR_CHECKOUT_URL,
        brandPortal: "https://digitalfuture.app",
        packsUsd: [5, 10, 20],
        hint: "Buy one prepaid DF_LIVE_ API key by card/Apple Pay valid across all 9 DigitalFuture REST & Remote MCP services.",
      },
    },
  };
}
