import type {
  Env,
  HandoffValidateInput,
  McpScanInput,
  UrlSanitizeInput,
  X402AuditInput,
} from "./types.js";
import { getStore, type GuardStore } from "./storage/d1.js";
import { scanMcpManifest } from "./scanners/mcp-scanner.js";
import { auditX402Endpoint } from "./scanners/x402-auditor.js";
import { sanitizeWebContent } from "./scanners/url-sanitizer.js";
import { validateAgentHandoff } from "./scanners/handoff-validator.js";
import {
  compareX402Providers,
  routeSafeX402Endpoints,
  runRadarCrawl,
  type RadarCompareQuery,
  type RadarRouteQuery,
} from "./radar/agentpulse.js";
import {
  enforceX402Payment,
  sanitizeVerifyReason,
  type X402RouteSpec,
} from "./x402/middleware.js";
import { buildCdpAuthHeaders, CDP_FACILITATOR_URL } from "./x402/cdp-auth.js";
import { claimUsdcApiKey, extractApiKey, lookupApiKeyBalance } from "./keys/usdc-keys.js";
import { D1PolarBillingStore, isPolarApiKey, resolvePolarApiKey } from "./keys/polar-keys.js";
import { handleMcpRequest } from "./mcp/handler.js";
import {
  buildAgentCard,
  buildEcosystemReportJson,
  buildLlmsTxt,
  buildX402DiscoveryJson,
  renderBenchmarkHtml,
  renderEcosystemReportHtml,
  renderLandingHtml,
  renderRadarHtml,
} from "./web/landing.js";
import { AGENTGUARD_ML_MODEL } from "./ml/model-weights.js";

const CORS_HEADERS: Record<string, string> = {
  "Access-Control-Allow-Origin": "*",
  "Access-Control-Allow-Methods": "GET, POST, OPTIONS",
  "Access-Control-Allow-Headers":
    "Content-Type, Authorization, X-API-Key, PAYMENT-SIGNATURE, X-PAYMENT, X-AgentGuard-Bypass",
  "Access-Control-Expose-Headers":
    "PAYMENT-REQUIRED, PAYMENT-RESPONSE, X-AgentGuard-Balance-MicroUsdc",
};

function withCors(response: Response): Response {
  const headers = new Headers(response.headers);
  for (const [k, v] of Object.entries(CORS_HEADERS)) {
    headers.set(k, v);
  }
  return new Response(response.body, {
    status: response.status,
    statusText: response.statusText,
    headers,
  });
}

function jsonResponse(data: unknown, status = 200, extraHeaders?: Record<string, string>): Response {
  return withCors(
    new Response(JSON.stringify(data, null, 2), {
      status,
      headers: {
        "Content-Type": "application/json; charset=utf-8",
        ...extraHeaders,
      },
    })
  );
}

const ROUTE_SPECS: Record<string, X402RouteSpec> = {
  "/v1/scan/mcp": {
    path: "/v1/scan/mcp",
    method: "POST",
    priceMicroUsdc: 2000,
    description:
      "Scan MCP tool definitions for tool-poisoning, prompt injections, secret exfiltration, invisible Unicode, and rug-pull hash changes.",
    inputSchema: {
      type: "object",
      required: ["tools"],
      properties: {
        serverId: { type: "string" },
        expectedHash: { type: "string" },
        tools: { type: "array" },
      },
    },
    outputExample: {
      verdict: "safe",
      riskScore: 0,
      manifestHash: "e3b0c44298fc1c149afbf4c8996fb924",
      rugPullDetected: false,
      findings: [],
    },
  },
  "/v1/scan/x402": {
    path: "/v1/scan/x402",
    method: "POST",
    priceMicroUsdc: 2000,
    description:
      "Pre-flight security, price-drain cap, USDC allowlist, TLS, and uptime reputation audit for external x402 endpoints.",
    inputSchema: {
      type: "object",
      required: ["url"],
      properties: {
        url: { type: "string" },
        method: { type: "string", enum: ["GET", "POST"] },
        maxAcceptableUsd: { type: "number" },
      },
    },
    outputExample: {
      verdict: "safe",
      riskScore: 0,
      isX402: true,
      x402Version: 2,
      paymentOptions: [],
    },
  },
  "/v1/sanitize/url": {
    path: "/v1/sanitize/url",
    method: "POST",
    priceMicroUsdc: 5000,
    description:
      "Fetch a webpage or clean raw HTML, strip hidden prompt injections and invisible Unicode, return clean Markdown + threat report.",
    inputSchema: {
      type: "object",
      properties: {
        url: { type: "string" },
        html: { type: "string" },
        maxChars: { type: "number" },
      },
    },
    outputExample: {
      verdict: "safe",
      injectionRiskScore: 0,
      cleanMarkdown: "# Example",
      threatsRemoved: [],
    },
  },
  "/v1/validate/handoff": {
    path: "/v1/validate/handoff",
    method: "POST",
    priceMicroUsdc: 2000,
    description:
      "Multi-agent JSON handoff security & QA validator: JSON Schema check, placeholder/duplicate detection, stale-state timestamp/version checks, and cross-agent prompt injection defense.",
    inputSchema: {
      type: "object",
      required: ["payload"],
      properties: {
        payload: {},
        schema: { type: "object" },
        maxAgeSeconds: { type: "number" },
        expectedStateVersion: { type: "string" },
        checkCrossAgentInjection: { type: "boolean" },
        requireVerification: { type: "boolean" },
      },
    },
    outputExample: {
      pass: true,
      qualityScore: 100,
      findings: [],
    },
  },
  "/v1/radar/route": {
    path: "/v1/radar/route",
    method: "POST",
    priceMicroUsdc: 1000,
    description:
      "AgentPulse router: find live, audited, lowest-cost x402 endpoints matching your task query and max USD budget.",
    inputSchema: {
      type: "object",
      properties: {
        query: { type: "string" },
        maxPriceUsd: { type: "number" },
        onlySafe: { type: "boolean" },
        network: { type: "string" },
        limit: { type: "number" },
      },
    },
    outputExample: {
      matches: [],
      totalIndexed: 50,
    },
  },
  "/v1/radar/compare": {
    path: "/v1/radar/compare",
    method: "POST",
    priceMicroUsdc: 5000,
    description:
      "AgentPulse provider comparator: side-by-side ranking of live audited x402 providers by safety, price stats (min/median/max), latency, uptime reputation, and valueScore (0-100).",
    inputSchema: {
      type: "object",
      properties: {
        query: { type: "string" },
        maxPriceUsd: { type: "number" },
        onlySafe: { type: "boolean" },
        network: { type: "string" },
        limit: { type: "number" },
      },
    },
    outputExample: {
      query: "security",
      totalIndexed: 212,
      matchedCount: 5,
      bestOverall: null,
      cheapestSafe: null,
      fastestSafe: null,
      priceStats: { minUsd: 0.001, medianUsd: 0.002, maxUsd: 0.005 },
      providers: [],
    },
  },
};

export interface HandlerDeps {
  store?: GuardStore;
  fetchFn?: typeof fetch;
}

export async function handleRequest(
  request: Request,
  env: Env,
  deps: HandlerDeps = {}
): Promise<Response> {
  const url = new URL(request.url);
  const path = url.pathname;
  const store = deps.store ?? getStore(env.DB);
  const fetchFn = deps.fetchFn ?? fetch;

  if (request.method === "OPTIONS") {
    return new Response(null, { status: 204, headers: CORS_HEADERS });
  }

  // Public discovery & landing endpoints
  if (request.method === "GET" && path === "/") {
    return withCors(
      new Response(renderLandingHtml(url.origin, env), {
        status: 200,
        headers: { "Content-Type": "text/html; charset=utf-8" },
      })
    );
  }

  if (request.method === "GET" && path === "/radar") {
    const endpoints = await store.listRadarEndpoints(1000);
    return withCors(
      new Response(renderRadarHtml(url.origin, endpoints), {
        status: 200,
        headers: { "Content-Type": "text/html; charset=utf-8" },
      })
    );
  }

  if (request.method === "GET" && path === "/benchmark") {
    const endpoints = await store.listRadarEndpoints(1000);
    await store.recordMetric("/benchmark", "free");
    return withCors(
      new Response(renderBenchmarkHtml(url.origin, endpoints.length), {
        status: 200,
        headers: { "Content-Type": "text/html; charset=utf-8" },
      })
    );
  }

  if (request.method === "GET" && path === "/benchmark.json") {
    const endpoints = await store.listRadarEndpoints(1000);
    await store.recordMetric("/benchmark.json", "free");
    return jsonResponse({
      modelVersion: AGENTGUARD_ML_MODEL.modelVersion,
      teacherModel: AGENTGUARD_ML_MODEL.teacherModel,
      trainedAt: AGENTGUARD_ML_MODEL.trainedAt,
      device: AGENTGUARD_ML_MODEL.device,
      threshold: AGENTGUARD_ML_MODEL.threshold,
      highThreshold: AGENTGUARD_ML_MODEL.highThreshold,
      datasetStats: AGENTGUARD_ML_MODEL.datasetStats,
      metrics: AGENTGUARD_ML_MODEL.metrics,
      radarEndpointsIndexed: endpoints.length,
      notebookUrl: "https://github.com/digitalfuture/agentguard-x402/blob/main/ml/train_agentguard_ml.ipynb",
    });
  }

  if (request.method === "GET" && path === "/report") {
    const endpoints = await store.listRadarEndpoints(1000);
    await store.recordMetric("/report", "free");
    return withCors(
      new Response(renderEcosystemReportHtml(url.origin, endpoints), {
        status: 200,
        headers: { "Content-Type": "text/html; charset=utf-8" },
      })
    );
  }

  if (request.method === "GET" && path === "/report.json") {
    const endpoints = await store.listRadarEndpoints(1000);
    await store.recordMetric("/report.json", "free");
    return jsonResponse(buildEcosystemReportJson(endpoints));
  }

  if (request.method === "GET" && path === "/badge/x402") {
    const target = url.searchParams.get("url") || "";
    const endpoints = await store.listRadarEndpoints(1000);
    const found = endpoints.find((e) => e.endpointUrl === target || e.endpointUrl.startsWith(target));
    const label = "AgentGuard x402";
    const status = found
      ? `${found.verdict.toUpperCase()} (${found.riskScore}/100)`
      : "UNVERIFIED";
    const color = !found
      ? "#64748b"
      : found.verdict === "safe"
      ? "#16a34a"
      : found.verdict === "caution"
      ? "#d97706"
      : "#dc2626";
    const svg = `<svg xmlns="http://www.w3.org/2000/svg" width="230" height="22" role="img" aria-label="${label}: ${status}"><rect width="110" height="22" rx="4" fill="#0f172a"/><rect x="106" width="124" height="22" rx="4" fill="${color}"/><g fill="#fff" text-anchor="middle" font-family="ui-sans-serif,system-ui,sans-serif" font-size="11" font-weight="600"><text x="54" y="15">${label}</text><text x="168" y="15">${status}</text></g></svg>`;
    return withCors(
      new Response(svg, {
        status: 200,
        headers: {
          "Content-Type": "image/svg+xml; charset=utf-8",
          "Cache-Control": "public, max-age=300",
        },
      })
    );
  }

  if (request.method === "GET" && path === "/v1/radar/summary") {
    const endpoints = await store.listRadarEndpoints(1000);
    await store.recordMetric("/v1/radar/summary", "free");
    return jsonResponse({
      totalIndexed: endpoints.length,
      safeCount: endpoints.filter((e) => e.verdict === "safe").length,
      endpoints: endpoints.map((e) => ({
        providerName: e.providerName,
        endpointUrl: e.endpointUrl,
        priceUsd: e.priceUsd,
        verdict: e.verdict,
        riskScore: e.riskScore,
        latencyMs: e.latencyMs,
        isX402: e.isX402,
        lastAuditedAt: e.lastAuditedAt,
      })),
    });
  }

  if (request.method === "GET" && path === "/.well-known/paidbybots-claim.txt") {
    return withCors(
      new Response("paidbybots-claim: bf3d9b73d93c5e5c85765455f4f2c1725865c8e25eb7a61435e0c99f22d07f55\n", {
        status: 200,
        headers: { "Content-Type": "text/plain; charset=utf-8" },
      })
    );
  }

  if (request.method === "GET" && path === "/.well-known/agent.json") {
    return jsonResponse(buildAgentCard(url.origin, env));
  }

  if (request.method === "GET" && path === "/favicon.ico") {
    const bytes = Uint8Array.from(atob("AAABAAEAEBAAAAEAIACKAAAAFgAAAIlQTkcNChoKAAAADUlIRFIAAAAQAAAAEAgGAAAAH/P/YQAAAFFJREFUeNpjUNZ1+k8JZgAR3PziZGHaG2Cx9wcYk2UATDM+Q3AagK4ZlyFYDcCmAZchGAagK3z04gMY4zKE+gZQ7AWqBCJVopEqCYm+eYESDAA40KQwEmzfKgAAAABJRU5ErkJggg=="), (c) => c.charCodeAt(0));
    return withCors(new Response(bytes, { status: 200, headers: { "Content-Type": "image/x-icon", "Cache-Control": "public, max-age=86400" } }));
  }

  if (request.method === "GET" && path === "/.well-known/x402.json") {
    return jsonResponse(buildX402DiscoveryJson(url.origin, env));
  }

  if (request.method === "GET" && path === "/.well-known/x402") {
    return jsonResponse({
      version: 1,
      resources: Object.values(ROUTE_SPECS).map((r) => `${url.origin}${r.path}`),
    });
  }

  if (request.method === "GET" && path === "/openapi.json") {
    const paths: Record<string, Record<string, unknown>> = {};
    for (const r of Object.values(ROUTE_SPECS)) {
      paths[r.path] = {
        [r.method.toLowerCase()]: {
          operationId: r.path.replace(/^\/+|\/+$/g, "").replace(/[^a-zA-Z0-9]+/g, "_"),
          summary: r.description.slice(0, 100),
          description: r.description,
          requestBody: {
            required: true,
            content: { "application/json": { schema: r.inputSchema } },
          },
          responses: {
            "200": {
              description: "Successful execution",
              content: { "application/json": { schema: { type: "object" }, example: r.outputExample } },
            },
            "402": { description: "Payment Required (x402 v2 Base Mainnet USDC)" },
          },
          "x-payment-info": {
            protocols: [{ x402: {} }],
            price: { mode: "fixed", currency: "USD", amount: (r.priceMicroUsdc / 1_000_000).toFixed(3) },
          },
        },
      };
    }
    return jsonResponse({
      openapi: "3.1.0",
      info: {
        title: env.APP_NAME || "AgentGuard",
        version: env.APP_VERSION || "0.8.0",
        description: "Pre-flight MCP security scanner, x402 payment auditor, prompt-injection URL sanitizer, A2A handoff QA & live AgentPulse radar.",
        contact: { name: "DigitalFuture", email: "contact@pulauberapi.workers.dev", url: "https://github.com/digitalfuture" },
      },
      servers: [{ url: url.origin }],
      paths,
    });
  }

  if (request.method === "GET" && path === "/llms.txt") {
    return withCors(
      new Response(buildLlmsTxt(url.origin, env), {
        status: 200,
        headers: { "Content-Type": "text/plain; charset=utf-8" },
      })
    );
  }

  if (request.method === "GET" && path === "/health") {
    const metrics = await store.getMetricsSummary();
    const radar = await store.listRadarEndpoints(1000);
    return jsonResponse({
      status: "ok",
      name: env.APP_NAME || "AgentGuard",
      version: env.APP_VERSION || "0.7.2",
      x402Enabled: env.X402_ENABLED !== "false",
      network: env.X402_NETWORK || "eip155:8453",
      storage: env.DB ? "d1" : "memory",
      radarIndexed: radar.length,
      metrics,
    });
  }

  // Self-Serve Base USDC Prepaid API Keys (100% USDC on Base, zero KYC)
  if (request.method === "POST" && path === "/v1/keys/claim") {
    let body: { txHash?: string; apiKey?: string };
    try {
      body = (await request.json()) as { txHash?: string; apiKey?: string };
    } catch {
      return jsonResponse({ error: "Invalid JSON body" }, 400);
    }
    const claim = await claimUsdcApiKey(body, env, store, fetchFn);
    await store.recordMetric("/v1/keys/claim", claim.ok ? "free" : "error");
    return jsonResponse(claim, claim.status);
  }

  if (request.method === "GET" && path === "/v1/keys/balance") {
    const apiKey = extractApiKey(request);
    if (!apiKey) {
      return jsonResponse(
        { error: "Provide X-API-Key: ag_live_... or DF_LIVE_-... or Authorization: Bearer ag_live_..." },
        401
      );
    }
    let rec = null;
    if (isPolarApiKey(apiKey)) {
      const billingStore = env.BILLING_DB ? new D1PolarBillingStore(env.BILLING_DB) : store;
      const resolved = await resolvePolarApiKey(apiKey, billingStore, fetchFn);
      if (!resolved.ok || !resolved.record) {
        return jsonResponse({ error: "API key not found or inactive.", reason: resolved.reason || "api_key_invalid" }, 404);
      }
      rec = resolved.record;
    } else {
      rec = await lookupApiKeyBalance(apiKey, store);
    }
    if (!rec) {
      return jsonResponse({ error: "API key not found" }, 404);
    }
    await store.recordMetric("/v1/keys/balance", "free");
    return jsonResponse({
      keyPrefix: rec.keyPrefix,
      balanceMicroUsdc: rec.balanceMicroUsdc,
      balanceUsd: Number((rec.balanceMicroUsdc / 1e6).toFixed(6)),
      totalDepositedMicroUsdc: rec.totalDepositedMicroUsdc,
      totalDepositedUsd: Number((rec.totalDepositedMicroUsdc / 1e6).toFixed(6)),
      totalSpentMicroUsdc: rec.totalSpentMicroUsdc,
      totalSpentUsd: Number((rec.totalSpentMicroUsdc / 1e6).toFixed(6)),
      callsCount: rec.callsCount,
      createdAt: rec.createdAt,
      lastUsedAt: rec.lastUsedAt,
    });
  }

  // Authenticated CDP x402 Facilitator & Bazaar validator probe
  if (request.method === "POST" && path === "/admin/cdp/check") {
    const authHeader = request.headers.get("authorization") || "";
    if (!env.ADMIN_TOKEN || authHeader !== `Bearer ${env.ADMIN_TOKEN}`) {
      return jsonResponse({ ok: false, error: "unauthorized" }, 401);
    }
    if (!env.CDP_API_KEY_ID || !env.CDP_API_KEY_SECRET) {
      return jsonResponse({ ok: false, error: "cdp_credentials_not_configured" }, 503);
    }
    let body: { resource?: string; method?: "GET" | "POST"; skipValidate?: boolean } = {};
    try {
      body = (await request.json()) as typeof body;
    } catch {
      body = {};
    }
    const targetResource = body.resource || "https://guard.digitalfuture.app/v1/radar/route";
    const targetMethod = body.method === "GET" ? "GET" : "POST";

    const supportedUrl = `${CDP_FACILITATOR_URL}/supported`;
    let supportedStatus = 0;
    let supportedOk = false;
    let supportedPreview: unknown = null;
    try {
      const sHeaders = await buildCdpAuthHeaders({
        apiKeyId: env.CDP_API_KEY_ID,
        apiKeySecret: env.CDP_API_KEY_SECRET,
        url: supportedUrl,
        method: "GET",
      });
      const sRes = await fetchFn(supportedUrl, { method: "GET", headers: sHeaders });
      supportedStatus = sRes.status;
      supportedOk = sRes.ok;
      const text = await sRes.text();
      try {
        supportedPreview = JSON.parse(text);
      } catch {
        supportedPreview = text.slice(0, 500);
      }
    } catch (err) {
      supportedPreview = err instanceof Error ? err.message : "supported_fetch_failed";
    }

    let validateStatus: number | null = null;
    let validateBody: unknown = null;
    if (!body.skipValidate) {
      const validateUrl = `${CDP_FACILITATOR_URL}/validate`;
      try {
        const vHeaders = await buildCdpAuthHeaders({
          apiKeyId: env.CDP_API_KEY_ID,
          apiKeySecret: env.CDP_API_KEY_SECRET,
          url: validateUrl,
          method: "POST",
        });
        const vRes = await fetchFn(validateUrl, {
          method: "POST",
          headers: vHeaders,
          body: JSON.stringify({ resource: targetResource, method: targetMethod }),
        });
        validateStatus = vRes.status;
        const text = await vRes.text();
        try {
          validateBody = JSON.parse(text);
        } catch {
          validateBody = text.slice(0, 800);
        }
      } catch (err) {
        validateBody = err instanceof Error ? err.message : "validate_fetch_failed";
      }
    }

    return jsonResponse({
      ok: supportedOk,
      supportedStatus,
      supportedPreview,
      validateStatus,
      validateBody,
    });
  }

  // Protected manual radar refresh trigger (for initial bootstrap or admin sync)
  if (request.method === "POST" && path === "/admin/radar/refresh") {
    const existing = await store.listRadarEndpoints(5);
    const bypass = request.headers.get("x-agentguard-bypass");
    const authorized =
      existing.length <= 3 || (env.DEMO_BYPASS_TOKEN && bypass === env.DEMO_BYPASS_TOKEN);
    if (!authorized) {
      return jsonResponse({ error: "Unauthorized" }, 401);
    }
    const summary = await runRadarCrawl(store, url.origin, fetchFn, 40);
    return jsonResponse({ status: "ok", ...summary });
  }

  // Free capped demo endpoint (max 3 tools)
  if (request.method === "POST" && path === "/demo/scan-mcp") {
    let body: McpScanInput;
    try {
      body = (await request.json()) as McpScanInput;
    } catch {
      return jsonResponse({ error: "Invalid JSON body" }, 400);
    }
    if (!Array.isArray(body.tools) || body.tools.length === 0) {
      return jsonResponse({ error: "Field 'tools' must be a non-empty array" }, 400);
    }
    if (body.tools.length > 3) {
      return jsonResponse(
        { error: "Free demo is limited to 3 tools. Use paid POST /v1/scan/mcp ($0.002 USDC) via x402 or prepaid Base USDC API key." },
        400
      );
    }
    const result = await scanMcpManifest(body, store);
    await store.recordMetric("/demo/scan-mcp", "free");
    return jsonResponse(result);
  }

  // Remote MCP Server (Streamable HTTP JSON-RPC 2.0)
  if (request.method === "POST" && path === "/mcp") {
    const res = await handleMcpRequest(request, env, store, fetchFn);
    return withCors(res);
  }

  // Paid x402 / Prepaid Base USDC API Key v1 REST endpoints
  const spec = ROUTE_SPECS[path];
  if (request.method === "POST" && spec) {
    const pay = await enforceX402Payment(request, spec, env, fetchFn, { store });
    if (!pay.allowed && pay.response402) {
      if (pay.verifyRejected) {
        const reason = sanitizeVerifyReason(pay.verifyReason);
        await store.recordMetric(`${path}:verify_rejected:${reason}`, "error");
      } else {
        await store.recordMetric(path, "challenge_402");
      }
      return withCors(pay.response402);
    }

    let rawBody: Record<string, unknown>;
    try {
      rawBody = (await request.json()) as Record<string, unknown>;
    } catch {
      await store.recordMetric(path, "error");
      return jsonResponse({ error: "Invalid JSON body (not charged)" }, 400);
    }

    let result: unknown;
    try {
      if (path === "/v1/scan/mcp") {
        if (!Array.isArray(rawBody.tools)) {
          return jsonResponse({ error: "Field 'tools' must be an array (not charged)" }, 400);
        }
        result = await scanMcpManifest(rawBody as unknown as McpScanInput, store);
      } else if (path === "/v1/scan/x402") {
        if (typeof rawBody.url !== "string" || !rawBody.url.trim()) {
          return jsonResponse({ error: "Field 'url' is required (not charged)" }, 400);
        }
        result = await auditX402Endpoint(rawBody as unknown as X402AuditInput, store, fetchFn);
      } else if (path === "/v1/sanitize/url") {
        if (typeof rawBody.url !== "string" && typeof rawBody.html !== "string") {
          return jsonResponse({ error: "Either 'url' or 'html' is required (not charged)" }, 400);
        }
        result = await sanitizeWebContent(rawBody as unknown as UrlSanitizeInput, fetchFn);
      } else if (path === "/v1/validate/handoff") {
        if (!("payload" in rawBody)) {
          return jsonResponse({ error: "Field 'payload' is required (not charged)" }, 400);
        }
        result = validateAgentHandoff(rawBody as unknown as HandoffValidateInput);
      } else if (path === "/v1/radar/route") {
        result = await routeSafeX402Endpoints(rawBody as unknown as RadarRouteQuery, store);
      } else if (path === "/v1/radar/compare") {
        result = await compareX402Providers(rawBody as unknown as RadarCompareQuery, store);
      }
    } catch (err) {
      await store.recordMetric(path, "error");
      return jsonResponse(
        { error: err instanceof Error ? err.message : "Processing failed (not charged)" },
        400
      );
    }

    const extraHeaders: Record<string, string> = {};
    if (pay.paid && pay.settle) {
      const settled = await pay.settle();
      if (settled.paymentResponseHeader) {
        extraHeaders["PAYMENT-RESPONSE"] = settled.paymentResponseHeader;
      }
      if (settled.remainingBalanceMicroUsdc !== undefined) {
        extraHeaders["X-AgentGuard-Balance-MicroUsdc"] = String(settled.remainingBalanceMicroUsdc);
      }
      const metricRoute = pay.paymentMethod === "api_key" ? `${path}:key` : path;
      await store.recordMetric(metricRoute, "paid", settled.ok ? spec.priceMicroUsdc : 0);
    } else {
      await store.recordMetric(path, "free");
    }

    return jsonResponse(result, 200, extraHeaders);
  }

  return jsonResponse({ error: "Not found", docs: `${url.origin}/llms.txt` }, 404);
}

export default {
  fetch(request: Request, env: Env): Promise<Response> {
    return handleRequest(request, env);
  },
  async scheduled(_controller: unknown, env: Env): Promise<void> {
    const store = getStore(env.DB);
    await runRadarCrawl(store, "https://agentguard.pulauberapi.workers.dev", fetch, 40);
  },
};
