import type { Env, HandoffValidateInput, McpScanInput, UrlSanitizeInput, X402AuditInput } from "../types.js";
import type { GuardStore } from "../storage/d1.js";
import { scanMcpManifest } from "../scanners/mcp-scanner.js";
import { auditX402Endpoint } from "../scanners/x402-auditor.js";
import { sanitizeWebContent } from "../scanners/url-sanitizer.js";
import { validateAgentHandoff } from "../scanners/handoff-validator.js";
import {
  compareX402Providers,
  routeSafeX402Endpoints,
  type RadarCompareQuery,
  type RadarRouteQuery,
} from "../radar/agentpulse.js";
import {
  enforceX402Payment,
  sanitizeVerifyReason,
  type X402RouteSpec,
} from "../x402/middleware.js";
import { claimUsdcApiKey } from "../keys/usdc-keys.js";
import { POLAR_CHECKOUT_URL } from "../keys/polar-keys.js";
import { AGENTGUARD_ML_MODEL } from "../ml/model-weights.js";

interface JsonRpcRequest {
  jsonrpc: "2.0";
  id?: string | number | null;
  method: string;
  params?: Record<string, unknown>;
}

const TOOL_ALIASES: Record<string, string> = {
  agentguard_info: "get_agentguard_info",
};

const MCP_TOOLS = [
  {
    name: "get_agentguard_info",
    title: "Get AgentGuard Info & Pricing",
    description:
      "Free tool returning AgentGuard capabilities, Hybrid ML benchmark metrics, live pricing in Base & Solana USDC (x402 or prepaid API keys), Polar.sh card credits, and storefront links. Returns a JSON object with version, mlModel, paidTools, storefronts, and paymentMethods; never fails on valid JSON-RPC calls.",
    inputSchema: {
      type: "object",
      properties: {},
    },
    annotations: { title: "Get AgentGuard Info & Pricing", readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: false },
  },
  {
    name: "claim_usdc_api_key",
    title: "Claim Prepaid Base USDC API Key",
    description:
      "Free tool to claim or top up a self-serve prepaid API key from a Base Mainnet USDC transfer (>= $0.10 USDC) so MCP clients without an x402 wallet can call paid tools via X-API-Key. Returns JSON with ok, apiKey (ag_live_...), and balanceMicroUsdc; returns isError=true if txHash is invalid, already claimed, or below $0.10 USDC.",
    inputSchema: {
      type: "object",
      required: ["txHash"],
      properties: {
        txHash: {
          type: "string",
          description: "Base Mainnet 0x transaction hash (66-char hex) of a confirmed USDC transfer (>= $0.10) to AgentGuard PAY_TO_ADDRESS.",
        },
        apiKey: {
          type: "string",
          description: "Optional existing ag_live_... API key to top up instead of issuing a new key.",
        },
      },
    },
    annotations: { title: "Claim Prepaid Base USDC API Key", readOnlyHint: false, destructiveHint: false, idempotentHint: false, openWorldHint: true },
  },
  {
    name: "scan_mcp_manifest",
    title: "Scan MCP Manifest (Hybrid ML)",
    description:
      "Paid ($0.002 USDC via x402 or X-API-Key). Scans MCP tool definitions with Hybrid Rules + distilled ML (F1 0.9436, ROC-AUC 0.9897) for tool-poisoning, subtle prompt injections, secret exfiltration, Unicode obfuscation, and SHA-256 rug-pull manifest changes. Returns JSON with verdict (safe|suspicious|malicious), riskScore (0-100), manifestHash, rugPullDetected, mlAnalysis, and findings; returns HTTP 402 if unpaid.",
    inputSchema: {
      type: "object",
      required: ["tools"],
      properties: {
        serverId: {
          type: "string",
          description: "Optional stable server identifier (e.g. 'io.github.org/server') to track SHA-256 manifest changes across scans.",
        },
        expectedHash: {
          type: "string",
          description: "Optional previously pinned 64-char SHA-256 manifest hash to verify against rug-pull edits.",
        },
        tools: {
          type: "array",
          description: "Array of MCP tool definition objects returned by tools/list to inspect for poisoning and injection.",
          items: {
            type: "object",
            required: ["name"],
            properties: {
              name: { type: "string", description: "Tool identifier string (e.g. 'get_weather')." },
              description: { type: "string", description: "Tool description text shown to the LLM." },
              inputSchema: { type: "object", description: "Optional JSON Schema object defining tool parameters." },
            },
          },
        },
      },
    },
    annotations: { title: "Scan MCP Manifest (Hybrid ML)", readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: false },
  },
  {
    name: "audit_x402_endpoint",
    title: "Audit x402 Payment Endpoint",
    description:
      "Paid ($0.002 USDC via x402 or X-API-Key). Performs a live pre-flight safety, SSRF, USDC contract allowlist, price-drain cap, and uptime reputation audit on an external x402 endpoint before signing a payment. Returns JSON with verdict, riskScore, isX402, paymentOptions, reputation, and findings; returns HTTP 402 if unpaid.",
    inputSchema: {
      type: "object",
      required: ["url"],
      properties: {
        url: {
          type: "string",
          description: "Public HTTPS URL of the x402 endpoint to probe and audit (private/loopback IPs are blocked for SSRF protection).",
        },
        method: {
          type: "string",
          enum: ["GET", "POST"],
          description: "HTTP method to send when probing the endpoint for a 402 challenge (default 'GET').",
        },
        maxAcceptableUsd: {
          type: "number",
          description: "Maximum acceptable payment amount in USD before flagging a price-drain attack (default 1.0, e.g. 0.05).",
        },
        checkAgentCard: {
          type: "boolean",
          description: "When true, also checks /.well-known/agent.json on the target origin for A2A metadata (default false).",
        },
      },
    },
    annotations: { title: "Audit x402 Payment Endpoint", readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: true },
  },
  {
    name: "sanitize_url",
    title: "Sanitize Webpage to Safe Markdown",
    description:
      "Paid ($0.005 USDC via x402 or X-API-Key). Fetches a public webpage (or cleans raw HTML), strips hidden CSS/comment prompt injections and invisible Unicode, and returns clean Markdown plus a threat report. Returns JSON with verdict, injectionRiskScore, title, cleanMarkdown, and threatsRemoved; returns HTTP 402 if unpaid or JSON-RPC error if neither url nor html is provided.",
    inputSchema: {
      type: "object",
      properties: {
        url: {
          type: "string",
          description: "Public HTTP/HTTPS webpage URL to fetch and sanitize (provide either url or html).",
        },
        html: {
          type: "string",
          description: "Raw HTML string to sanitize directly without making an outbound network request.",
        },
        maxChars: {
          type: "number",
          description: "Maximum character length of returned cleanMarkdown (default 16000).",
        },
      },
    },
    annotations: { title: "Sanitize Webpage to Safe Markdown", readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: true },
  },
  {
    name: "validate_handoff",
    title: "Validate Multi-Agent JSON Handoff",
    description:
      "Paid ($0.002 USDC via x402 or X-API-Key). Validates structured JSON passed between agents against an optional JSON Schema, detects LLM placeholders (TODO/TBD), duplicate items, stale-state timestamps/stateVersion mismatches, cross-agent prompt injections (Hybrid ML + rules), and optionally unverified claims (requireVerification). Returns JSON with pass, qualityScore (0-100), stats, findings, and recommendedActions; returns HTTP 402 if unpaid.",
    inputSchema: {
      type: "object",
      required: ["payload"],
      properties: {
        payload: {
          description: "JSON value (object, array, or primitive) produced by an upstream agent to validate.",
        },
        schema: {
          type: "object",
          description: "Optional JSON Schema Draft-07/2020-12 object to enforce types, required keys, and bounds.",
        },
        rejectPlaceholders: {
          type: "boolean",
          description: "When true, flags incomplete LLM placeholder strings like 'TODO', 'TBD', or '[insert here]' (default true).",
        },
        checkDuplicateItems: {
          type: "boolean",
          description: "When true, flags duplicate objects or values inside payload arrays (default true).",
        },
        checkCrossAgentInjection: {
          type: "boolean",
          description: "When true, scans string fields in the handoff payload for cross-agent prompt injection or hijack directives using rules + Hybrid ML (default true).",
        },
        requireVerification: {
          type: "boolean",
          description: "When true, flags claim/statement/assertion/fact/finding objects lacking verified=true or a verification result, with higher severity when the source has high sourceReputation (default false).",
        },
        maxAgeSeconds: {
          type: "number",
          description: "Optional maximum allowed age in seconds for timestamp fields (updatedAt, timestamp, createdAt, asOf) before flagging stale state (e.g. 300).",
        },
        expectedStateVersion: {
          type: "string",
          description: "Optional expected stateVersion/version string or number on the root payload object to catch stale-state handoffs.",
        },
        nowIso: {
          type: "string",
          description: "Optional ISO-8601 reference clock timestamp for deterministic freshness checks (defaults to current UTC time).",
        },
      },
    },
    annotations: { title: "Validate Multi-Agent JSON Handoff", readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: false },
  },
  {
    name: "find_safe_x402_endpoint",
    title: "Find Safe x402 Endpoints",
    description:
      "Paid ($0.001 USDC via x402 or X-API-Key). Queries the live AgentPulse radar (600+ audited endpoints) with stopword-filtered, tag-weighted ranking to find safe, lowest-cost x402 endpoints matching a task query and max USD price cap. Returns JSON with matches[], matchedCount, totalIndexed, queryTermsUsed, priceStats (min/median/max), networkBreakdown, queriedAt, and recommendedActions; returns HTTP 402 if unpaid.",
    inputSchema: {
      type: "object",
      properties: {
        query: {
          type: "string",
          description: "Space-separated capability keywords (e.g. 'sec edgar', 'crypto prices', 'security', 'pii redaction').",
        },
        maxPriceUsd: {
          type: "number",
          description: "Maximum acceptable price per call in USD (default 1.0, e.g. 0.01).",
        },
        onlySafe: {
          type: "boolean",
          description: "When true, excludes endpoints with riskScore >= 40 or non-x402 status (default true).",
        },
        network: {
          type: "string",
          description: "Optional CAIP-2 or network substring filter (e.g. 'eip155:8453' or 'solana').",
        },
        limit: {
          type: "number",
          description: "Maximum number of matched endpoints to return (1-25, default 5).",
        },
      },
    },
    annotations: { title: "Find Safe x402 Endpoints", readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: false },
  },
  {
    name: "compare_x402_providers",
    title: "Compare Audited x402 Providers",
    description:
      "Paid ($0.005 USDC via x402 or X-API-Key). Ranks audited x402 providers side-by-side with composite valueScore (0-100), priceStats (min/median/max), latency, uptime reputation, bestOverall, cheapestSafe, fastestSafe picks, and recommendedActions. Returns JSON comparison report; returns HTTP 402 if unpaid.",
    inputSchema: {
      type: "object",
      properties: {
        query: {
          type: "string",
          description: "Space-separated capability keywords to compare providers on (e.g. 'security', 'sec edgar', 'crypto').",
        },
        maxPriceUsd: {
          type: "number",
          description: "Maximum acceptable price per call in USD (default 1.0, e.g. 0.05).",
        },
        onlySafe: {
          type: "boolean",
          description: "When true, includes only audited safe x402 endpoints with riskScore < 40 (default true).",
        },
        network: {
          type: "string",
          description: "Optional CAIP-2 or network substring filter (e.g. 'eip155:8453' or 'solana').",
        },
        limit: {
          type: "number",
          description: "Maximum number of providers to compare side-by-side (1-20, default 10).",
        },
      },
    },
    annotations: { title: "Compare Audited x402 Providers", readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: false },
  },
];

const TOOL_PRICES_MICRO_USDC: Record<string, number> = {
  scan_mcp_manifest: 2000, // $0.002
  audit_x402_endpoint: 2000, // $0.002
  sanitize_url: 5000, // $0.005
  validate_handoff: 2000, // $0.002
  find_safe_x402_endpoint: 1000, // $0.001
  compare_x402_providers: 5000, // $0.005
};

function rpcOk(id: string | number | null | undefined, result: unknown, extraHeaders?: Record<string, string>): Response {
  return new Response(JSON.stringify({ jsonrpc: "2.0", id: id ?? null, result }), {
    status: 200,
    headers: {
      "Content-Type": "application/json; charset=utf-8",
      ...extraHeaders,
    },
  });
}

function rpcErr(id: string | number | null | undefined, code: number, message: string, status = 200): Response {
  return new Response(
    JSON.stringify({ jsonrpc: "2.0", id: id ?? null, error: { code, message } }),
    {
      status,
      headers: { "Content-Type": "application/json; charset=utf-8" },
    }
  );
}

export async function handleMcpRequest(
  request: Request,
  env: Env,
  store: GuardStore,
  fetchFn: typeof fetch = fetch
): Promise<Response> {
  let body: JsonRpcRequest;
  try {
    body = (await request.json()) as JsonRpcRequest;
  } catch {
    return rpcErr(null, -32700, "Parse error: invalid JSON", 400);
  }

  if (body.jsonrpc !== "2.0" || typeof body.method !== "string") {
    return rpcErr(body.id, -32600, "Invalid JSON-RPC 2.0 request", 400);
  }

  if (body.method === "initialize") {
    return rpcOk(body.id, {
      protocolVersion: "2025-03-26",
      capabilities: { tools: {} },
      serverInfo: {
        name: env.APP_NAME || "AgentGuard",
        version: env.APP_VERSION || "0.8.0",
      },
    });
  }

  if (body.method === "ping") {
    return rpcOk(body.id, {});
  }

  if (body.method === "tools/list") {
    return rpcOk(body.id, { tools: MCP_TOOLS });
  }

  if (body.method === "tools/call") {
    const params = body.params ?? {};
    const rawToolName = String(params.name ?? "");
    const toolName = TOOL_ALIASES[rawToolName] ?? rawToolName;
    const args = (params.arguments ?? {}) as Record<string, unknown>;

    if (toolName === "get_agentguard_info") {
      await store.recordMetric("/mcp:get_agentguard_info", "free");
      return rpcOk(body.id, {
        content: [
          {
            type: "text",
            text: JSON.stringify(
              {
                name: env.APP_NAME || "AgentGuard",
                version: env.APP_VERSION || "0.8.0",
                brandPortal: "https://digitalfuture.cloud.run",
                reportUrl: "https://guard.digitalfuture.app/report",
                mlModel: {
                  version: AGENTGUARD_ML_MODEL.modelVersion,
                  benchmarkUrl: "https://guard.digitalfuture.app/benchmark",
                  hybridF1: AGENTGUARD_ML_MODEL.metrics.hybrid.f1,
                  subtleZeroRegexRecall: AGENTGUARD_ML_MODEL.metrics.hybrid.subtleMcpRecall,
                  studentRocAuc: AGENTGUARD_ML_MODEL.metrics.studentRocAuc,
                },
                network: env.X402_NETWORK || "eip155:8453",
                asset: "USDC",
                payTo: env.PAY_TO_ADDRESS || "",
                verifiedCatalogs: ["x402scan", "paidbybots", "glama", "mcprush", "agentsindex", "x402-list", "lobehub", "cline", "mcpso", "grok-build", "official-mcp-registry", "serverdex"],
                paidTools: {
                  scan_mcp_manifest: "$0.002",
                  audit_x402_endpoint: "$0.002",
                  sanitize_url: "$0.005",
                  validate_handoff: "$0.002",
                  find_safe_x402_endpoint: "$0.001",
                  compare_x402_providers: "$0.005",
                },
                cardPaymentUrl: POLAR_CHECKOUT_URL,
                storefronts: {
                  "agensiSkill": {
                    "name": "MCP, Webpage and x402 Security Auditor",
                    "priceUsd": 6.75,
                    "listPriceUsd": 9,
                    "promoNote": "25% off launch deal ($6.75 vs $9.00)",
                    "url": "https://www.agensi.io/skills/mcp-webpage-and-x402-security-auditor"
                  },
                  "agensiBundle": {
                    "name": "Complete AI Agent Security & SEC Data Bundle",
                    "priceUsd": 15,
                    "savingsPct": 29,
                    "url": "https://www.agensi.io/bundles/complete-ai-agent-security-sec-data-bundle"
                  },
                  "agensiFinanceBundle": {
                    "name": "Finance, Tax and SEC EDGAR Agent Pack",
                    "priceUsd": 9,
                    "savingsPct": 31,
                    "url": "https://www.agensi.io/bundles/finance-tax-and-sec-edgar-agent-pack"
                  },
                  "agensiWeb3Bundle": {
                    "name": "Web3, MCP and x402 Security Pack",
                    "priceUsd": 13,
                    "savingsPct": 35,
                    "url": "https://www.agensi.io/bundles/web3-mcp-and-x402-security-pack"
                  },
                  "agensiCompleteSuite": {
                    "name": "Complete DigitalFuture AI Agent Suite (7 Pro Skills)",
                    "priceUsd": 24,
                    "savingsPct": 44,
                    "url": "https://www.agensi.io/bundles/complete-digitalfuture-ai-agent-suite-7-pro-skills"
                  },
                  "apifyActor": {
                    "name": "AgentGuard MCP Security & x402 Auditor",
                    "pricePerEventUsd": 0.005,
                    "url": "https://apify.com/digitalfuture/agentguard-mcp-security"
                  },
                  "creatorStorefront": "https://www.agensi.io/creators/digitalfuture"
                },
                paymentMethods: [
                  "x402 v2 / v1 (Base USDC eip155:8453 & Solana USDC solana:5eykt4UsFv8P8NJdTREpY1vzqKqZKvdp) via PAYMENT-SIGNATURE / X-PAYMENT or MCP params._meta['x402/payment']",
                  "Prepaid Base USDC API Key (X-API-Key: ag_live_... via claim_usdc_api_key)",
                  `Card / Apple Pay Prepaid Key (X-API-Key: DF_LIVE_-... via ${POLAR_CHECKOUT_URL} — works across all 11 DigitalFuture services)`,
                ],
                prepaidApiKeys: {
                  description:
                    "Send >= $0.10 USDC on Base Mainnet to payTo, call claim_usdc_api_key or POST /v1/keys/claim with your txHash, then send X-API-Key header.",
                  minDepositUsd: 0.1,
                  claimTool: "claim_usdc_api_key",
                },
              },
              null,
              2
            ),
          },
        ],
      });
    }

    if (toolName === "claim_usdc_api_key") {
      const claim = await claimUsdcApiKey(
        {
          txHash: typeof args.txHash === "string" ? args.txHash : undefined,
          apiKey: typeof args.apiKey === "string" ? args.apiKey : undefined,
        },
        env,
        store,
        fetchFn
      );
      await store.recordMetric("/mcp:claim_usdc_api_key", claim.ok ? "free" : "error");
      return rpcOk(body.id, {
        isError: !claim.ok,
        content: [{ type: "text", text: JSON.stringify(claim, null, 2) }],
      });
    }

    const price = TOOL_PRICES_MICRO_USDC[toolName];
    if (!price) {
      return rpcErr(body.id, -32601, `Unknown MCP tool: ${toolName}`);
    }

    const spec: X402RouteSpec = {
      path: `/mcp#${toolName}`,
      method: "POST",
      priceMicroUsdc: price,
      description: `AgentGuard MCP tool ${toolName}`,
      inputSchema: MCP_TOOLS.find((t) => t.name === toolName)?.inputSchema ?? {},
      outputExample: { verdict: "safe", riskScore: 0 },
    };

    const rpcMeta =
      params._meta && typeof params._meta === "object"
        ? (params._meta as Record<string, unknown>)
        : undefined;
    const pay = await enforceX402Payment(request, spec, env, fetchFn, { store, rpcMeta });
    if (!pay.allowed && pay.response402) {
      if (pay.verifyRejected) {
        const reason = sanitizeVerifyReason(pay.verifyReason);
        await store.recordMetric(`/mcp:${toolName}:verify_rejected:${reason}`, "error");
      } else {
        await store.recordMetric(`/mcp:${toolName}`, "challenge_402");
      }
      return pay.response402;
    }

    let result: unknown;
    try {
      if (toolName === "scan_mcp_manifest") {
        result = await scanMcpManifest(args as unknown as McpScanInput, store);
      } else if (toolName === "audit_x402_endpoint") {
        result = await auditX402Endpoint(args as unknown as X402AuditInput, store, fetchFn);
      } else if (toolName === "sanitize_url") {
        result = await sanitizeWebContent(args as unknown as UrlSanitizeInput, fetchFn);
      } else if (toolName === "validate_handoff") {
        result = validateAgentHandoff(args as unknown as HandoffValidateInput);
      } else if (toolName === "find_safe_x402_endpoint") {
        result = await routeSafeX402Endpoints(args as unknown as RadarRouteQuery, store);
      } else if (toolName === "compare_x402_providers") {
        result = await compareX402Providers(args as unknown as RadarCompareQuery, store);
      }
    } catch (err) {
      await store.recordMetric(`/mcp:${toolName}`, "error");
      return rpcErr(body.id, -32000, err instanceof Error ? err.message : "Tool execution failed");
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
      const metricRoute = pay.paymentMethod === "api_key" ? `/mcp:${toolName}:key` : `/mcp:${toolName}`;
      await store.recordMetric(metricRoute, "paid", settled.ok ? price : 0);
    } else {
      await store.recordMetric(`/mcp:${toolName}`, "free");
    }

    return rpcOk(
      body.id,
      {
        content: [{ type: "text", text: JSON.stringify(result, null, 2) }],
      },
      extraHeaders
    );
  }

  return rpcErr(body.id, -32601, `Method not found: ${body.method}`);
}
