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

interface JsonRpcRequest {
  jsonrpc: "2.0";
  id?: string | number | null;
  method: string;
  params?: Record<string, unknown>;
}

const MCP_TOOLS = [
  {
    name: "agentguard_info",
    title: "AgentGuard Info & Pricing",
    description:
      "Free tool returning AgentGuard capabilities, pricing in USDC on Base (x402 or prepaid USDC API key), and supported security checks.",
    inputSchema: {
      type: "object",
      properties: {},
    },
    annotations: { title: "AgentGuard Info & Pricing", readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: false },
  },
  {
    name: "claim_usdc_api_key",
    title: "Claim Prepaid Base USDC API Key",
    description:
      "Free tool to claim or top up a self-serve prepaid API key from a Base Mainnet USDC transfer (>= $0.10 USDC). Lets Claude/Cursor/Codex call paid tools without an x402 wallet.",
    inputSchema: {
      type: "object",
      required: ["txHash"],
      properties: {
        txHash: {
          type: "string",
          description: "Base Mainnet transaction hash (0x...) of your USDC transfer to AgentGuard PAY_TO_ADDRESS",
        },
        apiKey: {
          type: "string",
          description: "Optional existing ag_live_... API key to top up instead of creating a new key",
        },
      },
    },
    annotations: { title: "Claim Prepaid Base USDC API Key", readOnlyHint: false, destructiveHint: false, idempotentHint: false, openWorldHint: true },
  },
  {
    name: "scan_mcp_manifest",
    title: "Scan MCP Manifest (Hybrid ML)",
    description:
      "Paid ($0.002 USDC via x402 or X-API-Key). Scans an MCP server's tool definitions for tool-poisoning, hidden prompt injections, secret exfiltration, Unicode obfuscation, and rug-pull manifest changes.",
    inputSchema: {
      type: "object",
      required: ["tools"],
      properties: {
        serverId: { type: "string", description: "Optional server identifier for rug-pull hash tracking" },
        expectedHash: { type: "string", description: "Optional previously pinned SHA-256 manifest hash" },
        tools: {
          type: "array",
          items: {
            type: "object",
            required: ["name"],
            properties: {
              name: { type: "string" },
              description: { type: "string" },
              inputSchema: { type: "object" },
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
      "Paid ($0.002 USDC via x402 or X-API-Key). Performs a pre-flight safety, price-cap, and reputation audit on an external x402 endpoint before an agent signs a payment.",
    inputSchema: {
      type: "object",
      required: ["url"],
      properties: {
        url: { type: "string", description: "HTTPS URL of the x402 endpoint to audit" },
        method: { type: "string", enum: ["GET", "POST"] },
        maxAcceptableUsd: { type: "number", description: "Max expected price in USD (default 1.0)" },
        checkAgentCard: { type: "boolean" },
      },
    },
    annotations: { title: "Audit x402 Payment Endpoint", readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: true },
  },
  {
    name: "sanitize_url",
    title: "Sanitize Webpage to Safe Markdown",
    description:
      "Paid ($0.005 USDC via x402 or X-API-Key). Fetches a webpage (or cleans raw HTML), strips hidden prompt injections and invisible Unicode, and returns safe Markdown plus a threat report.",
    inputSchema: {
      type: "object",
      properties: {
        url: { type: "string", description: "External HTTP/HTTPS URL to fetch and sanitize" },
        html: { type: "string", description: "Raw HTML string to sanitize directly" },
        maxChars: { type: "number", description: "Max output length (default 16000)" },
      },
    },
    annotations: { title: "Sanitize Webpage to Safe Markdown", readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: true },
  },
  {
    name: "validate_handoff",
    title: "Validate Multi-Agent JSON Handoff",
    description:
      "Paid ($0.002 USDC via x402 or X-API-Key). Validates structured JSON output passed between agents against JSON Schema and detects LLM placeholders/duplicates.",
    inputSchema: {
      type: "object",
      required: ["payload"],
      properties: {
        payload: { description: "JSON payload returned by another agent" },
        schema: { type: "object", description: "Optional JSON Schema to enforce" },
        rejectPlaceholders: { type: "boolean" },
        checkDuplicateItems: { type: "boolean" },
      },
    },
    annotations: { title: "Validate Multi-Agent JSON Handoff", readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: false },
  },
  {
    name: "find_safe_x402_endpoint",
    title: "Find Safe x402 Endpoints",
    description:
      "Paid ($0.001 USDC via x402 or X-API-Key). Queries AgentPulse live radar to find verified, safe, lowest-cost x402 endpoints matching a task query and max USD price cap.",
    inputSchema: {
      type: "object",
      properties: {
        query: { type: "string", description: "Keywords describing needed capability (e.g. market data, security, scraping)" },
        maxPriceUsd: { type: "number", description: "Maximum acceptable price per call in USD (default 1.0)" },
        onlySafe: { type: "boolean", description: "Filter to audited safe x402 endpoints only (default true)" },
        network: { type: "string", description: "Optional network filter (e.g. eip155:8453)" },
        limit: { type: "number", description: "Max results (default 5)" },
      },
    },
    annotations: { title: "Find Safe x402 Endpoints", readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: false },
  },
  {
    name: "compare_x402_providers",
    title: "Compare Audited x402 Providers",
    description:
      "Paid ($0.005 USDC via x402 or X-API-Key). Compares audited x402 providers side-by-side with valueScore (0-100), priceStats (min/median/max), latency, uptime reputation, bestOverall, cheapestSafe, and fastestSafe picks.",
    inputSchema: {
      type: "object",
      properties: {
        query: { type: "string", description: "Keywords describing needed capability (e.g. security, sec, crypto)" },
        maxPriceUsd: { type: "number", description: "Maximum acceptable price per call in USD (default 1.0)" },
        onlySafe: { type: "boolean", description: "Filter to audited safe x402 endpoints only (default true)" },
        network: { type: "string", description: "Optional network filter (e.g. eip155:8453)" },
        limit: { type: "number", description: "Max providers to compare (default 10, max 20)" },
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
        version: env.APP_VERSION || "0.7.1",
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
    const toolName = String(params.name ?? "");
    const args = (params.arguments ?? {}) as Record<string, unknown>;

    if (toolName === "agentguard_info") {
      await store.recordMetric("/mcp:agentguard_info", "free");
      return rpcOk(body.id, {
        content: [
          {
            type: "text",
            text: JSON.stringify(
              {
                name: env.APP_NAME || "AgentGuard",
                version: env.APP_VERSION || "0.7.1",
                mlModel: {
                  version: "agentguard-ml-v1.1",
                  benchmarkUrl: "https://agentguard.pulauberapi.workers.dev/benchmark",
                  hybridF1: 0.9436,
                  subtleZeroRegexRecall: 0.6538,
                  studentRocAuc: 0.9897,
                },
                network: env.X402_NETWORK || "eip155:8453",
                asset: "USDC",
                payTo: env.PAY_TO_ADDRESS || "",
                verifiedCatalogs: ["x402scan", "paidbybots", "glama", "official-mcp-registry", "serverdex"],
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
                    "priceUsd": 9,
                    "url": "https://www.agensi.io/skills/mcp-webpage-and-x402-security-auditor"
                  },
                  "agensiBundle": {
                    "name": "Complete AI Agent Security & SEC Data Bundle",
                    "priceUsd": 15,
                    "savingsPct": 29,
                    "url": "https://www.agensi.io/bundles/complete-ai-agent-security-sec-data-bundle"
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
                  `Card / Apple Pay Prepaid Key (X-API-Key: DF_LIVE_-... via ${POLAR_CHECKOUT_URL} — works across all 8 DigitalFuture services)`,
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
