import type { Env, HandoffValidateInput, McpScanInput, UrlSanitizeInput, X402AuditInput } from "../types.js";
import type { GuardStore } from "../storage/d1.js";
import { scanMcpManifest } from "../scanners/mcp-scanner.js";
import { auditX402Endpoint } from "../scanners/x402-auditor.js";
import { sanitizeWebContent } from "../scanners/url-sanitizer.js";
import { validateAgentHandoff } from "../scanners/handoff-validator.js";
import { routeSafeX402Endpoints, type RadarRouteQuery } from "../radar/agentpulse.js";
import { enforceX402Payment, type X402RouteSpec } from "../x402/middleware.js";

interface JsonRpcRequest {
  jsonrpc: "2.0";
  id?: string | number | null;
  method: string;
  params?: Record<string, unknown>;
}

const MCP_TOOLS = [
  {
    name: "agentguard_info",
    description:
      "Free tool returning AgentGuard capabilities, pricing in USDC on Base (x402), and supported security checks.",
    inputSchema: {
      type: "object",
      properties: {},
    },
  },
  {
    name: "scan_mcp_manifest",
    description:
      "Paid ($0.005 USDC via x402). Scans an MCP server's tool definitions for tool-poisoning, hidden prompt injections, secret exfiltration, Unicode obfuscation, and rug-pull manifest changes.",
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
  },
  {
    name: "audit_x402_endpoint",
    description:
      "Paid ($0.005 USDC via x402). Performs a pre-flight safety, price-cap, and reputation audit on an external x402 endpoint before an agent signs a payment.",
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
  },
  {
    name: "sanitize_url",
    description:
      "Paid ($0.01 USDC via x402). Fetches a webpage (or cleans raw HTML), strips hidden prompt injections and invisible Unicode, and returns safe Markdown plus a threat report.",
    inputSchema: {
      type: "object",
      properties: {
        url: { type: "string", description: "External HTTP/HTTPS URL to fetch and sanitize" },
        html: { type: "string", description: "Raw HTML string to sanitize directly" },
        maxChars: { type: "number", description: "Max output length (default 16000)" },
      },
    },
  },
  {
    name: "validate_handoff",
    description:
      "Paid ($0.005 USDC via x402). Validates structured JSON output passed between agents against JSON Schema and detects LLM placeholders/duplicates.",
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
  },
  {
    name: "find_safe_x402_endpoint",
    description:
      "Paid ($0.002 USDC via x402). Queries AgentPulse live radar to find verified, safe, lowest-cost x402 endpoints matching a task query and max USD price cap.",
    inputSchema: {
      type: "object",
      properties: {
        query: { type: "string", description: "Keywords describing needed capability (e.g. market data, security, scraping)" },
        maxPriceUsd: { type: "number", description: "Maximum acceptable price per call in USD (default 1.0)" },
        onlySafe: { type: "boolean", description: "Filter to audited safe x402 endpoints only (default true)" },
        limit: { type: "number", description: "Max results (default 5)" },
      },
    },
  },
];

const TOOL_PRICES_MICRO_USDC: Record<string, number> = {
  scan_mcp_manifest: 2000, // $0.002
  audit_x402_endpoint: 2000, // $0.002
  sanitize_url: 5000, // $0.005
  validate_handoff: 2000, // $0.002
  find_safe_x402_endpoint: 1000, // $0.001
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
        version: env.APP_VERSION || "0.1.0",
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
                version: env.APP_VERSION || "0.1.0",
                network: env.X402_NETWORK || "eip155:8453",
                asset: "USDC",
                paidTools: {
                  scan_mcp_manifest: "$0.002",
                  audit_x402_endpoint: "$0.002",
                  sanitize_url: "$0.005",
                  validate_handoff: "$0.002",
                  find_safe_x402_endpoint: "$0.001",
                },
              },
              null,
              2
            ),
          },
        ],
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

    const pay = await enforceX402Payment(request, spec, env, fetchFn);
    if (!pay.allowed && pay.response402) {
      if (pay.verifyRejected) {
        await store.recordMetric(`/mcp:${toolName}:verify_rejected`, "error");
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
      await store.recordMetric(`/mcp:${toolName}`, "paid", settled.ok ? price : 0);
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
