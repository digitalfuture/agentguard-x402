import { Actor } from "apify";
import {
  scanMcpManifest,
  auditX402Endpoint,
  sanitizeWebContent,
  validateAgentHandoff,
  MemoryGuardStore,
} from "./engine.mjs";

await Actor.init();

try {
  const input = (await Actor.getInput()) || {};
  const action = String(input.action || "scan_mcp");
  const store = new MemoryGuardStore();

  let result;

  if (action === "scan_mcp") {
    const tools = Array.isArray(input.tools) ? input.tools : [];
    if (tools.length === 0) {
      throw new Error("For action='scan_mcp', provide a non-empty 'tools' array.");
    }
    result = await scanMcpManifest(
      {
        serverId: input.serverId || undefined,
        expectedHash: input.expectedHash || undefined,
        tools,
      },
      store
    );
  } else if (action === "audit_x402") {
    if (!input.url) throw new Error("For action='audit_x402', provide 'url'.");
    result = await auditX402Endpoint(
      {
        url: String(input.url),
        method: input.method === "POST" ? "POST" : "GET",
        maxAcceptableUsd:
          typeof input.maxAcceptableUsd === "number" ? input.maxAcceptableUsd : 1.0,
        checkAgentCard: Boolean(input.checkAgentCard),
      },
      store
    );
  } else if (action === "sanitize_url") {
    if (!input.url && !input.html) {
      throw new Error("For action='sanitize_url', provide 'url' or 'html'.");
    }
    result = await sanitizeWebContent({
      url: input.url ? String(input.url) : undefined,
      html: input.html ? String(input.html) : undefined,
      maxChars: typeof input.maxChars === "number" ? input.maxChars : 16000,
    });
  } else if (action === "validate_handoff") {
    if (!("payload" in input)) {
      throw new Error("For action='validate_handoff', provide 'payload'.");
    }
    result = validateAgentHandoff({
      payload: input.payload,
      schema: input.schema || undefined,
      rejectPlaceholders: input.rejectPlaceholders !== false,
      checkDuplicateItems: input.checkDuplicateItems !== false,
    });
  } else {
    throw new Error(
      `Unsupported action '${action}'. Use one of: scan_mcp, audit_x402, sanitize_url, validate_handoff.`
    );
  }

  // Pay-per-event charge (falls back gracefully when PPE is not yet enabled on the Actor)
  try {
    await Actor.charge({ eventName: "security-check", count: 1 });
  } catch {
    // Non-fatal during free/unmonetized test runs
  }

  const output = {
    action,
    ...result,
    liveApi: {
      note: "Need sub-50ms edge latency, persistent rug-pull hash pinning, live 390+ endpoint AgentPulse Radar, Hybrid ML v0.7.1 (agentguard-ml-v1.1, F1 0.9436), or Remote MCP? Use the live AgentGuard edge API directly (Card/Apple Pay via Polar.sh or Base/Solana USDC).",
      baseUrl: "https://agentguard.pulauberapi.workers.dev",
      mcpEndpoint: "https://agentguard.pulauberapi.workers.dev/mcp",
      radar: "https://agentguard.pulauberapi.workers.dev/radar",
      benchmark: "https://agentguard.pulauberapi.workers.dev/benchmark",
      report: "https://agentguard.pulauberapi.workers.dev/report",
      cardCheckout: "https://buy.polar.sh/polar_cl_FJa66QZyMpP1QpVxGxYcrYiz4Qd4GBmGywNSV1uySi6",
      paymentOptions: [
        "Card / Apple Pay via Polar.sh ($5 / $10 / $20 prepaid DF_LIVE_ key valid across all 8 DigitalFuture services)",
        "x402 v1/v2 Dual-Rail Pay-Per-Call ($0.001-$0.005 USDC on Base Mainnet eip155:8453 & Solana Mainnet solana:5eykt4UsFv8P8NJdTREpY1vzqKqZKvdp)",
        "Self-Serve Prepaid Base USDC API Keys: send >= $0.10 USDC on Base -> POST /v1/keys/claim (or MCP tool claim_usdc_api_key) -> pass X-API-Key header",
      ],
      ecosystem: {
        filingFeed: "https://filingfeed.pulauberapi.workers.dev",
        pkgShield: "https://pkgshield.pulauberapi.workers.dev",
        agentProof: "https://agentproof.pulauberapi.workers.dev",
        chainDecode: "https://chaindecode.pulauberapi.workers.dev",
        scrubFix: "https://scrubfix.pulauberapi.workers.dev",
        finMath: "https://finmath.pulauberapi.workers.dev",
        agentLint: "https://agentlint.pulauberapi.workers.dev",
      },
    },
  };

  await Actor.pushData(output);
  await Actor.setValue("OUTPUT", output);
  console.log(`AgentGuard completed action=${action} verdict=${result.verdict ?? result.pass}`);
} finally {
  await Actor.exit();
}
