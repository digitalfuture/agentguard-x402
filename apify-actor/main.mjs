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

  await Actor.pushData({ action, ...result });
  await Actor.setValue("OUTPUT", { action, ...result });
  console.log(`AgentGuard completed action=${action} verdict=${result.verdict ?? result.pass}`);
} finally {
  await Actor.exit();
}
