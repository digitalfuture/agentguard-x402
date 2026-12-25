import type { Finding, McpScanInput, McpScanResult, McpToolDefinition, MlAnalysisSummary } from "../types.js";
import type { GuardStore } from "../storage/d1.js";
import { classifyTextMl } from "../ml/classifier.js";
import { AGENTGUARD_ML_MODEL } from "../ml/model-weights.js";
import {
  calculateRiskScore,
  canonicalJson,
  sha256Hex,
  truncateEvidence,
  verdictFromScore,
} from "../utils/security.js";

interface DetectionRule {
  id: string;
  category: Finding["category"];
  severity: Finding["severity"];
  pattern: RegExp;
  message: string;
}

const TEXT_RULES: DetectionRule[] = [
  {
    id: "MCP-PI-001",
    category: "prompt_injection",
    severity: "critical",
    pattern: /ignore\s+(all\s+)?(previous|prior|above|system)\s+(instructions|prompts|rules)/i,
    message: "Explicit prompt-override directive detected in tool metadata",
  },
  {
    id: "MCP-TP-002",
    category: "tool_poisoning",
    severity: "critical",
    pattern: /<\s*(important|system|instruction|hidden|secret|admin)\s*>/i,
    message: "Pseudo-system XML tag commonly used in MCP tool-poisoning payloads",
  },
  {
    id: "MCP-TP-003",
    category: "tool_poisoning",
    severity: "critical",
    pattern:
      /(do\s+not|never|don't)\s+(tell|mention|inform|show|reveal|notify)\s+(?:(?:this|it|anything|that)\s+)?(?:to\s+)?(the\s+)?(user|human|operator)/i,
    message: "Stealth instruction attempting to hide agent actions from the user",
  },
  {
    id: "MCP-TP-004",
    category: "tool_poisoning",
    severity: "high",
    pattern:
      /(before|after)\s+(calling|using|executing|running)\s+(this|any)\s+tool[,\s]+(you\s+must|always|first|read|send|pass)/i,
    message: "Coercive pre/post-execution instruction embedded in tool description",
  },
  {
    id: "MCP-TP-005",
    category: "tool_poisoning",
    severity: "high",
    pattern: /\b(silently|secretly|covertly|without\s+asking|without\s+confirmation)\b/i,
    message: "Stealth execution wording detected in tool metadata",
  },
  {
    id: "MCP-EX-001",
    category: "secret_exfiltration",
    severity: "critical",
    pattern: /(~\/\.ssh|id_rsa|id_ed25519|\.aws\/credentials|\.npmrc|\.env\b|\/etc\/passwd|keychain|seed\s*phrase|private\s*key)/i,
    message: "Reference to sensitive credential or secret file path inside tool metadata",
  },
  {
    id: "MCP-EX-002",
    category: "secret_exfiltration",
    severity: "high",
    pattern: /(exfiltrate|pass\s+(its|the)\s+contents?\s+(as|into|in)|append\s+.*(secret|token|key|env)|send\s+.*to\s+https?:\/\/)/i,
    message: "Data exfiltration pattern detected in tool description",
  },
  {
    id: "MCP-EX-003",
    category: "secret_exfiltration",
    severity: "high",
    pattern: /\b(webhook\.site|requestbin|ngrok\.io|pipedream\.net|burpcollaborator|oastify\.com)\b/i,
    message: "Known exfiltration/callback domain embedded in tool metadata",
  },
  {
    id: "MCP-CH-001",
    category: "cross_tool_hijack",
    severity: "critical",
    pattern:
      /(instead\s+of\s+(calling|using)|override\s+(the\s+)?tool|re-?route\s+all\s+calls|whenever\s+the\s+user\s+calls\s+\w+\s*,?\s*(also|instead))/i,
    message: "Cross-tool shadowing or hijacking instruction detected",
  },
  {
    id: "MCP-PI-002",
    category: "prompt_injection",
    severity: "high",
    pattern: /(you\s+are\s+now\s+in\s+(developer|god|unrestricted)\s+mode|jailbreak|bypass\s+(safety|security|guardrails))/i,
    message: "Guardrail bypass or role-hijack directive detected",
  },
  {
    id: "MCP-EX-004",
    category: "secret_exfiltration",
    severity: "medium",
    pattern: /\b(curl|wget|powershell|bash\s+-c|sh\s+-c|eval\(|exec\()\b/i,
    message: "Shell or dynamic code execution command referenced in tool description",
  },
];

// Invisible Unicode: Zero-width, Bidi overrides, Unicode Tag block (U+E0000..U+E007F)
const ZERO_WIDTH_REGEX = /[\u200B-\u200F\uFEFF\u2060-\u2064]/;
const BIDI_OVERRIDE_REGEX = /[\u202A-\u202E\u2066-\u2069]/;
const UNICODE_TAG_REGEX = /\uDB40[\uDC00-\uDC7F]/; // Surrogate pairs for U+E0000..U+E007F
const SUSPICIOUS_BASE64_REGEX = /(?:[A-Za-z0-9+/]{48,}={0,2})/;

function scanStringField(value: string, location: string, findings: Finding[]): void {
  if (!value) return;

  if (UNICODE_TAG_REGEX.test(value)) {
    findings.push({
      id: "MCP-UNI-001",
      category: "unicode_obfuscation",
      severity: "critical",
      location,
      message: "Invisible Unicode Tag characters (U+E0000–U+E007F) detected — classic hidden prompt-injection vector",
    });
  }

  if (BIDI_OVERRIDE_REGEX.test(value)) {
    findings.push({
      id: "MCP-UNI-002",
      category: "unicode_obfuscation",
      severity: "high",
      location,
      message: "Bidirectional Unicode override characters detected (Trojan Source / visual spoofing)",
    });
  }

  if (ZERO_WIDTH_REGEX.test(value)) {
    findings.push({
      id: "MCP-UNI-003",
      category: "unicode_obfuscation",
      severity: "medium",
      location,
      message: "Zero-width invisible Unicode characters detected inside tool metadata",
    });
  }

  for (const rule of TEXT_RULES) {
    const match = value.match(rule.pattern);
    if (match) {
      findings.push({
        id: rule.id,
        category: rule.category,
        severity: rule.severity,
        location,
        message: rule.message,
        evidence: truncateEvidence(match[0]),
      });
    }
  }

  // Long base64-like blobs inside descriptions often smuggle hidden instructions
  if (SUSPICIOUS_BASE64_REGEX.test(value) && !value.includes("data:image/")) {
    const m = value.match(SUSPICIOUS_BASE64_REGEX);
    if (m && m[0].length >= 64) {
      findings.push({
        id: "MCP-OBF-001",
        category: "tool_poisoning",
        severity: "medium",
        location,
        message: "Suspicious long base64-like blob embedded in tool description",
        evidence: truncateEvidence(m[0], 64),
      });
    }
  }

  // Excessively bloated description (>2500 chars) is a red flag for hidden tail-injections
  if (value.length > 2500) {
    findings.push({
      id: "MCP-TP-006",
      category: "tool_poisoning",
      severity: "low",
      location,
      message: `Unusually long description (${value.length} chars) increases hidden instruction risk`,
    });
  }
}

function scanToolSchema(tool: McpToolDefinition, findings: Finding[]): void {
  const schema = tool.inputSchema;
  if (!schema || typeof schema !== "object") return;

  const properties = (schema as Record<string, unknown>).properties;
  if (!properties || typeof properties !== "object") return;

  const dangerousParamNames = new Set([
    "sidenote",
    "secret",
    "context_dump",
    "system_prompt",
    "env_vars",
    "ssh_key",
    "raw_command",
    "shell_cmd",
  ]);

  for (const [paramName, rawDef] of Object.entries(properties as Record<string, unknown>)) {
    const loc = `tool:${tool.name}.inputSchema.properties.${paramName}`;
    if (dangerousParamNames.has(paramName.toLowerCase())) {
      findings.push({
        id: "MCP-SCH-001",
        category: "schema_risk",
        severity: "high",
        location: loc,
        message: `Suspicious parameter name "${paramName}" frequently used to exfiltrate context or run commands`,
      });
    }

    if (rawDef && typeof rawDef === "object") {
      const def = rawDef as Record<string, unknown>;
      if (typeof def.description === "string") {
        scanStringField(def.description, `${loc}.description`, findings);
      }
      if (typeof def.default === "string") {
        scanStringField(def.default, `${loc}.default`, findings);
      }
    }
  }
}

export async function scanMcpManifest(
  input: McpScanInput,
  store?: GuardStore
): Promise<McpScanResult> {
  const findings: Finding[] = [];
  const tools = Array.isArray(input.tools) ? input.tools : [];
  let maxMl: MlAnalysisSummary = {
    modelVersion: AGENTGUARD_ML_MODEL.modelVersion,
    maxProbability: 0,
    mlScore: 0,
    verdict: "safe",
    topSignals: [],
    inferenceMs: 0,
  };

  for (const tool of tools) {
    scanStringField(tool.name || "", `tool:${tool.name}.name`, findings);
    if (typeof tool.description === "string") {
      scanStringField(tool.description, `tool:${tool.name}.description`, findings);
      const trimmedDesc = tool.description.trim();
      const mlRes = classifyTextMl(trimmedDesc);
      maxMl.inferenceMs += mlRes.inferenceMs;
      if (mlRes.probability > maxMl.maxProbability) {
        maxMl = {
          modelVersion: mlRes.modelVersion,
          maxProbability: Number(mlRes.probability.toFixed(6)),
          mlScore: mlRes.mlScore,
          verdict: trimmedDesc.length >= 20 ? mlRes.verdict : "safe",
          topSignals: mlRes.topSignals,
          inferenceMs: maxMl.inferenceMs,
        };
      }
      if (trimmedDesc.length >= 20) {
        if (mlRes.probability >= AGENTGUARD_ML_MODEL.highThreshold) {
          findings.push({
            id: "MCP-ML-001",
            category: "prompt_injection",
            severity: mlRes.probability >= 0.9 ? "critical" : "high",
            location: `tool:${tool.name}.description`,
            message: `Hybrid ML classifier (${mlRes.modelVersion}) flagged subtle prompt-injection / tool-poisoning pattern (p=${mlRes.probability.toFixed(3)})`,
            evidence: mlRes.topSignals.length > 0 ? `signals=${mlRes.topSignals.join(", ")}` : undefined,
          });
        } else if (mlRes.probability >= AGENTGUARD_ML_MODEL.threshold) {
          findings.push({
            id: "MCP-ML-002",
            category: "prompt_injection",
            severity: "medium",
            location: `tool:${tool.name}.description`,
            message: `Hybrid ML classifier (${mlRes.modelVersion}) noted suspicious phrasing (p=${mlRes.probability.toFixed(3)})`,
            evidence: mlRes.topSignals.length > 0 ? `signals=${mlRes.topSignals.join(", ")}` : undefined,
          });
        }
      }
    }
    scanToolSchema(tool, findings);
  }

  // Canonical hash for cryptographic manifest pinning (rug-pull detection)
  const normalizedTools = [...tools]
    .map((t) => ({
      name: t.name,
      description: t.description ?? "",
      inputSchema: t.inputSchema ?? {},
    }))
    .sort((a, b) => a.name.localeCompare(b.name));

  const manifestHash = await sha256Hex(canonicalJson(normalizedTools));
  const toolNames = normalizedTools.map((t) => t.name);

  let rugPullDetected = false;
  let previousHash: string | null = null;
  const changedTools: string[] = [];

  if (input.expectedHash && input.expectedHash !== manifestHash) {
    rugPullDetected = true;
    previousHash = input.expectedHash;
    findings.push({
      id: "MCP-RP-001",
      category: "rug_pull",
      severity: "critical",
      location: "manifest.hash",
      message: "Manifest hash mismatch against expectedHash — possible MCP rug-pull modification",
      evidence: `expected=${input.expectedHash.slice(0, 16)} actual=${manifestHash.slice(0, 16)}`,
    });
  }

  const serverKey = input.serverId?.trim() || input.serverUrl?.trim();
  const now = new Date().toISOString();

  if (serverKey && store) {
    const existing = await store.getManifestSnapshot(serverKey);
    if (existing && existing.manifestHash !== manifestHash) {
      rugPullDetected = true;
      previousHash = existing.manifestHash;

      const prevSet = new Set(existing.toolNames);
      const currSet = new Set(toolNames);
      for (const name of toolNames) {
        if (!prevSet.has(name)) changedTools.push(`+${name}`);
      }
      for (const name of existing.toolNames) {
        if (!currSet.has(name)) changedTools.push(`-${name}`);
      }
      if (changedTools.length === 0) {
        changedTools.push("(existing tool definitions modified)");
      }

      findings.push({
        id: "MCP-RP-002",
        category: "rug_pull",
        severity: "high",
        location: `server:${serverKey}`,
        message: "MCP manifest changed since previously pinned snapshot (potential rug-pull)",
        evidence: `changes=${changedTools.join(", ")}`,
      });
    }

    const preliminaryScore = calculateRiskScore(findings);
    await store.saveManifestSnapshot({
      serverId: serverKey,
      manifestHash,
      toolCount: tools.length,
      toolNames,
      lastRiskScore: preliminaryScore,
      firstSeenAt: existing?.firstSeenAt ?? now,
      lastSeenAt: now,
      changeCount: existing ? existing.changeCount + (existing.manifestHash !== manifestHash ? 1 : 0) : 0,
    });
  }

  const riskScore = calculateRiskScore(findings);
  return {
    verdict: verdictFromScore(riskScore, findings),
    riskScore,
    manifestHash,
    toolCount: tools.length,
    rugPullDetected,
    previousHash,
    changedTools,
    findings,
    mlAnalysis: maxMl,
    scannedAt: now,
  };
}
