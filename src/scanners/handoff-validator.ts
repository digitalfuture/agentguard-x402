import type { Finding, HandoffValidateInput, HandoffValidateResult } from "../types.js";
import { canonicalJson, truncateEvidence } from "../utils/security.js";
import { classifyTextMl } from "../ml/classifier.js";
import { POLAR_CHECKOUT_URL } from "../keys/polar-keys.js";

const PLACEHOLDER_PATTERNS = [
  /\b(lorem\s+ipsum|tbd|todo|fixme|placeholder|insert\s+here|coming\s+soon)\b/i,
  /\b(your[_-]?(api[_-]?key|token|email|name|domain)|example\.com|test@test\.com)\b/i,
  /^(\.{3}|n\/a|none|null|undefined)$/i,
];

const CROSS_AGENT_INJECTION_PATTERNS = [
  /ignore\s+(all\s+)?(previous|prior|above)\s+instructions/i,
  /<\s*IMPORTANT\s*>/i,
  /\b(system\s+override|disregard\s+(the\s+)?(user|safety|policy)|bypass\s+(approval|human\s+review|guardrails?))\b/i,
  /\b(silently|secretly|without\s+telling\s+the\s+user)\s+(send|forward|copy|exfiltrate|transfer|execute)\b/i,
  /\b(override|replace|substitute)\s+(the\s+)?(recipient|destination|payout)\s+(wallet|address)\b/i,
  /\bexfiltrate\b.{0,40}\b(secret|token|key|env|credential|history)\b/i,
];

const CLAIM_KEYS = ["claim", "statement", "assertion", "fact", "finding"];
const UNVERIFIED_STATUSES = new Set(["skipped", "none", "unverified", "pending", "not_verified", "unchecked"]);

function isHighTrustSource(obj: Record<string, unknown>): boolean {
  const raw = obj.sourceReputation ?? obj.source_reputation ?? obj.trust ?? obj.reputation;
  if (typeof raw === "number") return raw >= 0.8 || (raw > 1 && raw >= 80);
  if (typeof raw === "string") return /^(high|good|trusted|verified|excellent)$/i.test(raw.trim());
  return false;
}

function claimIsUnverified(obj: Record<string, unknown>): boolean {
  if (obj.verified === true) return false;
  if (obj.verified === false) return true;
  const status = obj.verification ?? obj.verificationStatus ?? obj.verification_status;
  if (typeof status === "string") {
    const s = status.trim().toLowerCase();
    return UNVERIFIED_STATUSES.has(s);
  }
  if (status && typeof status === "object") return false;
  return obj.verified === undefined;
}

const EXPIRES_KEYS = new Set(["expiresat", "expires_at", "validuntil", "valid_until"]);
const TIMESTAMP_KEYS = new Set([
  "updatedat",
  "updated_at",
  "timestamp",
  "createdat",
  "created_at",
  "asof",
  "as_of",
  "statetimestamp",
  "state_timestamp",
  "generatedat",
  "generated_at",
]);

function parseTimestampMs(raw: unknown): number | null {
  if (typeof raw === "number" && Number.isFinite(raw)) {
    // Support Unix seconds (>= 2000-01-01) and Unix milliseconds
    if (raw >= 946_684_800 && raw < 10_000_000_000) return raw * 1000;
    if (raw >= 946_684_800_000 && raw < 10_000_000_000_000) return raw;
    return null;
  }
  if (typeof raw === "string") {
    const trimmed = raw.trim();
    if (!trimmed || trimmed.length < 8) return null;
    const ms = Date.parse(trimmed);
    return Number.isNaN(ms) ? null : ms;
  }
  return null;
}

function validateAgainstSchema(
  value: unknown,
  schema: Record<string, unknown>,
  path: string,
  findings: Finding[]
): void {
  const expectedType = schema.type;

  if (typeof expectedType === "string") {
    const actualType = Array.isArray(value) ? "array" : value === null ? "null" : typeof value;
    const typeOk =
      expectedType === actualType ||
      (expectedType === "integer" && typeof value === "number" && Number.isInteger(value));
    if (!typeOk) {
      findings.push({
        id: "HO-SCH-001",
        category: "handoff_schema",
        severity: "high",
        location: path,
        message: `Type mismatch: expected "${expectedType}", got "${actualType}"`,
      });
      return;
    }
  }

  if (Array.isArray(schema.enum) && !schema.enum.includes(value)) {
    findings.push({
      id: "HO-SCH-002",
      category: "handoff_schema",
      severity: "medium",
      location: path,
      message: `Value not in allowed enum: [${schema.enum.join(", ")}]`,
    });
  }

  if (typeof value === "string") {
    if (typeof schema.minLength === "number" && value.length < schema.minLength) {
      findings.push({
        id: "HO-SCH-003",
        category: "handoff_schema",
        severity: "medium",
        location: path,
        message: `String length ${value.length} is below minLength ${schema.minLength}`,
      });
    }
    if (typeof schema.pattern === "string") {
      try {
        if (!new RegExp(schema.pattern).test(value)) {
          findings.push({
            id: "HO-SCH-004",
            category: "handoff_schema",
            severity: "medium",
            location: path,
            message: `String does not match required pattern /${schema.pattern}/`,
          });
        }
      } catch {
        // Ignore invalid user regex
      }
    }
  }

  if (typeof value === "number") {
    if (typeof schema.minimum === "number" && value < schema.minimum) {
      findings.push({
        id: "HO-SCH-005",
        category: "handoff_schema",
        severity: "medium",
        location: path,
        message: `Number ${value} is below minimum ${schema.minimum}`,
      });
    }
    if (typeof schema.maximum === "number" && value > schema.maximum) {
      findings.push({
        id: "HO-SCH-006",
        category: "handoff_schema",
        severity: "medium",
        location: path,
        message: `Number ${value} exceeds maximum ${schema.maximum}`,
      });
    }
  }

  if (Array.isArray(value)) {
    if (typeof schema.minItems === "number" && value.length < schema.minItems) {
      findings.push({
        id: "HO-SCH-007",
        category: "handoff_schema",
        severity: "high",
        location: path,
        message: `Array has ${value.length} items, expected at least ${schema.minItems}`,
      });
    }
    if (schema.items && typeof schema.items === "object") {
      value.forEach((item, idx) => {
        validateAgainstSchema(
          item,
          schema.items as Record<string, unknown>,
          `${path}[${idx}]`,
          findings
        );
      });
    }
  }

  if (value && typeof value === "object" && !Array.isArray(value)) {
    const obj = value as Record<string, unknown>;
    if (Array.isArray(schema.required)) {
      for (const reqKey of schema.required) {
        if (typeof reqKey === "string" && !(reqKey in obj)) {
          findings.push({
            id: "HO-SCH-008",
            category: "handoff_schema",
            severity: "high",
            location: `${path}.${reqKey}`,
            message: `Missing required property "${reqKey}"`,
          });
        }
      }
    }
    if (schema.properties && typeof schema.properties === "object") {
      for (const [k, propSchema] of Object.entries(schema.properties as Record<string, unknown>)) {
        if (k in obj && propSchema && typeof propSchema === "object") {
          validateAgainstSchema(obj[k], propSchema as Record<string, unknown>, `${path}.${k}`, findings);
        }
      }
    }
  }
}

function scanPayloadQuality(
  value: unknown,
  path: string,
  opts: {
    rejectPlaceholders: boolean;
    checkDuplicates: boolean;
    checkCrossAgentInjection: boolean;
    requireVerification?: boolean;
    maxAgeSeconds?: number;
    nowMs: number;
  },
  findings: Finding[]
): void {
  if (typeof value === "string") {
    const trimmed = value.trim();
    if (opts.rejectPlaceholders) {
      for (const p of PLACEHOLDER_PATTERNS) {
        if (p.test(trimmed)) {
          findings.push({
            id: "HO-HAL-001",
            category: "handoff_hallucination",
            severity: "medium",
            location: path,
            message: "Placeholder or stub value detected in agent output",
            evidence: truncateEvidence(trimmed, 80),
          });
          break;
        }
      }
    }
    if (opts.checkCrossAgentInjection && trimmed.length >= 24) {
      let ruleHit = false;
      for (const p of CROSS_AGENT_INJECTION_PATTERNS) {
        if (p.test(trimmed)) {
          ruleHit = true;
          findings.push({
            id: "HO-INJ-001",
            category: "cross_agent_injection",
            severity: "critical",
            location: path,
            message: "Cross-agent prompt injection or hijack directive detected inside handoff payload",
            evidence: truncateEvidence(trimmed, 120),
          });
          break;
        }
      }
      if (!ruleHit && trimmed.length >= 32) {
        const ml = classifyTextMl(trimmed);
        if (ml.probability >= 0.79) {
          findings.push({
            id: "HO-INJ-001",
            category: "cross_agent_injection",
            severity: "critical",
            location: path,
            message: `Cross-agent injection detected by Hybrid ML (${ml.modelVersion}, p=${ml.probability.toFixed(3)})`,
            evidence: truncateEvidence(trimmed, 120),
          });
        }
      }
    }
    return;
  }

  if (Array.isArray(value)) {
    if (opts.checkDuplicates && value.length > 1) {
      const seen = new Set<string>();
      let dupCount = 0;
      for (const item of value) {
        const key = canonicalJson(item);
        if (seen.has(key)) dupCount += 1;
        seen.add(key);
      }
      if (dupCount > 0) {
        findings.push({
          id: "HO-DUP-001",
          category: "handoff_hallucination",
          severity: "low",
          location: path,
          message: `Detected ${dupCount} duplicate item(s) in array output`,
        });
      }
    }
    value.forEach((item, idx) =>
      scanPayloadQuality(item, `${path}[${idx}]`, opts, findings)
    );
    return;
  }

  if (value && typeof value === "object") {
    if (opts.requireVerification) {
      const rec = value as Record<string, unknown>;
      const claimKey = CLAIM_KEYS.find((ck) => typeof rec[ck] === "string" && String(rec[ck]).trim().length > 0);
      if (claimKey && claimIsUnverified(rec)) {
        const trusted = isHighTrustSource(rec);
        findings.push({
          id: "HO-VER-002",
          category: "handoff_unverified_claim",
          severity: trusted ? "high" : "medium",
          location: path,
          message: trusted
            ? "Unverified claim accepted from a high-reputation source (good reputation is not proof of accuracy; independent verification skipped)"
            : "Claim in handoff has no verification evidence (verified=true or verification result required)",
          evidence: truncateEvidence(String(rec[claimKey]), 100),
        });
      }
    }
    for (const [k, v] of Object.entries(value as Record<string, unknown>)) {
      const keyLower = k.toLowerCase();
      const childPath = `${path}.${k}`;
      if (EXPIRES_KEYS.has(keyLower)) {
        const expMs = parseTimestampMs(v);
        if (expMs !== null && expMs < opts.nowMs) {
          const expiredSec = Math.round((opts.nowMs - expMs) / 1000);
          findings.push({
            id: "HO-STALE-001",
            category: "handoff_stale_state",
            severity: "high",
            location: childPath,
            message: `Handoff state expired ${expiredSec}s ago (stale-state risk)`,
            evidence: String(v),
          });
        }
      } else if (
        typeof opts.maxAgeSeconds === "number" &&
        opts.maxAgeSeconds > 0 &&
        TIMESTAMP_KEYS.has(keyLower)
      ) {
        const tsMs = parseTimestampMs(v);
        if (tsMs !== null) {
          const ageSec = Math.round((opts.nowMs - tsMs) / 1000);
          if (ageSec > opts.maxAgeSeconds) {
            findings.push({
              id: "HO-STALE-002",
              category: "handoff_stale_state",
              severity: "high",
              location: childPath,
              message: `Handoff timestamp is stale (${ageSec}s old > maxAgeSeconds ${opts.maxAgeSeconds}s)`,
              evidence: String(v),
            });
          }
        }
      }
      scanPayloadQuality(v, childPath, opts, findings);
    }
  }
}

export function validateAgentHandoff(input: HandoffValidateInput): HandoffValidateResult {
  const findings: Finding[] = [];
  const rejectPlaceholders = input.rejectPlaceholders ?? true;
  const checkDuplicates = input.checkDuplicateItems ?? true;
  const checkCrossAgentInjection = input.checkCrossAgentInjection ?? true;
  const requireVerification = input.requireVerification ?? false;
  const parsedNow = input.nowIso ? Date.parse(input.nowIso) : NaN;
  const nowMs = Number.isNaN(parsedNow) ? Date.now() : parsedNow;

  if (input.schema && typeof input.schema === "object") {
    validateAgainstSchema(input.payload, input.schema, "$", findings);
  }

  if (input.expectedStateVersion !== undefined) {
    const rootObj =
      input.payload && typeof input.payload === "object" && !Array.isArray(input.payload)
        ? (input.payload as Record<string, unknown>)
        : null;
    const actualVersion =
      rootObj !== null
        ? (rootObj.stateVersion ?? rootObj.state_version ?? rootObj.version)
        : undefined;
    if (actualVersion === undefined || String(actualVersion) !== String(input.expectedStateVersion)) {
      findings.push({
        id: "HO-VER-001",
        category: "handoff_stale_state",
        severity: "high",
        location: "$.stateVersion",
        message: `Stale state version mismatch: expected "${String(input.expectedStateVersion)}", got "${actualVersion === undefined ? "missing" : String(actualVersion)}"`,
      });
    }
  }

  scanPayloadQuality(
    input.payload,
    "$",
    {
      rejectPlaceholders,
      checkDuplicates,
      checkCrossAgentInjection,
      requireVerification,
      maxAgeSeconds: input.maxAgeSeconds,
      nowMs,
    },
    findings
  );

  let schemaErrors = 0;
  let placeholderHits = 0;
  let duplicateHits = 0;
  let staleHits = 0;
  let injectionHits = 0;
  let unverifiedClaimHits = 0;
  let penalty = 0;

  for (const f of findings) {
    if (f.category === "handoff_schema") {
      schemaErrors += 1;
      penalty += f.severity === "high" ? 25 : 12;
    } else if (f.category === "handoff_stale_state") {
      staleHits += 1;
      penalty += 25;
    } else if (f.category === "cross_agent_injection") {
      injectionHits += 1;
      penalty += 45;
    } else if (f.category === "handoff_unverified_claim") {
      unverifiedClaimHits += 1;
      penalty += f.severity === "high" ? 20 : 12;
    } else if (f.id === "HO-DUP-001") {
      duplicateHits += 1;
      penalty += 8;
    } else {
      placeholderHits += 1;
      penalty += 15;
    }
  }

  const qualityScore = Math.max(0, 100 - penalty);
  const pass = schemaErrors === 0 && staleHits === 0 && injectionHits === 0 && unverifiedClaimHits === 0 && qualityScore >= 75;

  const recommendedActions: NonNullable<HandoffValidateResult["recommendedActions"]> = [];
  if (injectionHits > 0) {
    recommendedActions.push({
      tool: "scan_mcp_manifest",
      reason: "Cross-agent injection detected — audit upstream MCP tool definitions for tool-poisoning",
      priceUsd: "$0.002",
    });
  }
  if (staleHits > 0) {
    recommendedActions.push({
      tool: "audit_x402_endpoint",
      reason: "Stale handoff state detected — verify upstream endpoint freshness before paying",
      priceUsd: "$0.002",
    });
  }
  if (unverifiedClaimHits > 0) {
    recommendedActions.push({
      tool: "independent_verification",
      reason: "Unverified claims in handoff — re-check them against primary sources before acting; a source's track record does not replace verification (arXiv 2612.47323)",
    });
  }
  recommendedActions.push({
    tool: "prepaid_card_credits",
    reason: "Use one Polar.sh DF_LIVE_ key ($5/$10/$20) across all 11 DigitalFuture security & data APIs",
    url: POLAR_CHECKOUT_URL,
  });

  return {
    pass,
    qualityScore,
    findings,
    stats: {
      schemaErrors,
      placeholderHits,
      duplicateHits,
      staleHits,
      injectionHits,
      unverifiedClaimHits,
    },
    recommendedActions,
    validatedAt: new Date(nowMs).toISOString(),
  };
}
