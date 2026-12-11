import type { Finding, HandoffValidateInput, HandoffValidateResult } from "../types.js";
import { canonicalJson, truncateEvidence } from "../utils/security.js";

const PLACEHOLDER_PATTERNS = [
  /\b(lorem\s+ipsum|tbd|todo|fixme|placeholder|insert\s+here|coming\s+soon)\b/i,
  /\b(your[_-]?(api[_-]?key|token|email|name|domain)|example\.com|test@test\.com)\b/i,
  /^(\.{3}|n\/a|none|null|undefined)$/i,
];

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
  rejectPlaceholders: boolean,
  checkDuplicates: boolean,
  findings: Finding[]
): void {
  if (typeof value === "string") {
    if (rejectPlaceholders) {
      const trimmed = value.trim();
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
    return;
  }

  if (Array.isArray(value)) {
    if (checkDuplicates && value.length > 1) {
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
      scanPayloadQuality(item, `${path}[${idx}]`, rejectPlaceholders, checkDuplicates, findings)
    );
    return;
  }

  if (value && typeof value === "object") {
    for (const [k, v] of Object.entries(value as Record<string, unknown>)) {
      scanPayloadQuality(v, `${path}.${k}`, rejectPlaceholders, checkDuplicates, findings);
    }
  }
}

export function validateAgentHandoff(input: HandoffValidateInput): HandoffValidateResult {
  const findings: Finding[] = [];
  const rejectPlaceholders = input.rejectPlaceholders ?? true;
  const checkDuplicates = input.checkDuplicateItems ?? true;

  if (input.schema && typeof input.schema === "object") {
    validateAgainstSchema(input.payload, input.schema, "$", findings);
  }

  scanPayloadQuality(input.payload, "$", rejectPlaceholders, checkDuplicates, findings);

  let schemaErrors = 0;
  let placeholderHits = 0;
  let duplicateHits = 0;
  let penalty = 0;

  for (const f of findings) {
    if (f.category === "handoff_schema") {
      schemaErrors += 1;
      penalty += f.severity === "high" ? 25 : 12;
    } else if (f.id === "HO-DUP-001") {
      duplicateHits += 1;
      penalty += 8;
    } else {
      placeholderHits += 1;
      penalty += 15;
    }
  }

  const qualityScore = Math.max(0, 100 - penalty);
  const pass = schemaErrors === 0 && qualityScore >= 75;

  return {
    pass,
    qualityScore,
    findings,
    stats: {
      schemaErrors,
      placeholderHits,
      duplicateHits,
    },
    validatedAt: new Date().toISOString(),
  };
}
