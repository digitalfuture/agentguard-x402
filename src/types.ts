export type Severity = "critical" | "high" | "medium" | "low";
export type Verdict = "safe" | "caution" | "high_risk" | "malicious";

export interface Finding {
  id: string;
  category:
    | "prompt_injection"
    | "tool_poisoning"
    | "secret_exfiltration"
    | "unicode_obfuscation"
    | "cross_tool_hijack"
    | "schema_risk"
    | "rug_pull"
    | "payment_anomaly"
    | "transport_security"
    | "hidden_html_injection"
    | "handoff_schema"
    | "handoff_hallucination"
    | "handoff_stale_state"
    | "handoff_unverified_claim"
    | "cross_agent_injection";
  severity: Severity;
  location: string;
  message: string;
  evidence?: string;
}

export interface McpToolDefinition {
  name: string;
  description?: string;
  inputSchema?: Record<string, unknown>;
  annotations?: Record<string, unknown>;
}

export interface McpScanInput {
  serverId?: string;
  serverUrl?: string;
  tools: McpToolDefinition[];
  expectedHash?: string;
}

export interface MlAnalysisSummary {
  modelVersion: string;
  maxProbability: number;
  mlScore: number;
  verdict: "safe" | "suspicious" | "malicious";
  topSignals: string[];
  inferenceMs: number;
}

export interface McpScanResult {
  verdict: Verdict;
  riskScore: number;
  manifestHash: string;
  toolCount: number;
  rugPullDetected: boolean;
  previousHash: string | null;
  changedTools: string[];
  findings: Finding[];
  mlAnalysis?: MlAnalysisSummary;
  scannedAt: string;
}

export interface X402AuditInput {
  url: string;
  method?: "GET" | "POST";
  maxAcceptableUsd?: number;
  checkAgentCard?: boolean;
}

export interface X402PaymentOptionSummary {
  scheme: string;
  network: string;
  asset: string;
  assetKnown: boolean;
  assetSymbol: string;
  payTo: string;
  payToValid: boolean;
  rawAmount: string;
  estimatedUsd: number | null;
}

export interface X402AuditResult {
  verdict: Verdict;
  riskScore: number;
  targetUrl: string;
  reachable: boolean;
  httpStatus: number | null;
  latencyMs: number;
  isHttps: boolean;
  isX402: boolean;
  x402Version: number | null;
  hasBazaarExtension: boolean;
  paymentOptions: X402PaymentOptionSummary[];
  agentCardFound: boolean | null;
  reputation: {
    totalChecks: number;
    uptimePct: number;
    anomalyCount: number;
    avgLatencyMs: number;
  } | null;
  findings: Finding[];
  auditedAt: string;
}

export interface UrlSanitizeInput {
  url?: string;
  html?: string;
  maxChars?: number;
}

export interface UrlSanitizeResult {
  verdict: Verdict;
  injectionRiskScore: number;
  sourceUrl: string | null;
  title: string | null;
  cleanMarkdown: string;
  originalLength: number;
  cleanLength: number;
  threatsRemoved: Finding[];
  mlAnalysis?: MlAnalysisSummary;
  sanitizedAt: string;
}

export interface HandoffValidateInput {
  payload: unknown;
  schema?: Record<string, unknown>;
  rejectPlaceholders?: boolean;
  checkDuplicateItems?: boolean;
  checkCrossAgentInjection?: boolean;
  requireVerification?: boolean;
  maxAgeSeconds?: number;
  expectedStateVersion?: string | number;
  nowIso?: string;
}

export interface HandoffValidateResult {
  pass: boolean;
  qualityScore: number;
  findings: Finding[];
  stats: {
    schemaErrors: number;
    placeholderHits: number;
    duplicateHits: number;
    staleHits: number;
    injectionHits: number;
    unverifiedClaimHits: number;
  };
  recommendedActions?: Array<{
    tool: string;
    reason: string;
    priceUsd?: string;
    url?: string;
  }>;
  validatedAt: string;
}

export interface D1RunResultLike {
  success: boolean;
  meta?: {
    changes?: number;
  };
}

export interface D1PreparedStatementLike {
  bind(...values: unknown[]): D1PreparedStatementLike;
  first<T = unknown>(): Promise<T | null>;
  all<T = unknown>(): Promise<{ results: T[] }>;
  run(): Promise<D1RunResultLike>;
}

export interface D1DatabaseLike {
  prepare(query: string): D1PreparedStatementLike;
}

export interface Env {
  DB?: D1DatabaseLike;
  BILLING_DB?: D1DatabaseLike;
  APP_NAME?: string;
  APP_VERSION?: string;
  X402_NETWORK?: string;
  X402_ASSET?: string;
  X402_FACILITATOR_URL?: string;
  X402_FACILITATOR_AUTH?: string;
  CDP_API_KEY_ID?: string;
  CDP_API_KEY_SECRET?: string;
  ADMIN_TOKEN?: string;
  PAY_TO_ADDRESS?: string;
  SOLANA_PAY_TO_ADDRESS?: string;
  SOLANA_FEE_PAYER?: string;
  X402_ENABLED?: string;
  DEMO_BYPASS_TOKEN?: string;
  BASE_RPC_URL?: string;
}
