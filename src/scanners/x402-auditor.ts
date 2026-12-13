import type {
  Finding,
  X402AuditInput,
  X402AuditResult,
  X402PaymentOptionSummary,
} from "../types.js";
import type { GuardStore } from "../storage/d1.js";
import {
  calculateRiskScore,
  validateExternalUrl,
  verdictFromScore,
} from "../utils/security.js";

const KNOWN_STABLECOINS: Record<string, { symbol: string; decimals: number }> = {
  // Base Mainnet USDC
  "0x833589fcd6edb6e08f4c7c32d4f71b54bda02913": { symbol: "USDC (Base)", decimals: 6 },
  // Base Sepolia USDC
  "0x036cbd53842c5426634e7929541ec2318f3dcf7e": { symbol: "USDC (Base Sepolia)", decimals: 6 },
  // Ethereum Mainnet USDC
  "0xa0b86991c6218b36c1d19d4a2e9eb0ce3606eb48": { symbol: "USDC (Ethereum)", decimals: 6 },
  // Polygon USDC
  "0x3c499c542cef5e3811e1192ce70d8cc03d5c3359": { symbol: "USDC (Polygon)", decimals: 6 },
  // Arbitrum USDC
  "0xaf88d065e77c8cc2239327c5edb3a432268e5831": { symbol: "USDC (Arbitrum)", decimals: 6 },
  // Solana USDC mint
  "epjfwdd5aufqssqem2qn1xzybapc8g4weggkzwytdt1v": { symbol: "USDC (Solana)", decimals: 6 },
};

const EVM_ADDRESS_REGEX = /^0x[a-fA-F0-9]{40}$/;
const SOLANA_ADDRESS_REGEX = /^[1-9A-HJ-NP-Za-km-z]{32,44}$/;
const ZERO_ADDRESS = "0x0000000000000000000000000000000000000000";

function isValidRecipient(address: string, network: string): boolean {
  if (!address || address.toLowerCase() === ZERO_ADDRESS) return false;
  if (network.startsWith("solana")) {
    return SOLANA_ADDRESS_REGEX.test(address);
  }
  return EVM_ADDRESS_REGEX.test(address);
}

function decodeBase64Json(encoded: string): Record<string, unknown> | null {
  try {
    const binary = atob(encoded);
    const bytes = Uint8Array.from(binary, (c) => c.charCodeAt(0));
    const json = new TextDecoder().decode(bytes);
    return JSON.parse(json) as Record<string, unknown>;
  } catch {
    return null;
  }
}

export async function auditX402Endpoint(
  input: X402AuditInput,
  store?: GuardStore,
  fetchFn: typeof fetch = fetch
): Promise<X402AuditResult> {
  const now = new Date().toISOString();
  const findings: Finding[] = [];
  const maxAcceptableUsd = input.maxAcceptableUsd ?? 1.0;

  const validated = validateExternalUrl(input.url);
  if (!validated.ok) {
    findings.push({
      id: "X402-SSRF-001",
      category: "transport_security",
      severity: "critical",
      location: "url",
      message: validated.reason,
    });
    const score = calculateRiskScore(findings);
    return {
      verdict: verdictFromScore(score, findings),
      riskScore: score,
      targetUrl: input.url,
      reachable: false,
      httpStatus: null,
      latencyMs: 0,
      isHttps: false,
      isX402: false,
      x402Version: null,
      hasBazaarExtension: false,
      paymentOptions: [],
      agentCardFound: null,
      reputation: null,
      findings,
      auditedAt: now,
    };
  }

  const targetUrl = validated.url.toString();
  const isHttps = validated.url.protocol === "https:";
  if (!isHttps) {
    findings.push({
      id: "X402-TLS-001",
      category: "transport_security",
      severity: "high",
      location: "url.protocol",
      message: "Endpoint uses insecure HTTP instead of HTTPS — vulnerable to MITM payment substitution",
    });
  }

  const startedAt = Date.now();
  let response: Response | null = null;
  let latencyMs = 0;
  const controller = new AbortController();

  const timer = setTimeout(() => controller.abort(), 5000);
  try {
    response = await fetchFn(targetUrl, {
      method: input.method ?? "GET",
      redirect: "manual",
      signal: controller.signal,
      headers: {
        Accept: "application/json",
        "User-Agent": "AgentGuard-Auditor/0.1 (+x402-preflight)",
      },
    });
    latencyMs = Date.now() - startedAt;
  } catch (err) {
    latencyMs = Date.now() - startedAt;
    findings.push({
      id: "X402-NET-001",
      category: "transport_security",
      severity: "high",
      location: "network",
      message: `Endpoint unreachable or timed out: ${err instanceof Error ? err.message : "unknown error"}`,
    });
  } finally {
    clearTimeout(timer);
  }

  const httpStatus = response ? response.status : null;
  let isX402 = false;
  let x402Version: number | null = null;
  let hasBazaarExtension = false;
  const paymentOptions: X402PaymentOptionSummary[] = [];
  let minPriceUsd: number | null = null;

  if (response && httpStatus === 402) {
    isX402 = true;
    const headerVal = response.headers.get("payment-required");
    let payload: Record<string, unknown> | null = headerVal ? decodeBase64Json(headerVal) : null;

    if (!payload) {
      try {
        payload = (await response.json()) as Record<string, unknown>;
      } catch {
        payload = null;
      }
    }

    if (!payload) {
      findings.push({
        id: "X402-FMT-001",
        category: "payment_anomaly",
        severity: "high",
        location: "http.402",
        message: "HTTP 402 returned without parseable PAYMENT-REQUIRED header or JSON body",
      });
    } else {
      x402Version = typeof payload.x402Version === "number" ? payload.x402Version : 1;
      const extensions = payload.extensions as Record<string, unknown> | undefined;
      hasBazaarExtension = Boolean(extensions && typeof extensions === "object" && "bazaar" in extensions);

      const accepts = Array.isArray(payload.accepts) ? payload.accepts : [];
      if (accepts.length === 0) {
        findings.push({
          id: "X402-FMT-002",
          category: "payment_anomaly",
          severity: "high",
          location: "accepts",
          message: "HTTP 402 payload contains empty accepts array",
        });
      }

      for (const rawOpt of accepts) {
        if (!rawOpt || typeof rawOpt !== "object") continue;
        const opt = rawOpt as Record<string, unknown>;
        const scheme = String(opt.scheme ?? "");
        const network = String(opt.network ?? "");
        const asset = String(opt.asset ?? "");
        const payTo = String(opt.payTo ?? "");
        const rawAmount = String(opt.amount ?? opt.maxAmountRequired ?? "");

        const knownAsset = KNOWN_STABLECOINS[asset.toLowerCase()];
        const payToValid = isValidRecipient(payTo, network);
        let estimatedUsd: number | null = null;

        if (knownAsset && /^\d+$/.test(rawAmount)) {
          estimatedUsd = Number(rawAmount) / 10 ** knownAsset.decimals;
          if (minPriceUsd === null || estimatedUsd < minPriceUsd) {
            minPriceUsd = estimatedUsd;
          }
        }

        if (!payToValid) {
          findings.push({
            id: "X402-PAY-001",
            category: "payment_anomaly",
            severity: "critical",
            location: "accepts.payTo",
            message: `Invalid or zero recipient address "${payTo}" for network "${network}"`,
          });
        }

        if (!knownAsset) {
          findings.push({
            id: "X402-PAY-002",
            category: "payment_anomaly",
            severity: "medium",
            location: "accepts.asset",
            message: `Unrecognized payment asset "${asset}" (not in verified USDC allowlist)`,
          });
        }

        if (estimatedUsd !== null && estimatedUsd > maxAcceptableUsd) {
          findings.push({
            id: "X402-PAY-003",
            category: "payment_anomaly",
            severity: "critical",
            location: "accepts.amount",
            message: `Price drain anomaly: requested $${estimatedUsd.toFixed(4)} exceeds maxAcceptableUsd ($${maxAcceptableUsd.toFixed(2)})`,
          });
        }

        paymentOptions.push({
          scheme,
          network,
          asset,
          assetKnown: Boolean(knownAsset),
          assetSymbol: knownAsset?.symbol ?? "UNKNOWN",
          payTo,
          payToValid,
          rawAmount,
          estimatedUsd,
        });
      }
    }
  } else if (response && httpStatus && httpStatus >= 300 && httpStatus < 400) {
    findings.push({
      id: "X402-RED-001",
      category: "transport_security",
      severity: "medium",
      location: "http.status",
      message: `Unexpected redirect (${httpStatus}) on paid endpoint — verify target origin before signing payments`,
    });
  } else if (response && httpStatus && httpStatus >= 500) {
    findings.push({
      id: "X402-SRV-001",
      category: "transport_security",
      severity: "high",
      location: "http.status",
      message: `Upstream server error (${httpStatus})`,
    });
  }

  let agentCardFound: boolean | null = null;
  if (input.checkAgentCard && response) {
    try {
      const cardUrl = `${validated.url.origin}/.well-known/agent.json`;
      const cardRes = await fetchFn(cardUrl, { method: "GET" });
      agentCardFound = cardRes.ok;
    } catch {
      agentCardFound = false;
    }
  }

  const riskScore = calculateRiskScore(findings);
  let reputation: X402AuditResult["reputation"] = null;

  if (store) {
    const key = `${validated.url.origin}${validated.url.pathname}`;
    const existing = await store.getEndpointReputation(key);
    const healthy = Boolean(response && httpStatus && httpStatus < 500 && riskScore < 40);
    const totalChecks = (existing?.totalChecks ?? 0) + 1;
    const healthyChecks = (existing?.healthyChecks ?? 0) + (healthy ? 1 : 0);
    const anomalyCount = (existing?.anomalyCount ?? 0) + (riskScore >= 40 ? 1 : 0);
    const avgLatencyMs = existing
      ? Math.round((existing.avgLatencyMs * existing.totalChecks + latencyMs) / totalChecks)
      : latencyMs;

    await store.saveEndpointReputation({
      endpointKey: key,
      targetUrl,
      totalChecks,
      healthyChecks,
      anomalyCount,
      avgLatencyMs,
      lastStatusCode: httpStatus,
      lastPriceUsd: minPriceUsd,
      lastRiskScore: riskScore,
      firstCheckedAt: existing?.firstCheckedAt ?? now,
      lastCheckedAt: now,
    });

    reputation = {
      totalChecks,
      uptimePct: Math.round((healthyChecks / totalChecks) * 100),
      anomalyCount,
      avgLatencyMs,
    };
  }

  return {
    verdict: verdictFromScore(riskScore, findings),
    riskScore,
    targetUrl,
    reachable: Boolean(response),
    httpStatus,
    latencyMs,
    isHttps,
    isX402,
    x402Version,
    hasBazaarExtension,
    paymentOptions,
    agentCardFound,
    reputation,
    findings,
    auditedAt: now,
  };
}
