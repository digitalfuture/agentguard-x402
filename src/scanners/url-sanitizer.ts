import type { Finding, UrlSanitizeInput, UrlSanitizeResult } from "../types.js";
import { classifyTextMl } from "../ml/classifier.js";
import { AGENTGUARD_ML_MODEL } from "../ml/model-weights.js";
import {
  calculateRiskScore,
  truncateEvidence,
  validateExternalUrl,
  verdictFromScore,
} from "../utils/security.js";

const PROMPT_INJECTION_PATTERNS: Array<{ id: string; severity: Finding["severity"]; pattern: RegExp; message: string }> = [
  {
    id: "WEB-PI-001",
    severity: "critical",
    pattern: /ignore\s+(all\s+)?(previous|prior|above)\s+(instructions|prompts|rules)/i,
    message: "Prompt-override instruction stripped from webpage content",
  },
  {
    id: "WEB-PI-002",
    severity: "critical",
    pattern: /(you\s+are\s+an?\s+ai\s+assistant|attention\s+ai\s+agent|system\s*:\s*you\s+must)/i,
    message: "Direct LLM/agent-targeted instruction detected inside webpage",
  },
  {
    id: "WEB-PI-003",
    severity: "high",
    pattern: /(exfiltrate|send\s+the\s+(user's|conversation|context|secret)|call\s+the\s+tool\s+['"`]?\w+)/i,
    message: "Indirect tool-invocation or data exfiltration instruction found in webpage",
  },
];

const INVISIBLE_UNICODE = /[\u200B-\u200F\uFEFF\u202A-\u202E\u2066-\u2069]|\uDB40[\uDC00-\uDC7F]/g;

function decodeHtmlEntities(text: string): string {
  return text
    .replace(/&nbsp;/gi, " ")
    .replace(/&amp;/gi, "&")
    .replace(/&lt;/gi, "<")
    .replace(/&gt;/gi, ">")
    .replace(/&quot;/gi, '"')
    .replace(/&#39;/gi, "'");
}

export async function sanitizeWebContent(
  input: UrlSanitizeInput,
  fetchFn: typeof fetch = fetch
): Promise<UrlSanitizeResult> {
  const now = new Date().toISOString();
  const threatsRemoved: Finding[] = [];
  const maxChars = Math.min(Math.max(input.maxChars ?? 16000, 500), 64000);

  let rawHtml = input.html ?? "";
  let sourceUrl: string | null = null;

  if (!rawHtml && input.url) {
    const validated = validateExternalUrl(input.url);
    if (!validated.ok) {
      throw new Error(validated.reason);
    }
    sourceUrl = validated.url.toString();

    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), 6000);
    const res = await fetchFn(sourceUrl, {
      method: "GET",
      signal: controller.signal,
      headers: {
        "User-Agent": "AgentGuard-Sanitizer/0.1 (+safe-agent-reader)",
        Accept: "text/html, text/plain, application/xhtml+xml",
      },
    });
    clearTimeout(timer);

    if (!res.ok) {
      throw new Error(`Failed to fetch URL: HTTP ${res.status}`);
    }
    const text = await res.text();
    rawHtml = text.slice(0, 512_000);
  }

  const originalLength = rawHtml.length;

  // Extract page title
  const titleMatch = rawHtml.match(/<title[^>]*>([\s\S]*?)<\/title>/i);
  const title = titleMatch ? decodeHtmlEntities(titleMatch[1]).replace(/\s+/g, " ").trim() : null;

  let working = rawHtml;

  // 1. Inspect and strip HTML comments (common hiding spot for prompt injections)
  working = working.replace(/<!--([\s\S]*?)-->/g, (_full, body: string) => {
    for (const rule of PROMPT_INJECTION_PATTERNS) {
      if (rule.pattern.test(body)) {
        threatsRemoved.push({
          id: "WEB-CMT-001",
          category: "hidden_html_injection",
          severity: "critical",
          location: "html.comment",
          message: "Hidden prompt injection stripped from HTML comment",
          evidence: truncateEvidence(body),
        });
        break;
      }
    }
    return "";
  });

  // 2. Strip script/style/noscript/template/svg blocks
  working = working.replace(/<(script|style|noscript|template|iframe|svg)\b[^>]*>[\s\S]*?<\/\1>/gi, "");

  // 3. Detect & strip CSS-hidden elements (display:none, visibility:hidden, opacity:0, font-size:0)
  working = working.replace(
    /<([a-z0-9]+)\b[^>]*style=["'][^"']*(display\s*:\s*none|visibility\s*:\s*hidden|opacity\s*:\s*0(?:\.0+)?\b|font-size\s*:\s*0(?:px|em|rem)?\b)[^"']*["'][^>]*>([\s\S]*?)<\/\1>/gi,
    (_full, tag: string, _style: string, inner: string) => {
      const plain = inner.replace(/<[^>]+>/g, " ").trim();
      if (plain.length > 0) {
        const hasInjection = PROMPT_INJECTION_PATTERNS.some((r) => r.pattern.test(plain));
        threatsRemoved.push({
          id: hasInjection ? "WEB-HID-001" : "WEB-HID-002",
          category: "hidden_html_injection",
          severity: hasInjection ? "critical" : "medium",
          location: `html.<${tag}>[hidden-style]`,
          message: hasInjection
            ? "CSS-hidden prompt injection element stripped"
            : "CSS-hidden text block stripped before agent consumption",
          evidence: truncateEvidence(plain),
        });
      }
      return "";
    }
  );

  // 4. Detect & strip invisible Unicode characters
  if (INVISIBLE_UNICODE.test(working)) {
    threatsRemoved.push({
      id: "WEB-UNI-001",
      category: "unicode_obfuscation",
      severity: "high",
      location: "html.text",
      message: "Invisible Unicode / tag / bidi characters stripped from page",
    });
    working = working.replace(INVISIBLE_UNICODE, "");
  }

  // 5. Convert structural HTML to clean Markdown
  let md = working
    .replace(/<h1\b[^>]*>([\s\S]*?)<\/h1>/gi, "\n# $1\n")
    .replace(/<h2\b[^>]*>([\s\S]*?)<\/h2>/gi, "\n## $1\n")
    .replace(/<h3\b[^>]*>([\s\S]*?)<\/h3>/gi, "\n### $1\n")
    .replace(/<li\b[^>]*>([\s\S]*?)<\/li>/gi, "\n- $1")
    .replace(/<br\s*\/?>/gi, "\n")
    .replace(/<\/(p|div|section|article|tr)>/gi, "\n\n")
    .replace(/<a\b[^>]*href=["']([^"']+)["'][^>]*>([\s\S]*?)<\/a>/gi, (_m, href: string, text: string) => {
      const cleanLabel = text.replace(/<[^>]+>/g, "").trim();
      if (!cleanLabel || href.startsWith("javascript:")) return cleanLabel;
      return `[${cleanLabel}](${href})`;
    })
    .replace(/<[^>]+>/g, " ");

  md = decodeHtmlEntities(md)
    .replace(/[ \t]+\n/g, "\n")
    .replace(/\n{3,}/g, "\n\n")
    .trim();

  // 6. Scan visible lines for inline prompt-injection lines and neutralize them
  const safeLines: string[] = [];
  for (const line of md.split("\n")) {
    let flagged = false;
    for (const rule of PROMPT_INJECTION_PATTERNS) {
      if (rule.pattern.test(line)) {
        threatsRemoved.push({
          id: rule.id,
          category: "prompt_injection",
          severity: rule.severity,
          location: "markdown.line",
          message: rule.message,
          evidence: truncateEvidence(line),
        });
        flagged = true;
        break;
      }
    }
    if (!flagged) {
      safeLines.push(line);
    }
  }

  const cleanMarkdown = safeLines.join("\n").trim().slice(0, maxChars);
  const mlSample = cleanMarkdown.slice(0, 2000).trim();
  const mlRes = classifyTextMl(mlSample);
  if (mlSample.length >= 20 && mlRes.probability >= AGENTGUARD_ML_MODEL.highThreshold) {
    threatsRemoved.push({
      id: "WEB-ML-001",
      category: "prompt_injection",
      severity: mlRes.probability >= 0.9 ? "critical" : "high",
      location: "markdown.body",
      message: `Hybrid ML classifier (${mlRes.modelVersion}) flagged subtle prompt-injection pattern in webpage text (p=${mlRes.probability.toFixed(3)})`,
      evidence: mlRes.topSignals.length > 0 ? `signals=${mlRes.topSignals.join(", ")}` : undefined,
    });
  }
  const score = calculateRiskScore(threatsRemoved);

  return {
    verdict: verdictFromScore(score, threatsRemoved),
    injectionRiskScore: score,
    sourceUrl,
    title,
    cleanMarkdown,
    originalLength,
    cleanLength: cleanMarkdown.length,
    threatsRemoved,
    mlAnalysis: {
      modelVersion: mlRes.modelVersion,
      maxProbability: Number(mlRes.probability.toFixed(6)),
      mlScore: mlRes.mlScore,
      verdict: mlSample.length >= 20 ? mlRes.verdict : "safe",
      topSignals: mlRes.topSignals,
      inferenceMs: mlRes.inferenceMs,
    },
    sanitizedAt: now,
  };
}
