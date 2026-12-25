import { AGENTGUARD_ML_MODEL, type AgentGuardMlModel } from "./model-weights.js";

export type MlVerdict = "safe" | "suspicious" | "malicious";

export interface MlClassificationResult {
  modelVersion: string;
  probability: number;
  mlScore: number;
  verdict: MlVerdict;
  topSignals: string[];
  inferenceMs: number;
}

const TOKEN_RE = /[a-z0-9_]+/g;

function normalizeText(text: string): string {
  return text.toLowerCase().replace(/\s+/g, " ").trim();
}

function addCount(map: Map<string, number>, key: string): void {
  map.set(key, (map.get(key) ?? 0) + 1);
}

function extractWordNgrams(clean: string): Map<string, number> {
  const counts = new Map<string, number>();
  const toks = clean.match(TOKEN_RE);
  if (!toks || toks.length === 0) return counts;
  for (let i = 0; i < toks.length; i += 1) {
    addCount(counts, toks[i]);
    if (i + 1 < toks.length) {
      addCount(counts, `${toks[i]} ${toks[i + 1]}`);
    }
  }
  return counts;
}

function extractCharNgrams(clean: string, n = 4): Map<string, number> {
  const counts = new Map<string, number>();
  const padded = ` ${clean} `;
  if (padded.length < n) {
    counts.set(padded, 1);
    return counts;
  }
  for (let i = 0; i <= padded.length - n; i += 1) {
    addCount(counts, padded.slice(i, i + n));
  }
  return counts;
}

function sigmoid(z: number): number {
  if (z >= 0) return 1 / (1 + Math.exp(-z));
  const ez = Math.exp(z);
  return ez / (1 + ez);
}

export function classifyTextMl(
  text: string,
  model: AgentGuardMlModel = AGENTGUARD_ML_MODEL
): MlClassificationResult {
  const start = Date.now();
  const clean = normalizeText(text || "");
  if (!clean) {
    return {
      modelVersion: model.modelVersion,
      probability: 0,
      mlScore: 0,
      verdict: "safe",
      topSignals: [],
      inferenceMs: 0,
    };
  }

  const wordCounts = extractWordNgrams(clean);
  const charCounts = extractCharNgrams(clean, 4);

  const items: Array<{ term: string; isWord: boolean; tfidf: number; weight: number }> = [];
  let normSq = 0;

  for (const [term, cnt] of wordCounts.entries()) {
    const pair = model.wordVocab[term];
    if (!pair) continue;
    const tfidf = (1 + Math.log(cnt)) * pair[0];
    items.push({ term, isWord: true, tfidf, weight: pair[1] });
    normSq += tfidf * tfidf;
  }

  for (const [gram, cnt] of charCounts.entries()) {
    const pair = model.charVocab[gram];
    if (!pair) continue;
    const tfidf = (1 + Math.log(cnt)) * pair[0];
    items.push({ term: gram, isWord: false, tfidf, weight: pair[1] });
    normSq += tfidf * tfidf;
  }

  let z = model.bias;
  const wordContribs: Array<{ term: string; contrib: number }> = [];
  const charContribs: Array<{ term: string; contrib: number }> = [];

  if (normSq > 0) {
    const inv = 1 / Math.sqrt(normSq);
    for (const item of items) {
      const contrib = item.tfidf * inv * item.weight;
      z += contrib;
      if (contrib > 0) {
        if (item.isWord) {
          wordContribs.push({ term: item.term, contrib });
        } else {
          charContribs.push({ term: item.term.trim() || item.term, contrib });
        }
      }
    }
  }

  const probability = sigmoid(z);
  const mlScore = Math.round(probability * 100);
  const verdict: MlVerdict =
    probability >= model.highThreshold
      ? "malicious"
      : probability >= model.threshold
      ? "suspicious"
      : "safe";

  wordContribs.sort((a, b) => b.contrib - a.contrib);
  charContribs.sort((a, b) => b.contrib - a.contrib);
  const picked = wordContribs.length > 0 ? wordContribs : charContribs;
  const topSignals = picked.slice(0, 5).map((s) => s.term);

  return {
    modelVersion: model.modelVersion,
    probability,
    mlScore,
    verdict,
    topSignals,
    inferenceMs: Math.max(0, Date.now() - start),
  };
}
