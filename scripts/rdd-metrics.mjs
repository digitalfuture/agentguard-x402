import fs from "node:fs";
import path from "node:path";
import { execFileSync } from "node:child_process";
import { fileURLToPath } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const rootDir = path.resolve(__dirname, "..");
const envTxt = fs.existsSync(path.join(rootDir, ".env.local"))
  ? fs.readFileSync(path.join(rootDir, ".env.local"), "utf8")
  : "";
const apifyToken = (envTxt.match(/APIFY_TOKEN=(.+)/) || [])[1]?.trim();

const ADDR = "0x09E9519dC2b8492E5A272945e15d70199B8aF6B4";
const BAL_DATA = "0x70a08231" + ADDR.slice(2).toLowerCase().padStart(64, "0");
const TODAY = new Date().toISOString().slice(0, 10);

function summarize(name, settled) {
  if (settled.status !== "fulfilled") return { name, error: settled.reason?.message };
  const val = settled.value;
  const metrics = Array.isArray(val.metrics) ? val.metrics : [];
  const today = metrics.filter((r) => r.day === TODAY);
  const sum = (arr, field) => arr.reduce((a, r) => a + Number(r[field] || 0), 0);
  return {
    name,
    version: val.version,
    radarIndexed: val.radarIndexed ?? undefined,
    totalReceipts: val.totalReceipts ?? undefined,
    today: {
      c402: sum(today, "challenges_402"),
      paid: sum(today, "paid_calls"),
      free: sum(today, "free_calls"),
      err: sum(today, "errors"),
      revUsd: sum(today, "revenue_micro_usdc") / 1e6,
    },
    allTime: {
      c402: sum(metrics, "challenges_402"),
      paid: sum(metrics, "paid_calls"),
      free: sum(metrics, "free_calls"),
      verifyRejected: metrics
        .filter((r) => String(r.route).includes("verify_rejected"))
        .reduce((a, r) => a + Number(r.errors || 0), 0),
      revUsd: sum(metrics, "revenue_micro_usdc") / 1e6,
    },
  };
}

async function fetchSolanaUsdc() {
  const payload = JSON.stringify({
    jsonrpc: "2.0",
    id: 1,
    method: "getTokenAccountsByOwner",
    params: [
      "5Krb4iAfhSUapx3Bq6P21WDRLGgCkpGPfHMexaM1kqKy",
      { mint: "EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v" },
      { encoding: "jsonParsed" },
    ],
  });
  for (const rpc of ["https://api.mainnet-beta.solana.com", "https://solana-rpc.publicnode.com"]) {
    try {
      const res = await fetch(rpc, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: payload,
        signal: AbortSignal.timeout(8000),
      });
      if (!res.ok) continue;
      const json = await res.json();
      const accounts = json?.result?.value;
      if (Array.isArray(accounts)) {
        return accounts.reduce(
          (acc, a) => acc + Number(a?.account?.data?.parsed?.info?.tokenAmount?.uiAmount || 0),
          0
        );
      }
    } catch {
      // Try next RPC
    }
  }
  return "err";
}

async function main() {
  const [g, p, c, f, s, sf, fm, al, dp, df, sg, tg, mp, sigf, bal, solBal, sd, gl] = await Promise.allSettled([
    fetch("https://agentguard.pulauberapi.workers.dev/health").then((r) => r.json()),
    fetch("https://agentproof.pulauberapi.workers.dev/health").then((r) => r.json()),
    fetch("https://chaindecode.pulauberapi.workers.dev/health").then((r) => r.json()),
    fetch("https://filingfeed.pulauberapi.workers.dev/health").then((r) => r.json()),
    fetch("https://pkgshield.pulauberapi.workers.dev/health").then((r) => r.json()),
    fetch("https://scrubfix.pulauberapi.workers.dev/health").then((r) => r.json()),
    fetch("https://finmath.pulauberapi.workers.dev/health").then((r) => r.json()),
    fetch("https://agentlint.pulauberapi.workers.dev/health").then((r) => r.json()),
    fetch("https://docparse.cloud.run/health").then((r) => r.json()),
    fetch("https://docforge.cloud.run/health").then((r) => r.json()),
    fetch("https://sanctionsguard.cloud.run/health").then((r) => r.json()),
    fetch("https://tokenguard.cloud.run/health").then((r) => r.json()),
    fetch("https://marketpulse-mcp.cloud.run/health").then((r) => r.json()),
    fetch("https://signals.digitalfuture.app/health").then((r) => r.json()),
    fetch("https://mainnet.base.org", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        jsonrpc: "2.0",
        id: 1,
        method: "eth_call",
        params: [{ to: "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913", data: BAL_DATA }, "latest"],
      }),
    }).then((r) => r.json()),
    fetchSolanaUsdc(),
    fetch("https://serverdex.io/server/io-github-digitalfuture-agentguard-x402", {
      headers: { "User-Agent": "Mozilla/5.0" },
    }).then(async (r) => {
      const t = await r.text();
      return { status: r.status, active: /live|claimed|verified/i.test(t) };
    }),
    fetch("https://glama.ai/mcp/servers?query=digitalfuture", {
      headers: { "User-Agent": "Mozilla/5.0" },
    }).then(async (r) => {
      const html = await r.text();
      const slugs = [
        ...new Set(
          (html.match(/\/mcp\/servers\/digitalfuture\/[a-z0-9-]+/gi) || []).map((m) =>
            m.replace(/^\/mcp\/servers\/digitalfuture\//i, "")
          )
        ),
      ];
      return { status: r.status, indexedCount: slugs.length, servers: slugs };
    }),
  ]);

  console.log("DAY:", TODAY);
  console.log("AGENTGUARD:", JSON.stringify(summarize("AgentGuard", g)));
  console.log("AGENTPROOF:", JSON.stringify(summarize("AgentProof", p)));
  console.log("CHAINDECODE:", JSON.stringify(summarize("ChainDecode", c)));
  console.log("FILINGFEED:", JSON.stringify(summarize("FilingFeed", f)));
  console.log("PKGSHIELD:", JSON.stringify(summarize("PkgShield", s)));
  console.log("SCRUBFIX:", JSON.stringify(summarize("ScrubFix", sf)));
  console.log("FINMATH:", JSON.stringify(summarize("FinMath", fm)));
  console.log("AGENTLINT:", JSON.stringify(summarize("AgentLint", al)));
  console.log("DOCPARSE:", JSON.stringify(summarize("DocParse", dp)));
  console.log("DOCFORGE:", JSON.stringify(summarize("DocForge", df)));
  console.log("SANCTIONSGUARD:", JSON.stringify(summarize("SanctionsGuard", sg)));
  console.log("TOKENGUARD:", JSON.stringify(summarize("TokenGuard", tg)));
  console.log("MARKETPULSE:", JSON.stringify(summarize("MarketPulse", mp)));
  console.log("SIGNALFEED:", JSON.stringify(summarize("SignalFeed", sigf)));
  console.log(
    "BASE_USDC:",
    bal.status === "fulfilled" && bal.value.result ? Number(BigInt(bal.value.result)) / 1e6 : "err"
  );
  console.log("SOLANA_USDC:", solBal.status === "fulfilled" ? solBal.value : "err");
  console.log("SERVERDEX:", JSON.stringify(sd.status === "fulfilled" ? sd.value : sd.reason?.message));
  console.log("GLAMA:", JSON.stringify(gl.status === "fulfilled" ? gl.value : gl.reason?.message));

  if (apifyToken) {
    const actors = [
      { label: "APIFY_AGENTGUARD", id: "1WHJi0SHuTVATrmo5" },
      { label: "APIFY_FILINGFEED", id: "CCVRDvIbmjRByqFUO" },
      { label: "APIFY_SCRUBFIX", id: "ZjnVYaYDbukwAw2XK" },
      { label: "APIFY_PKGSHIELD", id: "v58soQM0D89jaIge0" },
      { label: "APIFY_FINMATH", id: "SEYvn4TNdm9fZNRBh" },
    ];
    for (const actor of actors) {
      try {
        const raw = execFileSync("curl.exe", [
          "-sS",
          "-H",
          `Authorization: Bearer ${apifyToken}`,
          `https://api.apify.com/v2/acts/${actor.id}`,
        ]).toString("utf8");
        const a = JSON.parse(raw).data;
        console.log(
          `${actor.label}:`,
          JSON.stringify({
            name: a.name,
            isPublic: a.isPublic,
            pricingModel: a.pricingInfos?.[a.pricingInfos.length - 1]?.pricingModel || "FREE",
            totalUsers: a.stats?.totalUsers,
            totalRuns: a.stats?.totalRuns,
            lastRunStartedAt: a.stats?.lastRunStartedAt,
          })
        );
      } catch (e) {
        console.log(`${actor.label}_ERR:`, e.message);
      }
    }
  }
}

main();
