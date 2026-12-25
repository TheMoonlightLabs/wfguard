import { auditWorkflow, toSarif, RULE_CATALOG } from "../src/analyzer.js";

const CORS_HEADERS = {
  "Access-Control-Allow-Origin": "*",
  "Access-Control-Allow-Methods": "GET, POST, OPTIONS",
  "Access-Control-Allow-Headers": "Content-Type, Accept, Authorization, PAYMENT-SIGNATURE, X-PAYMENT",
  "Access-Control-Expose-Headers": "PAYMENT-REQUIRED, PAYMENT-RESPONSE, X-PAYMENT-RESPONSE",
};

const DEFAULT_FACILITATOR_URL = "https://x402.org/facilitator";
const BASE_SEPOLIA_USDC = "0x036CbD53842c5426634e7929541eC2318f3dCF7e";
const DEFAULT_PAY_TO = "0x000000000000000000000000000000000000dEaD";

function encodeBase64Json(obj) {
  const bytes = new TextEncoder().encode(JSON.stringify(obj));
  let bin = "";
  for (let i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i]);
  return btoa(bin);
}

function decodeBase64Json(b64) {
  const norm = b64.replace(/-/g, "+").replace(/_/g, "/");
  const pad = norm.length % 4 === 0 ? "" : "=".repeat(4 - (norm.length % 4));
  const bin = atob(norm + pad);
  const bytes = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i);
  return JSON.parse(new TextDecoder().decode(bytes));
}

function buildAuditBatchPaymentRequired(resourceUrl, env = {}) {
  const amount = env.X402_BATCH_AMOUNT_ATOMIC || "5000"; // $0.005 USDC
  return {
    x402Version: 2,
    error: "Payment required for POST /api/audit-batch (multi-workflow security & SARIF audit)",
    resource: {
      url: resourceUrl,
      description: "Batch audit 1..20 GitHub Actions workflows with aggregate score & optional SARIF 2.1.0",
      mimeType: "application/json",
    },
    accepts: [
      {
        scheme: "exact",
        network: env.X402_NETWORK || "eip155:84532",
        amount,
        maxAmountRequired: amount,
        asset: env.X402_ASSET || BASE_SEPOLIA_USDC,
        payTo: env.X402_PAY_TO || DEFAULT_PAY_TO,
        maxTimeoutSeconds: 60,
        extra: { name: "USDC", version: "2" },
      },
    ],
  };
}

function jsonResponse(payload, status = 200, extraHeaders = {}) {
  return new Response(JSON.stringify(payload, null, 2), {
    status,
    headers: {
      "Content-Type": "application/json; charset=utf-8",
      ...CORS_HEADERS,
      ...extraHeaders,
    },
  });
}

async function handleAuditRepo(repoParam, format) {
  if (!repoParam || !/^[A-Za-z0-9_.-]+\/[A-Za-z0-9_.-]+$/.test(repoParam)) {
    return jsonResponse(
      { ok: false, error: "Invalid repo parameter. Expected format: owner/repo (e.g. facebook/react)" },
      400
    );
  }

  const ghHeaders = {
    Accept: "application/vnd.github+json",
    "User-Agent": "wfguard-worker/0.1.0",
  };

  const listUrl = `https://api.github.com/repos/${repoParam}/contents/.github/workflows`;
  const listRes = await fetch(listUrl, { headers: ghHeaders });

  if (listRes.status === 404) {
    return jsonResponse(
      { ok: false, error: `No .github/workflows directory found in ${repoParam} (or repo is private).` },
      404
    );
  }
  if (!listRes.ok) {
    return jsonResponse(
      { ok: false, error: `GitHub API returned HTTP ${listRes.status} for ${repoParam}.` },
      502
    );
  }

  const items = await listRes.json();
  if (!Array.isArray(items)) {
    return jsonResponse({ ok: false, error: "Unexpected GitHub API response for workflows directory." }, 502);
  }

  const yamlFiles = items
    .filter((it) => it.type === "file" && (it.name.endsWith(".yml") || it.name.endsWith(".yaml")) && it.download_url)
    .slice(0, 10);

  if (yamlFiles.length === 0) {
    return jsonResponse({
      ok: true,
      repo: repoParam,
      workflowsAudited: 0,
      aggregateScore: 100,
      aggregateGrade: "A",
      counts: { critical: 0, high: 0, medium: 0, low: 0 },
      reports: [],
    });
  }

  const reports = await Promise.all(
    yamlFiles.map(async (file) => {
      const r = await fetch(file.download_url, { headers: { "User-Agent": "wfguard-worker/0.1.0" } });
      if (!r.ok) {
        return {
          filename: `.github/workflows/${file.name}`,
          error: `Failed to fetch raw file (HTTP ${r.status})`,
          score: 0,
          grade: "?",
          totalFindings: 0,
          counts: { critical: 0, high: 0, medium: 0, low: 0 },
          findings: [],
        };
      }
      const yamlText = await r.text();
      return auditWorkflow(yamlText, `.github/workflows/${file.name}`);
    })
  );

  if (format === "sarif") {
    return jsonResponse(toSarif(reports), 200);
  }

  const counts = { critical: 0, high: 0, medium: 0, low: 0 };
  let scoreSum = 0;
  for (const rep of reports) {
    scoreSum += rep.score;
    for (const k of Object.keys(counts)) {
      counts[k] += rep.counts[k] || 0;
    }
  }

  const aggregateScore = Math.round(scoreSum / reports.length);
  let aggregateGrade = "A";
  if (aggregateScore < 50) aggregateGrade = "F";
  else if (aggregateScore < 65) aggregateGrade = "D";
  else if (aggregateScore < 80) aggregateGrade = "C";
  else if (aggregateScore < 90) aggregateGrade = "B";

  return jsonResponse({
    ok: true,
    repo: repoParam,
    workflowsAudited: reports.length,
    aggregateScore,
    aggregateGrade,
    counts,
    reports,
  });
}

export default {
  async fetch(request, env = {}, _ctx = null, fetchImpl = fetch) {
    if (request.method === "OPTIONS") {
      return new Response(null, { status: 204, headers: CORS_HEADERS });
    }

    const url = new URL(request.url);
    const pathname = url.pathname.replace(/\/+$/, "") || "/";
    const format = (url.searchParams.get("format") || "json").toLowerCase();

    if (request.method === "GET" && (pathname === "/" || pathname === "/api/health")) {
      return jsonResponse({
        ok: true,
        service: "wfguard-api",
        version: "0.2.0",
        repo: "https://github.com/TheMoonlightLabs/wfguard",
        pages: "https://themoonlightlabs.github.io/wfguard/",
        endpoints: [
          "GET /api/health",
          "GET /api/rules",
          "GET /.well-known/x402",
          "POST /api/audit (Free single workflow; optional ?format=sarif)",
          "POST /api/audit-batch (Paid x402/Bearer multi-workflow batch; optional ?format=sarif)",
          "GET /api/audit-repo?repo=owner/repo (optional ?format=sarif)",
        ],
      });
    }

    if (request.method === "GET" && pathname === "/.well-known/x402") {
      const pr = buildAuditBatchPaymentRequired(`${url.origin}/api/audit-batch`, env);
      return jsonResponse({
        x402Version: 2,
        service: "wfguard-api",
        facilitator: env.X402_FACILITATOR_URL || DEFAULT_FACILITATOR_URL,
        freeEndpoints: ["GET /api/health", "GET /api/rules", "POST /api/audit", "GET /api/audit-repo"],
        paidEndpoints: [{ route: "POST /api/audit-batch", accepts: pr.accepts }],
      });
    }

    if (request.method === "POST" && pathname === "/api/audit-batch") {
      const pr = buildAuditBatchPaymentRequired(request.url, env);
      const auth = request.headers.get("Authorization") || "";
      const apiKeyOk = Boolean(env.WFGUARD_API_KEY && auth === `Bearer ${env.WFGUARD_API_KEY}`);
      let settledHeader = null;

      if (!apiKeyOk) {
        const rawPay = request.headers.get("PAYMENT-SIGNATURE") || request.headers.get("X-PAYMENT");
        if (!rawPay) {
          return jsonResponse(pr, 402, { "PAYMENT-REQUIRED": encodeBase64Json(pr) });
        }
        let paymentPayload;
        try {
          paymentPayload = decodeBase64Json(rawPay);
        } catch (err) {
          return jsonResponse(
            { ...pr, error: `Invalid payment header: ${err.message}` },
            402,
            { "PAYMENT-REQUIRED": encodeBase64Json(pr) }
          );
        }
        const facilitator = (env.X402_FACILITATOR_URL || DEFAULT_FACILITATOR_URL).replace(/\/+$/, "");
        const verRes = await fetchImpl(`${facilitator}/verify`, {
          method: "POST",
          headers: { "Content-Type": "application/json", Accept: "application/json" },
          body: JSON.stringify({
            x402Version: paymentPayload.x402Version ?? 2,
            paymentPayload,
            paymentRequirements: pr.accepts[0],
          }),
        });
        const verData = await verRes.json().catch(() => ({}));
        if (!verRes.ok || !verData.isValid) {
          return jsonResponse(
            { ...pr, error: `Payment verification failed: ${verData.invalidReason || verRes.status}` },
            402,
            { "PAYMENT-REQUIRED": encodeBase64Json(pr) }
          );
        }
        const settleRes = await fetchImpl(`${facilitator}/settle`, {
          method: "POST",
          headers: { "Content-Type": "application/json", Accept: "application/json" },
          body: JSON.stringify({
            x402Version: paymentPayload.x402Version ?? 2,
            paymentPayload,
            paymentRequirements: pr.accepts[0],
          }),
        });
        const settleData = await settleRes.json().catch(() => ({}));
        if (!settleRes.ok || !settleData.success) {
          return jsonResponse(
            { ok: false, error: `Payment settlement failed: ${settleData.errorReason || settleRes.status}` },
            402
          );
        }
        settledHeader = encodeBase64Json({
          success: true,
          transaction: settleData.transaction || settleData.txHash || null,
          network: settleData.network || pr.accepts[0].network,
        });
      }

      let body;
      try {
        body = await request.json();
      } catch {
        return jsonResponse({ ok: false, error: "Invalid JSON body" }, 400);
      }
      const workflows = body?.workflows;
      if (!Array.isArray(workflows) || workflows.length === 0 || workflows.length > 20) {
        return jsonResponse({ ok: false, error: "Provide `workflows` array with 1..20 `{ filename, yaml }` items." }, 400);
      }

      const reports = workflows.map((wf, i) =>
        auditWorkflow(
          typeof wf?.yaml === "string" ? wf.yaml : "",
          typeof wf?.filename === "string" && wf.filename.trim() ? wf.filename.trim() : `.github/workflows/wf-${i + 1}.yml`
        )
      );
      const extraHeaders = settledHeader
        ? { "PAYMENT-RESPONSE": settledHeader, "X-PAYMENT-RESPONSE": settledHeader }
        : {};

      if (format === "sarif") {
        return jsonResponse(toSarif(reports), 200, extraHeaders);
      }

      const counts = { critical: 0, high: 0, medium: 0, low: 0 };
      let scoreSum = 0;
      for (const rep of reports) {
        scoreSum += rep.score;
        for (const k of Object.keys(counts)) counts[k] += rep.counts[k] || 0;
      }
      const aggregateScore = Math.round(scoreSum / reports.length);
      let aggregateGrade = "A";
      if (aggregateScore < 50) aggregateGrade = "F";
      else if (aggregateScore < 65) aggregateGrade = "D";
      else if (aggregateScore < 80) aggregateGrade = "C";
      else if (aggregateScore < 90) aggregateGrade = "B";

      return jsonResponse(
        { ok: true, workflowsAudited: reports.length, aggregateScore, aggregateGrade, counts, reports },
        200,
        extraHeaders
      );
    }

    if (request.method === "GET" && pathname === "/api/rules") {
      return jsonResponse({ ok: true, count: RULE_CATALOG.length, rules: RULE_CATALOG });
    }

    if (request.method === "POST" && pathname === "/api/audit") {
      try {
        const contentType = request.headers.get("content-type") || "";
        let yamlText = "";
        let filename = ".github/workflows/ci.yml";

        if (contentType.includes("application/json")) {
          const body = await request.json();
          yamlText = typeof body.yaml === "string" ? body.yaml : "";
          if (typeof body.filename === "string" && body.filename.trim()) {
            filename = body.filename.trim();
          }
        } else {
          yamlText = await request.text();
        }

        if (!yamlText.trim()) {
          return jsonResponse({ ok: false, error: "Empty workflow YAML payload." }, 400);
        }
        if (yamlText.length > 256_000) {
          return jsonResponse({ ok: false, error: "Workflow YAML exceeds 256KB limit." }, 413);
        }

        const report = auditWorkflow(yamlText, filename);
        if (format === "sarif") {
          return jsonResponse(toSarif([report]), 200);
        }
        return jsonResponse({ ok: true, report }, 200);
      } catch (err) {
        return jsonResponse({ ok: false, error: err?.message || "Failed to parse request." }, 400);
      }
    }

    if (request.method === "GET" && pathname === "/api/audit-repo") {
      const repoParam = url.searchParams.get("repo") || "";
      return handleAuditRepo(repoParam, format);
    }

    return jsonResponse({ ok: false, error: `Route not found: ${request.method} ${pathname}` }, 404);
  },
};
