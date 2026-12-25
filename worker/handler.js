import { auditWorkflow, toSarif, RULE_CATALOG } from "../src/analyzer.js";

const CORS_HEADERS = {
  "Access-Control-Allow-Origin": "*",
  "Access-Control-Allow-Methods": "GET, POST, OPTIONS",
  "Access-Control-Allow-Headers": "Content-Type, Accept",
};

function jsonResponse(payload, status = 200) {
  return new Response(JSON.stringify(payload, null, 2), {
    status,
    headers: {
      "Content-Type": "application/json; charset=utf-8",
      ...CORS_HEADERS,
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
  async fetch(request) {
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
        version: "0.1.0",
        repo: "https://github.com/TheMoonlightLabs/wfguard",
        pages: "https://themoonlightlabs.github.io/wfguard/",
        endpoints: [
          "GET /api/health",
          "GET /api/rules",
          "POST /api/audit (JSON { yaml, filename } or raw YAML; optional ?format=sarif)",
          "GET /api/audit-repo?repo=owner/repo (optional ?format=sarif)",
        ],
      });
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
