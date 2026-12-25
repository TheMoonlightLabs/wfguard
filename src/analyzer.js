import { parseWorkflowYaml } from "./yaml-parser.js";
import { runAllRules, RULE_CATALOG } from "./rules.js";

const SEVERITY_WEIGHTS = {
  critical: 25,
  high: 15,
  medium: 7,
  low: 3,
};

const SEVERITY_ORDER = {
  critical: 0,
  high: 1,
  medium: 2,
  low: 3,
};

const SARIF_LEVEL = {
  critical: "error",
  high: "error",
  medium: "warning",
  low: "note",
};

export function computeScore(findings) {
  let penalty = 0;
  for (const f of findings) {
    penalty += SEVERITY_WEIGHTS[f.severity] ?? 5;
  }
  const score = Math.max(0, 100 - penalty);
  let grade = "A";
  if (score < 50) grade = "F";
  else if (score < 65) grade = "D";
  else if (score < 80) grade = "C";
  else if (score < 90) grade = "B";
  return { score, grade };
}

/**
 * Audit a single GitHub Actions workflow YAML string.
 * @param {string} yamlText
 * @param {string} [filename="workflow.yml"]
 */
export function auditWorkflow(yamlText, filename = "workflow.yml") {
  const parsed = parseWorkflowYaml(yamlText);
  const findings = runAllRules(parsed).sort((a, b) => {
    const sDiff = (SEVERITY_ORDER[a.severity] ?? 9) - (SEVERITY_ORDER[b.severity] ?? 9);
    return sDiff !== 0 ? sDiff : a.line - b.line;
  });

  const counts = { critical: 0, high: 0, medium: 0, low: 0 };
  for (const f of findings) {
    if (counts[f.severity] !== undefined) counts[f.severity]++;
  }

  const { score, grade } = computeScore(findings);

  return {
    filename,
    workflowName: parsed.data?.name || filename,
    score,
    grade,
    totalFindings: findings.length,
    counts,
    findings,
  };
}

/**
 * Convert one or more audit reports into SARIF 2.1.0 JSON for GitHub Code Scanning.
 * @param {Array<ReturnType<typeof auditWorkflow>>} reports
 */
export function toSarif(reports) {
  const list = Array.isArray(reports) ? reports : [reports];
  const results = [];

  for (const rep of list) {
    for (const f of rep.findings) {
      results.push({
        ruleId: f.ruleId,
        level: SARIF_LEVEL[f.severity] || "warning",
        message: { text: `${f.message} Fix: ${f.fix}` },
        locations: [
          {
            physicalLocation: {
              artifactLocation: { uri: rep.filename },
              region: { startLine: f.line || 1 },
            },
          },
        ],
        properties: {
          severity: f.severity,
          cwe: f.cwe,
          job: f.job,
          step: f.step,
        },
      });
    }
  }

  return {
    $schema: "https://json.schemastore.org/sarif-2.1.0.json",
    version: "2.1.0",
    runs: [
      {
        tool: {
          driver: {
            name: "wfguard",
            version: "0.1.0",
            informationUri: "https://github.com/TheMoonlightLabs/wfguard",
            rules: RULE_CATALOG.map((r) => ({
              id: r.id,
              name: r.title,
              shortDescription: { text: r.title },
              fullDescription: { text: r.description },
              help: { text: r.remediation },
              properties: {
                cwe: r.cwe,
                severity: r.severity,
                category: r.category,
              },
            })),
          },
        },
        results,
      },
    ],
  };
}

export { RULE_CATALOG, parseWorkflowYaml };
