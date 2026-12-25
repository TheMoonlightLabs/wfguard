#!/usr/bin/env node
import fs from "node:fs";
import path from "node:path";
import { auditWorkflow, toSarif, RULE_CATALOG } from "./analyzer.js";

const SEVERITY_RANK = { low: 1, medium: 2, high: 3, critical: 4 };

function printHelp() {
  console.log(`wfguard v0.1.0 — GitHub Actions workflow security & supply-chain auditor

Usage:
  wfguard <file-or-dir...> [options]

Options:
  --format <text|json|sarif>   Output format (default: text)
  --fail-on <low|medium|high|critical>
                               Exit with code 1 if any finding >= severity (default: high)
  --list-rules                 Print all built-in security & reliability rules
  -h, --help                   Show this help message
`);
}

function collectYamlFiles(targets) {
  const files = [];
  for (const target of targets) {
    if (!fs.existsSync(target)) {
      console.error(`Error: Path not found: ${target}`);
      process.exit(2);
    }
    const stat = fs.statSync(target);
    if (stat.isDirectory()) {
      for (const entry of fs.readdirSync(target)) {
        if (entry.endsWith(".yml") || entry.endsWith(".yaml")) {
          files.push(path.join(target, entry));
        }
      }
    } else {
      files.push(target);
    }
  }
  return files;
}

function formatText(reports) {
  const lines = [];
  for (const rep of reports) {
    lines.push(`\n=== ${rep.filename} — Score: ${rep.score}/100 (Grade ${rep.grade}) ===`);
    if (rep.findings.length === 0) {
      lines.push("  No security or reliability issues found.");
      continue;
    }
    for (const f of rep.findings) {
      const loc = `L${f.line}`;
      const ctx = [f.job, f.step].filter(Boolean).join(" > ");
      lines.push(`  [${f.severity.toUpperCase()}] ${f.ruleId} (${f.cwe}) at ${loc}${ctx ? ` (${ctx})` : ""}`);
      lines.push(`    ${f.message}`);
      lines.push(`    Fix: ${f.fix.replace(/\n/g, " | ")}`);
    }
  }
  return lines.join("\n");
}

function main() {
  const args = process.argv.slice(2);
  let format = "text";
  let failOn = "high";
  const targets = [];

  for (let i = 0; i < args.length; i++) {
    const a = args[i];
    if (a === "-h" || a === "--help") {
      printHelp();
      process.exit(0);
    } else if (a === "--list-rules") {
      console.log(JSON.stringify(RULE_CATALOG, null, 2));
      process.exit(0);
    } else if (a === "--format" && args[i + 1]) {
      format = args[++i];
    } else if (a === "--fail-on" && args[i + 1]) {
      failOn = args[++i].toLowerCase();
    } else if (!a.startsWith("-")) {
      targets.push(a);
    } else {
      console.error(`Unknown option: ${a}`);
      process.exit(2);
    }
  }

  if (targets.length === 0) {
    const defaultDir = ".github/workflows";
    if (fs.existsSync(defaultDir)) {
      targets.push(defaultDir);
    } else {
      printHelp();
      process.exit(2);
    }
  }

  const files = collectYamlFiles(targets);
  if (files.length === 0) {
    console.error("No .yml or .yaml workflow files found.");
    process.exit(2);
  }

  const reports = files.map((file) => {
    const content = fs.readFileSync(file, "utf8");
    return auditWorkflow(content, file);
  });

  if (format === "sarif") {
    console.log(JSON.stringify(toSarif(reports), null, 2));
  } else if (format === "json") {
    console.log(JSON.stringify(reports.length === 1 ? reports[0] : reports, null, 2));
  } else {
    console.log(formatText(reports));
  }

  const threshold = SEVERITY_RANK[failOn] ?? 3;
  const shouldFail = reports.some((r) =>
    r.findings.some((f) => (SEVERITY_RANK[f.severity] ?? 0) >= threshold)
  );
  process.exit(shouldFail ? 1 : 0);
}

main();
