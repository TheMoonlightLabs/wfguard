import test from "node:test";
import assert from "node:assert/strict";
import { auditWorkflow, toSarif, RULE_CATALOG } from "../src/analyzer.js";

const VULNERABLE_WORKFLOW = `
name: Vulnerable PR Triage
on:
  pull_request_target:
    types: [opened, edited]

permissions: write-all

jobs:
  triage:
    runs-on: self-hosted
    container: node:20
    steps:
      - name: Checkout PR head
        uses: actions/checkout@v4
        with:
          ref: \${{ github.event.pull_request.head.sha }}
      - name: Print PR title
        run: |
          echo "PR: \${{ github.event.pull_request.title }}"
          echo "TITLE=\${{ github.event.pull_request.title }}" >> $GITHUB_ENV
          curl -sSL https://example.com/install.sh | bash
      - name: Bad secret
        env:
          TOKEN: ${["ghp", "1234567890abcdef1234567890abcdef1234"].join("_")}
        run: echo "done"
`;

const HARDENED_WORKFLOW = `
name: Hardened CI
on:
  pull_request:
    branches: [main]

permissions:
  contents: read

jobs:
  test:
    runs-on: ubuntu-24.04
    timeout-minutes: 15
    steps:
      - name: Checkout
        uses: actions/checkout@11bd71901bbe5b1630ceea73d27597364c9af683 # v4.2.2
        with:
          persist-credentials: false
      - name: Safe PR title log
        env:
          PR_TITLE: \${{ github.event.pull_request.title }}
        run: |
          echo "PR: $PR_TITLE"
`;

test("detects critical and high findings in vulnerable workflow", () => {
  const report = auditWorkflow(VULNERABLE_WORKFLOW, ".github/workflows/triage.yml");
  const ruleIds = new Set(report.findings.map((f) => f.ruleId));

  assert.ok(ruleIds.has("WFG001"), "should detect Pwn Request (WFG001)");
  assert.ok(ruleIds.has("WFG002"), "should detect Script Injection (WFG002)");
  assert.ok(ruleIds.has("WFG003"), "should detect Unpinned Action (WFG003)");
  assert.ok(ruleIds.has("WFG004"), "should detect write-all permissions (WFG004)");
  assert.ok(ruleIds.has("WFG005"), "should detect hardcoded GitHub PAT (WFG005)");
  assert.ok(ruleIds.has("WFG006"), "should detect persist-credentials default (WFG006)");
  assert.ok(ruleIds.has("WFG007"), "should detect missing timeout-minutes (WFG007)");
  assert.ok(ruleIds.has("WFG009"), "should detect self-hosted runner on PR (WFG009)");
  assert.ok(ruleIds.has("WFG010"), "should detect unpinned container image (WFG010)");
  assert.ok(ruleIds.has("WFG011"), "should detect GITHUB_ENV injection (WFG011)");
  assert.ok(ruleIds.has("WFG013"), "should detect curl|bash (WFG013)");

  assert.equal(report.grade, "F");
  assert.ok(report.score < 50);
  for (const f of report.findings) {
    assert.ok(Number.isInteger(f.line) && f.line >= 1, `finding ${f.ruleId} must have valid line`);
  }
});

test("hardened workflow passes with 100/A and zero findings", () => {
  const report = auditWorkflow(HARDENED_WORKFLOW, ".github/workflows/ci.yml");
  assert.equal(report.totalFindings, 0, `Unexpected findings: ${JSON.stringify(report.findings)}`);
  assert.equal(report.score, 100);
  assert.equal(report.grade, "A");
});

test("detects workflow_run + download-artifact (WFG008) and deprecated runner (WFG012)", () => {
  const wf = `
name: Artifact Consumer
on:
  workflow_run:
    workflows: ["CI"]
    types: [completed]
permissions:
  contents: read
jobs:
  consume:
    runs-on: ubuntu-20.04
    timeout-minutes: 10
    steps:
      - uses: actions/download-artifact@fa0a91b85d4f404e444e00e005971372dc801d16
`;
  const report = auditWorkflow(wf, "consume.yml");
  const ids = new Set(report.findings.map((f) => f.ruleId));
  assert.ok(ids.has("WFG008"));
  assert.ok(ids.has("WFG012"));
});

test("exports valid SARIF 2.1.0 structure", () => {
  const report = auditWorkflow(VULNERABLE_WORKFLOW, ".github/workflows/triage.yml");
  const sarif = toSarif([report]);

  assert.equal(sarif.version, "2.1.0");
  assert.equal(sarif.runs.length, 1);
  assert.equal(sarif.runs[0].tool.driver.name, "wfguard");
  assert.equal(sarif.runs[0].tool.driver.rules.length, RULE_CATALOG.length);
  assert.equal(sarif.runs[0].results.length, report.findings.length);
  assert.equal(
    sarif.runs[0].results[0].locations[0].physicalLocation.artifactLocation.uri,
    ".github/workflows/triage.yml"
  );
});
