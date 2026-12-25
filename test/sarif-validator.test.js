import test from "node:test";
import assert from "node:assert/strict";
import { auditWorkflow, toSarif } from "../src/analyzer.js";
import { validateSarif } from "../src/sarif-validator.js";

const SAMPLE_VULN_YAML = `
name: CI
on:
  pull_request_target:
    types: [opened, synchronize]
jobs:
  build:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
        with:
          ref: \${{ github.event.pull_request.head.sha }}
      - run: echo "\${{ github.event.pull_request.title }}"
`;

test("validateSarif passes on toSarif(auditWorkflow(...)) output", () => {
  const report = auditWorkflow(SAMPLE_VULN_YAML, ".github/workflows/ci.yml");
  const sarif = toSarif([report]);
  const res = validateSarif(sarif);
  assert.equal(res.valid, true, `Expected valid SARIF, got errors: ${res.errors.join("; ")}`);
});

test("validateSarif catches missing version, undeclared ruleId, and invalid startLine", () => {
  const badSarif = {
    $schema: "https://json.schemastore.org/sarif-2.1.0.json",
    version: "2.0.0",
    runs: [
      {
        tool: { driver: { name: "wfguard", rules: [{ id: "WFG001" }] } },
        results: [
          {
            ruleId: "WFG999",
            level: "critical",
            message: { text: "bad" },
            locations: [{ physicalLocation: { artifactLocation: { uri: "ci.yml" }, region: { startLine: 0 } } }]
          }
        ]
      }
    ]
  };
  const res = validateSarif(badSarif);
  assert.equal(res.valid, false);
  assert.equal(res.errors.length, 4);
});
