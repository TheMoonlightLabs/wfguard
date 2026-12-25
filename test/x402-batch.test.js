import test from "node:test";
import assert from "node:assert/strict";
import worker from "../worker/handler.js";

function encodeB64(obj) {
  return Buffer.from(JSON.stringify(obj), "utf8").toString("base64");
}

const SAFE_WF = `name: CI
on: [push]
permissions:
  contents: read
jobs:
  build:
    runs-on: ubuntu-24.04
    steps:
      - uses: actions/checkout@11bd71901bbe5b1630ceea73d27597364c9af683
      - run: npm test
`;

test("exposes /.well-known/x402 manifest with free /api/audit and paid /api/audit-batch", async () => {
  const res = await worker.fetch(new Request("https://wfguard.test/.well-known/x402"));
  assert.equal(res.status, 200);
  const data = await res.json();
  assert.equal(data.x402Version, 2);
  assert.equal(data.paidEndpoints[0].route, "POST /api/audit-batch");
});

test("POST /api/audit-batch returns 402 Payment Required when unpaid", async () => {
  const res = await worker.fetch(
    new Request("https://wfguard.test/api/audit-batch", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ workflows: [{ filename: "ci.yml", yaml: SAFE_WF }] }),
    })
  );
  assert.equal(res.status, 402);
  assert.ok(res.headers.get("PAYMENT-REQUIRED"));
});

test("POST /api/audit-batch unlocks via verified x402 PAYMENT-SIGNATURE and audits multiple workflows", async () => {
  const mockFetch = async (url) => {
    if (url.endsWith("/verify")) {
      return new Response(JSON.stringify({ isValid: true, payer: "0xSecBuyer" }), { status: 200 });
    }
    if (url.endsWith("/settle")) {
      return new Response(JSON.stringify({ success: true, transaction: "0xWfTx1", network: "eip155:84532" }), { status: 200 });
    }
    return new Response("not found", { status: 404 });
  };

  const payHeader = encodeB64({ x402Version: 2, scheme: "exact", payload: { sig: "0x1" } });
  const res = await worker.fetch(
    new Request("https://wfguard.test/api/audit-batch", {
      method: "POST",
      headers: { "Content-Type": "application/json", "PAYMENT-SIGNATURE": payHeader },
      body: JSON.stringify({
        workflows: [
          { filename: ".github/workflows/ci.yml", yaml: SAFE_WF },
          { filename: ".github/workflows/release.yml", yaml: SAFE_WF },
        ],
      }),
    }),
    {},
    null,
    mockFetch
  );
  assert.equal(res.status, 200);
  assert.ok(res.headers.get("PAYMENT-RESPONSE"));
  const data = await res.json();
  assert.equal(data.ok, true);
  assert.equal(data.workflowsAudited, 2);
});

test("POST /api/audit-batch unlocks via owner-configured WFGUARD_API_KEY and supports ?format=sarif", async () => {
  const res = await worker.fetch(
    new Request("https://wfguard.test/api/audit-batch?format=sarif", {
      method: "POST",
      headers: { "Content-Type": "application/json", Authorization: "Bearer wf_key_99" },
      body: JSON.stringify({ workflows: [{ filename: "ci.yml", yaml: SAFE_WF }] }),
    }),
    { WFGUARD_API_KEY: "wf_key_99" }
  );
  assert.equal(res.status, 200);
  const sarif = await res.json();
  assert.equal(sarif.version, "2.1.0");
});
