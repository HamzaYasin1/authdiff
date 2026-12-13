import test from "node:test";
import assert from "node:assert/strict";
import type { ScanReport } from "../src/types.js";
import { formatConsoleReport } from "../src/reporters/console.js";
import { formatJsonReport } from "../src/reporters/json.js";
import { formatMarkdownReport } from "../src/reporters/markdown.js";
import { formatSarifReport } from "../src/reporters/sarif.js";

function makeSampleReport(): ScanReport {
  return {
    tool: { name: "authdiff", version: "0.1.0" },
    startedAt: "2026-12-13T00:00:00.000Z",
    finishedAt: "2026-12-13T00:00:01.000Z",
    durationMs: 1000,
    endpointsScanned: 3,
    endpointsSkipped: 1,
    baselineFailures: 1,
    summary: { critical: 1, high: 1, medium: 0, low: 0, info: 0 },
    findings: [
      {
        ruleId: "AUTHDIFF-002",
        category: "BOLA_IDOR",
        severity: "critical",
        title: "Broken Object Level Authorization (BOLA / IDOR)",
        method: "GET",
        url: "https://api.example.com/invoices/123?filter=a|b`c",
        summary: "User B matched | 100%\nnewline",
        evidence: { baselineStatus: 200, testStatus: 200, similarity: 1 },
        remediation: "Check ownership.",
      },
      {
        ruleId: "AUTHDIFF-004",
        category: "POSSIBLE_BOLA_IDOR",
        severity: "high",
        title: "Identical response served across distinct user identities",
        method: "GET",
        url: "https://api.example.com/dashboard",
        summary: "Identical response.",
        evidence: { baselineStatus: 200, testStatus: 200, similarity: 1 },
        remediation: "Verify scoping.",
      },
    ],
    results: [],
  };
}

test("reporters render console, json, markdown (with escaping), and distinct SARIF rules", () => {
  const report = makeSampleReport();

  const consoleOut = formatConsoleReport(report);
  assert.ok(consoleOut.includes("WARNING:"));
  assert.ok(consoleOut.includes("AUTHDIFF-002"));

  const jsonOut = JSON.parse(formatJsonReport(report));
  assert.equal(jsonOut.baselineFailures, 1);
  assert.equal(jsonOut.findings.length, 2);

  const mdOut = formatMarkdownReport(report);
  assert.ok(mdOut.includes("Baseline Failures:** 1"));
  assert.ok(mdOut.includes("a\\|b"));
  assert.ok(!mdOut.includes("100%\nnewline"));

  const sarifOut = JSON.parse(formatSarifReport(report));
  assert.equal(sarifOut.version, "2.1.0");
  assert.equal(sarifOut.runs[0].tool.driver.rules.length, 2);
  assert.deepEqual(
    sarifOut.runs[0].tool.driver.rules.map((r: { id: string }) => r.id),
    ["AUTHDIFF-002", "AUTHDIFF-004"]
  );
  assert.equal(
    sarifOut.runs[0].tool.driver.informationUri,
    "https://github.com/HamzaYasin1/authdiff"
  );
});
