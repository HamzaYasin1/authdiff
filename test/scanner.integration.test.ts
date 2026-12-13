import test from "node:test";
import assert from "node:assert/strict";
import http from "node:http";
import type { AddressInfo } from "node:net";
import { runScan, redactSensitiveUrl } from "../src/engine/scanner.js";
import { formatSarifReport } from "../src/reporters/sarif.js";

test("runScan detects BOLA/IDOR, Missing Auth (without double-reporting), and Sensitive Fields while passing secure routes", async () => {
  const server = http.createServer((req, res) => {
    const auth = req.headers["authorization"] ?? "";
    const url = new URL(req.url ?? "/", "http://127.0.0.1");
    const write = (status: number, body: unknown) => {
      res.writeHead(status, { "Content-Type": "application/json" });
      res.end(JSON.stringify(body));
    };

    if (url.pathname === "/api/invoices/inv_1") {
      if (!auth) return write(401, { error: "unauth" });
      // Vulnerable BOLA: ignores which user owns inv_1
      return write(200, { id: "inv_1", owner: "alice", total: 999, timestamp: Date.now() });
    }

    if (url.pathname === "/api/internal/export") {
      // Vulnerable Missing Auth
      return write(200, { rows: [{ acct: "A1", bal: 5000 }] });
    }

    if (url.pathname === "/api/me") {
      if (auth === "Bearer tokenA") {
        return write(200, {
          id: "usr_a",
          passwordHash: "$2b$10$examplehash",
          apiKey: "demo_api_key_123",
        });
      }
      if (auth === "Bearer tokenB") {
        return write(200, { id: "usr_b", name: "Bob" });
      }
      return write(401, { error: "unauth" });
    }

    if (url.pathname === "/api/empty") {
      if (!auth) return write(401, { error: "unauth" });
      return write(200, { items: [], timestamp: Date.now() });
    }

    if (url.pathname === "/api/secure/invoices/inv_1") {
      if (auth !== "Bearer tokenA") return write(403, { error: "forbidden" });
      return write(200, { id: "inv_1", total: 999 });
    }

    write(404, { error: "not found" });
  });

  await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
  const { port } = server.address() as AddressInfo;
  const base = `http://127.0.0.1:${port}`;

  try {
    const report = await runScan(
      [
        { id: "1", method: "GET", url: `${base}/api/invoices/inv_1?token=supersecret`, headers: {} },
        { id: "2", method: "GET", url: `${base}/api/internal/export`, headers: {} },
        { id: "3", method: "GET", url: `${base}/api/me`, headers: {} },
        { id: "4", method: "GET", url: `${base}/api/empty`, headers: {} },
        { id: "5", method: "GET", url: `${base}/api/secure/invoices/inv_1`, headers: {} },
      ],
      { tokenA: "tokenA", tokenB: "Bearer tokenB" }
    );

    assert.equal(report.baselineFailures, 0);

    const categories = report.findings.map((f) => f.category);
    assert.ok(categories.includes("BOLA_IDOR"), "Expected BOLA_IDOR finding");
    assert.ok(
      categories.includes("MISSING_AUTHENTICATION"),
      "Expected MISSING_AUTHENTICATION finding"
    );
    assert.ok(
      categories.includes("SENSITIVE_FIELD_EXPOSURE"),
      "Expected SENSITIVE_FIELD_EXPOSURE finding"
    );

    // Unauthenticated route should not double-report POSSIBLE_BOLA_IDOR
    const exportFindings = report.findings.filter((f) => f.url.includes("/api/internal/export"));
    assert.equal(exportFindings.length, 1);
    assert.equal(exportFindings[0].category, "MISSING_AUTHENTICATION");

    // Empty-collection route and secure route should not be flagged
    assert.equal(
      report.findings.some((f) => f.url.includes("/api/empty")),
      false,
      "Empty list response should not trigger false positive"
    );
    assert.equal(
      report.findings.some((f) => f.url.includes("/api/secure/")),
      false,
      "Secure route should not be flagged"
    );

    // Sensitive query params should be redacted in findings
    const bolaFinding = report.findings.find((f) => f.category === "BOLA_IDOR");
    assert.ok(bolaFinding);
    assert.ok(!bolaFinding.url.includes("supersecret"));
    assert.ok(bolaFinding.url.includes("token=REDACTED"));

    const sarif = JSON.parse(formatSarifReport(report));
    assert.equal(sarif.version, "2.1.0");
    assert.equal(sarif.runs[0].results.length, 3);
    assert.equal(
      sarif.runs[0].tool.driver.informationUri,
      "https://github.com/HamzaYasin1/authdiff"
    );
  } finally {
    server.close();
  }
});

test("runScan tracks baselineFailures when baseline requests fail or return non-2xx", async () => {
  const server = http.createServer((_req, res) => {
    res.writeHead(401, { "Content-Type": "application/json" });
    res.end(JSON.stringify({ error: "expired token" }));
  });

  await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
  const { port } = server.address() as AddressInfo;

  try {
    const report = await runScan(
      [{ id: "1", method: "GET", url: `http://127.0.0.1:${port}/api/me`, headers: {} }],
      { tokenA: "expired", tokenB: "tokenB" }
    );

    assert.equal(report.endpointsScanned, 1);
    assert.equal(report.baselineFailures, 1);
    assert.equal(report.findings.length, 0);
  } finally {
    server.close();
  }
});

test("redactSensitiveUrl redacts sensitive query parameters while preserving safe ones", () => {
  const redacted = redactSensitiveUrl(
    "https://api.example.com/v1/items?page=2&api_key=abc123&token=xyz"
  );
  assert.equal(
    redacted,
    "https://api.example.com/v1/items?page=2&api_key=REDACTED&token=REDACTED"
  );
});
