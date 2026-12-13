import test from "node:test";
import assert from "node:assert/strict";
import { execFile } from "node:child_process";
import { promisify } from "node:util";
import path from "node:path";

const execFileAsync = promisify(execFile);
const tsxBin = path.resolve(
  process.cwd(),
  "node_modules",
  ".bin",
  process.platform === "win32" ? "tsx.cmd" : "tsx"
);

async function runCli(args: string[]): Promise<{ code: number; stdout: string; stderr: string }> {
  try {
    const { stdout, stderr } = await execFileAsync(tsxBin, ["src/cli.ts", ...args], {
      cwd: process.cwd(),
    });
    return { code: 0, stdout, stderr };
  } catch (err) {
    const e = err as { code?: number; stdout?: string; stderr?: string };
    return {
      code: typeof e.code === "number" ? e.code : 1,
      stdout: e.stdout ?? "",
      stderr: e.stderr ?? "",
    };
  }
}

test("CLI --help exits 0 and prints usage", async () => {
  const res = await runCli(["--help"]);
  assert.equal(res.code, 0);
  assert.ok(res.stdout.includes("Usage:"));
  assert.ok(res.stdout.includes("authdiff demo"));
  assert.ok(res.stdout.includes("--extra-sensitive-key"));
});

test("CLI demo runs self-contained vulnerable server scan and exits 0", async () => {
  const res = await runCli(["demo"]);
  assert.equal(res.code, 0);
  assert.ok(res.stdout.includes("AUTHDIFF-001"));
  assert.ok(res.stdout.includes("AUTHDIFF-002"));
  assert.ok(res.stdout.includes("AUTHDIFF-003"));
  assert.ok(res.stdout.includes("/api/secure/invoices/inv_1001 passed"));
});

test("CLI rejects invalid numeric, format, and fail-on flags with exit code 2", async () => {
  const badConcurrency = await runCli([
    "scan",
    "--har",
    "examples/sample.har",
    "--token-a",
    "a",
    "--token-b",
    "b",
    "--concurrency",
    "abc",
  ]);
  assert.equal(badConcurrency.code, 2);
  assert.ok(badConcurrency.stderr.includes("--concurrency"));

  const badFormat = await runCli([
    "scan",
    "--har",
    "examples/sample.har",
    "--token-a",
    "a",
    "--token-b",
    "b",
    "--format",
    "xml",
  ]);
  assert.equal(badFormat.code, 2);
  assert.ok(badFormat.stderr.includes("--format"));

  const badFailOn = await runCli([
    "scan",
    "--har",
    "examples/sample.har",
    "--token-a",
    "a",
    "--token-b",
    "b",
    "--fail-on",
    "urgent",
  ]);
  assert.equal(badFailOn.code, 2);
  assert.ok(badFailOn.stderr.includes("--fail-on"));
});
