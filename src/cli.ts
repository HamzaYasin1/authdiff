#!/usr/bin/env node
import { writeFile } from "node:fs/promises";
import { parseArgs } from "node:util";
import { parseHarFile } from "./parsers/har.js";
import { parseManifestFile } from "./parsers/manifest.js";
import { runScan } from "./engine/scanner.js";
import { formatConsoleReport } from "./reporters/console.js";
import { formatJsonReport } from "./reporters/json.js";
import { formatMarkdownReport } from "./reporters/markdown.js";
import { formatSarifReport } from "./reporters/sarif.js";
import type { OutputFormat, Severity, TargetRequest } from "./types.js";

const VALID_FORMATS = new Set<OutputFormat>(["console", "json", "markdown", "sarif"]);

const SEVERITY_RANK: Record<Severity | "none", number> = {
  none: 99,
  info: 0,
  low: 1,
  medium: 2,
  high: 3,
  critical: 4,
};

function printHelp(): void {
  console.log(`authdiff — Behavioral BOLA/IDOR & Auth-Boundary Scanner

Usage:
  authdiff scan --har <file.har> --token-a <tokenA> --token-b <tokenB> [options]
  authdiff scan --manifest <file.json> --token-a <tokenA> --token-b <tokenB> [options]

Options:
  --har <path>                   Path to Chrome/Firefox HAR 1.2 file
  --manifest <path>              Path to JSON request manifest
  --token-a <token>              Auth token for User A (baseline owner)
  --token-b <token>              Auth token for User B (cross-user test)
  --auth-header <name>           Header name (default: Authorization)
  --auth-prefix <prefix>         Header value prefix (default: "Bearer ")
  --include-host <host>          Only scan URLs matching host substring (repeatable)
  --ignore-path <substr>         Skip URLs whose path contains substring (repeatable)
  --extra-sensitive-key <key>    Additional sensitive JSON key substring to flag (repeatable)
  --allow-mutations              Replay POST/PUT/PATCH/DELETE in addition to GET/HEAD
  --concurrency <n>              Max concurrent requests (default: 4)
  --timeout-ms <ms>              Timeout per request in ms (default: 10000)
  --similarity <0..1>            Normalized similarity threshold (default: 0.85)
  --format <fmt>                 console | json | markdown | sarif (default: console)
  --output <path>                Write report to file instead of stdout
  --fail-on <sev>                none | info | low | medium | high | critical (default: high)
  -h, --help                     Show this help
`);
}

function parsePositiveInt(raw: string | undefined, flag: string): number {
  if (raw === undefined || raw.trim() === "") {
    throw new Error(`Invalid value for ${flag}: expected a positive integer.`);
  }
  const num = Number(raw);
  if (!Number.isInteger(num) || num < 1) {
    throw new Error(`Invalid value for ${flag}: "${raw}" (expected an integer >= 1).`);
  }
  return num;
}

function parseSimilarity(raw: string | undefined): number {
  if (raw === undefined || raw.trim() === "") {
    throw new Error("Invalid value for --similarity: expected a number between 0 and 1.");
  }
  const num = Number(raw);
  if (!Number.isFinite(num) || num < 0 || num > 1) {
    throw new Error(`Invalid value for --similarity: "${raw}" (expected a number between 0 and 1).`);
  }
  return num;
}

function parseFormat(raw: string | undefined): OutputFormat {
  const value = (raw ?? "console") as OutputFormat;
  if (!VALID_FORMATS.has(value)) {
    throw new Error(
      `Invalid value for --format: "${raw}". Expected one of: console, json, markdown, sarif.`
    );
  }
  return value;
}

function parseFailOn(raw: string | undefined): Severity | "none" {
  const value = raw ?? "high";
  if (!(value in SEVERITY_RANK)) {
    throw new Error(
      `Invalid value for --fail-on: "${raw}". Expected one of: none, info, low, medium, high, critical.`
    );
  }
  return value as Severity | "none";
}

function shouldFail(
  findings: { severity: Severity }[],
  threshold: Severity | "none"
): boolean {
  if (threshold === "none") return false;
  const minRank = SEVERITY_RANK[threshold];
  return findings.some((f) => SEVERITY_RANK[f.severity] >= minRank);
}

async function main(): Promise<void> {
  const argv = process.argv.slice(2);
  if (argv.length === 0 || argv.includes("-h") || argv.includes("--help")) {
    printHelp();
    process.exit(0);
  }

  const command = argv[0];
  if (command !== "scan") {
    console.error(`Unknown command: ${command}. Run \`authdiff --help\`.`);
    process.exit(2);
  }

  const { values } = parseArgs({
    args: argv.slice(1),
    options: {
      har: { type: "string" },
      manifest: { type: "string" },
      "token-a": { type: "string" },
      "token-b": { type: "string" },
      "auth-header": { type: "string", default: "Authorization" },
      "auth-prefix": { type: "string", default: "Bearer " },
      "include-host": { type: "string", multiple: true },
      "ignore-path": { type: "string", multiple: true },
      "extra-sensitive-key": { type: "string", multiple: true },
      "allow-mutations": { type: "boolean", default: false },
      concurrency: { type: "string", default: "4" },
      "timeout-ms": { type: "string", default: "10000" },
      similarity: { type: "string", default: "0.85" },
      format: { type: "string", default: "console" },
      output: { type: "string" },
      "fail-on": { type: "string", default: "high" },
    },
    strict: true,
  });

  if (!values.har && !values.manifest) {
    console.error("Error: Provide either --har <file> or --manifest <file>.");
    process.exit(2);
  }

  if (!values["token-a"] || !values["token-b"]) {
    console.error("Error: Both --token-a and --token-b are required.");
    process.exit(2);
  }

  const concurrency = parsePositiveInt(values.concurrency, "--concurrency");
  const timeoutMs = parsePositiveInt(values["timeout-ms"], "--timeout-ms");
  const similarityThreshold = parseSimilarity(values.similarity);
  const format = parseFormat(values.format);
  const failOn = parseFailOn(values["fail-on"]);

  const filterOpts = {
    includeHosts: values["include-host"],
    ignorePaths: values["ignore-path"],
    allowMutations: values["allow-mutations"],
  };

  const requests: TargetRequest[] = [];
  let skipped = 0;

  if (values.har) {
    const parsed = await parseHarFile(values.har, filterOpts);
    requests.push(...parsed.requests);
    skipped += parsed.skipped;
  }

  if (values.manifest) {
    const parsed = await parseManifestFile(values.manifest, filterOpts);
    requests.push(...parsed.requests);
    skipped += parsed.skipped;
  }

  if (requests.length === 0) {
    console.error(
      `Error: No scannable endpoints found (skipped ${skipped}). Check your input file or filters.`
    );
    process.exit(2);
  }

  const report = await runScan(
    requests,
    {
      tokenA: values["token-a"],
      tokenB: values["token-b"],
      authHeader: values["auth-header"],
      authPrefix: values["auth-prefix"],
      allowMutations: values["allow-mutations"],
      includeHosts: values["include-host"],
      ignorePaths: values["ignore-path"],
      extraSensitiveKeys: values["extra-sensitive-key"],
      concurrency,
      timeoutMs,
      similarityThreshold,
    },
    skipped
  );

  let rendered: string;
  switch (format) {
    case "json":
      rendered = formatJsonReport(report);
      break;
    case "markdown":
      rendered = formatMarkdownReport(report);
      break;
    case "sarif":
      rendered = formatSarifReport(report);
      break;
    case "console":
      rendered = formatConsoleReport(report);
      break;
  }

  if (values.output) {
    await writeFile(values.output, rendered, "utf8");
    console.log(`Report written to ${values.output}`);
  } else {
    console.log(rendered);
  }

  if (report.endpointsScanned > 0 && report.baselineFailures === report.endpointsScanned) {
    console.error(
      `Error: All ${report.endpointsScanned} baseline request(s) failed or returned non-2xx. Verify the target server is reachable and --token-a is valid.`
    );
    process.exit(2);
  }

  if (shouldFail(report.findings, failOn)) {
    process.exit(1);
  }
}

main().catch((err) => {
  console.error("Fatal error:", err instanceof Error ? err.message : err);
  process.exit(2);
});
