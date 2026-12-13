import { readFileSync } from "node:fs";
import type {
  EndpointResult,
  Finding,
  ScanOptions,
  ScanReport,
  Severity,
  TargetRequest,
} from "../types.js";
import {
  compareResponses,
  detectSensitiveFields,
  isSuccessStatus,
} from "./diff.js";
import { replayRequest } from "./replayer.js";

function loadToolVersion(): string {
  try {
    const pkgPath = new URL("../../package.json", import.meta.url);
    const parsed = JSON.parse(readFileSync(pkgPath, "utf8")) as { version?: string };
    return parsed.version ?? "0.1.0";
  } catch {
    return "0.1.0";
  }
}

const TOOL_VERSION = loadToolVersion();

const SENSITIVE_QUERY_PARAM =
  /^(?:token|access[_-]?token|refresh[_-]?token|id[_-]?token|api[_-]?key|apikey|key|secret|auth|authorization|password|passwd|sig|signature|session|session[_-]?id|jwt|code)$/i;

export function redactSensitiveUrl(rawUrl: string): string {
  try {
    const parsed = new URL(rawUrl);
    let mutated = false;
    for (const paramKey of Array.from(parsed.searchParams.keys())) {
      if (SENSITIVE_QUERY_PARAM.test(paramKey)) {
        parsed.searchParams.set(paramKey, "REDACTED");
        mutated = true;
      }
    }
    return mutated ? parsed.toString() : rawUrl;
  } catch {
    return rawUrl;
  }
}

function hasSubstantiveBody(bodyText: string): boolean {
  const trimmed = bodyText.trim();
  return trimmed.length > 2 && trimmed !== "{}" && trimmed !== "[]";
}

function looksObjectSpecificUrl(url: string): boolean {
  try {
    const parsed = new URL(url);
    const segments = parsed.pathname.split("/").filter(Boolean);
    const hasIdSegment = segments.some(
      (seg) =>
        /^\d+$/.test(seg) ||
        /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i.test(seg) ||
        /^(usr|inv|ord|acc|txn|doc|proj|org)[_-][a-z0-9]+$/i.test(seg)
    );
    const hasIdQuery = Array.from(parsed.searchParams.keys()).some((k) =>
      /(id|account|user|invoice|order|customer)$/i.test(k)
    );
    return hasIdSegment || hasIdQuery;
  } catch {
    return false;
  }
}

function shouldScanRequest(request: TargetRequest, options: ScanOptions): boolean {
  const method = request.method.toUpperCase();
  if (!options.allowMutations && method !== "GET" && method !== "HEAD") {
    return false;
  }

  let parsedUrl: URL;
  try {
    parsedUrl = new URL(request.url);
  } catch {
    return false;
  }

  if (
    options.includeHosts &&
    options.includeHosts.length > 0 &&
    !options.includeHosts.some((host) =>
      parsedUrl.host.toLowerCase().includes(host.toLowerCase())
    )
  ) {
    return false;
  }

  if (
    options.ignorePaths &&
    options.ignorePaths.some((pattern) =>
      parsedUrl.pathname.toLowerCase().includes(pattern.toLowerCase())
    )
  ) {
    return false;
  }

  return true;
}

async function analyzeEndpoint(
  request: TargetRequest,
  options: Required<
    Pick<
      ScanOptions,
      "tokenA" | "tokenB" | "authHeader" | "authPrefix" | "timeoutMs" | "similarityThreshold"
    >
  > & { extraSensitiveKeys: string[] }
): Promise<EndpointResult> {
  const baseline = await replayRequest(request, {
    mode: "token",
    token: options.tokenA,
    authHeader: options.authHeader,
    authPrefix: options.authPrefix,
    timeoutMs: options.timeoutMs,
  });

  const [crossUser, unauthenticated] = await Promise.all([
    replayRequest(request, {
      mode: "token",
      token: options.tokenB,
      authHeader: options.authHeader,
      authPrefix: options.authPrefix,
      timeoutMs: options.timeoutMs,
    }),
    replayRequest(request, {
      mode: "unauthenticated",
      authHeader: options.authHeader,
      authPrefix: options.authPrefix,
      timeoutMs: options.timeoutMs,
    }),
  ]);

  const findings: Finding[] = [];
  const reportedUrl = redactSensitiveUrl(request.url);

  if (isSuccessStatus(baseline.status) && hasSubstantiveBody(baseline.bodyText)) {
    let hasMissingAuth = false;

    // 1. Check for Missing Authentication (Unauthenticated Replay)
    if (isSuccessStatus(unauthenticated.status) && hasSubstantiveBody(unauthenticated.bodyText)) {
      const unauthDiff = compareResponses(baseline, unauthenticated);
      if (
        unauthDiff.totalComparableValues > 0 &&
        unauthDiff.similarity >= options.similarityThreshold
      ) {
        hasMissingAuth = true;
        findings.push({
          ruleId: "AUTHDIFF-001",
          category: "MISSING_AUTHENTICATION",
          severity: "critical",
          title: "Protected endpoint accessible without authentication",
          method: request.method,
          url: reportedUrl,
          summary: `Unauthenticated request returned HTTP ${unauthenticated.status} with ${Math.round(unauthDiff.similarity * 100)}% data similarity to User A's baseline response.`,
          evidence: {
            baselineStatus: baseline.status,
            testStatus: unauthenticated.status,
            similarity: unauthDiff.similarity,
          },
          remediation:
            "Enforce authentication middleware on this route and return HTTP 401 when credentials are missing or invalid.",
        });
      }
    }

    // 2. Check for BOLA / IDOR (Cross-User Replay), unless already flagged as Missing Auth
    if (
      !hasMissingAuth &&
      isSuccessStatus(crossUser.status) &&
      hasSubstantiveBody(crossUser.bodyText)
    ) {
      const crossDiff = compareResponses(baseline, crossUser);
      const isObjectScoped = looksObjectSpecificUrl(request.url);

      if (
        crossDiff.totalComparableValues > 0 &&
        crossDiff.similarity >= options.similarityThreshold
      ) {
        const severity: Severity = isObjectScoped ? "critical" : "high";
        findings.push({
          ruleId: isObjectScoped ? "AUTHDIFF-002" : "AUTHDIFF-004",
          category: isObjectScoped ? "BOLA_IDOR" : "POSSIBLE_BOLA_IDOR",
          severity,
          title: isObjectScoped
            ? "Broken Object Level Authorization (BOLA / IDOR)"
            : "Identical response served across distinct user identities",
          method: request.method,
          url: reportedUrl,
          summary: `User B received HTTP ${crossUser.status} with ${Math.round(crossDiff.similarity * 100)}% normalized value match to User A's response.`,
          evidence: {
            baselineStatus: baseline.status,
            testStatus: crossUser.status,
            similarity: crossDiff.similarity,
          },
          remediation:
            "Verify server-side resource ownership (e.g., `resource.ownerId === req.user.id` or database RLS policy) before returning the record, and return HTTP 403/404 on mismatch.",
        });
      }
    }

    // 3. Check for Sensitive Field Exposure in JSON payloads
    if (baseline.json !== undefined) {
      const exposedFields = detectSensitiveFields(
        baseline.json,
        options.extraSensitiveKeys
      );
      if (exposedFields.length > 0) {
        findings.push({
          ruleId: "AUTHDIFF-003",
          category: "SENSITIVE_FIELD_EXPOSURE",
          severity: "high",
          title: "Sensitive fields exposed in API response",
          method: request.method,
          url: reportedUrl,
          summary: `Baseline response includes sensitive field(s): ${exposedFields.join(", ")}.`,
          evidence: {
            baselineStatus: baseline.status,
            testStatus: baseline.status,
            exposedFields,
          },
          remediation:
            "Use an explicit response DTO / allowlist projection instead of returning raw database records, and strip secrets, hashes, and sensitive PII server-side.",
        });
      }
    }
  }

  return {
    request,
    baseline,
    crossUser,
    unauthenticated,
    findings,
  };
}

export async function runScan(
  requests: TargetRequest[],
  options: ScanOptions,
  endpointsSkipped = 0
): Promise<ScanReport> {
  const started = new Date();
  const startMs = performance.now();

  const filteredRequests: TargetRequest[] = [];
  let additionalSkipped = 0;
  for (const req of requests) {
    if (shouldScanRequest(req, options)) {
      filteredRequests.push(req);
    } else {
      additionalSkipped++;
    }
  }

  const concurrency =
    typeof options.concurrency === "number" &&
    Number.isFinite(options.concurrency) &&
    options.concurrency >= 1
      ? Math.floor(options.concurrency)
      : 4;

  const timeoutMs =
    typeof options.timeoutMs === "number" &&
    Number.isFinite(options.timeoutMs) &&
    options.timeoutMs >= 1
      ? Math.floor(options.timeoutMs)
      : 10000;

  const similarityThreshold =
    typeof options.similarityThreshold === "number" &&
    Number.isFinite(options.similarityThreshold) &&
    options.similarityThreshold >= 0 &&
    options.similarityThreshold <= 1
      ? options.similarityThreshold
      : 0.85;

  const resolved = {
    tokenA: options.tokenA,
    tokenB: options.tokenB,
    authHeader: options.authHeader ?? "Authorization",
    authPrefix: options.authPrefix ?? "Bearer ",
    timeoutMs,
    similarityThreshold,
    concurrency,
    extraSensitiveKeys: options.extraSensitiveKeys ?? [],
  };

  const results: EndpointResult[] = new Array(filteredRequests.length);
  let cursor = 0;

  async function worker(): Promise<void> {
    while (cursor < filteredRequests.length) {
      const index = cursor++;
      results[index] = await analyzeEndpoint(filteredRequests[index], resolved);
    }
  }

  const workerCount = Math.min(resolved.concurrency, Math.max(filteredRequests.length, 1));
  if (filteredRequests.length > 0) {
    await Promise.all(Array.from({ length: workerCount }, () => worker()));
  }

  const baselineFailures = results.filter(
    (r) => Boolean(r.baseline.error) || !isSuccessStatus(r.baseline.status)
  ).length;

  const findings = results.flatMap((r) => r.findings);
  const summary: Record<Severity, number> = {
    critical: 0,
    high: 0,
    medium: 0,
    low: 0,
    info: 0,
  };

  for (const f of findings) {
    summary[f.severity]++;
  }

  return {
    tool: {
      name: "authdiff",
      version: TOOL_VERSION,
    },
    startedAt: started.toISOString(),
    finishedAt: new Date().toISOString(),
    durationMs: Math.round(performance.now() - startMs),
    endpointsScanned: filteredRequests.length,
    endpointsSkipped: endpointsSkipped + additionalSkipped,
    baselineFailures,
    summary,
    findings,
    results,
  };
}
