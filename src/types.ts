export type Severity = "critical" | "high" | "medium" | "low" | "info";

export type FindingCategory =
  | "MISSING_AUTHENTICATION"
  | "BOLA_IDOR"
  | "POSSIBLE_BOLA_IDOR"
  | "SENSITIVE_FIELD_EXPOSURE";

export type OutputFormat = "console" | "json" | "markdown" | "sarif";

export interface TargetRequest {
  id: string;
  method: string;
  url: string;
  headers: Record<string, string>;
  body?: string;
}

export interface ReplayResponse {
  status: number;
  headers: Record<string, string>;
  bodyText: string;
  json?: unknown;
  durationMs: number;
  error?: string;
}

export interface DiffMetrics {
  baselineStatus: number;
  comparisonStatus: number;
  similarity: number;
  sharedKeys: string[];
  matchingValuesCount: number;
  totalComparableValues: number;
}

export interface Finding {
  ruleId: string;
  category: FindingCategory;
  severity: Severity;
  title: string;
  method: string;
  url: string;
  summary: string;
  evidence: {
    baselineStatus: number;
    testStatus: number;
    similarity?: number;
    exposedFields?: string[];
  };
  remediation: string;
}

export interface EndpointResult {
  request: TargetRequest;
  baseline: ReplayResponse;
  crossUser: ReplayResponse;
  unauthenticated: ReplayResponse;
  findings: Finding[];
}

export interface ScanOptions {
  tokenA: string;
  tokenB: string;
  authHeader?: string;
  authPrefix?: string;
  allowMutations?: boolean;
  concurrency?: number;
  timeoutMs?: number;
  similarityThreshold?: number;
  includeHosts?: string[];
  ignorePaths?: string[];
  extraSensitiveKeys?: string[];
}

export interface ScanReport {
  tool: {
    name: string;
    version: string;
  };
  startedAt: string;
  finishedAt: string;
  durationMs: number;
  endpointsScanned: number;
  endpointsSkipped: number;
  baselineFailures: number;
  summary: Record<Severity, number>;
  findings: Finding[];
  results: EndpointResult[];
}
