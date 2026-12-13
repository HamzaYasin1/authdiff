import type { DiffMetrics, ReplayResponse } from "../types.js";
import { flattenPrimitives, normalizeValue } from "./normalizer.js";

const DEFAULT_SENSITIVE_KEY_PATTERNS: RegExp[] = [
  /pass(word|wd|hash)/i,
  /secret/i,
  /api[_-]?key/i,
  /private[_-]?key/i,
  /access[_-]?token/i,
  /refresh[_-]?token/i,
  /session[_-]?token/i,
  /credit[_-]?card|card[_-]?number|cvv/i,
  /\bssn\b|social[_-]?security/i,
  /\bcnic\b|national[_-]?id|passport/i,
  /iban|routing[_-]?number|account[_-]?pin/i,
];

/**
 * Metadata and boolean-flag key patterns that commonly contain words like
 * "password" or "secret" without actually exposing a secret value.
 */
const BENIGN_KEY_PATTERN =
  /^(?:has|is|can|should|allow|require|enable)(?:[A-Z]|[_-])|(?:[_-](?:at|date|time|count|length|policy|hint|question|country|type|status|required|enabled|expired|valid|verified|set)|(?<=[a-z])(?:At|Date|Time|Count|Length|Policy|Hint|Question|Country|Type|Status|Required|Enabled|Expired|Valid|Verified|Set))$/;

function escapeRegex(value: string): string {
  return value.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
}

function hasSensitiveValue(val: unknown): boolean {
  if (val === null || val === undefined || typeof val === "boolean") {
    return false;
  }
  if (typeof val === "string") {
    return val.trim() !== "";
  }
  if (Array.isArray(val)) {
    return val.length > 0;
  }
  if (typeof val === "object") {
    return Object.keys(val).length > 0;
  }
  return true;
}

export function isSuccessStatus(status: number): boolean {
  return status >= 200 && status < 300;
}

export function isAuthDeniedStatus(status: number): boolean {
  return status === 401 || status === 403 || status === 404;
}

/**
 * Computes semantic similarity (0.0 to 1.0) between two HTTP responses.
 * Uses normalized JSON leaf-value overlap when both responses are JSON,
 * and falls back to token-set Jaccard similarity for non-JSON payloads.
 */
export function compareResponses(
  baseline: ReplayResponse,
  comparison: ReplayResponse
): DiffMetrics {
  if (baseline.json !== undefined && comparison.json !== undefined) {
    const normA = normalizeValue(baseline.json);
    const normB = normalizeValue(comparison.json);

    const flatA = flattenPrimitives(normA);
    const flatB = flattenPrimitives(normB);

    const sharedKeys: string[] = [];
    let matchingValuesCount = 0;

    for (const [key, valA] of flatA.entries()) {
      if (flatB.has(key)) {
        sharedKeys.push(key);
        if (flatB.get(key) === valA) {
          matchingValuesCount++;
        }
      }
    }

    const totalComparableValues = Math.max(flatA.size, flatB.size);
    const similarity =
      totalComparableValues === 0
        ? 0
        : Number((matchingValuesCount / totalComparableValues).toFixed(3));

    return {
      baselineStatus: baseline.status,
      comparisonStatus: comparison.status,
      similarity,
      sharedKeys,
      matchingValuesCount,
      totalComparableValues,
    };
  }

  const tokensA = new Set(baseline.bodyText.trim().split(/\s+/).filter(Boolean));
  const tokensB = new Set(comparison.bodyText.trim().split(/\s+/).filter(Boolean));

  if (tokensA.size === 0 && tokensB.size === 0) {
    return {
      baselineStatus: baseline.status,
      comparisonStatus: comparison.status,
      similarity: 0,
      sharedKeys: [],
      matchingValuesCount: 0,
      totalComparableValues: 0,
    };
  }

  let intersection = 0;
  for (const t of tokensA) {
    if (tokensB.has(t)) intersection++;
  }
  const union = new Set([...tokensA, ...tokensB]).size;

  return {
    baselineStatus: baseline.status,
    comparisonStatus: comparison.status,
    similarity: Number((intersection / Math.max(union, 1)).toFixed(3)),
    sharedKeys: [],
    matchingValuesCount: intersection,
    totalComparableValues: union,
  };
}

/**
 * Walks a JSON payload and returns dot-paths of keys matching sensitive patterns
 * with non-empty values.
 */
export function detectSensitiveFields(
  payload: unknown,
  extraKeys: string[] = []
): string[] {
  const extraRegexes = extraKeys
    .filter((k) => k.trim() !== "")
    .map((k) => new RegExp(escapeRegex(k), "i"));
  const exposed = new Set<string>();

  function walk(node: unknown, path: string): void {
    if (Array.isArray(node)) {
      node.forEach((item, idx) => walk(item, `${path}[${idx}]`));
      return;
    }

    if (typeof node === "object" && node !== null) {
      for (const [key, val] of Object.entries(node)) {
        const nextPath = path ? `${path}.${key}` : key;
        const matchesDefault =
          DEFAULT_SENSITIVE_KEY_PATTERNS.some((re) => re.test(key)) &&
          !BENIGN_KEY_PATTERN.test(key);
        const matchesExtra = extraRegexes.some((re) => re.test(key));

        if ((matchesDefault || matchesExtra) && hasSensitiveValue(val)) {
          exposed.add(nextPath);
        }
        walk(val, nextPath);
      }
    }
  }

  walk(payload, "");
  return Array.from(exposed).sort();
}
