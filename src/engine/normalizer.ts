const VOLATILE_KEYS = new Set([
  "timestamp",
  "createdat",
  "updatedat",
  "lastseen",
  "requestid",
  "reqid",
  "traceid",
  "correlationid",
  "spanid",
  "nonce",
  "csrf",
  "csrftoken",
  "iat",
  "exp",
  "jti",
  "etag",
  "servertime",
  "durationms",
]);

function isPlainObject(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

/**
 * Recursively strips volatile keys (timestamps, trace IDs, nonces) so
 * behavioral response comparison is immune to per-request noise.
 */
export function normalizeValue(value: unknown): unknown {
  if (Array.isArray(value)) {
    return value.map((item) => normalizeValue(item));
  }

  if (isPlainObject(value)) {
    const normalized: Record<string, unknown> = {};
    const keys = Object.keys(value).sort();
    for (const key of keys) {
      const compactKey = key.toLowerCase().replace(/[_-]/g, "");
      if (VOLATILE_KEYS.has(compactKey)) {
        continue;
      }
      normalized[key] = normalizeValue(value[key]);
    }
    return normalized;
  }

  return value;
}

/**
 * Flattens a JSON structure into dot-path primitive pairs for semantic comparison.
 */
export function flattenPrimitives(
  value: unknown,
  prefix = "",
  out: Map<string, string> = new Map()
): Map<string, string> {
  if (Array.isArray(value)) {
    value.forEach((item, idx) => {
      const next = prefix ? `${prefix}[${idx}]` : `[${idx}]`;
      flattenPrimitives(item, next, out);
    });
    return out;
  }

  if (isPlainObject(value)) {
    for (const [k, v] of Object.entries(value)) {
      const next = prefix ? `${prefix}.${k}` : k;
      flattenPrimitives(v, next, out);
    }
    return out;
  }

  out.set(prefix || "$root", String(value));
  return out;
}
