import type { ReplayResponse, TargetRequest } from "../types.js";

export interface ReplayAuthConfig {
  mode: "token" | "unauthenticated";
  token?: string;
  authHeader: string;
  authPrefix: string;
  timeoutMs: number;
}

function tryParseJson(text: string): unknown | undefined {
  const trimmed = text.trim();
  if (!trimmed || (!trimmed.startsWith("{") && !trimmed.startsWith("["))) {
    return undefined;
  }
  try {
    return JSON.parse(trimmed);
  } catch {
    return undefined;
  }
}

const STRIPPED_AUTH_HEADERS = new Set([
  "authorization",
  "proxy-authorization",
  "cookie",
  "x-api-key",
  "x-auth-token",
  "x-access-token",
  "x-session-id",
  "x-session-token",
]);

function formatAuthHeaderValue(prefix: string, token: string): string {
  if (!prefix) return token;
  if (token.toLowerCase().startsWith(prefix.toLowerCase())) {
    return token;
  }
  return `${prefix}${token}`;
}

export async function replayRequest(
  request: TargetRequest,
  auth: ReplayAuthConfig
): Promise<ReplayResponse> {
  const headers: Record<string, string> = {};

  for (const [k, v] of Object.entries(request.headers)) {
    const lower = k.toLowerCase();
    if (lower === auth.authHeader.toLowerCase() || STRIPPED_AUTH_HEADERS.has(lower)) {
      continue;
    }
    headers[k] = v;
  }

  if (auth.mode === "token" && auth.token) {
    headers[auth.authHeader] = formatAuthHeaderValue(auth.authPrefix, auth.token);
  }

  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), auth.timeoutMs);
  const start = performance.now();

  try {
    const res = await fetch(request.url, {
      method: request.method,
      headers,
      body:
        request.method !== "GET" && request.method !== "HEAD"
          ? request.body
          : undefined,
      redirect: "manual",
      signal: controller.signal,
    });

    const bodyText = await res.text();
    const resHeaders: Record<string, string> = {};
    res.headers.forEach((value, key) => {
      resHeaders[key] = value;
    });

    return {
      status: res.status,
      headers: resHeaders,
      bodyText,
      json: tryParseJson(bodyText),
      durationMs: Math.round(performance.now() - start),
    };
  } catch (err) {
    return {
      status: 0,
      headers: {},
      bodyText: "",
      durationMs: Math.round(performance.now() - start),
      error: err instanceof Error ? err.message : String(err),
    };
  } finally {
    clearTimeout(timer);
  }
}
