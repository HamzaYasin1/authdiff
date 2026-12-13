import { readFile } from "node:fs/promises";
import type { TargetRequest } from "../types.js";

interface HarHeader {
  name: string;
  value: string;
}

interface HarEntry {
  request?: {
    method?: string;
    url?: string;
    headers?: HarHeader[];
    postData?: {
      text?: string;
    };
  };
  response?: {
    status?: number;
    content?: {
      mimeType?: string;
    };
  };
}

interface HarDocument {
  log?: {
    entries?: HarEntry[];
  };
}

const STATIC_ASSET_EXTENSIONS = new Set([
  ".js",
  ".mjs",
  ".css",
  ".map",
  ".png",
  ".jpg",
  ".jpeg",
  ".gif",
  ".svg",
  ".ico",
  ".webp",
  ".woff",
  ".woff2",
  ".ttf",
  ".eot",
  ".mp4",
  ".webm",
  ".pdf",
]);

const SKIP_HEADERS = new Set([
  "host",
  "content-length",
  "connection",
  "accept-encoding",
  "cookie",
  "authorization",
  "proxy-authorization",
  "x-api-key",
  "x-auth-token",
  "x-access-token",
  "x-session-id",
  "x-session-token",
  "x-csrf-token",
  "x-xsrf-token",
]);

export interface ParseFilterOptions {
  includeHosts?: string[];
  ignorePaths?: string[];
  allowMutations?: boolean;
}

function isStaticAsset(urlObj: URL): boolean {
  const path = urlObj.pathname.toLowerCase();
  for (const ext of STATIC_ASSET_EXTENSIONS) {
    if (path.endsWith(ext)) {
      return true;
    }
  }
  return false;
}

function isSafeMethod(method: string): boolean {
  const upper = method.toUpperCase();
  return upper === "GET" || upper === "HEAD";
}

export function parseHarObject(
  har: HarDocument,
  options: ParseFilterOptions = {}
): { requests: TargetRequest[]; skipped: number } {
  const entries = har?.log?.entries;
  if (!Array.isArray(entries)) {
    throw new Error("Invalid HAR format: missing log.entries array.");
  }

  const seen = new Set<string>();
  const requests: TargetRequest[] = [];
  let skipped = 0;

  for (const entry of entries) {
    const req = entry.request;
    if (!req?.url || !req.method) {
      skipped++;
      continue;
    }

    const method = req.method.toUpperCase();
    if (method === "OPTIONS") {
      skipped++;
      continue;
    }

    if (!options.allowMutations && !isSafeMethod(method)) {
      skipped++;
      continue;
    }

    let parsedUrl: URL;
    try {
      parsedUrl = new URL(req.url);
    } catch {
      skipped++;
      continue;
    }

    if (parsedUrl.protocol !== "http:" && parsedUrl.protocol !== "https:") {
      skipped++;
      continue;
    }

    if (isStaticAsset(parsedUrl)) {
      skipped++;
      continue;
    }

    if (
      options.includeHosts &&
      options.includeHosts.length > 0 &&
      !options.includeHosts.some((host) =>
        parsedUrl.host.toLowerCase().includes(host.toLowerCase())
      )
    ) {
      skipped++;
      continue;
    }

    if (
      options.ignorePaths &&
      options.ignorePaths.some((pattern) =>
        parsedUrl.pathname.toLowerCase().includes(pattern.toLowerCase())
      )
    ) {
      skipped++;
      continue;
    }

    const dedupeKey = `${method} ${parsedUrl.origin}${parsedUrl.pathname}${parsedUrl.search}\0${req.postData?.text ?? ""}`;
    if (seen.has(dedupeKey)) {
      continue;
    }
    seen.add(dedupeKey);

    const headers: Record<string, string> = {};
    for (const h of req.headers ?? []) {
      if (!h.name || h.name.startsWith(":")) continue;
      if (SKIP_HEADERS.has(h.name.toLowerCase())) continue;
      headers[h.name] = h.value;
    }

    requests.push({
      id: `har-${requests.length + 1}`,
      method,
      url: parsedUrl.toString(),
      headers,
      body: req.postData?.text,
    });
  }

  return { requests, skipped };
}

export async function parseHarFile(
  filePath: string,
  options: ParseFilterOptions = {}
): Promise<{ requests: TargetRequest[]; skipped: number }> {
  const raw = await readFile(filePath, "utf8");
  const parsed = JSON.parse(raw) as HarDocument;
  return parseHarObject(parsed, options);
}
