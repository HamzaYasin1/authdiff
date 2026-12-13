import { readFile } from "node:fs/promises";
import type { TargetRequest } from "../types.js";
import type { ParseFilterOptions } from "./har.js";

export interface ManifestEntry {
  method?: string;
  url: string;
  headers?: Record<string, string>;
  body?: unknown;
}

export interface ManifestDocument {
  baseUrl?: string;
  endpoints: ManifestEntry[];
}

const SKIP_HEADERS = new Set([
  "host",
  "content-length",
  "connection",
  "accept-encoding",
]);

export function parseManifestObject(
  doc: ManifestDocument,
  options: ParseFilterOptions = {}
): { requests: TargetRequest[]; skipped: number } {
  if (!doc || !Array.isArray(doc.endpoints)) {
    throw new Error("Invalid manifest format: expected an object with an `endpoints` array.");
  }

  const seen = new Set<string>();
  const requests: TargetRequest[] = [];
  let skipped = 0;

  for (const item of doc.endpoints) {
    if (!item?.url) {
      skipped++;
      continue;
    }

    const method = (item.method ?? "GET").toUpperCase();
    if (method === "OPTIONS") {
      skipped++;
      continue;
    }

    if (!options.allowMutations && method !== "GET" && method !== "HEAD") {
      skipped++;
      continue;
    }

    let parsedUrl: URL;
    try {
      parsedUrl = doc.baseUrl
        ? new URL(item.url, doc.baseUrl)
        : new URL(item.url);
    } catch {
      skipped++;
      continue;
    }

    if (parsedUrl.protocol !== "http:" && parsedUrl.protocol !== "https:") {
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

    const body =
      item.body === undefined
        ? undefined
        : typeof item.body === "string"
          ? item.body
          : JSON.stringify(item.body);

    const dedupeKey = `${method} ${parsedUrl.origin}${parsedUrl.pathname}${parsedUrl.search}\0${body ?? ""}`;
    if (seen.has(dedupeKey)) {
      continue;
    }
    seen.add(dedupeKey);

    const headers: Record<string, string> = {};
    for (const [k, v] of Object.entries(item.headers ?? {})) {
      if (SKIP_HEADERS.has(k.toLowerCase())) continue;
      headers[k] = v;
    }

    requests.push({
      id: `manifest-${requests.length + 1}`,
      method,
      url: parsedUrl.toString(),
      headers,
      body,
    });
  }

  return { requests, skipped };
}

export async function parseManifestFile(
  filePath: string,
  options: ParseFilterOptions = {}
): Promise<{ requests: TargetRequest[]; skipped: number }> {
  const raw = await readFile(filePath, "utf8");
  const parsed = JSON.parse(raw) as ManifestDocument;
  return parseManifestObject(parsed, options);
}
