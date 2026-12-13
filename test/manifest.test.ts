import test from "node:test";
import assert from "node:assert/strict";
import { parseManifestObject } from "../src/parsers/manifest.js";

test("parseManifestObject resolves baseUrl, filters ignorePaths/includeHosts/OPTIONS/mutations, and dedupes", () => {
  const result = parseManifestObject(
    {
      baseUrl: "https://api.example.com",
      endpoints: [
        {
          method: "GET",
          url: "/api/invoices/inv_1",
          headers: { Accept: "application/json", Host: "spoofed.local" },
        },
        { method: "GET", url: "/api/invoices/inv_1" },
        { method: "GET", url: "/internal/health" },
        { method: "OPTIONS", url: "/api/invoices/inv_1" },
        { method: "DELETE", url: "/api/invoices/inv_1" },
        { method: "GET", url: "https://other.example.com/api/invoices/inv_1" },
        { method: "GET", url: "javascript:alert(1)" },
      ],
    },
    {
      includeHosts: ["api.example.com"],
      ignorePaths: ["/health"],
      allowMutations: false,
    }
  );

  assert.equal(result.requests.length, 1);
  assert.equal(result.requests[0].url, "https://api.example.com/api/invoices/inv_1");
  assert.deepEqual(result.requests[0].headers, { Accept: "application/json" });
  assert.equal(result.skipped, 5);
});

test("parseManifestObject serializes JSON bodies when allowMutations is enabled", () => {
  const result = parseManifestObject(
    {
      baseUrl: "https://api.example.com",
      endpoints: [{ method: "POST", url: "/api/items", body: { name: "widget" } }],
    },
    { allowMutations: true }
  );

  assert.equal(result.requests.length, 1);
  assert.equal(result.requests[0].body, '{"name":"widget"}');
});

test("parseManifestObject throws on invalid manifest", () => {
  assert.throws(
    () => parseManifestObject({} as unknown as { endpoints: [] }),
    /Invalid manifest format/
  );
});
