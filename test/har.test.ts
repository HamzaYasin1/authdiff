import test from "node:test";
import assert from "node:assert/strict";
import { parseHarObject } from "../src/parsers/har.js";

test("parseHarObject filters static assets, OPTIONS, and mutating methods by default", () => {
  const result = parseHarObject({
    log: {
      entries: [
        { request: { method: "GET", url: "https://api.example.com/bundle.js", headers: [] } },
        { request: { method: "OPTIONS", url: "https://api.example.com/api/orders/1", headers: [] } },
        { request: { method: "DELETE", url: "https://api.example.com/api/orders/1", headers: [] } },
        { request: { method: "GET", url: "https://api.example.com/api/orders/1", headers: [] } },
      ],
    },
  });

  assert.equal(result.requests.length, 1);
  assert.equal(result.requests[0].url, "https://api.example.com/api/orders/1");
  assert.equal(result.skipped, 3);
});

test("parseHarObject applies includeHosts, ignorePaths, allowMutations, dedupe, and strips auth headers", () => {
  const result = parseHarObject(
    {
      log: {
        entries: [
          {
            request: {
              method: "GET",
              url: "https://api.example.com/api/orders/1",
              headers: [
                { name: "Accept", value: "application/json" },
                { name: "Authorization", value: "Bearer secret" },
                { name: "X-API-Key", value: "secret-api-key" },
                { name: "Cookie", value: "sid=123" },
                { name: ":path", value: "/api/orders/1" },
              ],
            },
          },
          {
            request: {
              method: "GET",
              url: "https://api.example.com/api/orders/1",
              headers: [],
            },
          },
          {
            request: {
              method: "GET",
              url: "https://api.example.com/healthz",
              headers: [],
            },
          },
          {
            request: {
              method: "GET",
              url: "https://other.example.com/api/orders/1",
              headers: [],
            },
          },
          {
            request: {
              method: "POST",
              url: "https://api.example.com/api/orders",
              headers: [{ name: "Content-Type", value: "application/json" }],
              postData: { text: '{"item":"a"}' },
            },
          },
          {
            request: {
              method: "POST",
              url: "https://api.example.com/api/orders",
              headers: [{ name: "Content-Type", value: "application/json" }],
              postData: { text: '{"item":"b"}' },
            },
          },
        ],
      },
    },
    {
      includeHosts: ["api.example.com"],
      ignorePaths: ["/healthz"],
      allowMutations: true,
    }
  );

  assert.equal(result.requests.length, 3);
  assert.deepEqual(result.requests[0].headers, { Accept: "application/json" });
  assert.equal(result.skipped, 2);
});

test("parseHarObject throws on invalid HAR structure", () => {
  assert.throws(() => parseHarObject({}), /Invalid HAR format/);
});
