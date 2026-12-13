import test from "node:test";
import assert from "node:assert/strict";
import { compareResponses, detectSensitiveFields } from "../src/engine/diff.js";

test("compareResponses ignores volatile fields like timestamp and requestId", () => {
  const baseline = {
    status: 200,
    headers: {},
    bodyText: "",
    json: { id: "inv_1", amount: 500, timestamp: "2026-12-13T10:00:00Z", requestId: "aaa" },
    durationMs: 10,
  };
  const crossUser = {
    status: 200,
    headers: {},
    bodyText: "",
    json: { id: "inv_1", amount: 500, timestamp: "2026-12-13T10:00:05Z", requestId: "bbb" },
    durationMs: 12,
  };

  const diff = compareResponses(baseline, crossUser);
  assert.equal(diff.similarity, 1);
  assert.equal(diff.totalComparableValues, 2);
});

test("compareResponses returns similarity 0 for volatile-only or empty-collection JSON payloads", () => {
  const volatileOnlyA = {
    status: 200,
    headers: {},
    bodyText: '{"timestamp":"2026-01-01","requestId":"a"}',
    json: { timestamp: "2026-01-01", requestId: "a" },
    durationMs: 5,
  };
  const volatileOnlyB = {
    status: 200,
    headers: {},
    bodyText: '{"timestamp":"2026-01-02","requestId":"b"}',
    json: { timestamp: "2026-01-02", requestId: "b" },
    durationMs: 5,
  };

  const volatileDiff = compareResponses(volatileOnlyA, volatileOnlyB);
  assert.equal(volatileDiff.totalComparableValues, 0);
  assert.equal(volatileDiff.similarity, 0);

  const emptyListA = {
    status: 200,
    headers: {},
    bodyText: '{"items":[]}',
    json: { items: [] },
    durationMs: 5,
  };
  const emptyListB = {
    status: 200,
    headers: {},
    bodyText: '{"items":[]}',
    json: { items: [] },
    durationMs: 5,
  };

  const emptyListDiff = compareResponses(emptyListA, emptyListB);
  assert.equal(emptyListDiff.totalComparableValues, 0);
  assert.equal(emptyListDiff.similarity, 0);
});

test("compareResponses computes Jaccard similarity for non-JSON responses", () => {
  const a = { status: 200, headers: {}, bodyText: "hello world invoice 100", durationMs: 5 };
  const b = { status: 200, headers: {}, bodyText: "hello world invoice 200", durationMs: 5 };
  const diff = compareResponses(a, b);
  assert.equal(diff.similarity, 0.6);
});

test("detectSensitiveFields catches secrets while ignoring benign metadata/booleans and escaping extraKeys", () => {
  const exposed = detectSensitiveFields(
    {
      user: {
        name: "Alice",
        passwordHash: "hash123",
        hasPassword: true,
        passwordChangedAt: "2026-01-01T00:00:00Z",
        passwordResetRequired: false,
        passportCountry: "US",
        profile: { cnic: "35202-1234567-1" },
      },
      apiKey: "demo_api_key_123",
      emptySecret: "",
      secrets: [],
      customField: "top-secret-value",
    },
    ["custom[Field]", "customField"]
  );

  assert.deepEqual(exposed, [
    "apiKey",
    "customField",
    "user.passwordHash",
    "user.profile.cnic",
  ]);
});
