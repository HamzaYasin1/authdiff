#!/usr/bin/env node
/**
 * Local intentionally vulnerable demo API for testing `authdiff`.
 * Run with: npm run demo:server
 */
import http from "node:http";

const PORT = Number(process.env.PORT ?? 4040);

const USERS = {
  "Bearer demo-token-alice": { id: "usr_alice", name: "Alice", role: "user" },
  "Bearer demo-token-bob": { id: "usr_bob", name: "Bob", role: "user" },
};

const INVOICES = {
  "inv_1001": {
    id: "inv_1001",
    ownerId: "usr_alice",
    amount: 4250,
    currency: "USD",
    iban: "PK36SCBL0000001123456702",
  },
};

function sendJson(res, status, data) {
  res.writeHead(status, { "Content-Type": "application/json" });
  res.end(JSON.stringify({ ...data, timestamp: new Date().toISOString() }));
}

const server = http.createServer((req, res) => {
  const auth = req.headers["authorization"] ?? "";
  const user = USERS[auth];
  const url = new URL(req.url ?? "/", `http://127.0.0.1:${PORT}`);

  // 1. VULNERABLE (BOLA / IDOR): checks login, forgets ownership check!
  if (url.pathname === "/api/invoices/inv_1001") {
    if (!user) return sendJson(res, 401, { error: "Unauthorized" });
    return sendJson(res, 200, INVOICES["inv_1001"]);
  }

  // 2. VULNERABLE (Missing Authentication): no auth check at all!
  if (url.pathname === "/api/admin/export-ledger") {
    return sendJson(res, 200, {
      records: [
        { accountId: "acc_991", balance: 98000, status: "active" },
        { accountId: "acc_992", balance: 14500, status: "active" },
      ],
    });
  }

  // 3. VULNERABLE (Sensitive Field Leak): returns passwordHash & apiKey
  if (url.pathname === "/api/me") {
    if (!user) return sendJson(res, 401, { error: "Unauthorized" });
    return sendJson(res, 200, {
      id: user.id,
      name: user.name,
      passwordHash: "$2b$10$examplehashvalue",
      apiKey: "demo_api_key_99887766",
    });
  }

  // 4. SECURE: enforces both auth and ownership check
  if (url.pathname === "/api/secure/invoices/inv_1001") {
    if (!user) return sendJson(res, 401, { error: "Unauthorized" });
    const inv = INVOICES["inv_1001"];
    if (inv.ownerId !== user.id) {
      return sendJson(res, 403, { error: "Forbidden" });
    }
    return sendJson(res, 200, { id: inv.id, amount: inv.amount, currency: inv.currency });
  }

  sendJson(res, 404, { error: "Not found" });
});

server.listen(PORT, "127.0.0.1", () => {
  console.log(`AuthDiff vulnerable demo server listening on http://127.0.0.1:${PORT}`);
});
