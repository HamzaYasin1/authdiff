<p align="center">
  <img src="https://raw.githubusercontent.com/HamzaYasin1/authdiff/main/assets/logo.png" alt="authdiff" width="420" />
</p>

<p align="center">
  <strong>Catch BOLA/IDOR, missing auth, and leaked API fields in 10 seconds by replaying Chrome <code>.har</code> files across two users.</strong>
</p>

<p align="center">
  <a href="https://www.npmjs.com/package/authdiff"><img src="https://img.shields.io/npm/v/authdiff?color=cb3837&logo=npm" alt="npm version" /></a>
  <a href="https://github.com/HamzaYasin1/authdiff/actions/workflows/ci.yml"><img src="https://github.com/HamzaYasin1/authdiff/actions/workflows/ci.yml/badge.svg" alt="CI" /></a>
  <a href="https://www.npmjs.com/package/authdiff?activeTab=dependencies"><img src="https://img.shields.io/badge/dependencies-0-brightgreen" alt="Zero Dependencies" /></a>
  <a href="https://nodejs.org"><img src="https://img.shields.io/badge/node-%3E%3D18.17-339933?logo=node.js&logoColor=white" alt="Node >=18.17" /></a>
  <a href="https://github.com/HamzaYasin1/authdiff/blob/main/LICENSE"><img src="https://img.shields.io/badge/license-MIT-blue.svg" alt="License: MIT" /></a>
</p>

<p align="center">
  <a href="https://www.producthunt.com/products/authdiff?embed=true&amp;utm_source=badge-featured&amp;utm_medium=badge&amp;utm_campaign=badge-authdiff" target="_blank" rel="noopener noreferrer"><img src="https://api.producthunt.com/widgets/embed-image/v1/featured.svg?post_id=1359506&amp;theme=dark&amp;t=1797270892929" alt="authdiff - Zero-dependency CLI to catch BOLA/IDOR from Chrome HAR files | Product Hunt" width="250" height="54" /></a>
</p>

```bash
# Try it right now against the built-in vulnerable API (zero setup):
npx authdiff demo
```

![authdiff demo](https://raw.githubusercontent.com/HamzaYasin1/authdiff/main/assets/demo.gif)

*10-second demo scanning the built-in vulnerable API server ([HD MP4](https://github.com/HamzaYasin1/authdiff/blob/main/assets/demo.mp4)).*

---

## Why `authdiff`?

Static code scanners and linters check syntax—they **cannot** tell whether your running API actually enforces who is allowed to see what.

One of the most common, high-impact bugs in modern web apps (OWASP API #1: **BOLA / IDOR**) happens when an endpoint checks *"is the user logged in?"* (`401` works) but forgets *"does this user own this record?"* (`User B` can still read `User A`'s invoices, orders, or profile). Just as often, an internal route ships without auth middleware, or a serializer accidentally dumps raw database columns (`passwordHash`, `apiKey`, `refreshToken`, PII) into a JSON response.

`authdiff` catches these runtime authorization bugs in seconds by replaying real API requests across **3 identities** and comparing normalized responses:

1. **User A (Baseline Owner)** — establishes the expected authorized response.
2. **User B (Cross-User Replay)** — tests whether another authenticated user can access User A's data.
3. **Unauthenticated (No Auth)** — tests whether the endpoint leaks data when credentials are stripped.

### What it detects

| Rule ID | Category | Severity | What it catches |
| :--- | :--- | :--- | :--- |
| `AUTHDIFF-001` | `MISSING_AUTHENTICATION` | Critical | Endpoint returns User A's data even with no auth header/cookie. |
| `AUTHDIFF-002` | `BOLA_IDOR` | Critical | Object-scoped URL (e.g. `/invoices/inv_1001`, `?orderId=42`) returns User A's data to User B. |
| `AUTHDIFF-004` | `POSSIBLE_BOLA_IDOR` | High | Non-ID endpoint returns an identical response across distinct user identities. |
| `AUTHDIFF-003` | `SENSITIVE_FIELD_EXPOSURE` | High | JSON response exposes sensitive keys (`passwordHash`, `apiKey`, `secret`, `refreshToken`, `privateKey`, `ssn`, `iban`, `cnic`, etc.). |

### How does it compare?

| Capability | Static Scanners (SAST) | Burp Suite + Autorize | `authdiff` |
| :--- | :---: | :---: | :---: |
| Tests live runtime authorization | No | Yes | **Yes** |
| Zero proxy / JVM / GUI setup | Yes | No | **Yes (`npx authdiff`)** |
| Replays Chrome DevTools `.har` directly | No | Manual | **Yes** |
| Volatile-field JSON normalization (`timestamp`, `requestId`) | N/A | Manual rules | **Built-in** |
| Machine-readable Markdown / JSON / SARIF | Yes | Limited | **Built-in** |
| Runtime dependencies | Heavy | JVM + Extensions | **0** |

---

## Who is this for?

- **Backend & Full-Stack Developers / Indie Builders:** Shipping fast (or building with AI code generators) and want a 30-second sanity check on local or staging environments to verify tenant and user isolation before launching.
- **AppSec & QA Engineers:** Need a lightweight, zero-dependency CLI to regression-test access controls across roles and tenants without setting up heavy proxy suites.
- **Authorized Pentesters & Bug Bounty Hunters:** Want a fast, scriptable terminal workflow to replay Chrome `.har` captures under a second user's session without manual proxy setup.

---

## Features

- **Zero runtime dependencies** — built solely on Node.js 18+ built-ins (`fetch`, `node:util`, strict TypeScript).
- **Chrome DevTools `.har` Support** — export a `.har` from the Network tab, pass two test tokens, and scan immediately.
- **JSON Manifest Support** — maintain a repeatable list of critical endpoints for pre-release checks.
- **Smart Noise & Volatile-Field Filtering** — skips static assets (`.js`, `.css`, images, fonts), ignores empty/volatile-only payloads, and strips per-request noise (`timestamp`, `requestId`, `traceId`, `iat`, `exp`, `nonce`) before diffing JSON.
- **Safe by Default** — replays only `GET`/`HEAD` unless `--allow-mutations` is explicitly passed, so you won't accidentally mutate or delete staging data.
- **Credential Hygiene** — strips captured auth/session headers before replaying across identities and redacts sensitive query parameters (`token`, `api_key`, etc.) from generated reports.
- **Multiple Output Reporters** — `console`, `json`, `markdown`, and `sarif` (SARIF 2.1.0), with configurable exit codes via `--fail-on`.

---

## Quickstart

### Try the Built-in Vulnerable Demo (Zero Setup)

Run the self-contained demo—it starts a temporary local API with intentional BOLA/IDOR, Missing Auth, Sensitive Field Leak, and Secure routes, scans it, and prints the report:

```bash
npx authdiff demo
```

Or install globally:

```bash
npm install -g authdiff
authdiff demo
```

---

## How to Use It on Your Own App

### Workflow 1: Ad-hoc Scan from Chrome DevTools (`.har`) — Zero Config

Best when you want to test an app quickly without writing a list of routes:

1. Log in as **User A** in Chrome on your local or staging environment.
2. Open **DevTools → Network**, click through protected screens (invoices, orders, profile, admin panels), then right-click in the request list → **Save all as HAR with content**.
3. Copy a valid token (or session cookie) for **User A** and **User B**.
4. Run `authdiff`:

```bash
npx authdiff scan \
  --har ./session-user-a.har \
  --token-a "$USER_A_TOKEN" \
  --token-b "$USER_B_TOKEN" \
  --include-host "api.myapp.local" \
  --ignore-path "/public" \
  --format markdown \
  --output authdiff-report.md \
  --fail-on high
```

> **Tip (Cookie or custom header auth):** Pass `--auth-header Cookie --auth-prefix ""` with `--token-a "session=alice_cookie"` and `--token-b "session=bob_cookie"`.
>
> **Tip (Intentionally public routes):** Exclude intentionally public endpoints (such as `/public`, `/health`, or `/pricing`) with repeatable `--ignore-path` flags so they aren't flagged as missing auth.

### Workflow 2: Repeatable Pre-Release Scan from a JSON Manifest

Best when you want a deterministic check against your most sensitive endpoints before every release:

1. Create a manifest file (see [examples/authdiff.config.json](https://github.com/HamzaYasin1/authdiff/blob/main/examples/authdiff.config.json)):

```json
{
  "baseUrl": "http://127.0.0.1:4040",
  "endpoints": [
    { "method": "GET", "url": "/api/invoices/inv_1001" },
    { "method": "GET", "url": "/api/admin/export-ledger" },
    { "method": "GET", "url": "/api/me" }
  ]
}
```

2. Run:

```bash
npx authdiff scan \
  --manifest ./authdiff.config.json \
  --token-a "$USER_A_TOKEN" \
  --token-b "$USER_B_TOKEN" \
  --format console
```

### Running from Source

```bash
git clone https://github.com/HamzaYasin1/authdiff.git
cd authdiff
npm install
npm run build
node dist/cli.js demo
```

---

## CLI Options

| Flag | Description | Default |
| :--- | :--- | :--- |
| `--har <path>` | Path to a HAR 1.2 capture file | — |
| `--manifest <path>` | Path to a JSON request manifest | — |
| `--token-a <token>` | Auth credential for User A (baseline) | Required |
| `--token-b <token>` | Auth credential for User B (cross-user) | Required |
| `--auth-header <name>` | Header used to inject auth | `Authorization` |
| `--auth-prefix <prefix>` | Prefix before token (`Bearer `, empty for raw/Cookie) | `Bearer ` |
| `--include-host <host>` | Restrict scanning to host substring (repeatable) | All hosts in input |
| `--ignore-path <substr>` | Skip URLs whose path contains substring (repeatable) | None |
| `--extra-sensitive-key <key>` | Additional sensitive key substring to flag (repeatable) | None |
| `--allow-mutations` | Also replay `POST`, `PUT`, `PATCH`, `DELETE` | `false` (safe mode) |
| `--concurrency <n>` | Parallel requests | `4` |
| `--timeout-ms <ms>` | Per-request timeout | `10000` |
| `--similarity <0..1>` | Normalized similarity threshold | `0.85` |
| `--format <fmt>` | `console` \| `json` \| `markdown` \| `sarif` | `console` |
| `--output <path>` | Write report to file instead of stdout | stdout |
| `--fail-on <sev>` | Exit code `1` at/above `none`\|`info`\|`low`\|`medium`\|`high`\|`critical` | `high` |

---

## More Open-Source Security Tools

- **[slopvet](https://github.com/HamzaYasin1/slopvet)** — Zero-dependency security linter for slopsquatted npm/PyPI packages, poisoned `.cursorrules` / `CLAUDE.md` files, dangerous MCP configs, and VS Code `folderOpen` / fake-font backdoors (`npx slopvet demo`).

---

## Responsible Use

Only run `authdiff` against systems you own or have explicit written authorization to test. See [SECURITY.md](https://github.com/HamzaYasin1/authdiff/blob/main/SECURITY.md).
