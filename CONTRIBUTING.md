# Contributing to AuthDiff

Contributions are welcome! Whether it's a new parser (OpenAPI/Postman/Burp XML), better diff heuristics, or a new reporter, please keep the codebase clean and dependency-free at runtime.

## Local Setup

```bash
npm install
npm run typecheck
npm test
```

## Guidelines
- Keep **zero runtime dependencies** (`dependencies` in `package.json` should stay empty; use Node 18+ built-ins).
- Add unit or integration tests in `test/` for every new check or parser.
- Run `npm run typecheck && npm run build && npm test` before opening a PR.
- Keep `authdiff` safe by default: never replay mutating HTTP methods (`POST`, `PUT`, `PATCH`, `DELETE`) unless explicitly opted in.
