# Architecture

```mermaid
flowchart LR
  A[Local log exports] --> B[Parser and normalizer]
  B --> C[(SQLite workspace)]
  B --> D[Rule evaluator]
  D --> C
  C --> E[Loopback HTTP API]
  E --> F[Browser workspace]
  F --> G[Analyst reports]
```

- `sentinel/engine.py`: parsers, normalized data model, deterministic evaluator, parameterized SQLite queries, deduplication, detection and case management.
- `sentinel/rules.py`: original detection starter pack and manually mapped technique references.
- `sentinel/server.py`: standard-library loopback HTTP service, random per-process token, exact Host / Origin validation, CSP, no cross-origin access, bounded imports, allowlisted static assets.
- `sentinel/web/`: bundled HTML/CSS/JS and SVG. No npm runtime, no CDN.
- `launcher.py`: starts the local service and opens the default browser. CLI arguments: `--no-browser`, `--port`, `--db`.

This is a single local analyst architecture. The session token helps protect against cross-origin browser calls, not malicious local processes or other users with local access. No user authentication, TLS, agent enrollment, central server, live streaming, correlation, encryption at rest, role-based access or tamper-evident audit. SQLite access is serialized inside one process; do not run multiple independent launchers on the same database. No retention scheduler; reset explicitly or use a separate workspace. Default report limit is 5,000 alerts and 500 recent incidents; the UI shows totals and export limits. Event pages display 100 rows at a time.

## Validation status

All 16 engine/API tests, the live Chromium UI smoke test and the Windows x64 packaged-launcher smoke test passed locally on Windows 10 / Python 3.12. GitHub CI passed on Linux, Windows and macOS. The tagged release workflow built and smoke-tested all five portable OS/architecture assets before publishing v1.0.0. Preview images are produced from the actual UI code using an isolated summary data fixture from the actual synthetic test database. OS-specific log exports, macOS signing and notarization have not been validated or performed.
