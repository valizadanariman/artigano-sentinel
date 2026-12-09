# Architecture

```mermaid
flowchart LR
  A[Local log exports] --> B[Parser and normalizer]
  B --> C[(SQLite workspace)]
  B --> D[Rule evaluator]
  D --> C
  C --> E[Loopback HTTP API]
  E --> F[PyWebView desktop window]
  F --> G[Analyst reports]
  E -. optional --browser .-> H[Default browser]
```

- `sentinel/engine.py`: parsers, normalized data model, deterministic evaluator, parameterized SQLite queries, deduplication, detection and case management.
- `sentinel/rules.py`: original detection starter pack and manually mapped technique references.
- `sentinel/server.py`: standard-library loopback HTTP service, random per-process token, exact Host / Origin validation, CSP, no cross-origin access, bounded imports, allowlisted static assets, and desktop-window lifecycle.
- `sentinel/web/`: bundled HTML/CSS/JS and SVG. No npm runtime, no CDN.
- `launcher.py`: starts the local service and PyWebView window by default. `--browser` explicitly opts into the default browser; `--no-browser` is for headless testing. Other CLI arguments: `--port`, `--db`.

This is a single local analyst architecture. The session token helps protect against cross-origin browser calls, not malicious local processes or other users with local access. No user authentication, TLS, agent enrollment, central server, live streaming, correlation, encryption at rest, role-based access or tamper-evident audit. SQLite access is serialized inside one process; do not run multiple independent launchers on the same database. No retention scheduler; reset explicitly or use a separate workspace. Default report limit is 5,000 alerts and 500 recent incidents; the UI shows totals and export limits. Event pages display 100 rows at a time.

## Validation status

Version 1.0.0 validation covered the engine/API tests, live Chromium UI, Windows x64 packaged launcher, and five portable OS/architecture builds. Version 1.0.1 adds desktop-window lifecycle tests and must pass local native-window checks and all five release build/smoke jobs before publication. macOS signing/notarization and OS-specific log exports are not included.
