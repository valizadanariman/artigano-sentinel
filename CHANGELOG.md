# Changelog

## 1.0.1 — Native desktop window

- Open the existing local workspace in a PyWebView desktop window by default; keep `--browser` and headless `--no-browser` modes.
- Stop the local HTTP service and close the workspace database when the desktop window closes.
- Package Windows as a GUI executable and macOS as an app bundle; document Linux GTK/WebKit system requirements.

## 1.0.0 — Initial release

- Local event ingestion, deduplication, SQLite, original detection rules and custom rule subset.
- English dashboard, evidence inspector, hunt, triage, cases, coverage, reports, settings.
- Synthetic logs, test suite, platform build automation, project branding and documentation.
- Known limits: snapshot imports only, no full Sigma compatibility, no enterprise features or native mobile builds. Platform and live-browser validation pending CI.
