<div align="center">
  <img src="assets/icon.png" width="112" alt="Artigano Sentinel logo" />
  <h1>Artigano Sentinel</h1>
  <p><strong>Local security operations. Clear evidence. Better investigations.</strong></p>
  <p><a href="https://github.com/valizadanariman/artigano-sentinel/actions/workflows/ci.yml"><img alt="CI" src="https://github.com/valizadanariman/artigano-sentinel/actions/workflows/ci.yml/badge.svg?branch=main"></a> <img alt="Version 1.0.0" src="https://img.shields.io/badge/version-1.0.0-8b5cf6"> <img alt="MIT" src="https://img.shields.io/badge/license-MIT-emerald"> <img alt="Python 3.10+" src="https://img.shields.io/badge/python-3.10%2B-blue"></p>
</div>

Sentinel is an offline-first, single-analyst security event analysis workspace for learning, authorized investigations and small local datasets. It imports actual log exports, applies deterministic detection rules, and lets analysts search evidence, triage alerts and manage incidents. It is **not** an enterprise SIEM, an endpoint agent, or an automated incident response system.

![Dark theme dashboard rendered using the synthetic dataset](assets/preview-dark.png)

*Preview rendered from the application UI code and actual engine output using an isolated data fixture: 216 synthetic events, 33 rule matches. Live-browser end-to-end testing is provided in CI and must pass before release.*

## Features

- English interface, responsive dark/light themes; no CDN or external fonts.
- Windows Event XML and JSON exports, CSV, JSONL/NDJSON, Syslog text, Suricata EVE JSON and Zeek TSV/JSON exports.
- Ten original starter detection rules and custom JSON/YAML rule import using a documented Sigma-style subset.
- Literal search across normalized and raw event data, source filtering, event evidence and deduplication.
- Alert severity, analyst notes, triage status, cases with linked alerts and activity journal.
- Selected MITRE ATT&CK technique tags and coverage counts (not the full ATT&CK matrix).
- JSON and static HTML reports, browser print / save PDF.
- SQLite persistence, localhost-only service, per-process session token, no analytics or telemetry.

## Quick start

Python 3.10+ and a modern local browser are required for source mode. PyYAML is optional for JSON-only use; install it for YAML rule import. All runtime web assets are bundled.

```bash
python -m pip install -r requirements.txt
python launcher.py
```

On Windows use `py -3 launcher.py` if `python` is unavailable. On Linux/macOS use `python3` if needed. The launcher opens a local browser tab and prints the local URL. Click **Load synthetic demo** to explore without real logs. Stop the engine in **Settings → Shut down engine**, or press Ctrl+C in the terminal. Closing the browser does not stop the service.

See [Quick start](docs/QUICKSTART.md), [Log ingestion](docs/LOG_SOURCES.md), [Rule syntax](docs/RULES.md), [Architecture](docs/ARCHITECTURE.md) and [Publishing in Azerbaijani](docs/PUBLISH_AZ.md).

## Platforms

| Platform | Source | v1.0.0 portable asset |
|---|---|---|
| Windows x64 | Python | [EXE](https://github.com/valizadanariman/artigano-sentinel/releases/download/v1.0.0/ArtiganoSentinel-1.0.0-windows-x64.exe) |
| Linux x64 / ARM64 | Python | [x64 tar.gz](https://github.com/valizadanariman/artigano-sentinel/releases/download/v1.0.0/ArtiganoSentinel-1.0.0-linux-x64.tar.gz) · [ARM64 tar.gz](https://github.com/valizadanariman/artigano-sentinel/releases/download/v1.0.0/ArtiganoSentinel-1.0.0-linux-arm64.tar.gz) |
| macOS Intel / Apple Silicon | Python | [Intel ZIP](https://github.com/valizadanariman/artigano-sentinel/releases/download/v1.0.0/ArtiganoSentinel-1.0.0-macos-x64.zip) · [Apple Silicon ZIP](https://github.com/valizadanariman/artigano-sentinel/releases/download/v1.0.0/ArtiganoSentinel-1.0.0-macos-arm64.zip) |
| Android, iOS, iPadOS | Not officially supported | No native mobile release |

The [v1.0.0 release](https://github.com/valizadanariman/artigano-sentinel/releases/tag/v1.0.0) includes portable launchers for five GitHub-hosted OS/architecture targets. No native mobile build, code signing or macOS notarization is included. Linux binaries built on Ubuntu may not run on older distributions or musl-based systems; use source mode. The UI is browser-based, not a native desktop GUI. It does not need an external web server or Internet once dependencies are installed.

## Detection rules

Example (JSON):

```json
{
  "id": "CUSTOM-001",
  "title": "SSH authentication failure",
  "source": "syslog",
  "level": "medium",
  "tags": ["attack.t1110"],
  "detection": {
    "selection": {"message|contains": "Failed password"},
    "condition": "selection"
  }
}
```

This is a limited evaluator, not pySigma or full Sigma compatibility. Rules require environment tuning; matches are not proof of compromise. See [Rule syntax](docs/RULES.md).

## Test and build

```bash
python -m unittest discover -s tests -v
python -m pip install playwright
python -m playwright install chromium
python tests/browser_smoke.py
python -m pip install -r requirements-build.txt
python scripts/build.py
python scripts/smoke_binary.py
```

On Linux, Playwright may need `python -m playwright install --with-deps chromium`. All 16 engine/API tests and the live Chromium UI smoke test passed locally on Windows 10 / Python 3.12. GitHub CI passed on Linux, Windows and macOS; all five tagged release builds and packaged smoke tests passed before v1.0.0 was published. OS-specific log exports remain unverified on native hosts.

## Safety and privacy

Only import logs you are authorized to analyze. Sensitive log content and reports remain on the local computer; the database is not encrypted by the application. Do not expose the HTTP service or use it for multi-user access. Avoid real secrets in demo data. The activity journal is not tamper-proof. See [SECURITY.md](SECURITY.md).

## Project

MIT licensed. Contributions are welcome; see [CONTRIBUTING.md](CONTRIBUTING.md). No subscription, telemetry or activation key. ATT&CK is referenced for educational classification; this project is independent and not endorsed by MITRE or SigmaHQ.
