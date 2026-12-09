<div align="center">
  <img src="assets/icon.png" width="112" alt="Artigano Sentinel logo" />
  <h1>Artigano Sentinel</h1>
  <p><strong>Local security operations. Clear evidence. Better investigations.</strong></p>
  <p><a href="https://github.com/valizadanariman/artigano-sentinel/actions/workflows/ci.yml"><img alt="CI" src="https://github.com/valizadanariman/artigano-sentinel/actions/workflows/ci.yml/badge.svg?branch=main"></a> <img alt="Version 1.0.1" src="https://img.shields.io/badge/version-1.0.1-8b5cf6"> <img alt="MIT" src="https://img.shields.io/badge/license-MIT-emerald"> <img alt="Python 3.10+" src="https://img.shields.io/badge/python-3.10%2B-blue"></p>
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

Python 3.10+ and a supported desktop WebView are required for source mode. Windows uses Microsoft Edge WebView2 Runtime, macOS uses the system WebKit, and Linux requires GTK 3 plus WebKit2GTK 4.1 system libraries. PyYAML is optional for JSON-only use; install it for YAML rule import. The HTML/CSS/JS interface is hosted in a native desktop window.

```bash
python -m pip install -r requirements.txt
python launcher.py
```

On Windows use `py -3 launcher.py` if `python` is unavailable. On Linux/macOS use `python3` if needed. The launcher opens the app in its own desktop window by default. Click **Load synthetic demo** to explore without real logs. Stop the engine in **Settings → Shut down engine** or close the app window. Use `python launcher.py --browser` to explicitly open the UI in your default browser.

See [Quick start](docs/QUICKSTART.md), [Log ingestion](docs/LOG_SOURCES.md), [Rule syntax](docs/RULES.md), [Architecture](docs/ARCHITECTURE.md) and [Publishing in Azerbaijani](docs/PUBLISH_AZ.md).

## Platforms

| Platform | Source | v1.0.1 portable asset |
|---|---|---|
| Windows x64 | Python | [EXE](https://github.com/valizadanariman/artigano-sentinel/releases/download/v1.0.1/ArtiganoSentinel-1.0.1-windows-x64.exe) |
| Linux x64 / ARM64 | Python | [x64 tar.gz](https://github.com/valizadanariman/artigano-sentinel/releases/download/v1.0.1/ArtiganoSentinel-1.0.1-linux-x64.tar.gz) · [ARM64 tar.gz](https://github.com/valizadanariman/artigano-sentinel/releases/download/v1.0.1/ArtiganoSentinel-1.0.1-linux-arm64.tar.gz) |
| macOS Intel / Apple Silicon | Python | [Intel ZIP](https://github.com/valizadanariman/artigano-sentinel/releases/download/v1.0.1/ArtiganoSentinel-1.0.1-macos-x64.zip) · [Apple Silicon ZIP](https://github.com/valizadanariman/artigano-sentinel/releases/download/v1.0.1/ArtiganoSentinel-1.0.1-macos-arm64.zip) |
| Android, iOS, iPadOS | Not officially supported | No native mobile release |

The [v1.0.1 release](https://github.com/valizadanariman/artigano-sentinel/releases/tag/v1.0.1) includes the desktop-window update for five GitHub-hosted OS/architecture targets. The UI runs in a native WebView window; the rendering layer is still HTML/CSS/JS. Windows needs WebView2 Runtime, and Linux needs GTK 3 and WebKit2GTK 4.1 runtime libraries. No native mobile build, code signing or macOS notarization is included. Linux binaries built on Ubuntu may not run on older distributions or musl-based systems; install the listed WebView libraries or use source mode.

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

On Linux, Playwright may need `python -m playwright install --with-deps chromium`. The v1.0.1 workflow runs engine/API and desktop lifecycle tests, the Chromium UI smoke test, and packaged service smoke tests on the supported build matrix. Release assets are published only after all five platform build and smoke jobs pass. OS-specific log exports remain unverified on native hosts.

## Safety and privacy

Only import logs you are authorized to analyze. Sensitive log content and reports remain on the local computer; the database is not encrypted by the application. Do not expose the HTTP service or use it for multi-user access. Avoid real secrets in demo data. The activity journal is not tamper-proof. See [SECURITY.md](SECURITY.md).

## Project

MIT licensed. Contributions are welcome; see [CONTRIBUTING.md](CONTRIBUTING.md). No subscription, telemetry or activation key. ATT&CK is referenced for educational classification; this project is independent and not endorsed by MITRE or SigmaHQ.
