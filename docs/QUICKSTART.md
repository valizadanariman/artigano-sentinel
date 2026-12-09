# Quick start

## Portable launcher (after a successful GitHub release)

Download the asset for your CPU and OS. Compare its SHA-256 digest with `SHA256SUMS.txt` from the same release. A checksum detects corruption; it is not an independent signature. On Windows, run the EXE. On Linux, extract the archive, run `chmod +x ArtiganoSentinel` if needed, then `./ArtiganoSentinel`. On macOS, extract the ZIP and run the executable from Terminal (`chmod +x ArtiganoSentinel` if necessary). Unsigned applications may be blocked by system security policy. Do not disable system protections; use the reviewed Python source if the executable is blocked. A console and browser tab are expected.

## Source mode

1. Install Python 3.10 or newer from https://www.python.org/ or your OS package manager.
2. Open a terminal in the extracted repository.
3. Optionally create a virtual environment: `python -m venv .venv`. Activate using the shell appropriate to your OS, or use `.venv/Scripts/python.exe` (Windows) / `.venv/bin/python` (Linux/macOS) in subsequent commands.
4. `python -m pip install -r requirements.txt` (optional for JSON-only rules).
5. `python launcher.py`.
6. Open the printed `http://127.0.0.1:<port>/` URL if a browser does not open automatically.

## Your first investigation

1. Overview → Load synthetic demo. Expect 216 events and 33 alerts in a new workspace with the default rules.
2. Events → search `Failed password`. Inspect an original event payload.
3. Detections → select an alert, set Investigating, add notes and save.
4. Select alert checkboxes and create an incident.
5. Rules → inspect or add a rule. Rescan existing events to apply new rules.
6. MITRE ATT&CK → review local technique tag counts.
7. Reports → export JSON / HTML or use browser print to save a PDF. Review sensitive content before sharing.
8. Settings → Shut down engine.

## Data locations

- Windows: `%LOCALAPPDATA%/Artigano/Sentinel/workspace.sqlite3`
- macOS: `~/Library/Application Support/Artigano/Sentinel/workspace.sqlite3`
- Linux: `$XDG_DATA_HOME/Artigano/Sentinel/workspace.sqlite3` or `~/.local/share/Artigano/Sentinel/workspace.sqlite3`

Use `python launcher.py --db ./lab.sqlite3` for a separate lab. Back up a stopped workspace by copying its database. Reset workspace deletes events, alerts, incidents and journal, not rules. It is not secure deletion. There is no data encryption at rest; use OS account and disk protection.
