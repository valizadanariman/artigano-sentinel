# Quick start

## Portable launcher (after a successful GitHub release)

Download the asset for your CPU and OS. Compare its SHA-256 digest with `SHA256SUMS.txt` from the same release. A checksum detects corruption; it is not an independent signature. On Windows, run the EXE; Microsoft Edge WebView2 Runtime must be installed. On Linux, install GTK 3 and WebKit2GTK 4.1 runtime libraries, extract the archive, run `chmod +x ArtiganoSentinel` if needed, then `./ArtiganoSentinel`. On macOS, extract the ZIP and open `ArtiganoSentinel.app`. The app opens its own desktop window and closes the local service when the window closes. Unsigned applications may be blocked by system security policy. Do not disable system protections; use the reviewed Python source if the executable is blocked.

Debian/Ubuntu source builds need the GTK/WebKit development libraries before `pip install -r requirements.txt`:

```bash
sudo apt install build-essential libcairo2-dev libgirepository-2.0-dev libgtk-3-dev gir1.2-gtk-3.0 gir1.2-webkit2-4.1 pkg-config python3-dev
```

## Source mode

1. Install Python 3.10 or newer from https://www.python.org/ or your OS package manager. Windows requires Microsoft Edge WebView2 Runtime; macOS uses its system WebKit; Linux requires GTK 3 and WebKit2GTK 4.1.
2. Open a terminal in the extracted repository.
3. Optionally create a virtual environment: `python -m venv .venv`. Activate using the shell appropriate to your OS, or use `.venv/Scripts/python.exe` (Windows) / `.venv/bin/python` (Linux/macOS) in subsequent commands.
4. `python -m pip install -r requirements.txt`.
5. `python launcher.py` opens the desktop window. Use `python launcher.py --browser` only if you prefer the default browser.
6. Click **Load synthetic demo** to explore safely. Close the app window or use Settings → Shut down engine to stop the local service.

## Your first investigation

1. Overview → Load synthetic demo. Expect 216 events and 33 alerts in a new workspace with the default rules.
2. Events → search `Failed password`. Inspect an original event payload.
3. Detections → select an alert, set Investigating, add notes and save.
4. Select alert checkboxes and create an incident.
5. Rules → inspect or add a rule. Rescan existing events to apply new rules.
6. MITRE ATT&CK → review local technique tag counts.
7. Reports → export JSON / HTML or use print to save a PDF. Review sensitive content before sharing.
8. Settings → Shut down engine, or close the desktop window.

## Data locations

- Windows: `%LOCALAPPDATA%/Artigano/Sentinel/workspace.sqlite3`
- macOS: `~/Library/Application Support/Artigano/Sentinel/workspace.sqlite3`
- Linux: `$XDG_DATA_HOME/Artigano/Sentinel/workspace.sqlite3` or `~/.local/share/Artigano/Sentinel/workspace.sqlite3`

Use `python launcher.py --db ./lab.sqlite3` for a separate lab. Back up a stopped workspace by copying its database. Reset workspace deletes events, alerts, incidents and journal, not rules. It is not secure deletion. There is no data encryption at rest; use OS account and disk protection.
