# Log ingestion

All sources are imported as snapshots, not live streams. UTF-8, 8 MiB and 20,000 events per file. Large exports should be split into bounded files. Exact repeated raw events from the same source are deduplicated by SHA-256. This can also collapse identical text log lines; preserve timestamps or record identifiers when available. Imports do not change the original file. Events without a timestamp use import time; unparseable timestamps are retained as text and excluded from the ISO-dated chart. RFC 3164 year/timezone are not inferred. Use source override if auto-detection is inaccurate.

| Source | Format |
|---|---|
| Windows | Event XML (single Event or Events wrapper), JSON or CSV with EventID, Computer, timestamp, CommandLine and other fields |
| Linux/Unix | Syslog text (common timestamp and hostname formats), generic JSON/CSV with explicit source override |
| Suricata | EVE JSON or JSONL, nested alert fields |
| Zeek | Standard TSV with #separator and #fields; JSON with uid and id.orig_h / id.resp_h |
| Other | JSON object, array, events wrapper, JSONL, CSV or text |

## Windows

The optional `scripts/export-windows.ps1` exports a bounded local log snapshot using Get-WinEvent. Run in an authorized PowerShell session (Security channel may require elevation):

```powershell
.\scripts\export-windows.ps1 -LogName Security -MaxEvents 1000 -Output windows-events.json
```

Select the resulting file in Import logs, format JSON, source Windows. For process creation command lines, Windows audit settings or Sysmon must already be configured. Raw `.evtx` binary parsing and direct live Event Log collection are not included.

## Linux

For systemd journal snapshots (where permitted):

```bash
journalctl -n 1000 --no-pager -o short-iso > system.log
```

Import as Syslog. Or export authorized `/var/log/auth.log` / `/var/log/secure` text. Do not change file permissions or disable security to obtain restricted logs.

## Suricata and Zeek

Import a bounded copy of `eve.json` or Zeek `dns.log`/`conn.log` as appropriate. Sentinel does not install or run the sensors, capture packets or send traffic. Suricata priority-one alerts can match two starter rules (generic alert and priority one); counts represent rule matches, not unique incidents. Zeek NXDOMAIN is a low-severity investigative signal, not automatically malicious.

## Synthetic sample files

All sample names, hosts and events are fictional; IPs are RFC 5737 documentation ranges. They demonstrate parsing and rule evaluation rather than reproducing a real incident.
