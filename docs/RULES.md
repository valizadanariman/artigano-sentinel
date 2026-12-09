# Detection engineering

The Sentinel evaluator implements a deliberate Sigma-style subset, not a compliant Sigma backend. Its built-in rules are original examples. JSON and optional YAML input are accepted, one mapping per rule, 64 KB maximum through the UI. IDs must be unique (letters, digits, underscores, periods or hyphens), titles are required and source is one of `any`, `generic`, `windows`, `syslog`, `suricata`, `zeek`. Levels: `informational`, `low`, `medium`, `high`, `critical`. Tags are strings, e.g. `attack.t1059.001`.

- Mapping selections only; multiple fields are ANDed. Lists of values are ORed by default; `contains|all` requires all listed substrings. Fields and values compare case-insensitively.
- Supported modifiers: literal equality (no modifier), `contains`, `startswith`, `endswith`, `contains|all`. Values are scalar strings, numbers or booleans, or lists thereof. Values are compared as strings; missing fields do not match.
- Conditions support named selections, parentheses, `not`, `and`, `or` in that precedence order. No `eval` is used.
- Wildcards, escapes, regex, CIDR, field references, aggregations, `1 of`, `all of`, correlation, time windows and list-of-mapping selections are not supported. Unsupported detection syntax is rejected. External Sigma rules often require manual conversion.
- For a Sigma `logsource`, explicitly add Sentinel's `source`. Native Sigma product/service/category routing is not interpreted. Extra metadata fields are not used to evaluate detections. Do not import Sigma correlation documents as equivalent rules.
- YAML uses safe loading; anchors and aliases are disabled. Review untrusted rules before import.
- `source` matches the normalized event source. Nested input dictionaries become dot-separated fields. Normalized fields (`timestamp`, `host`, `message`, `src_ip`, `event_id`, `source`) are available alongside original fields.
- Enable/disable changes future evaluations. Rescan adds missing matches without deleting historical alerts. Existing alert status and notes are retained. Rules currently cannot be edited or deleted from the UI; create a new ID and disable the old rule.
- One alert per event and rule. No cross-event correlation or brute-force thresholding. A single authentication failure is not proof of brute force. Review severity, environment context, and false positives.

References: https://sigmahq.io/docs/basics/modifiers.html ; https://attack.mitre.org/techniques/enterprise/ . ATT&CK identifiers are manually selected references, not a full or synchronized knowledge base.
