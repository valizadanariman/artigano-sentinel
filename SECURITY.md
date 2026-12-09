# Security policy

## Scope

Artigano Sentinel is a single-user educational and local investigation tool. It is not hardened for Internet exposure, multi-tenant use or high-assurance evidence handling. Keep it bound to loopback; do not reverse-proxy or port-forward it. The local API requires a per-process token and checks Host/Origin. This is not local user authentication or a defense against malicious local programs. SQLite and exported reports may contain sensitive data and are not encrypted at rest. Use OS disk protection, separate workspaces and appropriate file permissions.

## Reporting

For a publicly hosted repository, use GitHub private vulnerability reporting if the maintainer has enabled it (Security → Report a vulnerability). Do not post real log data, credentials, exploit payloads or personal information in public issues. Include a minimal synthetic reproducer, version, expected behavior and impact. If private reporting is unavailable, contact the repository owner through their published security contact.

## Supported version

The latest published stable release is the intended supported version; this project does not promise commercial SLAs. Review dependencies and workflows before publishing. Only analyze systems and data you are authorized to access.
