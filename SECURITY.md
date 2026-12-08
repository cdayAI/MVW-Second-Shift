# Security Policy

## Reporting a Vulnerability

Do **not** open a public GitHub issue for suspected security vulnerabilities.

Report security issues privately via GitHub Private Vulnerability Reporting (Security tab → **Report a vulnerability**) or by contacting the maintainers directly through your designated Daybreak AI Labs security channel.

Please include:
- A description of the issue and affected component(s) or route(s)
- Reproduction steps or a minimal proof of concept
- Any relevant configuration posture (default vs. secure/PostgreSQL/Azure)

### Response Targets

| Stage | Target |
| --- | --- |
| Initial acknowledgement | Within 2 business days |
| Severity triage & confirmation | Within 5 business days |
| Remediation plan for Critical / High | Within 7 business days |
| Coordinated disclosure | After a verified fix is released |

## Supported Versions

Security fixes are maintained on the current default/release branch. Earlier snapshots and development branches are unsupported.

## Security Architecture Highlights

- **Fail-closed posture:** Unreadable permissions, configuration, audit trails, replay ledgers, dual-control rules, or encryption keys deny access rather than falling back to permissive defaults.
- **No stored secrets in configuration:** Settings store environment variable names or Key Vault secret names only; credentials are never logged, returned by APIs, or echoed in validation errors.
- **Tenant & data isolation:** PostgreSQL Row-Level Security (`FORCE ROW LEVEL SECURITY`) with pooled connection GUC scrubbing, per-tenant envelope encryption (Azure Key Vault / AWS KMS / HashiCorp Vault), and Ed25519 hash-chained audit logs.
- **SSRF & egress controls:** All outbound requests route through pinned DNS resolution and private/loopback/CGNAT/link-local IP blocking (`maverick/tools/_ssrf.py`) plus tenant egress policies.
- **Zero-trust external gateway:** Supports v2 HMAC-SHA256 and Ed25519 target-bound request signing with durable cross-worker replay protection, plus OIDC/JWT identity federation.
