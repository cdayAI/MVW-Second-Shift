# Second Shift security review

Initially reviewed against `7cb5f63587f5d17b24c8a2b410fcd4f80a21f353` from
`claude/friendly-shannon-e8jwva`, and re-audited on `enterprise-hardening`
(branched from `codex/workflow-coverage` `ede7698`). All seven initial findings
and subsequent Pass-1/Pass-2 hardening items have been remediated with
regression tests verified across default posture, secure-default posture, and
live PostgreSQL 16.

## Findings

| ID | Severity and status | Finding and source | Defensive verification | Resolution |
| --- | --- | --- | --- | --- |
| 1 | Medium · **RESOLVED** | An open browser session carries the mapped Second Shift role. Removing one of multiple mappings or changing the claim mapping must invalidate the old privilege cleanly. [Session claims](../../maverick_dashboard/oidc_login.py), [role capture](../../maverick_dashboard/sign_in_roles.py), [role recheck](../../maverick_dashboard/sign_in_roles.py). | Verified by `tests/new/test_sign_in_roles.py` and `tests/dashboard/test_oidc_login.py` requiring originating claim values and re-evaluation against the live map on every request. | `session_extra()` captures `SessionRoleClaims` (`name` + exact `values`) in the signed session, and `for_request()` re-evaluates them against the live `role_map`. |
| 2 | Medium · **RESOLVED** | External agent request signatures must bind HTTP method, raw path, query, canonical origin, agent ID, timestamp, nonce, and SHA-256 body digest. [Gateway verification](../../maverick_dashboard/external_gateway.py), [HMAC/Ed25519 verification](../../maverick/external_identity.py). | Verified by gateway conformance tests, `kits/typescript/test/client.test.js`, and `kits/dotnet/tests/Program.cs` (including unescaped ASCII parity). | `request_message_v2` binds method, raw path, query, origin, agent ID, timestamp, nonce, and body digest across Python, TypeScript, and `.NET` SDKs; `service.toml` locks `allow_legacy_signatures = false`. |
| 3 | Medium · **RESOLVED** | Unauthenticated or slow clients must not exhaust reader capacity before credential checks or bypass rate limits behind proxies. [Gateway auth](../../maverick_dashboard/external_gateway.py), [Teams bot](../../maverick_dashboard/teams_bot.py), [Copilot Studio gate](../../maverick_dashboard/copilot_studio_gate_api.py), [Worker coordination](../../maverick_dashboard/worker_coordination.py). | Verified by gateway auth-before-read tests, bounded streaming body readers with timeouts, and shared sharded rate-limit tests. | Signature/JWT header checks run before bounded body reads; multi-worker sharded SQLite rate limits + bad-token throttling (using rightmost untrusted XFF hop) bound capacity. |
| 4 | Low · **RESOLVED** | Browser write CSRF checks must compare normalized full origin `(scheme, host, port)` rather than host alone. [Origin check](../../maverick_dashboard/request_origin.py), [Browser middleware](../../maverick_dashboard/app.py). | Verified by full-origin CSRF and extension-origin refusal tests in `tests/dashboard/test_oidc_login.py` and `tests/new/test_enterprise_hardening.py`. | `same_origin()` compares normalized `(scheme, host, port)` against `configured_public_url()` or `request.base_url`; extension-origin CSRF bypass was removed. |
| 5 | Low · **RESOLVED** | Validation error responses must never echo raw rejected `input` values or Pydantic `ctx`. [Validation handler](../../maverick_dashboard/app.py). | Verified on API validation responses across the dashboard suite. | `validation_exception_handler` strips `input` and `ctx` globally and renders branded `error.html` (400) for HTML requests. |
| 6 | Medium · **RESOLVED** | Alerts must not send SMTP credentials or alerts over unencrypted non-loopback connections. [TLS check](../../maverick/notifications.py). | Verified by fake SMTP transport tests requiring TLS on remote or authenticated relays. | `_smtp_tls_problem` refuses `tls = "none"` for any non-loopback host or any authenticated (`user` set) configuration. |
| 7 | Low · **RESOLVED** | Break-glass bearer requests must never skip the audit availability admission check for up to an hour after one success. [Break-glass audit](../../maverick_dashboard/auth.py). | Verified by `tests/new/test_enterprise_hardening.py` and auth admission tests asserting fail-closed behavior on audit outage. | `_audit_break_glass()` audits every break-glass bearer use without an in-process 1-hour bypass and fails closed if audit writing is unavailable. |

## Controls checked

- **Sign-in and privileges.** Callback validates signed transaction cookie (`"typ": "oidc_tx"`), unconditional `tx_nonce`, state, PKCE S256, multi-audience `azp`, HTTPS endpoints, and single-use transaction replay protection (`_CONSUMED_TX_IDS` bounded locally, durable store in PostgreSQL). Every global admin mutation route enforces both workspace and global `admin` permissions.
- **Outside agents & approvals.** Gateway enforces bounded reads, v2 request signatures, dual-control separation, emergency stop (`killswitch.check`), and budget/containment revalidation on `start`, `execute`, `execute_commit`, and `approval_status`.
- **Outbound requests and secrets.** All outbound platform HTTP calls use DNS-pinning via `safe_client` with recursive IPv6/IPv4 unwrapping (blocking `::ffff:100.64.0.0/10` CGNAT and link-local/metadata literals), `follow_redirects=False`, timeouts, and byte limits; runtime skill search no longer leaks host env vars on empty `context.env`.
- **PostgreSQL, Ekko & isolation.** `shared_postgres_world()` shares bounded `psycopg_pool` pools protected against premature `.close()` and cleaned up at shutdown/atexit; `postgres_transactions._reset_connection` scrubs all four session GUCs; Ekko triggers use bigint-safe sharding and per-device key revocation on forget/revoke.

## Verification

Full verification suites pass across default posture, `MAVERICK_TEST_SECURE_DEFAULT=1`
with live PostgreSQL 16 (`pg_catalog` RLS + encryption at rest), runtime unit suites
(both postures), TypeScript & `.NET` v2 SDK suites, standalone JS tests, ruff + Bandit
security lint rules, and hardened Docker container smoke checks (`/livez` and `/readyz`).
Live Microsoft Entra, external vendor APIs, and multi-replica Azure deployment remain
environment-specific to the operator's Azure subscription.
