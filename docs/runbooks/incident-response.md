# Runbook: Security Incident Response

This runbook covers immediate containment, investigation, and recovery steps for suspected agent abuse, compromised credentials, or platform security incidents in Second Shift.

## 1. Immediate Containment (< 2 Minutes)

### Option A — Halt a Single Compromised Agent
1. Open **Agent controls** (`/agent-controls`) as a Responder or Administrator.
2. Select the agent and click **Contain / Suspend** (or call `POST /api/v1/agent-control-plane/principals/contain`).
3. Revoke the agent's access keys on the **Outside agents** page so stolen bearers, HMAC secrets, or Ed25519 keys stop authenticating immediately.

### Option B — Global Emergency Stop (Fleet-Wide)
If compromise scope is unclear or multiple agents are misbehaving:
1. Activate **Emergency stop** from the dashboard header or `POST /api/v1/killswitch`.
2. While active:
   - All `/api/v1/external/screen` calls are refused.
   - All `/api/v1/external/runs/start` and `/execute` calls are refused.
   - All `/api/v1/external/runs/{id}/heartbeat` calls return `{"continue": false}`.
   - Approval status polling refuses execution authority and Factory test runs refuse to start or continue.

## 2. Compromised User Session or Admin Account
1. Revoke the user's Entra sessions in Microsoft Entra ID (`Revoke-MgUserSignInSession`) and remove their `SecondShift.*` app role assignment.
2. Sign out / revoke the user's Second Shift session from **Users** (or rotate `oidc-session-secret` in Key Vault to invalidate all active browser sessions cluster-wide).
3. If a break-glass token (`dashboard-token`) was exposed, disable `enableBreakGlassToken` in `app.bicep` immediately and delete the exposed Key Vault secret version.

## 3. Compromised Ekko Recorder Device
1. Open the **Ekko** page and choose **Revoke consent** or **Forget device** for that device.
2. Both actions immediately revoke the device's `ekr_*` recorder key server-side and stop accepting hand-overs.

## 4. Investigation & Forensics
1. Open **Audit trail** (`/audit`) with an Auditor or Administrator account.
2. Run **Integrity check** to confirm no audit day files were altered or deleted.
3. Filter by the affected agent ID, principal, and incident time window; export filtered records (CSV/JSON) for your SIEM or incident ticket (note: the export itself is audited).
4. Review Log Analytics queries for:
   - `ContainerAppConsoleLogs_CL` (auth failures, replay rejections, egress denials, audit errors)
   - `AzureDiagnostics | where ResourceProvider == "MICROSOFT.KEYVAULT"` (unexpected key/secret access)
   - `AzureDiagnostics | where Category == "PostgreSQLLogs"` (unexpected database logins)

## 5. Recovery & Post-Incident Checklist
- Rotate every potentially exposed credential following [Key and Secret Rotation](key-rotation.md).
- Verify all enrolled agents' baselines and `allow_tools` / `max_risk` / `max_dollars` policies before clearing Emergency Stop.
- Clear Emergency Stop only after two responders/administrators confirm containment is complete.
- Document root cause, timeline, and follow-up hardening tasks in your post-incident review.
