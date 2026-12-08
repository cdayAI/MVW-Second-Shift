# Runbook: Data Retention, Erasure & Privacy

This document summarizes what data Second Shift stores, where it resides, how long it is retained, and how operators fulfill privacy/erasure requests.

## 1. Data Inventory & Storage Locations

| Data Category | Storage Location | Encryption | Retention / Purge Control |
| --- | --- | --- | --- |
| Enrolled agents, trust registry, drift, approvals, runs, spend, sessions, Teams links | PostgreSQL (`world_model`, `second_shift_records`, `second_shift_keyed_records`, `browser_sessions`) | TLS 1.2+ in transit; Azure managed encryption + optional application-level envelope encryption (`SECOND_SHIFT_ENCRYPT_AT_REST=1`) | Managed per workspace; erasure receipts stored immutably in `erasure_receipts` |
| Signed audit trail | Azure Files (`/var/lib/second-shift/audit/`) | Azure Files encryption + Ed25519 hash-chained integrity | Retain per compliance policy (e.g. 1–7 years); archive immutable day files to WORM storage |
| Ekko work-discovery events & plans | PostgreSQL (`ekko_*` tables with forced RLS) + consent/session files on Azure Files | Per-workspace envelope encryption via KMS | Per-enrollment retention window (7–90 days); expired events purged automatically on explicit write actions (`purge_expired()`) |
| Ekko recorder device keys | PostgreSQL (`ekko_device_keys`, forced RLS) | SHA-256 key hash + KMS-sealed metadata | Deleted immediately on consent revocation or **Forget device** |
| Operational & diagnostic logs | Azure Log Analytics Workspace | Azure managed encryption | 90 days default (`logRetentionDays` in `infra.bicep`, configurable 30–730 days) |
| Database backups | Azure PostgreSQL Flexible Server | Azure managed encryption | 35 days PITR (`backupRetentionDays` in `postgres.bicep`) |

## 2. Privacy Controls by Design
- **Content-free approvals option:** Set `[external_agents] show_request_detail = false` to omit free-text action details from approval prompts and Teams cards.
- **Ekko zero-content capture:** The desktop recorder captures only canonical application switches from a fixed allowlist (`KNOWN_APPS`) and durations—never window titles, keystrokes, screenshots, clipboard contents, or file paths.
- **Secret scrubbing:** `maverick/safety/secret_detector.py` redacts credentials before display, logging, or draft review persistence; Pydantic validation errors strip raw rejected `input` and `ctx` payloads globally.

## 3. Fulfilling Erasure Requests (GDPR / CCPA / Employee Offboarding)

### Ekko Individual Data Erasure
1. The user (or an authorized operator acting on their workspace) triggers **Erase device data** (`DELETE /api/v1/ekko/data`) or **Forget device** (`DELETE /api/v1/ekko/device`).
2. **Forget device** deletes all recorded activities, sessions, plans, enrollment records, and revokes the device's `ekr_*` recorder key, emitting an audited `EKKO_ERASE` event.

### Workspace / Principal Data Erasure
1. Remove the user from Microsoft Entra ID app role assignments (`SecondShift.*`) and unlink any Microsoft Teams identity mapping via **Settings → Teams** (or `DELETE /api/v1/teams/links/{aad_id}`).
2. Execute tenant/principal erasure through the administrative erasure workflow, which writes an immutable, tamper-evident receipt into `erasure_receipts` (protected by PostgreSQL update/early-delete triggers).
3. Retain the signed audit trail and `erasure_receipts` strictly for legal/compliance proof of erasure without retaining erased personal content.

## 4. Audit Trail Archival
- Export or replicate closed daily audit files (`audit/YYYY-MM-DD.jsonl` + signature sidecars) from Azure Files to an immutable Azure Blob Storage container (WORM legal-hold / time-based retention policy) on a daily schedule.
- Verify chain integrity before archiving using **Audit trail → Integrity check**.
