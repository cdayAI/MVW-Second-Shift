# Multi-Replica High Availability Architecture Blueprint

Second Shift on Azure (`deploy/azure/app.bicep`) currently enforces `activeRevisionsMode: 'Single'` with `minReplicas: 1, maxReplicas: 1` (running 4 worker processes inside one Container App replica). While PostgreSQL Flexible Server provides `ZoneRedundant` HA and Azure Files uses `Standard_ZRS`, running two or more simultaneous application replicas today would risk interleaved writes across file-backed ledgers and split coordination state.

This blueprint inventories every remaining single-replica file/process dependency and defines the phased migration required to safely support `minReplicas >= 2` and zero-downtime `activeRevisionsMode: 'Multiple'`.

---

## 1. Inventory of Single-Replica State & Coordination Dependencies

| Component / File Path | Current Backing Store | Why Multi-Replica Fails Today |
| --- | --- | --- |
| **Control-plane lease & fencing** (`maverick/control_plane_lease.py`) | `/var/lib/second-shift/control-plane.lock` (`flock`) + `control-plane-holder.json` | Advisory `flock` is host/kernel-local and unreliable for cross-node SMB/CIFS exclusion; second replica refuses startup unless `MAVERICK_ALLOW_MULTIPLE_CONTROL_PLANES=1`. |
| **Worker coordination & timer election** (`maverick_dashboard/worker_coordination.py`) | Local `TemporaryDirectory` (`second-shift-workers-*`) + `take_slot(root, "timer-leader", 1)` | Worker leader election and admission slots cover processes on one container host, not multiple Container App replicas; two replicas would double-fire scheduled jobs (drift checks, platform checks, expiry reminders, owner notes). |
| **Rate limit shards & admission counters** (`maverick_dashboard/worker_coordination.py`) | `/tmp/.../worker-rates.sqlite3` + 64 sharded WAL SQLite files (`agent-rates-*.sqlite3`, `recorder-rates-*.sqlite3`) | Quotas and burst counters are local to one container's `/tmp`; N replicas multiply effective external-agent and Ekko rate limits by N. |
| **Signed audit chain & tip anchors** (`maverick/audit/writer.py`, `maverick/audit/signing.py`) | `/var/lib/second-shift/audit/YYYY-MM-DD.ndjson`, `anchors.ndjson`, `.anchors.highwater.json` (`flock`) | Cross-host SMB advisory locking cannot guarantee strict single-writer `prev_hash` chaining across replicas; concurrent appends risk torn order or `EACCES` lock errors. |
| **Audit signing key custody** (`maverick/audit/signing.py`) | Env-injected raw key or `MAVERICK_AUDIT_SIGNING_KEY_WRAPPED` unwrapped in memory per process | Requires all replicas to verify against the active public key (`trusted_audit_public_keys()`); off-host signing or remote HSM attestation prevents replica drift. |
| **Live settings overlay** (`maverick/config.py`, `maverick/editable_settings.py`) | `/var/lib/second-shift/settings-layer.toml` | File-backed overlay updates rely on local atomic rename (`AtomicFileWrite`) without cross-replica invalidation hooks or MVCC revision guards. |
| **Emergency stop sentinel** (`maverick/killswitch.py`) | `/var/lib/second-shift/HALT` + shared PostgreSQL world | Local `HALT` file fallback must never lag PostgreSQL state across replicas; killswitch reads must treat PostgreSQL as authoritative. |
| **Factory active-run state** (`maverick/factory/testing.py`) | Process-local `_ACTIVE` dict + `worker_id` heartbeat grace window (`_STALE_RUN_GRACE_SECONDS`) | Multi-replica routing requires external worker leases or queued runner jobs rather than in-process daemon threads. |
| **Local disk DEKs / Ekko authority files** (`maverick/tenant/kms.py`, `docs/deploy-azure.md`) | `/var/lib/second-shift/at_rest.d/`, Ekko consent & session authority files | Local keystore mutations must be centrally stored in Key Vault / PostgreSQL before multiple writers mutate tenant keys or consent state. |
| **Prometheus `/metrics` endpoint** | In-process worker counters | Per-replica scraping omits sibling replicas unless exported via OpenTelemetry (`[observability]` extra) or aggregated centrally. |

---

## 2. Target Multi-Replica Architecture (`minReplicas >= 2`)

```text
  Clients / Agents / Teams
            │
            ▼
  Azure Front Door Premium + WAF (DRS 2.1, BotManager 1.1)
            │
            ▼
  Container Apps (minReplicas >= 2, activeRevisionsMode: 'Multiple')
    ├── Stateless API / Dashboard / Gateway Workers
    ├── Shared Rate Limits & Admission Leases ──► Azure Cache for Redis (Private Endpoint) or PG Unlogged Table
    ├── Signed Audit Ledger + Tip Anchors   ──► PostgreSQL Append-Only Chained Table + Azure Immutable Blob (WORM)
    ├── Control-Plane Settings, Keys, HALT  ──► PostgreSQL (`FORCE ROW LEVEL SECURITY`) + Key Vault HSM KEK
    ├── Background Timer & Factory Workers  ──► PostgreSQL Timed Advisory/Fencing Leases (1 active leader cluster-wide)
    └── Metrics & Audit Traces              ──► OpenTelemetry Collector -> Azure Monitor / Log Analytics
```

---

## 3. Phased Migration Plan

### Phase 1 — Shared Coordination, Timers & Rate Limiting
1. **Cluster-wide timed fencing lease in PostgreSQL:**
   - Replace `/var/lib/second-shift/control-plane.lock` for background timer leadership (`drift`, `agent_watch`, `expiry_reminders`, `owner_note`, ServiceNow delivery) with a PostgreSQL lease row (`holder_id`, `fencing_token bigint`, `expires_at timestamptz`).
   - Only the lease holder runs periodic timers; replicas renew every `T/3` seconds and pass `fencing_token` on mutating ledger writes.
2. **Externalize rate limiters (`maverick_dashboard/worker_coordination.py`):**
   - Replace local SQLite `/tmp` shards (`worker-rates.sqlite3`, `*-rates-*.sqlite3`) with Azure Cache for Redis (Lua token-bucket/sliding-window scripts over Private Endpoint) or an UNLOGGED sharded PostgreSQL counter table so limits remain global across all replicas.
3. **Externalize Factory test execution (`maverick/factory/testing.py`):**
   - Enqueue draft test runs to a PostgreSQL job table processed by dedicated background worker replicas (with container/sandbox isolation), eliminating in-process `_ACTIVE` state on HTTP serving replicas.

### Phase 2 — PostgreSQL Audit Chain, Immutable Blob Checkpoints & Settings Overlay
1. **Append-only PostgreSQL audit ledger + WORM anchoring:**
   - Move daily NDJSON events from Azure Files to a partitioned PostgreSQL `audit_events` table serialized per partition via monotonic sequence numbers + `prev_hash` chaining and `FORCE ROW LEVEL SECURITY` / append-only triggers.
   - Periodically export sealed daily segments and signed anchor checkpoints to Azure Blob Storage configured with time-based **Immutable Storage (WORM)** legal-hold policies so even a compromised database administrator cannot rewrite historical audit logs.
2. **Migrate remaining local authority files into PostgreSQL:**
   - Move `settings-layer.toml`, `HALT` sentinel, Ekko consent authority records, and wrapped tenant DEKs into versioned PostgreSQL rows sealed with `SECOND_SHIFT_ENCRYPT_RECORDS=1` and Key Vault HSM KEK (`vault.bicep`), eliminating mutable runtime writes to Azure Files.
3. **Telemetry aggregation:**
   - Enable the `[observability]` OpenTelemetry exporter so container replicas push metrics and traces to Azure Monitor instead of relying on single-pod `/metrics` scrapes.

### Phase 3 — Rollout & Verification Checklist
1. Switch `app.bicep` ingress/runtime only **after** Phases 1–2 are complete and verified:
   - Remove the Azure Files SMB write mount (or mount read-only if static assets remain).
   - Update `app.bicep`: `activeRevisionsMode: 'Multiple'` and `scale: { minReplicas: 2, maxReplicas: 10 }` across Availability Zones (`infra.bicep` `zoneRedundant: true`).
2. Verify multi-replica invariants before production traffic:
   - Kill the active timer-leader replica during a rolling revision update and verify another replica acquires the PostgreSQL fencing lease within one lease interval without duplicate alerts or skipped reminders.
   - Assert global external-agent rate limits hold under concurrent requests split across 2+ replicas.
   - Verify audit chain `verify_chain()` passes continuously across revision cutovers and WORM blob exports.
   - Run the full regression and scale benchmarks against `minReplicas = 2` before updating production parameter files.
