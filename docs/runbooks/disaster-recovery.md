# Runbook: Backup, Restore & Disaster Recovery

This runbook documents RPO/RTO targets and step-by-step recovery procedures for Second Shift on Azure Container Apps, PostgreSQL Flexible Server, Azure Files, and Azure Key Vault.

## Recovery Objectives (Azure Production Kit Defaults)

| Component | Redundancy / Backup | Target RPO | Target RTO |
| --- | --- | --- | --- |
| PostgreSQL 16 (`postgres.bicep`) | Zone-Redundant HA + 35-day PITR + Geo-Redundant Backup | < 5 minutes (same-region PITR) / < 1 hour (geo-restore) | < 2 minutes (zone failover) / < 45 minutes (regional rebuild) |
| Azure Files (`infra.bicep`) | `Standard_ZRS` + 30-day soft delete + Azure Backup daily snapshots | 24 hours (or snapshot cadence) | < 30 minutes |
| Azure Key Vault (`vault.bicep`) | Purge protection enabled + 90-day soft delete | 0 (keys/secrets protected) | < 15 minutes |
| Container App (`app.bicep`) | Zone-redundant environment + immutable digest-pinned ACR image | 0 (stateless image) | < 5 minutes |

For the phased plan to migrate remaining Azure Files/local coordination state into PostgreSQL and unlock `minReplicas >= 2`, see the [Multi-Replica HA Architecture Blueprint](../architecture/multi-replica-ha.md).

## 1. Zone Outage (Automatic)
- PostgreSQL `ZoneRedundant` HA automatically fails over to the standby zone without changing the private DNS hostname.
- The Container Apps environment restarts the single replica in a healthy zone and reconnects to PostgreSQL and Azure Files (`Standard_ZRS`).
- Verify recovery with `python3 deploy/azure/check_deployment.py "$origin"`.

## 2. Point-in-Time Restore (PostgreSQL)
Use this procedure for accidental data loss or corruption:

1. **Quiesce writes:** Scale the Container App to zero replicas (`az containerapp update -g "$rg" -n "$prefix" --min-replicas 0 --max-replicas 0`) or activate the Emergency Stop first.
2. **Restore PostgreSQL to a new server:**
   ```bash
   az postgres flexible-server restore \
     -g "$rg" \
     --name "${prefix}-restored" \
     --source-server "${prefix}-${suffix}" \
     --restore-time "2026-01-15T18:00:00Z" \
     --subnet "$db_subnet_id" \
     --private-dns-zone "$dns_zone_id"
   ```
3. **Update `postgres-dsn` in Key Vault** to point at the restored server hostname and verify connectivity from the private admin host.
4. **Restore matching Azure Files snapshot** if file-backed state (`config.toml`, audit logs, Ekko authority files) must align with the restored timestamp.
5. **Resume service:** Scale back to `minReplicas: 1, maxReplicas: 1` and verify `/readyz` and `/audit` integrity check.

## 3. Regional Disaster Recovery
1. Provision a new resource group in the paired Azure region using `vault.bicep` and `infra.bicep`.
2. Perform a PostgreSQL **geo-restore** (`az postgres flexible-server geo-restore`) into the new region's delegated subnet.
3. Restore the latest Azure Files backup snapshot (settings overlay, signed audit trail, `at_rest.d/` if used) to the new storage share.
4. Populate Key Vault secrets (`deployment-encryption-key`, `deployment-encryption-key-digest`, `audit-signing-key`, `oidc-client-secret`, `oidc-session-secret`, `postgres-dsn`) from your offline escrow / backup vault.
5. Deploy `app.bicep` pinned to the last verified image digest and update DNS / Entra redirect URI if the public hostname changed.
6. Run `python3 deploy/azure/check_deployment.py "$origin"` and verify the **Audit trail → Integrity check** passes.

## 4. Quarterly DR Drill Checklist
- Restore the latest PostgreSQL backup to an isolated staging resource group.
- Restore the latest Azure Files snapshot and verify the signed audit chain verifies cleanly (`0` unsigned or tampered days).
- Verify `/readyz` returns `{"status": "ok"}` and record actual RTO/RPO in your operations log.
