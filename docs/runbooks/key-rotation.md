# Runbook: Key and Secret Rotation

This runbook covers rotating every cryptographic key and external credential used by a production Second Shift deployment (Azure Container Apps + PostgreSQL + Key Vault).

## Inventory & Recommended Cadence

| Secret / Key | Location | Default / Target Cadence | Impact on Rotation |
| --- | --- | --- | --- |
| `second-shift-encryption` (KEK) | Azure Key Vault (`keys/`) | Automated every 15 months (`rotationPolicy` in `vault.bicep`) | Zero downtime; DEK cache expires within 300s (`SECOND_SHIFT_KMS_DEK_CACHE_TTL=300`); protects at-rest envelopes including `SECOND_SHIFT_ENCRYPT_RECORDS=1` |
| `oidc-client-secret` | Entra App Registration + Key Vault | Every 180 days (`register_entra.py --rotate-secret`) | Restart revision after updating Key Vault version |
| `oidc-session-secret` | Key Vault | Every 90–180 days | Invalidates active browser sessions (users re-authenticate via Entra) |
| `postgres-dsn` (service password) | PostgreSQL role + Key Vault | Every 90–180 days | Brief reconnect on revision restart |
| `audit-signing-key` / `audit-signing-key-wrapped` | Key Vault | Annually or on suspected compromise | Use `useKmsWrappedAuditKey=true` to wrap the Ed25519 signing key under Key Vault RSA-HSM `second-shift-encryption` (Azure Key Vault supports RSA/EC signing, not native Ed25519); retain retired public keys for historical verification |
| `deployment-encryption-key` | Key Vault | Only via controlled keyring rotation | **Never overwrite in place** without keeping the prior key in `at_rest.d/` until all ciphertexts (including `SECOND_SHIFT_ENCRYPT_RECORDS=1` bodies) are re-encrypted |
| `teams-bot-secret` | Entra Bot Registration + Key Vault | Every 180 days | Restart revision after updating Key Vault version |
| `dashboard-token` (if enabled) | Key Vault | Disable when not needed; rotate immediately after break-glass use | Immediately revokes prior static bearer on revision restart |

## 1. Rotate Entra OIDC Client Secret

```bash
python3 deploy/azure/register_entra.py "$origin" \
  --vault "$vault" \
  --app-id "$entra_client" \
  --rotate-secret \
  --secret-days 180
```

This creates a new 180-day Entra password credential, stores it in Key Vault under `oidc-client-secret`, and removes the previous Entra credential. Re-deploy `deploy/azure/app.bicep` with the updated `secretVersions` map (or restart the Container App revision) and verify `/auth/login`.

## 2. Rotate Key Vault KEK (`second-shift-encryption`)

`vault.bicep` configures an automatic rotation policy (rotate 3 months before 18-month expiry, notify at 30 days). To trigger an immediate manual rotation:

```bash
az keyvault key rotate --vault-name "$vault" --name second-shift-encryption
```

Existing wrapped DEKs remain decryptable using the versioned key URI stored in each envelope; newly wrapped DEKs use the latest key version. Because `SECOND_SHIFT_KMS_DEK_CACHE_TTL=300` is configured, cached DEKs refresh within 5 minutes.

## 3. Rotate PostgreSQL Service Password

1. Connect to PostgreSQL from the private admin workstation and update the role password:
   ```sql
   ALTER ROLE secondshift_service WITH PASSWORD '<new-random-hex-password>';
   ```
2. Store the updated `postgres-dsn` secret in Key Vault (never on the command line; pipe via `store_secret` from `docs/deploy-azure.md`).
3. Roll the Container App revision and confirm `/readyz` returns `{"status": "ok"}`.

## 4. Rotate Local At-Rest Keyring (`at_rest.d/`)

1. Place the new 32-byte key file in `at_rest.d/` with mode `0600`.
2. Update `at_rest.d/active` to name the new key filename.
3. Keep all previous key files in `at_rest.d/` until every encrypted record has been re-sealed with the new active key.
4. Remove retired key files only after verifying decryption across all active stores.

## 5. Rotate Break-Glass Dashboard Token (Post-Incident)

If `enableBreakGlassToken=true` was enabled during an IdP outage:
1. Re-deploy `deploy/azure/app.bicep` with `enableBreakGlassToken=false` once Entra OIDC is restored.
2. Disable or delete the prior `dashboard-token` Key Vault secret version.
3. Review the audit trail for every request logged under the break-glass principal.

## 6. Rotate KMS-Wrapped Ed25519 Audit Signing Key (`audit-signing-key-wrapped`)

Azure Key Vault supports RSA and EC HSM keys rather than native Ed25519 keys, so Second Shift wraps the Ed25519 audit signing key under your Key Vault RSA-HSM KEK (`second-shift-encryption`) and unwraps it only in process memory at startup:

1. Generate and KMS-wrap a fresh Ed25519 signing key without writing private key material to disk:
   ```bash
   python3 -m maverick.audit.signing wrap-key \
     --provider azure \
     --key-id "https://${vault}.vault.azure.net/keys/second-shift-encryption"
   ```
2. Record the output `public_key_hex` and store `wrapped_key_base64` in Key Vault secret `audit-signing-key-wrapped` (via stdin, never CLI arguments).
3. Retain previous public keys in `MAVERICK_AUDIT_TRUSTED_PUBLIC_KEYS` so historical audit segments remain verifiable.
4. Deploy `deploy/azure/app.bicep` with `useKmsWrappedAuditKey=true` and pinned `secretVersions['audit-signing-key-wrapped']`.
