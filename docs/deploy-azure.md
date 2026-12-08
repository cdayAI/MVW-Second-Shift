# Deploy Second Shift to Azure

This kit creates a public HTTPS Container App with Entra sign-in, a private
PostgreSQL Flexible Server, Azure Files, Key Vault, an image registry, and
Log Analytics in one Azure subscription. The service runs with one replica
with four dashboard workers and uses PostgreSQL row-level security. The app's records (enrolled agents,
trust, drift, platform checks, approvals cards, alerts, sign-in roles,
browser sessions, recorder keys and Ekko recordings) are kept in PostgreSQL.
The settings saved from the Settings page, the signed audit log, the
emergency-stop file and Ekko's consent and session authority files stay at
`/var/lib/second-shift` on Azure Files.

The replica has 4 vCPU and 8 GiB, a supported
[Azure Container Apps Consumption allocation](https://learn.microsoft.com/en-us/azure/container-apps/containers#allocations).
The kit sets eight connections per database pool per worker
(`SECOND_SHIFT_PG_POOL_SIZE`). Governed records such as the model register,
assessments and the agent factory share the named-record pool.
See the [20,000-seat enterprise timings](mvw-performance.md) for the measured workload.
The four workers together admit up to
32 agent requests and four requests that need a body to verify the sender.
The limits apply across the replica. One worker runs the scheduled jobs and
another takes over if it stops. Keep the replica count at one.

The workers import existing browser sessions before serving requests after an
upgrade. They import recorder keys on their first use and Ekko recordings on
the first access to each workspace's store.
Stop the old revision before upgrading, as described below. Keep the data
volume and encryption keys available for the import. Verify sessions and
recordings after the upgrade, then manage the old SQLite files as backups
under your retention policy. Changes made after the upgrade live in
PostgreSQL. A database outage causes Second Shift to refuse affected
requests until it can read the database again.

## 1. Prepare the subscription and vault

Use Azure public cloud (or pass `--cloud` to `register_entra.py` for sovereign
clouds), Azure CLI with Bicep, Docker with BuildKit, OpenSSL, Python 3, and a
PostgreSQL 16+ client. Use a deployment identity that can create role
assignments and retrieve deployment parameters from Key Vault
(`Microsoft.KeyVault/vaults/deploy/action`). For the database bootstrap, have
a workstation or jump host in or peered to the deployment virtual network.
A peered network also needs private DNS resolution for the server, Key Vault,
Azure Files, and ACR. Reserve `10.70.0.0/16` or override `vnetAddressPrefix`,
`appsSubnetPrefix`, `dbSubnetPrefix`, and `privateEndpointSubnetPrefix` in
`infra.bicep`.

By default, the Azure kit provisions:
- **Key Vault Premium (HSM-backed RSA-HSM wrapping key)** with a 15-month
  rotation policy, purge protection, and Private Endpoint access.
- **PostgreSQL 16 Flexible Server** with `ZoneRedundant` HA, 35-day
  geo-redundant backups, TLS 1.2+ enforcement, `pgAudit` (`ddl, role, write`),
  connection/disconnection/checkpoint logging, optional Entra DBA admin
  (`entraAdminObjectId`), and Log Analytics diagnostics.
- **Azure Files (`Standard_ZRS`)** with infrastructure encryption, SMB 3.1.1
  AES-GCM channel encryption, 30-day soft delete and Private Endpoint access,
  **Premium ACR** with disabled anonymous pull/export policy and Private Endpoint
  access, **NSGs** on subnets, and **90-day Log Analytics** retention.
- **Single-revision Container App** with `/readyz` startup probe, 30s
  graceful shutdown, encrypted records (`SECOND_SHIFT_ENCRYPT_RECORDS=1`),
  pure Entra OIDC sign-in (no static break-glass `dashboard-token` mounted
  unless `enableBreakGlassToken=true` is explicitly passed), and optional
  **Azure Front Door Premium + WAF DRS 2.1** (`enableFrontDoor=true` via
  `frontdoor.bicep`, restricting NSG HTTPS inbound via
  `httpsInboundSourcePrefix=AzureFrontDoor.Backend`).

See the operational runbooks under `docs/runbooks/` for
[key rotation](runbooks/key-rotation.md),
[disaster recovery](runbooks/disaster-recovery.md),
[incident response](runbooks/incident-response.md), and
[data retention and privacy](runbooks/data-retention-and-privacy.md), and see the
[Multi-Replica HA Architecture Blueprint](architecture/multi-replica-ha.md) for
the phased path to `minReplicas >= 2`.

From the repository root in Bash, choose a lowercase app prefix (2–18 letters,
digits and single hyphens, starting with a letter and ending in a letter or
digit). Choose a globally unique vault name. Use a region that offers the
configured PostgreSQL SKU and Container Apps. Register any unregistered
providers for Container Apps, Container Registry, Network, PostgreSQL,
Storage, Key Vault, Managed Identity and Operational Insights.

```bash
az login
az account set --subscription '<subscription ID>'
rg='second-shift-prod'
region='eastus'
prefix='second-shift-prod'
vault='<unique vault name>'
operator=$(az ad signed-in-user show --query id -o tsv)

az group create -n "$rg" -l "$region"
# During initial bootstrap from outside the VNet, pass allowPublicNetworkAccess=true,
# then re-run vault.bicep with allowPublicNetworkAccess=false once infra.bicep
# creates the Key Vault private endpoint.
az deployment group create -g "$rg" -n second-shift-vault \
  --template-file deploy/azure/vault.bicep \
  --parameters vaultName="$vault" operatorObjectId="$operator" allowPublicNetworkAccess=true
```

Use Bash with tracing off. This helper writes a secret supplied on standard
input to Key Vault without putting the value on the command line. Wait for
the operator's vault role to take effect before adding secrets. Set these
initial values once. Keep existing encryption and signing keys on redeploys.

```bash
set +x
store_secret() {
  local file result=0
  file=$(mktemp) || return
  cat > "$file" &&
    az keyvault secret set --vault-name "$vault" -n "$1" --file "$file" \
      --output none || result=$?
  rm -f -- "$file"
  return "$result"
}

random_secret() {
  local value
  value=$(openssl rand -hex 32) || return
  printf '%s' "$value" | store_secret "$1"
}

store_encryption_key_digest() {
  local digest
  digest=$(python3 -c '
import base64, hashlib, sys
raw = sys.stdin.read().strip()
try:
    key = bytes.fromhex(raw) if len(raw) == 64 else base64.b64decode(raw, validate=True)
    if len(key) != 32:
        raise ValueError()
except ValueError:
    sys.exit("The deployment encryption key must be 32 bytes in hex or base64.")
print("sha256:" + hashlib.sha256(key).hexdigest(), end="")
') || return
  printf '%s' "$digest" | store_secret deployment-encryption-key-digest
}

create_deployment_key() {
  local key
  key=$(openssl rand -hex 32) || return
  printf '%s' "$key" | store_secret deployment-encryption-key || return
  printf '%s' "$key" | store_encryption_key_digest
}

# Use a strong mixed-character PostgreSQL administrator password.
read -rsp 'PostgreSQL administrator password: ' value
printf '\n'
printf '%s' "$value" | store_secret postgres-admin-password
unset value

# dashboard-token is optional; only create it if deploying with enableBreakGlassToken=true.
for name in oidc-session-secret audit-signing-key; do
  random_secret "$name" || break
done
create_deployment_key
```

To avoid storing a raw Ed25519 private key in `audit-signing-key` (Azure Key
Vault HSMs support RSA and EC signing rather than native Ed25519), you can
generate and wrap the Ed25519 signing key under the vault's RSA-HSM KEK
(`second-shift-encryption`), store `wrapped_key_base64` in
`audit-signing-key-wrapped`, and deploy `app.bicep` with
`useKmsWrappedAuditKey=true`:

```bash
python3 -m maverick.audit.signing wrap-key \
  --provider azure \
  --key-id "https://${vault}.vault.azure.net/keys/second-shift-encryption"
```

On an existing installation, keep the existing deployment encryption key.
If the digest is missing, create it from the exact Key Vault version the app
will use. The helper reads the key from standard input and stores the digest
in a separate secret.

```bash
deployment_key_version='<version of the existing deployment encryption key>'
az keyvault secret show --vault-name "$vault" --name deployment-encryption-key \
  --version "$deployment_key_version" --query value --output tsv --only-show-errors |
  store_encryption_key_digest
```

[Read a Key Vault secret version](https://learn.microsoft.com/en-us/cli/azure/keyvault/secret#az-keyvault-secret-show)

## 2. Create the network, database server, and registry

```bash
az deployment group create -g "$rg" -n second-shift-infra \
  --template-file deploy/azure/infra.bicep \
  --parameters prefix="$prefix" vaultName="$vault"

deployment_output() {
  az deployment group show -g "$rg" -n second-shift-infra \
    --query "properties.outputs.$1.value" -o tsv
}

origin=$(deployment_output publicOrigin)
pg_host=$(deployment_output postgresHost)
registry=$(deployment_output registry)
```

From the private workstation, connect as the bootstrap administrator with
`psql "host=$pg_host dbname=postgres user=secondshiftadmin sslmode=verify-full sslrootcert=system" -W`.
Run the following once. Set the service password using the interactive
`\password` prompts. A randomly generated hex password avoids URI escaping.

```sql
CREATE ROLE secondshift_service LOGIN NOSUPERUSER NOBYPASSRLS NOCREATEDB NOCREATEROLE;
\password secondshift_service
GRANT secondshift_service TO secondshiftadmin WITH SET TRUE;
CREATE DATABASE secondshift OWNER secondshift_service;
```

Back in the deployment shell, enter that service password to construct the
DSN. If you chose a password containing URI punctuation, enter its
percent-encoded form. The service role owns its database and can install the
schema and forced row-level policies on first boot.

```bash
read -rsp 'PostgreSQL service password: ' value
printf '\n'
printf 'postgresql://secondshift_service:%s@%s:5432/secondshift?sslmode=verify-full&sslrootcert=system' \
  "$value" "$pg_host" | store_secret postgres-dsn
unset value
```

## 3. Register sign-in and platform checks

Run the registration tool in the subscription's tenant after the vault and
public origin exist. Use an operator allowed to manage the app registration
and enterprise application and list and set secrets in the deployment vault.
On Linux, the tool passes the password to Azure CLI over standard input. It
prints the IDs and the admin consent link. It reuses the registration and
its existing vault secret on rerun.

```bash
deploy/azure/register-entra.sh "$origin" --vault "$vault"
# Copy the printed Application (client) ID for the app deployment below.
entra_client='<Application (client) ID>'
```

The registration is single-tenant and assignment is required. In Entra,
assign the first administrator `SecondShift.Admin` under **Enterprise
applications → Users and groups**. The same registration contains the seven
app roles listed in [Sign-in roles](sign-in-roles.md). To update a registration
the script did not create, supply `--app-id "$entra_client"`. If the sign-in
secret was previously set by hand, verify that it still belongs to that
registration before tagging the existing secret with `entra-app-id` in the
vault. [Application updates](https://learn.microsoft.com/en-us/graph/api/application-update?view=graph-rest-1.0)
and [enterprise app assignments](https://learn.microsoft.com/en-us/entra/identity/enterprise-apps/assign-user-or-group-access-portal)

Add only the permission flags your deployment needs. Reruns preserve
previously requested permissions. Review and remove obsolete requests and
grants in Entra. The script requests permissions and prints a link. A tenant
administrator must grant consent.
[Admin consent](https://learn.microsoft.com/en-us/entra/identity-platform/v2-admin-consent)

| Flag | Graph application permission |
| --- | --- |
| `--read-app-assignments` | [`Application.Read.All`](https://learn.microsoft.com/en-us/graph/api/serviceprincipal-list-approleassignedto?view=graph-rest-1.0) |
| `--read-group-members` | [`GroupMember.ReadBasic.All`](https://learn.microsoft.com/en-us/graph/api/group-list-members?view=graph-rest-1.0) |
| `--search-people` | [`User.Read.All`](https://learn.microsoft.com/en-us/graph/api/user-list?view=graph-rest-1.0) for the owner picker |
| `--read-agent-identities` | [`AgentIdentity.Read.All`](https://learn.microsoft.com/en-us/graph/api/agentidentity-list?view=graph-rest-1.0) for Entra Agent ID discovery |
| `--manage-agent-identities` | [`AgentIdentity.EnableDisable.All`](https://learn.microsoft.com/en-us/graph/api/agentidentity-update?view=graph-rest-1.0) for switching off an agent identity |

For [Microsoft 365 Copilot](m365-copilot.md), complete the Microsoft Entra SSO
registration in the Teams developer portal and rerun the script with
`--copilot-uri '<Application ID URI from the Teams developer portal>'`.
This configures the URI, the `SecondShift.Copilot.Read` scope, v2 access
tokens, the Teams consent redirect, and the authorized Enterprise token
store client. [Microsoft Entra SSO for Copilot](https://learn.microsoft.com/en-us/microsoft-365/copilot/extensibility/plugin-authentication-entra-sso)

To use the same registration for [Entra directory](entra-directory.md) or
Entra Agent ID checks, reference the printed tenant and client IDs and map
the corresponding credential environment variables to `oidc-client-secret`
in the vault. For other platforms, configure their separate access grants
only if you use those checks. [Platform checks](platform-checks.md) lists
the vendor roles and configuration. The factory's SharePoint permission
belongs on its separate runtime identity.

The script has been tested with a local Graph and vault mock. A tenant
administrator still needs to verify Graph permission availability, the
consent link, sign-in, and the Copilot token exchange with the registered URI.

Put the selected `[agent_watch.*]` tables in `config.toml` in the Azure Files
data folder using a controlled admin connection. These tables contain only
environment variable **names** for credentials. For example, reference
`SECOND_SHIFT_CHECK_TENANT_ID`, `SECOND_SHIFT_CHECK_CLIENT_ID`, and
`SECOND_SHIFT_CHECK_CLIENT_SECRET`. Supply the first two as non-secret
`platformSettings` and map the last to a Key Vault secret name in
`platformVaultReferences`. Use the same mechanism for each ServiceNow or
Workday client secret and the Workday refresh token. Set the selected
platforms and `enable = true` as documented. Keep the additional settings in
the app deployment parameters used for upgrades.

## 4. Build and deploy the app

Push a Linux AMD64 image to the registry as a principal with `AcrPush`. Keep
the release tag and use its digest in the app deployment. When
`enablePrivateEndpoints=true` (the default), push from a jump host inside or
peered to the VNet, or temporarily deploy `infra.bicep` with
`allowAcrPublicAccess=true` during bootstrap and re-deploy with `false` once
pushed.

```bash
login_server=$(az acr show -n "$registry" --query loginServer -o tsv)
release=$(git rev-parse --short HEAD)
az acr login -n "$registry"
docker build --platform linux/amd64 -f deploy/azure/Dockerfile \
  -t "$login_server/second-shift:$release" .
docker push "$login_server/second-shift:$release"
digest=$(az acr repository show -n "$registry" --image "second-shift:$release" --query digest -o tsv)
```

On a build host that uses a trusted TLS inspection CA, add
`--secret id=pip_ca,src=/path/to/ca-bundle.pem` to `docker build`.
BuildKit uses the bundle during package installation. On the first app
deployment, wait for any newly assigned identity roles to propagate and
retry the deployment if Key Vault or registry access is denied.

For production, record the Key Vault version IDs in an app parameter file as
the `secretVersions` map (keys are vault secret names). Pin the matching
`deployment-encryption-key` and `deployment-encryption-key-digest` versions
and the `audit-signing-key` (or `audit-signing-key-wrapped` when
`useKmsWrappedAuditKey=true`) version. Versionless
references may cause Container Apps to restart the running revision
automatically after a rotation. Keep previous versions needed for recovery.

```bash
# Set entra_client to the sign-in app registration's application ID first.
az deployment group create -g "$rg" -n second-shift-app \
  --template-file deploy/azure/app.bicep \
  --parameters prefix="$prefix" vaultName="$vault" entraClientId="$entra_client" \
    image="second-shift@$digest"
# Optional: enable Azure Front Door Premium + WAF DRS 2.1 by passing
#   enableFrontDoor=true logAnalyticsWorkspaceId="$log_ws_id"
# to app.bicep and locking infra.bicep NSG inbound with
#   httpsInboundSourcePrefix=AzureFrontDoor.Backend.
# Optional: pass useKmsWrappedAuditKey=true to load audit-signing-key-wrapped
# instead of raw audit-signing-key.
curl --fail "$origin/livez"
curl --fail "$origin/readyz"
```

`app.bicep` enables `SECOND_SHIFT_ENCRYPT_RECORDS=1` alongside
`SECOND_SHIFT_ENCRYPT_AT_REST=1` and `SECOND_SHIFT_ENCRYPT_PER_TENANT=1` so
PostgreSQL `second_shift_records` and `second_shift_keyed_*` payloads remain
encrypted at rest with forced RLS enabled.
`/livez` checks that the service responds. `/readyz` rejects a PostgreSQL
connection in recovery or marked read-only. With row-level security on, it
also requires a workspace ID and a login subject to the row policies.
PostgreSQL governed records require the encryption key to match the deployment
digest. A readiness check that cannot finish within three seconds returns
HTTP 503.
Repeated probes share any database check still in progress on the same
worker. If readiness returns HTTP 503, check the database endpoint, its
read-only status, the workspace binding, the database login, and the
encryption key and digest versions.

Include `--parameters @<parameter-file.json>` when supplying the versions or
platform settings. The template uses `prefix` as `SECOND_SHIFT_CLIENT_ID`
for PostgreSQL row-level security and workspace storage. If you already have
a workspace ID, keep it by setting `SECOND_SHIFT_CLIENT_ID` in the app
parameter file's `platformSettings` object before upgrading. This also applies
if the existing ID came from `[client] id` in `config.toml`. Keep the same
ID when deploying a new revision or restoring a backup.
[Bicep object merge order](https://learn.microsoft.com/en-us/azure/azure-resource-manager/bicep/bicep-functions-object#union)

Secret values come from Key Vault references resolved by
the service's user-assigned identity. The application receives the resolved
values in its environment. The Key Vault RSA key wraps per-workspace data
keys. The deployment encryption key handles data sealed at deployment scope.
The Ed25519 audit key signs in-process. Keep break-glass
`dashboard-token` disabled unless emergency local access is required
(`enableBreakGlassToken=true`), and protect it as an administrator credential;
when Entra OIDC is enabled, the dashboard server binds on all interfaces
without requiring a static token.

Check browser sign-in, role assignments, a database write, and an audited
operation. Restart the deployed revision and check that the database and
file-backed state are still readable. Test the Azure Files mount ownership
and file locking before putting data on it. Ekko is off by default. Qualify
its local SQLite-backed workflows on your storage before enabling them.
Second Shift strips callback queries from its Uvicorn access log. Apply
the same rule to any ingress or proxy logs and restrict log access.
Home opens a known approval with its request number in the query. Forward
the query to the app, but log only the path, method, and status for requests
to `/approvals` and sign-in. Omit the query and referrer before logs are
stored or exported, including sign-in return URLs that may carry the request
number.
Do not export an unredacted URL field for these requests. Do not cache
authenticated pages at a shared proxy or override `private, no-store`.

### Settings fixed by the deployment

The Azure settings overlay shipped in the image fixes these decisions.
The Settings page shows each as **Set by the deployment**.

| Setting | Azure deployment policy |
| --- | --- |
| Separate approver | A different person must approve a waiting request. This applies at every risk level and even when more than one vote is needed. |
| Copilot Studio cannot decide | Refuse the action. |
| Copilot Studio agent is unenrolled | Refuse the action until an administrator enrolls the agent. |
| Older request signatures | Refuse version 1 signatures for all outside agents. Use version 2 when signing requests. |

To change deployment policy, update the overlay in `deploy/azure/service.toml`,
rebuild the image, and deploy the new digest. The Settings page cannot change
or reset a locked value.

## 5. Enable approvals in Microsoft Teams (optional)

Create a dedicated single-tenant Entra registration for the bot in the
subscription's tenant and create its client secret. Save the client ID and
store the secret value as `teams-bot-secret` in the deployment vault. Use
the `store_secret` helper in step 1 with Bash tracing off.
[Single-tenant bot credentials](https://learn.microsoft.com/en-us/microsoftteams/platform/teams-sdk/teams/app-authentication/client-secret)

```bash
read -rsp 'Teams bot client secret: ' value
printf '\n'
printf '%s' "$value" | store_secret teams-bot-secret
unset value
teams_bot_client='<bot Application (client) ID>'
```

Include `enableTeams=true teamsBotAppId="$teams_bot_client"` after
`--parameters` on the app deployment in step 4. Register the
`Microsoft.BotService` provider if it is not already registered. The
template sets the bot's messaging endpoint to `$origin/webhook/teams`,
enables its Teams channel, and resolves the secret through the app's
user-assigned identity. When omitted, the Teams parameter defaults to off.
[Register a resource provider](https://learn.microsoft.com/en-us/azure/azure-resource-manager/management/resource-providers-and-types#register-resource-provider)
[Azure Bot and Teams channel](https://learn.microsoft.com/en-us/azure/templates/microsoft.botservice/2022-09-15/botservices/channels)

In the deployment's `config.toml`, enable `[teams]`, use the bot client
ID and subscription tenant ID, and set
`app_secret_env = "SECOND_SHIFT_TEAMS_BOT_SECRET"`. See [Teams settings](teams-approvals.md#3-settings)
for the full table and optional channel settings. Build the package from
the repository root.

```bash
python3 teams-app/build_package.py --bot-app-id "$teams_bot_client" --hostname "${origin#https://}"
```

In the Teams admin center, open **Teams apps → Manage apps**, select
**Upload new app**, and upload `second-shift-teams.zip`. Make the app
available to the people who should receive cards and have them install it
or assign it with an app setup policy.
[Manage apps in the Teams admin center](https://learn.microsoft.com/en-us/microsoftteams/manage-apps)

The templates and Teams ZIP were checked locally. Confirm bot creation,
channel activation, app upload, and the test card and button press in a
real tenant before using it for approvals.

## Check a deployed revision

After each deployment, run the public checks from a workstation that can
reach the HTTPS origin. Add `--teams-required` if you deployed
the bot. Supply the tenant ID to verify the exact Entra directory.

```bash
deploy/azure/check-deployment.sh "$origin" --tenant-id '<tenant ID>'
```

The check prints a result for each probe and exits with a failure status if
any check fails. It does not follow the sign-in redirect. The gateway check
uses `Expect: 100-continue` and sends only headers. If an ingress sends
`100 Continue` before the rejection or buffers the request, check the same
path at the app ingress to see where the early refusal was lost.

To also exercise agent enrollment and key handling, supply the name of a
vault secret that contains a short-lived administrator credential. Use a
delegated Entra access token with the Second Shift audience and admin role,
or pass `--admin-session` if the secret is the signed-in administrator's
`ss_session` cookie value. The test needs an attributable administrator for
credential minting. The break-glass token does not establish that identity.
[Read a secret with Azure CLI](https://learn.microsoft.com/en-us/cli/azure/keyvault/secret#az-keyvault-secret-show)

```bash
deploy/azure/check-deployment.sh "$origin" --vault "$vault" \
  --admin-secret '<short-lived admin credential secret name>'
```

The optional check screens a low-risk proposal without running it, tries one
wrong key and removes the temporary enrollment. If the deployment requires
a human decision before minting a key, the script reports that and removes
the enrollment. Leave the approval rule enabled. If cleanup fails, use the
printed agent ID to find the enrollment. The script never prints credentials
or raw responses. Remove the short-lived vault credential when finished.

## Limit traffic at the gateway

For Internet-facing deployments, put Azure Front Door Premium with a WAF
policy in front of Container Apps. Restrict direct ingress to the trusted
Front Door path. Set `origin` to the public HTTPS origin before step 3 and
pass `publicHostname="${origin#https://}"` in the app deployment in step 4.
Use the hostname alone for this parameter. The template uses the same origin
for generated links, the Entra callback and the Teams messaging endpoint.
If you are switching an existing deployment, update its Entra registration
using `--app-id "$entra_client"` with the new origin, then rerun the app
deployment with the hostname parameter. Use the new hostname when building
the Teams package and running the deployment checks.
[Configure a Front Door custom domain](https://learn.microsoft.com/en-us/azure/frontdoor/standard-premium/how-to-add-custom-domain)

Add a rate-limit rule for `/api/v1/external/` using
its host and path, with a separate threshold for the public schema. Size
the rule to accommodate agents that share a NAT address. Set body-size,
header-size, connection and request timeout limits on the edge products
you operate. Preserve the gateway's 256 KiB body limit and timeouts as
a second boundary. Bare requests are refused before the service reads
their bodies. Requests whose signatures need the body use a separate
reader pool until authentication can complete.

Every change made using the break-glass token requires a fresh audit record.
An unavailable audit record blocks the change. Read-only use may be sampled.

## Upgrades, rollback, and cost

- Schedule a maintenance window for each upgrade. Record the current
  revision, image digest and Key Vault versions. Take a PostgreSQL recovery
  point and a consistent Azure Files backup with the writer stopped.
- Use the portal or `az containerapp revision deactivate -g "$rg" -n "$prefix" --revision <old-revision>`
  to deactivate the old revision. Wait for every old replica to stop before
  deploying the new image and applying its schema. The rejection reason
  migration relies on every approval worker being able to deliver the reason
  saved with a vote. Keep one active revision in multiple-revision mode.
- Rebuild and push the new release, then rerun the app deployment with the
  new digest and the retained parameters. Check both probes, sign-in, data
  access and audit signing before ending maintenance.
- To roll back, stop the new writer first. Use the prior image and parameters
  if its schema and file formats are compatible. Restore PostgreSQL and files
  to a coordinated point if the release made incompatible data changes.
  Preserve Key Vault key versions and trusted historical signing public keys
  when planning key rotation. Pending rejection reasons need the at-rest key
  that protected them until their audit delivery finishes. If a workspace
  stored reasons with encryption disabled, finish delivering those decisions
  before enabling strict encryption reads.
- Budget for the always-running Container App, PostgreSQL compute, storage
  and backups, Azure Files capacity, transactions and snapshots, registry
  storage, Key Vault operations, and Log Analytics ingestion and retention.
  Network egress, availability choices and future agent replicas add costs.

## Monitor the deployment

Deploy the alerts after the app and infrastructure. Use a monitored email
address. In Azure Monitor, test the action group and confirm the email
arrives. Review the rules after changing the service's limits or usage.
[Azure Monitor action groups](https://learn.microsoft.com/en-us/azure/azure-monitor/alerts/action-groups)

```bash
az deployment group create -g "$rg" -n second-shift-monitoring \
  --template-file deploy/azure/monitoring.bicep \
  --parameters prefix="$prefix" operatorEmail='<monitored operator email>'
```

| Alert | When it fires | What to check |
| --- | --- | --- |
| App restarting | The replica's cumulative restart count is above zero. One alert can stay active for the life of that replica. | Check system logs for liveness failures, memory exhaustion, and revision events. [Container Apps metrics](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/supported-metrics/microsoft-app-containerapps-metrics) |
| App not ready | More than one readiness failure appears in the app's system logs over five minutes. | Check `/readyz`, the latest revision, the database, and the storage mount. [Health probe troubleshooting](https://learn.microsoft.com/en-us/azure/container-apps/troubleshoot-health-probe-failures) |
| Server errors | More than ten HTTP 5xx responses in five minutes. | Find the affected requests in app logs and check whether they coincide with a deployment or a dependency failure. [Container Apps metrics](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/supported-metrics/microsoft-app-containerapps-metrics) |
| Database CPU high | Average CPU is above 80% for 15 minutes. | Inspect active queries, waits and workload before increasing compute. [PostgreSQL metrics](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/supported-metrics/microsoft-dbforpostgresql-flexibleservers-metrics) |
| Database storage nearly full | Storage exceeds 80% in the 15-minute window. | Check growth and available capacity. Plan a storage increase if needed. [PostgreSQL metrics](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/supported-metrics/microsoft-dbforpostgresql-flexibleservers-metrics) |
| Database connections failing | More than five failed connections in five minutes. | Check configuration, credential rotation, private DNS and server connections. [PostgreSQL metrics](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/supported-metrics/microsoft-dbforpostgresql-flexibleservers-metrics) |
| File share nearly full | The hourly capacity metric is above 80% of the share quota read at deployment, normally 80 GiB of 100 GiB. Rerun the deployment after changing the quota. | Find what is growing and verify backups before removing historical files or increasing the quota. [Azure Files metrics](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/supported-metrics/microsoft-storage-storageaccounts-fileservices-metrics) |
| Alerts could not be sent | The app logged a delivery failure or no configured alert channel. | Check the delivery page, correct the channel settings and send a test. |
| Saved record unavailable | The app logged a failed saved-record operation. | Check storage access, private PostgreSQL and the logs around the failure. |
| Audit record unavailable | The app logged a failed audit write or could not open the audit file. | Check the data share, signing setup and access. Retry the blocked action once audit writes work again. |

The log rules query this app's [Container Apps logs](https://learn.microsoft.com/en-us/azure/container-apps/log-monitoring)
and send counts. Verify the probe event wording, metrics, scheduled query
evaluation and email delivery in Azure. Bicep compilation checks the
template locally.

## Room for factory agents

Allocate another Container App for each factory-built agent in the same
environment, using a shared runtime image pinned by digest. Give each app a
separate managed identity, resource limits, and only the ingress it needs.
Use separate Key Vault entries for the model provider key and the Brave
Search API key, granting each identity access only to the entries it needs.
Microsoft retired Bing Search APIs on August 11, 2025. Keep the runtime's
settings and outputs separate from the Second Shift data share.

For generated Word, PowerPoint and Excel files, choose a separate Azure
Storage account with container-scoped managed identity access, or a
dedicated SharePoint site. With SharePoint, grant the runtime identity
Microsoft Graph `Sites.Selected` application permission with admin consent
and explicitly grant write access to the selected site. A site grant is
required in addition to the Graph permission. The templates here provision
the Second Shift service. The factory runtime and its document stores are
future deployments.

## Local load check

The hosted load check seeds 20,000 people, then runs the Azure image at
4 vCPU and 8 GiB with four workers and eight connections per database pool.
A separate PostgreSQL 16 service has 2 vCPU and 8 GiB. The driver measures
complete HTTP responses, with a local signer and connector for Teams.

| Workload | Result | Failed requests |
| --- | --- | ---: |
| One person and one agent | Slowest of the six serial operations was 152 ms | 0 |
| 100 people arriving together | 100/100 pages under 2 seconds. Highest page p95 was 1,420 ms | 0 |
| 500 people arriving together | Highest page p95 was 4,987 ms | 0 |
| 500 people every 30 seconds with 100 agents | 2,000/2,000 pages under 1 second. Highest page p95 was 55 ms | 0 |
| 500 people every 30 seconds with 25 agents | 2,000/2,000 pages under 1 second. Highest page p95 was 42 ms | 0 |
| 100 agents sending together | 37 marked capacity replies were retried and all 100 screen and 100 report requests completed | 0 |

The steady workloads run for two minutes and include Teams decisions.
Three runs of the final application on Intel Xeon 6975P-C runners passed
all three gates. The worst 100-person burst page p95 across those runs was
1.50 seconds. [First repeat](https://github.com/Daybreak-AI-Labs/MVW-Second-Shift/actions/runs/45551358398/job/138995586259) · [Second repeat](https://github.com/Daybreak-AI-Labs/MVW-Second-Shift/actions/runs/45551358398/job/138997902283)

Before these page changes, a capped run on an AMD EPYC 7763
recorded 46 of 100 burst pages under two seconds. It met the 100-agent
steady target. Confirm the speed gates on the target hardware.
[Slower capped run](https://github.com/Daybreak-AI-Labs/MVW-Second-Shift/actions/runs/45548121662/job/138985528161)

The gateway admits up to 32 authenticated requests across the
replica. If a slot stays busy for a second, it tells the client to retry.
The workers share each agent's rate counter, with unrelated counters spread
across 32 local database files. Each file has a share of the gateway's
counter capacity. A busy counter also returns a retry response before
the request reaches the agent operation. Both connection kits honor that
hint and bound retries. Each worker admits
up to eight bodyless recorder polls and 40 other recorder requests. Per-key
recorder quotas apply across the replica. Each worker queues Home,
Outside agents and Approvals requests before more than four begin processing.

The round 4 load driver scheduled 2,000 synthetic recorders for one hour.
Each asked for instructions every five seconds and sent one synthetic
app switch when its 30-second buffer was due. The first flushes were
spread across the 30-second interval.

The hosted output reports 1,440,000 scheduled instruction polls. The
configured five-second cadence for 2,000 devices over one hour yields
720,000, so the poll totals remain unverified. The 238,000 scheduled
hand-overs match the configured interval.

| Recorder operation | Scheduled | Attempted | Completed successfully | Devices with successes | P95 |
| --- | ---: | ---: | ---: | ---: | ---: |
| Recorder hand-over | 238,000 | 137,629 | 51,835 | 2,000 | 7,465 ms |

The tested instance could not sustain the recorder workload. It returned
85,660 capacity refusals. The driver canceled 134 remaining attempts at the
deadline and left 100,371 scheduled hand-overs unattempted.

The follow-up reduced the work done by each poll and reserved capacity
for hand-overs. In a five-minute run, 77% of scheduled hand-overs and 12%
of instruction polls succeeded. [Performance report](mvw-performance.md#recorder-throughput-follow-up)

The browser and agent workload in the table peaked at 62 open database
connections, 15 active and 15 waiting on locks in the one-second samples.
The recorder run peaked at 81 open connections, 10 active and 10 waiting
on locks. The kit keeps the General Purpose D2ds_v5
PostgreSQL size, which provides 2 vCores and 8 GiB. The load check uses a
runner-local PostgreSQL server and disk. Confirm performance with Azure
Files, private networking and the real identity and Teams services during
deployment. [Azure PostgreSQL compute sizes](https://learn.microsoft.com/en-us/azure/postgresql/compute-storage/concepts-compute#compute-tiers-vcores-and-server-types)

Run the same measurements from a Linux checkout with Docker and Python
3.12. Install `.[postgres]`, `./runtime[office]` and `aiohttp==3.14.5` for
the load driver. Set `SECOND_SHIFT_LOAD_DSN` to a disposable loopback
PostgreSQL 16 login that can create roles and databases. Give that container
2 vCPU and 8 GiB. Each run creates its own database and application login
and drops both when it finishes.

```bash
docker build -f deploy/azure/Dockerfile -t second-shift:benchmark .
python -m tools.mvw_benchmark --cpus 4 --memory-gib 8 --workers 4 --pool-size 8 \
  --population 20000 --mvw --seconds 120 --require-targets --output /tmp/mvw-traffic.json
python -m tools.mvw_benchmark --cpus 4 --memory-gib 8 --workers 4 --pool-size 8 \
  --population 20000 --recorders 2000 --seconds 3600 --output /tmp/mvw-recorders.json
```

[Browser and agent run](https://github.com/Daybreak-AI-Labs/MVW-Second-Shift/actions/runs/45551358398/job/138993038063) · [Recorder hour](https://github.com/Daybreak-AI-Labs/MVW-Second-Shift/actions/runs/45547283337/job/138979818081) · [Comparison tables](mvw-performance.md)

### Try the per-worker listener on a local deployment

The dashboard can give each worker its own TCP listener on the same port.
This mode is opt-in for numeric IPv4 addresses on Linux with PostgreSQL,
2–8 workers and Uvicorn 0.54.x. Start a local test deployment with its own
data folder and PostgreSQL data using:

```bash
SECOND_SHIFT_DASHBOARD_WORKERS=4 python -m maverick_dashboard.app \
  --host 127.0.0.1 --port 8766 --per-worker-listeners
```

Use an isolated service account and network namespace for this mode.
Linux allows a process with the same effective user ID to join a group
of sockets on the same address and port. Workers start listening after
app startup succeeds, and the launcher reports a fatal worker startup
failure with a nonzero exit status.

The Azure kit uses the shared listener. Verify the speed gates under the
deployment's resource limits before enabling the option there.
[Round 4 speed gates](../handoff/codex-round-4.md).

To measure the production launcher on a host with independent app and
database CPU and memory limits, use a disposable loopback PostgreSQL service
and set `SECOND_SHIFT_LOAD_DSN` for the benchmark. Run the same image once
with `--listener native-shared` and once with `--listener native-per-worker`.
The driver verifies readiness on each worker before recording timings. The
per-worker run requires Uvicorn 0.54.x in the tested image.

```bash
python -m tools.mvw_benchmark --image second-shift:benchmark \
  --listener native-per-worker --cpus 4 --memory-gib 8 --workers 4 \
  --pool-size 8 --mvw --population 20000 --seconds 120 --require-targets \
  --output ./benchmark-per-worker.json
```

For the 500-arrival browser tail with live agent traffic, replace the workload
options `--mvw --population 20000 --seconds 120 --require-targets` with
`--mixed-live --population 20000 --burst 500 --agents 25` in both runs.

## Local verification

```bash
for template in vault infra postgres app frontdoor; do
  az bicep build --file "deploy/azure/$template.bicep" --stdout >/dev/null || break
done
docker build -f deploy/azure/Dockerfile -t second-shift:local .
docker run --rm -d --name second-shift-smoke \
  -e SECOND_SHIFT_DASHBOARD_TOKEN=local-smoke-only \
  -e SECOND_SHIFT_WORLD_BACKEND=sqlite second-shift:local
docker exec second-shift-smoke python -c \
  'from urllib.request import urlopen; print(urlopen("http://127.0.0.1:8000/livez").read().decode())'
docker stop second-shift-smoke
```

Azure CLI Bicep compilation and the Docker/SQLite smoke check ran locally.
No Azure subscription resources were deployed. Entra sign-in, PostgreSQL
private DNS and connectivity, managed identity and Key Vault access, and
Azure Files behavior still require a live subscription check.
