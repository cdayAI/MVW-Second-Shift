param location string = resourceGroup().location
@minValue(1)
@maxValue(8)
@description('Dashboard processes in the single Second Shift replica.')
param dashboardWorkers int = 4
param prefix string
param vaultName string
param entraClientId string
@maxLength(253)
@description('Public hostname without a scheme, port or path. Leave empty to use the Container Apps hostname.')
param publicHostname string = ''
@description('Registry-relative image pinned by digest, such as second-shift@sha256:...')
param image string
@description('Optional non-secret platform-check settings and an existing SECOND_SHIFT_CLIENT_ID.')
param platformSettings object = {}
@description('Optional map of platform-check environment names to vault secret names.')
param platformVaultReferences object = {}
@description('Optional map of vault secret names to immutable Key Vault versions.')
param secretVersions object = {}
@description('Create a single-tenant Azure Bot and enable the Microsoft Teams channel.')
param enableTeams bool = false
@description('Application (client) ID of the single-tenant Teams bot registration when Teams is enabled.')
param teamsBotAppId string = ''
@description('Mount an optional static break-glass dashboard token from Key Vault. Leave false for pure Entra OIDC.')
param enableBreakGlassToken bool = false
@description('Store an HSM-wrapped Ed25519 audit signing key in Key Vault secret audit-signing-key-wrapped instead of a raw private key.')
param useKmsWrappedAuditKey bool = false
@description('Restrict Container Apps ingress to the virtual network instead of exposing a public endpoint.')
param internalIngress bool = false
@description('Optional Container Apps IP security restriction rules.')
param ipSecurityRestrictions array = []
@description('Deploy Azure Front Door Premium with WAF DRS 2.1 in front of the Container App.')
param enableFrontDoor bool = false
@maxLength(253)
@description('Optional custom domain hostname bound to Azure Front Door when enableFrontDoor is true.')
param frontDoorCustomDomain string = ''
@description('Optional Log Analytics workspace resource ID for Front Door diagnostics.')
param logAnalyticsWorkspaceId string = ''

var suffix = uniqueString(resourceGroup().id, prefix)
var dataPath = '/var/lib/second-shift'
var tenantId = subscription().tenantId
var entraOrigin = uri(environment().authentication.loginEndpoint, tenantId)
var issuer = '${entraOrigin}/v2.0'
var loginBase = '${entraOrigin}/oauth2/v2.0'
var publicOrigin = empty(publicHostname) ? 'https://${prefix}.${appsEnvironment.properties.defaultDomain}' : 'https://${publicHostname}'
var vaultUri = vault.properties.vaultUri
var storageName = 'second-shift-data'
var teamsVaultReferences = enableTeams ? { SECOND_SHIFT_TEAMS_BOT_SECRET: 'teams-bot-secret' } : {}
var breakGlassReferences = enableBreakGlassToken ? { SECOND_SHIFT_DASHBOARD_TOKEN: 'dashboard-token' } : {}
var auditKeyReferences = useKmsWrappedAuditKey ? { SECOND_SHIFT_AUDIT_SIGNING_KEY_WRAPPED: 'audit-signing-key-wrapped' } : { SECOND_SHIFT_AUDIT_SIGNING_KEY: 'audit-signing-key' }
var references = union(platformVaultReferences, teamsVaultReferences, breakGlassReferences, auditKeyReferences, {
  SECOND_SHIFT_PG_DSN: 'postgres-dsn'
  SECOND_SHIFT_OIDC_CLIENT_SECRET: 'oidc-client-secret'
  SECOND_SHIFT_OIDC_SESSION_SECRET: 'oidc-session-secret'
  SECOND_SHIFT_ENCRYPTION_KEY: 'deployment-encryption-key'
  SECOND_SHIFT_ENCRYPTION_KEY_DIGEST: 'deployment-encryption-key-digest'
})
var secretNames = union(map(items(references), reference => reference.value), [])

resource vault 'Microsoft.KeyVault/vaults@2023-07-01' existing = {
  name: vaultName
}

resource envSecrets 'Microsoft.KeyVault/vaults/secrets@2023-07-01' existing = [
  for name in secretNames: {
    parent: vault
    name: name
  }
]

resource secretAccess 'Microsoft.Authorization/roleAssignments@2022-04-01' = [
  for (name, i) in secretNames: {
    scope: envSecrets[i]
    name: guid(envSecrets[i].id, identity.id, 'read')
    properties: {
      roleDefinitionId: subscriptionResourceId('Microsoft.Authorization/roleDefinitions', '4633458b-17de-408a-b874-0445c86b69e6')
      principalId: identity.properties.principalId
      principalType: 'ServicePrincipal'
    }
  }
]

resource identity 'Microsoft.ManagedIdentity/userAssignedIdentities@2023-01-31' existing = {
  name: '${prefix}-service'
}

resource appsEnvironment 'Microsoft.App/managedEnvironments@2024-03-01' existing = {
  name: '${prefix}-apps'
}

resource registry 'Microsoft.ContainerRegistry/registries@2023-07-01' existing = {
  name: 'ssregistry${suffix}'
}

var settings = union({ SECOND_SHIFT_CLIENT_ID: prefix }, platformSettings, {
  SECOND_SHIFT_HOME: dataPath
  SECOND_SHIFT_CONFIG_OVERLAY: '/opt/second-shift/service.toml'
  SECOND_SHIFT_PUBLIC_URL: publicOrigin
  SECOND_SHIFT_DASHBOARD_REQUIRE_AUTH: '1'
  SECOND_SHIFT_OIDC_ENABLED: '1'
  SECOND_SHIFT_OIDC_CLIENT_ID: entraClientId
  SECOND_SHIFT_OIDC_ISSUER: issuer
  SECOND_SHIFT_OIDC_AUDIENCE: entraClientId
  SECOND_SHIFT_OIDC_ALGORITHMS: 'RS256'
  SECOND_SHIFT_OIDC_JWKS_URI: '${entraOrigin}/discovery/v2.0/keys'
  SECOND_SHIFT_OIDC_AUTHORIZATION_ENDPOINT: '${loginBase}/authorize'
  SECOND_SHIFT_OIDC_TOKEN_ENDPOINT: '${loginBase}/token'
  SECOND_SHIFT_OIDC_END_SESSION_ENDPOINT: '${loginBase}/logout'
  SECOND_SHIFT_OIDC_REDIRECT_URI: '${publicOrigin}/auth/callback'
  SECOND_SHIFT_ENCRYPT_AT_REST: '1'
  SECOND_SHIFT_ENCRYPT_STRICT: '1'
  SECOND_SHIFT_ENCRYPT_PER_TENANT: '1'
  SECOND_SHIFT_ENCRYPT_RECORDS: '1'
  SECOND_SHIFT_KMS_KEY_ID: '${vaultUri}keys/second-shift-encryption'
  SECOND_SHIFT_KMS_DEK_CACHE_TTL: '300'
  SECOND_SHIFT_AUDIT_REQUIRE_OFFHOST_KEY: '1'
  SECOND_SHIFT_WORLD_BACKEND: 'postgres'
  SECOND_SHIFT_PG_POOL_SIZE: '8'
  SECOND_SHIFT_DASHBOARD_WORKERS: string(dashboardWorkers)
  SECOND_SHIFT_PG_RLS: '1'
  SECOND_SHIFT_EXTERNAL_AGENTS: '1'
  AZURE_CLIENT_ID: identity.properties.clientId
})

resource app 'Microsoft.App/containerApps@2024-03-01' = {
  name: prefix
  location: location
  identity: {
    type: 'UserAssigned'
    userAssignedIdentities: { '${identity.id}': {} }
  }
  properties: {
    managedEnvironmentId: appsEnvironment.id
    workloadProfileName: 'Consumption'
    configuration: {
      activeRevisionsMode: 'Single'
      ingress: {
        external: !internalIngress
        targetPort: 8000
        transport: 'http'
        allowInsecure: false
        ipSecurityRestrictions: ipSecurityRestrictions
      }
      registries: [
        { server: registry.properties.loginServer, identity: identity.id }
      ]
      secrets: [
        for name in secretNames: {
          name: 's-${uniqueString(name)}'
          keyVaultUrl: '${vaultUri}secrets/${name}${contains(secretVersions, name) && !empty(secretVersions[name]) ? '/${secretVersions[name]}' : ''}'
          identity: identity.id
        }
      ]
    }
    template: {
      terminationGracePeriodSeconds: 30
      scale: { minReplicas: 1, maxReplicas: 1 }
      volumes: [
        {
          name: 'data'
          storageName: storageName
          storageType: 'AzureFile'
          mountOptions: 'uid=10001,gid=10001,dir_mode=0700,file_mode=0600'
        }
      ]
      containers: [
        {
          name: 'second-shift'
          image: '${registry.properties.loginServer}/${image}'
          // https://learn.microsoft.com/en-us/azure/container-apps/containers#allocations
          resources: { cpu: json('4.0'), memory: '8Gi' }
          volumeMounts: [
            { volumeName: 'data', mountPath: dataPath }
          ]
          env: concat(
            map(items(settings), setting => { name: setting.key, value: setting.value }),
            map(items(references), reference => { name: reference.key, secretRef: 's-${uniqueString(reference.value)}' })
          )
          probes: [
            {
              type: 'Startup'
              httpGet: { path: '/readyz', port: 8000 }
              periodSeconds: 5
              timeoutSeconds: 5
              failureThreshold: 30
            }
            {
              type: 'Liveness'
              httpGet: { path: '/livez', port: 8000 }
              periodSeconds: 15
              timeoutSeconds: 3
            }
            {
              type: 'Readiness'
              httpGet: { path: '/readyz', port: 8000 }
              periodSeconds: 10
              timeoutSeconds: 5
            }
          ]
        }
      ]
    }
  }
  dependsOn: [secretAccess]
}

module teams 'teams.bicep' = if (enableTeams) {
  name: 'second-shift-teams-bot'
  params: {
    botName: '${prefix}-teams-${suffix}'
    botAppId: teamsBotAppId
    tenantId: tenantId
    publicOrigin: publicOrigin
  }
}

module frontDoor 'frontdoor.bicep' = if (enableFrontDoor) {
  name: 'second-shift-front-door'
  params: {
    prefix: prefix
    originHostName: app.properties.configuration.ingress.fqdn
    customDomainHostName: frontDoorCustomDomain
    logAnalyticsWorkspaceId: logAnalyticsWorkspaceId
  }
}

output publicOrigin string = publicOrigin
output containerAppFqdn string = app.properties.configuration.ingress.fqdn
output frontDoorHostName string = enableFrontDoor ? frontDoor.outputs.frontDoorHostName : ''
