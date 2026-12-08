param location string = resourceGroup().location
param vaultName string
@description('Object ID of the deployment operator who manages the initial secrets.')
param operatorObjectId string
@allowed(['User', 'ServicePrincipal', 'Group'])
@description('Principal type of the deployment operator for RBAC role assignment.')
param operatorPrincipalType string = 'User'
@allowed(['standard', 'premium'])
@description('Key Vault SKU. Premium provides HSM-backed RSA-HSM wrapping keys.')
param skuName string = 'premium'
@description('Disable public network access once private endpoints are provisioned in infra.bicep.')
param allowPublicNetworkAccess bool = false
@description('Required while infra.bicep reads postgres-admin-password via vault.getSecret(); set false once bootstrap completes.')
param allowTemplateDeployment bool = true
@description('Optional Log Analytics workspace resource ID for Key Vault AuditEvent diagnostics.')
param logAnalyticsWorkspaceId string = ''

resource vault 'Microsoft.KeyVault/vaults@2023-07-01' = {
  name: vaultName
  location: location
  properties: {
    tenantId: subscription().tenantId
    sku: {
      family: 'A'
      name: skuName
    }
    enableRbacAuthorization: true
    enablePurgeProtection: true
    softDeleteRetentionInDays: 90
    enabledForTemplateDeployment: allowTemplateDeployment
    publicNetworkAccess: allowPublicNetworkAccess ? 'Enabled' : 'Disabled'
    networkAcls: {
      bypass: 'AzureServices'
      defaultAction: allowPublicNetworkAccess ? 'Allow' : 'Deny'
    }
  }
}

resource secretOperator 'Microsoft.Authorization/roleAssignments@2022-04-01' = {
  name: guid(vault.id, operatorObjectId, 'secrets-officer')
  scope: vault
  properties: {
    roleDefinitionId: subscriptionResourceId('Microsoft.Authorization/roleDefinitions', 'b86a8fe4-44ce-4948-aee5-eccb2c155cd7')
    principalId: operatorObjectId
    principalType: operatorPrincipalType
  }
}

resource key 'Microsoft.KeyVault/vaults/keys@2023-07-01' = {
  parent: vault
  name: 'second-shift-encryption'
  properties: {
    kty: skuName == 'premium' ? 'RSA-HSM' : 'RSA'
    keySize: 3072
    keyOps: [
      'wrapKey'
      'unwrapKey'
      'sign'
      'verify'
    ]
    rotationPolicy: {
      attributes: {
        expiryTime: 'P18M'
      }
      lifetimeActions: [
        {
          action: { type: 'Rotate' }
          trigger: { timeBeforeExpiry: 'P3M' }
        }
        {
          action: { type: 'Notify' }
          trigger: { timeBeforeExpiry: 'P30D' }
        }
      ]
    }
  }
}

resource diagnostics 'Microsoft.Insights/diagnosticSettings@2021-05-01-preview' = if (!empty(logAnalyticsWorkspaceId)) {
  name: 'keyvault-audit'
  scope: vault
  properties: {
    workspaceId: logAnalyticsWorkspaceId
    logs: [
      { category: 'AuditEvent', enabled: true }
      { category: 'AzurePolicyEvaluationDetails', enabled: true }
    ]
    metrics: [
      { category: 'AllMetrics', enabled: true }
    ]
  }
}

output vaultUri string = vault.properties.vaultUri
