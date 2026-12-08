param location string = resourceGroup().location
param prefix string
param vaultName string
@description('VNet address space CIDR. Override if 10.70.0.0/16 overlaps with peered corporate networks.')
param vnetAddressPrefix string = '10.70.0.0/16'
@description('Container Apps infrastructure subnet CIDR (/23 minimum).')
param appsSubnetPrefix string = '10.70.0.0/23'
@description('PostgreSQL Flexible Server delegated subnet CIDR.')
param dbSubnetPrefix string = '10.70.2.0/27'
@description('Private Endpoints subnet CIDR for Key Vault, Storage, and Container Registry.')
param privateEndpointSubnetPrefix string = '10.70.3.0/27'
@description('Provision Private Endpoints and Private DNS zones for Key Vault, Azure Files, and ACR.')
param enablePrivateEndpoints bool = true
@description('Temporarily allow public network access to ACR for image pushes outside the VNet.')
param allowAcrPublicAccess bool = false
@description('Enable zone redundancy for the Container Apps environment.')
param zoneRedundant bool = true
@allowed(['ZoneRedundant', 'SameZone', 'Disabled'])
param postgresHighAvailabilityMode string = 'ZoneRedundant'
@allowed(['Enabled', 'Disabled'])
param postgresGeoRedundantBackup string = 'Enabled'
@allowed(['Standard_LRS', 'Standard_ZRS', 'Standard_GRS'])
param storageSku string = 'Standard_ZRS'
@allowed(['Basic', 'Standard', 'Premium'])
@description('Container Registry SKU. Premium is required for Private Endpoints.')
param registrySku string = 'Premium'
@description('Source IP prefix or service tag permitted inbound on HTTPS 443 to Container Apps NSG (set AzureFrontDoor.Backend when fronted by Front Door).')
param httpsInboundSourcePrefix string = 'Internet'
@description('Deploy the Container Apps managed environment internal-only with no public VIP.')
param internalEnvironment bool = false
@minValue(30)
@maxValue(730)
param logRetentionDays int = 90

var suffix = uniqueString(resourceGroup().id, prefix)
var storageName = 'ss${suffix}'
var registryName = 'ssregistry${suffix}'

resource vault 'Microsoft.KeyVault/vaults@2023-07-01' existing = {
  name: vaultName
}

resource encryptionKey 'Microsoft.KeyVault/vaults/keys@2023-07-01' existing = {
  parent: vault
  name: 'second-shift-encryption'
}

resource identity 'Microsoft.ManagedIdentity/userAssignedIdentities@2023-01-31' = {
  name: '${prefix}-service'
  location: location
}

resource appsNsg 'Microsoft.Network/networkSecurityGroups@2024-05-01' = {
  name: '${prefix}-apps-nsg'
  location: location
  properties: {
    securityRules: [
      {
        name: 'AllowHttpsInbound'
        properties: {
          priority: 100
          direction: 'Inbound'
          access: 'Allow'
          protocol: 'Tcp'
          sourceAddressPrefix: httpsInboundSourcePrefix
          sourcePortRange: '*'
          destinationAddressPrefix: '*'
          destinationPortRange: '443'
        }
      }
      {
        name: 'AllowAzureLoadBalancer'
        properties: {
          priority: 110
          direction: 'Inbound'
          access: 'Allow'
          protocol: '*'
          sourceAddressPrefix: 'AzureLoadBalancer'
          sourcePortRange: '*'
          destinationAddressPrefix: '*'
          destinationPortRange: '*'
        }
      }
    ]
  }
}

resource peNsg 'Microsoft.Network/networkSecurityGroups@2024-05-01' = {
  name: '${prefix}-pe-nsg'
  location: location
  properties: {
    securityRules: [
      {
        name: 'AllowVnetToPrivateEndpoints'
        properties: {
          priority: 100
          direction: 'Inbound'
          access: 'Allow'
          protocol: 'Tcp'
          sourceAddressPrefix: 'VirtualNetwork'
          sourcePortRange: '*'
          destinationAddressPrefix: 'VirtualNetwork'
          destinationPortRanges: ['443', '445']
        }
      }
    ]
  }
}

resource vnet 'Microsoft.Network/virtualNetworks@2024-05-01' = {
  name: '${prefix}-network'
  location: location
  properties: {
    addressSpace: { addressPrefixes: [vnetAddressPrefix] }
  }
}

resource appsSubnet 'Microsoft.Network/virtualNetworks/subnets@2024-05-01' = {
  parent: vnet
  name: 'container-apps'
  properties: {
    addressPrefix: appsSubnetPrefix
    networkSecurityGroup: { id: appsNsg.id }
    delegations: [
      { name: 'container-apps', properties: { serviceName: 'Microsoft.App/environments' } }
    ]
  }
}

resource dbSubnet 'Microsoft.Network/virtualNetworks/subnets@2024-05-01' = {
  parent: vnet
  name: 'postgres'
  dependsOn: [appsSubnet]
  properties: {
    addressPrefix: dbSubnetPrefix
    delegations: [
      { name: 'postgres', properties: { serviceName: 'Microsoft.DBforPostgreSQL/flexibleServers' } }
    ]
  }
}

resource peSubnet 'Microsoft.Network/virtualNetworks/subnets@2024-05-01' = {
  parent: vnet
  name: 'private-endpoints'
  dependsOn: [dbSubnet]
  properties: {
    addressPrefix: privateEndpointSubnetPrefix
    networkSecurityGroup: { id: peNsg.id }
    privateEndpointNetworkPolicies: 'Enabled'
  }
}

resource dns 'Microsoft.Network/privateDnsZones@2024-06-01' = {
  name: '${prefix}.private.postgres.database.azure.com'
  location: 'global'
}

resource dnsLink 'Microsoft.Network/privateDnsZones/virtualNetworkLinks@2024-06-01' = {
  parent: dns
  name: 'service-network'
  location: 'global'
  properties: {
    registrationEnabled: false
    virtualNetwork: { id: vnet.id }
  }
}

resource workspace 'Microsoft.OperationalInsights/workspaces@2023-09-01' = {
  name: '${prefix}-logs'
  location: location
  properties: {
    retentionInDays: logRetentionDays
    sku: { name: 'PerGB2018' }
  }
}

module postgres 'postgres.bicep' = {
  name: '${prefix}-postgres'
  params: {
    location: location
    serverName: '${prefix}-${suffix}'
    subnetId: dbSubnet.id
    dnsZoneId: dns.id
    adminPassword: vault.getSecret('postgres-admin-password')
    highAvailabilityMode: postgresHighAvailabilityMode
    geoRedundantBackup: postgresGeoRedundantBackup
    logAnalyticsWorkspaceId: workspace.id
  }
  dependsOn: [dnsLink]
}

resource environment 'Microsoft.App/managedEnvironments@2024-03-01' = {
  name: '${prefix}-apps'
  location: location
  properties: {
    zoneRedundant: zoneRedundant
    vnetConfiguration: {
      infrastructureSubnetId: appsSubnet.id
      internal: internalEnvironment
    }
    workloadProfiles: [
      { name: 'Consumption', workloadProfileType: 'Consumption' }
    ]
    appLogsConfiguration: {
      destination: 'log-analytics'
      logAnalyticsConfiguration: {
        customerId: workspace.properties.customerId
        sharedKey: workspace.listKeys().primarySharedKey
      }
    }
  }
}

resource storage 'Microsoft.Storage/storageAccounts@2023-05-01' = {
  name: storageName
  location: location
  kind: 'StorageV2'
  sku: { name: storageSku }
  properties: {
    allowBlobPublicAccess: false
    supportsHttpsTrafficOnly: true
    minimumTlsVersion: 'TLS1_2'
    encryption: {
      requireInfrastructureEncryption: true
    }
    publicNetworkAccess: enablePrivateEndpoints ? 'Disabled' : 'Enabled'
    networkAcls: {
      bypass: 'AzureServices'
      defaultAction: enablePrivateEndpoints ? 'Deny' : 'Allow'
    }
  }
}

resource fileService 'Microsoft.Storage/storageAccounts/fileServices@2023-05-01' = {
  parent: storage
  name: 'default'
  properties: {
    protocolSettings: {
      smb: {
        versions: 'SMB3.1.1'
        channelEncryption: 'AES-128-GCM;AES-256-GCM'
      }
    }
    shareDeleteRetentionPolicy: {
      enabled: true
      days: 30
    }
  }
}

resource data 'Microsoft.Storage/storageAccounts/fileServices/shares@2023-05-01' = {
  parent: fileService
  name: 'second-shift-data'
  properties: {
    enabledProtocols: 'SMB'
    shareQuota: 100
  }
}

resource dataMount 'Microsoft.App/managedEnvironments/storages@2024-03-01' = {
  parent: environment
  name: 'second-shift-data'
  properties: {
    azureFile: {
      accountName: storage.name
      // Container Apps managedEnvironments/storages supports accountKey auth only for Azure Files SMB mounts;
      // traffic stays inside the VNet via Private Endpoint over SMB 3.1.1 AES-GCM.
      accountKey: storage.listKeys().keys[0].value
      shareName: data.name
      accessMode: 'ReadWrite'
    }
  }
  dependsOn: [fileDnsGroup, fileDnsLink]
}

resource registry 'Microsoft.ContainerRegistry/registries@2023-07-01' = {
  name: registryName
  location: location
  sku: { name: registrySku }
  properties: {
    adminUserEnabled: false
    anonymousPullEnabled: false
    zoneRedundancy: (registrySku == 'Premium' && zoneRedundant) ? 'Enabled' : 'Disabled'
    publicNetworkAccess: (enablePrivateEndpoints && registrySku == 'Premium' && !allowAcrPublicAccess) ? 'Disabled' : 'Enabled'
    policies: registrySku == 'Premium' ? {
      exportPolicy: {
        status: 'disabled'
      }
    } : {}
  }
}

resource kvDnsZone 'Microsoft.Network/privateDnsZones@2024-06-01' = if (enablePrivateEndpoints) {
  name: 'privatelink.vaultcore.azure.net'
  location: 'global'
}

resource kvDnsLink 'Microsoft.Network/privateDnsZones/virtualNetworkLinks@2024-06-01' = if (enablePrivateEndpoints) {
  parent: kvDnsZone
  name: 'service-network'
  location: 'global'
  properties: {
    registrationEnabled: false
    virtualNetwork: { id: vnet.id }
  }
}

resource kvPrivateEndpoint 'Microsoft.Network/privateEndpoints@2024-05-01' = if (enablePrivateEndpoints) {
  name: '${prefix}-kv-pe'
  location: location
  properties: {
    subnet: { id: peSubnet.id }
    privateLinkServiceConnections: [
      {
        name: 'keyvault'
        properties: {
          privateLinkServiceId: vault.id
          groupIds: ['vault']
        }
      }
    ]
  }
}

resource kvDnsGroup 'Microsoft.Network/privateEndpoints/privateDnsZoneGroups@2024-05-01' = if (enablePrivateEndpoints) {
  parent: kvPrivateEndpoint
  name: 'default'
  properties: {
    privateDnsZoneConfigs: [
      { name: 'keyvault', properties: { privateDnsZoneId: kvDnsZone.id } }
    ]
  }
}

resource fileDnsZone 'Microsoft.Network/privateDnsZones@2024-06-01' = if (enablePrivateEndpoints) {
  name: 'privatelink.file.core.windows.net'
  location: 'global'
}

resource fileDnsLink 'Microsoft.Network/privateDnsZones/virtualNetworkLinks@2024-06-01' = if (enablePrivateEndpoints) {
  parent: fileDnsZone
  name: 'service-network'
  location: 'global'
  properties: {
    registrationEnabled: false
    virtualNetwork: { id: vnet.id }
  }
}

resource filePrivateEndpoint 'Microsoft.Network/privateEndpoints@2024-05-01' = if (enablePrivateEndpoints) {
  name: '${prefix}-file-pe'
  location: location
  properties: {
    subnet: { id: peSubnet.id }
    privateLinkServiceConnections: [
      {
        name: 'storage-file'
        properties: {
          privateLinkServiceId: storage.id
          groupIds: ['file']
        }
      }
    ]
  }
}

resource fileDnsGroup 'Microsoft.Network/privateEndpoints/privateDnsZoneGroups@2024-05-01' = if (enablePrivateEndpoints) {
  parent: filePrivateEndpoint
  name: 'default'
  properties: {
    privateDnsZoneConfigs: [
      { name: 'file', properties: { privateDnsZoneId: fileDnsZone.id } }
    ]
  }
}

resource acrDnsZone 'Microsoft.Network/privateDnsZones@2024-06-01' = if (enablePrivateEndpoints && registrySku == 'Premium') {
  name: 'privatelink.azurecr.io'
  location: 'global'
}

resource acrDnsLink 'Microsoft.Network/privateDnsZones/virtualNetworkLinks@2024-06-01' = if (enablePrivateEndpoints && registrySku == 'Premium') {
  parent: acrDnsZone
  name: 'service-network'
  location: 'global'
  properties: {
    registrationEnabled: false
    virtualNetwork: { id: vnet.id }
  }
}

resource acrPrivateEndpoint 'Microsoft.Network/privateEndpoints@2024-05-01' = if (enablePrivateEndpoints && registrySku == 'Premium') {
  name: '${prefix}-acr-pe'
  location: location
  properties: {
    subnet: { id: peSubnet.id }
    privateLinkServiceConnections: [
      {
        name: 'registry'
        properties: {
          privateLinkServiceId: registry.id
          groupIds: ['registry']
        }
      }
    ]
  }
}

resource acrDnsGroup 'Microsoft.Network/privateEndpoints/privateDnsZoneGroups@2024-05-01' = if (enablePrivateEndpoints && registrySku == 'Premium') {
  parent: acrPrivateEndpoint
  name: 'default'
  properties: {
    privateDnsZoneConfigs: [
      { name: 'registry', properties: { privateDnsZoneId: acrDnsZone.id } }
    ]
  }
}

resource kvDiagnostics 'Microsoft.Insights/diagnosticSettings@2021-05-01-preview' = {
  name: 'keyvault-audit'
  scope: vault
  properties: {
    workspaceId: workspace.id
    logs: [
      { category: 'AuditEvent', enabled: true }
      { category: 'AzurePolicyEvaluationDetails', enabled: true }
    ]
    metrics: [
      { category: 'AllMetrics', enabled: true }
    ]
  }
}

resource fileDiagnostics 'Microsoft.Insights/diagnosticSettings@2021-05-01-preview' = {
  name: 'files-audit'
  scope: fileService
  properties: {
    workspaceId: workspace.id
    logs: [
      { category: 'StorageRead', enabled: true }
      { category: 'StorageWrite', enabled: true }
      { category: 'StorageDelete', enabled: true }
    ]
    metrics: [
      { category: 'Transaction', enabled: true }
    ]
  }
}

resource acrDiagnostics 'Microsoft.Insights/diagnosticSettings@2021-05-01-preview' = {
  name: 'acr-audit'
  scope: registry
  properties: {
    workspaceId: workspace.id
    logs: [
      { category: 'ContainerRegistryRepositoryEvents', enabled: true }
      { category: 'ContainerRegistryLoginEvents', enabled: true }
    ]
    metrics: [
      { category: 'AllMetrics', enabled: true }
    ]
  }
}

resource registryPull 'Microsoft.Authorization/roleAssignments@2022-04-01' = {
  scope: registry
  name: guid(registry.id, identity.id, 'pull')
  properties: {
    roleDefinitionId: subscriptionResourceId('Microsoft.Authorization/roleDefinitions', '7f951dda-4ed3-4680-a7ca-43fe172d538d')
    principalId: identity.properties.principalId
    principalType: 'ServicePrincipal'
  }
}

resource keyAccess 'Microsoft.Authorization/roleAssignments@2022-04-01' = {
  scope: encryptionKey
  name: guid(encryptionKey.id, identity.id, 'crypto')
  properties: {
    roleDefinitionId: subscriptionResourceId('Microsoft.Authorization/roleDefinitions', '12338af0-0e69-4776-bea7-57ae8d297424')
    principalId: identity.properties.principalId
    principalType: 'ServicePrincipal'
  }
}

output registry string = registry.name
output postgresHost string = postgres.outputs.host
output publicOrigin string = 'https://${prefix}.${environment.properties.defaultDomain}'
output logAnalyticsWorkspaceId string = workspace.id
