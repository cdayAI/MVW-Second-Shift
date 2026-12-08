param location string
param serverName string
param subnetId string
param dnsZoneId string
@secure()
param adminPassword string
@allowed(['ZoneRedundant', 'SameZone', 'Disabled'])
@description('PostgreSQL high availability mode. ZoneRedundant is recommended for production.')
param highAvailabilityMode string = 'ZoneRedundant'
@minValue(7)
@maxValue(35)
@description('Point-in-time backup retention in days.')
param backupRetentionDays int = 35
@allowed(['Enabled', 'Disabled'])
@description('Geo-redundant backup storage for disaster recovery.')
param geoRedundantBackup string = 'Enabled'
@allowed(['User', 'Group', 'ServicePrincipal'])
@description('Optional Microsoft Entra administrator principal type for break-glass DBA access.')
param entraAdminPrincipalType string = 'Group'
@description('Optional Microsoft Entra administrator object ID for PostgreSQL DBA access.')
param entraAdminObjectId string = ''
@description('Optional Microsoft Entra administrator display/UPN name.')
param entraAdminPrincipalName string = ''
@description('Enable pgAudit session/object audit logging.')
param enablePgAudit bool = true
@description('pgAudit log classes to emit when enablePgAudit is true.')
param pgAuditLog string = 'ddl, role, write'
@description('Optional Log Analytics workspace resource ID for PostgreSQL audit and query logs.')
param logAnalyticsWorkspaceId string = ''

resource server 'Microsoft.DBforPostgreSQL/flexibleServers@2024-08-01' = {
  name: serverName
  location: location
  sku: {
    name: 'Standard_D2ds_v5'
    tier: 'GeneralPurpose'
  }
  properties: {
    administratorLogin: 'secondshiftadmin'
    administratorLoginPassword: adminPassword
    version: '16'
    authConfig: {
      activeDirectoryAuth: 'Enabled'
      passwordAuth: 'Enabled'
      tenantId: subscription().tenantId
    }
    highAvailability: {
      mode: highAvailabilityMode
    }
    storage: {
      storageSizeGB: 32
      autoGrow: 'Enabled'
    }
    backup: {
      backupRetentionDays: backupRetentionDays
      geoRedundantBackup: geoRedundantBackup
    }
    network: {
      delegatedSubnetResourceId: subnetId
      privateDnsZoneArmResourceId: dnsZoneId
      publicNetworkAccess: 'Disabled'
    }
  }
}

resource entraAdmin 'Microsoft.DBforPostgreSQL/flexibleServers/administrators@2024-08-01' = if (!empty(entraAdminObjectId) && !empty(entraAdminPrincipalName)) {
  parent: server
  name: entraAdminObjectId
  properties: {
    principalName: entraAdminPrincipalName
    principalType: entraAdminPrincipalType
    tenantId: subscription().tenantId
  }
}

resource requireTls 'Microsoft.DBforPostgreSQL/flexibleServers/configurations@2024-08-01' = {
  parent: server
  name: 'require_secure_transport'
  properties: {
    value: 'on'
    source: 'user-override'
  }
}

resource minTls 'Microsoft.DBforPostgreSQL/flexibleServers/configurations@2024-08-01' = {
  parent: server
  name: 'ssl_min_protocol_version'
  dependsOn: [requireTls]
  properties: {
    value: 'TLSv1.2'
    source: 'user-override'
  }
}

resource logConnections 'Microsoft.DBforPostgreSQL/flexibleServers/configurations@2024-08-01' = {
  parent: server
  name: 'log_connections'
  dependsOn: [minTls]
  properties: {
    value: 'on'
    source: 'user-override'
  }
}

resource logDisconnections 'Microsoft.DBforPostgreSQL/flexibleServers/configurations@2024-08-01' = {
  parent: server
  name: 'log_disconnections'
  dependsOn: [logConnections]
  properties: {
    value: 'on'
    source: 'user-override'
  }
}

resource logCheckpoints 'Microsoft.DBforPostgreSQL/flexibleServers/configurations@2024-08-01' = {
  parent: server
  name: 'log_checkpoints'
  dependsOn: [logDisconnections]
  properties: {
    value: 'on'
    source: 'user-override'
  }
}

resource sharedPreloadLibraries 'Microsoft.DBforPostgreSQL/flexibleServers/configurations@2024-08-01' = if (enablePgAudit) {
  parent: server
  name: 'shared_preload_libraries'
  dependsOn: [logCheckpoints]
  properties: {
    value: 'pgaudit'
    source: 'user-override'
  }
}

resource pgAuditLogConfig 'Microsoft.DBforPostgreSQL/flexibleServers/configurations@2024-08-01' = if (enablePgAudit) {
  parent: server
  name: 'pgaudit.log'
  dependsOn: [sharedPreloadLibraries]
  properties: {
    value: pgAuditLog
    source: 'user-override'
  }
}

resource diagnostics 'Microsoft.Insights/diagnosticSettings@2021-05-01-preview' = if (!empty(logAnalyticsWorkspaceId)) {
  name: 'postgres-diagnostics'
  scope: server
  properties: {
    workspaceId: logAnalyticsWorkspaceId
    logs: [
      { category: 'PostgreSQLLogs', enabled: true }
    ]
    metrics: [
      { category: 'AllMetrics', enabled: true }
    ]
  }
}

output host string = server.properties.fullyQualifiedDomainName
output serverId string = server.id
