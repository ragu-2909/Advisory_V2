[CmdletBinding(SupportsShouldProcess, ConfirmImpact='High')]
param([Parameter(Mandatory)][string]$PsqlPath,[string]$AdminDatabase='postgres',[string]$AdminUser='postgres',[string]$DatabaseHost='127.0.0.1',[int]$Port=5432,[string]$DatabaseName='aegis',[string]$RoleName='aegis_app')
$ErrorActionPreference='Stop'
if (-not (Test-Path -LiteralPath $PsqlPath -PathType Leaf)) { throw "psql was not found at the exact path: $PsqlPath" }
if ($DatabaseName -notmatch '^[a-z][a-z0-9_]+$' -or $RoleName -notmatch '^[a-z][a-z0-9_]+$') { throw 'Database and role names must be lowercase SQL identifiers.' }
Write-Host "Target PostgreSQL: ${DatabaseHost}:$Port/$AdminDatabase"
Write-Host "New database: $DatabaseName; restricted role: $RoleName"
if (-not $PSCmdlet.ShouldProcess("${DatabaseHost}:$Port", "Create role $RoleName and database $DatabaseName")) { return }
$connection = @('-X', '-v', 'ON_ERROR_STOP=1', '-h', $DatabaseHost, '-p', $Port, '-U', $AdminUser)
function Invoke-AdminSql([string]$TargetDatabase, [string]$Command) {
  & $PsqlPath @connection -d $TargetDatabase -c $Command
  if ($LASTEXITCODE -ne 0) { throw "psql failed with exit code $LASTEXITCODE. Inspect the dedicated role/database before retrying." }
}
Invoke-AdminSql $AdminDatabase "CREATE ROLE $RoleName NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT;"
Invoke-AdminSql $AdminDatabase "\password $RoleName"
Invoke-AdminSql $AdminDatabase "CREATE DATABASE $DatabaseName OWNER $RoleName;"
Invoke-AdminSql $DatabaseName "REVOKE CREATE ON SCHEMA public FROM PUBLIC; CREATE SCHEMA aegis AUTHORIZATION $RoleName;"
Invoke-AdminSql $AdminDatabase "ALTER ROLE $RoleName LOGIN;"
