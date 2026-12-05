[CmdletBinding(SupportsShouldProcess,ConfirmImpact='High')]param(
  [Parameter(Mandatory)][string]$PgRestorePath,
  [Parameter(Mandatory)][ValidatePattern('^[a-z][a-z0-9_]*$')][string]$DatabaseName,
  [Parameter(Mandatory)][string]$BackupPath,
  [string]$DatabaseHost='127.0.0.1',
  [int]$Port=5432,
  [string]$DatabaseUser='aegis_app'
)
$ErrorActionPreference='Stop'
if (-not (Test-Path -LiteralPath $PgRestorePath -PathType Leaf)) { throw 'pg_restore path is invalid.' }
if (-not (Test-Path -LiteralPath $BackupPath -PathType Leaf)) { throw 'Backup file was not found.' }
if ($PSCmdlet.ShouldProcess("${DatabaseHost}:$Port/$DatabaseName",'Restore Aegis backup (target must be empty and approved)')) {
  & $PgRestorePath --single-transaction --exit-on-error --no-owner --no-acl --host=$DatabaseHost --port=$Port --username=$DatabaseUser --dbname=$DatabaseName $BackupPath
  if ($LASTEXITCODE -ne 0) { throw "pg_restore failed with exit code $LASTEXITCODE" }
}
