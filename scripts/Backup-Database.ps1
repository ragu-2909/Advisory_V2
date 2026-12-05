[CmdletBinding()]param(
  [Parameter(Mandatory)][string]$PgDumpPath,
  [Parameter(Mandatory)][ValidatePattern('^[a-z][a-z0-9_]*$')][string]$DatabaseName,
  [Parameter(Mandatory)][string]$OutputDirectory,
  [string]$DatabaseHost='127.0.0.1',
  [int]$Port=5432,
  [string]$DatabaseUser='aegis_app'
)
$ErrorActionPreference='Stop'
if (-not (Test-Path -LiteralPath $PgDumpPath -PathType Leaf)) { throw 'pg_dump path is invalid.' }
New-Item -ItemType Directory -Path $OutputDirectory -Force | Out-Null
$output=Join-Path (Resolve-Path $OutputDirectory) "aegis-$((Get-Date).ToUniversalTime().ToString('yyyyMMdd-HHmmss')).dump"
& $PgDumpPath --format=custom --no-owner --no-acl --host=$DatabaseHost --port=$Port --username=$DatabaseUser --dbname=$DatabaseName --file=$output
if ($LASTEXITCODE -ne 0) { throw "pg_dump failed with exit code $LASTEXITCODE" }
Get-FileHash -LiteralPath $output -Algorithm SHA256 | Format-List
