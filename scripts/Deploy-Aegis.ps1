[CmdletBinding(SupportsShouldProcess)]
param([Parameter(Mandatory)][string]$ReleaseTag,[Parameter(Mandatory)][string]$RepositoryUrl,[string]$InstallRoot='C:\Program Files\Aegis',[string]$ConfigRoot='C:\ProgramData\Aegis')
$ErrorActionPreference='Stop'
if ($ReleaseTag -notmatch '^v?[0-9]+\.[0-9]+\.[0-9]+([-.][A-Za-z0-9.]+)?$') { throw 'ReleaseTag must be an explicit semantic version tag.' }
$releaseRoot = Join-Path $InstallRoot 'releases'
$target = Join-Path $releaseRoot $ReleaseTag
if (Test-Path -LiteralPath $target) { throw "Release already exists: $target" }
if (-not $PSCmdlet.ShouldProcess($target, "Deploy release $ReleaseTag from $RepositoryUrl")) { return }
New-Item -ItemType Directory -Path $target -Force | Out-Null
git clone --depth 1 --branch $ReleaseTag --single-branch $RepositoryUrl $target
Push-Location $target
try {
  npm ci
  npm run build
  $envFile=Join-Path $ConfigRoot 'config\.env'
  if (-not (Test-Path -LiteralPath $envFile)) { throw "Protected production configuration not found: $envFile" }
  Get-Content -LiteralPath $envFile | Where-Object { $_ -match '^[A-Za-z_][A-Za-z0-9_]*=' } | ForEach-Object { $name,$value=$_.Split('=',2); [Environment]::SetEnvironmentVariable($name,$value,'Process') }
  npm run db:migrate
  npm prune --omit=dev
} finally { Pop-Location }
$current = Join-Path $InstallRoot 'current'
if (Test-Path -LiteralPath $current) { $previous = Join-Path $InstallRoot 'previous'; if (Test-Path -LiteralPath $previous) { Remove-Item -LiteralPath $previous -Force }; Rename-Item -LiteralPath $current -NewName 'previous' }
New-Item -ItemType Junction -Path $current -Target $target | Out-Null
Write-Host "Deployed $ReleaseTag. Restart the Aegis service and run Test-Health.ps1. Configuration remains under $ConfigRoot."
