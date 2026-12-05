$ErrorActionPreference='Stop'
$envFile='C:\ProgramData\Aegis\config\.env'
if (-not (Test-Path -LiteralPath $envFile)) { throw "Protected configuration not found: $envFile" }
Get-Content -LiteralPath $envFile | Where-Object { $_ -match '^[A-Za-z_][A-Za-z0-9_]*=' } | ForEach-Object { $name,$value=$_.Split('=',2); [Environment]::SetEnvironmentVariable($name,$value,'Process') }
Set-Location -LiteralPath 'C:\Program Files\Aegis\current'
node .\dist\server\server\index.js
