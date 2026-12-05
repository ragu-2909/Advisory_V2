[CmdletBinding()]
param([string]$OutputPath = ".\host-inspection.json")
$ErrorActionPreference = 'Stop'
$postgresServices = Get-Service -Name '*postgres*' -ErrorAction SilentlyContinue | Select-Object Name, Status, StartType
$listeners = Get-NetTCPConnection -State Listen | Select-Object LocalAddress, LocalPort, OwningProcess
$firewall = Get-NetFirewallProfile | Select-Object Name, Enabled, DefaultInboundAction, DefaultOutboundAction
$os = Get-CimInstance Win32_OperatingSystem | Select-Object Caption, Version, OSArchitecture, TotalVisibleMemorySize, FreePhysicalMemory
$result = [ordered]@{ Timestamp=(Get-Date).ToUniversalTime().ToString('o'); ComputerName=$env:COMPUTERNAME; OS=$os; Node=(node --version 2>$null); Npm=(npm --version 2>$null); PostgreSQLServices=$postgresServices; Listeners=$listeners; FirewallProfiles=$firewall; Disks=(Get-PSDrive -PSProvider FileSystem | Select-Object Name,Used,Free,Root) }
$result | ConvertTo-Json -Depth 6 | Set-Content -LiteralPath $OutputPath -Encoding UTF8
Write-Host "Read-only inspection written to $((Resolve-Path $OutputPath).Path)"
Write-Warning 'Review approved access method and vendor permissions manually; this script cannot infer organizational approval.'
