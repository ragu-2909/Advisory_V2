[CmdletBinding()]param([string]$Uri='http://127.0.0.1:8080/api/health')
$result=Invoke-RestMethod -Uri $Uri -Method Get -TimeoutSec 10
if ($result.status -ne 'ok') { throw "Unhealthy response: $($result | ConvertTo-Json -Compress)" }
$result | ConvertTo-Json
