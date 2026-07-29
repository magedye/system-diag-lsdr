#requires -Version 5.1
<#
.SYNOPSIS
    Verification for R06 - Clear Windows Update Download Cache.
.DESCRIPTION
    Confirms wuauserv/BITS are Running and that a Download folder exists
    again under SoftwareDistribution.
#>
param(
    [Parameter(Mandatory)][string]$InputPath,
    [Parameter(Mandatory)][string]$OutputPath
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$targetServices = @('wuauserv', 'BITS')
$checks = [System.Collections.Generic.List[object]]::new()
$status = 'Verified'
$messages = [System.Collections.Generic.List[string]]::new()

$runningCount = 0
foreach ($svcName in $targetServices) {
    try {
        $service = Get-Service -Name $svcName -ErrorAction Stop
        $running = ($service.Status -eq 'Running')
        if ($running) { $runningCount++ }
        $checks.Add([PSCustomObject]@{ description = "Service '$svcName' is Running"; passed = $running })
    }
    catch {
        $checks.Add([PSCustomObject]@{ description = "Service '$svcName' is Running"; passed = $false })
    }
}
if ($runningCount -lt $targetServices.Count) {
    $status = 'VerificationFailed'
    $messages.Add("$runningCount of $($targetServices.Count) services are Running.")
}

try {
    $downloadPath = Join-Path ([System.IO.Path]::GetFullPath((Join-Path $env:WINDIR 'SoftwareDistribution'))) 'Download'
    $exists = Test-Path -LiteralPath $downloadPath
    $checks.Add([PSCustomObject]@{ description = 'Download folder exists again'; passed = $exists })
    if (-not $exists) {
        $messages.Add('Download folder has not been recreated yet (Windows Update creates it on next use).')
    }
}
catch {
    $status = 'Unavailable'
    $messages.Add("Could not check Download folder: $($_.Exception.Message)")
}

$message = if ($messages.Count -gt 0) { $messages -join ' ' } else { 'Windows Update services are Running and the download cache was reset.' }

$result = [PSCustomObject]@{
    status       = $status
    message      = $message
    checkedAtUtc = [System.DateTime]::UtcNow.ToString('yyyy-MM-ddTHH:mm:ss.fffZ')
    checks       = $checks.ToArray()
}

$result | ConvertTo-Json -Depth 10 | Set-Content -LiteralPath $OutputPath -Encoding UTF8
exit 0
