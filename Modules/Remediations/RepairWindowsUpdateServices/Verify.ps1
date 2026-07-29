#requires -Version 5.1
<#
.SYNOPSIS
    Verification for R05 - Repair Windows Update Services.
.DESCRIPTION
    Confirms wuauserv, BITS, and CryptSvc are all Running.
#>
param(
    [Parameter(Mandatory)][string]$InputPath,
    [Parameter(Mandatory)][string]$OutputPath
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$targetServices = @('wuauserv', 'BITS', 'CryptSvc')
$checks = [System.Collections.Generic.List[object]]::new()
$status = 'Verified'
$runningCount = 0

foreach ($svcName in $targetServices) {
    try {
        $service = Get-Service -Name $svcName -ErrorAction Stop
        $running = ($service.Status -eq 'Running')
        if ($running) { $runningCount++ }
        $checks.Add([PSCustomObject]@{ description = "Service '$svcName' is Running"; passed = $running; status = $service.Status.ToString() })
    }
    catch {
        $checks.Add([PSCustomObject]@{ description = "Service '$svcName' is Running"; passed = $false; status = 'NotFound' })
    }
}

if ($runningCount -eq 0) {
    $status = 'VerificationFailed'
    $message = 'None of the Windows Update services are Running.'
}
elseif ($runningCount -lt $targetServices.Count) {
    $status = 'VerificationFailed'
    $message = "$runningCount of $($targetServices.Count) Windows Update services are Running."
}
else {
    $message = 'All Windows Update services are Running.'
}

$result = [PSCustomObject]@{
    status       = $status
    message      = $message
    checkedAtUtc = [System.DateTime]::UtcNow.ToString('yyyy-MM-ddTHH:mm:ss.fffZ')
    checks       = $checks.ToArray()
}

$result | ConvertTo-Json -Depth 10 | Set-Content -LiteralPath $OutputPath -Encoding UTF8
exit 0
