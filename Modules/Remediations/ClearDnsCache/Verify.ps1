#requires -Version 5.1
<#
.SYNOPSIS
    Verification for R01 - Clear DNS Client Cache.
.DESCRIPTION
    Confirms the DNS Client service is still healthy after the cache flush.
    Does not assert the cache is empty: normal name resolution traffic can
    repopulate entries within milliseconds, so an empty cache is not itself
    meaningful evidence of success.
#>
param(
    [Parameter(Mandatory)][string]$InputPath,
    [Parameter(Mandatory)][string]$OutputPath
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$checks = [System.Collections.Generic.List[object]]::new()
$status = 'Verified'
$message = 'DNS Client service is healthy after cache flush.'

try {
    $dnsService = Get-Service -Name 'Dnscache' -ErrorAction Stop
    $running = ($dnsService.Status -eq 'Running')
    $checks.Add([PSCustomObject]@{ description = 'Dnscache service is Running'; passed = $running })

    if (-not $running) {
        $status = 'VerificationFailed'
        $message = "Dnscache service status is '$($dnsService.Status)' after remediation."
    }
}
catch {
    $status = 'Unavailable'
    $message = "Could not verify Dnscache service state: $($_.Exception.Message)"
}

$result = [PSCustomObject]@{
    status       = $status
    message      = $message
    checkedAtUtc = [System.DateTime]::UtcNow.ToString('yyyy-MM-ddTHH:mm:ss.fffZ')
    checks       = $checks.ToArray()
}

$result | ConvertTo-Json -Depth 10 | Set-Content -LiteralPath $OutputPath -Encoding UTF8
exit 0
