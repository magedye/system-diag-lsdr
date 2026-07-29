#requires -Version 5.1
<#
.SYNOPSIS
    R01 - Clear DNS Client Cache remediation module.
.DESCRIPTION
    Flushes the local DNS client resolver cache. Read/write scope is limited
    to the DNS client cache; no files or other services are touched.
#>
param(
    [Parameter(Mandatory)][string]$InputPath,
    [Parameter(Mandatory)][string]$OutputPath
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$startedAtUtc = [System.DateTime]::UtcNow
$startedAtStr = $startedAtUtc.ToString('yyyy-MM-ddTHH:mm:ss.fffZ')

$inputData = Get-Content -LiteralPath $InputPath -Raw -Encoding UTF8 | ConvertFrom-Json
$executionId = $inputData.executionId
$runId = $inputData.runId
$remediationId = 'LSDR.REM.ClearDnsCache'
$remediationVersion = '1.0.0'

$changes = [System.Collections.Generic.List[object]]::new()
$warnings = [System.Collections.Generic.List[object]]::new()
$errors = [System.Collections.Generic.List[object]]::new()
$preconditions = [System.Collections.Generic.List[object]]::new()
$executionStatus = 'Completed'

try {
    $dnsService = Get-Service -Name 'Dnscache' -ErrorAction Stop
    $serviceRunning = ($dnsService.Status -eq 'Running')
    $preconditions.Add([PSCustomObject]@{ description = 'DNS Client (Dnscache) service is running'; met = $serviceRunning })

    if (-not $serviceRunning) {
        $executionStatus = 'Failed'
        $errors.Add([PSCustomObject]@{ code = 'DnsCacheServiceNotRunning'; message = "Dnscache service status is '$($dnsService.Status)'; cannot flush cache." })
    }
    else {
        $beforeCount = 0
        try {
            $beforeCount = @(Get-DnsClientCache -ErrorAction Stop).Count
        }
        catch {
            $warnings.Add([PSCustomObject]@{ code = 'CacheCountUnavailable'; message = "Could not enumerate cache before clearing: $($_.Exception.Message)" })
        }

        Clear-DnsClientCache -ErrorAction Stop

        $afterCount = 0
        try {
            $afterCount = @(Get-DnsClientCache -ErrorAction Stop).Count
        }
        catch {
            # Empty cache commonly throws "no objects found" - treat as zero, not an error
            $afterCount = 0
        }

        $changes.Add([PSCustomObject]@{
                type          = 'CacheClear'
                description   = "Cleared DNS client cache ($beforeCount entries before, $afterCount after)"
                entriesBefore = $beforeCount
                entriesAfter  = $afterCount
            })
    }
}
catch {
    $executionStatus = 'Failed'
    $errors.Add([PSCustomObject]@{ code = 'DnsCacheClearError'; message = $_.Exception.Message })
}

$completedAtUtc = [System.DateTime]::UtcNow.ToString('yyyy-MM-ddTHH:mm:ss.fffZ')

$result = [PSCustomObject]@{
    contractVersion      = '1.0'
    executionId          = $executionId
    runId                = $runId
    remediationId        = $remediationId
    remediationVersion   = $remediationVersion
    startedAtUtc         = $startedAtStr
    completedAtUtc       = $completedAtUtc
    executionStatus      = $executionStatus
    riskLevel            = $inputData.riskLevel
    simulationMode       = $inputData.simulationMode
    previewShown         = $inputData.previewShown
    approvalMethod       = $inputData.approvalMethod
    preconditions        = $preconditions.ToArray()
    changes              = $changes.ToArray()
    verification         = [PSCustomObject]@{}
    warnings             = $warnings.ToArray()
    errors               = $errors.ToArray()
    restartRequired      = $inputData.restartRequired
    rollbackAvailability = $inputData.rollbackAvailability
}

$result | ConvertTo-Json -Depth 20 | Set-Content -LiteralPath $OutputPath -Encoding UTF8
exit 0
