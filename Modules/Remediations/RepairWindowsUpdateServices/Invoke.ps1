#requires -Version 5.1
<#
.SYNOPSIS
    R05 - Repair Windows Update Services remediation module.
.DESCRIPTION
    Restarts wuauserv, BITS, and CryptSvc in order. Each of the three is
    re-checked against the configured allowlist before being touched, even
    though the set is fixed, as defense in depth alongside R03's gate.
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
$remediationId = 'LSDR.REM.RepairWindowsUpdateServices'
$remediationVersion = '1.0.0'

$allowedServices = @()
if ($inputData.PSObject.Properties.Name -contains 'allowedServices' -and $inputData.allowedServices) {
    $allowedServices = @($inputData.allowedServices)
}

$targetServices = @('wuauserv', 'BITS', 'CryptSvc')

$changes = [System.Collections.Generic.List[object]]::new()
$warnings = [System.Collections.Generic.List[object]]::new()
$errors = [System.Collections.Generic.List[object]]::new()
$preconditions = [System.Collections.Generic.List[object]]::new()
$executionStatus = 'Completed'

$successCount = 0
foreach ($svcName in $targetServices) {
    $isAllowed = [bool]($allowedServices | Where-Object { $_ -eq $svcName })
    $preconditions.Add([PSCustomObject]@{ description = "Service '$svcName' is in the configured allowlist"; met = $isAllowed })

    if (-not $isAllowed) {
        $errors.Add([PSCustomObject]@{ code = 'ServiceNotAllowlisted'; message = "Service '$svcName' is not in the configured allowlist; refused." })
        continue
    }

    try {
        $service = Get-Service -Name $svcName -ErrorAction Stop
        $statusBefore = $service.Status.ToString()

        Restart-Service -Name $svcName -Force -ErrorAction Stop

        $deadline = (Get-Date).AddSeconds(20)
        do {
            Start-Sleep -Milliseconds 500
            $service = Get-Service -Name $svcName -ErrorAction Stop
        } while ($service.Status -ne 'Running' -and (Get-Date) -lt $deadline)

        $statusAfter = $service.Status.ToString()
        $changes.Add([PSCustomObject]@{
                type         = 'ServiceRestart'
                description  = "Restarted service '$svcName'"
                serviceName  = $svcName
                statusBefore = $statusBefore
                statusAfter  = $statusAfter
            })

        if ($statusAfter -eq 'Running') {
            $successCount++
        }
        else {
            $warnings.Add([PSCustomObject]@{ code = 'ServiceNotRunningAfterRestart'; message = "Service '$svcName' status is '$statusAfter' after restart." })
        }
    }
    catch {
        $warnings.Add([PSCustomObject]@{ code = 'ServiceRestartFailed'; message = "Failed to restart '$svcName': $($_.Exception.Message)" })
    }
}

if ($successCount -eq 0) {
    $executionStatus = 'Failed'
    $errors.Add([PSCustomObject]@{ code = 'NoServiceRestarted'; message = 'None of the Windows Update services could be restarted.' })
}
elseif ($successCount -lt $targetServices.Count) {
    $executionStatus = 'Completed'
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
