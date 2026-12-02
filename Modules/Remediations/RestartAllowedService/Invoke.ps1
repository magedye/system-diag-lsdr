#requires -Version 5.1
<#
.SYNOPSIS
    R04 - Restart Allowlisted Service remediation module.
.DESCRIPTION
    Restarts exactly one Windows service, gated by an exact (case-insensitive)
    match against the configured allowlist. This is the safety-critical
    boundary for the whole remediation: a target that does not exactly match
    an allowlisted service name is refused before any service is touched.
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
$remediationId = 'LSDR.REM.RestartAllowedService'
$remediationVersion = '1.0.0'
$target = $null
if ($inputData.PSObject.Properties.Name -contains 'target' -and $inputData.target) {
    $target = [string]$inputData.target
}

$allowedServices = @()
if ($inputData.PSObject.Properties.Name -contains 'allowedServices' -and $inputData.allowedServices) {
    $allowedServices = @($inputData.allowedServices)
}

$changes = [System.Collections.Generic.List[object]]::new()
$warnings = [System.Collections.Generic.List[object]]::new()
$errors = [System.Collections.Generic.List[object]]::new()
$preconditions = [System.Collections.Generic.List[object]]::new()
$executionStatus = 'Completed'

# --- Safety gate: exact, case-insensitive match against the allowlist only ---
$isAllowed = $false
if ($target -and -not [Management.Automation.WildcardPattern]::ContainsWildcardCharacters($target)) {
    $isAllowed = [bool]($allowedServices | Where-Object { $_ -eq $target })
}
$preconditions.Add([PSCustomObject]@{ description = "Target service '$target' is in the configured allowlist"; met = $isAllowed })

if (-not $target) {
    $executionStatus = 'Failed'
    $errors.Add([PSCustomObject]@{ code = 'NoTargetSpecified'; message = 'RestartAllowedService requires -Target to name a service.' })
}
elseif (-not $isAllowed) {
    $executionStatus = 'Failed'
    $errors.Add([PSCustomObject]@{ code = 'ServiceNotAllowlisted'; message = "Service '$target' is not in the configured remediation allowlist ($($allowedServices -join ', ')). Refused." })
}
else {
    $service = $null
    try {
        $matches = @(Get-Service -Name $target -ErrorAction Stop | Where-Object Name -IEQ $target)
        if ($matches.Count -ne 1) { throw 'Service identity is ambiguous or unavailable.' }
        $service = $matches[0]
        $preconditions.Add([PSCustomObject]@{ description = "Target service '$target' exists on this host"; met = $true })
    }
    catch {
        $preconditions.Add([PSCustomObject]@{ description = "Target service '$target' exists on this host"; met = $false })
        $executionStatus = 'Failed'
        $errors.Add([PSCustomObject]@{ code = 'ServiceNotFound'; message = "Service '$target' was not found on this host: $($_.Exception.Message)" })
    }

    if ($null -ne $service) {
        try {
            $statusBefore = $service.Status.ToString()
            Restart-Service -InputObject $service -ErrorAction Stop

            $deadline = (Get-Date).AddSeconds(30)
            do {
                Start-Sleep -Milliseconds 500
                $service.Refresh()
            } while ($service.Status -ne 'Running' -and (Get-Date) -lt $deadline)
            $statusAfter = $service.Status.ToString()

            $changes.Add([PSCustomObject]@{
                    type         = 'ServiceRestart'
                    description  = "Restarted service '$target'"
                    serviceName  = $target
                    statusBefore = $statusBefore
                    statusAfter  = $statusAfter
                })

            if ($statusAfter -ne 'Running') {
                $executionStatus = 'Failed'
                $errors.Add([PSCustomObject]@{ code = 'ServiceNotRunningAfterRestart'; message = "Service '$target' status is '$statusAfter' after restart, expected 'Running'." })
            }
        }
        catch {
            $executionStatus = 'Failed'
            $errors.Add([PSCustomObject]@{ code = 'ServiceRestartError'; message = $_.Exception.Message })
        }
    }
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
