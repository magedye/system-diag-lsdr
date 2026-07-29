#requires -Version 5.1
<#
.SYNOPSIS
    R06 - Clear Windows Update Download Cache remediation module.
.DESCRIPTION
    Stops wuauserv/BITS, renames %WINDIR%\SoftwareDistribution\Download to a
    timestamped backup (never a permanent delete), then restarts the
    services so Windows recreates a fresh download cache. The backup makes
    this remediation Partially reversible via Rollback.ps1.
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
$remediationId = 'LSDR.REM.ClearWindowsUpdateDownloadCache'
$remediationVersion = '1.0.0'

$allowedServices = @()
if ($inputData.PSObject.Properties.Name -contains 'allowedServices' -and $inputData.allowedServices) {
    $allowedServices = @($inputData.allowedServices)
}

$targetServices = @('wuauserv', 'BITS')

$changes = [System.Collections.Generic.List[object]]::new()
$warnings = [System.Collections.Generic.List[object]]::new()
$errors = [System.Collections.Generic.List[object]]::new()
$preconditions = [System.Collections.Generic.List[object]]::new()
$executionStatus = 'Completed'

$softwareDistributionRoot = [System.IO.Path]::GetFullPath((Join-Path $env:WINDIR 'SoftwareDistribution'))
$downloadPath = Join-Path $softwareDistributionRoot 'Download'

$servicesAllowed = $true
foreach ($svcName in $targetServices) {
    $isAllowed = [bool]($allowedServices | Where-Object { $_ -eq $svcName })
    $preconditions.Add([PSCustomObject]@{ description = "Service '$svcName' is in the configured allowlist"; met = $isAllowed })
    if (-not $isAllowed) { $servicesAllowed = $false }
}

$downloadExists = Test-Path -LiteralPath $downloadPath
$preconditions.Add([PSCustomObject]@{ description = 'SoftwareDistribution\Download folder exists'; met = $downloadExists })

if (-not $servicesAllowed) {
    $executionStatus = 'Failed'
    $errors.Add([PSCustomObject]@{ code = 'ServiceNotAllowlisted'; message = 'wuauserv and/or BITS are not in the configured allowlist; refused.' })
}
else {
    try {
        foreach ($svcName in $targetServices) {
            Stop-Service -Name $svcName -Force -ErrorAction Stop
        }
        $changes.Add([PSCustomObject]@{ type = 'ServiceRestart'; description = 'Stopped wuauserv and BITS'; serviceNames = $targetServices })

        $backupPath = $null
        if ($downloadExists) {
            $backupName = "Download.old-$([System.DateTime]::UtcNow.ToString('yyyyMMdd-HHmmss'))"
            $backupPath = Join-Path $softwareDistributionRoot $backupName
            Rename-Item -LiteralPath $downloadPath -NewName $backupName -ErrorAction Stop
            $changes.Add([PSCustomObject]@{
                    type        = 'FolderRename'
                    description = "Renamed download cache to '$backupName' for safety"
                    originalPath = $downloadPath
                    backupPath   = $backupPath
                })
        }
        else {
            $warnings.Add([PSCustomObject]@{ code = 'DownloadFolderMissing'; message = 'Download folder did not exist; nothing to rename.' })
        }

        foreach ($svcName in $targetServices) {
            Start-Service -Name $svcName -ErrorAction Stop
        }
        $changes.Add([PSCustomObject]@{ type = 'ServiceRestart'; description = 'Restarted wuauserv and BITS'; serviceNames = $targetServices })
    }
    catch {
        $executionStatus = 'Failed'
        $errors.Add([PSCustomObject]@{ code = 'CacheClearError'; message = $_.Exception.Message })

        # Best-effort: make sure the services are left running even if a step failed
        foreach ($svcName in $targetServices) {
            try {
                $svc = Get-Service -Name $svcName -ErrorAction Stop
                if ($svc.Status -ne 'Running') {
                    Start-Service -Name $svcName -ErrorAction Stop
                    $warnings.Add([PSCustomObject]@{ code = 'ServiceRestartedAfterFailure'; message = "Restarted '$svcName' after an error to avoid leaving it stopped." })
                }
            }
            catch {
                $warnings.Add([PSCustomObject]@{ code = 'ServiceRecoveryFailed'; message = "Could not confirm/restart '$svcName' after failure: $($_.Exception.Message)" })
            }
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
