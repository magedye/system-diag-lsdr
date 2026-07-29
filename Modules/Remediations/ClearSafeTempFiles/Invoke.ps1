#requires -Version 5.1
<#
.SYNOPSIS
    R04 - Clear Safe Temp Files remediation module.
.DESCRIPTION
    Deletes files older than a minimum age from the current user's temp
    directory only. The deletion root is always %TEMP%, canonicalized; the
    -Target parameter is not used to select a path, so this action cannot be
    redirected outside the approved root. Directory traversal manually skips
    reparse points (junctions/symlinks) rather than trusting -Recurse.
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
$remediationId = 'LSDR.REM.ClearSafeTempFiles'
$remediationVersion = '1.0.0'

$minAgeHours = 24
if ($inputData.PSObject.Properties.Name -contains 'safeTempMinimumAgeHours' -and $inputData.safeTempMinimumAgeHours) {
    $minAgeHours = [int]$inputData.safeTempMinimumAgeHours
}

$changes = [System.Collections.Generic.List[object]]::new()
$warnings = [System.Collections.Generic.List[object]]::new()
$errors = [System.Collections.Generic.List[object]]::new()
$preconditions = [System.Collections.Generic.List[object]]::new()
$executionStatus = 'Completed'

function Get-LsdrSafeTempFiles {
    param([Parameter(Mandatory)][string]$Root)

    $found = [System.Collections.Generic.List[System.IO.FileInfo]]::new()
    $dirsToVisit = [System.Collections.Generic.Queue[string]]::new()
    $dirsToVisit.Enqueue($Root)

    while ($dirsToVisit.Count -gt 0) {
        $current = $dirsToVisit.Dequeue()
        $dirInfo = [System.IO.DirectoryInfo]::new($current)
        if (-not $dirInfo.Exists) { continue }
        if (($dirInfo.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -and ($current -ne $Root)) {
            continue
        }

        try {
            foreach ($file in $dirInfo.GetFiles()) {
                if (-not ($file.Attributes -band [System.IO.FileAttributes]::ReparsePoint)) {
                    $found.Add($file)
                }
            }
            foreach ($subDir in $dirInfo.GetDirectories()) {
                if (-not ($subDir.Attributes -band [System.IO.FileAttributes]::ReparsePoint)) {
                    $dirsToVisit.Enqueue($subDir.FullName)
                }
            }
        }
        catch {
            Write-Verbose "Skipping inaccessible subdirectory '$current': $($_.Exception.Message)"
        }
    }

    return $found
}

try {
    $tempRoot = [System.IO.Path]::GetFullPath($env:TEMP)
    $rootExists = Test-Path -LiteralPath $tempRoot
    $preconditions.Add([PSCustomObject]@{ description = 'The user temp directory exists and is accessible'; met = $rootExists })

    if (-not $rootExists) {
        $executionStatus = 'Failed'
        $errors.Add([PSCustomObject]@{ code = 'TempRootMissing'; message = "Temp directory not found: $tempRoot" })
    }
    else {
        $cutoffUtc = $startedAtUtc.AddHours(-$minAgeHours)
        $candidates = @(Get-LsdrSafeTempFiles -Root $tempRoot | Where-Object { $_.LastWriteTimeUtc -lt $cutoffUtc })

        $deletedCount = 0
        $skippedCount = 0
        $freedBytes = 0L

        foreach ($file in $candidates) {
            try {
                $size = $file.Length
                Remove-Item -LiteralPath $file.FullName -Force -ErrorAction Stop
                $deletedCount++
                $freedBytes += $size
            }
            catch {
                $skippedCount++
            }
        }

        if ($skippedCount -gt 0) {
            $warnings.Add([PSCustomObject]@{ code = 'SomeFilesSkipped'; message = "$skippedCount file(s) were in use or inaccessible and were left in place." })
        }

        $freedMB = [math]::Round($freedBytes / 1MB, 2)
        $changes.Add([PSCustomObject]@{
                type          = 'FileDelete'
                description   = "Deleted $deletedCount file(s) older than $minAgeHours hour(s) from temp, freeing $freedMB MB"
                path          = $tempRoot
                filesDeleted  = $deletedCount
                filesSkipped  = $skippedCount
                bytesFreed    = $freedBytes
                minAgeHours   = $minAgeHours
            })
    }
}
catch {
    $executionStatus = 'Failed'
    $errors.Add([PSCustomObject]@{ code = 'TempCleanupError'; message = $_.Exception.Message })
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
