#requires -Version 5.1
<#
.SYNOPSIS
    R07 - Repair System Files remediation module.
.DESCRIPTION
    Runs sfc.exe /scannow as a child process and reports its numeric exit
    code. sfc.exe has no structured API and its console text is
    locale-sensitive, so this module deliberately does not parse that text
    for a pass/fail verdict - only the process exit code is treated as
    authoritative, exactly like every other structured-interface check in
    this toolkit.
.NOTES
    A known limitation shared with the rest of the isolated-process design:
    if the parent orchestrator kills this host process after timeoutSeconds,
    a still-running sfc.exe child is not guaranteed to be terminated with it
    (no Job Object is used, since P/Invoke is prohibited in this project).
    Choose a generous timeoutSeconds for this remediation.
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
$remediationId = 'LSDR.REM.RepairSystemFiles'
$remediationVersion = '1.0.0'

$changes = [System.Collections.Generic.List[object]]::new()
$warnings = [System.Collections.Generic.List[object]]::new()
$errors = [System.Collections.Generic.List[object]]::new()
$preconditions = [System.Collections.Generic.List[object]]::new()
$executionStatus = 'Completed'

$isElevated = $false
if ($inputData.PSObject.Properties.Name -contains 'isElevated') {
    $isElevated = [bool]$inputData.isElevated
}
$preconditions.Add([PSCustomObject]@{ description = 'Running with administrative privileges'; met = $isElevated })

if (-not $isElevated) {
    $executionStatus = 'Failed'
    $errors.Add([PSCustomObject]@{ code = 'NotElevated'; message = 'sfc.exe /scannow requires an elevated process.' })
}
else {
    try {
        $sfcPath = Join-Path $env:WINDIR 'System32\sfc.exe'

        $psi = [System.Diagnostics.ProcessStartInfo]::new()
        $psi.FileName = $sfcPath
        $psi.Arguments = '/scannow'
        $psi.UseShellExecute = $false
        $psi.RedirectStandardOutput = $true
        $psi.RedirectStandardError = $true
        $psi.CreateNoWindow = $true

        $process = [System.Diagnostics.Process]::new()
        $process.StartInfo = $psi
        $null = $process.Start()
        $stdout = $process.StandardOutput.ReadToEnd()
        $null = $process.StandardError.ReadToEnd()
        $process.WaitForExit()
        $exitCode = $process.ExitCode
        $process.Dispose()

        $changes.Add([PSCustomObject]@{
                type        = 'SystemFileRepair'
                description = "Ran sfc.exe /scannow (exit code $exitCode)"
                exitCode    = $exitCode
                outputBytes = $stdout.Length
            })

        if ($exitCode -ne 0) {
            $warnings.Add([PSCustomObject]@{ code = 'SfcNonZeroExit'; message = "sfc.exe /scannow returned exit code $exitCode. Review manually; this tool does not parse the scan's text output for a verdict." })
        }
    }
    catch {
        $executionStatus = 'Failed'
        $errors.Add([PSCustomObject]@{ code = 'SfcLaunchError'; message = $_.Exception.Message })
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
