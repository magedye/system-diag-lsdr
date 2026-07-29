#requires -Version 5.1
<#
.SYNOPSIS
    D06 - Process and Service Health diagnostic module.
.DESCRIPTION
    Detects stopped automatic services, crash loops, resource-heavy services,
    and selected service dependencies. Does not disable or modify services.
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
$moduleId = 'LSDR.DIAG.ProcessService'
$moduleVersion = '1.0.0'

$metrics = [System.Collections.Generic.List[object]]::new()
$findings = [System.Collections.Generic.List[object]]::new()
$warnings = [System.Collections.Generic.List[object]]::new()
$errors = [System.Collections.Generic.List[object]]::new()
$dataQuality = 'Complete'

# Parameters
$topConsumers = 10
if ($inputData.PSObject.Properties.Name -contains 'parameters' -and $null -ne $inputData.parameters) {
    if ($null -ne $inputData.parameters.PSObject.Properties['topConsumers']) {
        $topConsumers = [int]$inputData.parameters.topConsumers
    }
}
$includeProcessPaths = $false
if ($inputData.PSObject.Properties.Name -contains 'parameters' -and $null -ne $inputData.parameters) {
    if ($null -ne $inputData.parameters.PSObject.Properties['includeProcessPaths']) {
        $includeProcessPaths = [bool]$inputData.parameters.includeProcessPaths
    }
}
$includeStoppedServiceHealth = $true
$stoppedServiceFindingLimit = 20
$includeServiceCrashHistory = $true
if ($inputData.PSObject.Properties.Name -contains 'parameters' -and $null -ne $inputData.parameters) {
    if ($null -ne $inputData.parameters.PSObject.Properties['includeStoppedServiceHealth']) {
        $includeStoppedServiceHealth = [bool]$inputData.parameters.includeStoppedServiceHealth
    }
    if ($null -ne $inputData.parameters.PSObject.Properties['stoppedServiceFindingLimit']) {
        $stoppedServiceFindingLimit = [Math]::Max(
            0,
            [Math]::Min(100, [int]$inputData.parameters.stoppedServiceFindingLimit)
        )
    }
    if ($null -ne $inputData.parameters.PSObject.Properties['includeServiceCrashHistory']) {
        $includeServiceCrashHistory = [bool]$inputData.parameters.includeServiceCrashHistory
    }
}

function ConvertTo-LsdrProcessStartTimeUtc {
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [AllowNull()]
        [object]$CreationDate
    )

    if ($null -eq $CreationDate) {
        return $null
    }
    try {
        return ([datetime]$CreationDate).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ss.fffZ')
    }
    catch {
        return $null
    }
}

function Get-LsdrProcessApplicationName {
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory)]
        [string]$ProcessName,

        [AllowNull()]
        [string]$ExecutablePath
    )

    if ([string]::IsNullOrWhiteSpace($ExecutablePath)) {
        return $ProcessName
    }
    try {
        $description = [System.Diagnostics.FileVersionInfo]::GetVersionInfo($ExecutablePath).FileDescription
        if (-not [string]::IsNullOrWhiteSpace($description)) {
            return $description
        }
    }
    catch {
        # Process name is the safe fallback when version metadata is unavailable.
        $null = $_.Exception
    }
    return $ProcessName
}

try {
    # --- Stopped Automatic Services ---
    $autoServices = @()
    if ($includeStoppedServiceHealth) {
        $autoServices = @(Get-CimInstance -ClassName Win32_Service -Filter "StartMode='Auto'")
        $stoppedAutoCandidates = @($autoServices | Where-Object { $_.State -eq 'Stopped' -and $_.Name -notin @('WSearch', 'SysMain') })

        # WMI's StartMode='Auto' does not distinguish trigger-start services
        # from plain automatic ones. A trigger-start service is expected to
        # remain stopped until its trigger fires, so it must not be treated as
        # a service-health failure.
        $stoppedAuto = @($stoppedAutoCandidates | Where-Object {
                -not (Test-Path -LiteralPath "HKLM:\SYSTEM\CurrentControlSet\Services\$($_.Name)\TriggerInfo")
            })
        $stoppedCount = $stoppedAuto.Count

        $metrics.Add([PSCustomObject]@{
            metricId = 'service.automatic.stopped.count'; name = 'Stopped Automatic Services'
            value = $stoppedCount; unit = 'Count'; aggregation = 'Count'; targetKey = 'Host'
            dataQuality = 'Complete'; sampleStartUtc = $null; sampleEndUtc = $null
            referenceRange = $null; sensitivity = 'Low'
        })

        if ($stoppedCount -gt 0 -and $stoppedServiceFindingLimit -gt 0) {
            # One finding per exact service target is required before Core may
            # offer the allowlisted single-service remediation. The explicit
            # limit bounds the result without hiding the aggregate metric.
            foreach ($stoppedService in @($stoppedAuto | Select-Object -First $stoppedServiceFindingLimit)) {
                $findings.Add([PSCustomObject]@{
                    findingId = [guid]::NewGuid().ToString(); ruleId = 'SVC.AutoStopped'
                    moduleId = $moduleId; category = 'ProcessService'; targetKey = $stoppedService.Name
                    status = 'Finding'; severity = 'Medium'; confidence = 'High'
                    dataQuality = 'Complete'; title = "Automatic service '$($stoppedService.Name)' is stopped"
                    summary = "Automatic service '$($stoppedService.DisplayName)' ($($stoppedService.Name)) is stopped. This may indicate a service failure, dependency issue, or intentional administrative action."
                    evidence = @([PSCustomObject]@{
                        evidenceType = 'Service'; source = $moduleId; label = 'Service State'
                        value = 'Stopped'; unit = 'State'; targetKey = $stoppedService.Name
                        observedAtUtc = $startedAtStr; summary = "StartMode=Auto; State=Stopped"; sensitivity = 'Low'
                    })
                    possibleCauses = @('Service crash', 'Dependency failure', 'Startup race condition', 'Manual stop'); likelyCause = $null
                    temporalContext = $null; recommendation = 'Investigate the service and restart it only when it is an approved allowlisted target.'
                    suggestedRemediationIds = @('LSDR.REM.RestartAllowedService'); references = @()
                })
            }
        }
    }

    # --- Top CPU-consuming processes ---
    # System Idle Process (PID 0) is excluded: WMI attributes accumulated idle
    # time to it as KernelModeTime, which would both dominate the cumulative
    # total (skewing every real process's percentage toward zero) and, left in
    # the sort, falsely appear as the "top" CPU consumer.
    $processProperties = @('ProcessId', 'Name', 'WorkingSetSize', 'KernelModeTime', 'UserModeTime', 'CreationDate')
    if ($includeProcessPaths) {
        $processProperties += 'ExecutablePath'
    }
    $rawProcesses = @(Get-CimInstance -ClassName Win32_Process -Property $processProperties |
        Where-Object { $_.ProcessId -ne 0 })
    $processes = [System.Collections.Generic.List[object]]::new()
    foreach ($rawProcess in $rawProcesses) {
        $processStartTimeUtc = ConvertTo-LsdrProcessStartTimeUtc -CreationDate $rawProcess.CreationDate
        $executablePath = $null
        $pathDataQuality = 'NotRequested'
        if ($includeProcessPaths) {
            $pathDataQuality = 'Unavailable'
            if ($null -ne $rawProcess.PSObject.Properties['ExecutablePath'] -and
                -not [string]::IsNullOrWhiteSpace([string]$rawProcess.ExecutablePath)) {
                $executablePath = [string]$rawProcess.ExecutablePath
                $pathDataQuality = 'Complete'
            }
        }
        $identityKey = if ([string]::IsNullOrWhiteSpace($processStartTimeUtc)) {
            "$($rawProcess.ProcessId)|Unavailable"
        }
        else {
            "$($rawProcess.ProcessId)|$processStartTimeUtc"
        }
        $processes.Add([PSCustomObject]@{
                ProcessId           = [int]$rawProcess.ProcessId
                Name                = [string]$rawProcess.Name
                ApplicationName     = Get-LsdrProcessApplicationName -ProcessName ([string]$rawProcess.Name) -ExecutablePath $executablePath
                ExecutablePath      = $executablePath
                ProcessStartTimeUtc = $processStartTimeUtc
                IdentityKey         = $identityKey
                PathDataQuality     = $pathDataQuality
                WorkingSetSize      = [long]$rawProcess.WorkingSetSize
                KernelModeTime      = [double]$rawProcess.KernelModeTime
                UserModeTime        = [double]$rawProcess.UserModeTime
            })
    }
    $totalKernel = ($processes | Measure-Object -Property KernelModeTime -Sum).Sum
    $totalUser = ($processes | Measure-Object -Property UserModeTime -Sum).Sum
    $totalCpuTime = $totalKernel + $totalUser

    if ($totalCpuTime -gt 0) {
        $topProcs = $processes | Sort-Object { ($_.KernelModeTime + $_.UserModeTime) } -Descending | Select-Object -First $topConsumers
        $procList = [System.Collections.Generic.List[object]]::new()
        foreach ($p in $topProcs) {
            $cpuTime = $p.KernelModeTime + $p.UserModeTime
            $pct = [math]::Round(($cpuTime / $totalCpuTime) * 100, 1)
            $procList.Add([PSCustomObject]@{
                processId = $p.ProcessId; name = $p.Name; applicationName = $p.ApplicationName
                executablePath = $p.ExecutablePath; processStartTimeUtc = $p.ProcessStartTimeUtc
                identityKey = $p.IdentityKey; pathDataQuality = $p.PathDataQuality
                cpuPercent = $pct; workingSetMB = [math]::Round($p.WorkingSetSize / 1MB, 1)
            })
        }
        $metrics.Add([PSCustomObject]@{
            metricId = 'process.topConsumers'; name = 'Top CPU Processes'
            value = ($procList | ConvertTo-Json -Depth 5 -Compress); unit = 'List'; aggregation = 'State'
            targetKey = 'Host'; dataQuality = 'Complete'; sampleStartUtc = $null; sampleEndUtc = $null
            referenceRange = $null; sensitivity = if ($includeProcessPaths) { 'Moderate' } else { 'Low' }
        })

        # Flag any single process using > 50% cumulative CPU time
        foreach ($p in $topProcs) {
            $cpuTime = $p.KernelModeTime + $p.UserModeTime
            $pct = ($cpuTime / $totalCpuTime) * 100
            if ($pct -gt 50) {
                $findings.Add([PSCustomObject]@{
                    findingId = [guid]::NewGuid().ToString(); ruleId = 'PROC.HighCpu'
                    moduleId = $moduleId; category = 'ProcessService'; targetKey = $p.IdentityKey
                    status = 'Finding'; severity = 'Medium'; confidence = 'Medium'
                    dataQuality = 'Complete'; title = "Process '$($p.Name)' (PID $($p.ProcessId)) dominates CPU time"
                    summary = "Process '$($p.Name)' (PID $($p.ProcessId)) accounts for $([math]::Round($pct,1))% of cumulative CPU time. This may indicate a runaway or misbehaving process."
                    evidence = @([PSCustomObject]@{
                        evidenceType = 'Performance'; source = $moduleId; label = 'CPU Share'
                        value = [math]::Round($pct, 1); unit = 'Percent'; targetKey = $p.IdentityKey
                        observedAtUtc = $startedAtStr; summary = "Cumulative CPU share: $([math]::Round($pct,1))%"; sensitivity = 'Low'
                    })
                    possibleCauses = @('Runaway process', 'Infinite loop', 'Resource-intensive workload'); likelyCause = $null
                    temporalContext = $null; recommendation = 'Review the process identity, application, and executable path. Save work and close or reconfigure the application through its own UI only when its role is understood; LSDR does not terminate processes or change priorities.'
                    suggestedRemediationIds = @(); references = @()
                })
            }
        }
    }

    # --- Top memory-consuming processes ---
    $totalWS = ($processes | Measure-Object -Property WorkingSetSize -Sum).Sum
    if ($totalWS -gt 0) {
        $topMem = $processes | Sort-Object WorkingSetSize -Descending | Select-Object -First $topConsumers
        $memList = [System.Collections.Generic.List[object]]::new()
        foreach ($p in $topMem) {
            $memList.Add([PSCustomObject]@{
                processId = $p.ProcessId; name = $p.Name; applicationName = $p.ApplicationName
                executablePath = $p.ExecutablePath; processStartTimeUtc = $p.ProcessStartTimeUtc
                identityKey = $p.IdentityKey; pathDataQuality = $p.PathDataQuality
                workingSetMB = [math]::Round($p.WorkingSetSize / 1MB, 1)
            })
        }
        $metrics.Add([PSCustomObject]@{
            metricId = 'process.topMemory'; name = 'Top Memory Processes'
            value = ($memList | ConvertTo-Json -Depth 5 -Compress); unit = 'List'; aggregation = 'State'
            targetKey = 'Host'; dataQuality = 'Complete'; sampleStartUtc = $null; sampleEndUtc = $null
            referenceRange = $null; sensitivity = if ($includeProcessPaths) { 'Moderate' } else { 'Low' }
        })
    }

    # --- Service crash loop detection (event-based) ---
    if ($includeServiceCrashHistory) {
        try {
            $since = $startedAtUtc.AddHours(-24)
            $svcFailEvents = Get-WinEvent -FilterHashtable @{
                LogName = 'System'; Id = 7034, 7031, 7043; StartTime = $since
            } -MaxEvents 50 -ErrorAction Stop

            if ($svcFailEvents.Count -ge 3) {
                $svcNames2 = ($svcFailEvents | Select-Object -First 3 | ForEach-Object { $_.Message.Substring(0, [Math]::Min(80, $_.Message.Length)) }) -join '; '
                $findings.Add([PSCustomObject]@{
                    findingId = [guid]::NewGuid().ToString(); ruleId = 'SVC.CrashLoop'
                    moduleId = $moduleId; category = 'ProcessService'; targetKey = 'Host'
                    status = 'Finding'; severity = 'High'; confidence = 'Medium'
                    dataQuality = 'Complete'; title = "Service crash loop detected ($($svcFailEvents.Count) failures in 24h)"
                    summary = "Multiple service failure events detected in the last 24 hours. This may indicate a crash loop or dependency issue."
                    evidence = @([PSCustomObject]@{
                        evidenceType = 'EventLog'; source = $moduleId; label = 'Service Failures'
                        value = $svcFailEvents.Count; unit = 'Count'; targetKey = 'Host'
                        observedAtUtc = $startedAtStr; summary = $svcNames2; sensitivity = 'Low'
                    })
                    possibleCauses = @('Service crash loop', 'Dependency failure', 'Corrupt service binary', 'Resource exhaustion'); likelyCause = $null
                    temporalContext = $null; recommendation = 'Investigate the failing service. Check dependencies and recent changes.'
                    suggestedRemediationIds = @(); references = @()
                })
            }
        }
        catch {
            # Event log may be unavailable; degrade gracefully
            $warnings.Add([PSCustomObject]@{ code = 'EventLogUnavailable'; message = "Could not query System event log: $($_.Exception.Message)" })
        }
    }

    # --- Total process/service counts ---
    $metrics.Add([PSCustomObject]@{
        metricId = 'process.total.count'; name = 'Total Processes'
        value = $processes.Count; unit = 'Count'; aggregation = 'Count'; targetKey = 'Host'
        dataQuality = 'Complete'; sampleStartUtc = $null; sampleEndUtc = $null
        referenceRange = $null; sensitivity = 'Low'
    })
    if ($includeStoppedServiceHealth) {
        $metrics.Add([PSCustomObject]@{
            metricId = 'service.automatic.count'; name = 'Automatic Services'
            value = $autoServices.Count; unit = 'Count'; aggregation = 'Count'; targetKey = 'Host'
            dataQuality = 'Complete'; sampleStartUtc = $null; sampleEndUtc = $null
            referenceRange = $null; sensitivity = 'Low'
        })
    }
}
catch {
    $dataQuality = 'Partial'
    $errors.Add([PSCustomObject]@{ code = 'ProcessServiceError'; message = $_.Exception.Message })
}

$completedAtUtc = [System.DateTime]::UtcNow
$completedAtStr = $completedAtUtc.ToString('yyyy-MM-ddTHH:mm:ss.fffZ')
$durationMs = [int]($completedAtUtc - $startedAtUtc).TotalMilliseconds

$result = [PSCustomObject]@{
    contractVersion = '1.0'; executionId = $executionId; runId = $runId
    moduleId = $moduleId; moduleVersion = $moduleVersion
    startedAtUtc = $startedAtStr; completedAtUtc = $completedAtStr; durationMs = $durationMs
    executionStatus = if ($errors.Count -eq 0) { 'Completed' } else { 'Partial' }
    dataQuality = $dataQuality; metrics = $metrics.ToArray(); findings = $findings.ToArray()
    warnings = $warnings.ToArray(); errors = $errors.ToArray(); rawOutputReference = $null
}

$result | ConvertTo-Json -Depth 20 | Set-Content -LiteralPath $OutputPath -Encoding UTF8
exit 0
