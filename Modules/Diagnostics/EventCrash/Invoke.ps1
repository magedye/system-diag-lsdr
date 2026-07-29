#requires -Version 5.1
<#
.SYNOPSIS
    D08 - Event, Crash, and Hang Correlation diagnostic module.
.DESCRIPTION
    Correlates Application Error/Hang, WER, BugCheck, Kernel-Power, service
    failures, and recent crash clusters. Does not parse full memory dumps.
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
$moduleId = 'LSDR.DIAG.EventCrash'
$moduleVersion = '1.0.0'

$metrics = [System.Collections.Generic.List[object]]::new()
$findings = [System.Collections.Generic.List[object]]::new()
$warnings = [System.Collections.Generic.List[object]]::new()
$errors = [System.Collections.Generic.List[object]]::new()
$dataQuality = 'Complete'

# Parameters (profile-driven: windowDays takes precedence; windowHours covers short/Quick scans)
$eventWindowDays = 7
$maxEvents = 100
if ($inputData.PSObject.Properties.Name -contains 'parameters' -and $null -ne $inputData.parameters) {
    $moduleParams = $inputData.parameters
    if ($null -ne $moduleParams.PSObject.Properties['windowDays']) {
        $eventWindowDays = [double]$moduleParams.windowDays
    }
    elseif ($null -ne $moduleParams.PSObject.Properties['windowHours']) {
        $eventWindowDays = [double]$moduleParams.windowHours / 24.0
    }
    elseif ($null -ne $moduleParams.PSObject.Properties['eventWindowDays']) {
        $eventWindowDays = [double]$moduleParams.eventWindowDays
    }
    if ($null -ne $moduleParams.PSObject.Properties['maxEvents']) {
        $maxEvents = [int]$moduleParams.maxEvents
    }
}

$since = $startedAtUtc.AddDays(-$eventWindowDays)

try {
    # --- Application crashes and hangs (Event ID 1000, 1001, 1002) ---
    $appCrashCount = 0
    $appHangCount = 0
    $lastAppCrashUtc = $null
    $lastAppHangUtc = $null
    try {
        $appEvents = Get-WinEvent -FilterHashtable @{
            LogName = 'Application'; Id = 1000, 1001, 1002; StartTime = $since
        } -MaxEvents $maxEvents -ErrorAction Stop

        foreach ($evt in $appEvents) {
            if ($evt.Id -eq 1000) {
                $appCrashCount++
                $evtUtc = $evt.TimeCreated.ToUniversalTime()
                if ($null -eq $lastAppCrashUtc -or $evtUtc -gt $lastAppCrashUtc) { $lastAppCrashUtc = $evtUtc }
            }
            elseif ($evt.Id -eq 1002) {
                $appHangCount++
                $evtUtc = $evt.TimeCreated.ToUniversalTime()
                if ($null -eq $lastAppHangUtc -or $evtUtc -gt $lastAppHangUtc) { $lastAppHangUtc = $evtUtc }
            }
        }
    }
    catch {
        $warnings.Add([PSCustomObject]@{ code = 'AppLogUnavailable'; message = "Could not query Application log: $($_.Exception.Message)" })
    }

    $metrics.Add([PSCustomObject]@{
        metricId = 'event.appCrash.count'; name = 'Application Crashes'
        value = $appCrashCount; unit = 'Count'; aggregation = 'Count'; targetKey = 'Host'
        dataQuality = 'Complete'; sampleStartUtc = $null; sampleEndUtc = $null
        referenceRange = $null; sensitivity = 'Low'
    })
    $metrics.Add([PSCustomObject]@{
        metricId = 'event.appHang.count'; name = 'Application Hangs'
        value = $appHangCount; unit = 'Count'; aggregation = 'Count'; targetKey = 'Host'
        dataQuality = 'Complete'; sampleStartUtc = $null; sampleEndUtc = $null
        referenceRange = $null; sensitivity = 'Low'
    })

    if ($appCrashCount -ge 3) {
        $lastAppCrashStr = $lastAppCrashUtc.ToString('yyyy-MM-ddTHH:mm:ss.fffZ')
        $findings.Add([PSCustomObject]@{
            findingId = [guid]::NewGuid().ToString(); ruleId = 'EVT.AppCrashCluster'
            moduleId = $moduleId; category = 'EventCrash'; targetKey = 'Host'
            status = 'Finding'; severity = 'Medium'; confidence = 'Medium'
            dataQuality = 'Complete'; title = "Application crash cluster: $appCrashCount crashes in ${eventWindowDays}d"
            summary = "Multiple application crashes detected in the last $eventWindowDays days. This may indicate a faulty application, driver conflict, or resource exhaustion."
            evidence = @([PSCustomObject]@{
                evidenceType = 'EventLog'; source = $moduleId; label = 'App Crashes'
                value = $appCrashCount; unit = 'Count'; targetKey = 'Host'
                observedAtUtc = $lastAppCrashStr; summary = "$appCrashCount crashes in ${eventWindowDays}d window"; sensitivity = 'Low'
            })
            possibleCauses = @('Faulty application', 'Driver conflict', 'Memory corruption', 'Resource exhaustion'); likelyCause = $null
            temporalContext = [PSCustomObject]@{ observedAtUtc = $lastAppCrashStr; windowStartUtc = $since.ToString('yyyy-MM-ddTHH:mm:ss.fffZ'); windowEndUtc = $startedAtStr }
            recommendation = 'Identify the crashing application and check for updates or known issues.'
            suggestedRemediationIds = @(); references = @()
        })
    }

    if ($appHangCount -ge 3) {
        $lastAppHangStr = $lastAppHangUtc.ToString('yyyy-MM-ddTHH:mm:ss.fffZ')
        $findings.Add([PSCustomObject]@{
            findingId = [guid]::NewGuid().ToString(); ruleId = 'EVT.AppHangCluster'
            moduleId = $moduleId; category = 'EventCrash'; targetKey = 'Host'
            status = 'Finding'; severity = 'Medium'; confidence = 'Medium'
            dataQuality = 'Complete'; title = "Application hang cluster: $appHangCount hangs in ${eventWindowDays}d"
            summary = "Multiple application hangs detected. This may indicate UI thread blocking, deadlock, or resource starvation."
            evidence = @([PSCustomObject]@{
                evidenceType = 'EventLog'; source = $moduleId; label = 'App Hangs'
                value = $appHangCount; unit = 'Count'; targetKey = 'Host'
                observedAtUtc = $lastAppHangStr; summary = "$appHangCount hangs in ${eventWindowDays}d window"; sensitivity = 'Low'
            })
            possibleCauses = @('UI thread blocking', 'Deadlock', 'Disk I/O stall', 'Network timeout'); likelyCause = $null
            temporalContext = [PSCustomObject]@{ observedAtUtc = $lastAppHangStr; windowStartUtc = $since.ToString('yyyy-MM-ddTHH:mm:ss.fffZ'); windowEndUtc = $startedAtStr }
            recommendation = 'Check if hangs correlate with high disk or CPU usage.'
            suggestedRemediationIds = @(); references = @()
        })
    }

    # --- BugCheck / BSOD (System Event ID 41 Kernel-Power, 1001 BugCheck) ---
    $bugCheckCount = 0
    $unexpectedShutdownCount = 0
    $lastBugCheckUtc = $null
    try {
        $sysEvents = Get-WinEvent -FilterHashtable @{
            LogName = 'System'; Id = 41, 1001; StartTime = $since
        } -MaxEvents $maxEvents -ErrorAction Stop

        foreach ($evt in $sysEvents) {
            if ($evt.Id -eq 41 -and $evt.ProviderName -eq 'Microsoft-Windows-Kernel-Power') {
                $unexpectedShutdownCount++
                $evtUtc = $evt.TimeCreated.ToUniversalTime()
                if ($null -eq $lastBugCheckUtc -or $evtUtc -gt $lastBugCheckUtc) { $lastBugCheckUtc = $evtUtc }
            }
            elseif ($evt.Id -eq 1001 -and $evt.ProviderName -eq 'Microsoft-Windows-WER-SystemErrorReporting') {
                $bugCheckCount++
                $evtUtc = $evt.TimeCreated.ToUniversalTime()
                if ($null -eq $lastBugCheckUtc -or $evtUtc -gt $lastBugCheckUtc) { $lastBugCheckUtc = $evtUtc }
            }
        }
    }
    catch {
        $warnings.Add([PSCustomObject]@{ code = 'SysLogUnavailable'; message = "Could not query System log: $($_.Exception.Message)" })
    }

    $metrics.Add([PSCustomObject]@{
        metricId = 'event.bugcheck.count'; name = 'BugCheck (BSOD) Events'
        value = $bugCheckCount; unit = 'Count'; aggregation = 'Count'; targetKey = 'Host'
        dataQuality = 'Complete'; sampleStartUtc = $null; sampleEndUtc = $null
        referenceRange = $null; sensitivity = 'Low'
    })
    $metrics.Add([PSCustomObject]@{
        metricId = 'event.unexpectedShutdown.count'; name = 'Unexpected Shutdowns'
        value = $unexpectedShutdownCount; unit = 'Count'; aggregation = 'Count'; targetKey = 'Host'
        dataQuality = 'Complete'; sampleStartUtc = $null; sampleEndUtc = $null
        referenceRange = $null; sensitivity = 'Low'
    })

    if ($bugCheckCount -gt 0 -or $unexpectedShutdownCount -gt 0) {
        $totalBsod = $bugCheckCount + $unexpectedShutdownCount
        $sev = if ($totalBsod -ge 2) { 'High' } else { 'Medium' }
        $lastBugCheckStr = $lastBugCheckUtc.ToString('yyyy-MM-ddTHH:mm:ss.fffZ')
        $findings.Add([PSCustomObject]@{
            findingId = [guid]::NewGuid().ToString(); ruleId = 'EVT.BugCheck'
            moduleId = $moduleId; category = 'EventCrash'; targetKey = 'Host'
            status = 'Finding'; severity = $sev; confidence = 'High'
            dataQuality = 'Complete'; title = "System crash/restart events: $totalBsod in ${eventWindowDays}d"
            summary = "Detected $bugCheckCount BugCheck and $unexpectedShutdownCount unexpected shutdown events. This indicates system instability possibly caused by drivers, hardware, or power issues."
            evidence = @([PSCustomObject]@{
                evidenceType = 'EventLog'; source = $moduleId; label = 'BugCheck/Power'
                value = $totalBsod; unit = 'Count'; targetKey = 'Host'
                observedAtUtc = $lastBugCheckStr; summary = "BugCheck: $bugCheckCount, Unexpected: $unexpectedShutdownCount"; sensitivity = 'Low'
            })
            possibleCauses = @('Driver fault', 'Hardware failure', 'Overheating', 'Power supply issue', 'Overclocking instability'); likelyCause = $null
            temporalContext = [PSCustomObject]@{ observedAtUtc = $lastBugCheckStr; windowStartUtc = $since.ToString('yyyy-MM-ddTHH:mm:ss.fffZ'); windowEndUtc = $startedAtStr }
            recommendation = 'Check driver/PnP events (D09) and disk health (D04) for correlation. Review minidump if available.'
            suggestedRemediationIds = @(); references = @()
        })
    }

    # --- Service failures (7031, 7034, 7043) ---
    $svcFailCount = 0
    $lastSvcFailUtc = $null
    try {
        $svcEvents = Get-WinEvent -FilterHashtable @{
            LogName = 'System'; Id = 7031, 7034, 7043; StartTime = $since
        } -MaxEvents $maxEvents -ErrorAction Stop
        $svcFailCount = $svcEvents.Count
        if ($svcFailCount -gt 0) {
            $lastSvcFailUtc = ($svcEvents | ForEach-Object { $_.TimeCreated.ToUniversalTime() } | Measure-Object -Maximum).Maximum
        }
    }
    catch {
        $warnings.Add([PSCustomObject]@{ code = 'SvcLogUnavailable'; message = "Could not query service failure events: $($_.Exception.Message)" })
    }

    $metrics.Add([PSCustomObject]@{
        metricId = 'event.serviceFailure.count'; name = 'Service Failure Events'
        value = $svcFailCount; unit = 'Count'; aggregation = 'Count'; targetKey = 'Host'
        dataQuality = 'Complete'; sampleStartUtc = $null; sampleEndUtc = $null
        referenceRange = $null; sensitivity = 'Low'
    })

    if ($svcFailCount -ge 5) {
        $lastSvcFailStr = $lastSvcFailUtc.ToString('yyyy-MM-ddTHH:mm:ss.fffZ')
        $findings.Add([PSCustomObject]@{
            findingId = [guid]::NewGuid().ToString(); ruleId = 'EVT.ServiceFailureCluster'
            moduleId = $moduleId; category = 'EventCrash'; targetKey = 'Host'
            status = 'Finding'; severity = 'Medium'; confidence = 'Medium'
            dataQuality = 'Complete'; title = "Service failure cluster: $svcFailCount events in ${eventWindowDays}d"
            summary = "Elevated service failure events detected. Multiple services are terminating unexpectedly, which may indicate systemic resource or dependency issues."
            evidence = @([PSCustomObject]@{
                evidenceType = 'EventLog'; source = $moduleId; label = 'Service Failures'
                value = $svcFailCount; unit = 'Count'; targetKey = 'Host'
                observedAtUtc = $lastSvcFailStr; summary = "$svcFailCount service failures in ${eventWindowDays}d"; sensitivity = 'Low'
            })
            possibleCauses = @('Resource exhaustion', 'Dependency chain failure', 'Corrupt service binaries', 'Update regression'); likelyCause = $null
            temporalContext = [PSCustomObject]@{ observedAtUtc = $lastSvcFailStr; windowStartUtc = $since.ToString('yyyy-MM-ddTHH:mm:ss.fffZ'); windowEndUtc = $startedAtStr }
            recommendation = 'Correlate with D06 (Process/Service) and D11 (Windows Update) findings.'
            suggestedRemediationIds = @(); references = @()
        })
    }

    # --- WER report count ---
    $werCount = 0
    try {
        $werEvents = Get-WinEvent -FilterHashtable @{
            LogName = 'Application'; ProviderName = 'Windows Error Reporting'; StartTime = $since
        } -MaxEvents $maxEvents -ErrorAction Stop
        $werCount = $werEvents.Count
    }
    catch {
        Write-Verbose "WER events unavailable: $($_.Exception.Message)"
    }

    $metrics.Add([PSCustomObject]@{
        metricId = 'event.wer.count'; name = 'WER Reports'
        value = $werCount; unit = 'Count'; aggregation = 'Count'; targetKey = 'Host'
        dataQuality = 'Complete'; sampleStartUtc = $null; sampleEndUtc = $null
        referenceRange = $null; sensitivity = 'Low'
    })
}
catch {
    $dataQuality = 'Partial'
    $errors.Add([PSCustomObject]@{ code = 'EventCrashError'; message = $_.Exception.Message })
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
