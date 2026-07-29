#requires -Version 5.1
<#
.SYNOPSIS
    D11 - Windows Update Health diagnostic module.
.DESCRIPTION
    Checks update service state, pending reboot, recent success/failure,
    cache indicators, and update age. Does not repair updates during a scan.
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
$moduleId = 'LSDR.DIAG.WindowsUpdate'
$moduleVersion = '1.0.0'

$metrics = [System.Collections.Generic.List[object]]::new()
$findings = [System.Collections.Generic.List[object]]::new()
$warnings = [System.Collections.Generic.List[object]]::new()
$errors = [System.Collections.Generic.List[object]]::new()
$dataQuality = 'Complete'

$historyDays = 30
$summaryOnly = $false
if ($inputData.PSObject.Properties.Name -contains 'parameters' -and $null -ne $inputData.parameters) {
    if ($null -ne $inputData.parameters.PSObject.Properties['historyDays']) {
        $historyDays = [int]$inputData.parameters.historyDays
    }
    if ($null -ne $inputData.parameters.PSObject.Properties['summaryOnly']) {
        $summaryOnly = [bool]$inputData.parameters.summaryOnly
    }
}

try {
    # --- Windows Update service state ---
    $wuService = Get-CimInstance -ClassName Win32_Service -Filter "Name='wuauserv'"
    $metrics.Add([PSCustomObject]@{
        metricId = 'update.service.state'; name = 'Windows Update Service'
        value = if ($null -ne $wuService) { $wuService.State } else { 'NotFound' }
        unit = 'State'; aggregation = 'State'; targetKey = 'wuauserv'
        dataQuality = 'Complete'; sampleStartUtc = $null; sampleEndUtc = $null
        referenceRange = $null; sensitivity = 'Low'
    })

    if ($null -ne $wuService -and $wuService.State -eq 'Stopped' -and $wuService.StartMode -eq 'Manual') {
        # Manual start mode is normal for wuauserv - it starts on demand
        $metrics.Add([PSCustomObject]@{
            metricId = 'update.service.startMode'; name = 'WU Service Start Mode'
            value = $wuService.StartMode; unit = 'State'; aggregation = 'State'; targetKey = 'wuauserv'
            dataQuality = 'Complete'; sampleStartUtc = $null; sampleEndUtc = $null
            referenceRange = $null; sensitivity = 'Low'
        })
    }
    elseif ($null -ne $wuService -and $wuService.StartMode -eq 'Disabled') {
        $findings.Add([PSCustomObject]@{
            findingId = [guid]::NewGuid().ToString(); ruleId = 'UPD.ServiceDisabled'
            moduleId = $moduleId; category = 'Update'; targetKey = 'wuauserv'
            status = 'Finding'; severity = 'High'; confidence = 'High'
            dataQuality = 'Complete'; title = 'Windows Update service is disabled'
            summary = 'The Windows Update service (wuauserv) is disabled. The system cannot receive security or quality updates.'
            evidence = @([PSCustomObject]@{
                evidenceType = 'Service'; source = $moduleId; label = 'Service State'
                value = 'Disabled'; unit = 'State'; targetKey = 'wuauserv'
                observedAtUtc = $startedAtStr; summary = 'wuauserv StartMode: Disabled'; sensitivity = 'Low'
            })
            possibleCauses = @('User disabled', 'Group Policy', 'Optimization tool', 'Third-party update manager'); likelyCause = $null
            temporalContext = $null; recommendation = 'Re-enable the Windows Update service to receive security patches. LSDR does not modify service configuration.'
            suggestedRemediationIds = @(); references = @()
        })
    }

    # --- Pending reboot detection ---
    $pendingReboot = $false
    $rebootReasons = [System.Collections.Generic.List[string]]::new()

    # Check Component Based Servicing
    if (Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending') {
        $pendingReboot = $true
        $rebootReasons.Add('Component Based Servicing')
    }

    # Check Windows Update reboot pending
    if (Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired') {
        $pendingReboot = $true
        $rebootReasons.Add('Windows Update Auto Update')
    }

    # Check PendingFileRenameOperations
    $sessionKey = 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager'
    try {
        $pendingRenames = (Get-ItemProperty -LiteralPath $sessionKey -Name 'PendingFileRenameOperations' -ErrorAction Stop).PendingFileRenameOperations
        if ($null -ne $pendingRenames -and $pendingRenames.Count -gt 0) {
            $pendingReboot = $true
            $rebootReasons.Add('Pending File Rename Operations')
        }
    }
    catch {
        Write-Verbose "PendingFileRenameOperations not present: $($_.Exception.Message)"
    }

    $metrics.Add([PSCustomObject]@{
        metricId = 'update.pendingReboot'; name = 'Pending Reboot'
        value = if ($pendingReboot) { 'Yes' } else { 'No' }; unit = 'State'; aggregation = 'State'
        targetKey = 'Host'; dataQuality = 'Complete'; sampleStartUtc = $null; sampleEndUtc = $null
        referenceRange = $null; sensitivity = 'Low'
    })

    if ($pendingReboot) {
        $reasons = $rebootReasons -join ', '
        $findings.Add([PSCustomObject]@{
            findingId = [guid]::NewGuid().ToString(); ruleId = 'UPD.PendingReboot'
            moduleId = $moduleId; category = 'Update'; targetKey = 'Host'
            status = 'Finding'; severity = 'Informational'; confidence = 'High'
            dataQuality = 'Complete'; title = 'System reboot is pending'
            summary = "A system reboot is pending ($reasons). Some updates or changes will not take effect until the system restarts."
            evidence = @([PSCustomObject]@{
                evidenceType = 'Configuration'; source = $moduleId; label = 'Reboot Pending'
                value = $reasons; unit = $null; targetKey = 'Host'
                observedAtUtc = $startedAtStr; summary = "Pending reboot: $reasons"; sensitivity = 'Low'
            })
            possibleCauses = @('Windows Update installed', 'Component servicing', 'File rename pending'); likelyCause = $null
            temporalContext = $null; recommendation = 'Schedule a convenient time to restart the system.'
            suggestedRemediationIds = @(); references = @()
        })
    }

    # --- Update history via event log ---
    # Skipped entirely under summaryOnly (Quick scan): querying up to 200
    # events from the WindowsUpdateClient operational log is one of this
    # module's slower operations and Quick only needs service/reboot state.
    $since = $startedAtUtc.AddDays(-$historyDays)
    $updateSuccessCount = 0
    $updateFailCount = 0
    $lastSuccessDate = $null

    if (-not $summaryOnly) {
    try {
        # Windows Update Client operational log
        $updateEvents = Get-WinEvent -LogName 'Microsoft-Windows-WindowsUpdateClient/Operational' -MaxEvents 200 -ErrorAction Stop |
            Where-Object { $_.TimeCreated -ge $since }

        foreach ($evt in $updateEvents) {
            # Event 19 = Installation Successful, 20 = Installation Failure
            if ($evt.Id -eq 19) {
                $updateSuccessCount++
                if ($null -eq $lastSuccessDate -or $evt.TimeCreated -gt $lastSuccessDate) {
                    $lastSuccessDate = $evt.TimeCreated
                }
            }
            elseif ($evt.Id -eq 20) {
                $updateFailCount++
            }
        }
    }
    catch {
        $warnings.Add([PSCustomObject]@{ code = 'UpdateLogUnavailable'; message = "Could not query Windows Update log: $($_.Exception.Message)" })
    }

    $metrics.Add([PSCustomObject]@{
        metricId = 'update.success.count'; name = 'Successful Updates'
        value = $updateSuccessCount; unit = 'Count'; aggregation = 'Count'; targetKey = 'Host'
        dataQuality = 'Complete'; sampleStartUtc = $null; sampleEndUtc = $null
        referenceRange = $null; sensitivity = 'Low'
    })
    $metrics.Add([PSCustomObject]@{
        metricId = 'update.failure.count'; name = 'Failed Updates'
        value = $updateFailCount; unit = 'Count'; aggregation = 'Count'; targetKey = 'Host'
        dataQuality = 'Complete'; sampleStartUtc = $null; sampleEndUtc = $null
        referenceRange = $null; sensitivity = 'Low'
    })

    if ($updateFailCount -ge 3) {
        $findings.Add([PSCustomObject]@{
            findingId = [guid]::NewGuid().ToString(); ruleId = 'UPD.FailureCluster'
            moduleId = $moduleId; category = 'Update'; targetKey = 'Host'
            status = 'Finding'; severity = 'Medium'; confidence = 'Medium'
            dataQuality = 'Complete'; title = "Windows Update failures: $updateFailCount in ${historyDays}d"
            summary = "Multiple Windows Update installation failures detected. This may indicate update cache corruption, insufficient disk space, or service issues."
            evidence = @([PSCustomObject]@{
                evidenceType = 'EventLog'; source = $moduleId; label = 'Update Failures'
                value = $updateFailCount; unit = 'Count'; targetKey = 'Host'
                observedAtUtc = $startedAtStr; summary = "$updateFailCount failures in ${historyDays}d"; sensitivity = 'Low'
            })
            possibleCauses = @('Update cache corruption', 'Insufficient disk space', 'Service issue', 'Component store damage'); likelyCause = $null
            temporalContext = $null; recommendation = 'Check disk space (D04), service state (D06), and consider running Windows Update troubleshooter.'
            suggestedRemediationIds = @('LSDR.REM.RepairWindowsUpdateServices', 'LSDR.REM.ClearWindowsUpdateDownloadCache'); references = @()
        })
    }

    # --- Update age ---
    if ($null -ne $lastSuccessDate) {
        $daysSinceUpdate = [int]($startedAtUtc - $lastSuccessDate.ToUniversalTime()).TotalDays
        $metrics.Add([PSCustomObject]@{
            metricId = 'update.lastSuccess.age'; name = 'Days Since Last Update'
            value = $daysSinceUpdate; unit = 'Days'; aggregation = 'Instant'; targetKey = 'Host'
            dataQuality = 'Complete'; sampleStartUtc = $null; sampleEndUtc = $null
            referenceRange = $null; sensitivity = 'Low'
        })

        if ($daysSinceUpdate -gt 90) {
            $findings.Add([PSCustomObject]@{
                findingId = [guid]::NewGuid().ToString(); ruleId = 'UPD.VeryOutdated'
                moduleId = $moduleId; category = 'Update'; targetKey = 'Host'
                status = 'Finding'; severity = 'High'; confidence = 'High'
                dataQuality = 'Complete'; title = "No successful update in $daysSinceUpdate days"
                summary = "The system has not successfully installed a Windows Update in $daysSinceUpdate days. The system may be missing critical security patches."
                evidence = @([PSCustomObject]@{
                    evidenceType = 'EventLog'; source = $moduleId; label = 'Update Age'
                    value = $daysSinceUpdate; unit = 'Days'; targetKey = 'Host'
                    observedAtUtc = $startedAtStr; summary = "Last success: $($lastSuccessDate.ToString('yyyy-MM-dd'))"; sensitivity = 'Low'
                })
                possibleCauses = @('Update service disabled', 'Network isolation', 'Persistent failure', 'Metered connection'); likelyCause = $null
                temporalContext = $null; recommendation = 'Investigate update failures and restore update capability.'
                suggestedRemediationIds = @(); references = @()
            })
        }
        elseif ($daysSinceUpdate -gt 45) {
            $findings.Add([PSCustomObject]@{
                findingId = [guid]::NewGuid().ToString(); ruleId = 'UPD.Outdated'
                moduleId = $moduleId; category = 'Update'; targetKey = 'Host'
                status = 'Finding'; severity = 'Medium'; confidence = 'High'
                dataQuality = 'Complete'; title = "No successful update in $daysSinceUpdate days"
                summary = "The system has not installed a Windows Update in $daysSinceUpdate days. Consider checking for pending updates."
                evidence = @([PSCustomObject]@{
                    evidenceType = 'EventLog'; source = $moduleId; label = 'Update Age'
                    value = $daysSinceUpdate; unit = 'Days'; targetKey = 'Host'
                    observedAtUtc = $startedAtStr; summary = "Last success: $($lastSuccessDate.ToString('yyyy-MM-dd'))"; sensitivity = 'Low'
                })
                possibleCauses = @('Update pending reboot', 'Metered connection', 'Temporary failure'); likelyCause = $null
                temporalContext = $null; recommendation = 'Check Windows Update settings and pending restarts.'
                suggestedRemediationIds = @(); references = @()
            })
        }
    }
    else {
        $metrics.Add([PSCustomObject]@{
            metricId = 'update.lastSuccess.age'; name = 'Days Since Last Update'
            value = 'Unknown'; unit = 'Days'; aggregation = 'Instant'; targetKey = 'Host'
            dataQuality = 'Unavailable'; sampleStartUtc = $null; sampleEndUtc = $null
            referenceRange = $null; sensitivity = 'Low'
        })
    }

    # --- Update cache size indicator ---
    $cachePath = "$env:SystemRoot\SoftwareDistribution\Download"
    if (Test-Path -LiteralPath $cachePath) {
        try {
            $cacheSize = (Get-ChildItem -LiteralPath $cachePath -Recurse -File -ErrorAction Stop |
                Measure-Object -Property Length -Sum).Sum
            $cacheSizeMB = [math]::Round($cacheSize / 1MB, 1)
            $metrics.Add([PSCustomObject]@{
                metricId = 'update.cache.size'; name = 'Update Cache Size'
                value = $cacheSizeMB; unit = 'MB'; aggregation = 'Instant'; targetKey = 'Host'
                dataQuality = 'Complete'; sampleStartUtc = $null; sampleEndUtc = $null
                referenceRange = $null; sensitivity = 'Low'
            })
        }
        catch {
            $warnings.Add([PSCustomObject]@{ code = 'CacheSizeUnavailable'; message = "Could not measure update cache: $($_.Exception.Message)" })
        }
    }
    }
    else {
        $metrics.Add([PSCustomObject]@{
            metricId = 'update.summaryOnly'; name = 'Update History Check'
            value = 'Skipped (summaryOnly)'; unit = 'State'; aggregation = 'State'; targetKey = 'Host'
            dataQuality = 'Unavailable'; sampleStartUtc = $null; sampleEndUtc = $null
            referenceRange = $null; sensitivity = 'Low'
        })
    }
}
catch {
    $dataQuality = 'Partial'
    $errors.Add([PSCustomObject]@{ code = 'WindowsUpdateError'; message = $_.Exception.Message })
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
