#requires -Version 5.1
<#
.SYNOPSIS
    D04 - Disk Latency and Reliability diagnostic module.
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
$moduleId = 'LSDR.DIAG.DiskHealth'
$moduleVersion = '1.0.0'

$thresholds = $inputData.thresholds
$medFreePct = 15; $highFreePct = 8; $medFreeGB = 20; $highFreeGB = 10; $medLatMs = 50; $highLatMs = 100
if ($thresholds -and $thresholds.PSObject.Properties.Name -contains 'disk') {
    $d = $thresholds.disk
    if ($d.PSObject.Properties.Name -contains 'mediumFreePercent') { $medFreePct = $d.mediumFreePercent }
    if ($d.PSObject.Properties.Name -contains 'highFreePercent') { $highFreePct = $d.highFreePercent }
    if ($d.PSObject.Properties.Name -contains 'mediumFreeGB') { $medFreeGB = $d.mediumFreeGB }
    if ($d.PSObject.Properties.Name -contains 'highFreeGB') { $highFreeGB = $d.highFreeGB }
    if ($d.PSObject.Properties.Name -contains 'mediumLatencyMs') { $medLatMs = $d.mediumLatencyMs }
    if ($d.PSObject.Properties.Name -contains 'highLatencyMs') { $highLatMs = $d.highLatencyMs }
}

$metrics = [System.Collections.Generic.List[object]]::new()
$findings = [System.Collections.Generic.List[object]]::new()
$warnings = [System.Collections.Generic.List[object]]::new()
$errors = [System.Collections.Generic.List[object]]::new()
$dataQuality = 'Complete'

try {
    $disks = Get-CimInstance -ClassName Win32_LogicalDisk -Filter "DriveType=3"
    foreach ($disk in $disks) {
        $sizeGB = [math]::Round($disk.Size / 1GB, 1)
        $freeGB = [math]::Round($disk.FreeSpace / 1GB, 1)
        $freePct = if ($disk.Size -gt 0) { [math]::Round(($disk.FreeSpace / $disk.Size) * 100, 1) } else { 0 }

        $metrics.Add([PSCustomObject]@{ metricId = "disk.capacity.free.gb.$($disk.DeviceID)"; name = "Free Space $($disk.DeviceID)"; value = $freeGB; unit = 'GB'; aggregation = 'Instant'; targetKey = $disk.DeviceID; dataQuality = 'Complete'; sampleStartUtc = $null; sampleEndUtc = $null; referenceRange = $null; sensitivity = 'Low' })
        $metrics.Add([PSCustomObject]@{ metricId = "disk.capacity.free.percent.$($disk.DeviceID)"; name = "Free % $($disk.DeviceID)"; value = $freePct; unit = 'Percent'; aggregation = 'Instant'; targetKey = $disk.DeviceID; dataQuality = 'Complete'; sampleStartUtc = $null; sampleEndUtc = $null; referenceRange = $null; sensitivity = 'Low' })

        # Capacity findings
        if ($freePct -le $highFreePct -or $freeGB -le $highFreeGB) {
            $findings.Add([PSCustomObject]@{
                    findingId = [guid]::NewGuid().ToString(); ruleId = 'DISK.Capacity.High'
                    moduleId = $moduleId; category = 'Disk'; targetKey = $disk.DeviceID
                    status = 'Finding'; severity = 'High'; confidence = 'High'
                    dataQuality = 'Complete'; title = "Critically low disk space on $($disk.DeviceID)"
                    summary = "Drive $($disk.DeviceID) has $freeGB GB free ($freePct%). System stability and updates may be affected."
                    evidence = @([PSCustomObject]@{ evidenceType = 'Metric'; source = $moduleId; label = 'Free Space'; value = $freeGB; unit = 'GB'; targetKey = $disk.DeviceID; observedAtUtc = $startedAtStr; summary = "$freeGB GB free of $sizeGB GB"; sensitivity = 'Low' })
                    possibleCauses = @('Large files', 'Windows Update cache', 'Temp files', 'User data growth'); likelyCause = $null
                    temporalContext = $null; recommendation = 'Free disk space. Consider clearing temp files (R01) or reviewing large files.'
                    suggestedRemediationIds = @('LSDR.REM.ClearSafeTempFiles'); references = @()
                })
        }
        elseif ($freePct -le $medFreePct -or $freeGB -le $medFreeGB) {
            $findings.Add([PSCustomObject]@{
                    findingId = [guid]::NewGuid().ToString(); ruleId = 'DISK.Capacity.Medium'
                    moduleId = $moduleId; category = 'Disk'; targetKey = $disk.DeviceID
                    status = 'Finding'; severity = 'Medium'; confidence = 'High'
                    dataQuality = 'Complete'; title = "Low disk space on $($disk.DeviceID)"
                    summary = "Drive $($disk.DeviceID) has $freeGB GB free ($freePct%)."
                    evidence = @([PSCustomObject]@{ evidenceType = 'Metric'; source = $moduleId; label = 'Free Space'; value = $freeGB; unit = 'GB'; targetKey = $disk.DeviceID; observedAtUtc = $startedAtStr; summary = "$freeGB GB free"; sensitivity = 'Low' })
                    possibleCauses = @('Normal usage growth', 'Update cache'); likelyCause = $null
                    temporalContext = $null; recommendation = 'Monitor free space trend.'
                    suggestedRemediationIds = @('LSDR.REM.ClearSafeTempFiles'); references = @()
                })
        }
    }

    # Disk latency (quick sample)
    try {
        $latCounter = Get-Counter -Counter '\PhysicalDisk(_Total)\Avg. Disk sec/Read' -SampleInterval 1 -MaxSamples 3 -ErrorAction Stop
        $avgLatMs = [math]::Round(($latCounter.CounterSamples | ForEach-Object { $_.CookedValue * 1000 } | Measure-Object -Average).Average, 1)
        $metrics.Add([PSCustomObject]@{ metricId = 'disk.latency.read.ms'; name = 'Avg Read Latency'; value = $avgLatMs; unit = 'Milliseconds'; aggregation = 'Average'; targetKey = 'Host'; dataQuality = 'Complete'; sampleStartUtc = $null; sampleEndUtc = $null; referenceRange = $null; sensitivity = 'Low' })

        if ($avgLatMs -ge $highLatMs) {
            $findings.Add([PSCustomObject]@{
                    findingId = [guid]::NewGuid().ToString(); ruleId = 'DISK.Latency.High'
                    moduleId = $moduleId; category = 'Disk'; targetKey = 'Host'
                    status = 'Finding'; severity = 'High'; confidence = 'Medium'
                    dataQuality = 'Complete'; title = 'High disk read latency detected'
                    summary = "Average read latency is $avgLatMs ms (threshold: $highLatMs ms). Storage performance is degraded."
                    evidence = @([PSCustomObject]@{ evidenceType = 'Counter'; source = $moduleId; label = 'Read Latency'; value = $avgLatMs; unit = 'ms'; targetKey = 'Host'; observedAtUtc = $startedAtStr; summary = "Avg: $avgLatMs ms"; sensitivity = 'Low'; counterPath = '\PhysicalDisk(_Total)\Avg. Disk sec/Read' })
                    possibleCauses = @('Failing drive', 'High I/O contention', 'Fragmented HDD', 'Paging pressure'); likelyCause = $null
                    temporalContext = $null; recommendation = 'Check for I/O-heavy processes and drive health events.'
                    suggestedRemediationIds = @(); references = @()
                })
        }
        elseif ($avgLatMs -ge $medLatMs) {
            $findings.Add([PSCustomObject]@{
                    findingId = [guid]::NewGuid().ToString(); ruleId = 'DISK.Latency.Medium'
                    moduleId = $moduleId; category = 'Disk'; targetKey = 'Host'
                    status = 'Finding'; severity = 'Medium'; confidence = 'Low'
                    dataQuality = 'Complete'; title = 'Elevated disk read latency detected'
                    summary = "Average read latency is $avgLatMs ms (medium threshold: $medLatMs ms)."
                    evidence = @([PSCustomObject]@{ evidenceType = 'Counter'; source = $moduleId; label = 'Read Latency'; value = $avgLatMs; unit = 'ms'; targetKey = 'Host'; observedAtUtc = $startedAtStr; summary = "Avg: $avgLatMs ms"; sensitivity = 'Low'; counterPath = '\PhysicalDisk(_Total)\Avg. Disk sec/Read' })
                    possibleCauses = @('Background I/O activity', 'Fragmented HDD', 'Aging drive'); likelyCause = $null
                    temporalContext = $null; recommendation = 'Monitor for sustained elevated latency or correlate with reported slowness.'
                    suggestedRemediationIds = @(); references = @()
                })
        }
    }
    catch {
        $dataQuality = 'Partial'
        $warnings.Add([PSCustomObject]@{ code = 'DiskCounterUnavailable'; message = 'Could not read disk latency counters' })
    }
}
catch {
    $dataQuality = 'Partial'
    $errors.Add([PSCustomObject]@{ code = 'DiskError'; message = $_.Exception.Message })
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
