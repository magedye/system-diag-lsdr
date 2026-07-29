#requires -Version 5.1
<#
.SYNOPSIS
    D01 - Instant System Snapshot diagnostic module.
.DESCRIPTION
    Collects OS, hardware, uptime, reboot state, page file, disks, adapters,
    and top-level health context. Read-only; no state changes.
.PARAMETER InputPath
    Path to the JSON input payload from the Core runner.
.PARAMETER OutputPath
    Path where the JSON execution result must be written.
#>
param(
    [Parameter(Mandatory)]
    [string]$InputPath,

    [Parameter(Mandatory)]
    [string]$OutputPath
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$startedAtUtc = [System.DateTime]::UtcNow
$startedAtStr = $startedAtUtc.ToString('yyyy-MM-ddTHH:mm:ss.fffZ')

# Read input
$inputData = Get-Content -LiteralPath $InputPath -Raw -Encoding UTF8 | ConvertFrom-Json
$executionId = $inputData.executionId
$runId = $inputData.runId
$moduleId = 'LSDR.DIAG.Snapshot'
$moduleVersion = '1.0.0'

$metrics = [System.Collections.Generic.List[object]]::new()
$findings = [System.Collections.Generic.List[object]]::new()
$warnings = [System.Collections.Generic.List[object]]::new()
$errors = [System.Collections.Generic.List[object]]::new()
$dataQuality = 'Complete'

try {
    # OS information
    $os = Get-CimInstance -ClassName Win32_OperatingSystem
    $cs = Get-CimInstance -ClassName Win32_ComputerSystem

    $uptimeSeconds = [int](([System.DateTime]::UtcNow - $os.LastBootUpTime.ToUniversalTime()).TotalSeconds)
    $totalMemoryGB = [math]::Round($cs.TotalPhysicalMemory / 1GB, 2)
    $freeMemoryGB = [math]::Round($os.FreePhysicalMemory / 1MB, 2)

    # Uptime metric
    $metrics.Add([PSCustomObject]@{
            metricId = 'system.uptime.seconds'; name = 'System Uptime'; value = $uptimeSeconds
            unit = 'Seconds'; aggregation = 'Instant'; targetKey = 'Host'
            dataQuality = 'Complete'; sampleStartUtc = $null; sampleEndUtc = $null
            referenceRange = $null; sensitivity = 'Low'
        })

    # Total memory metric
    $metrics.Add([PSCustomObject]@{
            metricId = 'system.memory.total.gb'; name = 'Total Physical Memory'; value = $totalMemoryGB
            unit = 'GB'; aggregation = 'Instant'; targetKey = 'Host'
            dataQuality = 'Complete'; sampleStartUtc = $null; sampleEndUtc = $null
            referenceRange = $null; sensitivity = 'Low'
        })

    # Free memory metric
    $metrics.Add([PSCustomObject]@{
            metricId = 'system.memory.free.gb'; name = 'Free Physical Memory'; value = $freeMemoryGB
            unit = 'GB'; aggregation = 'Instant'; targetKey = 'Host'
            dataQuality = 'Complete'; sampleStartUtc = $null; sampleEndUtc = $null
            referenceRange = $null; sensitivity = 'Low'
        })

    # Disk information
    $disks = Get-CimInstance -ClassName Win32_LogicalDisk -Filter "DriveType=3"
    foreach ($disk in $disks) {
        $freePercent = if ($disk.Size -gt 0) { [math]::Round(($disk.FreeSpace / $disk.Size) * 100, 1) } else { 0 }
        $metrics.Add([PSCustomObject]@{
                metricId = "disk.free.percent.$($disk.DeviceID)"; name = "Free Space $($disk.DeviceID)"
                value = $freePercent; unit = 'Percent'; aggregation = 'Instant'; targetKey = $disk.DeviceID
                dataQuality = 'Complete'; sampleStartUtc = $null; sampleEndUtc = $null
                referenceRange = $null; sensitivity = 'Low'
            })
    }

    # Network adapters
    $adapters = Get-CimInstance -ClassName Win32_NetworkAdapter -Filter "NetConnectionStatus=2"
    $metrics.Add([PSCustomObject]@{
            metricId = 'network.activeAdapters.count'; name = 'Active Network Adapters'; value = $adapters.Count
            unit = 'Count'; aggregation = 'Count'; targetKey = 'Host'
            dataQuality = 'Complete'; sampleStartUtc = $null; sampleEndUtc = $null
            referenceRange = $null; sensitivity = 'Low'
        })

    # Uptime finding - long uptime may indicate pending updates
    if ($uptimeSeconds -gt 604800) {
        $findings.Add([PSCustomObject]@{
                findingId = [guid]::NewGuid().ToString(); ruleId = 'SNAP.Uptime.Long'
                moduleId = $moduleId; category = 'System'; targetKey = 'Host'
                status = 'Finding'; severity = 'Informational'; confidence = 'Medium'
                dataQuality = 'Complete'; title = 'System uptime exceeds 7 days'
                summary = "System has been running for $([math]::Round($uptimeSeconds / 86400, 1)) days. Pending updates or memory fragmentation may accumulate."
                evidence = @([PSCustomObject]@{ evidenceType = 'Metric'; source = $moduleId; label = 'Uptime'; value = $uptimeSeconds; unit = 'Seconds'; targetKey = 'Host'; observedAtUtc = $startedAtStr; summary = "Uptime: $uptimeSeconds seconds"; sensitivity = 'Low' })
                possibleCauses = @('User has not restarted', 'Pending updates require restart'); likelyCause = $null
                temporalContext = $null; recommendation = 'Consider restarting if updates are pending or performance has degraded.'
                suggestedRemediationIds = @(); references = @()
            })
    }

    # Low free memory finding
    $freePercent = if ($totalMemoryGB -gt 0) { ($freeMemoryGB / $totalMemoryGB) * 100 } else { 100 }
    if ($freePercent -lt 15) {
        $findings.Add([PSCustomObject]@{
                findingId = [guid]::NewGuid().ToString(); ruleId = 'SNAP.Memory.LowFree'
                moduleId = $moduleId; category = 'Memory'; targetKey = 'Host'
                status = 'Finding'; severity = 'Medium'; confidence = 'Low'
                dataQuality = 'Complete'; title = 'Low available memory at snapshot time'
                summary = "Only $([math]::Round($freePercent, 1))% of physical memory is available ($freeMemoryGB GB of $totalMemoryGB GB)."
                evidence = @([PSCustomObject]@{ evidenceType = 'Metric'; source = $moduleId; label = 'Free Memory'; value = $freeMemoryGB; unit = 'GB'; targetKey = 'Host'; observedAtUtc = $startedAtStr; summary = "Free: $freeMemoryGB GB"; sensitivity = 'Low' })
                possibleCauses = @('High process memory usage', 'Memory leak', 'Insufficient RAM for workload'); likelyCause = $null
                temporalContext = $null; recommendation = 'Run Memory Pressure analysis for sustained evaluation.'
                suggestedRemediationIds = @(); references = @()
            })
    }
}
catch {
    $dataQuality = 'Partial'
    $errors.Add([PSCustomObject]@{ code = 'SnapshotError'; message = $_.Exception.Message })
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
