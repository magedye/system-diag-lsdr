#requires -Version 5.1
<#
.SYNOPSIS
    D02 - CPU Process and Kernel Load diagnostic module.
.DESCRIPTION
    Measures sustained CPU usage, per-process load, kernel/interrupt/DPC indicators.
    Read-only; no state changes.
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
$moduleId = 'LSDR.DIAG.CpuKernel'
$moduleVersion = '1.0.0'

$sampleSeconds = 20
# Indexer access, not `.PSObject.Properties.Name -contains` - the latter
# throws under Set-StrictMode when parameters has zero properties (its
# actual shape for a Custom-profile scan, which threads an empty {} through
# for every module), not just when a specific property is missing.
if ($inputData.parameters -and $null -ne $inputData.parameters.PSObject.Properties['sampleSeconds']) {
    $sampleSeconds = [int]$inputData.parameters.sampleSeconds
}
$includeProcessPaths = $false
if ($inputData.parameters -and $null -ne $inputData.parameters.PSObject.Properties['includeProcessPaths']) {
    $includeProcessPaths = [bool]$inputData.parameters.includeProcessPaths
}
$topConsumers = 10
if ($inputData.parameters -and $null -ne $inputData.parameters.PSObject.Properties['topConsumers']) {
    $topConsumers = [int]$inputData.parameters.topConsumers
}

# Thresholds
$thresholds = $inputData.thresholds
$cpuMedium = 80; $cpuHigh = 90; $dpcMedium = 15
if ($thresholds -and $thresholds.PSObject.Properties.Name -contains 'cpu') {
    if ($thresholds.cpu.PSObject.Properties.Name -contains 'mediumPercent') { $cpuMedium = $thresholds.cpu.mediumPercent }
    if ($thresholds.cpu.PSObject.Properties.Name -contains 'highPercent') { $cpuHigh = $thresholds.cpu.highPercent }
    if ($thresholds.cpu.PSObject.Properties.Name -contains 'dpcInterruptMediumPercent') { $dpcMedium = $thresholds.cpu.dpcInterruptMediumPercent }
}

$metrics = [System.Collections.Generic.List[object]]::new()
$findings = [System.Collections.Generic.List[object]]::new()
$warnings = [System.Collections.Generic.List[object]]::new()
$errors = [System.Collections.Generic.List[object]]::new()
$dataQuality = 'Complete'

function Get-LsdrCpuProcessSnapshots {
    [CmdletBinding()]
    [OutputType([object[]])]
    param(
        [bool]$IncludePaths
    )

    $snapshots = [System.Collections.Generic.List[object]]::new()
    $candidates = @()
    try {
        $candidates = @(Get-Process -ErrorAction Stop | Where-Object { $_.Id -ne 0 })
    }
    catch {
        return @()
    }

    foreach ($candidate in $candidates) {
        try {
            $processId = [int]$candidate.Id
            $processName = [string]$candidate.ProcessName
            $cpuSeconds = [double]$candidate.CPU
            $processStartTimeUtc = $candidate.StartTime.ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ss.fffZ')
        }
        catch {
            continue
        }

        $executablePath = $null
        $applicationName = $processName
        $pathDataQuality = 'NotRequested'
        if ($IncludePaths) {
            $pathDataQuality = 'Unavailable'
            try {
                $candidatePath = [string]$candidate.Path
                if (-not [string]::IsNullOrWhiteSpace($candidatePath)) {
                    $executablePath = $candidatePath
                    $pathDataQuality = 'Complete'
                    try {
                        $description = [System.Diagnostics.FileVersionInfo]::GetVersionInfo($candidatePath).FileDescription
                        if (-not [string]::IsNullOrWhiteSpace($description)) {
                            $applicationName = $description
                        }
                    }
                    catch {
                        # The process identity and path remain usable even
                        # when version metadata is missing or inaccessible.
                        $null = $_.Exception
                    }
                }
            }
            catch {
                # Protected processes legitimately withhold their image path.
                $null = $_.Exception
            }
        }

        $identityKey = "$processId|$processStartTimeUtc"
        $snapshots.Add([PSCustomObject]@{
                ProcessId          = $processId
                ProcessName        = $processName
                ApplicationName    = $applicationName
                ExecutablePath     = $executablePath
                ProcessStartTimeUtc = $processStartTimeUtc
                IdentityKey        = $identityKey
                PathDataQuality    = $pathDataQuality
                CpuSeconds         = $cpuSeconds
            })
    }

    return $snapshots.ToArray()
}

try {
    # Capture process CPU time immediately before the host CPU sample. The
    # matching snapshot after the interval lets us report interval usage,
    # rather than cumulative CPU seconds since each process started.
    $cpuProcessBaseline = @{}
    foreach ($processSnapshot in @(Get-LsdrCpuProcessSnapshots -IncludePaths $false)) {
        $cpuProcessBaseline[$processSnapshot.IdentityKey] = $processSnapshot.CpuSeconds
    }
    $processSampleStartedAtUtc = [System.DateTime]::UtcNow

    # Sample CPU using performance counters
    $cpuCounter = Get-Counter -Counter '\Processor(_Total)\% Processor Time' -SampleInterval 1 -MaxSamples $sampleSeconds -ErrorAction Stop
    $cpuValues = $cpuCounter.CounterSamples | ForEach-Object { $_.CookedValue }
    $avgCpu = [math]::Round(($cpuValues | Measure-Object -Average).Average, 1)
    $maxCpu = [math]::Round(($cpuValues | Measure-Object -Maximum).Maximum, 1)
    $processSampleCompletedAtUtc = [System.DateTime]::UtcNow
    $cpuProcessFinal = @(Get-LsdrCpuProcessSnapshots -IncludePaths $includeProcessPaths)

    $metrics.Add([PSCustomObject]@{
            metricId = 'cpu.total.avg.percent'; name = 'Average CPU Usage'; value = $avgCpu
            unit = 'Percent'; aggregation = 'Average'; targetKey = 'Host'
            dataQuality = 'Complete'; sampleStartUtc = $startedAtStr
            sampleEndUtc = [System.DateTime]::UtcNow.ToString('yyyy-MM-ddTHH:mm:ss.fffZ')
            referenceRange = $null; sensitivity = 'Low'
        })

    $metrics.Add([PSCustomObject]@{
            metricId = 'cpu.total.max.percent'; name = 'Maximum CPU Usage'; value = $maxCpu
            unit = 'Percent'; aggregation = 'Maximum'; targetKey = 'Host'
            dataQuality = 'Complete'; sampleStartUtc = $startedAtStr
            sampleEndUtc = [System.DateTime]::UtcNow.ToString('yyyy-MM-ddTHH:mm:ss.fffZ')
            referenceRange = $null; sensitivity = 'Low'
        })

    # DPC/Interrupt time - sampled together (one Get-Counter call, not two) so
    # this costs 3 wall-clock seconds instead of 6 regardless of profile.
    try {
        $kernelCounters = Get-Counter -Counter '\Processor(_Total)\% DPC Time', '\Processor(_Total)\% Interrupt Time' -SampleInterval 1 -MaxSamples 3 -ErrorAction Stop
        $dpcSamples = $kernelCounters.CounterSamples | Where-Object { $_.Path -match 'DPC Time$' }
        $intSamples = $kernelCounters.CounterSamples | Where-Object { $_.Path -match 'Interrupt Time$' }
        $avgDpc = [math]::Round(($dpcSamples | ForEach-Object { $_.CookedValue } | Measure-Object -Average).Average, 1)
        $avgInt = [math]::Round(($intSamples | ForEach-Object { $_.CookedValue } | Measure-Object -Average).Average, 1)
        $combinedKernel = [math]::Round($avgDpc + $avgInt, 1)

        $metrics.Add([PSCustomObject]@{
                metricId = 'cpu.kernel.dpcInterrupt.percent'; name = 'DPC+Interrupt Time'; value = $combinedKernel
                unit = 'Percent'; aggregation = 'Average'; targetKey = 'Host'
                dataQuality = 'Complete'; sampleStartUtc = $null; sampleEndUtc = $null
                referenceRange = $null; sensitivity = 'Low'
            })

        if ($combinedKernel -ge $dpcMedium) {
            $findings.Add([PSCustomObject]@{
                    findingId = [guid]::NewGuid().ToString(); ruleId = 'CPU.Kernel.DPCHigh'
                    moduleId = $moduleId; category = 'CPU'; targetKey = 'Host'
                    status = 'Finding'; severity = 'Medium'; confidence = 'Medium'
                    dataQuality = 'Complete'; title = 'Elevated DPC/Interrupt time detected'
                    summary = "Combined DPC and interrupt time is $combinedKernel% (threshold: $dpcMedium%). This may indicate a driver or hardware issue."
                    evidence = @([PSCustomObject]@{ evidenceType = 'Counter'; source = $moduleId; label = 'DPC+Interrupt'; value = $combinedKernel; unit = 'Percent'; targetKey = 'Host'; observedAtUtc = $startedAtStr; summary = "DPC: $avgDpc%, Interrupt: $avgInt%"; sensitivity = 'Low'; counterPath = '\Processor(_Total)\% DPC Time' })
                    possibleCauses = @('Faulty or outdated driver', 'Hardware interrupt storm', 'Misbehaving device'); likelyCause = $null
                    temporalContext = $null; recommendation = 'Run Driver/PnP analysis to identify the contributing driver.'
                    suggestedRemediationIds = @(); references = @()
                })
        }
    }
    catch {
        $dataQuality = 'Partial'
        $warnings.Add([PSCustomObject]@{ code = 'DPCCounterUnavailable'; message = 'Could not read DPC/Interrupt counters' })
    }

    # Rank actual per-process CPU consumption over this scan interval.
    $logicalProcessorCount = [System.Environment]::ProcessorCount
    try {
        $computerSystem = Get-CimInstance -ClassName Win32_ComputerSystem -ErrorAction Stop
        if ([int]$computerSystem.NumberOfLogicalProcessors -gt 0) {
            $logicalProcessorCount = [int]$computerSystem.NumberOfLogicalProcessors
        }
    }
    catch {
        # Environment.ProcessorCount is a safe local fallback.
        $null = $_.Exception
    }
    $processIntervalSeconds = [Math]::Max(
        0.1,
        ($processSampleCompletedAtUtc - $processSampleStartedAtUtc).TotalSeconds
    )
    $processUsage = [System.Collections.Generic.List[object]]::new()
    foreach ($processSnapshot in $cpuProcessFinal) {
        if (-not $cpuProcessBaseline.ContainsKey($processSnapshot.IdentityKey)) {
            continue
        }
        $cpuDeltaSeconds = $processSnapshot.CpuSeconds - [double]$cpuProcessBaseline[$processSnapshot.IdentityKey]
        if ($cpuDeltaSeconds -lt 0) {
            continue
        }
        $cpuPercent = [Math]::Round(
            ($cpuDeltaSeconds / $processIntervalSeconds / $logicalProcessorCount) * 100,
            1
        )
        $processUsage.Add([PSCustomObject]@{
                Snapshot  = $processSnapshot
                CpuPercent = [Math]::Max(0, [Math]::Min(100, $cpuPercent))
            })
    }

    $topProcesses = @($processUsage | Sort-Object CpuPercent -Descending | Select-Object -First $topConsumers)
    foreach ($processUsageItem in $topProcesses) {
        $p = $processUsageItem.Snapshot
        $metrics.Add([PSCustomObject]@{
                metricId = "cpu.process.$($p.ProcessId).percent"; name = "CPU Usage - $($p.ProcessName)"
                value = $processUsageItem.CpuPercent; unit = 'Percent'; aggregation = 'Average'
                targetKey = $p.IdentityKey; dataQuality = 'Complete'
                sampleStartUtc = $processSampleStartedAtUtc.ToString('yyyy-MM-ddTHH:mm:ss.fffZ')
                sampleEndUtc = $processSampleCompletedAtUtc.ToString('yyyy-MM-ddTHH:mm:ss.fffZ')
                referenceRange = $null
                sensitivity = if ($includeProcessPaths) { 'Moderate' } else { 'Low' }
                extensions = [PSCustomObject]@{
                    processId           = $p.ProcessId
                    processName         = $p.ProcessName
                    applicationName     = $p.ApplicationName
                    executablePath      = $p.ExecutablePath
                    processStartTimeUtc = $p.ProcessStartTimeUtc
                    identityKey         = $p.IdentityKey
                    pathDataQuality     = $p.PathDataQuality
                }
            })
    }

    # High CPU finding
    if ($avgCpu -ge $cpuHigh) {
        $findings.Add([PSCustomObject]@{
                findingId = [guid]::NewGuid().ToString(); ruleId = 'CPU.Total.High'
                moduleId = $moduleId; category = 'CPU'; targetKey = 'Host'
                status = 'Finding'; severity = 'High'; confidence = 'Medium'
                dataQuality = $dataQuality; title = 'Sustained high CPU usage detected'
                summary = "Average CPU usage over $sampleSeconds seconds was $avgCpu% (high threshold: $cpuHigh%)."
                evidence = @([PSCustomObject]@{ evidenceType = 'Counter'; source = $moduleId; label = 'Avg CPU'; value = $avgCpu; unit = 'Percent'; targetKey = 'Host'; observedAtUtc = $startedAtStr; summary = "Sustained average: $avgCpu%"; sensitivity = 'Low'; counterPath = '\Processor(_Total)\% Processor Time' })
                possibleCauses = @('Background workload', 'Runaway process', 'Malware', 'Windows Update indexing'); likelyCause = $null
                temporalContext = $null; recommendation = 'Review the top process identity, application, and executable path. Save work and close or reconfigure the application through its own UI only when its role is understood; LSDR does not kill processes or change priorities.'
                suggestedRemediationIds = @(); references = @()
            })
    }
    elseif ($avgCpu -ge $cpuMedium) {
        $findings.Add([PSCustomObject]@{
                findingId = [guid]::NewGuid().ToString(); ruleId = 'CPU.Total.Medium'
                moduleId = $moduleId; category = 'CPU'; targetKey = 'Host'
                status = 'Finding'; severity = 'Medium'; confidence = 'Low'
                dataQuality = $dataQuality; title = 'Moderate sustained CPU usage'
                summary = "Average CPU usage over $sampleSeconds seconds was $avgCpu% (medium threshold: $cpuMedium%)."
                evidence = @([PSCustomObject]@{ evidenceType = 'Counter'; source = $moduleId; label = 'Avg CPU'; value = $avgCpu; unit = 'Percent'; targetKey = 'Host'; observedAtUtc = $startedAtStr; summary = "Sustained average: $avgCpu%"; sensitivity = 'Low'; counterPath = '\Processor(_Total)\% Processor Time' })
                possibleCauses = @('Normal workload', 'Background maintenance'); likelyCause = $null
                temporalContext = $null; recommendation = 'Rerun a longer CPU investigation to confirm persistence, then review the identified application and executable path before making any manual change.'
                suggestedRemediationIds = @(); references = @()
            })
    }
}
catch {
    $dataQuality = 'Partial'
    $errors.Add([PSCustomObject]@{ code = 'CpuSampleError'; message = $_.Exception.Message })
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
