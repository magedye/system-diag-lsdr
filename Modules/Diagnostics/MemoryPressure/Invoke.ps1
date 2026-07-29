#requires -Version 5.1
<#
.SYNOPSIS
    D03 - Memory Pressure and Compression diagnostic module.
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
$moduleId = 'LSDR.DIAG.MemoryPressure'
$moduleVersion = '1.0.0'

$thresholds = $inputData.thresholds
$medAvailPct = 15; $highAvailPct = 8; $medCommitPct = 85; $highCommitPct = 95
if ($thresholds -and $thresholds.PSObject.Properties.Name -contains 'memory') {
    $m = $thresholds.memory
    if ($m.PSObject.Properties.Name -contains 'mediumAvailablePercent') { $medAvailPct = $m.mediumAvailablePercent }
    if ($m.PSObject.Properties.Name -contains 'highAvailablePercent') { $highAvailPct = $m.highAvailablePercent }
    if ($m.PSObject.Properties.Name -contains 'mediumCommitPercent') { $medCommitPct = $m.mediumCommitPercent }
    if ($m.PSObject.Properties.Name -contains 'highCommitPercent') { $highCommitPct = $m.highCommitPercent }
}

# Profile-driven sample window: longer profiles average over more seconds instead of one instant reading
$sampleSeconds = 0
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

$metrics = [System.Collections.Generic.List[object]]::new()
$findings = [System.Collections.Generic.List[object]]::new()
$warnings = [System.Collections.Generic.List[object]]::new()
$errors = [System.Collections.Generic.List[object]]::new()
$dataQuality = 'Complete'

function Get-LsdrMemoryProcessSnapshots {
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
            $workingSetBytes = [long]$candidate.WorkingSet64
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
                        # The path remains useful when version metadata is unavailable.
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
                ProcessId           = $processId
                ProcessName         = $processName
                ApplicationName     = $applicationName
                ExecutablePath      = $executablePath
                ProcessStartTimeUtc = $processStartTimeUtc
                IdentityKey         = $identityKey
                PathDataQuality     = $pathDataQuality
                WorkingSetBytes     = $workingSetBytes
            })
    }

    return $snapshots.ToArray()
}

try {
    $os = Get-CimInstance -ClassName Win32_OperatingSystem
    $cs = Get-CimInstance -ClassName Win32_ComputerSystem

    $totalMB = [math]::Round($cs.TotalPhysicalMemory / 1MB, 0)
    $sampleStartUtc = $null
    $sampleEndUtc = $null
    $aggregation = 'Instant'

    if ($sampleSeconds -ge 5) {
        # Average available memory over the profile-driven window instead of a single snapshot
        $sampleStartUtc = [System.DateTime]::UtcNow.ToString('yyyy-MM-ddTHH:mm:ss.fffZ')
        $availCounter = Get-Counter -Counter '\Memory\Available MBytes' -SampleInterval 1 -MaxSamples $sampleSeconds -ErrorAction Stop
        $sampleEndUtc = [System.DateTime]::UtcNow.ToString('yyyy-MM-ddTHH:mm:ss.fffZ')
        $availValues = $availCounter.CounterSamples | ForEach-Object { $_.CookedValue }
        $freeMB = [math]::Round(($availValues | Measure-Object -Average).Average, 0)
        $aggregation = 'Average'
    }
    else {
        $freeMB = [math]::Round($os.FreePhysicalMemory / 1KB, 0)
    }

    $availPct = [math]::Round(($freeMB / $totalMB) * 100, 1)
    $commitPct = if ($os.TotalVirtualMemorySize -gt 0) { [math]::Round(($os.TotalVirtualMemorySize - $os.FreeVirtualMemory) / $os.TotalVirtualMemorySize * 100, 1) } else { 0 }

    $metrics.Add([PSCustomObject]@{ metricId = 'memory.available.percent'; name = 'Available Memory'; value = $availPct; unit = 'Percent'; aggregation = $aggregation; targetKey = 'Host'; dataQuality = 'Complete'; sampleStartUtc = $sampleStartUtc; sampleEndUtc = $sampleEndUtc; referenceRange = $null; sensitivity = 'Low' })
    $metrics.Add([PSCustomObject]@{ metricId = 'memory.commit.percent'; name = 'Commit Charge'; value = $commitPct; unit = 'Percent'; aggregation = 'Instant'; targetKey = 'Host'; dataQuality = 'Complete'; sampleStartUtc = $null; sampleEndUtc = $null; referenceRange = $null; sensitivity = 'Low' })
    $metrics.Add([PSCustomObject]@{ metricId = 'memory.free.mb'; name = 'Free Memory'; value = $freeMB; unit = 'MB'; aggregation = 'Instant'; targetKey = 'Host'; dataQuality = 'Complete'; sampleStartUtc = $null; sampleEndUtc = $null; referenceRange = $null; sensitivity = 'Low' })

    # Top memory consumers use PID + process start time as a stable identity.
    # Executable paths are collected only for the explicit investigation
    # workflow because they may contain user-specific directory names.
    $topProcs = @(Get-LsdrMemoryProcessSnapshots -IncludePaths $includeProcessPaths |
        Sort-Object WorkingSetBytes -Descending |
        Select-Object -First $topConsumers)
    foreach ($p in $topProcs) {
        $metrics.Add([PSCustomObject]@{
                metricId = "memory.process.$($p.ProcessId).mb"
                name = "Working Set - $($p.ProcessName)"
                value = [math]::Round($p.WorkingSetBytes / 1MB, 1)
                unit = 'MB'
                aggregation = 'Instant'
                targetKey = $p.IdentityKey
                dataQuality = 'Complete'
                sampleStartUtc = $null
                sampleEndUtc = $null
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

    # Flag a single process dominating physical memory - the per-process
    # analogue of CpuKernel/ProcessService's PROC.HighCpu, and the evidence
    # the Memory x ProcessGrowth correlation rule needs to name an actual
    # growing consumer instead of pairing memory pressure with any unrelated
    # ProcessService finding.
    if ($topProcs.Count -gt 0 -and $totalMB -gt 0) {
        $topProc = $topProcs[0]
        $topProcPct = [math]::Round((($topProc.WorkingSetBytes / 1MB) / $totalMB) * 100, 1)
        if ($topProcPct -ge 25) {
            $findings.Add([PSCustomObject]@{
                    findingId = [guid]::NewGuid().ToString(); ruleId = 'MEM.ProcessDominant'
                    moduleId = $moduleId; category = 'Memory'; targetKey = $topProc.IdentityKey
                    status = 'Finding'; severity = 'Medium'; confidence = 'Medium'
                    dataQuality = 'Complete'; title = "Process '$($topProc.ProcessName)' (PID $($topProc.ProcessId)) dominates working set"
                    summary = "Process '$($topProc.ProcessName)' (PID $($topProc.ProcessId)) holds $topProcPct% of total physical memory. This may indicate a memory leak or a genuinely memory-intensive workload."
                    evidence = @([PSCustomObject]@{ evidenceType = 'Performance'; source = $moduleId; label = 'Working Set Share'; value = $topProcPct; unit = 'Percent'; targetKey = $topProc.IdentityKey; observedAtUtc = $startedAtStr; summary = "Working set share: $topProcPct%"; sensitivity = 'Low' })
                    possibleCauses = @('Memory leak', 'Large in-memory dataset', 'Cache growth'); likelyCause = $null
                    temporalContext = $null; recommendation = 'Review the process identity, application, and executable path. Save work and close or reconfigure the application through its own UI only when its role is understood; LSDR does not terminate processes.'
                    suggestedRemediationIds = @(); references = @()
                })
        }
    }

    # Findings
    if ($availPct -le $highAvailPct -or $commitPct -ge $highCommitPct) {
        $findings.Add([PSCustomObject]@{
                findingId = [guid]::NewGuid().ToString(); ruleId = 'MEM.Pressure.High'
                moduleId = $moduleId; category = 'Memory'; targetKey = 'Host'
                status = 'Finding'; severity = 'High'; confidence = 'Medium'
                dataQuality = 'Complete'; title = 'High memory pressure detected'
                summary = "Available memory is $availPct% (threshold: $highAvailPct%) and commit is $commitPct% (threshold: $highCommitPct%)."
                evidence = @([PSCustomObject]@{ evidenceType = 'Metric'; source = $moduleId; label = 'Available %'; value = $availPct; unit = 'Percent'; targetKey = 'Host'; observedAtUtc = $startedAtStr; summary = "Available: $availPct%, Commit: $commitPct%"; sensitivity = 'Low' })
                possibleCauses = @('Memory leak', 'Insufficient RAM', 'Too many concurrent processes'); likelyCause = $null
                temporalContext = $null; recommendation = 'Review the top process identities, applications, and executable paths, then rerun the same-duration scan to distinguish sustained growth from a temporary workload.'
                suggestedRemediationIds = @(); references = @()
            })
    }
    elseif ($availPct -le $medAvailPct -or $commitPct -ge $medCommitPct) {
        $findings.Add([PSCustomObject]@{
                findingId = [guid]::NewGuid().ToString(); ruleId = 'MEM.Pressure.Medium'
                moduleId = $moduleId; category = 'Memory'; targetKey = 'Host'
                status = 'Finding'; severity = 'Medium'; confidence = 'Low'
                dataQuality = 'Complete'; title = 'Moderate memory pressure detected'
                summary = "Available memory is $availPct% and commit is $commitPct%. System may page under load."
                evidence = @([PSCustomObject]@{ evidenceType = 'Metric'; source = $moduleId; label = 'Available %'; value = $availPct; unit = 'Percent'; targetKey = 'Host'; observedAtUtc = $startedAtStr; summary = "Available: $availPct%"; sensitivity = 'Low' })
                possibleCauses = @('Normal high workload', 'Background processes'); likelyCause = $null
                temporalContext = $null; recommendation = 'Rerun the memory investigation with a longer sample and compare the identified applications before closing or reconfiguring anything.'
                suggestedRemediationIds = @(); references = @()
            })
    }
}
catch {
    $dataQuality = 'Partial'
    $errors.Add([PSCustomObject]@{ code = 'MemoryError'; message = $_.Exception.Message })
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
