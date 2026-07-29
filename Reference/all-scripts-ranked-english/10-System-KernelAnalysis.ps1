# Priority rank: 10 of 12
# Ranking basis: Advanced specialist analysis for DPC, interrupts, and cyclic CPU issues.
# Extracted from: Reference\all-scripts-one-one.md (System-KernelAnalysis.ps1)
#requires -Version 5.1
<#
.SYNOPSIS
    System-KernelAnalysis - Advanced Kernel, DPC, Interrupt & Cyclic Pattern Analysis.
    Advanced analysis of the Windows kernel, processor interrupts, DPC activity, and time-series patterns.

.DESCRIPTION
    Performs deep kernel-level diagnostics:
    - Processor Kernel Time vs User Time split.
    - Deferred Procedure Calls (DPC) rate & Interrupt Time bottlenecks.
    - Cyclic CPU consumption pattern detection across multi-core systems.
    - Processor Queue Length and scheduling contention analysis.
    - Identifies driver-level bottlenecks causing system stutter.

.PARAMETER DurationSeconds
    Sampling duration in seconds. Default is 30 seconds.

.PARAMETER SampleIntervalSeconds
    Interval between samples. Default is 3 seconds.

.NOTES
    Version: 1.0
    Requires: PowerShell 5.1+, Administrator recommended.
#>

[CmdletBinding()]
param(
    [ValidateRange(10,300)] [int]$DurationSeconds = 30,
    [ValidateRange(1,30)] [int]$SampleIntervalSeconds = 3
)

Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'

function Show-Header {
    param([string]$Title, [ConsoleColor]$Color = [ConsoleColor]::Cyan)
    $line = "=" * 88
    Write-Host ""
    Write-Host $line -ForegroundColor $Color
    Write-Host "  $Title" -ForegroundColor White
    Write-Host $line -ForegroundColor $Color
}

function Write-StatusLine {
    param([string]$Label, [string]$Value, [string]$Status = "")
    $color = switch -Regex ($Status) {
        "^(Pass|Good|Normal|Healthy)$" { [ConsoleColor]::Green }
        "^(Warning|Warn|Degraded|Elevated)$" { [ConsoleColor]::Yellow }
        "^(Fail|Failed|Poor|Critical)$" { [ConsoleColor]::Red }
        default { [ConsoleColor]::Gray }
    }
    Write-Host ("  {0,-28}: {1}" -f $Label, $Value) -ForegroundColor $color
}

function Get-KernelCounters {
    <#
        Samples kernel CPU counters: user (apps) vs privileged (kernel/drivers)
        vs interrupt vs DPC, plus processor queue length.
    #>
    param([int]$Samples = 5)
    
    $counters = @(
        '\Processor(_Total)\% User Time',
        '\Processor(_Total)\% Privileged Time',
        '\Processor(_Total)\% Interrupt Time',
        '\Processor(_Total)\% DPC Time',
        '\Processor(_Total)\% Idle Time',
        '\System\Processor Queue Length'
    )
    
    $result = [PSCustomObject]@{
        UserPct = $null
        PrivilegedPct = $null
        InterruptPct = $null
        DpcPct = $null
        IdlePct = $null
        QueueLength = $null
        Samples = $Samples
    }
    
    try {
        $sets = @(Get-Counter -Counter $counters -SampleInterval 1 -MaxSamples $Samples -ErrorAction Stop)
        $byKey = @{}
        foreach ($set in $sets) {
            foreach ($cs in $set.CounterSamples) {
                $key = (([string]$cs.Path) -split '\\')[-1]
                if (-not $byKey.ContainsKey($key)) {
                    $byKey[$key] = New-Object System.Collections.Generic.List[double]
                }
                $byKey[$key].Add([double]$cs.CookedValue)
            }
        }
        
        $avgOf = {
            param($k)
            if ($byKey.ContainsKey($k) -and $byKey[$k].Count) {
                [math]::Round(($byKey[$k] | Measure-Object -Average).Average, 1)
            } else { $null }
        }
        
        $result.UserPct = & $avgOf '% user time'
        $result.PrivilegedPct = & $avgOf '% privileged time'
        $result.InterruptPct = & $avgOf '% interrupt time'
        $result.DpcPct = & $avgOf '% dpc time'
        $result.IdlePct = & $avgOf '% idle time'
        $result.QueueLength = & $avgOf 'processor queue length'
    } catch {
        Write-Host "  Kernel counter sampling failed: $($_.Exception.Message)" -ForegroundColor Yellow
        # Fallback using CIM
        try {
            $cpu = Get-CimInstance Win32_PerfFormattedData_PerfOS_Processor -Filter "Name='_Total'"
            $result.UserPct = [math]::Round([double]$cpu.PercentUserTime, 1)
            $result.PrivilegedPct = [math]::Round([double]$cpu.PercentPrivilegedTime, 1)
            $result.InterruptPct = [math]::Round([double]$cpu.PercentInterruptTime, 1)
            $result.DpcPct = [math]::Round([double]$cpu.PercentDPCTime, 1)
            $result.IdlePct = [math]::Round([double]$cpu.PercentIdleTime, 1)
            $sys = Get-CimInstance Win32_PerfFormattedData_PerfOS_System
            $result.QueueLength = [math]::Round([double]$sys.ProcessorQueueLength, 1)
        } catch {
            Write-Host "  Fallback counter sampling also failed." -ForegroundColor Red
        }
    }
    
    return $result
}

function Get-CpuKernelFindings {
    param($Breakdown)
    $findings = New-Object System.Collections.Generic.List[object]
    if (-not $Breakdown) { return @() }
    
    $logical = [math]::Max(1, [Environment]::ProcessorCount)
    
    if ($null -ne $Breakdown.PrivilegedPct -and $Breakdown.PrivilegedPct -ge 30) {
        $findings += [PSCustomObject]@{
            Severity = 'Warning'
            Area = 'Kernel'
            Evidence = "Kernel (privileged) CPU time is high ($($Breakdown.PrivilegedPct)%)."
            Recommendation = "High kernel time points to system services, security software, virtualization, or drivers. Capture a WPR CPU trace (wpr -start CPU) and analyze in Windows Performance Analyzer."
        }
    }
    
    if ($null -ne $Breakdown.InterruptPct -and $Breakdown.InterruptPct -ge 5) {
        $findings += [PSCustomObject]@{
            Severity = 'Warning'
            Area = 'Interrupts'
            Evidence = "Interrupt CPU time is high ($($Breakdown.InterruptPct)%)."
            Recommendation = "Persistent high interrupt time usually indicates a hardware/driver issue. Check network, storage, USB, and device drivers."
        }
    }
    
    if ($null -ne $Breakdown.DpcPct -and $Breakdown.DpcPct -ge 5) {
        $findings += [PSCustomObject]@{
            Severity = 'Warning'
            Area = 'DPC'
            Evidence = "DPC CPU time is high ($($Breakdown.DpcPct)%)."
            Recommendation = "High DPC time is a classic driver bottleneck. Capture a WPR CPU trace and inspect the responsible DPC/ISR module."
        }
    }
    
    if ($null -ne $Breakdown.QueueLength -and $Breakdown.QueueLength -gt ($logical * 2)) {
        $findings += [PSCustomObject]@{
            Severity = 'Warning'
            Area = 'Scheduling'
            Evidence = "Processor queue length is high ($($Breakdown.QueueLength) with $logical logical CPUs)."
            Recommendation = "Many threads are waiting for a core (scheduling contention). Reduce concurrent heavy workloads."
        }
    }
    
    if ($null -ne $Breakdown.IdlePct -and $Breakdown.IdlePct -lt 10) {
        $findings += [PSCustomObject]@{
            Severity = 'Info'
            Area = 'CPU'
            Evidence = "CPU idle time is very low ($($Breakdown.IdlePct)%)."
            Recommendation = "System is heavily loaded. Identify top processes and verify workload expectations."
        }
    }
    
    if ($findings.Count -eq 0) {
        $findings += [PSCustomObject]@{
            Severity = 'Good'
            Area = 'Kernel'
            Evidence = "No kernel-level CPU bottlenecks detected."
            Recommendation = "Kernel counters appear normal. Continue monitoring if issues persist."
        }
    }
    
    return $findings
}

function Find-CyclicCpuPattern {
    param([object[]]$Samples, [int]$SampleIntervalSeconds)
    
    $values = @($Samples | Where-Object { $null -ne $_.CpuPercent } | ForEach-Object { [double]$_.CpuPercent })
    if ($values.Count -lt 6) {
        return [PSCustomObject]@{
            Detected = $false
            PeriodSeconds = $null
            Confidence = 0
            PeakCount = 0
            RepeatingProcess = ''
            Explanation = "Not enough valid samples."
        }
    }
    
    # Pearson correlation for lag detection
    $bestCorrelation = -1.0
    $bestLag = 0
    $maximumLag = [math]::Floor($values.Count / 2)
    
    for ($lag = 2; $lag -le $maximumLag; $lag++) {
        $left = @()
        $right = @()
        for ($i = 0; $i -lt ($values.Count - $lag); $i++) {
            $left += $values[$i]
            $right += $values[$i + $lag]
        }
        $correlation = Get-PearsonCorrelation -X $left -Y $right
        if ($correlation -gt $bestCorrelation) {
            $bestCorrelation = $correlation
            $bestLag = $lag
        }
    }
    
    $mean = ($values | Measure-Object -Average).Average
    $sd = Get-StandardDeviation $values
    $peakThreshold = [math]::Max(70, $mean + $sd)
    $peakSamples = @($Samples | Where-Object { $null -ne $_.CpuPercent -and [double]$_.CpuPercent -ge $peakThreshold })
    
    $repeating = ''
    if ($peakSamples.Count) {
        $topNames = @($peakSamples | ForEach-Object { $_.TopProcess } | Where-Object { $_ } | ForEach-Object { $_.Name })
        if ($topNames.Count) {
            $repeating = ($topNames | Group-Object | Sort-Object Count -Descending | Select-Object -First 1).Name
        }
    }
    
    $cycles = if ($bestLag -gt 0) { [math]::Floor($values.Count / $bestLag) } else { 0 }
    $detected = ($bestCorrelation -ge 0.65 -and $cycles -ge 3 -and $peakSamples.Count -ge 3)
    
    [PSCustomObject]@{
        Detected = $detected
        PeriodSeconds = if ($detected) { $bestLag * $SampleIntervalSeconds } else { $null }
        Confidence = [math]::Max(0, [math]::Round($bestCorrelation, 2))
        PeakCount = $peakSamples.Count
        PeakThreshold = [math]::Round($peakThreshold, 1)
        RepeatingProcess = $repeating
        Explanation = if ($detected) {
            "CPU activity repeats approximately every $($bestLag * $SampleIntervalSeconds) seconds."
        } else {
            'No statistically useful repeating CPU pattern was detected in this window.'
        }
    }
}

function Get-PearsonCorrelation {
    param([double[]]$X, [double[]]$Y)
    if (-not $X -or -not $Y -or $X.Count -ne $Y.Count -or $X.Count -lt 3) { return 0.0 }
    $meanX = ($X | Measure-Object -Average).Average
    $meanY = ($Y | Measure-Object -Average).Average
    $numerator = 0.0; $sumX = 0.0; $sumY = 0.0
    for ($i = 0; $i -lt $X.Count; $i++) {
        $dx = $X[$i] - $meanX
        $dy = $Y[$i] - $meanY
        $numerator += $dx * $dy
        $sumX += $dx * $dx
        $sumY += $dy * $dy
    }
    $denominator = [math]::Sqrt($sumX * $sumY)
    if ($denominator -le 0) { return 0.0 }
    return [math]::Round($numerator / $denominator, 3)
}

function Get-StandardDeviation {
    param([double[]]$Values)
    if (-not $Values -or $Values.Count -eq 0) { return $null }
    if ($Values.Count -eq 1) { return 0 }
    $average = ($Values | Measure-Object -Average).Average
    $variance = ($Values | ForEach-Object { [math]::Pow($_ - $average, 2) } | Measure-Object -Average).Average
    return [math]::Round([math]::Sqrt($variance), 2)
}

function Get-FastPerformanceSample {
    $cpu = $null
    $system = $null
    $top = $null
    
    try {
        $cpu = Get-CimInstance Win32_PerfFormattedData_PerfOS_Processor -Filter "Name='_Total'" -ErrorAction Stop
    } catch { }
    
    try {
        $system = Get-CimInstance Win32_PerfFormattedData_PerfOS_System -ErrorAction Stop
    } catch { }
    
    try {
        $logical = [math]::Max(1, [Environment]::ProcessorCount)
        $topRaw = Get-CimInstance Win32_PerfFormattedData_PerfProc_Process -ErrorAction Stop |
            Where-Object { $_.Name -notin @('_Total', 'Idle') -and [int]$_.IDProcess -gt 0 } |
            Sort-Object PercentProcessorTime -Descending | Select-Object -First 1
        if ($topRaw) {
            $top = [PSCustomObject]@{
                Name = [string]$topRaw.Name
                PID = [int]$topRaw.IDProcess
                CPUPercent = [math]::Min(100, [math]::Round([double]$topRaw.PercentProcessorTime / $logical, 1))
            }
        }
    } catch { }
    
    [PSCustomObject]@{
        Time = Get-Date
        CpuPercent = if ($cpu) { [math]::Min(100, [math]::Round([double](Get-SafeProperty $cpu 'PercentProcessorTime' 0), 1)) } else { $null }
        UserPercent = if ($cpu) { [math]::Round([double](Get-SafeProperty $cpu 'PercentUserTime' 0), 1) } else { $null }
        PrivilegedPercent = if ($cpu) { [math]::Round([double](Get-SafeProperty $cpu 'PercentPrivilegedTime' 0), 1) } else { $null }
        InterruptPercent = if ($cpu) { [math]::Round([double](Get-SafeProperty $cpu 'PercentInterruptTime' 0), 1) } else { $null }
        DpcPercent = if ($cpu) { [math]::Round([double](Get-SafeProperty $cpu 'PercentDPCTime' 0), 1) } else { $null }
        IdlePercent = if ($cpu) { [math]::Round([double](Get-SafeProperty $cpu 'PercentIdleTime' 0), 1) } else { $null }
        QueueLength = if ($system) { [math]::Round([double](Get-SafeProperty $system 'ProcessorQueueLength' 0), 1) } else { $null }
        TopProcess = $top
    }
}

function Get-SafeProperty {
    param($Object, [string]$Name, $Default = $null)
    try {
        $property = $Object.PSObject.Properties[$Name]
        if ($property -and $null -ne $property.Value) { return $property.Value }
    } catch { }
    return $Default
}

function Show-KernelAnalysis {
    param($KernelResult, $PatternResult, $Findings)
    
    Show-Header "KERNEL & DPC ANALYSIS"
    
    $k = $KernelResult
    Write-Host "  Kernel CPU Breakdown (over $($k.Samples) samples):" -ForegroundColor White
    Write-StatusLine "User (Applications)" "$($k.UserPct)%" -Status $(if ($k.UserPct -gt 70) { "Warning" } else { "Pass" })
    Write-StatusLine "Privileged (Kernel)" "$($k.PrivilegedPct)%" -Status $(if ($k.PrivilegedPct -gt 30) { "Warning" } else { "Pass" })
    Write-StatusLine "Interrupt" "$($k.InterruptPct)%" -Status $(if ($k.InterruptPct -gt 5) { "Warning" } else { "Pass" })
    Write-StatusLine "DPC" "$($k.DpcPct)%" -Status $(if ($k.DpcPct -gt 5) { "Warning" } else { "Pass" })
    Write-StatusLine "Idle" "$($k.IdlePct)%"
    Write-StatusLine "Processor Queue" "$($k.QueueLength)" -Status $(if ($k.QueueLength -gt 10) { "Warning" } else { "Pass" })
    
    Write-Host ""
    Write-Host "  Cyclic CPU Pattern Detection:" -ForegroundColor White
    $p = $PatternResult
    Write-StatusLine "Detected" $(if ($p.Detected) { "YES (Period: $($p.PeriodSeconds)s)" } else { "No" }) -Status $(if ($p.Detected) { "Warning" } else { "Pass" })
    Write-StatusLine "Confidence" "$($p.Confidence)%"
    if ($p.RepeatingProcess) {
        Write-StatusLine "Repeating Process" $p.RepeatingProcess -Status "Warning"
    }
    Write-Host "  Explanation: $($p.Explanation)" -ForegroundColor Gray
    
    if ($Findings.Count -gt 0) {
        Write-Host ""
        Write-Host "  Findings:" -ForegroundColor White
        foreach ($f in $Findings) {
            $color = switch ($f.Severity) {
                'Critical' { [ConsoleColor]::Red }
                'Warning' { [ConsoleColor]::Yellow }
                default { [ConsoleColor]::Gray }
            }
            Write-Host "    [$($f.Severity)] $($f.Evidence)" -ForegroundColor $color
            Write-Host "      -> $($f.Recommendation)" -ForegroundColor Gray
        }
    }
}

# ============================================================================
# MAIN EXECUTION
# ============================================================================

Write-Host "`n" + "=" * 88
Write-Host "  SYSTEM KERNEL & DPC ANALYSIS" -ForegroundColor Cyan
Write-Host "=" * 88
Write-Host "  Sampling for $DurationSeconds seconds at ${SampleIntervalSeconds}s intervals..."
Write-Host "  (Reproduce the high-CPU workload during sampling)" -ForegroundColor Yellow
Write-Host ""

$sampleCount = [math]::Max(3, [math]::Floor($DurationSeconds / $SampleIntervalSeconds))
$samples = New-Object System.Collections.Generic.List[object]

for ($i = 0; $i -lt $sampleCount; $i++) {
    $samples.Add((Get-FastPerformanceSample))
    $percent = [math]::Round((($i + 1) / $sampleCount) * 100)
    Write-Progress -Activity "Kernel sampling" -Status "Sample $($i + 1) of $sampleCount" -PercentComplete $percent
    if ($i -lt ($sampleCount - 1)) { Start-Sleep -Seconds $SampleIntervalSeconds }
}
Write-Progress -Activity "Kernel sampling" -Completed

# Get kernel counters
$kernelResult = Get-KernelCounters -Samples $sampleCount

# Detect patterns
$patternResult = Find-CyclicCpuPattern -Samples $samples.ToArray() -SampleIntervalSeconds $SampleIntervalSeconds

# Get findings
$findings = Get-CpuKernelFindings -Breakdown $kernelResult

# Add pattern finding if detected
if ($patternResult.Detected) {
    $processText = if ($patternResult.RepeatingProcess) {
        " The recurring top-process candidate is $($patternResult.RepeatingProcess)."
    } else { "" }
    $findings += [PSCustomObject]@{
        Severity = 'Warning'
        Area = 'CPU Pattern'
        Evidence = "$($patternResult.Explanation)$processText"
        Recommendation = "Correlate the period with Task Scheduler, Defender scans, update activity, and application timers."
    }
}

# Display results
Show-KernelAnalysis -KernelResult $kernelResult -PatternResult $patternResult -Findings $findings

Write-Host ""
Write-Host "  For deeper analysis, capture a WPR trace:" -ForegroundColor Cyan
Write-Host "    wpr.exe -start CPU -filemode" -ForegroundColor Gray
Write-Host "    (reproduce the issue)" -ForegroundColor Gray
Write-Host "    wpr.exe -stop C:\Temp\CPU-High.etl" -ForegroundColor Gray
Write-Host "  Then analyze in Windows Performance Analyzer." -ForegroundColor Gray
