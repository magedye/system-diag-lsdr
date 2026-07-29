# Priority rank: 22 of 36
# Ranking basis: Specialist kernel, DPC, interrupt, and time-series analysis.
# Extracted from: Reference\all-scripts-one-one-v2.md (Diagnose-AdvancedKernelTimeSeries.ps1)
<#
.SYNOPSIS
    Diagnose-AdvancedKernelTimeSeries - Advanced Kernel & Time-Series Analysis.
.DESCRIPTION
    Deep low-level time-series telemetry: Kernel/User time, DPC, Interrupt,
    cyclic CPU pattern detection, and thread-level contention.
.NOTES
    Version: 1.0.0 | Requires: Administrator
#>
#Requires -Version 5.1
#Requires -RunAsAdministrator
[CmdletBinding()]
param(
    [ValidateRange(15, 600)][int]$DurationSeconds = 30,
    [ValidateRange(1, 60)][int]$SampleIntervalSeconds = 5,
    [string]$OutputPath = "$env:USERPROFILE\Desktop\advanced_kernel.json"
)

Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'

Write-Host "Sampling CPU/interrupt/DPC activity for $DurationSeconds seconds..." -ForegroundColor Cyan

$sampleCount = [math]::Max(6, [math]::Floor($DurationSeconds / $SampleIntervalSeconds))
$actualInterval = [math]::Max(1, [math]::Floor($DurationSeconds / $sampleCount))
$samples = New-Object System.Collections.Generic.List[object]

for ($i = 0; $i -lt $sampleCount; $i++) {
    $cpu = $user = $priv = $interrupt = $dpc = $queue = $null
    try {
        $cpuPerf = Get-CimInstance Win32_PerfFormattedData_PerfOS_Processor -Filter "Name='_Total'" -ErrorAction Stop
        $cpu = [math]::Min(100, [math]::Round([double]$cpuPerf.PercentProcessorTime, 1))
        $user = [math]::Round([double]$cpuPerf.PercentUserTime, 1)
        $priv = [math]::Round([double]$cpuPerf.PercentPrivilegedTime, 1)
        $interrupt = [math]::Round([double]$cpuPerf.PercentInterruptTime, 1)
        $dpc = [math]::Round([double]$cpuPerf.PercentDPCTime, 1)
    } catch {}
    try {
        $sys = Get-CimInstance Win32_PerfFormattedData_PerfOS_System -ErrorAction Stop
        $queue = [math]::Round([double]$sys.ProcessorQueueLength, 1)
    } catch {}
    
    $samples.Add([PSCustomObject]@{
        Time = Get-Date; CpuPercent=$cpu; UserPercent=$user
        PrivilegedPercent=$priv; InterruptPercent=$interrupt
        DpcPercent=$dpc; QueueLength=$queue
    })
    
    $percent = [math]::Round((($i+1)/$sampleCount)*100)
    Write-Progress -Activity 'Advanced CPU analysis' -Status "Sample $($i+1) of $sampleCount" -PercentComplete $percent
    if ($i -lt ($sampleCount-1)) { Start-Sleep -Seconds $actualInterval }
}
Write-Progress -Activity 'Advanced CPU analysis' -Completed

# Cyclic pattern detection
$cpuValues = @($samples | Where-Object { $null -ne $_.CpuPercent } | ForEach-Object { [double]$_.CpuPercent })
$pattern = [PSCustomObject]@{ Detected=$false; PeriodSeconds=$null; Confidence=0; Explanation='Not enough samples.' }
if ($cpuValues.Count -ge 6) {
    $bestCorrelation = -1.0; $bestLag = 0
    $maximumLag = [math]::Floor($cpuValues.Count / 2)
    for ($lag = 2; $lag -le $maximumLag; $lag++) {
        $left = @(); $right = @()
        for ($i = 0; $i -lt ($cpuValues.Count - $lag); $i++) { $left += $cpuValues[$i]; $right += $cpuValues[$i+$lag] }
        $meanX = ($left | Measure-Object -Average).Average
        $meanY = ($right | Measure-Object -Average).Average
        $num = 0; $sumX = 0; $sumY = 0
        for ($i = 0; $i -lt $left.Count; $i++) {
            $dx = $left[$i] - $meanX; $dy = $right[$i] - $meanY
            $num += $dx*$dy; $sumX += $dx*$dx; $sumY += $dy*$dy
        }
        $denom = [math]::Sqrt($sumX*$sumY)
        if ($denom -gt 0) {
            $correlation = $num / $denom
            if ($correlation -gt $bestCorrelation) { $bestCorrelation = $correlation; $bestLag = $lag }
        }
    }
    $cycles = if ($bestLag -gt 0) { [math]::Floor($cpuValues.Count / $bestLag) } else { 0 }
    $detected = ($bestCorrelation -ge 0.65 -and $cycles -ge 3)
    $pattern = [PSCustomObject]@{
        Detected = $detected
        PeriodSeconds = if ($detected) { $bestLag * $actualInterval } else { $null }
        Confidence = [math]::Max(0, [math]::Round($bestCorrelation, 2))
        Explanation = if ($detected) { "CPU activity repeats approximately every $($bestLag*$actualInterval) seconds." } else { 'No statistically useful repeating CPU pattern was detected.' }
    }
}

$cpuAvg = if ($cpuValues.Count) { [math]::Round(($cpuValues|Measure-Object -Average).Average, 1) } else { $null }
$cpuMax = if ($cpuValues.Count) { [math]::Round(($cpuValues|Measure-Object -Maximum).Maximum, 1) } else { $null }
$interruptValues = @($samples | Where-Object { $null -ne $_.InterruptPercent } | ForEach-Object { [double]$_.InterruptPercent })
$dpcValues = @($samples | Where-Object { $null -ne $_.DpcPercent } | ForEach-Object { [double]$_.DpcPercent })

$report = [PSCustomObject]@{
    GeneratedAt = Get-Date
    DurationSeconds = $DurationSeconds
    IntervalSeconds = $actualInterval
    SampleCount = $sampleCount
    AverageCPU = $cpuAvg; MaximumCPU = $cpuMax
    AverageInterrupt = if ($interruptValues.Count) { [math]::Round(($interruptValues|Measure-Object -Average).Average, 1) } else { $null }
    MaximumInterrupt = if ($interruptValues.Count) { [math]::Round(($interruptValues|Measure-Object -Maximum).Maximum, 1) } else { $null }
    AverageDPC = if ($dpcValues.Count) { [math]::Round(($dpcValues|Measure-Object -Average).Average, 1) } else { $null }
    MaximumDPC = if ($dpcValues.Count) { [math]::Round(($dpcValues|Measure-Object -Maximum).Maximum, 1) } else { $null }
    Pattern = $pattern
    Samples = $samples
}

Write-Host "`nAdvanced Kernel Analysis:" -ForegroundColor Cyan
Write-Host "  Average CPU: $cpuAvg% | Maximum CPU: $cpuMax%"
Write-Host "  Average Interrupt: $($report.AverageInterrupt)% | Maximum Interrupt: $($report.MaximumInterrupt)%"
Write-Host "  Average DPC: $($report.AverageDPC)% | Maximum DPC: $($report.MaximumDPC)%"
Write-Host "`nPattern: $($pattern.Explanation)" -ForegroundColor $(if($pattern.Detected){'Yellow'}else{'Green'})

$report | ConvertTo-Json -Depth 10 | Out-File -LiteralPath $OutputPath -Encoding UTF8
Write-Host "Report saved to: $OutputPath" -ForegroundColor Green
