# Priority rank: 5 of 36
# Ranking basis: High-frequency CPU and process bottleneck analysis.
# Extracted from: Reference\all-scripts-one-one-v2.md (Analyze-CpuProcessAndKernelLoad.ps1)
<#
.SYNOPSIS
    Analyze-CpuProcessAndKernelLoad - Dedicated CPU & Process Load Analyzer.
.DESCRIPTION
    Ranks processes by active CPU delta usage, separates Kernel/User execution time,
    inspects thread counts and priority classes, and identifies runaway processes.
.NOTES
    Version: 1.0.0 | Requires: PowerShell 5.1+
#>
#Requires -Version 5.1
[CmdletBinding()]
param(
    [ValidateRange(1, 30)][int]$SampleSeconds = 3,
    [ValidateRange(1, 50)][int]$Top = 20,
    [string]$OutputPath = "$env:USERPROFILE\Desktop\cpu_analysis.json"
)

Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'

function Get-ProcessSnapshot {
    $procs = Get-Process -ErrorAction SilentlyContinue
    $cimMap = @{}
    try { foreach ($c in Get-CimInstance Win32_Process -ErrorAction Stop) { $cimMap[[int]$c.ProcessId] = $c } } catch {}
    foreach ($p in $procs) {
        $cim = $cimMap[[int]$p.Id]
        [PSCustomObject]@{
            ProcessName = $p.ProcessName; PID = [int]$p.Id
            CPUSeconds = [double](try { $p.CPU } catch { 0 })
            WorkingSetMB = [math]::Round($p.WorkingSet64 / 1MB, 2)
            Threads = $p.Threads.Count; Handles = $p.HandleCount
            PriorityClass = $p.PriorityClass.ToString()
            ParentPID = [int](try { $cim.ParentProcessId } catch { 0 })
            Path = try { $p.Path } catch { try { $cim.ExecutablePath } catch { "N/A" } }
        }
    }
}

Write-Host "Sampling CPU for $SampleSeconds seconds..." -ForegroundColor Cyan
$start = @(Get-ProcessSnapshot)
$startById = @{}; foreach ($i in $start) { $startById[$i.PID] = $i }
Start-Sleep -Seconds $SampleSeconds
$end = @(Get-ProcessSnapshot)
$logical = [math]::Max(1, [Environment]::ProcessorCount)

$results = foreach ($item in $end) {
    $delta = 0.0
    if ($startById.ContainsKey($item.PID)) {
        $delta = [math]::Max(0, $item.CPUSeconds - $startById[$item.PID].CPUSeconds)
    }
    $cpuPct = [math]::Min(100, [math]::Round(($delta / $SampleSeconds / $logical) * 100, 2))
    $item | Add-Member -MemberType NoteProperty -Name CPUPercent -Value $cpuPct
    $item
}

# Kernel CPU breakdown
$kernelBreakdown = $null
try {
    $counters = Get-Counter -Counter @(
        '\Processor(_Total)\% User Time',
        '\Processor(_Total)\% Privileged Time',
        '\Processor(_Total)\% Interrupt Time',
        '\Processor(_Total)\% DPC Time'
    ) -SampleInterval 1 -MaxSamples 3 -ErrorAction Stop
    $byKey = @{}
    foreach ($set in $counters) {
        foreach ($cs in $set.CounterSamples) {
            $key = (([string]$cs.Path) -split '\')[-1]
            if (-not $byKey.ContainsKey($key)) { $byKey[$key] = New-Object System.Collections.Generic.List[double] }
            $byKey[$key].Add([double]$cs.CookedValue)
        }
    }
    $avgOf = { param($k); if ($byKey.ContainsKey($k) -and $byKey[$k].Count) { [math]::Round(($byKey[$k] | Measure-Object -Average).Average, 1) } else { $null } }
    $kernelBreakdown = [PSCustomObject]@{
        UserPct = & $avgOf '% user time'
        PrivilegedPct = & $avgOf '% privileged time'
        InterruptPct = & $avgOf '% interrupt time'
        DpcPct = & $avgOf '% dpc time'
    }
} catch {}

$topCPU = $results | Sort-Object CPUPercent -Descending | Select-Object -First $Top

$report = [PSCustomObject]@{
    SampleTime = Get-Date
    SampleDuration = $SampleSeconds
    LogicalProcessors = $logical
    KernelBreakdown = $kernelBreakdown
    TopProcesses = $topCPU
    RunawayProcesses = @($results | Where-Object { $_.CPUPercent -ge 50 })
}

Write-Host "`nKernel CPU Breakdown:" -ForegroundColor White
if ($kernelBreakdown) {
    Write-Host "  User (apps)        : $($kernelBreakdown.UserPct)%"
    Write-Host "  Privileged (kernel): $($kernelBreakdown.PrivilegedPct)%"
    Write-Host "  Interrupt          : $($kernelBreakdown.InterruptPct)%"
    Write-Host "  DPC                : $($kernelBreakdown.DpcPct)%"
}

Write-Host "`nTop $Top CPU Consumers:" -ForegroundColor White
$topCPU | Format-Table ProcessName, PID, CPUPercent, WorkingSetMB, Threads, PriorityClass -AutoSize | Out-Host

$report | ConvertTo-Json -Depth 10 | Out-File -LiteralPath $OutputPath -Encoding UTF8
Write-Host "Report saved to: $OutputPath" -ForegroundColor Green
