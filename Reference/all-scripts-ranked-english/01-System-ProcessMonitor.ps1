# Priority rank: 1 of 12
# Ranking basis: Core, high-frequency CPU, memory, and process triage.
# Extracted from: Reference\all-scripts-one-one.md (System-ProcessMonitor.ps1)
#requires -Version 5.1
<#
.SYNOPSIS
    Process, CPU, and Memory Monitor - samples process resource usage.
.DESCRIPTION
    Provides real-time and historical CPU/memory analysis, top consumers,
    and process health checks with configurable thresholds.
.NOTES
    Version: 1.0
    Requires: PowerShell 5.1+, Administrator not required.
#>
[CmdletBinding()]
param(
    [ValidateSet('CPU','Memory','Health','Monitor','Historical')][string]$Mode = 'CPU',
    [ValidateRange(1,60)][int]$DurationSeconds = 5,
    [ValidateRange(1,1440)][int]$HistoricalMinutes = 1,
    [ValidateRange(2,300)][int]$HistoricalInterval = 10,
    [ValidateRange(1,100)][double]$CpuThreshold = 80,
    [ValidateRange(128,262144)][double]$MemoryThresholdMB = 2048,
    [int]$HandleThreshold = 5000,
    [switch]$Quiet
)

Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'

function Get-LogicalProcessorCount {
    try { return [math]::Max(1, (Get-CimInstance Win32_ComputerSystem).NumberOfLogicalProcessors) }
    catch { return 1 }
}

function Get-ProcessSnapshot {
    $procs = Get-Process -ErrorAction SilentlyContinue
    $cimMap = @{}
    try { foreach ($c in Get-CimInstance Win32_Process -ErrorAction Stop) { $cimMap[[int]$c.ProcessId] = $c } } catch {}

    foreach ($p in $procs) {
        $cim = $cimMap[[int]$p.Id]
        [PSCustomObject]@{
            ProcessName     = $p.ProcessName
            PID             = [int]$p.Id
            CPUSeconds      = [double]$(try { $p.CPU } catch { 0 })
            WorkingSetMB    = [math]::Round($p.WorkingSet64 / 1MB, 2)
            PrivateMemoryMB = [math]::Round($p.PrivateMemorySize64 / 1MB, 2)
            Threads         = $p.Threads.Count
            Handles         = $p.HandleCount
            ParentPID       = [int]$(try { $cim.ParentProcessId } catch { 0 })
            Path            = $(try { $p.Path } catch { try { $cim.ExecutablePath } catch { "N/A" } })
            Responding      = [bool]$(try { $p.Responding } catch { $true })
            HasWindow       = [bool]$(try { $p.MainWindowHandle } catch { 0 })
        }
    }
}

function Get-ProcessCpuSample {
    param([int]$Seconds = 5)
    $logical = Get-LogicalProcessorCount
    $start = @(Get-ProcessSnapshot)
    $startById = @{}; foreach ($i in $start) { $startById[$i.PID] = $i }

    if (-not $Quiet) { Write-Host "Sampling CPU for $Seconds seconds..." -ForegroundColor Yellow }
    Start-Sleep -Seconds $Seconds

    $end = @(Get-ProcessSnapshot)
    $elapsed = [math]::Max(1, $Seconds)

    foreach ($item in $end) {
        $delta = 0.0
        if ($startById.ContainsKey($item.PID)) {
            $delta = [math]::Max(0, $item.CPUSeconds - $startById[$item.PID].CPUSeconds)
        }
        $cpuPct = [math]::Min(100, [math]::Round(($delta / $elapsed / $logical) * 100, 2))
        $item | Add-Member -MemberType NoteProperty -Name CPUPercent -Value $cpuPct
    }
    return @($end | Sort-Object CPUPercent -Descending)
}

# -------------------------------------------------------------------
# MODES
# -------------------------------------------------------------------
switch ($Mode) {
    'CPU' {
        $results = Get-ProcessCpuSample -Seconds $DurationSeconds
        Write-Host "`n" + "=" * 88
        Write-Host "  TOP CPU CONSUMERS (${DurationSeconds}s sample)" -ForegroundColor Cyan
        Write-Host "=" * 88
        $results | Select-Object -First 15 ProcessName, PID, CPUPercent, WorkingSetMB, Threads, Handles | Format-Table -AutoSize | Out-Host
    }
    'Memory' {
        $procs = @(Get-ProcessSnapshot | Sort-Object WorkingSetMB -Descending)
        $mem = Get-CimInstance Win32_OperatingSystem
        $totalGB = [math]::Round([double]$mem.TotalVisibleMemorySize / 1KB / 1KB, 2)
        $freeGB = [math]::Round([double]$mem.FreePhysicalMemory / 1KB / 1KB, 2)
        $usedGB = $totalGB - $freeGB
        $pct = if ($totalGB -gt 0) { [math]::Round(($usedGB / $totalGB) * 100, 2) } else { 0 }

        Write-Host "`n" + "=" * 88
        Write-Host "  MEMORY ANALYSIS" -ForegroundColor Cyan
        Write-Host "=" * 88
        Write-Host "  Physical Memory : $usedGB GB / $totalGB GB ($pct%)"
        Write-Host "  Free Memory     : $freeGB GB"
        Write-Host ""
        Write-Host "  TOP MEMORY CONSUMERS:" -ForegroundColor White
        $procs | Select-Object -First 15 ProcessName, PID, WorkingSetMB, PrivateMemoryMB, Threads, Handles | Format-Table -AutoSize | Out-Host
    }
    'Health' {
        $sample = Get-ProcessCpuSample -Seconds $DurationSeconds
        $problems = @()
        foreach ($p in $sample) {
            $cats = @()
            if ($p.HasWindow -and -not $p.Responding) { $cats += "Hung/Frozen" }
            if ($p.CPUPercent -ge $CpuThreshold) { $cats += "High-CPU" }
            if ($p.WorkingSetMB -ge $MemoryThresholdMB) { $cats += "High-Memory" }
            if ($p.Handles -ge $HandleThreshold) { $cats += "Handle-Leak" }
            if ($cats.Count -gt 0) {
                $problems += [PSCustomObject]@{ ProcessName = $p.ProcessName; PID = $p.PID; Category = ($cats -join "+"); CPU = $p.CPUPercent; MemMB = $p.WorkingSetMB; Handles = $p.Handles; Path = $p.Path }
            }
        }
        Write-Host "`n" + "=" * 88
        Write-Host "  PROCESS HEALTH CHECK" -ForegroundColor Cyan
        Write-Host "=" * 88
        if ($problems.Count -eq 0) {
            Write-Host "  No processes exceeded thresholds (CPU: $CpuThreshold%, Mem: $MemoryThresholdMB MB, Handles: $HandleThreshold)" -ForegroundColor Green
        } else {
            Write-Host "  Found $($problems.Count) process(es) exceeding thresholds:" -ForegroundColor Yellow
            $problems | Format-Table -AutoSize | Out-Host
        }
    }
    'Historical' {
        Write-Host "`n" + "=" * 88
        Write-Host "  HISTORICAL CPU OBSERVATION ($HistoricalMinutes min, interval $HistoricalInterval sec)" -ForegroundColor Cyan
        Write-Host "=" * 88
        $totalSec = $HistoricalMinutes * 60
        $count = [math]::Max(1, [math]::Floor($totalSec / $HistoricalInterval))
        $agg = @{}; $sysSamples = @()

        for ($i = 1; $i -le $count; $i++) {
            $sample = @(Get-ProcessCpuSample -Seconds 2)
            $sysCpu = [math]::Min(100, [math]::Round(($sample | Measure-Object CPUPercent -Sum).Sum, 2))
            $sysSamples += $sysCpu
            foreach ($p in $sample) {
                if (-not $agg.ContainsKey($p.PID)) {
                    $agg[$p.PID] = @{ Name = $p.ProcessName; PID = $p.PID; Vals = @(); MemVals = @() }
                }
                $agg[$p.PID].Vals += $p.CPUPercent
                $agg[$p.PID].MemVals += $p.WorkingSetMB
            }
            if (-not $Quiet) { Write-Host "  Sample $i/$count completed (Sys CPU: $sysCpu%)" -ForegroundColor DarkGray }
            if ($i -lt $count) { Start-Sleep ($HistoricalInterval - 2) }
        }

        $results = foreach ($e in $agg.Values) {
            [PSCustomObject]@{
                ProcessName = $e.Name
                PID = $e.PID
                AvgCPU = [math]::Round(($e.Vals | Measure-Object -Average).Average, 2)
                MaxCPU = [math]::Round(($e.Vals | Measure-Object -Maximum).Maximum, 2)
                AvgMem = [math]::Round(($e.MemVals | Measure-Object -Average).Average, 2)
                MaxMem = [math]::Round(($e.MemVals | Measure-Object -Maximum).Maximum, 2)
            }
        }
        $results | Sort-Object AvgCPU -Descending | Select-Object -First 15 | Format-Table -AutoSize | Out-Host
        Write-Host "  Average System CPU: $([math]::Round(($sysSamples | Measure-Object -Average).Average, 2))%" -ForegroundColor Yellow
    }
    default {
        Write-Host "Usage: .\01-System-ProcessMonitor.ps1 -Mode [CPU|Memory|Health|Historical]"
    }
}
