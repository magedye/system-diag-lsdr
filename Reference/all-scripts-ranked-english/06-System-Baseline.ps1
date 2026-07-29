# Priority rank: 6 of 12
# Ranking basis: Recurring before-and-after measurements and drift comparison.
# Extracted from: Reference\all-scripts-one-one.md (System-Baseline.ps1)
#requires -Version 5.1
<#
.SYNOPSIS
    Baseline Creation & Comparison - tracks system state over time.
.DESCRIPTION
    Creates a baseline snapshot of processes, services, and TCP connections,
    then compares current state against it to detect changes and regressions.
.NOTES
    Version: 1.0
    Requires: PowerShell 5.1+, Administrator not required.
#>
[CmdletBinding()]
param(
    [ValidateSet('Create','Compare')][string]$Mode = 'Create',
    [string]$BaselinePath = "$env:USERPROFILE\Desktop\system_baseline.json",
    [ValidateRange(2,60)][int]$SampleSeconds = 10,
    [switch]$Quiet
)

Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'

function Get-ProcessSnapshot {
    $procs = @(Get-Process -ErrorAction SilentlyContinue)
    $cimMap = @{}
    try { foreach ($c in Get-CimInstance Win32_Process -ErrorAction Stop) { $cimMap[[int]$c.ProcessId] = $c } } catch {}

    foreach ($p in $procs) {
        $cim = $cimMap[[int]$p.Id]
        [PSCustomObject]@{
            ProcessName = $p.ProcessName
            PID = [int]$p.Id
            WorkingSetMB = [math]::Round($p.WorkingSet64 / 1MB, 2)
            PrivateMemoryMB = [math]::Round($p.PrivateMemorySize64 / 1MB, 2)
            Threads = $p.Threads.Count
            Handles = $p.HandleCount
            CPU = [double](try { $p.CPU } catch { 0 })
            Path = try { $p.Path } catch { try { $cim.ExecutablePath } catch { "N/A" } }
        }
    }
}

function Get-SystemMetrics {
    $os = Get-CimInstance Win32_OperatingSystem
    $totalMB = [double]$os.TotalVisibleMemorySize / 1KB
    $freeMB = [double]$os.FreePhysicalMemory / 1KB
    $usagePct = if ($totalMB -gt 0) { [math]::Round((($totalMB - $freeMB) / $totalMB) * 100, 2) } else { 0 }

    # CPU load
    $cpuPct = 0.0
    try {
        $cpu = Get-CimInstance Win32_PerfFormattedData_PerfOS_Processor -Filter "Name='_Total'"
        $cpuPct = [math]::Min(100, [math]::Round([double]$cpu.PercentProcessorTime, 2))
    } catch {
        $cpuLoads = @(Get-CimInstance Win32_Processor | ForEach-Object { [double]$_.LoadPercentage })
        if ($cpuLoads.Count -gt 0) { $cpuPct = [math]::Round(($cpuLoads | Measure-Object -Average).Average, 2) }
    }

    [PSCustomObject]@{
        FreeMemoryMB = [math]::Round($freeMB, 2)
        MemoryUsagePct = $usagePct
        CpuLoadPct = $cpuPct
        ProcessCount = (Get-Process -ErrorAction SilentlyContinue).Count
        RunningServices = @(Get-Service | Where-Object { $_.Status -eq 'Running' }).Count
        TcpConnections = @(Get-NetTCPConnection -State Established -ErrorAction SilentlyContinue).Count
    }
}

function Get-ProcessCPU {
    param([int]$Seconds = 5)
    $start = @(Get-ProcessSnapshot)
    $startById = @{}; foreach ($i in $start) { $startById[$i.PID] = $i }
    Start-Sleep -Seconds $Seconds
    $end = @(Get-ProcessSnapshot)
    $elapsed = [math]::Max(1, $Seconds)
    $logical = [math]::Max(1, [Environment]::ProcessorCount)

    $result = @()
    foreach ($item in $end) {
        $delta = 0.0
        if ($startById.ContainsKey($item.PID)) {
            $delta = [math]::Max(0, $item.CPU - $startById[$item.PID].CPU)
        }
        $cpuPct = [math]::Min(100, [math]::Round(($delta / $elapsed / $logical) * 100, 2))
        $item | Add-Member -MemberType NoteProperty -Name CPUPercent -Value $cpuPct
        $result += $item
    }
    return @($result | Sort-Object CPUPercent -Descending)
}

# -------------------------------------------------------------------
# MODES
# -------------------------------------------------------------------
if ($Mode -eq 'Create') {
    Write-Host "`n" + "=" * 88
    Write-Host "  CREATING SYSTEM BASELINE" -ForegroundColor Cyan
    Write-Host "=" * 88
    Write-Host "  Sampling for $SampleSeconds seconds..." -ForegroundColor Yellow

    $metrics = Get-SystemMetrics
    $topProcesses = @(Get-ProcessCPU -Seconds $SampleSeconds | Select-Object -First 40)
    $allProcesses = @(Get-ProcessSnapshot)

    $baseline = [ordered]@{
        SchemaVersion = "1.0"
        CreatedAt = Get-Date -Format "yyyy-MM-dd HH:mm:ss"
        ComputerName = $env:COMPUTERNAME
        Metrics = $metrics
        TopProcesses = $topProcesses
        AllProcessNames = @($allProcesses | ForEach-Object { $_.ProcessName } | Select-Object -Unique)
        ProcessPaths = @($allProcesses | Where-Object { $_.Path -ne "N/A" } | ForEach-Object { $_.Path } | Select-Object -Unique)
    }

    $baseline | ConvertTo-Json -Depth 10 | Out-File -LiteralPath $BaselinePath -Encoding UTF8
    Write-Host "`n  Baseline saved to: $BaselinePath" -ForegroundColor Green
    Write-Host "  Metrics:" -ForegroundColor White
    Write-Host "    CPU Load   : $($metrics.CpuLoadPct)%"
    Write-Host "    Memory     : $($metrics.MemoryUsagePct)%"
    Write-Host "    Processes  : $($metrics.ProcessCount)"
    Write-Host "    Services   : $($metrics.RunningServices)"
    Write-Host "    TCP Conns  : $($metrics.TcpConnections)"
}

if ($Mode -eq 'Compare') {
    if (-not (Test-Path $BaselinePath)) {
        Write-Host "  Baseline file not found: $BaselinePath" -ForegroundColor Red
        Write-Host "  Create a baseline first using -Mode Create" -ForegroundColor Yellow
        exit 1
    }

    Write-Host "`n" + "=" * 88
    Write-Host "  COMPARING WITH BASELINE" -ForegroundColor Cyan
    Write-Host "=" * 88

    $baseline = Get-Content $BaselinePath -Raw | ConvertFrom-Json
    if ($baseline.ComputerName -ne $env:COMPUTERNAME) {
        Write-Host "  Warning: Baseline computer '$($baseline.ComputerName)' differs from current." -ForegroundColor Yellow
    }

    $currentMetrics = Get-SystemMetrics
    $currentProcesses = @(Get-ProcessSnapshot)

    Write-Host "`n  Metric Changes:" -ForegroundColor White
    $changes = @(
        [PSCustomObject]@{ Metric = "CPU Load"; Baseline = $baseline.Metrics.CpuLoadPct; Current = $currentMetrics.CpuLoadPct; Change = [math]::Round($currentMetrics.CpuLoadPct - $baseline.Metrics.CpuLoadPct, 2) },
        [PSCustomObject]@{ Metric = "Memory Usage"; Baseline = $baseline.Metrics.MemoryUsagePct; Current = $currentMetrics.MemoryUsagePct; Change = [math]::Round($currentMetrics.MemoryUsagePct - $baseline.Metrics.MemoryUsagePct, 2) },
        [PSCustomObject]@{ Metric = "Process Count"; Baseline = $baseline.Metrics.ProcessCount; Current = $currentMetrics.ProcessCount; Change = $currentMetrics.ProcessCount - $baseline.Metrics.ProcessCount },
        [PSCustomObject]@{ Metric = "Running Services"; Baseline = $baseline.Metrics.RunningServices; Current = $currentMetrics.RunningServices; Change = $currentMetrics.RunningServices - $baseline.Metrics.RunningServices },
        [PSCustomObject]@{ Metric = "TCP Connections"; Baseline = $baseline.Metrics.TcpConnections; Current = $currentMetrics.TcpConnections; Change = $currentMetrics.TcpConnections - $baseline.Metrics.TcpConnections }
    )
    $changes | Format-Table -AutoSize | Out-Host

    # New processes
    $baselineNames = @($baseline.AllProcessNames | ForEach-Object { $_.ToLowerInvariant() })
    $newProcs = @($currentProcesses | Where-Object { $baselineNames -notcontains $_.ProcessName.ToLowerInvariant() } | Select-Object -First 15)
    if ($newProcs.Count -gt 0) {
        Write-Host "`n  New Processes Detected:" -ForegroundColor Yellow
        $newProcs | Select-Object ProcessName, PID, WorkingSetMB, Path | Format-Table -AutoSize | Out-Host
    } else {
        Write-Host "`n  No new processes detected." -ForegroundColor Green
    }

    # Missing processes
    $currentNames = @($currentProcesses | ForEach-Object { $_.ProcessName.ToLowerInvariant() } | Select-Object -Unique)
    $missing = @($baseline.AllProcessNames | Where-Object { $currentNames -notcontains $_.ToLowerInvariant() } | Select-Object -First 15)
    if ($missing.Count -gt 0) {
        Write-Host "`n  Processes Missing (not running):" -ForegroundColor Yellow
        $missing | ForEach-Object { Write-Host "    $_" -ForegroundColor Gray }
    }

    # High regression candidates
    $baselineTop = $baseline.TopProcesses | Group-Object ProcessName | ForEach-Object {
        [PSCustomObject]@{
            ProcessName = $_.Name
            AvgCPU = [math]::Round(($_.Group | Measure-Object CPUPercent -Average).Average, 2)
            AvgMem = [math]::Round(($_.Group | Measure-Object WorkingSetMB -Average).Average, 2)
        }
    } | Where-Object { $_.AvgCPU -gt 1 -or $_.AvgMem -gt 50 }

    $currentTop = @(Get-ProcessCPU -Seconds 3) | Group-Object ProcessName | ForEach-Object {
        [PSCustomObject]@{
            ProcessName = $_.Name
            AvgCPU = [math]::Round(($_.Group | Measure-Object CPUPercent -Average).Average, 2)
            AvgMem = [math]::Round(($_.Group | Measure-Object WorkingSetMB -Average).Average, 2)
        }
    }

    $regressions = @()
    foreach ($b in $baselineTop) {
        $c = $currentTop | Where-Object { $_.ProcessName -eq $b.ProcessName }
        if ($c) {
            $cpuDelta = $c.AvgCPU - $b.AvgCPU
            $memDelta = $c.AvgMem - $b.AvgMem
            if ($cpuDelta -gt 20 -or $memDelta -gt 200) {
                $regressions += [PSCustomObject]@{ ProcessName = $b.ProcessName; CPU_Delta = $cpuDelta; Mem_Delta_MB = $memDelta }
            }
        }
    }

    if ($regressions.Count -gt 0) {
        Write-Host "`n  Resource Regressions (CPU > +20% or Memory > +200 MB):" -ForegroundColor Red
        $regressions | Format-Table -AutoSize | Out-Host
    } else {
        Write-Host "`n  No significant resource regressions detected." -ForegroundColor Green
    }
}
