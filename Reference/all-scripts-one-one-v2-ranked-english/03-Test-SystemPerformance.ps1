# Priority rank: 3 of 36
# Ranking basis: Frequently used CPU, memory, and process performance check.
# Extracted from: Reference\all-scripts-one-one-v2.md (Test-SystemPerformance.ps1)
<#
.SYNOPSIS
    Test-SystemPerformance - Real-time Performance Analyzer.
.DESCRIPTION
    Monitors CPU, memory, and process performance over a sampling window.
.NOTES
    Version: 1.0.0
#>
#Requires -Version 5.1
[CmdletBinding()]
param(
    [ValidateRange(1, 60)][int]$SampleSeconds = 5,
    [ValidateRange(1, 50)][int]$Top = 10,
    [string]$OutputPath = "$env:USERPROFILE\Desktop\performance_report.json"
)

Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'

function Get-ProcessSnapshot {
    $procs = Get-Process -ErrorAction SilentlyContinue
    foreach ($p in $procs) {
        [PSCustomObject]@{
            ProcessName = $p.ProcessName
            PID = $p.Id
            CPUSeconds = [double](try { $p.CPU } catch { 0 })
            WorkingSetMB = [math]::Round($p.WorkingSet64 / 1MB, 2)
            Handles = $p.HandleCount
            Threads = $p.Threads.Count
        }
    }
}

Write-Host "Sampling performance for $SampleSeconds seconds..." -ForegroundColor Cyan
$start = @(Get-ProcessSnapshot)
$startById = @{}
foreach ($i in $start) { $startById[$i.PID] = $i }
Start-Sleep -Seconds $SampleSeconds
$end = @(Get-ProcessSnapshot)

$results = foreach ($item in $end) {
    $delta = 0.0
    if ($startById.ContainsKey($item.PID)) {
        $delta = [math]::Max(0, $item.CPUSeconds - $startById[$item.PID].CPUSeconds)
    }
    $cpuPct = [math]::Min(100, [math]::Round(($delta / $SampleSeconds / [Environment]::ProcessorCount) * 100, 2))
    $item | Add-Member -MemberType NoteProperty -Name CPUPercent -Value $cpuPct
    $item
}

$topCPU = $results | Sort-Object CPUPercent -Descending | Select-Object -First $Top
$topMem = $results | Sort-Object WorkingSetMB -Descending | Select-Object -First $Top

$os = Get-CimInstance Win32_OperatingSystem
$memUsed = [math]::Round((($os.TotalVisibleMemorySize - $os.FreePhysicalMemory) / $os.TotalVisibleMemorySize) * 100, 1)

$report = [PSCustomObject]@{
    SampleTime = Get-Date
    MemoryUsagePercent = $memUsed
    TopCPU = $topCPU
    TopMemory = $topMem
}

Write-Host "`nTop $Top CPU Consumers:" -ForegroundColor White
$topCPU | Format-Table ProcessName, PID, CPUPercent, WorkingSetMB -AutoSize | Out-Host

$report | ConvertTo-Json -Depth 10 | Out-File -LiteralPath $OutputPath -Encoding UTF8
Write-Host "Report saved to: $OutputPath" -ForegroundColor Green
