# Priority rank: 18 of 36
# Ranking basis: Focused resource-growth monitoring for suspected leaks.
# Extracted from: Reference\all-scripts-one-one-v2.md (Monitor-RealtimeMemoryAndHandleLeaks.ps1)
<#
.SYNOPSIS
    Monitor-RealtimeMemoryAndHandleLeaks - Real-Time Resource Leak Detector.
.DESCRIPTION
    Tracks per-process Working Set growth trend and kernel handle allocation.
.NOTES
    Version: 1.0.0
#>
#Requires -Version 5.1
[CmdletBinding()]
param(
    [ValidateRange(10, 86400)][int]$DurationSeconds = 60,
    [ValidateRange(1, 60)][int]$IntervalSeconds = 5,
    [string]$OutputPath = "$env:USERPROFILE\Desktop\leak_monitor.json"
)

Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'

Write-Host "Real-time Memory & Handle Monitor - Duration: $DurationSeconds seconds" -ForegroundColor Cyan

$history = @{}
$samples = New-Object System.Collections.Generic.List[object]
$clock = [Diagnostics.Stopwatch]::StartNew()

Write-Host 'Time       CPU%  RAM%  Top process'
while ($clock.Elapsed.TotalSeconds -lt $DurationSeconds) {
    $os = Get-CimInstance Win32_OperatingSystem
    $memPct = [math]::Round((($os.TotalVisibleMemorySize - $os.FreePhysicalMemory) / $os.TotalVisibleMemorySize) * 100, 1)
    
    $cpuPct = $null
    try {
        $cpuPerf = Get-CimInstance Win32_PerfFormattedData_PerfOS_Processor -Filter "Name='_Total'"
        $cpuPct = [math]::Min(100, [math]::Round([double]$cpuPerf.PercentProcessorTime, 1))
    } catch {}
    
    $procs = Get-Process -ErrorAction SilentlyContinue
    $topCpu = $procs | Sort-Object CPU -Descending | Select-Object -First 1
    
    $samples.Add([PSCustomObject]@{
        Time = Get-Date; CpuPercent = $cpuPct; MemoryPercent = $memPct
        TopProcess = if ($topCpu) { $topCpu.ProcessName } else { 'N/A' }
    })
    
    Write-Host ("{0}  {1,5}  {2,5}  {3}" -f (Get-Date -Format 'HH:mm:ss'), $(if($cpuPct){$cpuPct}else{'N/A'}), $memPct, $(if($topCpu){"$($topCpu.ProcessName) ($([math]::Round($topCpu.WorkingSet64/1MB,1)) MB)"}else{'N/A'}))
    
    foreach ($p in $procs) {
        if (-not $history.ContainsKey([int]$p.Id)) {
            $history[[int]$p.Id] = New-Object System.Collections.Generic.List[object]
        }
        $history[[int]$p.Id].Add([PSCustomObject]@{
            Time = Get-Date; Name = $p.ProcessName
            MemoryMB = [math]::Round($p.WorkingSet64/1MB, 2)
            Handles = $p.HandleCount
        })
    }
    
    $percent = [math]::Min(100, [math]::Round(($clock.Elapsed.TotalSeconds / $DurationSeconds) * 100))
    Write-Progress -Activity 'Real-time monitoring' -Status "$([math]::Round($clock.Elapsed.TotalSeconds)) of $DurationSeconds seconds" -PercentComplete $percent
    Start-Sleep -Seconds $IntervalSeconds
}
$clock.Stop()
Write-Progress -Activity 'Real-time monitoring' -Completed

# Detect growth
$growth = @()
foreach ($id in $history.Keys) {
    $s = @($history[$id].ToArray())
    if ($s.Count -lt 3) { continue }
    $first = $s[0]; $last = $s[$s.Count-1]
    $memoryGrowth = $last.MemoryMB - $first.MemoryMB
    $handleGrowth = $last.Handles - $first.Handles
    if ($memoryGrowth -ge 100 -or $handleGrowth -ge 500) {
        $growth += [PSCustomObject]@{
            Name = $last.Name; PID = $id
            MemoryGrowthMB = [math]::Round($memoryGrowth, 1)
            HandleGrowth = $handleGrowth
            Samples = $s.Count
        }
    }
}

Write-Host "`nPossible Growth Patterns:" -ForegroundColor White
if ($growth.Count -gt 0) {
    $growth | Sort-Object MemoryGrowthMB -Descending | Format-Table Name, PID, MemoryGrowthMB, HandleGrowth, Samples -AutoSize | Out-Host
    Write-Host "Growth is a lead, not proof of a leak. Repeat during a longer stable workload." -ForegroundColor Yellow
} else {
    Write-Host "No strong short-term memory/handle growth pattern was detected." -ForegroundColor Green
}

$report = [PSCustomObject]@{
    GeneratedAt = Get-Date; DurationSeconds = $DurationSeconds
    Samples = $samples; GrowthCandidates = $growth
}

$report | ConvertTo-Json -Depth 10 | Out-File -LiteralPath $OutputPath -Encoding UTF8
Write-Host "Report saved to: $OutputPath" -ForegroundColor Green
