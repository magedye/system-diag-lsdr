# Priority rank: 6 of 36
# Ranking basis: High-frequency memory, commit, compression, and paging analysis.
# Extracted from: Reference\all-scripts-one-one-v2.md (Analyze-MemoryPressureAndCompression.ps1)
<#
.SYNOPSIS
    Analyze-MemoryPressureAndCompression - Memory Pressure & Compression Diagnostic.
.DESCRIPTION
    Measures Physical RAM vs Commit Charge, evaluates Memory Compression activity,
    ranks processes by Working Set, and identifies memory-starvation symptoms.
.NOTES
    Version: 1.0.0
#>
#Requires -Version 5.1
[CmdletBinding()]
param(
    [ValidateRange(1, 50)][int]$Top = 20,
    [string]$OutputPath = "$env:USERPROFILE\Desktop\memory_analysis.json"
)

Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'

# Memory state
$os = Get-CimInstance Win32_OperatingSystem
$totalMB = [double]$os.TotalVisibleMemorySize / 1KB
$freeMB = [double]$os.FreePhysicalMemory / 1KB
$usedMB = $totalMB - $freeMB
$totalVKB = [double]$os.TotalVirtualMemorySize
$freeVKB = [double]$os.FreeVirtualMemory
$committedMB = ($totalVKB - $freeVKB) / 1KB
$commitLimitMB = $totalVKB / 1KB

# Memory Compression process
$compressionProc = Get-Process -Name 'Memory Compression' -ErrorAction SilentlyContinue | Select-Object -First 1
$compressionMB = if ($compressionProc) { [math]::Round($compressionProc.WorkingSet64 / 1MB, 1) } else { 0 }

# Memory counters
$memCounters = $null
try {
    $mem = Get-CimInstance Win32_PerfFormattedData_PerfOS_Memory -ErrorAction Stop
    $memCounters = [PSCustomObject]@{
        AvailableMB = [math]::Round([double]$mem.AvailableMBytes, 1)
        PagesPerSec = [math]::Round([double]$mem.PagesPersec, 1)
        PageReadsPerSec = [math]::Round([double]$mem.PageReadsPersec, 1)
        CommittedPct = [math]::Round([double]$mem.PercentCommittedBytesInUse, 1)
        PoolPagedMB = [math]::Round([double]$mem.PoolPagedBytes / 1MB, 1)
        PoolNonpagedMB = [math]::Round([double]$mem.PoolNonpagedBytes / 1MB, 1)
        CacheMB = [math]::Round([double]$mem.CacheBytes / 1MB, 1)
    }
} catch {}

# Page files
$pageFiles = try {
    Get-CimInstance Win32_PageFileUsage -ErrorAction Stop | ForEach-Object {
        [PSCustomObject]@{
            Name = $_.Name
            AllocatedMB = [int]$_.AllocatedBaseSize
            CurrentUseMB = [int]$_.CurrentUsage
            PeakUseMB = [int]$_.PeakUsage
        }
    }
} catch { @() }

# Top memory consumers
$procs = Get-Process -ErrorAction SilentlyContinue | Sort-Object WorkingSet64 -Descending | Select-Object -First $Top
$topMem = $procs | ForEach-Object {
    [PSCustomObject]@{
        ProcessName = $_.ProcessName; PID = $_.Id
        WorkingSetMB = [math]::Round($_.WorkingSet64 / 1MB, 2)
        PrivateMB = [math]::Round($_.PrivateMemorySize64 / 1MB, 2)
        VirtualMB = [math]::Round($_.VirtualMemorySize64 / 1MB, 2)
        PhysicalSharePct = if ($totalMB -gt 0) { [math]::Round(($_.WorkingSet64 / 1MB / $totalMB) * 100, 2) } else { 0 }
        Threads = $_.Threads.Count; Handles = $_.HandleCount
    }
}

# Analysis
$alerts = @()
if (($usedMB / $totalMB) * 100 -ge 90) { $alerts += "Critical: Memory usage above 90%" }
elseif (($usedMB / $totalMB) * 100 -ge 80) { $alerts += "Warning: Memory usage above 80%" }
if ($memCounters -and $memCounters.PagesPerSec -ge 100 -and $freeMB -lt 1024) {
    $alerts += "Warning: Sustained paging with low available memory"
}
if ($memCounters -and $memCounters.PoolNonpagedMB -ge 1536) {
    $alerts += "Warning: Nonpaged kernel pool is large (possible driver leak)"
}
if ($compressionMB -ge 2048) { $alerts += "Info: Memory Compression using $compressionMB MB" }

$report = [PSCustomObject]@{
    GeneratedAt = Get-Date
    MemoryState = [PSCustomObject]@{
        TotalGB = [math]::Round($totalMB / 1KB, 2)
        UsedGB = [math]::Round($usedMB / 1KB, 2)
        FreeGB = [math]::Round($freeMB / 1KB, 2)
        UsagePercent = [math]::Round(($usedMB / $totalMB) * 100, 2)
        CommittedGB = [math]::Round($committedMB / 1KB, 2)
        CommitLimitGB = [math]::Round($commitLimitMB / 1KB, 2)
        CommitPercent = [math]::Round(($committedMB / $commitLimitMB) * 100, 2)
        CompressionMB = $compressionMB
    }
    Counters = $memCounters
    PageFiles = $pageFiles
    TopProcesses = $topMem
    Alerts = $alerts
}

Write-Host "Memory Analysis:" -ForegroundColor Cyan
Write-Host "  Total: $([math]::Round($totalMB/1KB, 2)) GB | Used: $([math]::Round($usedMB/1KB, 2)) GB ($([math]::Round(($usedMB/$totalMB)*100, 2))%)"
Write-Host "  Committed: $([math]::Round($committedMB/1KB, 2)) GB / $([math]::Round($commitLimitMB/1KB, 2)) GB"
Write-Host "  Memory Compression: $compressionMB MB"
if ($memCounters) {
    Write-Host "  Paging: $($memCounters.PagesPerSec) pages/sec | Nonpaged pool: $($memCounters.PoolNonpagedMB) MB"
}
Write-Host "`nTop $Top Memory Consumers:" -ForegroundColor White
$topMem | Format-Table ProcessName, PID, WorkingSetMB, PrivateMB, PhysicalSharePct -AutoSize | Out-Host

if ($alerts.Count -gt 0) {
    Write-Host "`nAlerts:" -ForegroundColor Yellow
    foreach ($a in $alerts) { Write-Host "  - $a" -ForegroundColor Yellow }
}

$report | ConvertTo-Json -Depth 10 | Out-File -LiteralPath $OutputPath -Encoding UTF8
Write-Host "`nReport saved to: $OutputPath" -ForegroundColor Green
