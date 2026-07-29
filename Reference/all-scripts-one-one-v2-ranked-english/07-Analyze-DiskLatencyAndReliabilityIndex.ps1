# Priority rank: 7 of 36
# Ranking basis: Common disk capacity, latency, reliability, and startup analysis.
# Extracted from: Reference\all-scripts-one-one-v2.md (Analyze-DiskLatencyAndReliabilityIndex.ps1)
<#
.SYNOPSIS
    Analyze-DiskLatencyAndReliabilityIndex - Disk Latency, Reliability & Startup.
.DESCRIPTION
    Analyzes storage performance, system reliability score, and startup impact.
.NOTES
    Version: 1.0.0
#>
#Requires -Version 5.1
[CmdletBinding()]
param(
    [string]$OutputPath = "$env:USERPROFILE\Desktop\disk_analysis.json"
)

Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'

# Disk performance
$diskPerf = try {
    Get-CimInstance Win32_PerfFormattedData_PerfDisk_PhysicalDisk -ErrorAction Stop |
        Where-Object { $_.Name -ne '_Total' } | ForEach-Object {
            [PSCustomObject]@{
                Name = [string]$_.Name
                ActivePct = [math]::Min(100, [math]::Round([double]$_.PercentDiskTime, 1))
                QueueLength = [math]::Round([double]$_.CurrentDiskQueueLength, 2)
                ReadLatencyMs = [math]::Round([double]$_.AvgDisksecPerRead * 1000, 2)
                WriteLatencyMs = [math]::Round([double]$_.AvgDisksecPerWrite * 1000, 2)
                ReadMBps = [math]::Round([double]$_.DiskReadBytesPersec / 1MB, 2)
                WriteMBps = [math]::Round([double]$_.DiskWriteBytesPersec / 1MB, 2)
            }
        }
} catch { @() }

# Physical disk health
$physicalDisks = try {
    Get-PhysicalDisk -ErrorAction Stop | ForEach-Object {
        $disk = $_
        $reliability = $null
        try { $reliability = $disk | Get-StorageReliabilityCounter -ErrorAction Stop } catch {}
        [PSCustomObject]@{
            FriendlyName = [string]$disk.FriendlyName
            DeviceId = [string]$disk.DeviceId
            MediaType = [string]$disk.MediaType
            BusType = [string]$disk.BusType
            HealthStatus = [string]$disk.HealthStatus
            OperationalStatus = ([string[]]$disk.OperationalStatus -join ', ')
            SizeGB = [math]::Round([double]$disk.Size / 1GB, 1)
            TemperatureC = if ($reliability) { try { $reliability.Temperature } catch { $null } } else { $null }
            WearPercent = if ($reliability) { try { $reliability.Wear } catch { $null } } else { $null }
        }
    }
} catch { @() }

# Volume free space
$volumes = Get-CimInstance Win32_LogicalDisk -Filter "DriveType=3" | ForEach-Object {
    $sizeGB = if ($_.Size) { [math]::Round([double]$_.Size / 1GB, 2) } else { 0 }
    $freeGB = if ($_.FreeSpace) { [math]::Round([double]$_.FreeSpace / 1GB, 2) } else { 0 }
    $usedPct = if ([double]$_.Size -gt 0) { [math]::Round((([double]$_.Size - [double]$_.FreeSpace) / [double]$_.Size) * 100, 2) } else { 0 }
    [PSCustomObject]@{
        Drive = $_.DeviceID; VolumeName = $_.VolumeName; FileSystem = $_.FileSystem
        TotalGB = $sizeGB; FreeGB = $freeGB; UsedPercent = $usedPct
        Status = if ($usedPct -ge 95) { "Critical" } elseif ($usedPct -ge 85) { "Warning" } else { "Normal" }
    }
}

# Reliability Monitor
$reliabilityIndex = $null
try {
    $rac = Get-CimInstance Win32_ReliabilityStabilityMetrics -ErrorAction Stop |
        Sort-Object TimeGenerated -Descending | Select-Object -First 1
    if ($rac) { $reliabilityIndex = [double]$rac.TimeGenerated }
} catch {}

# Startup entries
$startup = try {
    Get-CimInstance Win32_StartupCommand -ErrorAction Stop |
        Select-Object Name, Location, User, Command | Select-Object -First 30
} catch { @() }

$report = [PSCustomObject]@{
    GeneratedAt = Get-Date
    DiskPerformance = $diskPerf
    PhysicalDisks = $physicalDisks
    Volumes = $volumes
    StartupEntries = $startup
    Alerts = @(
        @($diskPerf | Where-Object { $_.ReadLatencyMs -ge 50 -or $_.WriteLatencyMs -ge 50 -or $_.QueueLength -ge 4 }) |
            ForEach-Object { "High latency on $($_.Name): R=$($_.ReadLatencyMs)ms W=$($_.WriteLatencyMs)ms Q=$($_.QueueLength)" }
        @($physicalDisks | Where-Object { $_.HealthStatus -and $_.HealthStatus -ne 'Healthy' }) |
            ForEach-Object { "Disk $($_.FriendlyName) health: $($_.HealthStatus)" }
        @($volumes | Where-Object { $_.UsedPercent -ge 90 }) |
            ForEach-Object { "Drive $($_.Drive) at $($_.UsedPercent)% capacity" }
    )
}

Write-Host "Disk & Storage Analysis:" -ForegroundColor Cyan
if ($diskPerf.Count -gt 0) {
    Write-Host "`nDisk Performance:" -ForegroundColor White
    $diskPerf | Format-Table Name, ActivePct, QueueLength, ReadLatencyMs, WriteLatencyMs, ReadMBps, WriteMBps -AutoSize | Out-Host
}
if ($physicalDisks.Count -gt 0) {
    Write-Host "`nPhysical Disks:" -ForegroundColor White
    $physicalDisks | Format-Table FriendlyName, MediaType, HealthStatus, SizeGB, TemperatureC, WearPercent -AutoSize | Out-Host
}
Write-Host "`nVolumes:" -ForegroundColor White
$volumes | Format-Table Drive, VolumeName, TotalGB, FreeGB, UsedPercent, Status -AutoSize | Out-Host

if ($report.Alerts.Count -gt 0) {
    Write-Host "`nAlerts:" -ForegroundColor Yellow
    foreach ($a in $report.Alerts) { Write-Host "  - $a" -ForegroundColor Yellow }
}

$report | ConvertTo-Json -Depth 10 | Out-File -LiteralPath $OutputPath -Encoding UTF8
Write-Host "Report saved to: $OutputPath" -ForegroundColor Green
