# Priority rank: 1 of 36
# Ranking basis: Fast, broad first-look diagnostic for routine triage.
# Extracted from: Reference\all-scripts-one-one-v2.md (Diagnose-InstantSystemSnapshot.ps1)
<#
.SYNOPSIS
    Diagnose-InstantSystemSnapshot - Real-Time System & Network Snapshot.
.DESCRIPTION
    Performs a fast, non-intrusive real-time diagnostic scan of core system components.
.NOTES
    Version: 1.0.0 | Read-only (Current User permissions)
#>
#Requires -Version 5.1
[CmdletBinding()]
param(
    [ValidateRange(1, 30)][int]$SampleSeconds = 3,
    [ValidateRange(1, 50)][int]$Top = 15,
    [string]$OutputPath = "$env:USERPROFILE\Desktop\instant_snapshot.json"
)

Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'

# System snapshot
$os = Get-CimInstance Win32_OperatingSystem
$computer = Get-CimInstance Win32_ComputerSystem
$cpu = Get-CimInstance Win32_Processor | Select-Object -First 1
$totalKB = [double]$os.TotalVisibleMemorySize; $freeKB = [double]$os.FreePhysicalMemory
$memoryPercent = if ($totalKB -gt 0) { [math]::Round((($totalKB - $freeKB) / $totalKB) * 100, 1) } else { 0 }
$cpuPercent = $null
try {
    $cpuPerf = Get-CimInstance Win32_PerfFormattedData_PerfOS_Processor -Filter "Name='_Total'"
    $cpuPercent = [math]::Min(100, [math]::Round([double]$cpuPerf.PercentProcessorTime, 1))
} catch { $cpuPercent = [math]::Round([double]$cpu.LoadPercentage, 1) }
$diskBusy = $null
try {
    $diskPerf = Get-CimInstance Win32_PerfFormattedData_PerfDisk_PhysicalDisk -Filter "Name='_Total'"
    $diskBusy = [math]::Min(100, [math]::Round([double]$diskPerf.PercentDiskTime, 1))
} catch {}

$volumes = @(Get-CimInstance Win32_LogicalDisk -Filter 'DriveType=3' | ForEach-Object {
    $size = [double]$_.Size; $free = [double]$_.FreeSpace
    [PSCustomObject]@{
        Drive=$_.DeviceID; Label=$_.VolumeName
        SizeGB=[math]::Round($size/1GB,2); FreeGB=[math]::Round($free/1GB,2)
        FreePercent=if($size -gt 0){[math]::Round(($free/$size)*100,1)}else{0}
    }
})

# Process sample
$procs = Get-Process -ErrorAction SilentlyContinue
$procStart = @{}
foreach ($p in $procs) { $procStart[$p.Id] = [PSCustomObject]@{ CPU=[double](try{$p.CPU}catch{0}); Mem=$p.WorkingSet64 } }
Start-Sleep -Seconds $SampleSeconds
$procs = Get-Process -ErrorAction SilentlyContinue
$logical = [math]::Max(1, [Environment]::ProcessorCount)
$topProcs = $procs | ForEach-Object {
    $delta = 0.0
    if ($procStart.ContainsKey($_.Id)) { $delta = [math]::Max(0, [double](try{$_.CPU}catch{0}) - $procStart[$_.Id].CPU) }
    $cpuPct = [math]::Min(100, [math]::Round(($delta / $SampleSeconds / $logical) * 100, 2))
    [PSCustomObject]@{
        ProcessName=$_.ProcessName; PID=$_.Id; CPUPercent=$cpuPct
        WorkingSetMB=[math]::Round($_.WorkingSet64/1MB,2)
    }
} | Sort-Object CPUPercent -Descending | Select-Object -First $Top

# Network tests
$tests = @()
try {
    $ping = Test-Connection -ComputerName "8.8.8.8" -Count 3 -ErrorAction Stop
    $avg = [math]::Round(($ping | Measure-Object ResponseTime -Average).Average, 2)
    $tests += [PSCustomObject]@{ Test='Internet ping'; Target='8.8.8.8'; Success=$true; AvgMs=$avg }
} catch { $tests += [PSCustomObject]@{ Test='Internet ping'; Target='8.8.8.8'; Success=$false; AvgMs=$null } }

try {
    $dns = [System.Net.Dns]::GetHostAddresses("www.microsoft.com")
    $tests += [PSCustomObject]@{ Test='DNS resolution'; Target='www.microsoft.com'; Success=($dns.Count -gt 0); Details=($dns.Count) }
} catch { $tests += [PSCustomObject]@{ Test='DNS resolution'; Target='www.microsoft.com'; Success=$false } }

$snapshot = [PSCustomObject]@{
    GeneratedAt = Get-Date
    ComputerName = $env:COMPUTERNAME
    Manufacturer = $computer.Manufacturer; Model = $computer.Model
    OS = $os.Caption; UptimeHours = [math]::Round(((Get-Date) - $os.LastBootUpTime).TotalHours, 1)
    Processor = $cpu.Name.Trim(); LogicalProcessors = [int]$computer.NumberOfLogicalProcessors
    CpuPercent = $cpuPercent; MemoryPercent = $memoryPercent
    TotalMemoryGB = [math]::Round(($totalKB*1KB)/1GB,2); AvailableMemoryGB = [math]::Round(($freeKB*1KB)/1GB,2)
    DiskBusyPercent = $diskBusy; Volumes = $volumes
    TopProcesses = $topProcs; NetworkTests = $tests
}

Write-Host "Instant System Snapshot:" -ForegroundColor Cyan
Write-Host "  CPU: $cpuPercent% | Memory: $memoryPercent% ($([math]::Round(($freeKB*1KB)/1GB,2)) GB available) | Disk: $diskBusy%"
Write-Host "`nTop $Top Processes:" -ForegroundColor White
$topProcs | Format-Table ProcessName, PID, CPUPercent, WorkingSetMB -AutoSize | Out-Host

Write-Host "`nNetwork Tests:" -ForegroundColor White
$tests | Format-Table Test, Target, Success -AutoSize | Out-Host

$snapshot | ConvertTo-Json -Depth 10 | Out-File -LiteralPath $OutputPath -Encoding UTF8
Write-Host "Report saved to: $OutputPath" -ForegroundColor Green
