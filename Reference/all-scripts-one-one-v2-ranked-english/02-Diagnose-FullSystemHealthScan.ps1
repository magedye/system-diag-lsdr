# Priority rank: 2 of 36
# Ranking basis: Broad system health scan covering the most common support domains.
# Extracted from: Reference\all-scripts-one-one-v2.md (Diagnose-FullSystemHealthScan.ps1)
<#
.SYNOPSIS
    Diagnose-FullSystemHealthScan - Comprehensive System Health Scan.
.DESCRIPTION
    Executes a comprehensive health audit across all system subsystems.
.NOTES
    Version: 1.0.0 | Requires: Administrator recommended
#>
#Requires -Version 5.1
[CmdletBinding()]
param(
    [switch]$AutoFix,
    [string]$OutputPath = "$env:USERPROFILE\Desktop\full_health_scan.json"
)

Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'

Write-Host "Starting Full System Health Scan..." -ForegroundColor Cyan
$startTime = Get-Date

# Collect all data
$os = Get-CimInstance Win32_OperatingSystem
$computer = Get-CimInstance Win32_ComputerSystem
$cpu = Get-CimInstance Win32_Processor | Select-Object -First 1
$disks = Get-CimInstance Win32_LogicalDisk -Filter "DriveType=3"
$procs = Get-Process -ErrorAction SilentlyContinue | Sort-Object WorkingSet64 -Descending | Select-Object -First 20

# Memory
$totalKB = [double]$os.TotalVisibleMemorySize; $freeKB = [double]$os.FreePhysicalMemory
$memPct = [math]::Round((($totalKB-$freeKB)/$totalKB)*100, 1)

# CPU
$cpuPct = $null
try {
    $cpuPerf = Get-CimInstance Win32_PerfFormattedData_PerfOS_Processor -Filter "Name='_Total'"
    $cpuPct = [math]::Min(100, [math]::Round([double]$cpuPerf.PercentProcessorTime, 1))
} catch {}

# Services
$services = try { Get-CimInstance Win32_Service -ErrorAction Stop | Select-Object Name, DisplayName, State, StartMode, ProcessId | Select-Object -First 50 } catch { @() }
$stoppedAuto = @($services | Where-Object { $_.StartMode -eq 'Auto' -and $_.State -ne 'Running' })

# Defender
$defender = $null
if (Get-Command Get-MpComputerStatus -ErrorAction SilentlyContinue) {
    try {
        $mp = Get-MpComputerStatus -ErrorAction Stop
        $defender = [PSCustomObject]@{
            RealTimeProtection = [bool]$mp.RealTimeProtectionEnabled
            SignatureAge = [int]$mp.AntivirusSignatureAge
        }
    } catch {}
}

# Windows Update
$lastUpdate = try {
    Get-HotFix -ErrorAction Stop | Where-Object { $_.InstalledOn } | Sort-Object InstalledOn -Descending | Select-Object -First 1
} catch { $null }

# Network
$netTests = @()
try {
    $ping = Test-Connection -ComputerName "8.8.8.8" -Count 3 -ErrorAction Stop
    $netTests += [PSCustomObject]@{ Test='Internet ping'; Success=$true; AvgMs=[math]::Round(($ping|Measure-Object ResponseTime -Average).Average,2) }
} catch { $netTests += [PSCustomObject]@{ Test='Internet ping'; Success=$false } }

# Findings
$findings = @()
if ($cpuPct -ge 90) { $findings += [PSCustomObject]@{ Severity='Critical'; Area='CPU'; Evidence="CPU at $cpuPct%" } }
elseif ($cpuPct -ge 75) { $findings += [PSCustomObject]@{ Severity='Warning'; Area='CPU'; Evidence="CPU at $cpuPct%" } }
if ($memPct -ge 90) { $findings += [PSCustomObject]@{ Severity='Critical'; Area='Memory'; Evidence="Memory at $memPct%" } }
elseif ($memPct -ge 80) { $findings += [PSCustomObject]@{ Severity='Warning'; Area='Memory'; Evidence="Memory at $memPct%" } }
if ($defender -and -not $defender.RealTimeProtection) { $findings += [PSCustomObject]@{ Severity='Critical'; Area='Security'; Evidence='Defender RTP disabled' } }
if ($defender -and $defender.SignatureAge -gt 7) { $findings += [PSCustomObject]@{ Severity='Warning'; Area='Security'; Evidence="AV signatures $($defender.SignatureAge) days old" } }
foreach ($d in $disks) {
    $usedPct = if ([double]$d.Size -gt 0) { [math]::Round((([double]$d.Size-[double]$d.FreeSpace)/[double]$d.Size)*100,1) } else { 0 }
    if ($usedPct -ge 95) { $findings += [PSCustomObject]@{ Severity='Critical'; Area='Storage'; Evidence="Drive $($d.DeviceID) at $usedPct%" } }
    elseif ($usedPct -ge 85) { $findings += [PSCustomObject]@{ Severity='Warning'; Area='Storage'; Evidence="Drive $($d.DeviceID) at $usedPct%" } }
}

$health = if (@($findings | Where-Object Severity -eq 'Critical').Count -gt 0) { 'Critical' }
          elseif ($findings.Count -gt 0) { 'Needs attention' }
          else { 'Healthy' }

$duration = [math]::Round(((Get-Date) - $startTime).TotalSeconds, 1)

$report = [PSCustomObject]@{
    GeneratedAt = Get-Date; DurationSeconds = $duration
    Health = $health
    System = [PSCustomObject]@{
        ComputerName=$env:COMPUTERNAME; OS=$os.Caption
        CpuPercent=$cpuPct; MemoryPercent=$memPct
        UptimeHours=[math]::Round(((Get-Date)-$os.LastBootUpTime).TotalHours,1)
    }
    Defender = $defender
    LastUpdate = if ($lastUpdate) { [PSCustomObject]@{ Id=$lastUpdate.HotFixID; Date=$lastUpdate.InstalledOn } } else { $null }
    StoppedAutoServices = $stoppedAuto
    NetworkTests = $netTests
    Findings = $findings
    TopProcesses = $procs | Select-Object ProcessName, Id, WorkingSet64
}

Write-Host "`nFull System Health Scan Complete ($duration seconds)" -ForegroundColor Cyan
Write-Host "Health: $health" -ForegroundColor $(if($health -eq 'Healthy'){'Green'}elseif($health -eq 'Critical'){'Red'}else{'Yellow'})

if ($findings.Count -gt 0) {
    Write-Host "`nFindings:" -ForegroundColor White
    $findings | Sort-Object Severity | Format-Table Severity, Area, Evidence -AutoSize | Out-Host
}

$report | ConvertTo-Json -Depth 10 | Out-File -LiteralPath $OutputPath -Encoding UTF8
Write-Host "Report saved to: $OutputPath" -ForegroundColor Green
