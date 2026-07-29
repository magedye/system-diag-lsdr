# Priority rank: 19 of 36
# Ranking basis: Important but issue-specific Windows Update diagnosis and repair.
# Extracted from: Reference\all-scripts-one-one-v2.md (Manage-WindowsUpdateHealthAndRepair.ps1)
<#
.SYNOPSIS
    Manage-WindowsUpdateHealthAndRepair - Windows Update Health & Repair.
.DESCRIPTION
    Audits Windows Update system health and resolves update hangs safely.
.NOTES
    Version: 1.0.0 | Requires: Administrator
#>
#Requires -Version 5.1
#Requires -RunAsAdministrator
[CmdletBinding()]
param(
    [switch]$Repair,
    [string]$OutputPath = "$env:USERPROFILE\Desktop\windows_update.json"
)

Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'

# Service status
$services = @()
foreach ($name in @('wuauserv','bits','cryptsvc','usosvc')) {
    try {
        $svc = Get-CimInstance Win32_Service -Filter ("Name='{0}'" -f $name) -ErrorAction Stop
        $services += [PSCustomObject]@{
            Name=$svc.Name; DisplayName=$svc.DisplayName; State=$svc.State
            StartMode=$svc.StartMode; ProcessId=[int]$svc.ProcessId; ExitCode=$svc.ExitCode
        }
    } catch {}
}

# Last hotfix
$lastHotfix = try {
    Get-HotFix -ErrorAction Stop | Where-Object InstalledOn |
        Sort-Object InstalledOn -Descending | Select-Object -First 1
} catch { $null }

# Pending reboot
$pendingReboot = $false
$checks = @(
    'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending',
    'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired'
)
foreach ($path in $checks) { if (Test-Path -LiteralPath $path) { $pendingReboot = $true; break } }

# Recent failures
$failures = @()
try {
    $events = @(Get-WinEvent -FilterHashtable @{
        LogName='Microsoft-Windows-WindowsUpdateClient/Operational'
        StartTime=(Get-Date).AddDays(-14)
    } -ErrorAction Stop | Select-Object -First 200)
    $failures = @($events | Where-Object { $_.Id -in 20,25,31,34 } | Select-Object -First 30 | ForEach-Object {
        $msg = if ($_.Message) { (($_.Message -replace '\s+',' ').Trim()) } else { '' }
        [PSCustomObject]@{
            Time=$_.TimeCreated; Id=$_.Id
            Message=if($msg.Length -gt 300){$msg.Substring(0,300)}else{$msg}
        }
    })
} catch {}

$report = [PSCustomObject]@{
    GeneratedAt = Get-Date
    PendingReboot = $pendingReboot
    LastHotfix = if ($lastHotfix) { [PSCustomObject]@{ Id=$lastHotfix.HotFixID; Date=$lastHotfix.InstalledOn } } else { $null }
    Services = $services
    RecentFailures = $failures
    PossiblyStuck = ($failures.Count -ge 3) -or (@($services | Where-Object { $_.Name -in @('wuauserv','bits') -and $_.StartMode -eq 'Disabled' }).Count -gt 0)
}

Write-Host "Windows Update Health:" -ForegroundColor Cyan
Write-Host "  Pending reboot: $pendingReboot"
Write-Host "  Possibly stuck: $($report.PossiblyStuck)"
if ($lastHotfix) { Write-Host "  Last hotfix: $($lastHotfix.HotFixID) on $($lastHotfix.InstalledOn)" }

Write-Host "`nServices:" -ForegroundColor White
$services | Format-Table Name, State, StartMode, ProcessId -AutoSize | Out-Host

if ($failures.Count -gt 0) {
    Write-Host "`nRecent Failures:" -ForegroundColor Yellow
    $failures | Select-Object -First 10 | Format-Table Time, Id, Message -AutoSize -Wrap | Out-Host
}

if ($Repair) {
    Write-Host "`nRepairing Windows Update cache..." -ForegroundColor Cyan
    $target = Join-Path $env:SystemRoot 'SoftwareDistribution'
    $backup = "$target.SystemDiagnostics.$((Get-Date).ToString('yyyyMMdd_HHmmss'))"
    $serviceNames = @('bits','wuauserv','usosvc','cryptsvc')
    try {
        foreach ($name in $serviceNames) {
            try { $svc = Get-Service -Name $name -ErrorAction Stop; if ($svc.Status -ne 'Stopped') { Stop-Service -Name $name -Force -ErrorAction Stop } } catch {}
        }
        Start-Sleep -Seconds 2
        if (Test-Path -LiteralPath $target) { Move-Item -LiteralPath $target -Destination $backup -ErrorAction Stop }
        foreach ($name in $serviceNames) { try { Start-Service -Name $name -ErrorAction Stop } catch {} }
        try {
            $uso = Join-Path $env:SystemRoot 'System32\UsoClient.exe'
            if (Test-Path -LiteralPath $uso) { Start-Process -FilePath $uso -ArgumentList 'StartScan' -WindowStyle Hidden -ErrorAction Stop }
        } catch {}
        Write-Host "  Cache reset and scan requested." -ForegroundColor Green
    } catch {
        Write-Host "  Repair failed: $($_.Exception.Message)" -ForegroundColor Red
    }
}

$report | ConvertTo-Json -Depth 10 | Out-File -LiteralPath $OutputPath -Encoding UTF8
Write-Host "Report saved to: $OutputPath" -ForegroundColor Green
