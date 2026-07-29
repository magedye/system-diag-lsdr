# Priority rank: 10 of 36
# Ranking basis: Consolidated service, driver, and update health inspection.
# Extracted from: Reference\all-scripts-one-one-v2.md (Manage-SystemHealth.ps1)
<#
.SYNOPSIS
    Manage-SystemHealth - System Health Manager.
.DESCRIPTION
    Manages services, drivers, and Windows Update health.
.NOTES
    Version: 1.0.0
    Requires: Administrator
#>
#Requires -Version 5.1
#Requires -RunAsAdministrator
[CmdletBinding()]
param(
    [string]$OutputPath = "$env:USERPROFILE\Desktop\system_health.json"
)

Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'

# Services
Write-Host "Checking essential services..." -ForegroundColor Cyan
$essentialServices = @('wuauserv', 'bits', 'WinDefend', 'Dnscache')
$serviceStatus = foreach ($svc in $essentialServices) {
    try {
        $s = Get-Service -Name $svc -ErrorAction Stop
        [PSCustomObject]@{ Name = $s.Name; Status = $s.Status; StartType = $s.StartType }
    } catch {
        [PSCustomObject]@{ Name = $svc; Status = 'NotFound'; StartType = 'Unknown' }
    }
}

# Drivers
Write-Host "Checking for problematic drivers..." -ForegroundColor Cyan
$problemDrivers = try {
    Get-CimInstance Win32_PnPEntity -ErrorAction Stop | Where-Object { $_.ConfigManagerErrorCode -ne 0 } | Select-Object Name, DeviceID, Status -First 10
} catch { @() }

# Windows Update
Write-Host "Checking Windows Update status..." -ForegroundColor Cyan
$lastUpdate = try {
    Get-HotFix -ErrorAction Stop | Where-Object { $_.InstalledOn } | Sort-Object InstalledOn -Descending | Select-Object -First 1
} catch { $null }

$report = [PSCustomObject]@{
    GeneratedAt = Get-Date
    Services = $serviceStatus
    ProblemDrivers = $problemDrivers
    LastUpdate = if ($lastUpdate) { $lastUpdate.InstalledOn } else { 'Unknown' }
}

Write-Host "`nSystem Health Report:" -ForegroundColor White
$serviceStatus | Format-Table Name, Status, StartType -AutoSize | Out-Host

$report | ConvertTo-Json -Depth 10 | Out-File -LiteralPath $OutputPath -Encoding UTF8
Write-Host "Report saved to: $OutputPath" -ForegroundColor Green
