# Priority rank: 14 of 36
# Ranking basis: Common driver, device, and PnP failure analysis.
# Extracted from: Reference\all-scripts-one-one-v2.md (Analyze-DeviceDriversAndPnpEvents.ps1)
<#
.SYNOPSIS
    Analyze-DeviceDriversAndPnpEvents - Device Drivers & Hardware PnP Events Analyzer.
.DESCRIPTION
    Audits physical and virtual device drivers for errors, verifies digital signatures,
    evaluates driver age, and inspects recent PnP connection/disconnection events.
.NOTES
    Version: 1.0.0
#>
#Requires -Version 5.1
[CmdletBinding()]
param(
    [ValidateRange(1, 30)][int]$EventDays = 7,
    [string]$OutputPath = "$env:USERPROFILE\Desktop\driver_analysis.json"
)

Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'

# Problem devices
$problemDevices = try {
    Get-CimInstance Win32_PnPEntity -ErrorAction Stop |
        Where-Object { [int](try { $_.ConfigManagerErrorCode } catch { 0 }) -ne 0 } |
        Select-Object -First 50 | ForEach-Object {
            [PSCustomObject]@{
                Name = $_.Name; DeviceId = $_.PNPDeviceID; Class = $_.PNPClass
                ErrorCode = [int]$_.ConfigManagerErrorCode; Status = $_.Status
                Manufacturer = $_.Manufacturer
            }
        }
} catch { @() }

# Driver analysis
$driverRows = try { Get-CimInstance Win32_PnPSignedDriver -ErrorAction Stop } catch { @() }
$unsignedDrivers = @($driverRows | Where-Object { -not [bool](try { $_.IsSigned } catch { $true }) } | Select-Object -First 50 | ForEach-Object {
    [PSCustomObject]@{
        DeviceName = $_.DeviceName; DriverProvider = $_.DriverProviderName
        DriverVersion = $_.DriverVersion; InfName = $_.InfName; DeviceId = $_.DeviceID
    }
})

$oldCutoff = (Get-Date).AddYears(-5)
$oldDrivers = @($driverRows | ForEach-Object {
    $date = $null
    try { $date = [Management.ManagementDateTimeConverter]::ToDateTime([string]$_.DriverDate) } catch {}
    if ($date -and $date -lt $oldCutoff -and $_.DeviceName) {
        [PSCustomObject]@{
            DeviceName = $_.DeviceName; DriverProvider = $_.DriverProviderName
            DriverVersion = $_.DriverVersion; DriverDate = $date; InfName = $_.InfName
        }
    }
} | Sort-Object DriverDate | Select-Object -First 50)

# Recent driver events
$since = (Get-Date).AddDays(-$EventDays)
$recentEvents = try {
    Get-WinEvent -FilterHashtable @{LogName='System'; StartTime=$since; Id=219,225,411,442} -ErrorAction Stop |
        Select-Object -First 30 | ForEach-Object {
            $msg = if ($_.Message) { (($_.Message -replace '\s+', ' ').Trim()) } else { '' }
            [PSCustomObject]@{
                Time = $_.TimeCreated; Id = $_.Id; Provider = $_.ProviderName
                Message = if ($msg.Length -gt 300) { $msg.Substring(0,300) } else { $msg }
            }
        }
} catch { @() }

$report = [PSCustomObject]@{
    GeneratedAt = Get-Date
    ProblemDevices = $problemDevices
    UnsignedDrivers = $unsignedDrivers
    OldDrivers = $oldDrivers
    RecentEvents = $recentEvents
    Summary = [PSCustomObject]@{
        ProblemCount = $problemDevices.Count
        UnsignedCount = $unsignedDrivers.Count
        OldCount = $oldDrivers.Count
        EventCount = $recentEvents.Count
    }
}

Write-Host "Driver & Device Analysis:" -ForegroundColor Cyan
Write-Host "  Problem devices: $($problemDevices.Count)"
Write-Host "  Unsigned drivers: $($unsignedDrivers.Count)"
Write-Host "  Old drivers (>5 years): $($oldDrivers.Count)"
Write-Host "  Recent events: $($recentEvents.Count)"

if ($problemDevices.Count -gt 0) {
    Write-Host "`nProblem Devices:" -ForegroundColor Yellow
    $problemDevices | Format-Table Name, Class, ErrorCode, Status, Manufacturer -AutoSize -Wrap | Out-Host
}

if ($unsignedDrivers.Count -gt 0) {
    Write-Host "`nUnsigned Drivers:" -ForegroundColor Yellow
    $unsignedDrivers | Format-Table DeviceName, DriverProvider, DriverVersion -AutoSize -Wrap | Out-Host
}

$report | ConvertTo-Json -Depth 10 | Out-File -LiteralPath $OutputPath -Encoding UTF8
Write-Host "Report saved to: $OutputPath" -ForegroundColor Green
