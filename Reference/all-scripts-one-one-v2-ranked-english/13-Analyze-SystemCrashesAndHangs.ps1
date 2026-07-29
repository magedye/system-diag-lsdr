# Priority rank: 13 of 36
# Ranking basis: Targeted crash, bug-check, and application-hang analysis.
# Extracted from: Reference\all-scripts-one-one-v2.md (Analyze-SystemCrashesAndHangs.ps1)
<#
.SYNOPSIS
    Analyze-SystemCrashesAndHangs - System Crashes, BSOD & Hang Diagnostics.
.DESCRIPTION
    Analyzes unexpected system restarts, BSODs, and application hangs.
.NOTES
    Version: 1.0.0
#>
#Requires -Version 5.1
[CmdletBinding()]
param(
    [ValidateRange(1, 365)][int]$Days = 7,
    [string]$OutputPath = "$env:USERPROFILE\Desktop\crash_analysis.json"
)

Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'

$since = (Get-Date).AddDays(-$Days)

# Crash events
$crashEvents = try {
    Get-WinEvent -FilterHashtable @{LogName='System'; Id=@(41,6008,1001); StartTime=$since} -ErrorAction Stop | Sort-Object TimeCreated
} catch { @() }

$incidents = @()
foreach ($crash in $crashEvents) {
    $crashTime = $crash.TimeCreated
    $windowStart = $crashTime.AddMinutes(-15)
    
    $precedingSystemErrors = try {
        Get-WinEvent -FilterHashtable @{LogName='System'; Level=@(1,2,3); StartTime=$windowStart; EndTime=$crashTime} -ErrorAction SilentlyContinue |
            Where-Object { $_.Id -ne 41 -and $_.Id -ne 6008 -and $_.Id -ne 1001 } | Select-Object -First 5
    } catch { @() }
    
    $precedingAppErrors = try {
        Get-WinEvent -FilterHashtable @{LogName='Application'; Level=@(1,2); StartTime=$windowStart; EndTime=$crashTime} -ErrorAction SilentlyContinue |
            Where-Object { $_.ProviderName -match "Application Error|Application Hang|Windows Error Reporting" } | Select-Object -First 5
    } catch { @() }
    
    $sysErrorsStr = if ($precedingSystemErrors.Count -gt 0) { ($precedingSystemErrors | ForEach-Object { "$($_.ProviderName) (ID: $($_.Id))" }) -join " | " } else { "None" }
    $appErrorsStr = if ($precedingAppErrors.Count -gt 0) { ($precedingAppErrors | ForEach-Object { "$($_.ProviderName) (ID: $($_.Id))" }) -join " | " } else { "None" }
    
    $incidentType = switch ($crash.Id) {
        41 { "Kernel-Power (Dirty Shutdown)" }
        6008 { "Unexpected Shutdown" }
        1001 { "BugCheck (BSOD)" }
        default { "Unknown Crash" }
    }
    
    $incidents += [PSCustomObject]@{
        IncidentTime = $crashTime; Type = $incidentType
        Message = $crash.Message -replace "`n|`r", " "
        PrecedingSystemErrors = $sysErrorsStr; PrecedingAppErrors = $appErrorsStr
    }
}

# Application hangs
$appHangs = try {
    Get-WinEvent -FilterHashtable @{LogName='Application'; ProviderName='Application Hang'; StartTime=$since} -ErrorAction Stop | ForEach-Object {
        [PSCustomObject]@{
            TimeCreated = $_.TimeCreated
            Message = ($_.Message -split "`n")[0] -replace "`r", ""
        }
    }
} catch { @() }

$report = [PSCustomObject]@{
    GeneratedAt = Get-Date; DaysAnalyzed = $Days
    IncidentsCount = $incidents.Count; AppHangsCount = $appHangs.Count
    CrashIncidents = $incidents; ApplicationHangs = $appHangs
}

Write-Host "System Crash & Hang Analysis (Last $Days Days):" -ForegroundColor Cyan
Write-Host "  Crashes/Unexpected Restarts: $($incidents.Count)"
Write-Host "  Application Hangs: $($appHangs.Count)"

if ($incidents.Count -gt 0) {
    Write-Host "`nCrash Incidents:" -ForegroundColor Yellow
    $incidents | Format-Table IncidentTime, Type, PrecedingSystemErrors, PrecedingAppErrors -AutoSize -Wrap | Out-Host
}

if ($appHangs.Count -gt 0) {
    Write-Host "`nApplication Hangs:" -ForegroundColor Yellow
    $appHangs | Format-Table TimeCreated, Message -AutoSize -Wrap | Out-Host
}

$report | ConvertTo-Json -Depth 10 | Out-File -LiteralPath $OutputPath -Encoding UTF8
Write-Host "Report saved to: $OutputPath" -ForegroundColor Green
