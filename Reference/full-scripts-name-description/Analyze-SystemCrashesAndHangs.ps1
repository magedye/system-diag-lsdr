<#
.SYNOPSIS
    Analyze-SystemCrashesAndHangs - System Crashes, BSOD & Hang Diagnostics Tool.
    أداة فحص وتتبع أسباب تهنيج وانهيار النظام والشاشة الزرقاء قبل إعادة التشغيل وربط الأخطاء السابقة.

.DESCRIPTION
    Analyzes unexpected system restarts, BSODs, and application hangs:
    - Scans System Event Logs for Event IDs 41 (Kernel-Power dirty shutdown), 6008 (Unexpected shutdown), 1001 (BSOD BugCheck).
    - Correlates pre-crash errors occurring in the 15-minute window immediately preceding each dirty shutdown.
    - Inspects Application Event Logs for recent Application Hang events.
    - Highlights culprit drivers, service crashes, or application faults leading up to system instability.

    تُكشف هذه الأداة الأسباب المباشرة لتعليق وتهنيج النظام قبل إعادة التشغيل الفجائية وإبراز أسباب الشاشة الزرقاء (BSOD).

.NOTES
    Engine: Specialized Standalone Diagnostic Module
#>

#Requires -Version 5.1

Set-StrictMode -Version 2.0
$ErrorActionPreference = "Stop"

function Show-Header {
    param([string]$Title, [ConsoleColor]$Color = [ConsoleColor]::Cyan)
    $line = "=" * 78
    Write-Host ""
    Write-Host $line -ForegroundColor $Color
    Write-Host ("  " + $Title) -ForegroundColor White
    Write-Host $line -ForegroundColor $Color
}

function Show-SystemCrashAnalysis {
    Clear-Host
    Show-Header "SYSTEM CRASH & HANG ANALYSIS"

    $daysStr = Read-Host "Enter number of days to analyze [Default: 7]"
    $Days = 7
    if ([int]::TryParse($daysStr, [ref]$Days) -eq $false -or $Days -le 0) { $Days = 7 }

    $StartTimeLimit = (Get-Date).AddDays(-$Days)

    Write-Host "`n[+] Scanning System Log for Unexpected Shutdowns & BugChecks (BSOD)..." -ForegroundColor Green
    
    $CrashEvents = @()
    try {
        $CrashEvents = @(Get-WinEvent -FilterHashtable @{LogName='System'; Id=@(41, 6008, 1001); StartTime=$StartTimeLimit} -ErrorAction Stop | Sort-Object TimeCreated)
    } catch {
        Write-Host "  No unexpected shutdown events found in the specified period." -ForegroundColor DarkGray
    }

    $Incidents = @()

    if ($CrashEvents.Count -gt 0) {
        Write-Host "  Found $($CrashEvents.Count) crash/unexpected restart events." -ForegroundColor Yellow
        
        foreach ($crash in $CrashEvents) {
            $crashTime = $crash.TimeCreated
            $windowStart = $crashTime.AddMinutes(-15)
            
            # Find probable causes in the 15 mins preceding the crash
            $precedingSystemErrors = @()
            try {
                $precedingSystemErrors = @(Get-WinEvent -FilterHashtable @{LogName='System'; Level=@(1,2,3); StartTime=$windowStart; EndTime=$crashTime} -ErrorAction SilentlyContinue | Where-Object { $_.Id -ne 41 -and $_.Id -ne 6008 -and $_.Id -ne 1001 } | Select-Object -First 5)
            } catch {}

            $precedingAppErrors = @()
            try {
                $precedingAppErrors = @(Get-WinEvent -FilterHashtable @{LogName='Application'; Level=@(1,2); StartTime=$windowStart; EndTime=$crashTime} -ErrorAction SilentlyContinue | Where-Object { $_.ProviderName -match "Application Error|Application Hang|Windows Error Reporting" } | Select-Object -First 5)
            } catch {}

            $sysErrorsStr = if ($precedingSystemErrors.Count -gt 0) { ($precedingSystemErrors | ForEach-Object { "$($_.ProviderName) (ID: $($_.Id))" }) -join " | " } else { "None" }
            $appErrorsStr = if ($precedingAppErrors.Count -gt 0) { ($precedingAppErrors | ForEach-Object { "$($_.ProviderName) (ID: $($_.Id))" }) -join " | " } else { "None" }

            $incidentType = switch ($crash.Id) {
                41 { "Kernel-Power (Dirty Shutdown)" }
                6008 { "Unexpected Shutdown" }
                1001 { "BugCheck (BSOD)" }
                default { "Unknown Crash" }
            }

            $Incidents += [PSCustomObject]@{
                IncidentTime = $crashTime
                Type = $incidentType
                Message = $crash.Message -replace "`n|`r", " "
                PrecedingSystemErrors = $sysErrorsStr
                PrecedingAppErrors = $appErrorsStr
            }
        }
        
        $Incidents | Format-Table -Property IncidentTime, Type, PrecedingSystemErrors, PrecedingAppErrors -AutoSize -Wrap | Out-Host
    } else {
        Write-Host "  No system crashes or unexpected restarts found in the last $Days days." -ForegroundColor Green
    }

    Write-Host "`n[+] Checking for Recent Application Hangs (Last $Days Days)..." -ForegroundColor Green
    $AppHangs = @()
    try {
        $AppHangsEvents = @(Get-WinEvent -FilterHashtable @{LogName='Application'; ProviderName='Application Hang'; StartTime=$StartTimeLimit} -ErrorAction Stop)
        foreach ($hang in $AppHangsEvents) {
            $AppHangs += [PSCustomObject]@{
                TimeCreated = $hang.TimeCreated
                Message = ($hang.Message -split "`n")[0] -replace "`r", ""
            }
        }
        if ($AppHangs.Count -gt 0) {
            Write-Host "  Found $($AppHangs.Count) Application Hangs." -ForegroundColor Yellow
            $AppHangs | Format-Table -Property TimeCreated, Message -AutoSize -Wrap | Out-Host
        } else {
            Write-Host "  No Application Hangs recorded." -ForegroundColor DarkGray
        }
    } catch {
        Write-Host "  No Application Hangs recorded." -ForegroundColor DarkGray
    }
}

Show-SystemCrashAnalysis
