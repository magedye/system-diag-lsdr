# Priority rank: 5 of 12
# Ranking basis: High-value event-log analysis for crashes, hangs, and bug checks.
# Extracted from: Reference\all-scripts-one-one.md (System-CrashAnalysis.ps1)
#requires -Version 5.1
<#
.SYNOPSIS
    System Crash & Hang Analysis - scans event logs for BSOD, unexpected shutdowns, and application hangs.
.DESCRIPTION
    Analyzes System and Application logs for crash events (ID 41, 6008, 1001)
    and application hangs (ID 1002 / Provider 'Application Hang').
.NOTES
    Version: 1.0
    Requires: PowerShell 5.1+, Administrator recommended.
#>
[CmdletBinding()]
param(
    [ValidateRange(1,365)][int]$Days = 7,
    [switch]$Quiet
)

Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'

Write-Host "`n" + "=" * 88
Write-Host "  SYSTEM CRASH & HANG ANALYSIS (Last $Days Days)" -ForegroundColor Cyan
Write-Host "=" * 88

$since = (Get-Date).AddDays(-$Days)

# BSOD / Unexpected Shutdowns
Write-Host "`n  [+] Scanning for Unexpected Shutdowns & BugChecks (BSOD)..." -ForegroundColor Green
$crashEvents = @()
try {
    $crashEvents = @(Get-WinEvent -FilterHashtable @{LogName='System'; Id=@(41, 6008, 1001); StartTime=$since} -ErrorAction Stop | Sort-Object TimeCreated)
} catch {
    Write-Host "    No crash events found or access denied." -ForegroundColor DarkGray
}

if ($crashEvents.Count -eq 0) {
    Write-Host "    No system crashes or unexpected restarts found." -ForegroundColor Green
} else {
    Write-Host "    Found $($crashEvents.Count) event(s):" -ForegroundColor Yellow
    foreach ($e in $crashEvents) {
        $type = switch ($e.Id) {
            41  { "Kernel-Power (Dirty Shutdown)" }
            6008 { "Unexpected Shutdown" }
            1001 { "BugCheck (BSOD)" }
            default { "Unknown ($($e.Id))" }
        }
        Write-Host "      [$($e.TimeCreated)] $type" -ForegroundColor Gray
        # Try to extract bugcheck code for 1001
        if ($e.Id -eq 1001 -and $e.Message -match '0x([0-9a-fA-F]{8})') {
            Write-Host "        BugCheck Code: 0x$($Matches[1])" -ForegroundColor DarkGray
        }
        # Show preceding errors (15 mins before)
        $windowStart = $e.TimeCreated.AddMinutes(-15)
        try {
            $preceding = Get-WinEvent -FilterHashtable @{LogName='System'; Level=@(1,2,3); StartTime=$windowStart; EndTime=$e.TimeCreated} -ErrorAction SilentlyContinue |
                Where-Object { $_.Id -notin @(41,6008,1001) } | Select-Object -First 3
            if ($preceding) {
                Write-Host "        Preceding errors:" -ForegroundColor DarkGray
                foreach ($p in $preceding) {
                    Write-Host "          $($p.TimeCreated) [$($p.Id)] $($p.ProviderName)" -ForegroundColor DarkGray
                }
            }
        } catch { }
    }
}

# Application Hangs
Write-Host "`n  [+] Scanning for Application Hangs..." -ForegroundColor Green
$hangEvents = @()
try {
    $hangEvents = @(Get-WinEvent -FilterHashtable @{LogName='Application'; ProviderName='Application Hang'; StartTime=$since} -ErrorAction Stop | Sort-Object TimeCreated)
} catch {
    Write-Host "    No application hangs found or access denied." -ForegroundColor DarkGray
}

if ($hangEvents.Count -eq 0) {
    Write-Host "    No application hangs found." -ForegroundColor Green
} else {
    Write-Host "    Found $($hangEvents.Count) hang event(s):" -ForegroundColor Yellow
    foreach ($e in ($hangEvents | Select-Object -First 15)) {
        Write-Host "      [$($e.TimeCreated)]" -ForegroundColor Gray
        $msg = $e.Message -replace "`n|`r", " "
        if ($msg.Length -gt 200) { $msg = $msg.Substring(0, 200) + "..." }
        Write-Host "        $msg" -ForegroundColor DarkGray
    }
    if ($hangEvents.Count -gt 15) {
        Write-Host "      ... and $($hangEvents.Count - 15) more" -ForegroundColor DarkGray
    }
}

# Application Crashes
Write-Host "`n  [+] Scanning for Application Crashes (Event 1000)..." -ForegroundColor Green
$crashAppEvents = @()
try {
    $crashAppEvents = @(Get-WinEvent -FilterHashtable @{LogName='Application'; Id=1000; StartTime=$since} -ErrorAction Stop | Sort-Object TimeCreated)
} catch {
    Write-Host "    No application crashes found or access denied." -ForegroundColor DarkGray
}

if ($crashAppEvents.Count -eq 0) {
    Write-Host "    No application crashes found." -ForegroundColor Green
} else {
    Write-Host "    Found $($crashAppEvents.Count) crash event(s):" -ForegroundColor Yellow
    foreach ($e in ($crashAppEvents | Select-Object -First 10)) {
        Write-Host "      [$($e.TimeCreated)]" -ForegroundColor Gray
        # Extract faulting application
        if ($e.Message -match 'Faulting application name:\s*([^\r\n,]+)') {
            Write-Host "        Application: $($Matches[1])" -ForegroundColor DarkGray
        }
        if ($e.Message -match 'Exception code:\s*([0-9a-fA-Fx]+)') {
            Write-Host "        Exception: $($Matches[1])" -ForegroundColor DarkGray
        }
    }
}

Write-Host "`n  Summary:" -ForegroundColor White
Write-Host "    Crashes/Shutdowns  : $($crashEvents.Count)"
Write-Host "    Application Hangs  : $($hangEvents.Count)"
Write-Host "    Application Crashes: $($crashAppEvents.Count)"
