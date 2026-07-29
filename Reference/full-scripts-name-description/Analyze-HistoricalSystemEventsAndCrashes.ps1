<#
.SYNOPSIS
    Analyze-HistoricalSystemEventsAndCrashes - Historical System Events & Crashes Analyzer.
    أداة الفحص والتتبع التاريخي لأحداث النظام والانهيارات والأعطال السابقة خلال الأيام الأخيرة.

.DESCRIPTION
    Scans Windows Event Logs over a customizable period of days:
    - Unexpected shutdowns, Kernel-Power dirty restarts (Event ID 41, 6008).
    - BugCheck Blue Screen of Death (BSOD Event ID 1001).
    - Application Hangs and Application Errors.
    - Disk block errors, file system corruption, and NTFS faults.
    - Network/DNS/DHCP disconnection incidents and slow boot/shutdown events.

    تُساعدك الأداة في مراجعة الأيام الماضية لكشف أي تعليقات أو شاشات سوداء/زرقاء أو انقطاعات شبكة سابقة وإبراز أسبابها المباشرة.

.PARAMETER Days
    Number of historical days to review (1-365). Default is 14 days.
    عدد الأيام السابقة المراد تفقد أحداثها.

.NOTES
    Engine: System-Diagnostics Master Engine
#>

#Requires -Version 5.1

[CmdletBinding()]
param(
    [int]$Days = 14
)

$scriptPath = Join-Path (Split-Path $PSScriptRoot -Parent) "System-Diagnostics.ps1"
if (-not (Test-Path $scriptPath)) {
    throw "Main System-Diagnostics.ps1 script not found at: $scriptPath"
}

& $scriptPath -Mode Historical -HistoricalDays $Days
