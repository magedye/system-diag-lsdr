<#
.SYNOPSIS
    Analyze-DiskLatencyAndReliabilityIndex - Disk Latency, Reliability Index & Startup Analyzer.
    أداة تحليل زمن استجابة القرص الصلب، مؤشر اعتمادية النظام، وبرامج البداية.

.DESCRIPTION
    Analyzes storage performance, system stability score, and startup impact:
    - Disk Read/Write latency (ms) and Physical Disk busy time %.
    - Fixed volume free space percentage and warning thresholds.
    - Windows Reliability Index (RAC) and recent failure records.
    - Autostart registry items and startup impact programs.

    تُمكّنك الأداة من فحص استجابة القرص الصلب وتحديد سبب البطء عند تشغيل الجهاز وكشف البرامج التي تعمل مع بداية التشغيل.

.NOTES
    Engine: System-Diagnostics Master Engine
#>

#Requires -Version 5.1

[CmdletBinding()]
param()

$scriptPath = Join-Path (Split-Path $PSScriptRoot -Parent) "System-Diagnostics.ps1"
if (-not (Test-Path $scriptPath)) {
    throw "Main System-Diagnostics.ps1 script not found at: $scriptPath"
}

& $scriptPath -Mode SystemOther
