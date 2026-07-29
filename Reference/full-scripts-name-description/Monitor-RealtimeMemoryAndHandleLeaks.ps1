<#
.SYNOPSIS
    Monitor-RealtimeMemoryAndHandleLeaks - Real-Time Resource Leak Detector.
    أداة المراقب الحي لكشف تسريب الذاكرة (Memory Leak) والمقابض (Handle Leaks) المستمر.

.DESCRIPTION
    Runs interactive real-time monitoring over consecutive sampling intervals:
    - Tracks per-process Working Set growth trend over time.
    - Monitors OS kernel handle allocation growth per process.
    - Highlights processes showing sustained resource leaks during stable workloads.
    - Helps diagnose software that degrades system responsiveness over long uptime.

    تُستخدم الأداة لمراقبة البرامج التي تزداد استهلاكاتها للذاكرة والمقابض باستمرار لمعرفة التسريبات وتحديد البرامج المسببة للهبوط التدريجي في الأداء.

.PARAMETER Interval
    Monitoring interval in seconds between refresh cycles. Default is 5 seconds.
    الفترة الزمنية بالثواني بين كل تحديث وآخر.

.NOTES
    Engine: System-Diagnostics Master Engine
#>

#Requires -Version 5.1

[CmdletBinding()]
param(
    [int]$Interval = 5
)

$scriptPath = Join-Path (Split-Path $PSScriptRoot -Parent) "System-Diagnostics.ps1"
if (-not (Test-Path $scriptPath)) {
    throw "Main System-Diagnostics.ps1 script not found at: $scriptPath"
}

& $scriptPath -Mode Monitor -SampleSeconds $Interval
