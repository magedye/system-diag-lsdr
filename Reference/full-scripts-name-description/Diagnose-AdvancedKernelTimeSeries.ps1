<#
.SYNOPSIS
    Diagnose-AdvancedKernelTimeSeries - Advanced Kernel & Time-Series Analysis.
    أداة الفحص التشخيصي المتقدم لنواة النظام، زوائد الـ DPC، ومقاطعات المعالج وحسب الزمن.

.DESCRIPTION
    Extends full system diagnostics with deep low-level time-series telemetry:
    - Processor Kernel Time vs User Time split.
    - Deferred Procedure Calls (DPC) rate & Interrupt Time bottlenecks.
    - Cyclic CPU consumption pattern detection across multi-core systems.
    - Thread-level contention and context switches identification.

    تُستخدم هذه الأداة المتقدمة للتحقيق في حالات التهنيج الناتجة عن تعليق التعريفات أو ضغط المقاطعات البرمجية والنواة.

.PARAMETER SampleSeconds
    Sampling duration for time-series calculations. Default is 5 seconds.
    مدة العينات الزمنية بالثواني (الافتراضي 5 ثواني).

.NOTES
    Engine: System-Diagnostics Master Engine
    Permissions: Administrator privileges recommended.
#>

#Requires -Version 5.1

[CmdletBinding()]
param(
    [int]$SampleSeconds = 5
)

$scriptPath = Join-Path (Split-Path $PSScriptRoot -Parent) "System-Diagnostics.ps1"
if (-not (Test-Path $scriptPath)) {
    throw "Main System-Diagnostics.ps1 script not found at: $scriptPath"
}

& $scriptPath -Mode Advanced -SampleSeconds $SampleSeconds
