<#
.SYNOPSIS
    Measure-NetworkThroughputAndBandwidth - Quick Network Speed & Bandwidth Tool.
    أداة قياس سرعة نقل بيانات الشبكة وتصنيف البرامج الأكثر استهلاكاً للباندويث.

.DESCRIPTION
    Performs fast real-time network throughput diagnostic:
    - Measures active network interface send/receive rates (KB/s - MB/s).
    - Samples per-process network I/O activity over short interval.
    - Ranks top processes consuming network bandwidth.
    - Tests basic internet accessibility to configured targets.

    تُساعدك في معرفة سرعة الاستهلاك الحالية للشبكة وكشف أي برنامج يقوم بالتنزيل أو الرفع في الخلفية.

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

& $scriptPath -Mode QuickNet
