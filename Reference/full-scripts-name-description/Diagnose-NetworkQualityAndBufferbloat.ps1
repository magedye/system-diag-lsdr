<#
.SYNOPSIS
    Diagnose-NetworkQualityAndBufferbloat - Network Quality, Jitter & Bufferbloat Diagnostic Tool.
    أداة تشخيص جودة اتصال الشبكة، حساب التذبذب والتقطيع الجوهري (Jitter) وتضخم التخزين (Bufferbloat).

.DESCRIPTION
    Executes in-depth diagnostics of network connection reliability and line quality:
    - Wi-Fi signal strength, channel interference, and power-saving modes.
    - Packet loss %, ping latency summary, and jitter calculation.
    - Bufferbloat latency spike testing under simulated link load.
    - Path Maximum Transmission Unit (MTU) discovery and fragmentation check.

    تُعتبر هذه الأداة مثالية لتحديد سبب التقطيع في المكالمات أو الألعاب أو تصفح المواقع ومعرفة مشاكل المودم أو الـ Wi-Fi.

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

& $scriptPath -Mode Network
