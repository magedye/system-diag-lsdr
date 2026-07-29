<#
.SYNOPSIS
    Analyze-DeviceDriversAndPnpEvents - Device Drivers & Hardware PnP Events Analyzer.
    أداة تدقيق تعريفات الأجهزة والعتاد بكشف رموز الأخطاء والتوافق والحدث PnP.

.DESCRIPTION
    Audits physical and virtual device drivers for errors and stability issues:
    - Queries PnP device error codes (CM_PROB_*) and non-working hardware.
    - Verifies driver digital signatures and Authenticode publisher trust.
    - Evaluates driver installation age and identifies outdated/legacy drivers.
    - Inspects recent system device connection/disconnection events.

    تُستخدم الأداة لمعرفة إن كان سبب التهنيج أو عدم الاستقرار ناتجاً عن تعريف جهاز متضرر أو غير متوافق.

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

& $scriptPath -Mode Drivers
