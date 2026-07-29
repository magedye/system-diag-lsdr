<#
.SYNOPSIS
    Diagnose-FullSystemHealthScan - Comprehensive System Health & Diagnostics Scan.
    أداة الفحص التشخيصي الموحد والشامل لكافة مكونات النظام والأمان والتحديثات والعتاد.

.DESCRIPTION
    Executes a comprehensive health audit across all system subsystems:
    - Resource usage (CPU, Memory pressure, Disk latency, Volume capacity).
    - Windows Defender health, definition freshness, and real-time protection status.
    - Windows Update service status, pending reboots, and update cache integrity.
    - Device Driver health codes and hardware error events.
    - Scheduled Tasks health and autostart programs audit.

    يقوم هذا السكريبت بإجراء مسح وإحصاء شامل لجميع مكونات وأجهزة وبرمجيات الويندوز للتأكد من سلامة النظام وتوليد تقارير مفصلة.

.PARAMETER AutoFix
    Enables conservative, automated remediation profile after completing the scan.
    تفعيل خيار الإصلاح التلقائي المحافظ للمشاكل المكتشفة.

.PARAMETER SaveToDatabase
    Saves the completed diagnostic results into the SQLite historical database.
    حفظ النتائج والتوصيات في قاعدة بيانات SQLite التاريخية.

.NOTES
    Engine: System-Diagnostics Master Engine
    Permissions: Administrator recommended for complete system hardware & defender auditing.
#>

#Requires -Version 5.1

[CmdletBinding()]
param(
    [switch]$AutoFix,
    [switch]$SaveToDatabase
)

$scriptPath = Join-Path (Split-Path $PSScriptRoot -Parent) "System-Diagnostics.ps1"
if (-not (Test-Path $scriptPath)) {
    throw "Main System-Diagnostics.ps1 script not found at: $scriptPath"
}

$params = @{ Mode = "Full" }
if ($AutoFix) { $params["AutoFix"] = $true }
if ($SaveToDatabase) { $params["SaveToDatabase"] = $true }

& $scriptPath @params
