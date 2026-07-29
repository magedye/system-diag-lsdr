<#
.SYNOPSIS
    Invoke-ConservativeSystemAutoFix - Conservative AutoFix & Safe Remediation Tool.
    أداة الإصلاح الذاتي المحافظ والتنظيف الآمن للملفات المؤقتة واستعادة خدمات الويندوز الحيوية.

.DESCRIPTION
    Applies evidence-based, conservative system remediations without destructive changes:
    - Safely cleans aged user/system temporary folders without removing active locks.
    - Recovers stopped essential core Windows services (wuauserv, bits, sysmain).
    - Logs every single modification with before/after state to enable full rollback.
    - Never disables Defender, terminates user apps, or forces reboots automatically.

    تُنفّذ الأداة حزمة إصلاح آمنة جداً تضمن تسريع الجهاز وتنظيفه دون تخريب الإعدادات أو المساس بالبيانات الشخصية.

.PARAMETER Force
    Suppresses interactive confirmation prompts for non-destructive actions.
    تجاوز التأكيد اليدوي للإصلاحات الآمنة.

.NOTES
    Engine: System-Diagnostics Master Engine
#>

#Requires -Version 5.1

[CmdletBinding()]
param(
    [switch]$Force
)

$scriptPath = Join-Path (Split-Path $PSScriptRoot -Parent) "System-Diagnostics.ps1"
if (-not (Test-Path $scriptPath)) {
    throw "Main System-Diagnostics.ps1 script not found at: $scriptPath"
}

$params = @{ Mode = "Fix" }
if ($Force) { $params["Force"] = $true }

& $scriptPath @params
