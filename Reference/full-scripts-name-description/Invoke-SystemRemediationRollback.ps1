<#
.SYNOPSIS
    Invoke-SystemRemediationRollback - Remediation Action Rollback Tool.
    أداة التراجع الأمني الآمن عن أي تعديلات أو إصلاحات تم تنفيذها سابقاً.

.DESCRIPTION
    Rolls back recorded system remediation changes using saved rollback metadata:
    - Restores previous service startup configuration states.
    - Reverts registry alterations made during registry health repairs.
    - Verifies rollback log integrity before applying any reverse operations.
    - Identifies non-reversible actions (such as deleted temp files) explicitly.

    تُمكّنك الأداة من العودة إلى الحالة السابقة للنظام في حال واجهت أي تغيير غير مرغوب فيه بعد الإصلاح.

.PARAMETER Force
    Suppresses interactive confirmation prompts.
    تجاوز التأكيد اليدوي أثناء استعادة الإعدادات.

.NOTES
    Engine: System-Diagnostics Master Engine
    Permissions: Requires Administrator privileges.
#>

#Requires -Version 5.1
#Requires -RunAsAdministrator

[CmdletBinding()]
param(
    [switch]$Force
)

$scriptPath = Join-Path (Split-Path $PSScriptRoot -Parent) "System-Diagnostics.ps1"
if (-not (Test-Path $scriptPath)) {
    throw "Main System-Diagnostics.ps1 script not found at: $scriptPath"
}

$params = @{ Mode = "Rollback" }
if ($Force) { $params["Force"] = $true }

& $scriptPath @params
