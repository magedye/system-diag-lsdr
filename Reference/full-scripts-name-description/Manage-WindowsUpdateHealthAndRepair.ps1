<#
.SYNOPSIS
    Manage-WindowsUpdateHealthAndRepair - Windows Update Health & Preserved-Cache Repair Tool.
    أداة صيانة خدمات تحديثات الويندوز، كشف تعليق التحديثات، وإصلاح الـ Cache المحفوظ آمنياً.

.DESCRIPTION
    Audits Windows Update system health and resolves update hangs safely:
    - Verifies status of wuauserv, BITS, cryptsvc, and trustedinstaller services.
    - Checks pending reboot states and servicing stack locks.
    - Performs preserved-cache repair without deleting download history blindly.
    - Recovers update components safely with full rollback logging.

    تُمكّنك الأداة من معالجة التعليق والبطء الناتج عن تحديثات الويندوز المتعثرة بشكل آمن.

.NOTES
    Engine: System-Diagnostics Master Engine
    Permissions: Requires Administrator privileges.
#>

#Requires -Version 5.1
#Requires -RunAsAdministrator

[CmdletBinding()]
param()

$scriptPath = Join-Path (Split-Path $PSScriptRoot -Parent) "System-Diagnostics.ps1"
if (-not (Test-Path $scriptPath)) {
    throw "Main System-Diagnostics.ps1 script not found at: $scriptPath"
}

& $scriptPath -Mode Updates
