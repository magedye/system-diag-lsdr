<#
.SYNOPSIS
    Manage-WindowsDefenderExclusions - Windows Defender Health & Exclusions Manager.
    أداة إدارة استثناءات وفحوصات ويندوز Defender وحماية مسارات مشاريع البرمجة.

.DESCRIPTION
    Manages Windows Defender real-time protection and project exclusions safely:
    - Inspects existing Defender exclusions (Path, Process, Extension).
    - Validates project paths to prevent broad/system-wide exclusion risks.
    - Adds narrow, verified local project exclusions to prevent build slowdowns.
    - Manages scheduled scan timings and temporary protection pauses.

    تُساعدك في تسريع البناء ومجموعات البرمجة بتطبيق استثناءات ضيقة وآمنة لمسارات المشاريع دون تدمير حماية النظام.

.PARAMETER ProjectPath
    Explicit path to a trusted local project folder eligible for exclusion.
    مسار المجلد البرمجي المحلي الموثوق لإضافته كاستثناء.

.NOTES
    Engine: System-Diagnostics Master Engine
    Permissions: Requires Administrator privileges.
#>

#Requires -Version 5.1
#Requires -RunAsAdministrator

[CmdletBinding()]
param(
    [string]$ProjectPath = $null
)

$scriptPath = Join-Path (Split-Path $PSScriptRoot -Parent) "System-Diagnostics.ps1"
if (-not (Test-Path $scriptPath)) {
    throw "Main System-Diagnostics.ps1 script not found at: $scriptPath"
}

$params = @{ Mode = "Defender" }
if (-not [string]::IsNullOrWhiteSpace($ProjectPath)) { $params["ProjectPath"] = $ProjectPath }

& $scriptPath @params
