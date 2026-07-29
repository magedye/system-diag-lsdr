<#
.SYNOPSIS
    Manage-BackgroundWindowsServices - Background Windows Services Manager.
    أداة فحص وإدارة خدمات الويندوز وحالات البدء وإيقاف الخدمات المسببة للبطء.

.DESCRIPTION
    Provides guided management for background Windows services:
    - Lists running services grouped by startup type (Automatic, Manual, Disabled).
    - Identifies non-essential third-party services consuming memory or CPU.
    - Allows stopping unnecessary background services safely.
    - Reconfigures startup types with explicit Administrator checks.

    تُساعدك في إيقاف الخدمات الثقيلة أو غيرة الضرورية لتسريع الويندوز وتخفيف استهلاك الموارد.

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

& $scriptPath -Mode Services
