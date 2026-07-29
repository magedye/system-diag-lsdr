<#
.SYNOPSIS
    Manage-KnownDevelopmentRuntimes - Known Development Runtimes & Applications Manager.
    أداة إدارة وتجميع تطبيقات التطوير والمحاكيات المتخصصة (VS Code, QEMU, Android, Chrome).

.DESCRIPTION
    Groups and manages heavy developer application stacks:
    - VS Code / IDE instances, Language Servers, and extension processes.
    - Browsers (Google Chrome, Microsoft Edge, Brave) and worker helper processes.
    - Emulators and Virtualization (Android Emulator, QEMU, WSL, Docker).
    - Network utilities (Cloudflare WARP, VPNs) and .NET / Python runtimes.

    تُسهل عليك الأداة فهم وتجميع الاستهلاكات الضخمة لأدوات البرمجة والمحاكيات وإدارتها كمنظومة واحدة.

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

& $scriptPath -Mode Applications
