<#
.SYNOPSIS
    Manage-ListeningPortsAndConnections - Listening Ports & Active Connections Manager.
    أداة ربط المنافذ المفتوحة بالعمليات وإغلاق المنافذ المجهولة أو المشبوهة.

.DESCRIPTION
    Maps active TCP and UDP listening ports to owning Windows processes and services:
    - Lists active listening sockets with PID, Process Name, and Service Name.
    - Resolves network endpoint bindings for web servers, dev environments, and remote access.
    - Allows terminating a process by its open port number after confirmation.

    تُساعدك في معرفة أي أداة أو برنامج يفتح منافذ في جهازك وإغلاق المنافذ المفتوحة بدون إذن.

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

& $scriptPath -Mode Ports
