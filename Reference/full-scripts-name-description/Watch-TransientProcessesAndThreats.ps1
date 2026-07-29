<#
.SYNOPSIS
    Watch-TransientProcessesAndThreats - Threat Hunting & Transient Process Watcher.
    أداة مراقبة وتصيد التهديدات والعمليات قصيرة الأجل (Ghost/Transient Processes).

.DESCRIPTION
    Monitors short-lived background processes and transient network sockets:
    - Captures rapid process creation/destruction events (WMI / Process Start Audit Event ID 4688).
    - Correlates short-lived processes with their originating parent process and full command line.
    - Attributes transient TCP connections to exact executable disk paths.
    - Helps detect malware command-and-control beacons or hidden script executions.

    تُعتبر هذه الأداة حاسمة لكشف الفيروسات والسكربتات المخفية التي تعمل لثوانٍ معدودة في الخلفية وتختفي بسرعة.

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

& $scriptPath -Mode Ephemeral
