<#
.SYNOPSIS
    Diagnose-InstantSystemSnapshot - Real-Time System & Network Diagnostic Snapshot.
    أداة الفحص التشخيصي السريع والمباشر لموارد النظام والشبكة.

.DESCRIPTION
    Performs a fast, non-intrusive real-time diagnostic scan of core system components:
    - Processor (CPU) utilization and top process consumers.
    - Physical RAM and virtual memory commitment.
    - Fixed storage volume capacities and free space.
    - Network adapter status, IP configurations, and active connections.

    هذا السكريبت يمنحك لقطة شاشة تشخيصية فورية وسريعة لمعرفة حالة المعالج، الذاكرة، الأقراص، والشبكة بدون الانتظار لفترات طويلة.

.PARAMETER SampleSeconds
    The duration in seconds to sample process CPU and network statistics. Default is 3 seconds.
    مدة فحص وتجميع البيانات بالثواني (الافتراضي 3 ثواني).

.PARAMETER Top
    Number of top memory and CPU consuming processes to include in tables. Default is 15.
    عدد البرامج الأكثر استهلاكاً للموارد المراد عرضها في الجداول.

.NOTES
    Engine: System-Diagnostics Master Engine
    Permissions: Read-only diagnostic (Current User permissions required)
#>

#Requires -Version 5.1

[CmdletBinding()]
param(
    [int]$SampleSeconds = 3,
    [int]$Top = 15
)

$scriptPath = Join-Path (Split-Path $PSScriptRoot -Parent) "System-Diagnostics.ps1"
if (-not (Test-Path $scriptPath)) {
    throw "Main System-Diagnostics.ps1 script not found at: $scriptPath"
}

& $scriptPath -Mode Instant -SampleSeconds $SampleSeconds -Top $Top
