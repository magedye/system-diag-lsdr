<#
.SYNOPSIS
    Analyze-MemoryPressureAndCompression - Memory Pressure & Compression Diagnostic Tool.
    أداة تحليل وضغط الذاكرة العشوائية ومتابعة استهلاك العمليات للـ Working Set.

.DESCRIPTION
    Performs deep diagnosis of RAM allocation and virtual memory state:
    - Measures Physical RAM utilization vs Commit Charge limit.
    - Evaluates Windows Memory Compression (Store process) activity.
    - Ranks processes by Working Set (Private & Shared physical RAM).
    - Identifies memory-starvation symptoms and pagefile swapping pressure.

    تُساعدك الأداة في تحديد سبب نفاد الذاكرة العشوائية ومعرفة البرامج المستهلكة لها والوقوف على ضغط الذاكرة الافتراضية.

.PARAMETER Top
    Number of top memory-consuming processes to list. Default is 20.
    عدد البرامج المستهلكة للذاكرة المراد عرضها.

.NOTES
    Engine: System-Diagnostics Master Engine
#>

#Requires -Version 5.1

[CmdletBinding()]
param(
    [int]$Top = 20
)

$scriptPath = Join-Path (Split-Path $PSScriptRoot -Parent) "System-Diagnostics.ps1"
if (-not (Test-Path $scriptPath)) {
    throw "Main System-Diagnostics.ps1 script not found at: $scriptPath"
}

& $scriptPath -Mode Memory -Top $Top
