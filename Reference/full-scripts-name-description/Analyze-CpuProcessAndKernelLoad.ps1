<#
.SYNOPSIS
    Analyze-CpuProcessAndKernelLoad - Dedicated CPU & Process Load Analyzer.
    أداة تحليل وتدقيق استهلاك المعالج للعمليات ونواة النظام وحسابات الأداء.

.DESCRIPTION
    Focuses specifically on CPU behavior and process execution details:
    - Ranks processes by active CPU delta usage over the sampling window.
    - Separates Kernel execution time from User execution time.
    - Inspects active thread counts and process priority classes.
    - Identifies runaway processes causing system thermal or fan throttle.

    تُساعدك هذه الأداة في كشف البرامج والعمليات التي تستهلك المعالج وتؤدي لارتفاع الحرارة أو إبطاء الجهاز.

.PARAMETER SampleSeconds
    Sampling window duration in seconds. Default is 3 seconds.
    مدة عينة الفحص بالثواني.

.PARAMETER Top
    Number of top CPU-consuming processes to display. Default is 20.
    عدد البرامج الأكثر استهلاكاً للمعالج المراد إظهارها.

.NOTES
    Engine: System-Diagnostics Master Engine
#>

#Requires -Version 5.1

[CmdletBinding()]
param(
    [int]$SampleSeconds = 3,
    [int]$Top = 20
)

$scriptPath = Join-Path (Split-Path $PSScriptRoot -Parent) "System-Diagnostics.ps1"
if (-not (Test-Path $scriptPath)) {
    throw "Main System-Diagnostics.ps1 script not found at: $scriptPath"
}

& $scriptPath -Mode CPU -SampleSeconds $SampleSeconds -Top $Top
