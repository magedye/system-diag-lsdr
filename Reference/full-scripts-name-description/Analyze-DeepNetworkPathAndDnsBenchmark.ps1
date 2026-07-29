<#
.SYNOPSIS
    Analyze-DeepNetworkPathAndDnsBenchmark - Deep Network Path & DNS Benchmark Tool.
    أداة التحليل العميق لمسارات الشبكة واستجابة الـ DNS والتوقيتات وتأخير الـ HTTP.

.DESCRIPTION
    Performs expert-level network protocol stack analysis:
    - HTTP timing breakdown (DNS lookup, TCP Connect, TLS handshake, Time-To-First-Byte).
    - DNS resolution benchmarking against multiple public DNS providers.
    - Network interface offload configuration (RSC, LSO, Checksum Offload).
    - Hop-by-hop traceroute latency and gateway hop inspection.

    تُستخدم الأداة لكشف البطء في استجابة الخوادم أو مواقع الويب المحددة وتحديد المكون المسبب في المسار الشبكي.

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

& $scriptPath -Mode NetDeep
