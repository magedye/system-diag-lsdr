<#
.SYNOPSIS
    Manage-SqliteHistoryAndComparisons - SQLite Diagnostic History & Comparison Tool.
    أداة حفظ وتصفح ومقارنة تقارير الفحص التشخيصية عبر قاعدة بيانات SQLite.

.DESCRIPTION
    Manages persistent SQLite diagnostic scan history and multi-run comparisons:
    - Saves complete diagnostic JSON snapshots into local SQLite database.
    - Browses historical diagnostic readings and severity trend summaries.
    - Compares Before/After diagnostic runs to verify remediation performance gains.
    - Exports historical database records with privacy redaction.

    تُوفر لك قاعدة بيانات متكاملة لتتبع أداء الجهاز على مدار الأسابيع والأشهر ومقارنة نتائج الأداء قبل وبعد أي صيانة.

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

& $scriptPath -Mode Database
