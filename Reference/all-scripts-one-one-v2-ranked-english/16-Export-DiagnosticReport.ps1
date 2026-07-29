# Priority rank: 16 of 36
# Ranking basis: General report export for communicating diagnostic results.
# Extracted from: Reference\all-scripts-one-one-v2.md (Export-DiagnosticReport.ps1)
<#
.SYNOPSIS
    Export-DiagnosticReport - Report Generator.
.DESCRIPTION
    Generates comprehensive diagnostic reports in multiple formats.
.NOTES
    Version: 1.0.0
#>
#Requires -Version 5.1
[CmdletBinding()]
param(
    [string]$OutputDir = "$env:USERPROFILE\Desktop\Diagnostics",
    [ValidateSet('JSON', 'CSV', 'HTML', 'All')][string]$Format = 'All'
)

Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'

if (-not (Test-Path $OutputDir)) {
    New-Item -ItemType Directory -Path $OutputDir -Force | Out-Null
}

$timestamp = Get-Date -Format 'yyyyMMdd_HHmmss'

# Collect data
$os = Get-CimInstance Win32_OperatingSystem
$cpu = Get-CimInstance Win32_Processor | Select-Object -First 1
$procs = Get-Process | Sort-Object WorkingSet64 -Descending | Select-Object -First 20

$report = [PSCustomObject]@{
    GeneratedAt = Get-Date
    ComputerName = $env:COMPUTERNAME
    OS = $os.Caption
    MemoryUsedPercent = [math]::Round((($os.TotalVisibleMemorySize - $os.FreePhysicalMemory) / $os.TotalVisibleMemorySize) * 100, 1)
    TopProcesses = $procs
}

if ($Format -in @('JSON', 'All')) {
    $jsonPath = Join-Path $OutputDir "report_$timestamp.json"
    $report | ConvertTo-Json -Depth 10 | Out-File -LiteralPath $jsonPath -Encoding UTF8
    Write-Host "JSON saved: $jsonPath" -ForegroundColor Green
}

if ($Format -in @('CSV', 'All')) {
    $csvPath = Join-Path $OutputDir "processes_$timestamp.csv"
    $report.TopProcesses | Export-Csv -LiteralPath $csvPath -NoTypeInformation -Encoding UTF8
    Write-Host "CSV saved: $csvPath" -ForegroundColor Green
}

if ($Format -in @('HTML', 'All')) {
    $htmlPath = Join-Path $OutputDir "report_$timestamp.html"
    $html = @"
<!DOCTYPE html>
<html>
<head><title>System Diagnostic Report</title></head>
<body>
<h1>System Diagnostic Report</h1>
<p>Generated: $($report.GeneratedAt)</p>
<p>Computer: $($report.ComputerName)</p>
<p>Memory Used: $($report.MemoryUsedPercent)%</p>
<h2>Top Processes</h2>
<table border="1">
<tr><th>Process</th><th>PID</th><th>Memory (MB)</th></tr>
"@
    foreach ($p in $report.TopProcesses) {
        $html += "<tr><td>$($p.ProcessName)</td><td>$($p.Id)</td><td>$([math]::Round($p.WorkingSet64/1MB,2))</td></tr>`n"
    }
    $html += "</table></body></html>"
    $html | Out-File -LiteralPath $htmlPath -Encoding UTF8
    Write-Host "HTML saved: $htmlPath" -ForegroundColor Green
}

Write-Host "`nAll reports saved to: $OutputDir" -ForegroundColor Cyan
