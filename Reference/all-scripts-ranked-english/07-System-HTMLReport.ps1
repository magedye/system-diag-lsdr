# Priority rank: 7 of 12
# Ranking basis: Common reporting layer for communicating diagnostic results.
# Extracted from: Reference\all-scripts-one-one.md (System-HTMLReport.ps1)
#requires -Version 5.1
<#
.SYNOPSIS
    System-HTMLReport - Generates interactive HTML reports and Executive Summary.
    Generates interactive HTML reports and concise executive summaries.

.DESCRIPTION
    Creates comprehensive HTML reports with:
    - Executive Summary dashboard.
    - Color-coded findings by severity.
    - Interactive tables for processes, network, services.
    - Before/After comparison charts.
    - Export to HTML, JSON, CSV.

.PARAMETER InputJson
    Path to input JSON file from any diagnostic scan.

.PARAMETER OutputDirectory
    Directory for output reports. Default: current directory.

.NOTES
    Version: 1.0
    Requires: PowerShell 5.1+
#>

[CmdletBinding()]
param(
    [string]$InputJson,
    [string]$OutputDirectory = "."
)

Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'
function Show-Header {
    param([string]$Title)
    Write-Host ("`n" + ("=" * 78)) -ForegroundColor Cyan
    Write-Host ("  " + $Title) -ForegroundColor White
    Write-Host ("=" * 78) -ForegroundColor Cyan
}

function ConvertTo-HtmlEncoded {
    param($Value)
    return [System.Net.WebUtility]::HtmlEncode([string]$Value)
}

function Get-HealthColor {
    param([string]$Health)
    switch ($Health) {
        'Critical' { return '#dc3545' }
        'Warning' { return '#ffc107' }
        'Good' { return '#28a745' }
        default { return '#6c757d' }
    }
}

function Generate-ExecutiveSummary {
    param($Data)
    
    $html = @"
    <div class="summary-grid">
        <div class="summary-card" style="border-left: 4px solid $(Get-HealthColor $Data.Health)">
            <div class="summary-label">Overall Health</div>
            <div class="summary-value" style="color: $(Get-HealthColor $Data.Health)">$($Data.Health)</div>
        </div>
        <div class="summary-card">
            <div class="summary-label">CPU</div>
            <div class="summary-value">$($Data.System.CpuPercent)%</div>
        </div>
        <div class="summary-card">
            <div class="summary-label">Memory</div>
            <div class="summary-value">$($Data.System.MemoryPercent)%</div>
        </div>
        <div class="summary-card">
            <div class="summary-label">Uptime</div>
            <div class="summary-value">$($Data.System.UptimeHours)h</div>
        </div>
    </div>
"@
    return $html
}

function Generate-FindingsTable {
    param($Findings)
    
    if (-not $Findings -or $Findings.Count -eq 0) {
        return "<p>No findings.</p>"
    }
    
    $rows = @()
    foreach ($f in $Findings) {
        $severityClass = switch ($f.Severity) {
            'Critical' { 'critical' }
            'Warning' { 'warning' }
            default { 'info' }
        }
        $rows += @"
        <tr class="$severityClass">
            <td><span class="badge $severityClass">$($f.Severity)</span></td>
            <td>$(ConvertTo-HtmlEncoded $f.Area)</td>
            <td>$(ConvertTo-HtmlEncoded $f.Evidence)</td>
            <td>$(ConvertTo-HtmlEncoded $f.Recommendation)</td>
        </tr>
"@
    }
    
    return @"
    <table>
        <thead>
            <tr><th>Severity</th><th>Area</th><th>Evidence</th><th>Recommendation</th></tr>
        </thead>
        <tbody>
            $($rows -join "`n")
        </tbody>
    </table>
"@
}

function Generate-ProcessTable {
    param($Processes, [int]$MaxRows = 20)
    
    if (-not $Processes -or $Processes.Count -eq 0) {
        return "<p>No process data.</p>"
    }
    
    $rows = @()
    foreach ($p in ($Processes | Sort-Object CPUPercent -Descending | Select-Object -First $MaxRows)) {
        $rows += @"
        <tr>
            <td>$(ConvertTo-HtmlEncoded $p.ProcessName)</td>
            <td>$($p.PID)</td>
            <td>$($p.CPUPercent)%</td>
            <td>$($p.WorkingSetMB) MB</td>
            <td>$($p.Threads)</td>
            <td>$($p.Handles)</td>
        </tr>
"@
    }
    
    return @"
    <table>
        <thead>
            <tr><th>Process</th><th>PID</th><th>CPU</th><th>Memory</th><th>Threads</th><th>Handles</th></tr>
        </thead>
        <tbody>
            $($rows -join "`n")
        </tbody>
    </table>
"@
}

function Generate-NetworkTable {
    param($Network)
    
    if (-not $Network) {
        return "<p>No network data.</p>"
    }
    
    $rows = @()
    foreach ($test in $Network.Tests) {
        $status = if ($test.Success) { 'PASS' } else { 'FAIL' }
        $rows += @"
        <tr>
            <td>$(ConvertTo-HtmlEncoded $test.Test)</td>
            <td>$(ConvertTo-HtmlEncoded $test.Target)</td>
            <td>$status</td>
            <td>$(ConvertTo-HtmlEncoded $test.Details)</td>
        </tr>
"@
    }
    
    return @"
    <table>
        <thead>
            <tr><th>Test</th><th>Target</th><th>Status</th><th>Details</th></tr>
        </thead>
        <tbody>
            $($rows -join "`n")
        </tbody>
    </table>
"@
}

function Generate-FullHTMLReport {
    param($Data, $OutputPath)
    
    $summary = Generate-ExecutiveSummary -Data $Data
    $findings = Generate-FindingsTable -Findings $Data.Findings
    $processes = Generate-ProcessTable -Processes $Data.Processes
    $network = Generate-NetworkTable -Network $Data.Network
    
    $html = @"
<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>System Diagnostic Report</title>
    <style>
        * { box-sizing: border-box; margin: 0; padding: 0; }
        body { font-family: 'Segoe UI', Arial, sans-serif; background: #f4f6f8; padding: 20px; color: #333; }
        .container { max-width: 1200px; margin: 0 auto; }
        h1 { color: #1a2a3a; border-bottom: 3px solid #1a2a3a; padding-bottom: 10px; margin-bottom: 20px; }
        h2 { color: #2c3e50; margin-top: 30px; margin-bottom: 15px; }
        .meta { color: #666; margin-bottom: 20px; font-size: 0.9em; }
        .summary-grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(180px, 1fr)); gap: 15px; margin-bottom: 25px; }
        .summary-card { background: white; padding: 18px; border-radius: 8px; box-shadow: 0 2px 8px rgba(0,0,0,0.08); }
        .summary-label { font-size: 0.8em; color: #888; text-transform: uppercase; letter-spacing: 0.5px; }
        .summary-value { font-size: 1.8em; font-weight: 700; margin-top: 4px; }
        table { width: 100%; border-collapse: collapse; background: white; border-radius: 8px; overflow: hidden; box-shadow: 0 2px 8px rgba(0,0,0,0.06); margin-bottom: 20px; }
        th { background: #e8ecf0; padding: 10px 14px; text-align: left; font-weight: 600; border-bottom: 2px solid #d0d5dc; }
        td { padding: 9px 14px; border-bottom: 1px solid #eaeef2; vertical-align: top; }
        tr:hover { background: #f8f9fa; }
        .badge { display: inline-block; padding: 2px 12px; border-radius: 12px; font-size: 0.75em; font-weight: 600; text-transform: uppercase; }
        .badge.critical { background: #fee; color: #c00; }
        .badge.warning { background: #fff3cd; color: #856404; }
        .badge.info { background: #e7f3ff; color: #004085; }
        tr.critical { background: #fff5f5; }
        tr.warning { background: #fffcf0; }
        .section { background: white; border-radius: 8px; padding: 20px; box-shadow: 0 2px 8px rgba(0,0,0,0.06); margin-bottom: 20px; }
        .footer { text-align: center; color: #888; font-size: 0.8em; margin-top: 30px; border-top: 1px solid #ddd; padding-top: 15px; }
        @media (max-width: 600px) { .summary-grid { grid-template-columns: 1fr 1fr; } }
    </style>
</head>
<body>
<div class="container">
    <h1>System Diagnostic Report</h1>
    <div class="meta">
        Generated: $($Data.GeneratedAt) | Computer: $($Data.System.ComputerName) | Mode: $($Data.Mode)
    </div>
    
    <div class="section">
        <h2>Executive Summary</h2>
        $summary
    </div>
    
    <div class="section">
        <h2>Findings</h2>
        $findings
    </div>
    
    <div class="section">
        <h2>Top Processes</h2>
        $processes
    </div>
    
    <div class="section">
        <h2>Network Tests</h2>
        $network
    </div>
    
    <div class="footer">
        Generated by System Diagnostics Tool v$($Data.ToolVersion) | $((Get-Date).ToString('yyyy-MM-dd HH:mm:ss'))
    </div>
</div>
</body>
</html>
"@
    
    $html | Out-File -LiteralPath $OutputPath -Encoding UTF8
    Write-Host "  HTML Report: $OutputPath" -ForegroundColor Green
}

function Generate-ExecutiveSummaryText {
    param($Data)
    
    $lines = @()
    $lines += "=" * 78
    $lines += "  EXECUTIVE SUMMARY"
    $lines += "=" * 78
    $lines += ""
    $lines += "  Health Status: $($Data.Health)"
    $lines += "  Computer     : $($Data.System.ComputerName)"
    $lines += "  Generated    : $($Data.GeneratedAt)"
    $lines += ""
    $lines += "  Resources:"
    $lines += "    CPU  : $($Data.System.CpuPercent)%"
    $lines += "    RAM  : $($Data.System.MemoryPercent)% ($($Data.System.AvailableMemoryGB) GB free)"
    $lines += "    Disk : $($Data.System.DiskBusyPercent)%"
    $lines += "    Uptime: $($Data.System.UptimeHours) hours"
    $lines += ""
    
    $crit = @($Data.Findings | Where-Object { $_.Severity -eq 'Critical' })
    $warn = @($Data.Findings | Where-Object { $_.Severity -eq 'Warning' })
    
    if ($crit.Count -gt 0) {
        $lines += "  CRITICAL ISSUES ($($crit.Count)):"
        foreach ($f in $crit) { $lines += "    - $($f.Evidence)" }
        $lines += ""
    }
    
    if ($warn.Count -gt 0) {
        $lines += "  WARNINGS ($($warn.Count)):"
        foreach ($f in $warn) { $lines += "    - $($f.Evidence)" }
        $lines += ""
    }
    
    if ($crit.Count -eq 0 -and $warn.Count -eq 0) {
        $lines += "  No critical or warning issues detected."
        $lines += ""
    }
    
    $lines += "  Top Process: $($Data.TopProcess.Name) ($($Data.TopProcess.CPUPercent)% CPU)"
    $lines += ""
    $lines += "=" * 78
    
    return $lines
}

# ============================================================================
# MAIN EXECUTION
# ============================================================================

Show-Header "HTML REPORT GENERATOR"

# Load data
if ($InputJson) {
    if (-not (Test-Path $InputJson)) {
        Write-Host "  Input file not found: $InputJson" -ForegroundColor Red
        exit 1
    }
    $data = Get-Content $InputJson -Raw | ConvertFrom-Json
} else {
    # Try to find latest report
    $jsonFiles = Get-ChildItem -Path $OutputDirectory -Filter "*.json" -ErrorAction SilentlyContinue | Sort-Object LastWriteTime -Descending
    if ($jsonFiles.Count -eq 0) {
        Write-Host "  No JSON files found in $OutputDirectory" -ForegroundColor Yellow
        Write-Host "  Usage: .\07-System-HTMLReport.ps1 -InputJson <path> or place JSON in current directory" -ForegroundColor Gray
        exit 1
    }
    $data = Get-Content $jsonFiles[0].FullName -Raw | ConvertFrom-Json
    Write-Host "  Loaded: $($jsonFiles[0].Name)" -ForegroundColor Gray
}

# Generate reports
$timestamp = Get-Date -Format "yyyyMMdd_HHmmss"
$htmlPath = Join-Path $OutputDirectory "report_$timestamp.html"
$summaryPath = Join-Path $OutputDirectory "summary_$timestamp.txt"

Generate-FullHTMLReport -Data $data -OutputPath $htmlPath

$summaryText = Generate-ExecutiveSummaryText -Data $data
$summaryText | Out-File -LiteralPath $summaryPath -Encoding UTF8
Write-Host "  Summary: $summaryPath" -ForegroundColor Green

Write-Host ""
Write-Host "  Report generation complete." -ForegroundColor Green
