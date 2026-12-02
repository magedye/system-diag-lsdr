#requires -Version 5.1
<#
.SYNOPSIS
    Project-defined static-analysis gate for the LSDR Toolkit.
.DESCRIPTION
    Runs PSScriptAnalyzer against the product code only. Excludes the
    quarantined Legacy scripts, the original Reference material, and build
    outputs under dist/. Returns an exit code equal to the issue count so the
    gate fails on any Error or Warning.
.EXAMPLE
    .\Tools\Invoke-LsdrStaticAnalysis.ps1
#>
[CmdletBinding()]
param()

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$repoRoot = Split-Path $PSScriptRoot -Parent
$settingsPath = Join-Path $repoRoot 'PSScriptAnalyzerSettings.psd1'

# Directories and individual files that constitute the product under analysis.
$productPaths = @(
    'Core'
    'Modules'
    'Profiles'
    'Scenarios'
    'Tools'
    'Tests'
    'lsdr.ps1'
    'Inspect-Windows.ps1'
    'config.default.json'
) | ForEach-Object { Join-Path $repoRoot $_ } | Where-Object { Test-Path -LiteralPath $_ }

$totalIssues = 0
$analyzed = 0

foreach ($path in $productPaths) {
    $analyzed++
    $issues = Invoke-ScriptAnalyzer -Path $path -Recurse -Settings $settingsPath -ErrorAction SilentlyContinue
    $count = @($issues).Count
    if ($count -gt 0) {
        $totalIssues += $count
        Write-Warning "PSScriptAnalyzer found $count issue(s) in $path"
        $issues | Select-Object RuleName, Severity, ScriptName, Line, Message | Format-Table -AutoSize | Out-String | Write-Warning
    }
}

Write-Output "Analyzed $analyzed product path(s). Total issues: $totalIssues"

if ($totalIssues -gt 0) {
    exit $totalIssues
}
