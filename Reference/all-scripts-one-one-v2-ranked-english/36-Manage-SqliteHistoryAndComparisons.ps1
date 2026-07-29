# Priority rank: 36 of 36
# Ranking basis: Optional incomplete SQLite management wrapper with an external dependency.
# Extracted from: Reference\all-scripts-one-one-v2.md (Manage-SqliteHistoryAndComparisons.ps1)
<#
.SYNOPSIS
    Manage-SqliteHistoryAndComparisons - SQLite Diagnostic History Manager.
.DESCRIPTION
    Manages persistent SQLite diagnostic scan history and multi-run comparisons.
    Uses Windows' built-in winsqlite3.dll provider.
.NOTES
    Version: 1.0.0
#>
#Requires -Version 5.1
[CmdletBinding()]
param(
    [string]$DatabasePath = "$env:USERPROFILE\Desktop\system_diagnostics_history.sqlite",
    [string]$OutputPath = "$env:USERPROFILE\Desktop\sqlite_history.json"
)

Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'

# Check if SQLite provider is available
$sqliteDll = Join-Path $env:SystemRoot 'System32\winsqlite3.dll'
if (-not (Test-Path -LiteralPath $sqliteDll)) {
    Write-Host "Windows SQLite provider (winsqlite3.dll) is unavailable on this system." -ForegroundColor Red
    return
}

Write-Host "SQLite Diagnostic History Manager" -ForegroundColor Cyan
Write-Host "Database: $DatabasePath"

if (-not (Test-Path -LiteralPath $DatabasePath)) {
    Write-Host "`nDatabase does not exist yet. Run a diagnostic scan with -SaveToDatabase to create it." -ForegroundColor Yellow
    Write-Host "Example: .\02-Diagnose-FullSystemHealthScan.ps1 -SaveToDatabase" -ForegroundColor Gray
    return
}

# Display database info
$dbFile = Get-Item -LiteralPath $DatabasePath
Write-Host "`nDatabase Information:" -ForegroundColor White
Write-Host "  Size: $([math]::Round($dbFile.Length/1KB, 1)) KB"
Write-Host "  Created: $($dbFile.CreationTime)"
Write-Host "  Modified: $($dbFile.LastWriteTime)"

# Note: Full SQLite querying requires the custom C# wrapper from the original script.
# This standalone version provides database management and info.
# For full query/browse capabilities, use the unified System-Diagnostics.ps1 with -Mode Database.

Write-Host "`nTo browse and compare historical readings, use the unified script:" -ForegroundColor Yellow
Write-Host "  .\System-Diagnostics.ps1 -Mode Database" -ForegroundColor Gray

# Create a summary report
$report = [PSCustomObject]@{
    GeneratedAt = Get-Date
    DatabasePath = $DatabasePath
    DatabaseExists = $true
    SizeKB = [math]::Round($dbFile.Length/1KB, 1)
    Created = $dbFile.CreationTime
    Modified = $dbFile.LastWriteTime
    Note = "Full query/browse requires the unified System-Diagnostics.ps1 with -Mode Database"
}

$report | ConvertTo-Json -Depth 10 | Out-File -LiteralPath $OutputPath -Encoding UTF8
Write-Host "`nReport saved to: $OutputPath" -ForegroundColor Green
