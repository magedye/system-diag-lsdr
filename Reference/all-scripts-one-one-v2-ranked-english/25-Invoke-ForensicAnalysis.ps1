# Priority rank: 25 of 36
# Ranking basis: Incident-focused forensic and event artifact analysis.
# Extracted from: Reference\all-scripts-one-one-v2.md (Invoke-ForensicAnalysis.ps1)
<#
.SYNOPSIS
    Invoke-ForensicAnalysis - Forensic Investigation Tool.
.DESCRIPTION
    Analyzes crash events, DNS cache, and suspicious processes.
.NOTES
    Version: 1.0.0
#>
#Requires -Version 5.1
[CmdletBinding()]
param(
    [ValidateRange(1, 365)][int]$Days = 7,
    [string]$OutputPath = "$env:USERPROFILE\Desktop\forensic_report.json"
)

Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'

$since = (Get-Date).AddDays(-$Days)

# Crash Analysis
Write-Host "Scanning for system crashes..." -ForegroundColor Cyan
$crashes = try {
    Get-WinEvent -FilterHashtable @{LogName='System'; Id=@(41, 6008, 1001); StartTime=$since} -ErrorAction Stop | Select-Object -First 10
} catch { @() }

# DNS Cache
Write-Host "Inspecting DNS cache..." -ForegroundColor Cyan
$dns = try {
    Get-DnsClientCache -ErrorAction Stop | Select-Object Entry, Data, TimeToLive -First 20
} catch { @() }

# Event 4688 (Process Creation)
Write-Host "Checking process creation events..." -ForegroundColor Cyan
$procEvents = try {
    Get-WinEvent -FilterHashtable @{LogName='Security'; Id=4688; StartTime=$since} -ErrorAction Stop | Select-Object -First 20
} catch { @() }

$report = [PSCustomObject]@{
    GeneratedAt = Get-Date
    DaysAnalyzed = $Days
    CrashCount = $crashes.Count
    Crashes = $crashes | Select-Object TimeCreated, Id, Message
    DnsCacheCount = $dns.Count
    DnsCache = $dns
    ProcessEvents = $procEvents | Select-Object TimeCreated, Message
}

Write-Host "`nForensic Analysis Complete:" -ForegroundColor White
Write-Host "  Crashes: $($crashes.Count)"
Write-Host "  DNS Entries: $($dns.Count)"
Write-Host "  Process Events: $($procEvents.Count)"

$report | ConvertTo-Json -Depth 10 | Out-File -LiteralPath $OutputPath -Encoding UTF8
Write-Host "Report saved to: $OutputPath" -ForegroundColor Green
