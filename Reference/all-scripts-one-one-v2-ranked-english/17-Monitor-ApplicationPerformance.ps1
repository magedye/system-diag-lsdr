# Priority rank: 17 of 36
# Ranking basis: Application-focused performance monitoring for recurring cases.
# Extracted from: Reference\all-scripts-one-one-v2.md (Monitor-ApplicationPerformance.ps1)
<#
.SYNOPSIS
    Monitor-ApplicationPerformance - Application Monitor.
.DESCRIPTION
    Monitors Chrome and Explorer performance.
.NOTES
    Version: 1.0.0
#>
#Requires -Version 5.1
[CmdletBinding()]
param(
    [ValidateSet('Chrome', 'Explorer')][string]$Target = 'Chrome',
    [ValidateRange(1, 10)][int]$DurationMinutes = 1
)

Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'

$endTime = (Get-Date).AddMinutes($DurationMinutes)

if ($Target -eq 'Chrome') {
    Write-Host "Monitoring Chrome for $DurationMinutes minutes..." -ForegroundColor Cyan
    while ((Get-Date) -lt $endTime) {
        $procs = Get-Process -Name chrome -ErrorAction SilentlyContinue
        $totalMB = [math]::Round(($procs | Measure-Object WorkingSet64 -Sum).Sum / 1MB, 2)
        Write-Host "$(Get-Date -Format 'HH:mm:ss') - Chrome: $($procs.Count) processes, $totalMB MB" -ForegroundColor Yellow
        Start-Sleep -Seconds 5
    }
}
else {
    Write-Host "Monitoring Explorer for $DurationMinutes minutes..." -ForegroundColor Cyan
    while ((Get-Date) -lt $endTime) {
        $exp = Get-Process -Name explorer -ErrorAction SilentlyContinue
        if ($exp) {
            Write-Host "$(Get-Date -Format 'HH:mm:ss') - Explorer: Handles=$($exp.HandleCount), Memory=$([math]::Round($exp.WorkingSet64/1MB,2)) MB" -ForegroundColor Yellow
        }
        Start-Sleep -Seconds 5
    }
}

Write-Host "Monitoring complete." -ForegroundColor Green
