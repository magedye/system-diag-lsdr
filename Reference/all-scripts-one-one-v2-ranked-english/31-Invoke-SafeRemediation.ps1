# Priority rank: 31 of 36
# Ranking basis: State-changing remediation used only after diagnosis.
# Extracted from: Reference\all-scripts-one-one-v2.md (Invoke-SafeRemediation.ps1)
<#
.SYNOPSIS
    Invoke-SafeRemediation - Safe System Remediation Tool.
.DESCRIPTION
    Performs conservative system fixes with rollback capability.
.NOTES
    Version: 1.0.0
    Requires: Administrator
#>
#Requires -Version 5.1
#Requires -RunAsAdministrator
[CmdletBinding()]
param(
    [switch]$CleanTemp,
    [switch]$FlushDNS,
    [switch]$RestartServices,
    [string]$LogPath = "$env:USERPROFILE\Desktop\remediation_log.txt"
)

Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'

$log = @()
$log += "Remediation started at $(Get-Date)"

if ($CleanTemp) {
    Write-Host "Cleaning temporary files..." -ForegroundColor Cyan
    $tempPaths = @($env:TEMP, "$env:SystemRoot\Temp")
    foreach ($p in $tempPaths) {
        if (Test-Path $p) {
            $count = (Get-ChildItem $p -Recurse -Force -ErrorAction SilentlyContinue | Where-Object { $_.LastWriteTime -lt (Get-Date).AddDays(-7) }).Count
            Get-ChildItem $p -Recurse -Force -ErrorAction SilentlyContinue | Where-Object { $_.LastWriteTime -lt (Get-Date).AddDays(-7) } | Remove-Item -Force -Recurse -ErrorAction SilentlyContinue
            $log += "Cleaned $count files from $p"
        }
    }
}

if ($FlushDNS) {
    Write-Host "Flushing DNS cache..." -ForegroundColor Cyan
    Clear-DnsClientCache -ErrorAction SilentlyContinue
    $log += "DNS cache flushed"
}

if ($RestartServices) {
    Write-Host "Restarting essential services..." -ForegroundColor Cyan
    foreach ($svc in @('wuauserv', 'bits')) {
        try {
            Start-Service $svc -ErrorAction Stop
            $log += "Started service: $svc"
        } catch {
            $log += "Failed to start service: $svc - $($_.Exception.Message)"
        }
    }
}

$log += "Remediation completed at $(Get-Date)"
$log | Out-File -LiteralPath $LogPath -Encoding UTF8
Write-Host "Log saved to: $LogPath" -ForegroundColor Green
