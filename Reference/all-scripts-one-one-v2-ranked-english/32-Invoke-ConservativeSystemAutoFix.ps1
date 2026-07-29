# Priority rank: 32 of 36
# Ranking basis: Multi-action elevated remediation with lower routine usage.
# Extracted from: Reference\all-scripts-one-one-v2.md (Invoke-ConservativeSystemAutoFix.ps1)
<#
.SYNOPSIS
    Invoke-ConservativeSystemAutoFix - Conservative AutoFix & Safe Remediation.
.DESCRIPTION
    Applies evidence-based, conservative system remediations without destructive changes.
    Cleans temp files, recovers essential services, and logs every modification.
.NOTES
    Version: 1.0.0 | Requires: Administrator
#>
#Requires -Version 5.1
#Requires -RunAsAdministrator
[CmdletBinding()]
param(
    [switch]$Force,
    [string]$LogPath = "$env:USERPROFILE\Desktop\autofix_log.txt"
)

Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'

$log = @()
$log += "Conservative AutoFix started at $(Get-Date)"

# Temp cleanup
Write-Host "Cleaning temporary files (>7 days old)..." -ForegroundColor Cyan
$tempPaths = @($env:TEMP, "$env:SystemRoot\Temp")
$totalRemoved = 0
foreach ($p in $tempPaths) {
    if (Test-Path $p) {
        $old = Get-ChildItem $p -Recurse -Force -ErrorAction SilentlyContinue | Where-Object { $_.LastWriteTime -lt (Get-Date).AddDays(-7) }
        $count = $old.Count
        $old | Remove-Item -Force -Recurse -ErrorAction SilentlyContinue
        $totalRemoved += $count
        $log += "Cleaned $count files from $p"
    }
}
Write-Host "  Removed $totalRemoved files" -ForegroundColor Green

# DNS flush
Write-Host "Flushing DNS cache..." -ForegroundColor Cyan
try {
    Clear-DnsClientCache -ErrorAction Stop
    $log += "DNS cache flushed"
    Write-Host "  DNS cache flushed" -ForegroundColor Green
} catch { $log += "DNS flush failed: $($_.Exception.Message)" }

# Essential services
Write-Host "Recovering essential services..." -ForegroundColor Cyan
$essential = @('wuauserv','bits','Dnscache','Dhcp')
foreach ($svc in $essential) {
    try {
        $s = Get-Service -Name $svc -ErrorAction Stop
        if ($s.Status -ne 'Running' -and $s.StartType -ne 'Disabled') {
            Start-Service $svc -ErrorAction Stop
            $log += "Started service: $svc"
            Write-Host "  Started: $svc" -ForegroundColor Green
        }
    } catch { $log += "Service $svc : $($_.Exception.Message)" }
}

# Windows Update services
foreach ($svc in @('wuauserv','bits','cryptsvc')) {
    try {
        $s = Get-Service -Name $svc -ErrorAction Stop
        if ($s.Status -ne 'Running' -and $s.StartType -ne 'Disabled') {
            Start-Service $svc -ErrorAction Stop
            $log += "Started update service: $svc"
        }
    } catch {}
}

$log += "Conservative AutoFix completed at $(Get-Date)"
$log | Out-File -LiteralPath $LogPath -Encoding UTF8

Write-Host "`nAutoFix Summary:" -ForegroundColor Cyan
Write-Host "  Temp files removed: $totalRemoved"
Write-Host "  Log saved to: $LogPath" -ForegroundColor Green
