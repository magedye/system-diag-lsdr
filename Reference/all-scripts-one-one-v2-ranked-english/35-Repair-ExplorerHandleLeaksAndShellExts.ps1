# Priority rank: 35 of 36
# Ranking basis: Specialized state-changing Explorer repair.
# Extracted from: Reference\all-scripts-one-one-v2.md (Repair-ExplorerHandleLeaksAndShellExts.ps1)
<#
.SYNOPSIS
    Repair-ExplorerHandleLeaksAndShellExts - Explorer.exe Handle Leak Diagnostics.
.DESCRIPTION
    Monitors explorer.exe process health, offers force-restart, and audits Shell Extensions.
.NOTES
    Version: 1.0.0
#>
#Requires -Version 5.1
[CmdletBinding()]
param(
    [ValidateRange(1000, 50000)][int]$HandleThreshold = 5000,
    [string]$OutputPath = "$env:USERPROFILE\Desktop\explorer_diagnostics.json"
)

Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'

$explorerProc = Get-Process -Name explorer -ErrorAction SilentlyContinue
if (-not $explorerProc) {
    Write-Host "explorer.exe is not currently running!" -ForegroundColor Red
    return
}

$currentHandles = $explorerProc.HandleCount
$workingSetMB = [math]::Round($explorerProc.WorkingSet64/1MB, 2)
$threadsCount = $explorerProc.Threads.Count

Write-Host "Explorer.exe Handle Diagnostics:" -ForegroundColor Cyan
Write-Host "  PID: $($explorerProc.Id)"
Write-Host "  Current Handles: $currentHandles"
Write-Host "  Working Set: $workingSetMB MB"
Write-Host "  Threads: $threadsCount"
Write-Host "  Alert Threshold: $HandleThreshold"

$alert = $currentHandles -gt $HandleThreshold
if ($alert) {
    Write-Host "`n[!] ALERT: High handle count detected ($currentHandles handles)!" -ForegroundColor Red
    $confirm = Read-Host "Do you want to force restart explorer.exe to release handles? (y/n)"
    if ($confirm -eq 'y' -or $confirm -eq 'Y') {
        Write-Host "Restarting explorer.exe..." -ForegroundColor Green
        Stop-Process -Name explorer -Force
        Start-Sleep -Seconds 1
        Start-Process explorer.exe
        Start-Sleep -Seconds 2
        $newProc = Get-Process -Name explorer -ErrorAction SilentlyContinue
        Write-Host "SUCCESS: Handles released! New handle count: $($newProc.HandleCount)" -ForegroundColor Green
    }
} else {
    Write-Host "`n[+] Explorer handles are within normal limits." -ForegroundColor Green
}

Write-Host "`nApproved Shell Extensions (first 10):" -ForegroundColor Cyan
$shellExts = Get-ItemProperty -Path "HKLM:\Software\Microsoft\Windows\CurrentVersion\Shell Extensions\Approved" -ErrorAction SilentlyContinue
if ($shellExts) {
    $props = $shellExts.PSObject.Properties | Where-Object { $_.Name -notmatch "PS|Path" } | Select-Object Name, Value -First 10
    $props | Format-Table -AutoSize -Wrap | Out-Host
}

$report = [PSCustomObject]@{
    GeneratedAt = Get-Date
    PID = $explorerProc.Id
    HandleCount = $currentHandles
    WorkingSetMB = $workingSetMB
    Threads = $threadsCount
    Threshold = $HandleThreshold
    Alert = $alert
    ShellExtensionsCount = if ($shellExts) { ($shellExts.PSObject.Properties | Where-Object { $_.Name -notmatch "PS|Path" }).Count } else { 0 }
}

$report | ConvertTo-Json -Depth 10 | Out-File -LiteralPath $OutputPath -Encoding UTF8
Write-Host "Report saved to: $OutputPath" -ForegroundColor Green
